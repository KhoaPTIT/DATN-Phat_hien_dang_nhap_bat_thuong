"""Gộp tín hiệu từ luật, danh tiếng IP và ML bằng noisy-OR để tính điểm và hành động.

Không dùng kiểu "luật hoặc mô hình báo là báo" vì trên RBA cách này tăng báo nhầm mà không tăng phát hiện
(docs/rule-ml-overlap.md). Luật xác định có thể ép hành động tối thiểu (`RuleSpec.min_action`) vì nhiều luật
không hiệu chỉnh được trọng số trên RBA; khi đó chỉ nâng `score`, `probability` giữ nguyên.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping

from app.detection.engine.registry import CATEGORIES, REGISTRY, RuleSpec
from app.detection.engine.types import RuleHit
from app.detection.hybrid.calibration import ACTION_RANK, ActionBands, RuleWeights

REPUTATION_CATEGORY = "Danh tiếng hạ tầng"
assert REPUTATION_CATEGORY in CATEGORIES  # báo lỗi sớm nếu tên nhóm trong registry.py bị đổi
GEO_LABEL = "mô hình địa lý-thời gian"  # nhãn mặc định của nguồn `ml_geo`
# Luật đủ mạnh để khoá cả khi mật khẩu đúng (ngoài các luật có min_action="lock").
STRONG_LOCK_RULES = frozenset({"tor_exit"})


def noisy_or(probabilities: Iterable[float | None]) -> float:
    """Xác suất ít nhất một bằng chứng đúng: 1 − Π(1 − p_i), coi các bằng chứng độc lập.

    `None` là không có bằng chứng (khác 0.0) và bị bỏ qua; danh sách rỗng trả 0.0.
    """
    complement = 1.0
    seen = False
    for p in probabilities:
        if p is None:
            continue
        seen = True
        complement *= 1.0 - min(max(float(p), 0.0), 1.0)
    return 1.0 - complement if seen else 0.0


@dataclass(frozen=True)
class Contribution:
    """Một bằng chứng đã góp vào điểm.

    `source`: `"ml"`, `"ml_geo"` hoặc mã luật. `weight`: p_i trong noisy-OR.
    `group`: `"ml"` | `"rule"` | `"reputation"`; trong nhóm `"ml"` chỉ mô hình có `weight` lớn hơn được tính.
    """

    source: str
    label: str
    weight: float
    group: str


@dataclass(frozen=True)
class RiskResult:
    """Kết quả chấm một lần thử; `contributions` sắp theo `weight` giảm dần."""

    score: int  # round(probability*100), nâng lên ngưỡng của hành động nếu bị luật ép
    action: str  # một trong calibration.ACTIONS
    probability: float  # không bị nâng bởi hành động tối thiểu
    ml_probability: float | None
    rule_probability: float
    reputation_probability: float
    overridden_by: str | None  # None nếu hành động đến từ điểm
    contributions: tuple[Contribution, ...]
    ml_geo_probability: float | None = None  # nguồn địa lý-thời gian (tầng 3), None nếu không chấm
    downgraded_from: str | None = None  # "lock" nếu mật khẩu đúng và đã hạ khoá xuống xác thực thêm
    upgraded_from: str | None = None  # "step_up" nếu mật khẩu sai và đã nâng lên khoá IP

    @property
    def is_overridden(self) -> bool:
        return self.overridden_by is not None


def combine_risk(
    *,
    ml_probability: float | None,
    hits: Iterable[RuleHit],
    weights: RuleWeights,
    bands: ActionBands,
    registry: Mapping[str, RuleSpec] | None = None,
    ml_geo_probability: float | None = None,
    ml_geo_label: str | None = None,
    password_ok: bool | None = None,
) -> RiskResult:
    """Chấm một lần thử.

    `ml_probability`, `ml_geo_probability`: xác suất của hai mô hình (0-1), `None` nếu không chấm.
    `hits`: luật đã khớp, kể cả `shadow` (có trọng số nhưng không ép hành động).
    `password_ok`: `None` khi đo ngoại tuyến, không áp chính sách theo mật khẩu.
    """
    registry = REGISTRY if registry is None else registry
    rule_probs: list[float] = []
    reputation_probs: list[float] = []
    contributions: list[Contribution] = []
    forced_action, forced_by = "allow", None
    strong_evidence = False
    seen: set[str] = set()

    for hit in hits:
        if hit.rule_id in seen:  # phòng khi gọi trực tiếp với dữ liệu tuỳ ý
            continue
        seen.add(hit.rule_id)
        weight = weights.weight_of(hit.rule_id)
        spec = registry.get(hit.rule_id)
        is_reputation = spec is not None and spec.category == REPUTATION_CATEGORY
        (reputation_probs if is_reputation else rule_probs).append(weight)
        contributions.append(Contribution(hit.rule_id, hit.message, weight, "reputation" if is_reputation else "rule"))
        # Chỉ luật enforce và lần khớp được phép ép (phạm vi ASN thì không); nhiều luật cùng ép thì lấy mức nặng nhất.
        if spec is not None and spec.min_action is not None and not hit.is_shadow and hit.forces and ACTION_RANK[spec.min_action] > ACTION_RANK[forced_action]:
            forced_action, forced_by = spec.min_action, hit.rule_id
        if spec is not None and not hit.is_shadow and hit.forces and (spec.min_action == "lock" or hit.rule_id in STRONG_LOCK_RULES):
            strong_evidence = True

    rule_probability = noisy_or(rule_probs)
    reputation_probability = max(reputation_probs, default=0.0)  # Tor/datacenter/VPN/blocklist mô tả cùng một IP nên lấy max, tránh đếm trùng.
    if ml_probability is not None:
        contributions.append(Contribution("ml", "mô hình học máy", float(ml_probability), "ml"))
    if ml_geo_probability is not None:
        contributions.append(Contribution("ml_geo", ml_geo_label or GEO_LABEL, float(ml_geo_probability), "ml"))

    models = [float(p) for p in (ml_probability, ml_geo_probability) if p is not None]
    ml_group = max(models) if models else None  # Hai mô hình cùng thấy thiết bị/vị trí mới nên lấy max; noisy-OR sẽ biến nền ~0,2-0,3 của hybrid_cp2 với IP Việt Nam thành cảnh báo.
    probability = noisy_or([ml_group, rule_probability if rule_probs else None, reputation_probability if reputation_probs else None])
    score = min(100, max(0, round(probability * 100)))
    action = bands.classify(score)
    overridden_by = None
    if ACTION_RANK[forced_action] > ACTION_RANK[action]:  # nâng điểm hiển thị theo hành động bị ép
        action, overridden_by = forced_action, forced_by
        score = max(score, bands.floor(action))
    downgraded_from = upgraded_from = None
    # Mật khẩu đúng có thể là chủ tài khoản: thiếu bằng chứng mạnh thì chỉ hỏi OTP, không khoá.
    if password_ok is True and action == "lock" and not strong_evidence:
        action, downgraded_from = "step_up", "lock"
        score = min(score, bands.lock_at - 1)
    # Mật khẩu sai thì không có OTP để hỏi: nâng lên khoá (pipeline khoá IP nguồn, không khoá tài khoản).
    elif password_ok is False and action == "step_up":
        action, upgraded_from = "lock", "step_up"
        score = max(score, bands.lock_at)
    contributions.sort(key=lambda c: -c.weight)
    return RiskResult(
        score=score, action=action, probability=probability, ml_probability=ml_probability, rule_probability=rule_probability,
        reputation_probability=reputation_probability, overridden_by=overridden_by, contributions=tuple(contributions),
        ml_geo_probability=ml_geo_probability, downgraded_from=downgraded_from, upgraded_from=upgraded_from,
    )
