"""Gộp tín hiệu từ luật, danh tiếng IP và ML bằng noisy-OR để tính điểm và hành động."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping

from app.detection.engine.registry import CATEGORIES, REGISTRY, RuleSpec
from app.detection.engine.types import RuleHit
from app.detection.hybrid.calibration import ACTION_RANK, ActionBands, RuleWeights

REPUTATION_CATEGORY = "Danh tiếng hạ tầng"
assert REPUTATION_CATEGORY in CATEGORIES
GEO_LABEL = "mô hình địa lý-thời gian"
# Luật đủ mạnh để khoá cả khi mật khẩu đúng, ngoài các luật có min_action là lock.
STRONG_LOCK_RULES = frozenset({"tor_exit"})


def noisy_or(probabilities: Iterable[float | None]) -> float:
    """Xác suất ít nhất một bằng chứng đúng, coi các bằng chứng độc lập; None bị bỏ qua."""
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
    source: str
    label: str
    weight: float
    group: str


@dataclass(frozen=True)
class RiskResult:
    score: int
    action: str
    probability: float
    ml_probability: float | None
    rule_probability: float
    reputation_probability: float
    overridden_by: str | None
    contributions: tuple[Contribution, ...]
    ml_geo_probability: float | None = None
    downgraded_from: str | None = None
    upgraded_from: str | None = None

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
    """Chấm một lần thử từ xác suất mô hình, luật đã khớp và danh tiếng hạ tầng."""
    registry = REGISTRY if registry is None else registry
    rule_probs: list[float] = []
    reputation_probs: list[float] = []
    contributions: list[Contribution] = []
    forced_action, forced_by = "allow", None
    strong_evidence = False
    seen: set[str] = set()

    for hit in hits:
        if hit.rule_id in seen:
            continue
        seen.add(hit.rule_id)
        weight = weights.weight_of(hit.rule_id)
        spec = registry.get(hit.rule_id)
        is_reputation = spec is not None and spec.category == REPUTATION_CATEGORY
        (reputation_probs if is_reputation else rule_probs).append(weight)
        contributions.append(Contribution(hit.rule_id, hit.message, weight, "reputation" if is_reputation else "rule"))
        # Chỉ luật enforce mới được ép hành động, nhiều luật cùng ép thì lấy mức nặng nhất.
        if spec is not None and spec.min_action is not None and not hit.is_shadow and hit.forces and ACTION_RANK[spec.min_action] > ACTION_RANK[forced_action]:
            forced_action, forced_by = spec.min_action, hit.rule_id
        if spec is not None and not hit.is_shadow and hit.forces and (spec.min_action == "lock" or hit.rule_id in STRONG_LOCK_RULES):
            strong_evidence = True

    rule_probability = noisy_or(rule_probs)
    reputation_probability = max(reputation_probs, default=0.0)  # Các nguồn danh tiếng cùng mô tả một IP nên lấy max để tránh đếm trùng.
    if ml_probability is not None:
        contributions.append(Contribution("ml", "mô hình học máy", float(ml_probability), "ml"))
    if ml_geo_probability is not None:
        contributions.append(Contribution("ml_geo", ml_geo_label or GEO_LABEL, float(ml_geo_probability), "ml"))

    models = [float(p) for p in (ml_probability, ml_geo_probability) if p is not None]
    ml_group = max(models) if models else None  # Hai mô hình cùng thấy thiết bị hoặc vị trí mới nên lấy max thay vì noisy-OR.
    probability = noisy_or([ml_group, rule_probability if rule_probs else None, reputation_probability if reputation_probs else None])
    score = min(100, max(0, round(probability * 100)))
    action = bands.classify(score)
    overridden_by = None
    if ACTION_RANK[forced_action] > ACTION_RANK[action]:
        action, overridden_by = forced_action, forced_by
        score = max(score, bands.floor(action))
    downgraded_from = upgraded_from = None
    # Mật khẩu đúng có thể là chủ tài khoản: thiếu bằng chứng mạnh thì chỉ hỏi OTP, không khoá.
    if password_ok is True and action == "lock" and not strong_evidence:
        action, downgraded_from = "step_up", "lock"
        score = min(score, bands.lock_at - 1)
    # Mật khẩu sai thì không có OTP để hỏi nên nâng lên khoá IP nguồn.
    elif password_ok is False and action == "step_up":
        action, upgraded_from = "lock", "step_up"
        score = max(score, bands.lock_at)
    contributions.sort(key=lambda c: -c.weight)
    return RiskResult(
        score=score, action=action, probability=probability, ml_probability=ml_probability, rule_probability=rule_probability,
        reputation_probability=reputation_probability, overridden_by=overridden_by, contributions=tuple(contributions),
        ml_geo_probability=ml_geo_probability, downgraded_from=downgraded_from, upgraded_from=upgraded_from,
    )
