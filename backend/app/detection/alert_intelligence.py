"""Phân loại, gộp và xếp hạng ưu tiên cảnh báo."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import Any, Iterable, Mapping

from app.detection.engine.registry import REGISTRY, RuleSpec
from app.detection.engine.types import RuleHit
from app.detection.hybrid import Contribution, RiskResult
from app.detection.hybrid.calibration import ACTION_RANK
from ml.rba.explain import COMPONENT_LABELS
from ml.rba.features import NULL_KEY, EventRecord, HistorySummary


_ATTR_LABELS = {"country": "quốc gia", "asn": "nhà mạng", "device": "thiết bị"}
_DEVICE_LABELS_VI = {"mobile": "di động", "desktop": "máy tính", "tablet": "máy tính bảng", "bot": "bot"}
# Thứ tự ưu tiên khía cạnh mới lạ khi đưa vào message.
_NOVELTY_PRIORITY = ("country", "asn", "device")


def _attr_value(event: EventRecord, attr: str) -> str | None:
    if attr == "country":
        return event.country
    if attr == "asn":
        return None if event.asn is None else f"AS{event.asn}"
    if attr == "device":
        if event.device_type in (None, "unknown"):
            return None  # "chưa rõ" không dùng để so mới/cũ
        return _DEVICE_LABELS_VI.get(event.device_type, event.device_type)
    raise ValueError(f"thuộc tính novelty không hợp lệ: {attr}")


@dataclass(frozen=True)
class NoveltyFact:
    """Khía cạnh mới so với lịch sử thành công, kèm giá trị quen thuộc nhất và số lần đã dùng."""

    attribute: str  # "country" | "asn" | "device"
    new_value: str
    usual_value: str | None  # None nếu chưa từng có giá trị cho thuộc tính này
    usual_count: int  # số lần thành công với usual_value

    @property
    def text(self) -> str:
        label = _ATTR_LABELS[self.attribute]
        if self.usual_value is None:
            return f"lần đầu {label} này ({self.new_value})"
        return f"lần đầu {label} này ({self.new_value}), trước đó dùng {self.usual_value} {self.usual_count} lần"


def _usual_values(success_counts: Counter, attr: str) -> Counter:
    """Số lần thành công theo giá trị; khi ngang nhau giữ giá trị xuất hiện trước."""
    values: Counter = Counter()
    for key, n in success_counts.items():
        if key == NULL_KEY:
            continue  # thiếu dữ liệu không dùng để so mới/cũ
        if attr == "asn":
            values[f"AS{key}"] += n
        elif attr == "device":
            if key != "unknown":
                values[_DEVICE_LABELS_VI.get(key, key)] += n
        else:
            values[key] += n
    return values


def compute_novelty(event: EventRecord, summary: HistorySummary) -> list[NoveltyFact]:
    """Các khía cạnh mới của `event`; rỗng nếu tài khoản không tồn tại hoặc chưa từng đăng nhập thành công."""
    user = summary.user
    if user is None or user.n_success == 0:
        return []
    facts: list[NoveltyFact] = []
    for attr in _NOVELTY_PRIORITY:
        current = _attr_value(event, attr)
        if current is None:
            continue
        counts = _usual_values(user.success_counts[attr], attr)
        if counts.get(current, 0) > 0:
            continue
        usual_value, usual_count = counts.most_common(1)[0] if counts else (None, 0)
        facts.append(NoveltyFact(attr, current, usual_value, usual_count))
    return facts


# Nhãn tiếng Việt cho 3 thành phần của HybridMinTail.
ML_COMPONENT_FAMILY: dict[str, str] = dict(COMPONENT_LABELS)
# Dùng khi bằng chứng dẫn đầu là mô hình địa lý-thời gian; tối đa 64 ký tự (độ dài cột attack_family).
GEO_FAMILY = "đăng nhập bất thường về vị trí/thời gian"


def suggest_attack_family(
    risk_result: RiskResult, *, ml_component: str | None, registry: dict[str, RuleSpec] | None = None
) -> tuple[str | None, float | None]:
    """(họ tấn công, độ tin cậy 0-1) từ bằng chứng dẫn đầu; `(None, None)` nếu không có bằng chứng.

    Luật/danh tiếng được ưu tiên hơn ML để nhất quán với `rule_id`; `hybrid_cp2` có thể vượt ngưỡng chỉ vì
    ASN/quốc gia Việt Nam hiếm trong dữ liệu RBA. Đây là phép tra cứu, không phải mô hình phân loại.
    """
    if not risk_result.contributions:
        return None, None
    registry = REGISTRY if registry is None else registry
    # Luật đã ép hành động quyết định họ tấn công (cùng nguồn với `rule_id`).
    forced = registry.get(risk_result.overridden_by) if risk_result.overridden_by is not None else None
    if forced is not None:
        weight = next((c.weight for c in risk_result.contributions if c.source == forced.id), None)
        return forced.category, weight
    non_ml = [c for c in risk_result.contributions if c.group != "ml"]
    if non_ml:
        top = non_ml[0]  # contributions đã sắp giảm dần, lọc bỏ "ml" vẫn giữ thứ tự
        spec = registry.get(top.source)
        return (spec.category if spec is not None else None), top.weight
    top = risk_result.contributions[0]  # chỉ còn hai mô hình, mô hình dẫn đầu quyết định
    if top.source == "ml_geo":
        return GEO_FAMILY, top.weight
    family = ML_COMPONENT_FAMILY.get(ml_component or "") or "đăng nhập bất thường (mô hình học máy)"
    return family, top.weight


def priority_score(novelty_facts: list[NoveltyFact], confidence: float | None, importance: float) -> float:
    """`novelty_level` (1..4) × độ tin cậy × `User.importance`, chỉ dùng để sắp xếp `GET /alerts`.

    Không thay `severity`/`risk_score`: alert điểm vừa nhưng rất lạ có thể đáng xem trước alert điểm cao.
    """
    novelty_level = 1 + len(novelty_facts)
    return round(novelty_level * (confidence or 0.0) * importance, 4)


# Cửa sổ gộp lần thử vào sự cố đang mở, tính từ `Alert.last_seen_at`. 15 phút là giá trị tự chọn.
DEDUP_WINDOW = timedelta(minutes=15)

def action_escalated(previous_action: str, new_action: str) -> bool:
    """Chỉ ghi thêm `response_actions`/`audit_log` cho alert đã gộp khi mức đề xuất tăng."""
    return ACTION_RANK.get(new_action, 0) > ACTION_RANK.get(previous_action, 0)


_EVIDENCE_LIST_LIMIT = 20  # cắt bớt danh sách dài trong bằng chứng


def json_safe(value: Any) -> Any:
    """Chuyển `RuleHit.evidence` về giá trị ghi được vào cột JSON (số không hữu hạn -> None, tuple/set -> list)."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Mapping):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = sorted(value, key=str) if isinstance(value, (set, frozenset)) else list(value)
        return [json_safe(v) for v in items[:_EVIDENCE_LIST_LIMIT]]
    return str(value)


def evidence_of(hits: Iterable[RuleHit]) -> dict[str, dict]:
    """Chi tiết mọi luật đã khớp ở lần thử này (kể cả shadow), theo mã luật."""
    return {hit.rule_id: json_safe(dict(hit.evidence)) for hit in hits}


@dataclass(frozen=True)
class Incident:
    """Một sự cố = một cảnh báo: chuỗi lần thử khác `allow` của cùng tài khoản (hoặc cùng IP khi tên không tồn tại),
    mỗi lần cách lần trước không quá `DEDUP_WINDOW`. Trạng thái lưu trong hàng `Alert`.
    """

    score: int  # điểm cao nhất trong sự cố
    action: str  # hành động nặng nhất
    overridden_by: str | None  # luật đã ép hành động nặng nhất; None nếu hành động đó đến từ điểm
    contributions: tuple[Contribution, ...]  # mỗi nguồn giữ trọng số lớn nhất, sắp giảm dần
    evidence: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)  # chi tiết theo luật, giữ lần gần nhất
    family: str | None = None  # họ tấn công gợi ý của lần thử quyết định (điểm cao nhất)
    confidence: float | None = None
    occurrences: int = 1
    lead_rule: str | None = None  # luật dẫn đầu của lần thử quyết định (cùng lần thử với `family`)
    downgraded: bool = False  # mật khẩu đúng nên đã hạ khoá xuống xác thực thêm
    upgraded: bool = False  # mật khẩu sai nên đã nâng xác thực thêm lên khoá IP

    @staticmethod
    def _lead_rule_of(risk: RiskResult) -> str | None:
        return risk.overridden_by or next((c.source for c in risk.contributions if c.group != "ml"), None)

    @classmethod
    def start(cls, risk: RiskResult, *, family: str | None, confidence: float | None, evidence: Mapping[str, Mapping]) -> "Incident":
        return cls(
            score=risk.score, action=risk.action, overridden_by=risk.overridden_by, contributions=tuple(risk.contributions),
            evidence=dict(evidence), family=family, confidence=confidence, lead_rule=cls._lead_rule_of(risk),
            downgraded=risk.downgraded_from is not None, upgraded=risk.upgraded_from is not None,
        )

    def extend(self, risk: RiskResult, *, family: str | None, confidence: float | None, evidence: Mapping[str, Mapping]) -> "Incident":
        """Thêm một lần thử vào sự cố. Hành động chỉ tăng; họ tấn công và luật dẫn đầu theo lần có điểm cao nhất."""
        merged: dict[str, Contribution] = {c.source: c for c in self.contributions}
        for c in risk.contributions:
            if c.source not in merged or c.weight > merged[c.source].weight:
                merged[c.source] = c
        escalates = ACTION_RANK[risk.action] > ACTION_RANK[self.action]
        stronger = risk.score > self.score
        return replace(
            self,
            score=max(self.score, risk.score),
            action=risk.action if escalates else self.action,
            overridden_by=risk.overridden_by if escalates else self.overridden_by,
            contributions=tuple(sorted(merged.values(), key=lambda c: -c.weight)),
            evidence={**self.evidence, **evidence},
            family=family if stronger and family is not None else self.family,
            confidence=confidence if stronger and family is not None else self.confidence,
            occurrences=self.occurrences + 1,
            lead_rule=(self._lead_rule_of(risk) or self.lead_rule) if stronger else self.lead_rule,
            downgraded=(risk.downgraded_from is not None) if escalates else (
                self.downgraded or (risk.action == self.action and risk.downgraded_from is not None)
            ),
            upgraded=(risk.upgraded_from is not None) if escalates else (
                self.upgraded or (risk.action == self.action and risk.upgraded_from is not None)
            ),
        )

    @property
    def rule_id(self) -> str | None:
        """Luật cho `Alert.rule_id`: luật đã ép hành động nặng nhất, nếu không thì luật dẫn đầu của lần thử quyết định."""
        return self.overridden_by or self.lead_rule

    def explanation(self) -> dict[str, Any]:
        return {
            "contributions": [{"source": c.source, "label": c.label, "weight": round(c.weight, 4), "group": c.group} for c in self.contributions],
            "action": self.action,
            "forced_by": self.overridden_by,
            "lead_rule": self.lead_rule,
            "downgraded": self.downgraded,
            "upgraded": self.upgraded,
            "evidence": json_safe(self.evidence),
        }

    @classmethod
    def from_alert(cls, alert: Any) -> "Incident":
        """Dựng lại từ hàng `Alert`; thiếu khoá thì dùng giá trị an toàn để đọc được cảnh báo cũ."""
        explanation = alert.explanation or {}
        contributions = tuple(
            Contribution(c.get("source", "?"), c.get("label", ""), float(c.get("weight", 0.0)), c.get("group", "rule"))
            for c in explanation.get("contributions", ())
        )
        return cls(
            score=int(alert.risk_score), action=explanation.get("action", "alert"), overridden_by=explanation.get("forced_by"),
            contributions=contributions, evidence=dict(explanation.get("evidence") or {}), family=alert.attack_family,
            confidence=alert.attack_family_confidence, occurrences=alert.occurrence_count or 1,
            lead_rule=explanation.get("lead_rule", getattr(alert, "rule_id", None)),
            downgraded=bool(explanation.get("downgraded", False)), upgraded=bool(explanation.get("upgraded", False)),
        )


ACTION_VI = {"allow": "cho qua", "alert": "cảnh báo", "step_up": "xác thực thêm (OTP)", "lock": "khoá"}
UPGRADE_NOTE = "Mật khẩu sai nên không thể hỏi mã OTP: khoá IP nguồn thay cho xác thực thêm"
DOWNGRADE_NOTE = "Mật khẩu đúng nên chỉ yêu cầu xác thực thêm thay vì khoá: chủ tài khoản qua được bằng mã OTP, người chỉ có mật khẩu thì không"


def action_vi(action: str) -> str:
    return ACTION_VI.get(action, action)


def format_reasons(contributions: Iterable[Contribution], limit: int = 3) -> str:
    """Top lý do dạng "lý do (57%); lý do (35%)"."""
    return "; ".join(f"{c.label.rstrip(' .')} ({c.weight:.0%})" for c in list(contributions)[:limit])


def build_alert_message(
    risk_result: RiskResult | Incident, *, novelty_facts: list[NoveltyFact], family: str | None, confidence: float | None, occurrence_count: int = 1
) -> str:
    """Câu tiếng Việt cho `Alert.message`. Nhận `RiskResult` hoặc `Incident`."""
    action = action_vi(risk_result.action)
    parts = [f"Điểm {risk_result.score}/100, {action}. Lý do: {format_reasons(risk_result.contributions)}."]
    if risk_result.overridden_by is not None:
        # Luật ép hành động có thể không lọt top-3 nên phải nêu riêng.
        spec = REGISTRY.get(risk_result.overridden_by)
        title = spec.title if spec is not None else risk_result.overridden_by
        parts.append(f"Luật \"{title}\" yêu cầu tối thiểu mức {action}.")
    if getattr(risk_result, "downgraded", False) or getattr(risk_result, "downgraded_from", None) is not None:
        parts.append(DOWNGRADE_NOTE + ".")
    if getattr(risk_result, "upgraded", False) or getattr(risk_result, "upgraded_from", None) is not None:
        parts.append(UPGRADE_NOTE + ".")
    if novelty_facts:
        parts.append(novelty_facts[0].text[0].upper() + novelty_facts[0].text[1:] + ".")
    if family:
        conf_text = f" ({confidence:.0%})" if confidence is not None else ""
        parts.append(f"Loại tấn công (gợi ý): {family}{conf_text}.")
    if occurrence_count > 1:
        parts.append(f"Gồm {occurrence_count} lần thử, cách nhau không quá {int(DEDUP_WINDOW.total_seconds() // 60)} phút.")
    return " ".join(parts)
