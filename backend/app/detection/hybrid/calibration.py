from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import numpy as np

ACTIONS = ("allow", "alert", "step_up", "lock")
ACTION_RANK = {action: rank for rank, action in enumerate(ACTIONS)}
DEFAULT_WEIGHT = 0.05


class HybridConfigError(ValueError):
    pass


@dataclass(frozen=True)
class MonotonicCalibrator:
    """Hàm tuyến tính từng đoạn đơn điệu, học bằng hồi quy isotonic trên tập val."""

    xs: tuple[float, ...]
    ys: tuple[float, ...]

    def __post_init__(self) -> None:
        if len(self.xs) != len(self.ys) or len(self.xs) < 2:
            raise HybridConfigError("cần ít nhất 2 điểm gãy, xs và ys phải cùng độ dài")
        if any(b <= a for a, b in zip(self.xs, self.xs[1:])):
            raise HybridConfigError("xs phải tăng NGẶT")
        if any(b < a for a, b in zip(self.ys, self.ys[1:])):
            raise HybridConfigError("ys phải không giảm (đơn điệu), hàm phải luôn tăng hoặc giữ nguyên")
        if min(self.ys) < 0.0 or max(self.ys) > 1.0:
            raise HybridConfigError("ys phải nằm trong [0, 1] (là xác suất)")

    def probability(self, scores):
        scalar = np.isscalar(scores)
        values = np.clip(np.interp(np.atleast_1d(np.asarray(scores, dtype=float)), self.xs, self.ys, left=self.ys[0], right=self.ys[-1]), 0.0, 1.0)
        return float(values[0]) if scalar else values

    def to_dict(self) -> dict[str, Any]:
        return {"xs": list(self.xs), "ys": list(self.ys)}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "MonotonicCalibrator":
        try:
            return cls(tuple(float(x) for x in data["xs"]), tuple(float(y) for y in data["ys"]))
        except (KeyError, TypeError) as exc:
            raise HybridConfigError(f"đường hiệu chỉnh sai định dạng: {exc}") from exc


@dataclass(frozen=True)
class RuleWeightEntry:
    """Trọng số p_i của luật trong noisy-OR."""

    weight: float
    calibrated: bool
    n: int = 0
    ci95: tuple[float, float] | None = None
    source: str | None = None

    def __post_init__(self) -> None:
        if not 0.0 <= self.weight <= 1.0:
            raise HybridConfigError(f"trọng số {self.weight} phải trong [0, 1]")
        if self.n < 0:
            raise HybridConfigError("n phải >= 0")
        if self.ci95 is not None and self.ci95[0] > self.ci95[1]:
            raise HybridConfigError("ci95 phải là (thấp, cao) với thấp <= cao")

    def to_dict(self) -> dict[str, Any]:
        data = {"weight": self.weight, "calibrated": self.calibrated, "n": self.n, "ci95": None if self.ci95 is None else list(self.ci95)}
        if self.source is not None:
            data["source"] = self.source
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RuleWeightEntry":
        try:
            ci = data.get("ci95")
            return cls(
                float(data["weight"]), bool(data["calibrated"]), int(data.get("n", 0)), None if ci is None else (float(ci[0]), float(ci[1])),
                data.get("source"),
            )
        except (KeyError, TypeError, IndexError) as exc:
            raise HybridConfigError(f"trọng số luật sai định dạng: {exc}") from exc


@dataclass(frozen=True)
class RuleWeights:
    entries: Mapping[str, RuleWeightEntry] = field(default_factory=dict)
    default_weight: float = DEFAULT_WEIGHT

    def __post_init__(self) -> None:
        if not 0.0 <= self.default_weight <= 1.0:
            raise HybridConfigError(f"trọng số mặc định {self.default_weight} phải trong [0, 1]")

    def weight_of(self, rule_id: str) -> float:
        entry = self.entries.get(rule_id)
        return self.default_weight if entry is None else entry.weight

    def to_dict(self) -> dict[str, Any]:
        return {"weights": {rule_id: entry.to_dict() for rule_id, entry in self.entries.items()}, "default_weight": self.default_weight}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RuleWeights":
        try:
            entries = {rule_id: RuleWeightEntry.from_dict(entry) for rule_id, entry in data.get("weights", {}).items()}
            default_weight = float(data.get("default_weight", DEFAULT_WEIGHT))
        except (TypeError, AttributeError) as exc:
            raise HybridConfigError(f"trọng số luật sai định dạng: {exc}") from exc
        return cls(entries, default_weight)


@dataclass(frozen=True)
class ActionBands:
    """Ba điểm cắt alert_at, step_up_at, lock_at chia thang 0-100 thành bốn hành động."""

    alert_at: int
    step_up_at: int
    lock_at: int

    def __post_init__(self) -> None:
        for name, value in (("alert_at", self.alert_at), ("step_up_at", self.step_up_at), ("lock_at", self.lock_at)):
            if not 0 <= value <= 100:
                raise HybridConfigError(f"{name}={value} phải trong [0, 100]")
        if not self.alert_at < self.step_up_at < self.lock_at:
            raise HybridConfigError(f"cần alert_at < step_up_at < lock_at (nhận {self.alert_at}, {self.step_up_at}, {self.lock_at})")

    def classify(self, score: int) -> str:
        if score >= self.lock_at:
            return "lock"
        if score >= self.step_up_at:
            return "step_up"
        if score >= self.alert_at:
            return "alert"
        return "allow"

    def floor(self, action: str) -> int:
        return {"allow": 0, "alert": self.alert_at, "step_up": self.step_up_at, "lock": self.lock_at}[action]

    def to_dict(self) -> dict[str, int]:
        return {"alert_at": self.alert_at, "step_up_at": self.step_up_at, "lock_at": self.lock_at}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ActionBands":
        try:
            return cls(int(data["alert_at"]), int(data["step_up_at"]), int(data["lock_at"]))
        except (KeyError, TypeError) as exc:
            raise HybridConfigError(f"ngưỡng hành động sai định dạng: {exc}") from exc


def geo_probability(margin: float, slope: float, bands: ActionBands) -> float:
    """Biên độ Isolation Forest so với ngưỡng, qua hàm logistic thành xác suất ml_geo."""
    anchor = min(max(bands.alert_at / 100, 1e-6), 1 - 1e-6)
    z = slope * margin + math.log(anchor / (1 - anchor))
    probability = 1.0 / (1.0 + math.exp(-z)) if z > -700 else 0.0  # z rất âm làm exp tràn số nên coi xác suất bằng 0
    return min(probability, geo_cap(bands))


def geo_cap(bands: ActionBands) -> float:
    """Trần của ml_geo để riêng tầng địa lý thời gian chỉ đủ mức cảnh báo."""
    alert, step_up = bands.alert_at / 100, bands.step_up_at / 100
    if alert >= 1:
        return 1.0
    return max(alert, 1 - (1 - step_up) / (1 - alert))


@dataclass(frozen=True)
class MlDomainShift:
    """Bù độ lệch miền điểm thô giữa người dùng hợp lệ của RBA và của hệ thống."""

    success: float = 0.0
    failure: float = 0.0
    quantile: float | None = None
    source: str | None = None
    ci95_success: tuple[float, float] | None = None
    n_reference: int = 0
    rba_median_success: float | None = None

    def __post_init__(self) -> None:
        for name, value in (("success", self.success), ("failure", self.failure)):
            if not math.isfinite(value) or value < 0:
                raise HybridConfigError(f"độ lệch miền '{name}' phải là số hữu hạn ≥ 0 (không làm mô hình nhạy hơn RBA)")

    def adjust(self, raw: float, success: bool) -> float:
        return raw - (self.success if success else self.failure)

    def to_dict(self) -> dict[str, Any]:
        return {"success": self.success, "failure": self.failure, "quantile": self.quantile, "source": self.source,
                "ci95_success": None if self.ci95_success is None else list(self.ci95_success), "n_reference": self.n_reference,
                "rba_median_success": self.rba_median_success}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "MlDomainShift":
        try:
            ci = data.get("ci95_success")
            return cls(float(data.get("success", 0.0)), float(data.get("failure", 0.0)), data.get("quantile"), data.get("source"),
                       None if ci is None else (float(ci[0]), float(ci[1])), int(data.get("n_reference", 0)),
                       None if data.get("rba_median_success") is None else float(data["rba_median_success"]))
        except (TypeError, ValueError, IndexError, AttributeError) as exc:
            raise HybridConfigError(f"độ lệch miền sai định dạng: {exc}") from exc


@dataclass(frozen=True)
class HybridProfile:
    weights: RuleWeights
    bands: ActionBands
    ml_calibration: MonotonicCalibrator | None = None
    ml_domain_shift: MlDomainShift | None = None

    def ml_probability(self, raw: float, success: bool) -> float | None:
        """Trừ độ lệch miền rồi qua đường hiệu chỉnh RBA."""
        if self.ml_calibration is None:
            return None
        adjusted = raw if self.ml_domain_shift is None else self.ml_domain_shift.adjust(raw, success)
        return float(self.ml_calibration.probability(adjusted))

    def to_dict(self) -> dict[str, Any]:
        data = {"rule_weights": self.weights.to_dict(), "bands": self.bands.to_dict(), "ml_calibration": None if self.ml_calibration is None else self.ml_calibration.to_dict()}
        if self.ml_domain_shift is not None:
            data["ml_domain_shift"] = self.ml_domain_shift.to_dict()
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "HybridProfile":
        if not isinstance(data, Mapping) or set(data) - {"rule_weights", "bands", "ml_calibration", "ml_domain_shift"}:
            raise HybridConfigError("hồ sơ chỉ có khoá 'rule_weights', 'bands', 'ml_calibration', 'ml_domain_shift'")
        if "bands" not in data:
            raise HybridConfigError("hồ sơ thiếu khoá bắt buộc 'bands'")
        calibration, shift = data.get("ml_calibration"), data.get("ml_domain_shift")
        return cls(
            RuleWeights.from_dict(data.get("rule_weights", {})), ActionBands.from_dict(data["bands"]),
            None if calibration is None else MonotonicCalibrator.from_dict(calibration), None if shift is None else MlDomainShift.from_dict(shift),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "HybridProfile":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise HybridConfigError(f"hồ sơ không phải JSON hợp lệ: {exc}") from exc
        return cls.from_dict(data)

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
