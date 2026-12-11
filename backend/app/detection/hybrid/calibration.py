"""Cấu hình đã hiệu chỉnh của hybrid risk engine: trọng số luật, đường hiệu chỉnh ML, ngưỡng hành động.

Chỉ chứa dữ liệu và kiểm tra hợp lệ; việc hiệu chỉnh từ RBA nằm ở `ml/rba/hybrid_calibrate.py`.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import numpy as np

ACTIONS = ("allow", "alert", "step_up", "lock")
ACTION_RANK = {action: rank for rank, action in enumerate(ACTIONS)}  # so sánh "nặng hơn": lock > step_up > alert > allow
DEFAULT_WEIGHT = 0.05  # chưa hiệu chỉnh được trên RBA: coi là bằng chứng yếu


class HybridConfigError(ValueError):
    """Hồ sơ hybrid risk engine sai định dạng hoặc ngoài khoảng hợp lệ."""


@dataclass(frozen=True)
class MonotonicCalibrator:
    """Hàm tuyến tính từng đoạn, đơn điệu không giảm: điểm thô -> xác suất đã hiệu chỉnh.

    Học bằng hồi quy isotonic trên tập val rồi lưu thành dãy điểm gãy (`xs`, `ys`).
    """

    xs: tuple[float, ...]
    ys: tuple[float, ...]

    def __post_init__(self) -> None:
        if len(self.xs) != len(self.ys) or len(self.xs) < 2:
            raise HybridConfigError("cần ít nhất 2 điểm gãy, xs và ys phải cùng độ dài")
        if any(b <= a for a, b in zip(self.xs, self.xs[1:])):
            raise HybridConfigError("xs phải tăng NGẶT")
        if any(b < a for a, b in zip(self.ys, self.ys[1:])):
            raise HybridConfigError("ys phải không giảm (đơn điệu) — hàm phải luôn tăng hoặc giữ nguyên")
        if min(self.ys) < 0.0 or max(self.ys) > 1.0:
            raise HybridConfigError("ys phải nằm trong [0, 1] (là xác suất)")

    def probability(self, scores):
        """Nội suy `xs -> ys`, giữ giá trị biên ở hai đầu. Nhận số hoặc mảng, trả đúng kiểu đó."""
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
    """Trọng số p_i của luật trong noisy-OR. `calibrated=False`: không đo được trên RBA, dùng `DEFAULT_WEIGHT`."""

    weight: float
    calibrated: bool
    n: int = 0  # 0 nếu calibrated=False
    ci95: tuple[float, float] | None = None
    # Nguồn số đo: "rba" (độ chính xác trên RBA), "corpus_mr24" (tỉ số khả năng trên bộ hiệu chỉnh quy về
    # tỉ lệ tấn công của RBA); None với hồ sơ cũ.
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
    """Trọng số của mọi luật và trọng số mặc định. Khoá cũ `override_rule_ids` vẫn đọc được nhưng bị bỏ qua."""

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
    """Ba điểm cắt trên thang 0-100: dưới `alert_at` là `allow`; [alert_at, step_up_at) là `alert`;
    [step_up_at, lock_at) là `step_up`; từ `lock_at` trở lên là `lock`.
    """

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
        """Điểm thấp nhất của `action`, dùng để nâng điểm hiển thị khi luật ép hành động."""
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
    """Biên độ của mô hình địa lý-thời gian (điểm Isolation Forest − ngưỡng quyết định) -> xác suất `ml_geo`.

    Đường logistic với độ dốc `slope` học trên điểm ngoài mẫu có nhãn (ml/train.py), neo biên độ 0 tại
    `alert_at/100` để nguồn này một mình cảnh báo đúng khi mô hình gắn cờ. Không dùng thẳng xác suất hiệu chỉnh
    trên dữ liệu tự sinh vì tỉ lệ bất thường ở đó cao hơn thực tế. Bị chặn trên bởi `geo_cap(bands)`.
    """
    anchor = min(max(bands.alert_at / 100, 1e-6), 1 - 1e-6)
    z = slope * margin + math.log(anchor / (1 - anchor))
    probability = 1.0 / (1.0 + math.exp(-z)) if z > -700 else 0.0  # z rất âm làm exp tràn số: xác suất coi như 0
    return min(probability, geo_cap(bands))


def geo_cap(bands: ActionBands) -> float:
    """Trần của `ml_geo`: 1 − (1 − step_up)/(1 − alert), không thấp hơn ngưỡng alert (hồ sơ RBA 32/58: 0,382).

    Ở mức này, một mình tầng 3 chỉ cảnh báo; cộng thêm một tín hiệu độc lập đủ cảnh báo mới thành step_up.
    Trần sát `step_up_at` sẽ khiến nền ~0,2-0,3 của `hybrid_cp2` với IP Việt Nam đẩy ca gắn cờ lên khoá.
    """
    alert, step_up = bands.alert_at / 100, bands.step_up_at / 100
    if alert >= 1:
        return 1.0
    return max(alert, 1 - (1 - step_up) / (1 - alert))


@dataclass(frozen=True)
class MlDomainShift:
    """Độ lệch miền của điểm thô `hybrid_cp2` giữa người dùng hợp lệ RBA và người dùng hợp lệ của hệ thống.

    Đăng nhập hợp lệ kiểu Việt Nam có điểm thô cao hơn RBA một khoảng gần như không đổi ở mọi phân vị
    (1,6-1,9). Trừ độ lệch này rồi mới qua `MonotonicCalibrator`, không train lại mô hình; trên RBA độ lệch
    bằng 0. Tách theo kết quả đăng nhập vì phân phối điểm hai nhóm khác hẳn nhau.

    `success`/`failure`: độ lệch ≥ 0, không làm mô hình nhạy hơn bản đo trên RBA.
    `quantile`: 1 − FPR mục tiêu của `alert`. `rba_median_success`: trung vị tham chiếu để ước lượng lại độ lệch.
    """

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
    """Hồ sơ chấm điểm: trọng số luật, ngưỡng hành động, đường hiệu chỉnh ML (None thì chỉ gộp luật và danh tiếng)."""

    weights: RuleWeights
    bands: ActionBands
    ml_calibration: MonotonicCalibrator | None = None
    ml_domain_shift: MlDomainShift | None = None  # None = dùng thẳng điểm thô (miền RBA)

    def ml_probability(self, raw: float, success: bool) -> float | None:
        """Điểm thô `hybrid_cp2` -> xác suất: trừ độ lệch miền rồi qua đường hiệu chỉnh RBA."""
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
