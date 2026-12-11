"""Mô hình địa lý-thời gian (Isolation Forest), nguồn bằng chứng `ml_geo` của hybrid risk engine.

Mô hình huấn luyện trên dữ liệu tự sinh nên xác suất `ml_geo` bị chặn dưới ngưỡng `step_up`:
một mình mô hình này chỉ đủ để cảnh báo. Chưa có model thì module không khả dụng, không raise.
"""

from __future__ import annotations

import json
import logging
import os

import numpy as np

from ml.features import FEATURE_NAMES

logger = logging.getLogger("ml_model")

# Tên tiếng Việt của đặc trưng cho explain(); bỏ hour_sin/hour_cos vì không có nghĩa khi đọc riêng.
_FEATURE_PHRASES_VI = {
    "day_of_week": ("ngày trong tuần ít gặp", "ngày trong tuần ít gặp"),
    "hour_deviation_from_avg": ("lệch giờ quen", "đúng giờ quen"),
    "is_new_location": ("vị trí mới", "vị trí quen"),
    "is_new_device": ("thiết bị mới", "thiết bị quen"),
    "minutes_since_last_login": ("lâu không đăng nhập", "vừa đăng nhập gần đây"),
    "logins_last_24h": ("đăng nhập nhiều trong 24 giờ", "ít đăng nhập trong 24 giờ"),
    "distance_km_from_home": ("khoảng cách xa nơi quen", "gần nơi quen"),
}

_ARTIFACTS_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "ml", "artifacts")

_scaler = None
_iso_forest = None
_fast_forest = None  # bộ chấm nhanh trùng kết quả sklearn; None thì dùng _iso_forest
_meta: dict | None = None
_load_attempted = False


def _load() -> None:
    global _scaler, _iso_forest, _fast_forest, _meta, _load_attempted
    if _load_attempted:
        return
    _load_attempted = True

    try:
        import joblib  # import trễ để không cần joblib khi chưa dùng ML

        from ml.fast_iforest import build_verified

        _scaler = joblib.load(os.path.join(_ARTIFACTS_DIR, "scaler.joblib"))
        _iso_forest = joblib.load(os.path.join(_ARTIFACTS_DIR, "isolation_forest.joblib"))
        _fast_forest = build_verified(_iso_forest)
        with open(os.path.join(_ARTIFACTS_DIR, "meta.json"), encoding="utf-8") as f:
            _meta = json.load(f)
        logger.info("Đã tải model ML tầng 3 (Isolation Forest) từ %s", _ARTIFACTS_DIR)
    except FileNotFoundError:
        logger.warning("Chưa có model ML tầng 3 (chạy `python -m ml.train` trước) — tầng 3 tạm tắt.")
        _scaler = None
        _iso_forest = None
        _fast_forest = None
        _meta = None
    except Exception:  # noqa: BLE001 - model lỗi/hỏng cũng không được chặn luồng đăng nhập
        logger.exception("Lỗi khi tải model ML tầng 3 — tầng 3 tạm tắt.")
        _scaler = None
        _iso_forest = None
        _fast_forest = None
        _meta = None


def is_available() -> bool:
    _load()
    return _iso_forest is not None and _scaler is not None


def predict(features: dict) -> dict | None:
    """Trả {"is_anomaly", "anomaly_score", "margin"} hoặc None nếu model chưa sẵn sàng.

    `margin` = điểm bất thường trừ ngưỡng quyết định (> 0 khi `is_anomaly`).
    """
    _load()
    if _iso_forest is None or _scaler is None:
        return None

    try:
        vector = np.array([[features[name] for name in FEATURE_NAMES]])
        scaled = _scaler.transform(vector)
        # sklearn coi là bất thường khi score_samples - offset_ < 0.
        forest = _fast_forest or _iso_forest
        score = float(forest.score_samples(scaled)[0])
        margin = _iso_forest.offset_ - score
        return {"is_anomaly": bool(margin > 0), "anomaly_score": -score, "margin": float(margin)}
    except Exception:  # noqa: BLE001
        logger.exception("Lỗi khi suy luận ML tầng 3 cho 1 lần đăng nhập — bỏ qua, không chặn luồng.")
        return None


DEFAULT_COLD_START_MIN_SUCCESSES = 5  # khi meta.json chưa ghi giá trị đo được, xem ml/train.py


def geo_slope() -> float | None:
    """Độ dốc của đường xác suất `ml_geo`; None nếu chưa có mô hình hoặc hiệu chỉnh, khi đó không dùng mô hình này."""
    _load()
    if _iso_forest is None or _meta is None:
        return None
    calibration = _meta.get("geo_calibration")
    return None if calibration is None else float(calibration["slope"])


def cold_start_min_successes() -> int:
    """Số lần thành công tối thiểu trước khi tầng 3 chấm một tài khoản (cổng cold-start)."""
    _load()
    return int((_meta or {}).get("cold_start_min_successes", DEFAULT_COLD_START_MIN_SUCCESSES))


def explain(features: dict, top_n: int = 3) -> str:
    """Các đặc trưng lệch nhiều nhất so với mean/std của tập train, dùng làm nhãn `ml_geo`."""
    _load()
    if _meta is None or "feature_mean" not in _meta:
        return ""

    try:
        means = _meta["feature_mean"]
        stds = _meta["feature_std"]
        deviations = []
        for i, name in enumerate(FEATURE_NAMES):
            if name not in _FEATURE_PHRASES_VI:
                continue
            std = stds[i] if stds[i] > 1e-6 else 1.0
            z = (features[name] - means[i]) / std
            deviations.append((abs(z), z, name))

        deviations.sort(key=lambda item: item[0], reverse=True)
        top = deviations[:top_n]

        parts = []
        for _abs_z, z, name in top:
            if abs(z) < 0.5:
                continue
            high, low = _FEATURE_PHRASES_VI[name]
            parts.append(high if z > 0 else low)

        if not parts:
            return "không có yếu tố nổi bật"
        return ", ".join(parts)
    except Exception:  # noqa: BLE001
        logger.exception("Lỗi khi giải thích kết quả ML — bỏ qua.")
        return ""
