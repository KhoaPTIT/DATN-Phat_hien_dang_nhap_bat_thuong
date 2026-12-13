"""Nới ngưỡng hành động của tài khoản theo phản hồi báo nhầm, không bao giờ thắt chặt."""

from __future__ import annotations

from dataclasses import replace

from app.detection.hybrid.calibration import ActionBands

MIN_FEEDBACK_FOR_PERSONAL_THRESHOLD = 3
LEARNING_RATE = 4.0
MAX_DELTA = 20.0


def compute_delta(feedback_count: int, false_positive_count: int) -> float:
    if feedback_count < MIN_FEEDBACK_FOR_PERSONAL_THRESHOLD:
        return 0.0
    true_positive_count = feedback_count - false_positive_count
    net_false_positives = false_positive_count - true_positive_count
    if net_false_positives <= 0:
        return 0.0
    return min(LEARNING_RATE * net_false_positives, MAX_DELTA)


def apply_delta(bands: ActionBands, delta: float) -> ActionBands:
    """Dịch cả ba mốc cùng một lượng để giữ thứ tự alert_at < step_up_at < lock_at."""
    if delta <= 0:
        return bands
    safe_delta = round(min(delta, MAX_DELTA, 100 - bands.lock_at))
    if safe_delta <= 0:
        return bands
    return replace(bands, alert_at=bands.alert_at + safe_delta, step_up_at=bands.step_up_at + safe_delta, lock_at=bands.lock_at + safe_delta)
