"""Tính `threshold_delta` của tài khoản từ phản hồi báo nhầm và áp vào `ActionBands`.

Chỉ nới lỏng: mỗi phản hồi báo nhầm ròng cộng `LEARNING_RATE` điểm, tối đa `MAX_DELTA`.
"""

from __future__ import annotations

from dataclasses import replace

from app.detection.hybrid.calibration import ActionBands

MIN_FEEDBACK_FOR_PERSONAL_THRESHOLD = 3  # mẫu quá nhỏ, dùng ngưỡng nhóm
LEARNING_RATE = 4.0  # điểm nới cho mỗi phản hồi báo nhầm ròng
MAX_DELTA = 20.0  # trần nới lỏng so với ngưỡng đã hiệu chỉnh


def compute_delta(feedback_count: int, false_positive_count: int) -> float:
    """`0.0` nếu chưa đủ mẫu hoặc phản hồi "đúng" không ít hơn "báo nhầm"."""
    if feedback_count < MIN_FEEDBACK_FOR_PERSONAL_THRESHOLD:
        return 0.0
    true_positive_count = feedback_count - false_positive_count
    net_false_positives = false_positive_count - true_positive_count
    if net_false_positives <= 0:
        return 0.0
    return min(LEARNING_RATE * net_false_positives, MAX_DELTA)


def apply_delta(bands: ActionBands, delta: float) -> ActionBands:
    """Dịch cả ba mốc cùng một lượng để giữ thứ tự `alert_at < step_up_at < lock_at`.

    `delta` được kẹp ở `100 - lock_at` trước khi dịch; kẹp từng mốc có thể làm hai mốc trùng nhau ở 100.
    """
    if delta <= 0:
        return bands
    safe_delta = round(min(delta, MAX_DELTA, 100 - bands.lock_at))
    if safe_delta <= 0:
        return bands  # lock_at đã ở/gần 100, không còn chỗ để nới lỏng thêm mà vẫn hợp lệ
    return replace(bands, alert_at=bands.alert_at + safe_delta, step_up_at=bands.step_up_at + safe_delta, lock_at=bands.lock_at + safe_delta)
