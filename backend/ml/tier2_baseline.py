"""Phương pháp đối chứng tầng 2 (luật cộng điểm tay), chỉ dùng để tái lập phép so sánh với ML ở `ml/evaluate.py`.

Công thức này không còn chạy trên luồng đăng nhập.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.detection.baseline import is_in_learning_mode

UNUSUAL_HOUR_WEIGHT = 20
UNKNOWN_LOCATION_WEIGHT = 30
CONSECUTIVE_FAIL_WEIGHT = 40
SUCCESS_AFTER_FAIL_STREAK_WEIGHT = 50

LOW_RISK_MAX = 40  # < 40: bình thường
MEDIUM_RISK_MAX = 70  # 40-70: trung bình, > 70: cao

# Giả định, xem docs/api-contract.md 
UNUSUAL_HOUR_STDDEV_MULTIPLIER = 2.5
MIN_STDDEV_HOURS = 0.5  # tránh stddev quá nhỏ làm mọi lệch nhỏ đều thành bất thường


@dataclass
class RiskFactors:
    unusual_hour: bool = False
    unknown_location: bool = False
    consecutive_fail: bool = False
    success_after_fail_streak: bool = False

    def total_score(self) -> int:
        score = 0
        if self.unusual_hour:
            score += UNUSUAL_HOUR_WEIGHT
        if self.unknown_location:
            score += UNKNOWN_LOCATION_WEIGHT
        if self.consecutive_fail:
            score += CONSECUTIVE_FAIL_WEIGHT
        if self.success_after_fail_streak:
            score += SUCCESS_AFTER_FAIL_STREAK_WEIGHT
        return min(score, 100)


def is_unusual_hour(baseline, login_hour: float) -> bool:
    """False khi đang ở chế độ học hoặc thiếu baseline."""
    if baseline is None or is_in_learning_mode(baseline) or baseline.avg_login_hour is None:
        return False

    stddev = max(baseline.stddev_login_hour or 0.0, MIN_STDDEV_HOURS)
    # Khoảng cách trên vòng 24h (23h và 1h cách nhau 2h).
    diff = abs(login_hour - baseline.avg_login_hour)
    diff = min(diff, 24 - diff)
    return diff > UNUSUAL_HOUR_STDDEV_MULTIPLIER * stddev


def compute_risk_score(
    *,
    baseline,
    login_hour: float,
    is_new_location: bool,
    consecutive_fail: bool,
    success_after_fail_streak: bool,
) -> tuple[int, RiskFactors]:
    in_learning_mode = baseline is None or is_in_learning_mode(baseline)

    factors = RiskFactors(
        unusual_hour=is_unusual_hour(baseline, login_hour),
        # Chế độ học: chưa biết vị trí quen thuộc nên không tính lạ.
        unknown_location=is_new_location and not in_learning_mode,
        consecutive_fail=consecutive_fail,
        success_after_fail_streak=success_after_fail_streak,
    )
    return factors.total_score(), factors
