"""Chuẩn hoá múi giờ cho datetime đọc lại từ DB.

SQLite không giữ tzinfo nên datetime naive được hiểu là UTC (hệ thống luôn ghi UTC).
"""

from __future__ import annotations

from datetime import datetime, timezone


def ensure_utc(moment: datetime) -> datetime:
    """Datetime không có tzinfo thì coi là UTC."""
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)
