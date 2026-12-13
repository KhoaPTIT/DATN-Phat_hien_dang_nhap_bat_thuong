from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from app.detection.login_context import (
    GLOBAL_COUNTS_CACHE_TTL_SECONDS,
    GlobalCountsCache,
    build_history_summary,
    event_record_for,
    to_us,
)
from ml.rba.features import EventRecord, HistorySummary, features_from_summary

__all__ = [
    "GLOBAL_COUNTS_CACHE_TTL_SECONDS", "GlobalCountsCache", "build_features_and_summary", "build_history_summary",
    "compute_rba_features", "event_record_for", "to_us",
]

logger = logging.getLogger("rba_live_features")


def build_features_and_summary(
    db: Session, event: EventRecord, *, cache: GlobalCountsCache | None = None
) -> tuple[dict[str, float] | None, HistorySummary | None]:
    try:
        summary = build_history_summary(db, event, cache=cache)
        return features_from_summary(event, summary), summary
    except Exception:  # noqa: BLE001
        logger.exception("lỗi khi tính đặc trưng RBA cho user_id=%s ip=%s, bỏ qua thành phần ML", event.user_id, event.ip)
        return None, None


def compute_rba_features(db: Session, event: EventRecord, *, cache: GlobalCountsCache | None = None) -> dict[str, float] | None:
    features, _summary = build_features_and_summary(db, event, cache=cache)
    return features
