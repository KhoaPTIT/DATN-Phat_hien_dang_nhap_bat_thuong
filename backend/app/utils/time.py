from __future__ import annotations

from datetime import datetime, timezone


def ensure_utc(moment: datetime) -> datetime:
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)
