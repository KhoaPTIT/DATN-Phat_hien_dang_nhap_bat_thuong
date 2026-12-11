"""Ghi lần thử bị từ chối vì đang khoá và lần nhập sai OTP vào bộ đếm cho luật `blocked_retry`, `otp_guessing`.

Lỗi ghi bộ đếm (Redis) chỉ ghi log, không chặn đăng nhập.
"""

from __future__ import annotations

import logging
from datetime import datetime

from sqlalchemy.orm import Session

from app.detection import rate_counter
from app.detection.engine import RedisStore
from app.detection.engine import indexes as K
from app.detection.engine.intel import BlockEntry
from app.detection.engine.types import LoginAttempt
from app.detection.rule_engine_runtime import refresh_blocklist
from app.models import AuditLog

logger = logging.getLogger("gate")


def blocking_entry(db: Session, *, username: str, ip: str, at: datetime) -> BlockEntry | None:
    """Mục khoá còn hiệu lực theo IP, dải hoặc tên đăng nhập. Chặn theo ASN do luật `blocklist_hit` xử lý."""
    return refresh_blocklist(db).match(LoginAttempt(ts=at.timestamp(), username=username, success=False, ip=ip))


def _record(action, what: str) -> None:
    try:
        action(RedisStore(rate_counter.redis_client))
    except Exception:  # noqa: BLE001 - xem docstring module
        logger.exception("không ghi được bộ đếm %s — luật tương ứng sẽ thiếu lần thử này", what)


def reject_blocked(db: Session, *, username: str, ip: str, entry: BlockEntry, at: datetime) -> None:
    """Ghi lần thử bị từ chối vì đang khoá vào audit và bộ đếm `blk:u`/`blk:ip`."""
    db.add(AuditLog(
        actor="system", action="reject_blocked_login", target_type="blocklist", target_id=None,
        detail={"username": username, "ip": ip, "blocklist_kind": entry.kind, "blocklist_value": entry.value},
    ))
    db.commit()
    _record(lambda store: K.record_blocked(store, username, ip, at.timestamp()), "blk")


def record_otp_failure(user_id: int, at: datetime) -> None:
    """Ghi một lần nhập sai OTP vào bộ đếm `otpf:u`."""
    _record(lambda store: K.record_otp_failure(store, str(user_id), at.timestamp()), "otpf")


def otp_failed(db: Session, *, challenge_id: int, user_id: int, attempts: int, reason: str, at: datetime) -> None:
    """Ghi audit và bộ đếm cho lần nhập sai OTP ở `POST /login/verify-otp`."""
    db.add(AuditLog(
        actor="system", action="verify_otp_failed", target_type="otp_challenge", target_id=challenge_id,
        detail={"user_id": user_id, "attempts": attempts, "reason": reason},
    ))
    db.commit()
    record_otp_failure(user_id, at)
