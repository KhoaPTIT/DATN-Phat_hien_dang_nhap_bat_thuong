"""Giới hạn số lần đăng nhập sai ở `POST /admin/login` theo IP và theo tài khoản, đọc từ `audit_log`.

Giới hạn theo tài khoản đếm riêng IP quen và IP lạ để kẻ tấn công không khoá được quản trị viên ở máy quen.
Lần thử được ghi trước (tạm coi là sai) rồi mới đếm, nên request song song không vượt được giới hạn.
Không dùng `blocklist` của phần phát hiện vì script tấn công demo chạy cùng máy với quản trị viên.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from app.models import Admin, AuditLog
from app.utils.time import ensure_utc

WINDOW = timedelta(minutes=15)
MAX_FAILURES_PER_IP = 10
MAX_FAILURES_PER_ACCOUNT = 5
FAMILIAR_LOOKBACK = timedelta(days=90)
USER_AGENT_MAX = 256

SUCCESS, FAILURE, REJECTED = "admin_login_success", "admin_login_failed", "admin_login_rejected"
ACTIONS = (SUCCESS, FAILURE, REJECTED)


@dataclass(frozen=True)
class Refusal:
    scope: str  # "ip" | "account"
    retry_after_s: int


@dataclass(frozen=True)
class Attempt:
    row_id: int
    familiar: bool
    refusal: Refusal | None


@dataclass(frozen=True)
class _Row:
    id: int
    at: datetime
    action: str
    username: str
    ip: str
    familiar: bool


def _rows(db: Session, since: datetime, actions: tuple[str, ...]) -> list[_Row]:
    rows = db.query(AuditLog.id, AuditLog.created_at, AuditLog.action, AuditLog.detail).filter(AuditLog.action.in_(actions), AuditLog.created_at >= since)
    out = []
    for row_id, created_at, action, detail in rows:
        detail = detail or {}
        out.append(_Row(row_id, ensure_utc(created_at), action, str(detail.get("username", "")), str(detail.get("ip", "")), bool(detail.get("familiar"))))
    return out


def is_familiar(db: Session, *, username: str, ip: str, now: datetime) -> bool:
    """IP đã từng đăng nhập quản trị thành công bằng tên này trong `FAMILIAR_LOOKBACK`."""
    return any(r.username == username and r.ip == ip for r in _rows(db, now - FAMILIAR_LOOKBACK, (SUCCESS,)))


def _failures_since_last_success(rows: list[_Row]) -> list[_Row]:
    last = max((r.at for r in rows if r.action == SUCCESS), default=None)
    return [r for r in rows if r.action == FAILURE and (last is None or r.at > last)]


def _refusal(rows: list[_Row], own_id: int, limit: int, scope: str, now: datetime) -> Refusal | None:
    """`rows` gồm cả lần thử hiện tại (tạm coi là sai); vượt giới hạn khi số lần sai trước đó đã đủ `limit`."""
    earlier = sorted(r.at for r in _failures_since_last_success(rows) if r.id != own_id)
    if len(earlier) < limit:
        return None
    unlock_at = earlier[len(earlier) - limit] + WINDOW  # lúc lần sai cũ nhất trong `limit` lần gần nhất ra khỏi cửa sổ
    return Refusal(scope, max(1, math.ceil((unlock_at - now).total_seconds())))


def begin(db: Session, *, username: str, ip: str, user_agent: str | None, now: datetime) -> Attempt:
    """Ghi lần thử (tạm là sai) rồi kiểm giới hạn; bị từ chối thì đổi dòng đó thành `admin_login_rejected`."""
    familiar = is_familiar(db, username=username, ip=ip, now=now)
    detail = {"username": username, "ip": ip, "user_agent": (user_agent or "")[:USER_AGENT_MAX], "familiar": familiar}
    row = AuditLog(actor="system", action=FAILURE, target_type="admin", target_id=None, detail=detail, created_at=now)
    db.add(row)
    db.commit()

    recent = _rows(db, now - WINDOW, (SUCCESS, FAILURE))
    refusal = _refusal([r for r in recent if r.ip == ip], row.id, MAX_FAILURES_PER_IP, "ip", now) or _refusal(
        [r for r in recent if r.username == username and r.familiar == familiar], row.id, MAX_FAILURES_PER_ACCOUNT, "account", now
    )
    if refusal is not None:
        row.action, row.detail = REJECTED, {**detail, "scope": refusal.scope}
        db.commit()
    return Attempt(row_id=row.id, familiar=familiar, refusal=refusal)


def succeed(db: Session, attempt: Attempt, admin: Admin) -> None:
    row = db.get(AuditLog, attempt.row_id)
    row.action, row.actor, row.target_id = SUCCESS, admin.username, admin.id
    db.commit()


def recent_attempts(db: Session, limit: int) -> list[AuditLog]:
    return db.query(AuditLog).filter(AuditLog.action.in_(ACTIONS)).order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(limit).all()
