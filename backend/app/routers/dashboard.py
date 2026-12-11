"""Số liệu tổng quan, biểu đồ điểm rủi ro và bản đồ cho dashboard trong một lần gọi."""

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_admin
from app.detection import hybrid_runtime
from app.models import AuditLog, BlocklistEntry, LoginEvent
from app.schemas import ActionBandsOut, DashboardActiveBlocks, DashboardOverview, DashboardPoint, DashboardTotals

router = APIRouter()

# Giới hạn số chấm để trình duyệt không chậm khi cửa sổ 7 ngày có hàng nghìn lần thử.
MAX_POINTS = 500
ACTIONS = ("allow", "alert", "step_up", "lock")


@router.get("/dashboard/overview", response_model=DashboardOverview)
def dashboard_overview(
    minutes: int = Query(60, ge=5, le=10080, description="Độ dài cửa sổ tính đến hiện tại (5 phút – 7 ngày)"),
    db: Session = Depends(get_db),
    _admin: dict = Depends(require_admin),
):
    now = datetime.now(timezone.utc)
    since = now - timedelta(minutes=minutes)
    in_window = LoginEvent.created_at >= since

    # Lịch sử giả lập (is_synthetic) không qua bộ chấm điểm nên đếm riêng.
    real = LoginEvent.is_synthetic.is_(False)
    by_action = dict(
        db.query(LoginEvent.hybrid_action, func.count(LoginEvent.id))
        .filter(in_window, real)
        .group_by(LoginEvent.hybrid_action)
        .all()
    )
    attempts = sum(by_action.values())
    failed = db.query(func.count(LoginEvent.id)).filter(in_window, real, LoginEvent.success.is_(False)).scalar() or 0
    synthetic = db.query(func.count(LoginEvent.id)).filter(in_window, LoginEvent.is_synthetic.is_(True)).scalar() or 0
    # Lần thử bị từ chối vì đang khoá (423) chỉ có trong audit_log.
    rejected = (
        db.query(func.count(AuditLog.id))
        .filter(AuditLog.action == "reject_blocked_login", AuditLog.created_at >= since)
        .scalar()
        or 0
    )
    totals = DashboardTotals(
        attempts=attempts,
        failed=failed,
        unscored=by_action.get(None, 0),
        synthetic_history=synthetic,
        rejected_while_blocked=rejected,
        **{action: by_action.get(action, 0) for action in ACTIONS},
    )

    active = (
        db.query(BlocklistEntry.kind, func.count(BlocklistEntry.id))
        .filter((BlocklistEntry.expires_at.is_(None)) | (BlocklistEntry.expires_at > now))
        .group_by(BlocklistEntry.kind)
        .all()
    )
    active_by_kind = dict(active)
    active_blocks = DashboardActiveBlocks(
        total=sum(active_by_kind.values()),
        ip=active_by_kind.get("ip", 0),
        username=active_by_kind.get("username", 0),
        other=sum(n for kind, n in active_by_kind.items() if kind not in ("ip", "username")),
    )

    recent = db.query(LoginEvent).filter(in_window).order_by(LoginEvent.created_at.desc()).limit(MAX_POINTS).all()
    points = [
        DashboardPoint(
            id=e.id, created_at=e.created_at, user_id=e.user_id, username=e.attempted_username, ip_address=e.ip_address, success=e.success,
            score=e.hybrid_risk_score, action=e.hybrid_action, city=e.city, country=e.country,
            latitude=e.latitude, longitude=e.longitude,
        )
        for e in reversed(recent)
    ]

    bands = hybrid_runtime.get_engine().profile.bands
    return DashboardOverview(
        window_minutes=minutes, since=since, now=now, totals=totals, active_blocks=active_blocks,
        points=points, points_truncated=attempts + synthetic > len(points),
        action_bands=ActionBandsOut(alert_at=bands.alert_at, step_up_at=bands.step_up_at, lock_at=bands.lock_at),
    )
