"""GET /login-events/map — dữ liệu cho bản đồ giám sát đăng nhập trên dashboard.

Hai lớp dữ liệu, đều đọc từ DB, không tính lại điểm hay chạy lại luật:

- `points`: các lần thử (thành công lẫn thất bại) có toạ độ GeoIP HỢP LỆ đã lưu lúc đăng nhập. Bỏ qua lần thử không có
  toạ độ, toạ độ ngoài phạm vi hoặc (0, 0), và IP không phải địa chỉ công cộng (localhost, private, link-local, dải tài
  liệu...) — các lần thử đó vẫn nằm trong bảng log, chỉ không có điểm trên bản đồ (đếm trong `without_location`).
- `travels`: đường di chuyển bất khả thi. Lấy từ bằng chứng luật `impossible_travel` đã lưu trong cảnh báo
  (`explanation.evidence.impossible_travel`), rồi tìm lại HAI lần thử thật trong `login_events`: lần thử khớp toạ độ đích,
  và lần thử ngay trước nó của cùng tài khoản (đúng định nghĩa "lần thử gần nhất" mà luật đã dùng). Chỉ trả đường khi toạ
  độ của cả hai lần thử khớp bằng chứng — không đủ dữ liệu thì không vẽ.

Mức rủi ro dùng ngưỡng hành động của hồ sơ hybrid đang chạy (`action_bands`), không đặt ngưỡng riêng.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import String, cast, or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_admin
from app.detection import hybrid_runtime
from app.models import Alert, LoginEvent
from app.schemas import ActionBandsOut, LoginMapOut, MapPointOut, MapTravelEndOut, MapTravelOut
from app.utils.time import ensure_utc

router = APIRouter()

DEFAULT_LIMIT = 500
MAX_LIMIT = 2000
MAX_TRAVELS = 50
_COORD_TOLERANCE = 1e-6  # toạ độ trong bằng chứng là đúng giá trị float đã lưu ở login_events


def is_public_ip(ip: str | None) -> bool:
    """Chỉ địa chỉ công cộng mới có vị trí địa lý có nghĩa (GeoIP vốn trả None cho IP nội bộ; kiểm tra lại ở đây để dữ
    liệu cũ/nhập tay có toạ độ cho IP nội bộ cũng không thành điểm sai)."""
    try:
        return ipaddress.ip_address((ip or "").strip()).is_global
    except ValueError:
        return False


def has_valid_coordinates(lat: float | None, lon: float | None) -> bool:
    if lat is None or lon is None:
        return False
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        return False
    return not (lat == 0.0 and lon == 0.0)  # (0, 0) là giá trị rỗng thường gặp, không phải vị trí thật


def risk_level(score: int | None, bands) -> str | None:
    """normal < alert_at <= suspicious < step_up_at <= danger. Ngưỡng `step_up_at` là mốc hệ thống bắt đầu chặn/xác thực
    thêm, nên được coi là "nguy hiểm"."""
    if score is None:
        return None
    if score >= bands.step_up_at:
        return "danger"
    if score >= bands.alert_at:
        return "suspicious"
    return "normal"


def _same(a: float | None, b: float | None) -> bool:
    return a is not None and b is not None and abs(a - b) <= _COORD_TOLERANCE


def _apply_common_filters(query, *, since, success, search, is_synthetic):
    if since is not None:
        query = query.filter(LoginEvent.created_at >= since)
    if success is not None:
        query = query.filter(LoginEvent.success.is_(success))
    if is_synthetic is not None:
        query = query.filter(LoginEvent.is_synthetic.is_(is_synthetic))
    if search:
        pattern = f"%{search}%"
        query = query.filter(or_(LoginEvent.attempted_username.ilike(pattern), LoginEvent.ip_address.ilike(pattern)))
    return query


def _score_filter(query, level: str | None, bands):
    score = LoginEvent.hybrid_risk_score
    if level == "normal":
        return query.filter(score < bands.alert_at)
    if level == "suspicious":
        return query.filter(score >= bands.alert_at, score < bands.step_up_at)
    if level == "danger":
        return query.filter(score >= bands.step_up_at)
    return query


def _incident_index(db: Session, events: list[LoginEvent]) -> list[tuple[Alert, datetime, str]]:
    """Các sự cố có thể chứa các lần thử đã chọn: (cảnh báo, thời điểm lần thử đầu, IP lần thử đầu)."""
    flagged = [e for e in events if e.hybrid_action not in (None, "allow")]
    if not flagged:
        return []
    earliest = min(ensure_utc(e.created_at) for e in flagged)
    latest = max(ensure_utc(e.created_at) for e in flagged)
    rows = (
        db.query(Alert, LoginEvent.created_at, LoginEvent.ip_address)
        .join(LoginEvent, Alert.login_event_id == LoginEvent.id)
        .filter(LoginEvent.created_at <= latest, or_(Alert.last_seen_at.is_(None), Alert.last_seen_at >= earliest))
        .all()
    )
    return [(alert, ensure_utc(first_at), first_ip) for alert, first_at, first_ip in rows]


def _incident_of(event: LoginEvent, incidents) -> Alert | None:
    """Sự cố chứa lần thử: cùng tài khoản (hoặc cùng IP khi tên đăng nhập không tồn tại), thời điểm nằm giữa lần thử đầu
    và lần gần nhất của sự cố — cùng cách gộp của `pipeline._open_incident`."""
    if event.hybrid_action in (None, "allow"):
        return None
    at = ensure_utc(event.created_at)
    for alert, first_at, first_ip in incidents:
        if event.user_id is not None:
            if alert.user_id != event.user_id:
                continue
        elif alert.user_id is not None or first_ip != event.ip_address:
            continue
        last = ensure_utc(alert.last_seen_at) if alert.last_seen_at else first_at
        if first_at <= at <= last:
            return alert
    return None


def _behaviors(alert: Alert | None) -> list[str]:
    if alert is None:
        return []
    contributions = (alert.explanation or {}).get("contributions") or []
    return [c.get("label") or c.get("source") for c in contributions if c.get("label") or c.get("source")]


def _end(event: LoginEvent) -> MapTravelEndOut:
    return MapTravelEndOut(
        login_event_id=event.id, ip_address=event.ip_address, country=event.country, city=event.city,
        latitude=event.latitude, longitude=event.longitude, created_at=event.created_at, success=event.success,
        risk_score=event.hybrid_risk_score, action=event.hybrid_action,
    )


def _resolve_travel(db: Session, alert: Alert, first_at: datetime, evidence: dict) -> tuple[LoginEvent, LoginEvent] | None:
    """Tìm lại hai lần thử của một đường bay; None nếu không khớp được chính xác."""
    if alert.user_id is None:
        return None  # luật chỉ chạy cho tài khoản tồn tại (cần lịch sử)
    lat, lon = evidence.get("latitude"), evidence.get("longitude")
    prev_lat, prev_lon = evidence.get("previous_latitude"), evidence.get("previous_longitude")
    if not (has_valid_coordinates(lat, lon) and has_valid_coordinates(prev_lat, prev_lon)):
        return None
    last = alert.last_seen_at or first_at
    candidates = (
        db.query(LoginEvent)
        .filter(
            LoginEvent.user_id == alert.user_id, LoginEvent.created_at >= first_at, LoginEvent.created_at <= last,
            LoginEvent.latitude.isnot(None), LoginEvent.longitude.isnot(None),
        )
        .order_by(LoginEvent.created_at.desc(), LoginEvent.id.desc())
        .limit(20)
        .all()
    )
    for current in candidates:
        if not (_same(current.latitude, lat) and _same(current.longitude, lon)):
            continue
        previous = (
            db.query(LoginEvent)
            .filter(LoginEvent.user_id == alert.user_id, LoginEvent.created_at < current.created_at)
            .order_by(LoginEvent.created_at.desc(), LoginEvent.id.desc())
            .first()
        )
        if previous is not None and _same(previous.latitude, prev_lat) and _same(previous.longitude, prev_lon):
            return previous, current
    return None


def _travels(db: Session, *, since, success, search, is_synthetic, level, bands) -> list[MapTravelOut]:
    query = (
        db.query(Alert, LoginEvent.created_at, LoginEvent.attempted_username)
        .join(LoginEvent, Alert.login_event_id == LoginEvent.id)
        .filter(cast(Alert.explanation, String).like('%"impossible_travel"%'), Alert.user_id.isnot(None))
    )
    if since is not None:
        query = query.filter(or_(Alert.last_seen_at >= since, LoginEvent.created_at >= since))
    rows = query.order_by(Alert.last_seen_at.desc().nullslast(), Alert.id.desc()).limit(MAX_TRAVELS * 2).all()

    needle = (search or "").lower()
    travels: list[MapTravelOut] = []
    for alert, first_at, username in rows:
        evidence = ((alert.explanation or {}).get("evidence") or {}).get("impossible_travel")
        if not isinstance(evidence, dict):
            continue
        pair = _resolve_travel(db, alert, ensure_utc(first_at), evidence)
        if pair is None:
            continue
        previous, current = pair
        if not (is_public_ip(previous.ip_address) and is_public_ip(current.ip_address)):
            continue
        # Bộ lọc của bản đồ áp lên lần thử phát hiện (đầu đến) của đường bay; tìm kiếm khớp username hoặc IP một trong hai đầu.
        if since is not None and ensure_utc(current.created_at) < since:
            continue
        if success is not None and current.success is not success:
            continue
        if is_synthetic is not None and current.is_synthetic is not is_synthetic:
            continue
        if level is not None and risk_level(current.hybrid_risk_score, bands) != level:
            continue
        if needle and not any(needle in (v or "").lower() for v in (current.attempted_username, previous.ip_address, current.ip_address)):
            continue
        travels.append(
            MapTravelOut(
                alert_id=alert.id, user_id=alert.user_id, username=current.attempted_username or username,
                origin=_end(previous), destination=_end(current),
                distance_km=evidence.get("distance_km"), elapsed_minutes=evidence.get("elapsed_minutes"), speed_kmh=evidence.get("speed_kmh"),
                risk_score=current.hybrid_risk_score, risk_level=risk_level(current.hybrid_risk_score, bands), incident_risk_score=alert.risk_score, detected_at=current.created_at,
                is_synthetic=current.is_synthetic,
            )
        )
        if len(travels) >= MAX_TRAVELS:
            break
    return travels


@router.get("/login-events/map", response_model=LoginMapOut)
def login_map(
    hours: int = Query(24, ge=0, le=24 * 365, description="Chỉ lấy lần thử trong N giờ gần nhất; 0 = không giới hạn thời gian (vẫn giới hạn số lượng `limit`)"),
    success: bool | None = Query(None, description="Lọc theo kết quả đăng nhập"),
    risk_level_filter: str | None = Query(None, alias="risk_level", pattern="^(normal|suspicious|danger)$", description="Lọc theo mức rủi ro (ngưỡng action_bands)"),
    search: str | None = Query(None, max_length=64, description="Tìm gần đúng theo username hoặc IP"),
    is_synthetic: bool | None = Query(None, description="True = chỉ dữ liệu giả lập, False = chỉ dữ liệu thật"),
    limit: int = Query(DEFAULT_LIMIT, ge=1, le=MAX_LIMIT, description="Số lần thử tối đa (mới nhất trước)"),
    db: Session = Depends(get_db),
    _admin: dict = Depends(require_admin),
):
    bands = hybrid_runtime.get_engine().profile.bands
    since = datetime.now(timezone.utc) - timedelta(hours=hours) if hours else None
    search = (search or "").strip() or None
    filters = {"since": since, "success": success, "search": search, "is_synthetic": is_synthetic}

    base = _score_filter(_apply_common_filters(db.query(LoginEvent), **filters), risk_level_filter, bands)
    without_location = base.filter(or_(LoginEvent.latitude.is_(None), LoginEvent.longitude.is_(None))).count()
    located = base.filter(LoginEvent.latitude.isnot(None), LoginEvent.longitude.isnot(None))
    total_located = located.count()
    # Lấy dư một chút vì một số dòng có thể bị loại ở bước kiểm tra IP/toạ độ trong Python.
    rows = located.order_by(LoginEvent.created_at.desc(), LoginEvent.id.desc()).limit(limit + 50).all()

    events: list[LoginEvent] = []
    for event in rows:
        if has_valid_coordinates(event.latitude, event.longitude) and is_public_ip(event.ip_address):
            events.append(event)
        else:
            without_location += 1
        if len(events) >= limit:
            break

    incidents = _incident_index(db, events)
    points = []
    for event in events:
        alert = _incident_of(event, incidents)
        points.append(
            MapPointOut(
                id=event.id, user_id=event.user_id, username=event.attempted_username, ip_address=event.ip_address,
                country=event.country, city=event.city, latitude=event.latitude, longitude=event.longitude,
                created_at=event.created_at, success=event.success, risk_score=event.hybrid_risk_score,
                risk_level=risk_level(event.hybrid_risk_score, bands), action=event.hybrid_action, asn=event.asn,
                is_synthetic=event.is_synthetic, alert_id=alert.id if alert else None, behaviors=_behaviors(alert),
            )
        )

    return LoginMapOut(
        points=points,
        travels=_travels(db, level=risk_level_filter, bands=bands, **filters),
        truncated=total_located > len(points) and len(points) >= limit,
        limit=limit,
        without_location=without_location,
        action_bands=ActionBandsOut(alert_at=bands.alert_at, step_up_at=bands.step_up_at, lock_at=bands.lock_at),
        generated_at=datetime.now(timezone.utc),
    )
