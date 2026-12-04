"""GET /users/{id}/profile: hồ sơ rủi ro của một tài khoản (lần đăng nhập gần đây, cảnh báo, thiết bị và quốc gia quen,
ngưỡng riêng). Giới hạn số dòng gần nhất thay vì phân trang; lịch sử đầy đủ xem ở `GET /login-events`, `GET /alerts`. Yêu cầu JWT admin.
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_admin
from app.detection import hybrid_runtime
from app.detection.adaptive_threshold import apply_delta
from app.models import Alert, KnownDevice, KnownLocation, LoginEvent, User, UserRiskProfile
from app.schemas import ActionBandsOut, UserProfileOut

router = APIRouter()

TIMELINE_LIMIT = 50
ALERTS_LIMIT = 20


@router.get("/users/{user_id}/profile", response_model=UserProfileOut)
def get_user_profile(user_id: int, db: Session = Depends(get_db), _admin: dict = Depends(require_admin)):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Không thấy tài khoản")

    timeline = db.query(LoginEvent).filter(LoginEvent.user_id == user_id).order_by(LoginEvent.created_at.desc()).limit(TIMELINE_LIMIT).all()
    alerts = db.query(Alert).filter(Alert.user_id == user_id).order_by(Alert.created_at.desc()).limit(ALERTS_LIMIT).all()
    known_devices = db.query(KnownDevice).filter(KnownDevice.user_id == user_id).order_by(KnownDevice.last_seen_at.desc()).all()
    known_locations = db.query(KnownLocation).filter(KnownLocation.user_id == user_id).order_by(KnownLocation.last_seen_at.desc()).all()
    risk_profile = db.get(UserRiskProfile, user_id)
    # Ngưỡng đang áp cho chính tài khoản này: ngưỡng nhóm cộng phần nới từ phản hồi "báo nhầm" (nếu có).
    bands = hybrid_runtime.get_engine().profile.bands
    if risk_profile is not None:
        bands = apply_delta(bands, risk_profile.threshold_delta)

    return UserProfileOut(
        id=user.id, username=user.username, created_at=user.created_at, importance=user.importance,
        timeline=timeline, alerts=alerts, known_devices=known_devices, known_locations=known_locations,
        risk_profile=risk_profile,
        action_bands=ActionBandsOut(alert_at=bands.alert_at, step_up_at=bands.step_up_at, lock_at=bands.lock_at),
    )
