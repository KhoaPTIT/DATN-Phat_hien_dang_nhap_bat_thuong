"""Đăng nhập, xác thực OTP và gửi lại OTP của web app mẫu.

Tài khoản hoặc IP đang bị khoá trả 423 trước khi kiểm mật khẩu. Mật khẩu sai trả 401 và pipeline chạy nền;
mật khẩu đúng thì chờ pipeline quyết định cho vào, yêu cầu OTP hay khoá. Gửi OTP thất bại không bao giờ cho vào thẳng.
"""

import asyncio
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.detection import gate
from app.detection.baseline import record_successful_login
from app.detection.pipeline import run_detection_pipeline
from app.detection.response_execution import (
    OTP_MAX_ATTEMPTS,
    OTP_MAX_SENDS_PER_WINDOW,
    OTP_RESEND_COOLDOWN,
    OTP_SEND_WINDOW,
    OTP_SESSION_TTL,
    OTP_TTL,
    challenge_token,
    challenge_token_matches,
    generate_otp_code,
    hash_otp_code,
    otp_code_matches,
)
from app.models import AuditLog, LoginEvent, OtpChallenge, ResponseAction, User
from app.otp_delivery import DeliveryResult, deliver_otp, delivery_deadline
from app.schemas import LoginRequest, LoginResponse, OtpResendRequest, OtpVerifyRequest
from app.security import check_password
from app.utils.network import resolve_client_ip
from app.utils.time import ensure_utc

router = APIRouter()
logger = logging.getLogger("auth")

_LOCKED_MESSAGE = "Tài khoản hoặc nguồn đăng nhập đang tạm khoá do hoạt động bất thường. Thử lại sau."
_OTP_INVALID_MESSAGE = "Mã xác thực không đúng hoặc đã hết hạn."
_OTP_SESSION_INVALID_MESSAGE = "Phiên xác thực không còn hiệu lực. Vui lòng đăng nhập lại."
_OTP_DELIVERY_FAILED_MESSAGE = "Không gửi được mã xác thực qua email. Vui lòng thử gửi lại mã sau ít phút."


def _locked_response() -> JSONResponse:
    return JSONResponse(status_code=status.HTTP_423_LOCKED, content={"success": False, "message": _LOCKED_MESSAGE, "locked": True})


def _sent_since(db: Session, user_id: int, since: datetime) -> list[datetime]:
    """Thời điểm phát các mã OTP của tài khoản từ `since`, tăng dần."""
    rows = db.query(OtpChallenge.created_at).filter(OtpChallenge.user_id == user_id, OtpChallenge.created_at >= since).all()
    return sorted(ensure_utc(row[0]) for row in rows)


def _send_window_wait(db: Session, user_id: int, now: datetime) -> int | None:
    """Số giây phải chờ nếu đã gửi đủ `OTP_MAX_SENDS_PER_WINDOW` mã trong `OTP_SEND_WINDOW`, ngược lại None."""
    sent = _sent_since(db, user_id, now - OTP_SEND_WINDOW)
    if len(sent) < OTP_MAX_SENDS_PER_WINDOW:
        return None
    return max(1, int((sent[-OTP_MAX_SENDS_PER_WINDOW] + OTP_SEND_WINDOW - now).total_seconds()) + 1)


def _resend_wait(db: Session, user_id: int, now: datetime) -> int | None:
    """Gửi lại phải cách lần trước `OTP_RESEND_COOLDOWN` và chưa vượt giới hạn theo cửa sổ."""
    recent = _sent_since(db, user_id, now - OTP_RESEND_COOLDOWN)
    if recent:
        return max(1, int((recent[-1] + OTP_RESEND_COOLDOWN - now).total_seconds()) + 1)
    return _send_window_wait(db, user_id, now)


def _rate_limited_message(wait_seconds: int) -> str:
    if wait_seconds <= 120:
        return f"Vui lòng chờ {wait_seconds} giây trước khi yêu cầu mã mới."
    return f"Đã gửi quá nhiều mã xác thực. Vui lòng thử lại sau {-(-wait_seconds // 60)} phút."


def _issue_challenge(db: Session, *, user_id: int, login_event_id: int, now: datetime) -> tuple[OtpChallenge, str]:
    """Phát mã mới và cho mã cũ hết hạn để mỗi tài khoản chỉ có một mã còn hiệu lực (tránh nhân số lượt đoán).

    Mã băm HMAC gắn với id challenge nên phải flush trước.
    """
    db.query(OtpChallenge).filter(
        OtpChallenge.user_id == user_id, OtpChallenge.verified_at.is_(None), OtpChallenge.expires_at > now,
    ).update({OtpChallenge.expires_at: now}, synchronize_session=False)
    code = generate_otp_code()
    challenge = OtpChallenge(login_event_id=login_event_id, user_id=user_id, code_hash="!", expires_at=now + OTP_TTL, created_at=now)
    db.add(challenge)
    db.flush()
    challenge.code_hash = hash_otp_code(code, challenge.id)
    return challenge, code


async def _deliver(db: Session, *, challenge: OtpChallenge, code: str, user: User) -> DeliveryResult:
    """Gửi mã ở threadpool với hạn chờ tổng để API không treo khi SMTP lỗi; audit không chứa mã."""
    try:
        result = await asyncio.wait_for(
            run_in_threadpool(deliver_otp, code=code, username=user.username, user_email=user.email, ttl=OTP_TTL, challenge_id=challenge.id),
            timeout=delivery_deadline(),
        )
    except asyncio.TimeoutError:
        logger.error("gửi OTP quá hạn chờ (challenge %s)", challenge.id)
        result = DeliveryResult(ok=False, channel="email", error="timeout")
    detail = {"otp_challenge_id": challenge.id, "channel": result.channel}
    if result.masked_destination:
        detail["to"] = result.masked_destination
    if not result.ok:
        detail["error"] = result.error
    db.add(AuditLog(actor="system", action="otp_sent" if result.ok else "otp_delivery_failed",
                    target_type="otp_challenge", target_id=challenge.id, detail=detail))
    db.commit()
    return result


def _challenge_response(*, challenge: OtpChallenge, code: str, delivery: DeliveryResult) -> LoginResponse:
    response = LoginResponse(
        success=False, message="", step_up_required=True, challenge_id=challenge.id,
        challenge_token=challenge_token(challenge.id, challenge.user_id),
        resend_after_seconds=int(OTP_RESEND_COOLDOWN.total_seconds()), otp_sent_to=delivery.masked_destination,
    )
    if not delivery.ok:
        response.message = _OTP_DELIVERY_FAILED_MESSAGE
        response.otp_delivery_failed = True
    elif delivery.channel == "mock" and not get_settings().is_production:
        response.message = f"Cần xác thực thêm. Mã demo: {code} (chế độ gửi mô phỏng, hệ thống thật gửi mã qua email)."
        response.demo_otp_code = code
    elif delivery.masked_destination:
        response.message = f"Mã xác thực đã được gửi đến email {delivery.masked_destination}."
    else:
        response.message = "Cần xác thực thêm, mã đã gửi tới kênh đã đăng ký."
    return response


@router.post("/login", response_model=LoginResponse)
async def login(payload: LoginRequest, request: Request, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    ip = resolve_client_ip(request)
    user_agent = request.headers.get("user-agent")
    now = datetime.now(timezone.utc)

    # Chặn trước khi kiểm mật khẩu: không tốn bcrypt và không lộ mật khẩu đúng hay sai.
    # Chặn theo ASN cần GeoIP nên để pipeline xử lý ở nhánh `hybrid_action == "lock"`.
    block_entry = gate.blocking_entry(db, username=payload.username, ip=ip, at=now)
    if block_entry is not None:
        # Không chấm lại, nhưng vẫn ghi audit và bộ đếm cho luật `blocked_retry`.
        gate.reject_blocked(db, username=payload.username, ip=ip, entry=block_entry, at=now)
        return _locked_response()

    user = db.query(User).filter(User.username == payload.username).first()
    # bcrypt chậm (~230 ms CPU) nên chạy ở threadpool; bcrypt nhả GIL khi băm.
    success = await run_in_threadpool(check_password, payload.password, user.password_hash if user else None)

    if not success:
        background_tasks.add_task(
            run_detection_pipeline, username=payload.username, user_id=user.id if user else None, success=False, ip=ip, user_agent=user_agent, timestamp=now,
        )
        # Cùng một thông báo cho sai mật khẩu và tài khoản không tồn tại.
        return JSONResponse(status_code=status.HTTP_401_UNAUTHORIZED, content={"success": False, "message": "Sai tên đăng nhập hoặc mật khẩu."})

    # Mật khẩu đúng: chờ kết quả chấm điểm để biết cần OTP hay bị khoá.
    result = await run_detection_pipeline(username=payload.username, user_id=user.id, success=True, ip=ip, user_agent=user_agent, timestamp=now)

    if result.hybrid_action == "lock":
        return _locked_response()

    # Chấm điểm lỗi: mặc định yêu cầu OTP thay vì cho vào thẳng.
    scoring_failed_step_up = result.scoring_failed and get_settings().scoring_failure_action == "step_up"
    if result.scoring_failed and not scoring_failed_step_up:
        logger.warning("khối chấm điểm lỗi, cho vào không chấm theo SCORING_FAILURE_ACTION=allow (login_event %s)", result.login_event_id)
        event = db.get(LoginEvent, result.login_event_id) if result.login_event_id is not None else None
        if event is not None:  # không học vào hồ sơ vì lần này không được chấm
            event.authenticated = True
            db.commit()

    if result.hybrid_action == "step_up" or scoring_failed_step_up:
        # Giới hạn số mã gửi để đăng nhập lại liên tục không gây dội email; mã đã gửi vẫn còn hiệu lực.
        wait = _send_window_wait(db, user.id, now)
        if wait is not None:
            logger.warning("từ chối gửi OTP cho user_id=%s: vượt %d mã / %s", user.id, OTP_MAX_SENDS_PER_WINDOW, OTP_SEND_WINDOW)
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content=LoginResponse(success=False, message=_rate_limited_message(wait), resend_after_seconds=wait).model_dump(),
            )
        challenge, code = _issue_challenge(db, user_id=user.id, login_event_id=result.login_event_id, now=now)

        pending = (
            db.query(ResponseAction)
            .filter(ResponseAction.login_event_id == result.login_event_id, ResponseAction.action == "step_up")
            .order_by(ResponseAction.id.desc())
            .first()
        )
        if pending is not None:
            pending.status, pending.executed_at = "executed", now
        db.add(AuditLog(actor="system", action="execute_step_up", target_type="login_event", target_id=result.login_event_id, detail={"otp_challenge_id": challenge.id}))
        db.commit()

        delivery = await _deliver(db, challenge=challenge, code=code, user=user)
        return _challenge_response(challenge=challenge, code=code, delivery=delivery)

    return LoginResponse(success=True, message="Đăng nhập thành công.")


@router.post("/login/verify-otp", response_model=LoginResponse)
def verify_otp(payload: OtpVerifyRequest, request: Request, db: Session = Depends(get_db)):
    challenge = db.get(OtpChallenge, payload.challenge_id)
    now = datetime.now(timezone.utc)
    invalid = LoginResponse(success=False, message=_OTP_INVALID_MESSAGE)

    # Mọi lý do thất bại dùng chung một thông báo.
    # Sai `challenge_token` không tính vào bộ đếm đoán OTP, nếu không ai cũng dò `challenge_id` để khoá tài khoản người khác.
    if challenge is None or not challenge_token_matches(payload.challenge_token, challenge.id, challenge.user_id):
        return invalid
    if challenge.verified_at is not None:
        return invalid

    # Mọi lần nhập sai vào mã chưa dùng đều ghi audit và bộ đếm `otp_guessing`, kể cả khi mã đã hết lượt hoặc hết hạn.
    if challenge.attempts >= OTP_MAX_ATTEMPTS or ensure_utc(challenge.expires_at) < now:
        reason = "exhausted" if challenge.attempts >= OTP_MAX_ATTEMPTS else "expired"
        gate.otp_failed(db, challenge_id=challenge.id, user_id=challenge.user_id, attempts=challenge.attempts, reason=reason, at=now)
        return invalid

    # Bị khoá sau khi phát mã thì mã không còn dùng được.
    user = db.get(User, challenge.user_id)
    ip = resolve_client_ip(request)
    block_entry = gate.blocking_entry(db, username=user.username if user is not None else "", ip=ip, at=now)
    if block_entry is not None:
        gate.reject_blocked(db, username=user.username if user is not None else "", ip=ip, entry=block_entry, at=now)
        return _locked_response()

    # UPDATE có điều kiện để request song song không vượt OTP_MAX_ATTEMPTS.
    claimed = db.execute(
        update(OtpChallenge)
        .where(OtpChallenge.id == challenge.id, OtpChallenge.verified_at.is_(None), OtpChallenge.attempts < OTP_MAX_ATTEMPTS)
        .values(attempts=OtpChallenge.attempts + 1)
    ).rowcount
    db.commit()
    db.refresh(challenge)
    if not claimed:
        gate.otp_failed(db, challenge_id=challenge.id, user_id=challenge.user_id, attempts=challenge.attempts, reason="exhausted", at=now)
        return invalid

    if not otp_code_matches(payload.code.strip(), challenge.code_hash, challenge.id):
        gate.otp_failed(db, challenge_id=challenge.id, user_id=challenge.user_id, attempts=challenge.attempts, reason="wrong_code", at=now)
        return invalid

    # Đánh dấu đã dùng có điều kiện: hai request cùng mã đúng chỉ một request thành công.
    won = db.execute(
        update(OtpChallenge).where(OtpChallenge.id == challenge.id, OtpChallenge.verified_at.is_(None)).values(verified_at=now)
    ).rowcount
    if not won:
        db.rollback()
        return invalid
    # Đăng nhập hoàn tất: cập nhật hồ sơ tài khoản vì pipeline không ghi hồ sơ khi kết quả là xác thực thêm.
    event = db.get(LoginEvent, challenge.login_event_id)
    if event is not None and user is not None:
        event.authenticated = True
        db.flush()
        record_successful_login(db, user, event)
    db.commit()
    return LoginResponse(success=True, message="Đăng nhập thành công.")


@router.post("/login/resend-otp", response_model=LoginResponse)
async def resend_otp(payload: OtpResendRequest, request: Request, db: Session = Depends(get_db)):
    """Gửi lại mã cho phiên đang chờ OTP: phát mã mới (mã cũ hết hiệu lực), trả challenge và token mới.
    Giới hạn bởi `OTP_RESEND_COOLDOWN` và `OTP_MAX_SENDS_PER_WINDOW` mã trong `OTP_SEND_WINDOW`."""
    now = datetime.now(timezone.utc)
    challenge = db.get(OtpChallenge, payload.challenge_id)
    invalid = LoginResponse(success=False, message=_OTP_SESSION_INVALID_MESSAGE)
    if challenge is None or not challenge_token_matches(payload.challenge_token, challenge.id, challenge.user_id):
        return invalid
    # Đã dùng, hết lượt, hết thời gian phiên hoặc đã bị challenge mới hơn thay thế.
    latest_id = db.query(OtpChallenge.id).filter(OtpChallenge.user_id == challenge.user_id).order_by(OtpChallenge.id.desc()).limit(1).scalar()
    if (
        challenge.verified_at is not None
        or challenge.attempts >= OTP_MAX_ATTEMPTS
        or ensure_utc(challenge.created_at) + OTP_SESSION_TTL < now
        or latest_id != challenge.id
    ):
        return invalid

    user = db.get(User, challenge.user_id)
    if user is None:
        return invalid
    ip = resolve_client_ip(request)
    block_entry = gate.blocking_entry(db, username=user.username, ip=ip, at=now)
    if block_entry is not None:
        gate.reject_blocked(db, username=user.username, ip=ip, entry=block_entry, at=now)
        return _locked_response()

    wait = _resend_wait(db, user.id, now)
    if wait is not None:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content=LoginResponse(
                success=False, message=_rate_limited_message(wait), step_up_required=True, challenge_id=challenge.id,
                challenge_token=payload.challenge_token, resend_after_seconds=wait,
            ).model_dump(),
        )

    new_challenge, code = _issue_challenge(db, user_id=user.id, login_event_id=challenge.login_event_id, now=now)
    db.add(AuditLog(actor="system", action="resend_otp", target_type="login_event", target_id=challenge.login_event_id,
                    detail={"previous_otp_challenge_id": challenge.id, "otp_challenge_id": new_challenge.id}))
    db.commit()
    delivery = await _deliver(db, challenge=new_challenge, code=code, user=user)
    return _challenge_response(challenge=new_challenge, code=code, delivery=delivery)
