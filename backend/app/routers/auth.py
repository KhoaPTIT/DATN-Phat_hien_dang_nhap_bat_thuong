"""POST /login và POST /login/verify-otp của web app mẫu. Không ghi payload vào log (mật khẩu không xuất hiện dạng rõ).

1. Tài khoản hoặc IP đang bị khoá: từ chối ngay (423) trước khi kiểm mật khẩu.
2. Mật khẩu sai: trả 401 ngay, pipeline phát hiện chạy nền.
3. Mật khẩu đúng: chờ pipeline chấm điểm để biết có cần OTP (`step_up`) hay khoá (`lock`) ngay trong response.
   Khối chấm điểm lỗi thì xử lý theo `SCORING_FAILURE_ACTION` (mặc định yêu cầu OTP).

Lần bị từ chối vì đang khoá và lần nhập sai OTP được ghi vào bộ đếm của rule engine qua `app/detection/gate.py` (luật
`blocked_retry`, `otp_guessing`). Tên không tồn tại vẫn tốn một lần bcrypt để thời gian phản hồi không lộ tài khoản có thật.
Mã OTP demo chỉ trả trong response khi không chạy production; production chỉ ghi mã vào log máy chủ (kênh gửi mô phỏng).
"""

from datetime import datetime, timezone

import logging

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
from app.detection.response_execution import OTP_MAX_ATTEMPTS, OTP_TTL, generate_otp_code, hash_otp_code, otp_code_matches
from app.models import AuditLog, LoginEvent, OtpChallenge, ResponseAction, User
from app.schemas import LoginRequest, LoginResponse, OtpVerifyRequest
from app.security import check_password
from app.utils.network import resolve_client_ip
from app.utils.time import ensure_utc

router = APIRouter()
logger = logging.getLogger("auth")

_LOCKED_MESSAGE = "Tài khoản hoặc nguồn đăng nhập đang tạm khoá do hoạt động bất thường. Thử lại sau."
_OTP_INVALID_MESSAGE = "Mã xác thực không đúng hoặc đã hết hạn."


def _locked_response() -> JSONResponse:
    return JSONResponse(status_code=status.HTTP_423_LOCKED, content={"success": False, "message": _LOCKED_MESSAGE, "locked": True})


@router.post("/login", response_model=LoginResponse)
async def login(payload: LoginRequest, request: Request, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    ip = resolve_client_ip(request)
    user_agent = request.headers.get("user-agent")
    now = datetime.now(timezone.utc)

    # --- (1): chặn NGAY nếu tài khoản hoặc IP đang bị khoá, trước cả khi xác thực mật khẩu (không tốn bcrypt
    # cho một request chắc chắn bị từ chối, không lộ mật khẩu đúng/sai qua thời gian phản hồi khi đã bị khoá). Không
    # tra ASN ở đây (đắt, cần GeoIP) nên khối chặn theo ASN không bị bắt ở bước này; vẫn được bắt sau khi mật khẩu
    # đúng, ở nhánh `result.hybrid_action == "lock"` bên dưới (pipeline có tra ASN), precheck chỉ là đường tắt cho các
    # loại rẻ để kiểm (ip/cidr/username), không phải ranh giới an toàn duy nhất.
    block_entry = gate.blocking_entry(db, username=payload.username, ip=ip, at=now)
    if block_entry is not None:
        # Không chạy lại toàn bộ pipeline chấm điểm cho một kết quả đã chắc chắn là "lock", nhưng vẫn ghi vết (audit) để
        # quản trị viên thấy, và ghi vào bộ đếm để luật `blocked_retry` thấy người cứ thử tiếp khi khoá hết hạn.
        gate.reject_blocked(db, username=payload.username, ip=ip, entry=block_entry, at=now)
        return _locked_response()

    user = db.query(User).filter(User.username == payload.username).first()
    # So khớp hash chứ không so plain text. bcrypt (~230 ms CPU, cố ý chậm) chạy ở threadpool, gọi thẳng trong hàm
    # `async` này sẽ chặn vòng lặp sự kiện dùng chung, mọi request đăng nhập đồng thời phải xếp hàng chờ nhau (đo: 10
    # request đồng thời mất ~3 giây). Thư viện bcrypt nhả GIL khi băm nên các lần kiểm tra chạy song song được trên nhiều lõi.
    success = await run_in_threadpool(check_password, payload.password, user.password_hash if user else None)

    if not success:
        background_tasks.add_task(
            run_detection_pipeline, username=payload.username, user_id=user.id if user else None, success=False, ip=ip, user_agent=user_agent, timestamp=now,
        )
        # Thông báo giống hệt nhau cho "sai mật khẩu" và "tài khoản không tồn tại" để không lộ thông tin tài khoản có
        # tồn tại hay không (docs/api-contract.md mục 3).
        return JSONResponse(status_code=status.HTTP_401_UNAUTHORIZED, content={"success": False, "message": "Sai tên đăng nhập hoặc mật khẩu."})

    # --- (2): mật khẩu đúng, chờ kết quả chấm điểm (không background) để biết chính lần thử này có cần OTP/khoá.
    result = await run_detection_pipeline(username=payload.username, user_id=user.id, success=True, ip=ip, user_agent=user_agent, timestamp=now)

    if result.hybrid_action == "lock":
        return _locked_response()

    # Khối chấm điểm lỗi: không cho vào thẳng, xác thực thêm như step_up (`SCORING_FAILURE_ACTION`).
    scoring_failed_step_up = result.scoring_failed and get_settings().scoring_failure_action == "step_up"
    if result.scoring_failed and not scoring_failed_step_up:
        logger.warning("khối chấm điểm lỗi, cho vào không chấm theo SCORING_FAILURE_ACTION=allow (login_event %s)", result.login_event_id)
        event = db.get(LoginEvent, result.login_event_id) if result.login_event_id is not None else None
        if event is not None:  # đã vào nhưng không học vào hồ sơ vì lần này không được chấm
            event.authenticated = True
            db.commit()

    if result.hybrid_action == "step_up" or scoring_failed_step_up:
        # Mỗi tài khoản chỉ một mã còn hiệu lực: mã cũ chưa dùng hết hạn ngay. Không có bước này, đăng nhập lại N lần là có N mã
        # song song, mỗi mã OTP_MAX_ATTEMPTS lượt đoán.
        db.query(OtpChallenge).filter(
            OtpChallenge.user_id == user.id, OtpChallenge.verified_at.is_(None), OtpChallenge.expires_at > now,
        ).update({OtpChallenge.expires_at: now}, synchronize_session=False)
        code = generate_otp_code()
        challenge = OtpChallenge(login_event_id=result.login_event_id, user_id=user.id, code_hash=hash_otp_code(code), expires_at=now + OTP_TTL)
        db.add(challenge)
        db.flush()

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

        if get_settings().is_production:
            logger.info("OTP cho user_id=%s (challenge %s) đã gửi qua kênh mô phỏng: %s", user.id, challenge.id, code)
            return LoginResponse(success=False, message="Cần xác thực thêm, mã đã gửi tới kênh đã đăng ký.", step_up_required=True, challenge_id=challenge.id)
        return LoginResponse(
            success=False,
            message=f"Cần xác thực thêm. Mã demo: {code} (hệ thống thật gửi mã qua SMS hoặc email, không hiện trên trang).",
            step_up_required=True, challenge_id=challenge.id, demo_otp_code=code,
        )

    return LoginResponse(success=True, message="Đăng nhập thành công.")


@router.post("/login/verify-otp", response_model=LoginResponse)
def verify_otp(payload: OtpVerifyRequest, request: Request, db: Session = Depends(get_db)):
    challenge = db.get(OtpChallenge, payload.challenge_id)
    now = datetime.now(timezone.utc)
    invalid = LoginResponse(success=False, message=_OTP_INVALID_MESSAGE)

    # Thông báo giống nhau cho mọi lý do thất bại (không tồn tại/đã dùng/hết hạn/quá số lần/sai mã), không lộ chi tiết.
    if challenge is None or challenge.verified_at is not None:
        return invalid

    # Mọi lần gửi thất bại vào một mã chưa dùng đều được ghi (audit + bộ đếm của luật `otp_guessing`), kể cả gửi tiếp vào mã đã hết
    # lượt/hết hạn (không tốn bcrypt cho các lần đó, như trước).
    if challenge.attempts >= OTP_MAX_ATTEMPTS or ensure_utc(challenge.expires_at) < now:
        reason = "exhausted" if challenge.attempts >= OTP_MAX_ATTEMPTS else "expired"
        gate.otp_failed(db, challenge_id=challenge.id, user_id=challenge.user_id, attempts=challenge.attempts, reason=reason, at=now)
        return invalid

    # Tài khoản hoặc nguồn bị khoá sau khi mã được phát (luật khoá ở lần thử khác, quản trị viên khoá): mã không còn mở được cửa.
    user = db.get(User, challenge.user_id)
    ip = resolve_client_ip(request)
    block_entry = gate.blocking_entry(db, username=user.username if user is not None else "", ip=ip, at=now)
    if block_entry is not None:
        gate.reject_blocked(db, username=user.username if user is not None else "", ip=ip, entry=block_entry, at=now)
        return _locked_response()

    # Giữ một lượt so mã bằng một lệnh UPDATE có điều kiện, nguyên tử ở DB. Trước đây đọc `attempts` rồi mới cộng trong Python:
    # N request song song cùng đọc thấy 0 lượt đã dùng và đều được so mã, vượt giới hạn OTP_MAX_ATTEMPTS lượt đoán.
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

    if not otp_code_matches(payload.code, challenge.code_hash):
        gate.otp_failed(db, challenge_id=challenge.id, user_id=challenge.user_id, attempts=challenge.attempts, reason="wrong_code", at=now)
        return invalid

    # Đánh dấu đã dùng cũng có điều kiện: hai request song song cùng mã đúng chỉ một request thắng, mã không dùng lại được.
    won = db.execute(
        update(OtpChallenge).where(OtpChallenge.id == challenge.id, OtpChallenge.verified_at.is_(None)).values(verified_at=now)
    ).rowcount
    if not won:
        db.rollback()
        return invalid
    # Đến lúc này lần đăng nhập mới thật sự hoàn tất: đánh dấu đã vào được (từ đây IP/thiết bị của nó mới tính là "quen" khi chấm
    # các lần sau) và bổ sung thiết bị, vị trí, giờ vào hồ sơ tài khoản (pipeline cố ý chưa ghi khi kết quả là xác thực thêm).
    event = db.get(LoginEvent, challenge.login_event_id)
    if event is not None and user is not None:
        event.authenticated = True
        db.flush()
        record_successful_login(db, user, event)
    db.commit()
    return LoginResponse(success=True, message="Đăng nhập thành công.")
