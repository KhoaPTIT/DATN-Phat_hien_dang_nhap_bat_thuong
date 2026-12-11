"""Gửi mã OTP theo `OTP_DELIVERY_MODE`: `mock` (chỉ để kiểm thử, production không khởi động) hoặc `smtp`.

Ở chế độ `smtp`, mã không ra log hay response và lỗi gửi không rơi về mock. Client không chọn được địa chỉ nhận.
"""

from __future__ import annotations

import html
import logging
import smtplib
import ssl
from dataclasses import dataclass
from datetime import timedelta
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

from app.config import Settings, get_settings

logger = logging.getLogger("otp_delivery")

EMAIL_SUBJECT = "Mã xác thực đăng nhập"


@dataclass(frozen=True)
class DeliveryResult:
    ok: bool
    channel: str  # "mock" | "email"
    masked_destination: str | None = None  # địa chỉ đã che, an toàn để hiện cho người dùng
    error: str | None = None  # mã lỗi nội bộ ngắn, không chứa dữ liệu nhạy cảm


def mask_email(address: str) -> str:
    """`nguyenvana@gmail.com` -> `ng***a@gmail.com`; giữ tên miền để người dùng nhận ra hộp thư."""
    local, sep, domain = address.partition("@")
    if not sep or not local:
        return "***"
    if len(local) <= 2:
        shown = local[0] + "***"
    else:
        shown = local[:2] + "***" + local[-1]
    return f"{shown}@{domain}"


def resolve_recipient(user_email: str | None, settings: Settings | None = None) -> str | None:
    """Địa chỉ nhận OTP, không bao giờ lấy từ request của client."""
    settings = settings or get_settings()
    if not settings.is_production and settings.otp_demo_recipient:
        return settings.otp_demo_recipient
    email = (user_email or "").strip()
    return email or None


def _format_ttl(ttl: timedelta) -> str:
    minutes, seconds = divmod(int(ttl.total_seconds()), 60)
    if seconds == 0:
        return f"{minutes} phút"
    return f"{minutes} phút {seconds} giây" if minutes else f"{seconds} giây"


def build_otp_email(*, to_address: str, display_name: str, code: str, ttl: timedelta, settings: Settings | None = None) -> EmailMessage:
    settings = settings or get_settings()
    ttl_text = _format_ttl(ttl)
    text_body = (
        f"Xin chào {display_name},\n\n"
        "Hệ thống phát hiện yêu cầu đăng nhập cần xác thực bổ sung vào tài khoản của bạn.\n\n"
        "Mã xác thực của bạn là:\n\n"
        f"    {code}\n\n"
        f"Mã xác thực có hiệu lực trong {ttl_text}.\n\n"
        "Vui lòng không chia sẻ mã xác thực này với bất kỳ ai. Nếu bạn không thực hiện yêu cầu đăng nhập, hãy bỏ qua email này "
        "và kiểm tra lại bảo mật tài khoản.\n\n"
        "Hệ thống phát hiện đăng nhập bất thường.\n"
    )
    name = html.escape(display_name)
    html_body = f"""<!doctype html>
<html lang="vi">
<body style="margin:0;padding:0;background:#f4f5f7;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f4f5f7;padding:24px 12px;">
<tr><td align="center">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:480px;background:#ffffff;border-radius:8px;border:1px solid #e3e5e8;">
<tr><td style="padding:28px 24px;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.6;color:#1f2328;">
<p style="margin:0 0 16px;">Xin chào {name},</p>
<p style="margin:0 0 16px;">Hệ thống phát hiện yêu cầu đăng nhập cần xác thực bổ sung vào tài khoản của bạn.</p>
<p style="margin:0 0 8px;">Mã xác thực của bạn là:</p>
<p style="margin:0 0 16px;text-align:center;">
<span style="display:inline-block;padding:12px 20px;background:#f0f3f9;border:1px solid #d0d7e2;border-radius:6px;font-family:'Courier New',Courier,monospace;font-size:32px;font-weight:bold;letter-spacing:8px;color:#0b3d91;">{html.escape(code)}</span>
</p>
<p style="margin:0 0 16px;">Mã xác thực có hiệu lực trong <strong>{ttl_text}</strong>.</p>
<p style="margin:0 0 16px;">Vui lòng không chia sẻ mã xác thực này với bất kỳ ai. Nếu bạn không thực hiện yêu cầu đăng nhập, hãy bỏ qua email này và kiểm tra lại bảo mật tài khoản.</p>
<p style="margin:0;color:#57606a;">Hệ thống phát hiện đăng nhập bất thường.</p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
"""
    message = EmailMessage()
    message["Subject"] = EMAIL_SUBJECT
    message["From"] = formataddr((settings.smtp_from_name, settings.smtp_from_email))
    message["To"] = to_address
    message["Date"] = formatdate(localtime=False)
    domain = settings.smtp_from_email.partition("@")[2] or None
    message["Message-ID"] = make_msgid(domain=domain)
    message.set_content(text_body)
    message.add_alternative(html_body, subtype="html")
    return message


def send_email(message: EmailMessage, settings: Settings | None = None) -> None:
    """Gửi một email qua SMTP + STARTTLS; lỗi ném `smtplib.SMTPException`/`OSError`."""
    settings = settings or get_settings()
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=settings.smtp_timeout_seconds) as smtp:
        smtp.ehlo()
        if settings.smtp_use_tls:
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
        smtp.login(settings.smtp_username, settings.smtp_password.get_secret_value())
        smtp.send_message(message)


def _error_code(exc: BaseException) -> str:
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "smtp_auth"
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "smtp_recipient_refused"
    if isinstance(exc, (smtplib.SMTPConnectError, smtplib.SMTPServerDisconnected, TimeoutError, OSError)):
        return "smtp_connect"
    return "smtp_error"


def delivery_deadline(settings: Settings | None = None) -> float:
    """Hạn chờ tổng (giây) cho kết nối, STARTTLS, đăng nhập và gửi."""
    settings = settings or get_settings()
    return settings.smtp_timeout_seconds * 2


def deliver_otp(*, code: str, username: str, user_email: str | None, ttl: timedelta, challenge_id: int) -> DeliveryResult:
    """Gửi mã theo chế độ đang cấu hình. Hàm đồng bộ, route async gọi qua threadpool."""
    settings = get_settings()
    if settings.otp_delivery_mode == "mock":
        logger.info("OTP (mock, không gửi thật) cho %s, challenge %s: %s", username, challenge_id, code)
        return DeliveryResult(ok=True, channel="mock")

    recipient = resolve_recipient(user_email, settings)
    if recipient is None:
        logger.warning("không gửi được OTP cho challenge %s: tài khoản chưa có email và không có OTP_DEMO_RECIPIENT", challenge_id)
        return DeliveryResult(ok=False, channel="email", error="no_recipient")
    masked = mask_email(recipient)
    try:
        send_email(build_otp_email(to_address=recipient, display_name=username, code=code, ttl=ttl, settings=settings), settings)
    except (smtplib.SMTPException, OSError) as exc:
        error = _error_code(exc)
        # Chỉ ghi loại lỗi, không ghi mã OTP, mật khẩu SMTP hay phản hồi máy chủ.
        logger.error("gửi OTP qua SMTP thất bại (challenge %s, tới %s): %s [%s]", challenge_id, masked, error, type(exc).__name__)
        return DeliveryResult(ok=False, channel="email", masked_destination=masked, error=error)
    logger.info("đã gửi OTP qua email tới %s (challenge %s)", masked, challenge_id)
    return DeliveryResult(ok=True, channel="email", masked_destination=masked)
