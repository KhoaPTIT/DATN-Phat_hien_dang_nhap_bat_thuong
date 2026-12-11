"""Gửi một email OTP thử để kiểm tra cấu hình SMTP trong .env, không cần backend hay DB.

Gửi tới OTP_DEMO_RECIPIENT (hoặc SMTP_FROM_EMAIL nếu không đặt).
"""

from __future__ import annotations

import smtplib
import sys

from app.config import get_settings
from app.detection.response_execution import OTP_TTL, generate_otp_code
from app.otp_delivery import build_otp_email, mask_email, send_email


def main() -> int:
    try:
        settings = get_settings()
    except ValueError as exc:
        print(f"Cấu hình chưa hợp lệ: {exc}")
        return 2
    if settings.otp_delivery_mode != "smtp":
        print("OTP_DELIVERY_MODE đang là 'mock'. Đặt OTP_DELIVERY_MODE=smtp trong .env rồi chạy lại.")
        return 2
    recipient = settings.otp_demo_recipient or settings.smtp_from_email
    print(f"Gửi email thử qua {settings.smtp_host}:{settings.smtp_port} (STARTTLS={settings.smtp_use_tls}) "
          f"bằng tài khoản {mask_email(settings.smtp_username)} tới {mask_email(recipient)} ...")
    message = build_otp_email(to_address=recipient, display_name="Tài khoản thử nghiệm", code=generate_otp_code(), ttl=OTP_TTL, settings=settings)
    try:
        send_email(message, settings)
    except smtplib.SMTPAuthenticationError:
        print("THẤT BẠI: Gmail từ chối đăng nhập. Kiểm tra SMTP_USERNAME và SMTP_PASSWORD (phải là App Password 16 ký tự, "
              "tài khoản phải bật Xác minh 2 bước).")
        return 1
    except (smtplib.SMTPException, OSError) as exc:
        print(f"THẤT BẠI: không gửi được ({type(exc).__name__}). Kiểm tra mạng, tường lửa (cổng {settings.smtp_port}), SMTP_HOST.")
        return 1
    print("Đã gửi. Kiểm tra hộp thư (kể cả thư mục Spam) với tiêu đề 'Mã xác thực đăng nhập'.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
