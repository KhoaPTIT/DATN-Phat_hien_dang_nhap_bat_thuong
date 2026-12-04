"""Phản ứng tự động: hằng số và hàm thuần cho `step_up` (OTP) và `lock` (khoá có hạn dùng). Không đụng DB.

  - `lock`: `app/detection/pipeline.py` tạo `BlocklistEntry` có hạn dùng.
  - `step_up`: `app/routers/auth.py` tạo `OtpChallenge` và trả yêu cầu OTP trong response.

OTP là kênh gửi mô phỏng (không tích hợp SMS/email). Mã tạo bằng `secrets`, lưu dạng băm bcrypt.
"""

from __future__ import annotations

import secrets
from datetime import timedelta

from app.security import hash_password, verify_password

# Thời hạn khoá tự động (khác hạn dùng của mục blocklist thủ công do quản trị viên tự đặt, không giới hạn ở đây), 30
# phút: đủ để cắt đứt một đợt tấn công đang diễn ra, đủ ngắn để không khoá một tài khoản thật quá lâu vì báo nhầm.
LOCK_TTL = timedelta(minutes=30)

OTP_TTL = timedelta(minutes=5)
OTP_MAX_ATTEMPTS = 5
OTP_CODE_LENGTH = 6


# Bằng chứng chỉ chặn được bằng cách khoá tài khoản, kể cả khi lần thử sai mật khẩu: dò mật khẩu phân tán (mỗi IP chỉ vài lần
# nên khoá IP vô ích) và đoán OTP liên tục (người thử đã có mật khẩu).
ACCOUNT_SCOPED_RULES = frozenset({"distributed_bruteforce", "otp_guessing"})


def lock_kind_and_value(
    *, user_id: int | None, username: str, ip: str, password_ok: bool = True, evidence: frozenset[str] | set[str] = frozenset(),
) -> tuple[str, str]:
    """(`kind`, `value`) cho `BlocklistEntry` khi hành động là "lock".

    - Mật khẩu đúng và tài khoản tồn tại: khoá tạm tài khoản (`kind="username"`). Người thử có mật khẩu, khoá IP thì họ
      đổi IP là vào được.
    - Mật khẩu sai: chặn IP nguồn (`kind="ip"`). Người thử không có mật khẩu; khoá tài khoản lúc này chỉ giúp kẻ xấu khoá
      được tài khoản của người khác (gửi vài request bằng script là chủ tài khoản bị khoá 30 phút) trong khi chính kẻ đó vẫn
      tự do chuyển sang tài khoản khác. Ngoại lệ: bằng chứng trong `ACCOUNT_SCOPED_RULES` thì vẫn khoá tài khoản.
    - Tên đăng nhập không tồn tại: không có tài khoản nào để khoá, chặn IP.

    `evidence`: mã các nguồn bằng chứng của lần thử (`Contribution.source`)."""
    if user_id is None:
        return "ip", ip
    if password_ok or ACCOUNT_SCOPED_RULES & set(evidence):
        return "username", username
    return "ip", ip


def generate_otp_code() -> str:
    return f"{secrets.randbelow(10 ** OTP_CODE_LENGTH):0{OTP_CODE_LENGTH}d}"


def hash_otp_code(code: str) -> str:
    return hash_password(code)


def otp_code_matches(code: str, code_hash: str) -> bool:
    return verify_password(code, code_hash)
