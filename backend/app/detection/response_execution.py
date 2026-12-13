"""Hằng số và hàm cho phản ứng step_up và lock; mã OTP lưu dạng HMAC-SHA256 gắn với id challenge."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import timedelta

from app.config import get_settings
from app.security import verify_password

# Đủ cắt một đợt tấn công mà không khoá tài khoản thật quá lâu khi báo nhầm.
LOCK_TTL = timedelta(minutes=30)

OTP_TTL = timedelta(minutes=5)
OTP_MAX_ATTEMPTS = 5
OTP_CODE_LENGTH = 6
# Giới hạn gửi mã, tính cả gửi lại, để chống dội email.
OTP_RESEND_COOLDOWN = timedelta(seconds=60)
OTP_SEND_WINDOW = timedelta(minutes=15)
OTP_MAX_SENDS_PER_WINDOW = 5
OTP_SESSION_TTL = timedelta(minutes=30)

_OTP_HASH_PREFIX = "hmac-sha256$"


# Khoá tài khoản kể cả khi sai mật khẩu với dò phân tán và đoán OTP liên tục.
ACCOUNT_SCOPED_RULES = frozenset({"distributed_bruteforce", "otp_guessing"})


def lock_kind_and_value(
    *, user_id: int | None, username: str, ip: str, password_ok: bool = True, evidence: frozenset[str] | set[str] = frozenset(),
) -> tuple[str, str]:
    """Mật khẩu đúng thì khoá tài khoản, mật khẩu sai thì khoá IP nguồn."""
    if user_id is None:
        return "ip", ip
    if password_ok or ACCOUNT_SCOPED_RULES & set(evidence):
        return "username", username
    return "ip", ip


def generate_otp_code() -> str:
    return f"{secrets.randbelow(10 ** OTP_CODE_LENGTH):0{OTP_CODE_LENGTH}d}"


def _otp_key() -> bytes:
    """Khoá HMAC dẫn xuất từ bí mật JWT nhưng tách miền."""
    root = get_settings().jwt_secret_key.encode("utf-8")
    return hmac.new(root, b"lad-otp-v1", hashlib.sha256).digest()


def hash_otp_code(code: str, challenge_id: int) -> str:
    digest = hmac.new(_otp_key(), f"code:{challenge_id}:{code}".encode("utf-8"), hashlib.sha256).hexdigest()
    return _OTP_HASH_PREFIX + digest


def otp_code_matches(code: str, code_hash: str, challenge_id: int) -> bool:
    if code_hash.startswith(_OTP_HASH_PREFIX):
        return hmac.compare_digest(hash_otp_code(code, challenge_id), code_hash)
    if code_hash.startswith("$2"):  # Challenge cũ băm bằng bcrypt, chỉ còn hiệu lực tối đa OTP_TTL
        return verify_password(code, code_hash)
    return False


def challenge_token(challenge_id: int, user_id: int) -> str:
    """Không lưu DB, tính lại được từ khoá bí mật."""
    return hmac.new(_otp_key(), f"session:{challenge_id}:{user_id}".encode("utf-8"), hashlib.sha256).hexdigest()


def challenge_token_matches(token: str, challenge_id: int, user_id: int) -> bool:
    return hmac.compare_digest(challenge_token(challenge_id, user_id).encode("utf-8"), token.encode("utf-8"))
