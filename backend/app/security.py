"""Hash mật khẩu (bcrypt) và JWT cho admin/WebSocket.

Bcrypt vẫn chạy khi tài khoản không tồn tại để thời gian phản hồi không lộ tài khoản có thật.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

from app.config import get_settings

# Hash giả cùng độ khó 12 với `bcrypt.gensalt()`.
_DUMMY_PASSWORD_HASH = b"$2b$12$N7owFpQ4KuzexMdqeW9.H.f4636MPSE8mJFxADutJWKPITzvWKC9u"


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


def check_password(password: str, password_hash: str | None) -> bool:
    """Như `verify_password`; `password_hash=None` vẫn tốn đúng một lần bcrypt rồi trả False."""
    if password_hash is None:
        bcrypt.checkpw(password.encode("utf-8"), _DUMMY_PASSWORD_HASH)
        return False
    return verify_password(password, password_hash)


def create_admin_access_token(admin_id: int, username: str) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(admin_id),
        "username": username,
        "role": "admin",
        "iat": now,
        "exp": now + timedelta(minutes=settings.jwt_expire_minutes),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def decode_admin_access_token(token: str) -> dict | None:
    """Payload nếu token hợp lệ và role=admin, ngược lại None. Không raise để dùng chung cho HTTP và WebSocket."""
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm], options={"require": ["exp", "iat", "sub"]})
    except jwt.PyJWTError:
        return None

    if payload.get("role") != "admin":
        return None
    return payload
