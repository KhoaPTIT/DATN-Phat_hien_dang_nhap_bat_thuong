"""Băm mật khẩu và JWT; bcrypt vẫn chạy khi tài khoản không tồn tại để thời gian phản hồi không lộ tài khoản."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

from app.config import get_settings

_DUMMY_PASSWORD_HASH = b"$2b$12$N7owFpQ4KuzexMdqeW9.H.f4636MPSE8mJFxADutJWKPITzvWKC9u"


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


def check_password(password: str, password_hash: str | None) -> bool:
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
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm], options={"require": ["exp", "iat", "sub"]})
    except jwt.PyJWTError:
        return None

    if payload.get("role") != "admin":
        return None
    return payload


def create_user_session_token(user_id: int, username: str, login_event_id: int) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": "user",
        "sid": login_event_id,
        "iat": now,
        "exp": now + timedelta(minutes=settings.jwt_expire_minutes),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def decode_user_session_token(token: str) -> dict | None:
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm], options={"require": ["exp", "iat", "sub", "sid"]})
    except jwt.PyJWTError:
        return None
    # Token quản trị không được dùng làm phiên người dùng và ngược lại.
    if payload.get("role") != "user" or not isinstance(payload.get("sid"), int) or not str(payload.get("sub", "")).isdigit():
        return None
    return payload
