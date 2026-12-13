"""Chỉ mục cửa sổ thời gian, khoá dạng loại:đối tượng:giá trị."""

from __future__ import annotations

from app.detection.engine.state import WindowStore
from app.detection.engine.types import AccountHistory, LoginAttempt

RETENTION_SHORT = 24 * 3600.0
RETENTION_LONG = 7 * 24 * 3600.0
CAP = 200  # Luật chỉ cần biết đã vượt ngưỡng nên giới hạn chi phí đếm


def fail_user(username: str) -> str:
    return f"fail:u:{username}"


def fail_ips_of_user(username: str) -> str:
    return f"fi:u:{username}"


def fail_ip(ip: str) -> str:
    return f"fail:ip:{ip}"


def fail_users_of_ip(ip: str) -> str:
    return f"fu:ip:{ip}"


def fail_agents_of_ip(ip: str) -> str:
    return f"fua:ip:{ip}"


def unknown_users_of_ip(ip: str) -> str:
    return f"nx:ip:{ip}"


def fail_asn(asn: int) -> str:
    return f"fail:asn:{asn}"


def fail_users_of_asn(asn: int) -> str:
    return f"fu:asn:{asn}"


def ok_ip(ip: str) -> str:
    return f"ok:ip:{ip}"


def ok_asn(asn: int) -> str:
    return f"ok:asn:{asn}"


def ok_user(user_key: str) -> str:
    return f"ok:u:{user_key}"


def new_context_users_of_ip(ip: str) -> str:
    return f"nn:ip:{ip}"


def otp_fail_user(user_key: str) -> str:
    return f"otpf:u:{user_key}"


def blocked_user(username: str) -> str:
    return f"blk:u:{username.lower()}"


def blocked_ip(ip: str) -> str:
    return f"blk:ip:{ip}"


def contexts_of_user(user_key: str) -> str:
    return f"ctx:u:{user_key}"


def countries_of_username(username: str) -> str:
    return f"cc:u:{username}"


def context_value(country: str | None, ip: str) -> str:
    return f"{country or '?'}|{ip}"


def record(store: WindowStore, a: LoginAttempt, history: AccountHistory | None = None) -> None:
    """Ghi lần thử vào mọi chỉ mục trước khi chấm luật."""
    if a.success:
        store.log_add(ok_ip(a.ip), a.ts, RETENTION_SHORT)
        if a.asn is not None:
            store.log_add(ok_asn(a.asn), a.ts, RETENTION_SHORT)
        if a.user_key is not None:
            store.log_add(ok_user(a.user_key), a.ts, RETENTION_SHORT)
            store.set_add(contexts_of_user(a.user_key), a.ts, context_value(a.country, a.ip), RETENTION_SHORT)
            if is_new_context(a, history):
                store.set_add(new_context_users_of_ip(a.ip), a.ts, a.user_key, RETENTION_SHORT)
    else:
        store.log_add(fail_user(a.username), a.ts, RETENTION_SHORT)
        store.set_add(fail_ips_of_user(a.username), a.ts, a.ip, RETENTION_SHORT)
        store.log_add(fail_ip(a.ip), a.ts, RETENTION_SHORT)
        store.set_add(fail_users_of_ip(a.ip), a.ts, a.username, RETENTION_SHORT)
        if a.ua_hash:
            store.set_add(fail_agents_of_ip(a.ip), a.ts, a.ua_hash, RETENTION_SHORT)
        if a.user_key is None:
            store.set_add(unknown_users_of_ip(a.ip), a.ts, a.username, RETENTION_SHORT)
        if a.asn is not None:
            store.log_add(fail_asn(a.asn), a.ts, RETENTION_SHORT)
            store.set_add(fail_users_of_asn(a.asn), a.ts, a.username, RETENTION_SHORT)
    if a.country:
        store.set_add(countries_of_username(a.username), a.ts, a.country, RETENTION_LONG)


def is_new_context(a: LoginAttempt, history: AccountHistory | None) -> bool:
    if history is None or history.n_success == 0:
        return False
    return a.ip not in history.known_ips and (not a.ua_hash or a.ua_hash not in history.known_devices)


def record_otp_failure(store: WindowStore, user_key: str, ts: float) -> None:
    store.log_add(otp_fail_user(user_key), ts, RETENTION_SHORT)


def record_blocked(store: WindowStore, username: str, ip: str, ts: float) -> None:
    store.log_add(blocked_user(username), ts, RETENTION_SHORT)
    store.log_add(blocked_ip(ip), ts, RETENTION_SHORT)
