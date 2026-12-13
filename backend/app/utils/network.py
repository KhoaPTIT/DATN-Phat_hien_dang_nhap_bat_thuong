"""X-Forwarded-For chỉ được tin khi kết nối đến từ proxy tin cậy, đọc từ phải sang trái."""

from __future__ import annotations

import ipaddress

from fastapi import Request

from app.config import get_settings


def _valid_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def resolve_client_ip(request: Request) -> str:
    # Vẫn từ chối mọi giá trị không phải IP vì uvicorn proxy-headers không kiểm định dạng.
    peer = request.client.host if request.client else "unknown"
    if _valid_ip(peer) is None:
        peer = "unknown"
    else:
        peer = _valid_ip(peer)
    settings = get_settings()
    trusted = settings.trusted_proxy_hosts
    if not settings.trust_forwarded_for or peer not in trusted:
        return peer

    forwarded = request.headers.get("x-forwarded-for")
    if not forwarded:
        return peer
    hops = [hop.strip() for hop in forwarded.split(",")]
    for hop in reversed(hops):
        ip = _valid_ip(hop)
        if ip is None:
            return peer
        if ip not in trusted:
            return ip
    return peer
