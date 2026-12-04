"""Xác định IP nguồn của request.

`X-Forwarded-For` chỉ được tin khi (1) `TRUST_FORWARDED_FOR=true` và (2) kết nối TCP đến từ một máy trong `TRUSTED_PROXIES`
(mặc định chỉ chính máy chạy backend). Đọc từ phải sang trái, bỏ qua các proxy tin cậy: mỗi proxy nối địa chỉ nó thấy vào cuối
header, phần đầu do client tự khai nên không tin. Phần tử không phải địa chỉ IP hợp lệ -> dùng IP TCP.
"""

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
    """Mặc định dùng IP TCP thật. Chỉ đọc X-Forwarded-For khi
    `TRUST_FORWARDED_FOR=true` được bật tường minh trong .env (xem cảnh
    báo trong app/config.py) và kết nối đến từ proxy tin cậy.
    """
    # uvicorn mặc định (`--proxy-headers`, tin 127.0.0.1) tự thay địa chỉ kết nối bằng giá trị X-Forwarded-For TRƯỚC khi tới đây, không
    # kiểm tra có phải IP: chuỗi tuỳ ý thành "IP nguồn" (dài quá 45 ký tự thì ghi login_events lỗi 500, lần sai mật khẩu không được ghi).
    # Chạy uvicorn với `--no-proxy-headers` (demo/start.ps1) để chỉ logic ở đây quyết định; ở đây vẫn từ chối mọi giá trị không phải IP.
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
