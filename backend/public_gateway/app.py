"""Proxy công khai đặt trước backend khi mở web người dùng ra Internet qua Cloudflare Tunnel.

Chỉ chuyển tiếp API trong `ALLOWED_ROUTES`, đường dẫn khác trả 404. `CF-Connecting-IP` chỉ được tin khi kết nối đến
từ `GATEWAY_TRUSTED_PEERS`; header IP do client tự gửi bị bỏ.

Biến môi trường: GATEWAY_BACKEND_URL, GATEWAY_ALLOWED_ORIGINS (origin được gọi API, hỗ trợ `https://*.domain`),
GATEWAY_TRUSTED_PEERS (mặc định 127.0.0.1,::1), GATEWAY_DEMO_OTP_USERS (tài khoản được nhận mã OTP demo,
mặc định trống nên mã OTP không ra Internet).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

logger = logging.getLogger("public_gateway")

# Web người dùng chỉ gọi các API này.
ALLOWED_ROUTES: dict[str, frozenset[str]] = {
    "/login": frozenset({"POST"}),
    "/login/verify-otp": frozenset({"POST"}),
    "/login/resend-otp": frozenset({"POST"}),
}
# Response có thể chứa mã OTP demo khi backend chạy chế độ `mock`.
OTP_ISSUING_ROUTES = frozenset({"/login", "/login/resend-otp"})
# Không chuyển Cookie/Authorization.
FORWARDED_REQUEST_HEADERS = ("content-type", "user-agent", "accept", "accept-language")
ALLOWED_REQUEST_HEADERS = frozenset({"content-type"})  # header trình duyệt được phép gửi kèm (CORS)
MAX_BODY_BYTES = 4096  # body đăng nhập/OTP chỉ vài chục byte
UPSTREAM_TIMEOUT = httpx.Timeout(30.0, connect=5.0)  # nhánh đúng mật khẩu chờ pipeline chấm điểm xong
PREFLIGHT_MAX_AGE = "600"
OTP_SENT_MESSAGE = "Cần xác thực thêm, mã đã gửi tới kênh đã đăng ký."


def _split(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass(frozen=True)
class GatewaySettings:
    backend_url: str = "http://127.0.0.1:8000"
    allowed_origins: tuple[str, ...] = ()
    trusted_peers: frozenset[str] = field(default_factory=lambda: frozenset({"127.0.0.1", "::1"}))
    demo_otp_users: frozenset[str] = frozenset()

    @classmethod
    def from_env(cls) -> "GatewaySettings":
        return cls(
            backend_url=os.environ.get("GATEWAY_BACKEND_URL", "http://127.0.0.1:8000").rstrip("/"),
            allowed_origins=tuple(o.rstrip("/") for o in _split(os.environ.get("GATEWAY_ALLOWED_ORIGINS", ""))),
            trusted_peers=frozenset(_split(os.environ.get("GATEWAY_TRUSTED_PEERS", "127.0.0.1,::1"))),
            demo_otp_users=frozenset(u.lower() for u in _split(os.environ.get("GATEWAY_DEMO_OTP_USERS", ""))),
        )

    def origin_allowed(self, origin: str | None) -> bool:
        """So khớp chính xác; `https://*.domain` khớp đúng một nhãn con."""
        if not origin:
            return False
        for allowed in self.allowed_origins:
            if origin == allowed:
                return True
            if "://*." in allowed:
                scheme, rest = allowed.split("://*.", 1)
                prefix = f"{scheme}://"
                if origin.startswith(prefix) and origin.endswith("." + rest):
                    label = origin[len(prefix):-(len(rest) + 1)]
                    if label and not any(ch in label for ch in "./:@"):
                        return True
        return False


def _valid_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def client_ip(request: Request, settings: GatewaySettings) -> str | None:
    """`CF-Connecting-IP` nếu kết nối đến từ cloudflared trên máy này, ngược lại là IP TCP."""
    peer = request.client.host if request.client else None
    if peer in settings.trusted_peers:
        cf_ip = _valid_ip(request.headers.get("cf-connecting-ip"))
        if cf_ip:
            return cf_ip
    return _valid_ip(peer)


def _without_demo_otp(path: str, request_body: bytes, content: bytes, settings: GatewaySettings) -> bytes:
    """Gỡ mã OTP demo khỏi response, trừ tài khoản thử nghiệm (chỉ biết tên ở `/login` nên gửi lại luôn bị gỡ)."""
    if path not in OTP_ISSUING_ROUTES:
        return content
    try:
        data = json.loads(content)
    except ValueError:
        return content
    if not isinstance(data, dict) or not data.get("demo_otp_code"):
        return content
    try:
        username = str(json.loads(request_body).get("username", "")).strip().lower()
    except (ValueError, AttributeError):
        username = ""
    if username and username in settings.demo_otp_users:
        return content
    data["demo_otp_code"] = None
    data["message"] = OTP_SENT_MESSAGE
    return json.dumps(data, ensure_ascii=False).encode("utf-8")


def _secure(response: Response) -> Response:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _cors(response: Response, origin: str | None, settings: GatewaySettings) -> Response:
    response.headers["Vary"] = "Origin"
    if settings.origin_allowed(origin):
        response.headers["Access-Control-Allow-Origin"] = origin
    return _secure(response)


def create_app(settings: GatewaySettings | None = None, transport: httpx.AsyncBaseTransport | None = None) -> Starlette:
    settings = settings or GatewaySettings.from_env()
    client = httpx.AsyncClient(base_url=settings.backend_url, timeout=UPSTREAM_TIMEOUT, transport=transport, follow_redirects=False)

    async def handle(request: Request) -> Response:
        raw_path = request.scope.get("raw_path", b"").decode("latin-1")
        path = request.url.path
        # Chỉ nhận đường dẫn dạng chuẩn (không %, "//", "..") và khớp chính xác.
        if raw_path != path or "//" in path or ".." in path or path not in ALLOWED_ROUTES:
            return _secure(JSONResponse({"detail": "Not Found"}, status_code=404))
        allowed_methods = ALLOWED_ROUTES[path]
        origin = request.headers.get("origin")

        if request.method == "OPTIONS":
            wanted_method = request.headers.get("access-control-request-method", "")
            wanted_headers = {h.strip().lower() for h in request.headers.get("access-control-request-headers", "").split(",") if h.strip()}
            if not settings.origin_allowed(origin) or wanted_method not in allowed_methods or not wanted_headers <= ALLOWED_REQUEST_HEADERS:
                return _secure(Response(status_code=403))
            response = Response(status_code=204)
            response.headers["Access-Control-Allow-Methods"] = ", ".join(sorted(allowed_methods))
            response.headers["Access-Control-Allow-Headers"] = "Content-Type"
            response.headers["Access-Control-Max-Age"] = PREFLIGHT_MAX_AGE
            return _cors(response, origin, settings)

        if request.method not in allowed_methods:
            return _secure(JSONResponse({"detail": "Method Not Allowed"}, status_code=405))
        # Request khác nguồn luôn có Origin; origin lạ bị từ chối.
        if origin is not None and not settings.origin_allowed(origin):
            return _secure(JSONResponse({"detail": "Origin not allowed"}, status_code=403))
        if not request.headers.get("content-type", "").lower().startswith("application/json"):
            return _cors(JSONResponse({"detail": "Unsupported Media Type"}, status_code=415), origin, settings)

        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY_BYTES:
                return _cors(JSONResponse({"detail": "Payload Too Large"}, status_code=413), origin, settings)

        headers = {name: request.headers[name] for name in FORWARDED_REQUEST_HEADERS if name in request.headers}
        ip = client_ip(request, settings)
        if ip:
            headers["x-forwarded-for"] = ip
        try:
            upstream = await client.post(path, content=body, headers=headers)
        except httpx.HTTPError:
            logger.warning("không kết nối được backend %s", settings.backend_url)
            return _cors(JSONResponse({"detail": "Backend unavailable"}, status_code=502), origin, settings)

        content = _without_demo_otp(path, body, upstream.content, settings)
        response = Response(content=content, status_code=upstream.status_code,
                            media_type=upstream.headers.get("content-type", "application/json"))
        return _cors(response, origin, settings)

    @asynccontextmanager
    async def lifespan(_app):
        yield
        await client.aclose()

    methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
    return Starlette(routes=[Route("/{path:path}", handle, methods=methods)], lifespan=lifespan)


app = create_app()
