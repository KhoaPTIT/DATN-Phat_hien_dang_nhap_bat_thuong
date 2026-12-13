import json

import httpx
import pytest
from starlette.testclient import TestClient

from public_gateway.app import GatewaySettings, create_app

PAGES = "https://datn-login.pages.dev"


@pytest.fixture
def gateway():
    seen: list[httpx.Request] = []

    def backend(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"success": True, "message": "ok"})

    settings = GatewaySettings(backend_url="http://backend", allowed_origins=(PAGES, "https://*.datn-login.pages.dev"),
                               trusted_peers=frozenset({"testclient", "127.0.0.1"}))
    client = TestClient(create_app(settings, transport=httpx.MockTransport(backend)))
    return client, seen


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json", "/health", "/admin/login", "/admin/login-attempts",
                                  "/login-events", "/alerts", "/dashboard/overview", "/blocklist", "/rules", "/model-health",
                                  "/users/1/profile", "/campaigns", "/ws/alerts", "/", "/login/", "//login", "/%6Cogin",
                                  "/login/../admin/login"])
def test_everything_except_user_api_is_blocked(gateway, path):
    client, seen = gateway
    for method in ("GET", "POST"):
        assert client.request(method, path, json={}).status_code == 404
    assert seen == []


def test_login_is_forwarded_with_cloudflare_ip_and_without_spoofed_headers(gateway):
    client, seen = gateway
    response = client.post("/login", json={"username": "u", "password": "p"}, headers={
        "Origin": PAGES, "User-Agent": "Mozilla/5.0 test", "CF-Connecting-IP": "203.0.113.9",
        "X-Forwarded-For": "1.2.3.4", "X-Real-IP": "5.6.7.8", "Forwarded": "for=9.9.9.9", "Cookie": "a=b", "Authorization": "Bearer x"})
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == PAGES
    upstream = seen[0]
    assert upstream.url.path == "/login"
    assert upstream.headers["x-forwarded-for"] == "203.0.113.9"
    assert upstream.headers["user-agent"] == "Mozilla/5.0 test"
    for name in ("x-real-ip", "forwarded", "cookie", "authorization", "cf-connecting-ip", "origin"):
        assert name not in upstream.headers
    assert json.loads(upstream.content) == {"username": "u", "password": "p"}


def test_cf_header_ignored_from_untrusted_peer():
    seen = []
    settings = GatewaySettings(backend_url="http://backend", allowed_origins=(PAGES,), trusted_peers=frozenset({"127.0.0.1"}))
    transport = httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200, json={}))
    client = TestClient(create_app(settings, transport=transport))
    client.post("/login/verify-otp", json={}, headers={"CF-Connecting-IP": "203.0.113.9"})
    assert "x-forwarded-for" not in seen[0].headers


def test_unknown_origin_and_wrong_method_rejected(gateway):
    client, seen = gateway
    assert client.post("/login", json={}, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.get("/login").status_code == 405
    assert client.post("/login", content=b"x", headers={"Content-Type": "text/plain"}).status_code == 415
    assert client.post("/login", content=b"{" + b" " * 5000 + b"}", headers={"Content-Type": "application/json"}).status_code == 413
    assert seen == []


def test_preflight(gateway):
    client, _ = gateway
    ok = client.options("/login", headers={"Origin": "https://abc123.datn-login.pages.dev", "Access-Control-Request-Method": "POST",
                                           "Access-Control-Request-Headers": "content-type"})
    assert ok.status_code == 204 and ok.headers["access-control-allow-origin"] == "https://abc123.datn-login.pages.dev"
    for origin in ("https://evil.example", "https://a.b.datn-login.pages.dev", "https://xdatn-login.pages.dev"):
        assert client.options("/login", headers={"Origin": origin, "Access-Control-Request-Method": "POST"}).status_code == 403
    bad_header = client.options("/login", headers={"Origin": PAGES, "Access-Control-Request-Method": "POST",
                                                   "Access-Control-Request-Headers": "authorization"})
    assert bad_header.status_code == 403


def test_backend_down_returns_502():
    def boom(request):
        raise httpx.ConnectError("down")
    client = TestClient(create_app(GatewaySettings(backend_url="http://backend", allowed_origins=(PAGES,)), transport=httpx.MockTransport(boom)))
    assert client.post("/login", json={}).status_code == 502


def _otp_gateway(demo_users=frozenset()):
    code = "123456"

    def backend(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"success": False, "message": f"Cần xác thực thêm. Mã demo: {code} (...)", "step_up_required": True,
                                         "challenge_id": 7, "demo_otp_code": code, "locked": False})

    settings = GatewaySettings(backend_url="http://backend", allowed_origins=(PAGES,), demo_otp_users=frozenset(demo_users))
    return TestClient(create_app(settings, transport=httpx.MockTransport(backend)))


def test_the_demo_otp_never_leaves_through_the_public_gateway_by_default():
    body = _otp_gateway().post("/login", json={"username": "user001", "password": "p"}).json()
    assert body["demo_otp_code"] is None
    assert "123456" not in json.dumps(body)
    assert body["step_up_required"] is True and body["challenge_id"] == 7


def test_only_listed_test_accounts_receive_the_demo_otp():
    client = _otp_gateway({"user001"})
    assert client.post("/login", json={"username": "User001", "password": "p"}).json()["demo_otp_code"] == "123456"
    other = client.post("/login", json={"username": "user002", "password": "p"}).json()
    assert other["demo_otp_code"] is None and "123456" not in json.dumps(other)


def test_resend_otp_is_forwarded_and_never_carries_a_demo_code():
    client = _otp_gateway({"user001"})
    response = client.post("/login/resend-otp", json={"challenge_id": 7, "challenge_token": "t"}, headers={"Origin": PAGES})
    body = response.json()
    assert response.status_code == 200 and response.headers["access-control-allow-origin"] == PAGES
    assert body["demo_otp_code"] is None and "123456" not in json.dumps(body)
    preflight = client.options("/login/resend-otp", headers={"Origin": PAGES, "Access-Control-Request-Method": "POST",
                                                             "Access-Control-Request-Headers": "content-type"})
    assert preflight.status_code == 204


@pytest.mark.parametrize("path", ["/login/session", "/logout"])
def test_user_session_routes_are_forwarded_with_the_token_in_the_body_only(gateway, path):
    client, seen = gateway
    response = client.post(path, json={"session_token": "abc"}, headers={"Origin": PAGES, "Authorization": "Bearer x", "Cookie": "a=b"})
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == PAGES
    upstream = seen[0]
    assert upstream.url.path == path and upstream.method == "POST"
    assert "authorization" not in upstream.headers and "cookie" not in upstream.headers
    assert json.loads(upstream.content) == {"session_token": "abc"}
    assert client.get(path).status_code == 405
