"""Test hồi quy cho các lỗi đã phát hiện ở luồng xác thực và phản ứng tự động."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from app.detection import hybrid_runtime, pipeline
from app.detection.hybrid import Contribution, RiskResult
from app.detection.pipeline import run_detection_pipeline
from app.detection.response_execution import OTP_MAX_ATTEMPTS
from app.models import BlocklistEntry, KnownDevice, LoginEvent, OtpChallenge, ResponseAction, User
from app.security import hash_password

PASSWORD = "CorrectHorse123"
CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
ATTACKER_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"


def _create_user(db, username="alice"):
    user = User(username=username, password_hash=hash_password(PASSWORD))
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _result(action, score, source="test"):
    return RiskResult(
        score=score, action=action, probability=score / 100, ml_probability=None, rule_probability=score / 100,
        reputation_probability=0.0, overridden_by=None,
        contributions=(Contribution(source=source, label="ép hành động cho test", weight=score / 100, group="rule"),),
    )


def _force(monkeypatch, *results):
    """Ép bộ chấm trả lần lượt các kết quả (kết quả cuối lặp lại)."""
    queue = list(results)
    engine = hybrid_runtime.get_engine()
    monkeypatch.setattr(engine, "evaluate", lambda features, hits, **kwargs: queue.pop(0) if len(queue) > 1 else queue[0])


def _login(client, ua=CHROME_UA, password=PASSWORD, username="alice"):
    return client.post("/login", json={"username": username, "password": password}, headers={"user-agent": ua})


def _spy_contexts(monkeypatch):
    seen = []
    real = pipeline.build_login_context

    def spy(db, event, **kwargs):
        context = real(db, event, **kwargs)
        seen.append(context)
        return context

    monkeypatch.setattr(pipeline, "build_login_context", spy)
    return seen




def test_skipping_the_otp_and_logging_in_again_does_not_make_the_ip_or_device_familiar(client, db_session, monkeypatch):
    _create_user(db_session)
    contexts = _spy_contexts(monkeypatch)
    _force(monkeypatch, _result("step_up", 60))

    first = _login(client, ua=ATTACKER_UA).json()
    assert first["step_up_required"] is True
    _login(client, ua=ATTACKER_UA)  # không nhập mã, đăng nhập lại ngay cùng IP và trình duyệt

    second = contexts[1]
    assert second.account.n_success == 0
    assert second.account_history.known_devices == () and second.account_history.known_ips == ()
    assert second.account_history.last_success_ts is None
    assert second.account.success_groups == ()


def test_a_locked_login_with_the_right_password_is_not_history_of_success(client, db_session, monkeypatch):
    _create_user(db_session)
    contexts = _spy_contexts(monkeypatch)
    _force(monkeypatch, _result("lock", 90), _result("allow", 5))
    assert _login(client, ua=ATTACKER_UA).status_code == 423
    db_session.query(BlocklistEntry).delete()  # quản trị viên mở khoá
    db_session.commit()
    from app.detection.rule_engine_runtime import invalidate_blocklist_cache

    invalidate_blocklist_cache()
    _login(client, ua=ATTACKER_UA)
    assert contexts[1].account.n_success == 0


def test_after_the_right_otp_the_login_counts_as_a_success(client, db_session, monkeypatch):
    _create_user(db_session)
    contexts = _spy_contexts(monkeypatch)
    _force(monkeypatch, _result("step_up", 60), _result("allow", 5))
    login = _login(client).json()
    verified = client.post("/login/verify-otp", json={"challenge_id": login["challenge_id"], "challenge_token": login["challenge_token"], "code": login["demo_otp_code"]})
    assert verified.json()["success"] is True

    _login(client)
    assert contexts[1].account.n_success == 1
    assert len(contexts[1].account_history.known_devices) == 1


def test_the_pipeline_records_whether_each_attempt_actually_got_in(db_session, monkeypatch):
    user = _create_user(db_session)
    base = datetime(2026, 3, 1, 9, 0, tzinfo=timezone.utc)
    outcomes = []
    for i, (action, success) in enumerate([("allow", True), ("alert", True), ("step_up", True), ("lock", True), ("allow", False)]):
        _force(monkeypatch, _result(action, {"allow": 5, "alert": 40, "step_up": 60, "lock": 90}[action]))
        result = asyncio.run(run_detection_pipeline(
            username="alice", user_id=user.id, success=success, ip=f"198.51.100.{i + 1}", user_agent=CHROME_UA,
            timestamp=base + timedelta(minutes=i),
        ))
        outcomes.append(db_session.get(LoginEvent, result.login_event_id).authenticated)
    assert outcomes == [True, True, False, False, False]




def test_an_otp_guess_uses_up_its_attempt_before_the_code_is_compared(client, db_session, monkeypatch):
    """Lượt đoán được giữ bằng UPDATE nguyên tử trước khi so mã, nên request song song không dùng chung lượt."""
    _create_user(db_session)
    _force(monkeypatch, _result("step_up", 60))
    login = _login(client).json()

    seen_in_db = []

    def compare(code, code_hash, challenge_id):
        with db_session.get_bind().connect() as conn:
            from sqlalchemy import text

            seen_in_db.append(conn.execute(text("SELECT attempts FROM otp_challenges WHERE id = :id"), {"id": login["challenge_id"]}).scalar())
        return False

    monkeypatch.setattr("app.routers.auth.otp_code_matches", compare)
    for _ in range(OTP_MAX_ATTEMPTS + 3):
        client.post("/login/verify-otp", json={"challenge_id": login["challenge_id"], "challenge_token": login["challenge_token"], "code": "123456"})

    assert seen_in_db == list(range(1, OTP_MAX_ATTEMPTS + 1))  # đúng OTP_MAX_ATTEMPTS lần so mã, mỗi lần đã thấy lượt của mình
    db_session.expire_all()
    assert db_session.get(OtpChallenge, login["challenge_id"]).attempts == OTP_MAX_ATTEMPTS


def test_an_otp_cannot_open_an_account_locked_after_the_code_was_issued(client, db_session, monkeypatch):
    user = _create_user(db_session)
    _force(monkeypatch, _result("step_up", 60))
    login = _login(client).json()
    db_session.add(BlocklistEntry(kind="username", value="alice", reason="khoá sau khi phát mã", added_by="test"))
    db_session.commit()
    from app.detection.rule_engine_runtime import invalidate_blocklist_cache

    invalidate_blocklist_cache()

    response = client.post("/login/verify-otp", json={"challenge_id": login["challenge_id"], "challenge_token": login["challenge_token"], "code": login["demo_otp_code"]})

    assert response.status_code == 423 and response.json()["locked"] is True
    db_session.expire_all()
    challenge = db_session.get(OtpChallenge, login["challenge_id"])
    assert challenge.verified_at is None
    assert db_session.get(LoginEvent, challenge.login_event_id).authenticated is False
    assert db_session.query(KnownDevice).filter(KnownDevice.user_id == user.id).count() == 0


def test_a_new_otp_challenge_invalidates_the_previous_unused_one(client, db_session, monkeypatch):
    _create_user(db_session)
    _force(monkeypatch, _result("step_up", 60))
    first = _login(client).json()
    second = _login(client).json()
    assert first["challenge_id"] != second["challenge_id"]

    old = client.post("/login/verify-otp", json={"challenge_id": first["challenge_id"], "challenge_token": first["challenge_token"], "code": first["demo_otp_code"]})
    assert old.json()["success"] is False
    new = client.post("/login/verify-otp", json={"challenge_id": second["challenge_id"], "challenge_token": second["challenge_token"], "code": second["demo_otp_code"]})
    assert new.json()["success"] is True




def _wrong_password_from(db, user, ip, minute, base):
    return asyncio.run(run_detection_pipeline(
        username=user.username, user_id=user.id, success=False, ip=ip, user_agent=ATTACKER_UA, timestamp=base + timedelta(minutes=minute),
    ))


def test_every_ip_of_a_rotating_attacker_is_blocked_not_only_the_first(db_session, monkeypatch):
    user = _create_user(db_session)
    base = datetime(2026, 3, 1, 9, 0, tzinfo=timezone.utc)
    _force(monkeypatch, _result("lock", 80))
    ips = [f"203.0.113.{i}" for i in range(1, 6)]
    for minute, ip in enumerate(ips):
        _wrong_password_from(db_session, user, ip, minute, base)

    blocked = {e.value for e in db_session.query(BlocklistEntry).filter(BlocklistEntry.kind == "ip")}
    assert blocked == set(ips)
    assert db_session.query(ResponseAction).filter(ResponseAction.action == "lock", ResponseAction.status == "executed").count() == len(ips)


def test_distributed_bruteforce_inside_an_open_incident_locks_the_account(db_session, monkeypatch):
    user = _create_user(db_session)
    base = datetime(2026, 3, 1, 9, 0, tzinfo=timezone.utc)
    _force(monkeypatch, _result("lock", 80), _result("lock", 96, source="distributed_bruteforce"))
    _wrong_password_from(db_session, user, "203.0.113.1", 0, base)
    _wrong_password_from(db_session, user, "203.0.113.2", 1, base)

    assert db_session.query(BlocklistEntry).filter(BlocklistEntry.kind == "username", BlocklistEntry.value == "alice").count() == 1


def test_an_already_blocked_target_is_not_blocked_twice(db_session, monkeypatch):
    user = _create_user(db_session)
    base = datetime(2026, 3, 1, 9, 0, tzinfo=timezone.utc)
    _force(monkeypatch, _result("lock", 80))
    _wrong_password_from(db_session, user, "203.0.113.9", 0, base)
    _wrong_password_from(db_session, user, "203.0.113.9", 1, base)  # pipeline chạy thẳng (bỏ qua cửa), cùng IP còn đang bị chặn

    assert db_session.query(ResponseAction).filter(ResponseAction.action == "lock").count() == 1


@pytest.mark.parametrize("action", ["step_up"])
def test_every_executed_step_up_has_its_own_response_record(client, db_session, monkeypatch, action):
    _create_user(db_session)
    _force(monkeypatch, _result(action, 60))
    _login(client)
    _login(client)
    actions = db_session.query(ResponseAction).filter(ResponseAction.action == "step_up").all()
    assert len(actions) == 2 and all(a.status == "executed" for a in actions)




def test_an_automatic_lock_on_an_account_with_capitals_in_its_name_is_enforced(client, db_session, monkeypatch):
    """Pipeline ghi mục khoá theo tên người dùng gõ, `Blocklist.match` tra dạng chữ thường."""
    user = User(username="NguyenVanA", password_hash=hash_password(PASSWORD))
    db_session.add(user)
    db_session.commit()
    _force(monkeypatch, _result("lock", 90))
    assert _login(client, username="NguyenVanA").status_code == 423
    assert db_session.query(BlocklistEntry).filter(BlocklistEntry.kind == "username").one().value == "NguyenVanA"

    from app.models import AuditLog

    _force(monkeypatch, _result("allow", 5))
    again = _login(client, username="NguyenVanA")
    assert again.status_code == 423
    assert db_session.query(AuditLog).filter(AuditLog.action == "reject_blocked_login").count() == 1


def test_an_ipv6_block_stored_in_long_form_still_matches(db_session):
    from app.detection.engine.types import LoginAttempt
    from app.detection.rule_engine_runtime import refresh_blocklist

    db_session.add(BlocklistEntry(kind="ip", value="2001:0db8:0000:0000:0000:0000:0000:0001", reason="test", added_by="test"))
    db_session.add(BlocklistEntry(kind="ip", value="khong-phai-ip", reason="hàng hỏng không được làm sập cả danh sách", added_by="test"))
    db_session.commit()
    blocklist = refresh_blocklist(db_session, force=True)
    assert blocklist.match(LoginAttempt(ts=0.0, username="x", success=False, ip="2001:db8::1")) is not None





def test_the_demo_check_sees_a_server_listening_only_on_ipv6_localhost():
    import socket

    from scripts.demo import _port_free

    try:
        server = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        server.bind(("::1", 0))
    except OSError:
        pytest.skip("máy không có IPv6 loopback")
    with server:
        server.listen(1)
        assert _port_free(server.getsockname()[1]) is False


def test_frontend_origin_accepts_a_comma_separated_list():
    from app.config import Settings

    settings = Settings(frontend_origin="https://login.example.pages.dev/, http://localhost:5173", jwt_secret_key="x" * 48)
    assert settings.frontend_origins == ["https://login.example.pages.dev", "http://localhost:5173"]
    assert Settings(jwt_secret_key="x" * 48).frontend_origins == ["http://localhost:5173"]





def test_the_username_filter_treats_like_wildcards_as_plain_characters(client, db_session):
    from app.security import create_admin_access_token

    for name in ("a_b", "axb", "50%off", "500ff"):
        db_session.add(LoginEvent(attempted_username=name, success=False, ip_address="198.51.100.1", is_synthetic=False,
                                  created_at=datetime(2026, 3, 1, tzinfo=timezone.utc)))
    db_session.commit()
    headers = {"Authorization": f"Bearer {create_admin_access_token(1, 'admin')}"}

    def names(query):
        return sorted(e["attempted_username"] for e in client.get("/login-events", params={"username": query}, headers=headers).json()["items"])

    assert names("a_b") == ["a_b"]
    assert names("0%o") == ["50%off"]



def test_the_geoip_cache_stays_bounded(monkeypatch):
    from app.detection import geoip

    monkeypatch.setattr(geoip, "_CACHE_MAX_ENTRIES", 3)
    cache: dict = {}
    for i in range(10):
        geoip._remember(cache, f"198.51.100.{i}", None)
    assert len(cache) <= 3 and "198.51.100.9" in cache





class _Req:
    def __init__(self, host, xff=None):
        self.client = type("C", (), {"host": host, "port": 0})()
        self.headers = {} if xff is None else {"x-forwarded-for": xff}


def test_a_peer_address_that_is_not_an_ip_is_never_used_as_the_source(monkeypatch):
    """Địa chỉ kết nối không phải IP (do --proxy-headers chép nguyên X-Forwarded-For) không được dùng làm IP nguồn."""
    from app.utils.network import resolve_client_ip

    assert resolve_client_ip(_Req("khong-phai-ip")) == "unknown"
    assert resolve_client_ip(_Req("A" * 80)) == "unknown"
    assert resolve_client_ip(_Req("2001:0db8::0001")) == "2001:db8::1"
    assert resolve_client_ip(_Req("198.51.100.7")) == "198.51.100.7"


def test_forwarded_for_is_read_right_to_left_only_from_a_trusted_proxy(monkeypatch):
    from app.config import get_settings
    from app.utils.network import resolve_client_ip

    monkeypatch.setattr(get_settings(), "trust_forwarded_for", True)
    assert resolve_client_ip(_Req("127.0.0.1", "6.6.6.6, 203.0.113.77")) == "203.0.113.77"  # Cloudflare nối IP thật vào cuối
    assert resolve_client_ip(_Req("127.0.0.1", "khong-phai-ip")) == "127.0.0.1"
    assert resolve_client_ip(_Req("198.51.100.9", "203.0.113.77")) == "198.51.100.9"  # kết nối không từ proxy tin cậy





def test_demo_ensure_applies_new_migrations_to_an_existing_demo_db(monkeypatch):
    """`ensure` giữ dữ liệu demo nhưng vẫn phải áp migration mới."""
    import sqlalchemy

    import scripts.demo as demo

    answers = iter([demo.DEMO_USERS, datetime.now(timezone.utc)])  # như Postgres trả: đủ tài khoản demo, lịch sử còn mới

    class _Conn:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, _query):
            return type("R", (), {"scalar": staticmethod(lambda: next(answers))})()

    class _Engine:
        def connect(self):
            return _Conn()

        def dispose(self):
            pass

    monkeypatch.setattr(demo, "_apply_demo_env", lambda: None)
    monkeypatch.setenv("DATABASE_URL", "postgresql://khong-ket-noi/lad_demo")
    monkeypatch.setattr(sqlalchemy, "create_engine", lambda *a, **k: _Engine())
    calls = []
    monkeypatch.setattr(demo.subprocess, "run", lambda args, **kw: calls.append(args))
    monkeypatch.setattr(demo, "reset", lambda: calls.append("reset"))

    demo.ensure()

    assert "reset" not in calls
    assert any(isinstance(c, list) and c[-3:] == ["alembic", "upgrade", "head"] for c in calls)
