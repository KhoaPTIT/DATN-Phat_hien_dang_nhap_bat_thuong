from datetime import datetime, timedelta, timezone

import jwt

from app.config import get_settings
from app.detection import hybrid_runtime
from app.detection.hybrid import Contribution, RiskResult
from app.models import Admin, Alert, AuditLog, BlocklistEntry, LoginEvent, OtpChallenge, ResponseAction, User, UserBaseline
from app.security import create_admin_access_token, hash_password

PASSWORD = "CorrectHorse123"
CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
SESSION_INVALID = "Phiên đăng nhập đã hết hạn hoặc đã đăng xuất. Vui lòng đăng nhập lại."


def _create_user(db_session, username="alice", password=PASSWORD):
    user = User(username=username, password_hash=hash_password(password))
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def _login(client, username="alice", password=PASSWORD):
    response = client.post("/login", json={"username": username, "password": password}, headers={"user-agent": CHROME_UA})
    assert response.status_code == 200, response.text
    return response.json()


def _session(client, token):
    return client.post("/login/session", json={"session_token": token})


def _logout(client, token):
    return client.post("/logout", json={"session_token": token})


def _force_step_up(monkeypatch):
    engine = hybrid_runtime.get_engine()
    result = RiskResult(
        score=60, action="step_up", probability=0.6, ml_probability=None, rule_probability=0.6,
        reputation_probability=0.0, overridden_by=None,
        contributions=(Contribution(source="test", label="ép hành động cho test", weight=0.6, group="rule"),),
    )
    monkeypatch.setattr(engine, "evaluate", lambda features, hits, **kwargs: result)


def _detection_snapshot(db_session, fake_redis):
    db_session.expire_all()
    return {
        "login_events": [(e.id, e.success, e.authenticated, e.hybrid_action, e.hybrid_risk_score) for e in db_session.query(LoginEvent).order_by(LoginEvent.id)],
        "alerts": [(a.id, a.status, a.severity, a.risk_score) for a in db_session.query(Alert).order_by(Alert.id)],
        "response_actions": db_session.query(ResponseAction).count(),
        "blocklist": db_session.query(BlocklistEntry).count(),
        "otp_challenges": [(c.id, c.attempts, c.verified_at, c.expires_at) for c in db_session.query(OtpChallenge).order_by(OtpChallenge.id)],
        "baselines": [(b.user_id, b.successful_login_count) for b in db_session.query(UserBaseline).order_by(UserBaseline.user_id)],
        "other_audit": [(a.id, a.action) for a in db_session.query(AuditLog).filter(AuditLog.action != "user_logout").order_by(AuditLog.id)],
        "redis": {key: _redis_value(fake_redis, key) for key in sorted(fake_redis.keys("*"))},
    }


def _redis_value(client, key):
    kind = client.type(key)
    if kind == "zset":
        return client.zrange(key, 0, -1, withscores=True)
    if kind == "string":
        return client.get(key)
    return kind


def test_a_successful_login_opens_a_server_checked_session(client, db_session):
    _create_user(db_session, "alice")
    login = _login(client)

    assert isinstance(login["session_token"], str)
    response = _session(client, login["session_token"])
    assert response.status_code == 200
    assert response.json() == {"success": True, "message": "Phiên đăng nhập còn hiệu lực.", "username": "alice"}


def test_logout_revokes_the_session_on_the_server(client, db_session):
    _create_user(db_session, "alice")
    token = _login(client)["session_token"]

    response = _logout(client, token)

    assert response.status_code == 200
    assert response.json() == {"success": True, "message": "Đã đăng xuất.", "username": None}
    after = _session(client, token)
    assert after.status_code == 401
    assert after.json() == {"success": False, "message": SESSION_INVALID}


def test_logging_out_twice_is_harmless_and_recorded_once(client, db_session):
    _create_user(db_session, "alice")
    token = _login(client)["session_token"]

    assert _logout(client, token).status_code == 200
    assert _logout(client, token).status_code == 200

    rows = db_session.query(AuditLog).filter(AuditLog.action == "user_logout").all()
    assert len(rows) == 1
    event = db_session.query(LoginEvent).one()
    assert rows[0].actor == "alice" and rows[0].target_type == "login_event" and rows[0].target_id == event.id


def test_the_same_account_can_log_in_again_and_only_the_old_session_stays_revoked(client, db_session):
    _create_user(db_session, "alice")
    old = _login(client)["session_token"]
    _logout(client, old)

    new = _login(client)["session_token"]

    assert new != old
    assert _session(client, new).status_code == 200
    assert _session(client, old).status_code == 401


def test_another_account_can_log_in_after_logout_and_sessions_are_independent(client, db_session):
    _create_user(db_session, "alice")
    _create_user(db_session, "bob")
    alice = _login(client, "alice")["session_token"]
    bob = _login(client, "bob")["session_token"]

    _logout(client, alice)

    assert _session(client, alice).status_code == 401
    response = _session(client, bob)
    assert response.status_code == 200 and response.json()["username"] == "bob"


def test_a_login_completed_with_otp_gets_a_session_that_logout_revokes(client, db_session, monkeypatch):
    _create_user(db_session, "alice")
    _force_step_up(monkeypatch)
    login = _login(client)
    assert login["step_up_required"] is True and login["session_token"] is None

    verified = client.post("/login/verify-otp", json={
        "challenge_id": login["challenge_id"], "challenge_token": login["challenge_token"], "code": login["demo_otp_code"],
    }).json()

    assert verified["success"] is True
    token = verified["session_token"]
    assert _session(client, token).json()["username"] == "alice"
    _logout(client, token)
    assert _session(client, token).status_code == 401


def test_a_login_waiting_for_otp_has_no_session(client, db_session, monkeypatch):
    _create_user(db_session, "alice")
    _force_step_up(monkeypatch)

    login = _login(client)

    assert login["success"] is False and login["session_token"] is None
    assert db_session.query(LoginEvent).one().authenticated is False


def test_logout_does_not_touch_detection_state(client, db_session, fake_redis):
    _create_user(db_session, "alice")
    for _ in range(2):
        client.post("/login", json={"username": "alice", "password": "wrong-password"}, headers={"user-agent": CHROME_UA})
    token = _login(client)["session_token"]
    before = _detection_snapshot(db_session, fake_redis)

    _logout(client, token)

    after = _detection_snapshot(db_session, fake_redis)
    assert after == before
    failures = db_session.query(LoginEvent).filter(LoginEvent.success.is_(False)).count()
    assert failures == 2


def test_logout_is_not_counted_as_a_login_attempt_on_the_dashboard(client, db_session):
    _create_user(db_session, "alice")
    admin = Admin(username="root", password_hash=hash_password("AdminPass123"))
    db_session.add(admin)
    db_session.commit()
    headers = {"Authorization": f"Bearer {create_admin_access_token(admin.id, admin.username)}"}
    token = _login(client)["session_token"]
    before = client.get("/dashboard/overview", headers=headers).json()["totals"]

    _logout(client, token)

    assert client.get("/dashboard/overview", headers=headers).json()["totals"] == before
    assert client.get("/login-events", headers=headers).json()["total"] == 1


def test_tampered_expired_or_foreign_tokens_are_not_sessions(client, db_session):
    user = _create_user(db_session, "alice")
    token = _login(client)["session_token"]
    settings = get_settings()
    event_id = db_session.query(LoginEvent).one().id
    now = datetime.now(timezone.utc)
    expired = jwt.encode({"sub": str(user.id), "username": "alice", "role": "user", "sid": event_id,
                          "iat": now - timedelta(hours=2), "exp": now - timedelta(hours=1)}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    forged = jwt.encode({"sub": str(user.id), "username": "alice", "role": "user", "sid": event_id,
                         "iat": now, "exp": now + timedelta(hours=1)}, "khoa-khac-" * 4, algorithm=settings.jwt_algorithm)
    admin_token = create_admin_access_token(user.id, "alice")

    for bad in (token[:-2] + "xx", expired, forged, admin_token, "khong-phai-jwt"):
        assert _session(client, bad).status_code == 401
        assert _logout(client, bad).status_code == 200
    assert db_session.query(AuditLog).filter(AuditLog.action == "user_logout").count() == 0
    assert _session(client, token).status_code == 200


def test_a_session_for_a_failed_or_pending_login_event_is_rejected(client, db_session):
    user = _create_user(db_session, "alice")
    client.post("/login", json={"username": "alice", "password": "wrong-password"}, headers={"user-agent": CHROME_UA})
    failed = db_session.query(LoginEvent).one()
    settings = get_settings()
    now = datetime.now(timezone.utc)
    token = jwt.encode({"sub": str(user.id), "username": "alice", "role": "user", "sid": failed.id,
                        "iat": now, "exp": now + timedelta(hours=1)}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)

    assert _session(client, token).status_code == 401


def test_a_user_session_never_opens_admin_endpoints(client, db_session):
    _create_user(db_session, "alice")
    token = _login(client)["session_token"]

    assert client.get("/alerts", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_admin_login_still_works_after_a_user_logout(client, db_session):
    _create_user(db_session, "alice")
    db_session.add(Admin(username="root", password_hash=hash_password("AdminPass123")))
    db_session.commit()
    _logout(client, _login(client)["session_token"])

    response = client.post("/admin/login", json={"username": "root", "password": "AdminPass123"})

    assert response.status_code == 200
    admin_token = response.json()["access_token"]
    assert client.get("/alerts", headers={"Authorization": f"Bearer {admin_token}"}).status_code == 200


def test_session_endpoints_validate_the_payload(client):
    assert client.post("/logout", json={}).status_code == 422
    assert client.post("/login/session", json={"session_token": ""}).status_code == 422
