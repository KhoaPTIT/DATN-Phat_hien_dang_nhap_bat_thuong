"""Test hồi quy cho đợt rà soát thứ hai (FINAL_CODE_AUDIT_V2/BUG_FIX_SUMMARY.md).

AUD-11  Fail-open: khối chấm điểm lỗi (Redis/DB/luật/ghi sự cố) thì lần đúng mật khẩu được cho vào thẳng, còn được đánh dấu "đã vào" và
        học vào hồ sơ. Kể cả khi điểm đã tính ra "lock" mà bước ghi sự cố/khoá lỗi, SAVEPOINT bị huỷ kéo theo hành động -> cho vào.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from app.detection import pipeline
from app.models import AuditLog, KnownDevice, LoginEvent, User
from app.security import hash_password
from tests.test_audit_regressions import CHROME_UA, PASSWORD, _force, _login, _result


def _create_user(db, username="alice"):
    user = User(username=username, password_hash=hash_password(PASSWORD))
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _break_scoring(monkeypatch):
    def boom(*args, **kwargs):
        raise ConnectionError("Redis không trả lời (giả lập)")

    monkeypatch.setattr(pipeline, "build_rule_engine", boom)


# ------------------------------------------------------------------------------------------------- AUD-11


def test_a_scoring_failure_does_not_let_the_right_password_in_without_otp(client, db_session, monkeypatch):
    user = _create_user(db_session)
    _break_scoring(monkeypatch)

    body = _login(client).json()

    assert body["success"] is False
    assert body["step_up_required"] is True
    event = db_session.query(LoginEvent).one()
    db_session.refresh(event)
    assert event.authenticated is False
    assert event.hybrid_action is None  # không bịa điểm: lần này không được chấm
    assert db_session.query(KnownDevice).filter(KnownDevice.user_id == user.id).count() == 0  # không học vào hồ sơ
    audit = db_session.query(AuditLog).filter(AuditLog.action == "scoring_failed").one()
    assert audit.target_id == event.id
    assert audit.detail["policy"] == "step_up"


def test_after_a_scoring_failure_the_owner_still_gets_in_with_the_otp(client, db_session, monkeypatch):
    _create_user(db_session)
    _break_scoring(monkeypatch)
    body = _login(client).json()

    verified = client.post("/login/verify-otp", json={"challenge_id": body["challenge_id"], "code": body["demo_otp_code"]})

    assert verified.json()["success"] is True
    event = db_session.query(LoginEvent).one()
    db_session.refresh(event)
    assert event.authenticated is True


def test_a_lock_lost_because_the_response_step_failed_is_not_turned_into_an_allow(client, db_session, monkeypatch):
    _create_user(db_session)
    _force(monkeypatch, _result("lock", 90))

    def failing_respond(*args, **kwargs):
        raise RuntimeError("ghi blocklist lỗi (giả lập)")

    monkeypatch.setattr(pipeline, "_respond", failing_respond)

    response = _login(client)

    assert response.json()["success"] is False
    assert response.status_code in (200, 423)


def test_a_wrong_password_with_a_scoring_failure_is_still_rejected_and_recorded(client, db_session, monkeypatch):
    _create_user(db_session)
    _break_scoring(monkeypatch)

    response = _login(client, password="wrong-password")

    assert response.status_code == 401
    event = db_session.query(LoginEvent).one()
    assert event.success is False
    assert event.authenticated is False
    assert db_session.query(AuditLog).filter(AuditLog.action == "scoring_failed").count() == 0


def test_the_pipeline_reports_a_scoring_failure(db_session, monkeypatch):
    user = _create_user(db_session)
    _break_scoring(monkeypatch)
    result = asyncio.run(pipeline.run_detection_pipeline(
        username="alice", user_id=user.id, success=True, ip="198.51.100.7", user_agent=CHROME_UA,
        timestamp=datetime(2026, 3, 1, 9, 0, tzinfo=timezone.utc),
    ))
    assert result.scoring_failed is True
    assert result.hybrid_action is None


def test_the_legacy_allow_policy_lets_the_login_in_but_never_learns_it(client, db_session, monkeypatch):
    from app.config import get_settings

    user = _create_user(db_session)
    _break_scoring(monkeypatch)
    monkeypatch.setattr(get_settings(), "scoring_failure_action", "allow")

    body = _login(client).json()

    assert body["success"] is True
    event = db_session.query(LoginEvent).one()
    db_session.refresh(event)
    assert event.authenticated is True
    assert db_session.query(KnownDevice).filter(KnownDevice.user_id == user.id).count() == 0


def test_an_unknown_scoring_failure_action_is_refused():
    import pytest
    from app.config import Settings

    with pytest.raises(ValueError):
        Settings(scoring_failure_action="maybe")


# ------------------------------------------------------------------------------------------------- AUD-16


def test_the_alert_websocket_is_closed_when_the_admin_token_expires(client, db_session):
    import time

    import jwt
    from starlette.websockets import WebSocketDisconnect

    from app.config import get_settings

    settings = get_settings()
    now = int(time.time())
    token = jwt.encode({"sub": "1", "username": "admin", "role": "admin", "iat": now, "exp": now + 2}, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)

    import threading

    outcome = {}

    with client.websocket_connect("/ws/alerts", subprotocols=["bearer", token]) as ws:
        def wait_for_close():
            try:
                ws.receive_text()  # không có cảnh báo nào: chỉ trả về khi máy chủ đóng kết nối
            except WebSocketDisconnect as exc:
                outcome["code"] = exc.code

        waiter = threading.Thread(target=wait_for_close, daemon=True)
        waiter.start()
        waiter.join(timeout=10)  # mã cũ không bao giờ đóng: test phải FAIL chứ không treo
        still_open = waiter.is_alive()
    assert not still_open, "kết nối vẫn mở sau khi token hết hạn"
    assert outcome.get("code") == 1008


# ------------------------------------------------------------------------------------------------- BUG-05


def _admin_headers(client, db_session):
    from tests.test_admin import ADMIN_PASSWORD, _create_admin

    _create_admin(db_session)
    token = client.post("/admin/login", json={"username": "admin", "password": ADMIN_PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_an_admin_can_block_a_cidr_and_it_is_enforced_at_the_door(client, db_session):
    from app.detection import gate
    from app.models import BlocklistEntry

    headers = _admin_headers(client, db_session)
    _create_user(db_session)

    created = client.post("/blocklist", json={"kind": "cidr", "value": "198.51.100.77/24", "reason": "thử"}, headers=headers)
    by_name = client.post("/blocklist", json={"kind": "username", "value": "alice", "duration_minutes": 30}, headers=headers)

    assert created.status_code == 201 and by_name.status_code == 201
    assert created.json()["added_by"] == "admin"
    assert created.json()["expires_at"] is None
    now = datetime.now(timezone.utc)
    assert gate.blocking_entry(db_session, username="someone", ip="198.51.100.7", at=now).kind == "cidr"
    assert gate.blocking_entry(db_session, username="someone", ip="198.51.101.7", at=now) is None
    assert _login(client).status_code == 423
    assert db_session.query(AuditLog).filter(AuditLog.action == "manual_block").count() == 2
    assert db_session.query(BlocklistEntry).filter(BlocklistEntry.kind == "cidr").one().value == "198.51.100.0/24"


def test_a_manual_block_is_stored_in_the_same_normal_form_the_door_matches(client, db_session):
    headers = _admin_headers(client, db_session)
    assert client.post("/blocklist", json={"kind": "username", "value": "  Alice "}, headers=headers).json()["value"] == "alice"
    assert client.post("/blocklist", json={"kind": "ip", "value": "2001:0db8:0000:0000:0000:0000:0000:0001"}, headers=headers).json()["value"] == "2001:db8::1"
    assert client.post("/blocklist", json={"kind": "asn", "value": "as21859"}, headers=headers).json()["value"] == "21859"


def test_a_manual_block_rejects_bad_values_duplicates_and_huge_ranges(client, db_session):
    headers = _admin_headers(client, db_session)
    assert client.post("/blocklist", json={"kind": "ip", "value": "not-an-ip"}, headers=headers).status_code == 422
    assert client.post("/blocklist", json={"kind": "cidr", "value": "0.0.0.0/0"}, headers=headers).status_code == 422
    assert client.post("/blocklist", json={"kind": "country", "value": "CN"}, headers=headers).status_code == 422
    assert client.post("/blocklist", json={"kind": "ip", "value": "203.0.113.9", "duration_minutes": 5}, headers=headers).status_code == 201
    assert client.post("/blocklist", json={"kind": "ip", "value": "203.0.113.9"}, headers=headers).status_code == 409


def test_an_expired_entry_can_be_blocked_again(client, db_session):
    from datetime import timedelta

    from app.models import BlocklistEntry

    headers = _admin_headers(client, db_session)
    db_session.add(BlocklistEntry(kind="ip", value="203.0.113.9", added_by="system", expires_at=datetime.now(timezone.utc) - timedelta(minutes=1)))
    db_session.commit()

    again = client.post("/blocklist", json={"kind": "ip", "value": "203.0.113.9", "duration_minutes": 30}, headers=headers)

    assert again.status_code == 201
    assert again.json()["added_by"] == "admin"


def test_adding_a_block_requires_an_admin(client, db_session):
    assert client.post("/blocklist", json={"kind": "ip", "value": "203.0.113.9"}).status_code == 401


# ------------------------------------------------------------------------------------------------- BUG-06


def test_an_attempt_below_the_alert_threshold_keeps_its_rule_evidence(client, db_session, monkeypatch):
    user = _create_user(db_session)
    _force(monkeypatch, _result("allow", 3, source="dormant_account_login"))
    result = asyncio.run(pipeline.run_detection_pipeline(
        username="alice", user_id=user.id, success=True, ip="198.51.100.7", user_agent=CHROME_UA,
        timestamp=datetime(2026, 3, 1, 9, 0, tzinfo=timezone.utc),
    ))
    event = db_session.get(LoginEvent, result.login_event_id)
    assert event.hybrid_action == "allow"
    assert event.risk_evidence["contributions"] == [{"source": "dormant_account_login", "weight": 0.03}]
    assert event.risk_evidence["forced_by"] is None


def test_the_rules_that_matched_are_recorded_even_without_an_alert(db_session):
    """Không ép bộ chấm: luật thật khớp (bot UA) dù điểm thế nào cũng phải có trong bằng chứng của lần thử."""
    user = _create_user(db_session)
    result = asyncio.run(pipeline.run_detection_pipeline(
        username="alice", user_id=user.id, success=False, ip="198.51.100.7", user_agent="python-requests/2.31",
        timestamp=datetime(2026, 3, 1, 9, 0, tzinfo=timezone.utc),
    ))
    event = db_session.get(LoginEvent, result.login_event_id)
    assert event.risk_evidence is not None
    assert set(event.risk_evidence["hits"]) & {"bot_user_agent", "scripted_client"}


def test_the_login_events_api_returns_the_evidence(client, db_session, monkeypatch):
    headers = _admin_headers(client, db_session)
    _create_user(db_session)
    _force(monkeypatch, _result("allow", 3, source="dormant_account_login"))
    _login(client)

    items = client.get("/login-events", headers=headers).json()["items"]

    assert items[0]["risk_evidence"]["contributions"][0]["source"] == "dormant_account_login"
