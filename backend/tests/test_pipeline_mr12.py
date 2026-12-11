"""Tích hợp realtime: phân tích UA, tra ASN, rule engine và hybrid risk engine trong pipeline.

Lỗi ở khối luật/hybrid không được làm mất lần đăng nhập đã ghi hay làm sập request.
"""

import asyncio
from datetime import datetime, timezone

from app.detection import hybrid_runtime
from app.detection.hybrid.calibration import ACTIONS
from app.detection.pipeline import run_detection_pipeline
from app.models import Alert, AuditLog, BlocklistEntry, LoginEvent, ResponseAction, User
from app.security import hash_password

PASSWORD = "CorrectHorse123"
CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"


def _create_user(db_session, username="alice", password=PASSWORD):
    user = User(username=username, password_hash=hash_password(password))
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def test_login_event_stores_the_parsed_user_agent(client, db_session):
    """Lưu UA đã phân tích. TestClient không gửi IP thật nên phần tra ASN được kiểm ở test bên dưới."""
    _create_user(db_session, "alice")
    response = client.post("/login", json={"username": "alice", "password": PASSWORD}, headers={"user-agent": CHROME_UA})
    assert response.status_code == 200

    event = db_session.query(LoginEvent).one()
    assert event.os_name and event.browser_name and event.device_type == "desktop"


def test_asn_is_looked_up_for_a_real_public_ip(db_session):
    """Gọi thẳng pipeline với IP công khai thật (Google, ASN 15169) và file GeoLite2-ASN.mmdb thật."""
    user = _create_user(db_session, "alice")
    asyncio.run(
        run_detection_pipeline(username="alice", user_id=user.id, success=True, ip="8.8.8.8", user_agent=CHROME_UA, timestamp=datetime.now(timezone.utc))
    )
    event = db_session.query(LoginEvent).one()
    assert event.asn == 15169


def test_login_computes_a_hybrid_score_and_action_using_the_real_model(client, db_session):
    assert hybrid_runtime.get_engine().ml_available is True  # tự nạp lúc startup
    _create_user(db_session, "alice")
    client.post("/login", json={"username": "alice", "password": PASSWORD}, headers={"user-agent": CHROME_UA})

    event = db_session.query(LoginEvent).one()
    assert event.hybrid_risk_score is not None and 0 <= event.hybrid_risk_score <= 100
    assert event.hybrid_action in ACTIONS


def test_a_brute_force_burst_computes_a_valid_score_without_crashing(client, db_session):
    """Pipeline chạy hết và điểm luôn hợp lệ với mô hình thật; `brute_force` mang `alert` tối thiểu nên luôn có cảnh báo."""
    _create_user(db_session, "alice")
    for _ in range(8):
        response = client.post("/login", json={"username": "alice", "password": "SaiMatKhau"}, headers={"user-agent": CHROME_UA})
        assert response.status_code == 401

    events = db_session.query(LoginEvent).all()
    assert len(events) == 8 and all(0 <= e.hybrid_risk_score <= 100 for e in events)


def test_a_blocklisted_ip_deterministically_locks_and_the_pipeline_executes_it(db_session):
    """`blocklist_hit` ép `lock` bất kể trọng số/ML; điểm hiển thị được nâng lên `lock_at`.

    Gọi thẳng pipeline vì `POST /login` chặn IP trong blocklist trước bước chấm điểm.
    """
    user = _create_user(db_session, "alice")
    db_session.add(BlocklistEntry(kind="ip", value="203.0.113.66", reason="test MR12", added_by="test"))
    db_session.commit()

    result = asyncio.run(
        run_detection_pipeline(username="alice", user_id=user.id, success=True, ip="203.0.113.66", user_agent=CHROME_UA, timestamp=datetime.now(timezone.utc))
    )
    lock_at = hybrid_runtime.get_engine().profile.bands.lock_at
    assert result.hybrid_action == "lock" and result.hybrid_risk_score >= lock_at

    event = db_session.query(LoginEvent).order_by(LoginEvent.id.desc()).first()
    assert event.hybrid_risk_score == result.hybrid_risk_score and event.hybrid_action == "lock"  # điểm duy nhất của lần thử

    hybrid_alert = db_session.query(Alert).order_by(Alert.id.desc()).first()
    assert hybrid_alert is not None and hybrid_alert.rule_id == "blocklist_hit" and hybrid_alert.status == "open"
    assert hybrid_alert.explanation is not None and any(c["source"] == "blocklist_hit" for c in hybrid_alert.explanation["contributions"])
    assert hybrid_alert.explanation["forced_by"] == "blocklist_hit"  # ghi rõ luật nào ép hành động

    # Lock được thực thi và khoá tài khoản (alice tồn tại, mật khẩu đúng) chứ không phải IP,
    # dù mục chặn IP là thứ khiến luật khớp.
    action = db_session.query(ResponseAction).order_by(ResponseAction.id.desc()).first()
    assert action is not None and action.action == "lock" and action.status == "executed" and action.alert_id == hybrid_alert.id
    assert action.executed_at is not None

    log = db_session.query(AuditLog).filter(AuditLog.action == "execute_lock").order_by(AuditLog.id.desc()).first()
    assert log is not None and log.actor == "system" and log.target_type == "login_event" and log.target_id == event.id
    assert log.detail["blocklist_kind"] == "username" and log.detail["blocklist_value"] == "alice"

    new_block = db_session.query(BlocklistEntry).filter(BlocklistEntry.kind == "username", BlocklistEntry.value == "alice").one()
    assert new_block.expires_at is not None  # khoá tạm có hạn (LOCK_TTL), khác mục chặn IP thủ công (vĩnh viễn) ở trên


def test_a_broken_rule_block_still_records_every_login_and_answers_the_request(client, db_session, monkeypatch):
    """Khối luật/hybrid hỏng có chủ đích: mọi lần đăng nhập vẫn được ghi và request vẫn được trả lời."""

    def boom(*args, **kwargs):
        raise RuntimeError("lỗi giả lập trong khối luật/hybrid")

    monkeypatch.setattr("app.detection.pipeline.build_rule_engine", boom)
    _create_user(db_session, "alice")
    for _ in range(6):
        response = client.post("/login", json={"username": "alice", "password": "SaiMatKhau"}, headers={"user-agent": CHROME_UA})
        assert response.status_code == 401

    assert db_session.query(LoginEvent).count() == 6
    assert db_session.query(Alert).count() == 0  # khối hỏng nên không có alert
    last_event = db_session.query(LoginEvent).order_by(LoginEvent.id.desc()).first()
    assert last_event.hybrid_risk_score is None and last_event.hybrid_action is None


def test_ml_component_degrades_gracefully_when_the_engine_has_no_model_loaded(client, db_session, monkeypatch):
    """Chưa nạp được mô hình thì pipeline vẫn chạy hết, hành động chỉ dựa vào luật."""
    engine = hybrid_runtime.get_engine()
    monkeypatch.setattr(engine, "scorer", None)
    _create_user(db_session, "alice")

    response = client.post("/login", json={"username": "alice", "password": PASSWORD}, headers={"user-agent": CHROME_UA})
    assert response.status_code == 200
    event = db_session.query(LoginEvent).one()
    assert event.hybrid_risk_score is not None  # vẫn chấm được (chỉ luật + danh tiếng), không phải None/lỗi


def test_login_from_a_nonexistent_username_still_runs_the_mr12_block_without_a_user_key(client, db_session):
    response = client.post("/login", json={"username": "ghost_user_mr12", "password": "whatever"}, headers={"user-agent": CHROME_UA})
    assert response.status_code == 401
    event = db_session.query(LoginEvent).filter(LoginEvent.attempted_username == "ghost_user_mr12").one()
    assert event.hybrid_risk_score is not None  # user_key=None vẫn chấm được bằng luật theo IP/UA
