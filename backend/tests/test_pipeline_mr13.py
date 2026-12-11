"""Xử lý cảnh báo trong pipeline thật: chống trùng lặp giảm số `Alert`, message có novelty và họ tấn công,
đăng nhập bình thường không sinh cảnh báo.
"""

import asyncio
from datetime import datetime, timedelta, timezone

from app.detection.pipeline import run_detection_pipeline
from app.models import Alert, AuditLog, BlocklistEntry, LoginEvent, ResponseAction, User
from app.security import hash_password
from app.utils.time import ensure_utc

PASSWORD = "CorrectHorse123"
CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
BASE = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
GOOGLE_DNS = "8.8.8.8"  # ASN 15169, GeoIP trả country="US"
SEED_IP = "14.169.1.1"  # VNPT, ASN 45899, GeoIP trả VN/Ho Chi Minh City


def _create_user(db_session, username="alice", importance=1.0):
    user = User(username=username, password_hash=hash_password(PASSWORD), importance=importance)
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def _seed_vn_history(db_session, user, *, count=10):
    """Lịch sử thành công toàn ở VN, mỗi ngày một lần cùng giờ, ghi như pipeline làm, để lần đăng nhập từ US là novelty thật."""
    from app.detection.baseline import record_known_device_if_new, record_known_location_if_new, update_baseline_after_successful_login
    from app.detection.geoip import lookup_ip
    from app.utils.device import compute_device_fingerprint

    geo = lookup_ip(SEED_IP)
    for i in range(count):
        event = LoginEvent(
            user_id=user.id, attempted_username=user.username, success=True, ip_address=SEED_IP, user_agent=CHROME_UA,
            device_fingerprint=compute_device_fingerprint(CHROME_UA), country="VN", city=geo.city if geo else None,
            latitude=geo.latitude if geo else None, longitude=geo.longitude if geo else None,
            is_synthetic=True, created_at=BASE - timedelta(days=count - i),
        )
        db_session.add(event)
        db_session.flush()
        update_baseline_after_successful_login(db_session, user, event)
        record_known_device_if_new(db_session, user, event.device_fingerprint, CHROME_UA)
        record_known_location_if_new(db_session, user, event.country, event.city)
    db_session.commit()


def _run(*, username, user_id, success, ip, ts, user_agent=CHROME_UA):
    asyncio.run(run_detection_pipeline(username=username, user_id=user_id, success=success, ip=ip, user_agent=user_agent, timestamp=ts))


def test_a_burst_from_a_blocklisted_ip_is_deduped_into_one_alert_not_five(db_session):
    user = _create_user(db_session, "alice")
    db_session.add(BlocklistEntry(kind="ip", value=GOOGLE_DNS, reason="test MR13", added_by="test"))
    db_session.commit()

    for i in range(5):
        _run(username="alice", user_id=user.id, success=True, ip=GOOGLE_DNS, ts=BASE + timedelta(seconds=i * 30))

    events = db_session.query(LoginEvent).order_by(LoginEvent.id).all()
    assert len(events) == 5 and all(e.hybrid_action == "lock" for e in events)  # blocklist_hit ép lock mọi lần

    alerts = db_session.query(Alert).all()
    assert len(alerts) == 1, "5 lần cùng khớp blocklist_hit trong 15 phút phải GỘP thành 1 alert, không phải 5 (đúng mục tiêu 'giảm số cảnh báo' của MR13)"

    alert = alerts[0]
    assert alert.occurrence_count == 5
    assert alert.attack_family == "Danh tiếng hạ tầng" and alert.attack_family_confidence is not None
    assert alert.priority_score is not None and alert.priority_score >= 0
    # `created_at` là giờ thật, `last_seen_at` là giờ giả của kịch bản.
    assert ensure_utc(alert.last_seen_at) == BASE + timedelta(seconds=4 * 30)
    assert "Gồm 5 lần thử" in alert.message

    # lock -> lock không phải leo thang nên chỉ có 1 response_action/audit_log.
    assert db_session.query(ResponseAction).count() == 1
    assert db_session.query(AuditLog).filter(AuditLog.action == "execute_lock").count() == 1


def test_two_blocklist_hits_a_fake_day_apart_are_not_incorrectly_deduped_into_one_alert(db_session):
    """Cửa sổ chống trùng so theo thời điểm đăng nhập, không theo `Alert.created_at`: hai lần cách 1 ngày giả
    phải ra 2 alert riêng.
    """
    user = _create_user(db_session, "alice")
    db_session.add(BlocklistEntry(kind="ip", value=GOOGLE_DNS, reason="test MR15", added_by="test"))
    db_session.commit()

    _run(username="alice", user_id=user.id, success=True, ip=GOOGLE_DNS, ts=BASE)
    _run(username="alice", user_id=user.id, success=True, ip=GOOGLE_DNS, ts=BASE + timedelta(days=1))

    alerts = db_session.query(Alert).order_by(Alert.id).all()
    assert len(alerts) == 2, "cách nhau 1 ngày (giờ đăng nhập) phải là 2 alert riêng, không phải gộp thành 1 chỉ vì được GHI vào DB gần nhau về giờ thật"
    assert alerts[0].occurrence_count == 1 and alerts[1].occurrence_count == 1


def test_dedup_still_groups_by_ip_when_the_username_does_not_exist(db_session):
    """Tên không tồn tại có user_id None nên chống trùng phải gộp theo IP, nếu không các IP khác nhau bị gộp nhầm."""
    db_session.add(BlocklistEntry(kind="ip", value=GOOGLE_DNS, reason="test MR13", added_by="test"))
    db_session.commit()
    for i, name in enumerate(["ghost1", "ghost2", "ghost3"]):
        _run(username=name, user_id=None, success=False, ip=GOOGLE_DNS, ts=BASE + timedelta(seconds=i * 10))

    alerts = db_session.query(Alert).all()
    assert len(alerts) == 1 and alerts[0].occurrence_count == 3 and alerts[0].user_id is None


def test_a_login_from_a_new_country_mentions_it_by_name_in_the_message_with_the_usual_country_and_count(db_session):
    user = _create_user(db_session, "alice")
    _seed_vn_history(db_session, user, count=10)
    db_session.add(BlocklistEntry(kind="ip", value=GOOGLE_DNS, reason="test MR13", added_by="test"))
    db_session.commit()

    _run(username="alice", user_id=user.id, success=True, ip=GOOGLE_DNS, ts=BASE)

    alert = db_session.query(Alert).one()
    assert "Lần đầu quốc gia này (US), trước đó dùng VN 10 lần." in alert.message


def test_an_ordinary_login_matching_established_history_creates_no_novelty_clause_or_alert(db_session):
    """Lịch sử quen thuộc và đăng nhập bình thường không được sinh novelty hay cảnh báo nào."""
    user = _create_user(db_session, "alice")
    _seed_vn_history(db_session, user, count=10)

    _run(username="alice", user_id=user.id, success=True, ip=SEED_IP, ts=BASE, user_agent=CHROME_UA)

    event = db_session.query(LoginEvent).filter(LoginEvent.is_synthetic.is_(False)).one()
    assert event.hybrid_action == "allow"
    assert db_session.query(Alert).count() == 0
