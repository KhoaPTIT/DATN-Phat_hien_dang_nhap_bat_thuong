"""Các dấu hiệu cơ bản (dò mật khẩu, nhồi thông tin, di chuyển bất khả thi, thành công sau chuỗi sai) được bắt
qua luật mang hành động tối thiểu, chạy với hồ sơ dự phòng không có ML.
"""

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from app.detection import hybrid_runtime
from app.detection.pipeline import run_detection_pipeline
from app.models import Alert, LoginEvent, RuleOverride, User
from ml.attack_scenarios import CHROME_UA, GOOGLE_US_IP, HANOI_FPT_IP

BASE = datetime(2026, 3, 2, 9, 0, 0, tzinfo=timezone.utc)
ATTACKER_IP = "198.51.100.7"  # TEST-NET-2 (RFC 5737): không có GeoIP/ASN


@pytest.fixture(autouse=True)
def rules_only(monkeypatch):
    monkeypatch.setattr(hybrid_runtime, "_engine", hybrid_runtime.HybridEngine())  # hồ sơ dự phòng: trọng số 5%, không ML
    monkeypatch.setattr("app.detection.pipeline.ml_model.predict", lambda features: None)  # tầng 3 tắt


def _bands():
    return hybrid_runtime.get_engine().profile.bands


def _user(db, name="alice"):
    user = User(username=name, password_hash="x")
    db.add(user)
    db.commit()
    return user


def _login(username, user_id, *, success, minutes=0.0, ip=ATTACKER_IP):
    return asyncio.run(
        run_detection_pipeline(username=username, user_id=user_id, success=success, ip=ip, user_agent=CHROME_UA, timestamp=BASE + timedelta(minutes=minutes))
    )


def _hybrid_alerts(db):
    return db.query(Alert).all()


def test_five_failures_in_five_minutes_alert_through_the_brute_force_min_action(db_session):
    user = _user(db_session)
    results = [_login("alice", user.id, success=False, minutes=i * 0.5) for i in range(5)]
    assert [r.hybrid_action for r in results] == ["allow"] * 4 + ["alert"]

    (alert,) = _hybrid_alerts(db_session)
    assert alert.rule_id == "brute_force" and alert.explanation["forced_by"] == "brute_force"
    assert alert.risk_score == _bands().alert_at  # bằng chứng 5%, điểm hiển thị nâng lên ngưỡng cảnh báo
    assert "yêu cầu tối thiểu mức cảnh báo" in alert.message  # chỉ một cảnh báo


def test_the_same_failures_spread_over_half_an_hour_stay_below_the_five_minute_window(db_session):
    """Cửa sổ trượt theo thời điểm sự kiện, không theo thứ tự gọi."""
    user = _user(db_session)
    results = [_login("alice", user.id, success=False, minutes=i * 6) for i in range(5)]
    assert all(r.hybrid_action == "allow" for r in results)
    assert _hybrid_alerts(db_session) == []


def test_switching_brute_force_to_shadow_keeps_it_as_evidence_but_stops_it_forcing_an_alert(db_session):
    """Shadow vẫn là bằng chứng có trọng số nhưng không ép cảnh báo."""
    db_session.add(RuleOverride(rule_id="brute_force", mode="shadow", updated_by="test"))
    db_session.commit()
    user = _user(db_session)
    results = [_login("alice", user.id, success=False, minutes=i * 0.5) for i in range(5)]
    assert all(r.hybrid_action == "allow" for r in results)
    assert 0 < results[-1].hybrid_risk_score < _bands().alert_at  # vẫn góp phần trọng số của nó vào điểm


def test_ten_failures_across_five_names_from_one_ip_alert_through_credential_stuffing(db_session):
    names = [f"ghost{i}" for i in range(5)]
    results = [_login(names[i % 5], None, success=False, minutes=i * 0.25) for i in range(10)]
    assert all(r.hybrid_action == "allow" for r in results[:9]) and results[-1].hybrid_action == "alert"
    (alert,) = _hybrid_alerts(db_session)
    assert alert.rule_id == "credential_stuffing"


def test_a_success_right_after_five_failures_requires_step_up(db_session):
    user = _user(db_session)
    for i in range(5):
        _login("alice", user.id, success=False, minutes=i * 0.5)
    result = _login("alice", user.id, success=True, minutes=3)
    assert result.hybrid_action == "step_up" and result.hybrid_risk_score == _bands().step_up_at

    (alert,) = _hybrid_alerts(db_session)  # gộp với cảnh báo dò mật khẩu ngay trước đó, mức tăng lên step_up
    assert alert.rule_id == "success_after_failures" and alert.occurrence_count == 2 and alert.explanation["action"] == "step_up"


def test_hanoi_then_the_us_five_minutes_later_alerts_and_carries_both_points_for_the_map(db_session):
    from app.detection.geoip import lookup_ip

    if lookup_ip(HANOI_FPT_IP) is None or lookup_ip(GOOGLE_US_IP) is None:
        pytest.skip("cần GeoIP (GeoLite2-City) để có toạ độ")
    user = _user(db_session)
    _login("alice", user.id, success=True, ip=HANOI_FPT_IP)
    result = _login("alice", user.id, success=True, minutes=5, ip=GOOGLE_US_IP)
    assert result.hybrid_action in ("alert", "step_up", "lock")

    (alert,) = _hybrid_alerts(db_session)
    assert alert.rule_id == "impossible_travel"
    # Hai đầu đường bay nằm trong bằng chứng của cảnh báo và payload WebSocket.
    hanoi, us = lookup_ip(HANOI_FPT_IP), lookup_ip(GOOGLE_US_IP)
    travel = alert.explanation["evidence"]["impossible_travel"]
    assert (travel["previous_latitude"], travel["previous_longitude"]) == (hanoi.latitude, hanoi.longitude)
    assert (travel["latitude"], travel["longitude"]) == (us.latitude, us.longitude)
    (payload,) = result.alert_payloads
    assert payload["explanation"]["evidence"]["impossible_travel"] == travel


def test_every_login_carries_exactly_one_score_and_one_action(db_session):
    """Mỗi lần đăng nhập có đúng một điểm và một hành động."""
    user = _user(db_session)
    _login("alice", user.id, success=True)
    _login("ghost", None, success=False, minutes=1)
    events = db_session.query(LoginEvent).all()
    assert len(events) == 2 and all(e.hybrid_risk_score is not None and e.hybrid_action is not None for e in events)
    assert not hasattr(LoginEvent, "risk_score") and not hasattr(LoginEvent, "ml_anomaly_score")


