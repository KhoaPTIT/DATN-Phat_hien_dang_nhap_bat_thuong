"""Mô hình địa lý-thời gian là nguồn `ml_geo` của hybrid và có cổng cold-start, kiểm qua pipeline thật.

Dùng hồ sơ dự phòng và một mô hình giả luôn gắn cờ, nên mọi cảnh báo chỉ có thể đến từ `ml_geo`.
"""

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from app.detection import hybrid_runtime
from app.detection.alert_intelligence import GEO_FAMILY
from app.detection.hybrid import GEO_LABEL, geo_probability
from app.detection.pipeline import run_detection_pipeline
from app.models import Alert, User
from ml.attack_scenarios import CHROME_UA, HANOI_FPT_IP

BASE = datetime(2026, 3, 2, 9, 0, 0, tzinfo=timezone.utc)
MARGIN = 0.05  # biên độ > 0: mô hình gắn cờ
SLOPE = 40.0


@pytest.fixture(autouse=True)
def flagging_geo_model(monkeypatch):
    monkeypatch.setattr(hybrid_runtime, "_engine", hybrid_runtime.HybridEngine())  # hồ sơ dự phòng: không ML, ngưỡng 40/65/85
    monkeypatch.setattr("app.detection.pipeline.ml_model.predict", lambda features: {"is_anomaly": True, "anomaly_score": 0.7, "margin": MARGIN})
    monkeypatch.setattr("app.detection.pipeline.ml_model.geo_slope", lambda: SLOPE)
    monkeypatch.setattr("app.detection.pipeline.ml_model.cold_start_min_successes", lambda: 5)
    monkeypatch.setattr("app.detection.pipeline.ml_model.explain", lambda features: "vị trí mới ↑")


def _user(db, name="newbie"):
    user = User(username=name, password_hash="x")
    db.add(user)
    db.commit()
    return user


def _daily_logins(user, days):
    """Mỗi ngày một lần thành công, cùng giờ, cùng mạng, cùng trình duyệt."""
    return [
        asyncio.run(run_detection_pipeline(username=user.username, user_id=user.id, success=True, ip=HANOI_FPT_IP, user_agent=CHROME_UA, timestamp=BASE + timedelta(days=d)))
        for d in range(days)
    ]


def test_the_first_logins_of_a_new_account_are_not_scored_even_when_the_model_flags_them(db_session, monkeypatch):
    """Dưới cổng cold-start mô hình không được gọi."""
    calls = []
    monkeypatch.setattr("app.detection.pipeline.ml_model.predict", lambda features: calls.append(features) or {"is_anomaly": True, "anomaly_score": 0.7, "margin": MARGIN})
    user = _user(db_session)
    results = _daily_logins(user, 5)  # 0..4 lần thành công trước đó: dưới cổng

    assert [r.hybrid_action for r in results] == ["allow"] * 5
    assert db_session.query(Alert).count() == 0
    assert calls == []
    assert len(_daily_logins(_user(db_session, "veteran"), 6)) == 6 and len(calls) == 1  # qua cổng ở lần thứ 6: được chấm


def test_past_the_gate_a_flagged_login_becomes_one_hybrid_alert_with_the_ml_geo_source(db_session):
    user = _user(db_session)
    results = _daily_logins(user, 6)  # lần thứ 6: đã có 5 lần thành công trước đó

    bands = hybrid_runtime.get_engine().profile.bands
    expected = geo_probability(MARGIN, SLOPE, bands)
    assert results[-1].hybrid_action == "alert" and results[-1].hybrid_risk_score == round(expected * 100)

    (alert,) = db_session.query(Alert).all()  # chỉ một cảnh báo
    assert alert.attack_family == GEO_FAMILY
    assert alert.rule_id is None  # `rule_id` chỉ lấy từ bằng chứng luật/danh tiếng
    (geo,) = [c for c in alert.explanation["contributions"] if c["source"] == "ml_geo"]
    assert geo["group"] == "ml" and geo["label"] == f"{GEO_LABEL}: vị trí mới ↑"  # vẫn có phần diễn giải của mô hình
    assert "vị trí mới ↑" in alert.message


def test_alone_the_geo_model_can_only_alert_never_step_up_or_lock(db_session, monkeypatch):
    monkeypatch.setattr("app.detection.pipeline.ml_model.predict", lambda features: {"is_anomaly": True, "anomaly_score": 0.99, "margin": 10.0})
    user = _user(db_session)
    results = _daily_logins(user, 6)
    assert results[-1].hybrid_action == "alert"


def test_a_model_trained_before_mr22_is_not_used_as_evidence(db_session, monkeypatch):
    """meta.json không có độ dốc hiệu chỉnh thì bỏ qua tầng 3."""
    monkeypatch.setattr("app.detection.pipeline.ml_model.geo_slope", lambda: None)
    user = _user(db_session)
    results = _daily_logins(user, 6)
    assert [r.hybrid_action for r in results] == ["allow"] * 6
    assert db_session.query(Alert).count() == 0


def test_an_unflagged_login_past_the_gate_adds_only_weak_evidence(db_session, monkeypatch):
    monkeypatch.setattr("app.detection.pipeline.ml_model.predict", lambda features: {"is_anomaly": False, "anomaly_score": 0.4, "margin": -0.1})
    user = _user(db_session)
    results = _daily_logins(user, 6)
    assert results[-1].hybrid_action == "allow"
    assert results[-1].hybrid_risk_score < hybrid_runtime.get_engine().profile.bands.alert_at
    assert db_session.query(Alert).count() == 0


def test_a_relogin_from_the_same_device_and_ip_right_after_a_success_is_not_rescored(db_session, monkeypatch):
    """Đăng nhập lại cùng IP, cùng thiết bị trong 30 phút thì không chấm lại; đổi thiết bị, IP hoặc quá 30 phút thì chấm."""
    calls = []
    monkeypatch.setattr("app.detection.pipeline.ml_model.predict", lambda features: calls.append(features) or {"is_anomaly": True, "anomaly_score": 0.7, "margin": MARGIN})
    user = _user(db_session)
    _daily_logins(user, 6)  # lần thứ 6 qua cổng cold-start -> 1 lần chấm
    assert len(calls) == 1
    last_day = BASE + timedelta(days=5)

    def login(minutes, ip=HANOI_FPT_IP, ua=CHROME_UA):
        return asyncio.run(run_detection_pipeline(username=user.username, user_id=user.id, success=True, ip=ip, user_agent=ua, timestamp=last_day + timedelta(minutes=minutes)))

    assert login(2).hybrid_action == "allow" and len(calls) == 1  # cùng phiên: không chấm
    login(4, ua="Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1")
    assert len(calls) == 2  # thiết bị khác: chấm
    login(5, ip="203.162.4.191")
    assert len(calls) == 3  # IP khác: chấm
    login(5 + 40, ip="203.162.4.191")
    assert len(calls) == 4  # quá 30 phút sau lần thành công gần nhất: chấm
