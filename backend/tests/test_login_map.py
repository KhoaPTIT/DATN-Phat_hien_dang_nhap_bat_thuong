"""GET /login-events/map — dữ liệu bản đồ giám sát đăng nhập: chỉ điểm có toạ độ GeoIP hợp lệ của IP công cộng, mức rủi
ro theo ngưỡng hành động đang dùng, bộ lọc, và đường di chuyển bất khả thi dựng lại từ HAI lần thử thật."""

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from app.detection import hybrid_runtime
from app.detection.pipeline import run_detection_pipeline
from app.models import Admin, Alert, LoginEvent, User
from app.routers.login_map import has_valid_coordinates, is_public_ip
from app.security import hash_password
from ml.attack_scenarios import CHROME_UA, GOOGLE_US_IP, HANOI_FPT_IP

ADMIN_PASSWORD = "MatKhauQuanTri123!"
HANOI = (21.0285, 105.8542)
SYDNEY = (-33.8688, 151.2093)


def _headers(client, db_session):
    db_session.add(Admin(username="admin", password_hash=hash_password(ADMIN_PASSWORD)))
    db_session.commit()
    token = client.post("/admin/login", json={"username": "admin", "password": ADMIN_PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _bands():
    return hybrid_runtime.get_engine().profile.bands


def _user(db, name="alice"):
    user = User(username=name, password_hash="x")
    db.add(user)
    db.commit()
    return user


def _event(db, user, *, ip="14.161.1.1", coords=HANOI, success=True, score=10, action="allow", minutes_ago=5, synthetic=False, name=None):
    lat, lon = coords if coords else (None, None)
    event = LoginEvent(
        user_id=user.id if user else None, attempted_username=name or (user.username if user else "ghost"), success=success,
        ip_address=ip, country="VN" if coords else None, city="Hà Nội" if coords else None, latitude=lat, longitude=lon,
        hybrid_risk_score=score, hybrid_action=action, is_synthetic=synthetic,
        created_at=datetime.now(timezone.utc) - timedelta(minutes=minutes_ago),
    )
    db.add(event)
    db.commit()
    return event


def _map(client, headers, **params):
    response = client.get("/login-events/map", params=params, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def test_requires_admin(client):
    assert client.get("/login-events/map").status_code == 401


def test_public_ip_and_coordinate_checks():
    assert is_public_ip("14.161.1.1") and is_public_ip("8.8.8.8") and is_public_ip("2001:4860:4860::8888")
    for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.2", "172.16.0.1", "169.254.1.1", "::1", "203.0.113.10", "unknown", "", None):
        assert not is_public_ip(ip)
    assert has_valid_coordinates(*HANOI)
    assert not has_valid_coordinates(None, 1.0) and not has_valid_coordinates(0.0, 0.0) and not has_valid_coordinates(91.0, 0.0)


def test_only_located_public_attempts_become_points_failed_ones_included(client, db_session):
    headers = _headers(client, db_session)
    alice = _user(db_session)
    ok = _event(db_session, alice)
    failed = _event(db_session, alice, success=False, ip="8.8.8.8", coords=(37.751, -97.822))
    _event(db_session, alice, ip="127.0.0.1", coords=HANOI)  # localhost có toạ độ (dữ liệu sai): không thành điểm
    _event(db_session, alice, ip="192.168.1.10", coords=HANOI)
    _event(db_session, alice, ip="14.161.1.1", coords=None)  # GeoIP không tìm thấy: không có điểm

    body = _map(client, headers)

    assert sorted(p["id"] for p in body["points"]) == sorted([ok.id, failed.id])
    assert body["without_location"] == 3
    assert {p["id"]: p["success"] for p in body["points"]} == {ok.id: True, failed.id: False}
    assert body["action_bands"]["alert_at"] == _bands().alert_at


def test_risk_level_uses_the_engine_action_bands(client, db_session):
    headers = _headers(client, db_session)
    alice = _user(db_session)
    b = _bands()
    normal = _event(db_session, alice, score=b.alert_at - 1)
    suspicious = _event(db_session, alice, score=b.alert_at, action="alert")
    danger = _event(db_session, alice, score=b.step_up_at, action="step_up")
    unscored = _event(db_session, alice, score=None, action=None)

    levels = {p["id"]: p["risk_level"] for p in _map(client, headers)["points"]}
    assert levels == {normal.id: "normal", suspicious.id: "suspicious", danger.id: "danger", unscored.id: None}

    only_danger = _map(client, headers, risk_level="danger")["points"]
    assert [p["id"] for p in only_danger] == [danger.id]
    assert client.get("/login-events/map", params={"risk_level": "high"}, headers=headers).status_code == 422


def test_time_window_success_and_search_filters(client, db_session):
    headers = _headers(client, db_session)
    alice, bob = _user(db_session), _user(db_session, "bob")
    recent = _event(db_session, alice, minutes_ago=10)
    day_old = _event(db_session, alice, minutes_ago=60 * 5)
    old = _event(db_session, bob, minutes_ago=60 * 24 * 3, success=False, ip="8.8.8.8")

    assert [p["id"] for p in _map(client, headers, hours=1)["points"]] == [recent.id]
    assert {p["id"] for p in _map(client, headers, hours=24)["points"]} == {recent.id, day_old.id}
    assert {p["id"] for p in _map(client, headers, hours=0)["points"]} == {recent.id, day_old.id, old.id}
    assert [p["id"] for p in _map(client, headers, hours=0, success=False)["points"]] == [old.id]
    assert [p["id"] for p in _map(client, headers, hours=0, search="8.8.8")["points"]] == [old.id]
    assert [p["id"] for p in _map(client, headers, hours=0, search="BOB")["points"]] == [old.id]


def test_limit_and_truncated_flag(client, db_session):
    headers = _headers(client, db_session)
    alice = _user(db_session)
    ids = [_event(db_session, alice, minutes_ago=m).id for m in (1, 2, 3)]
    body = _map(client, headers, limit=2)
    assert [p["id"] for p in body["points"]] == ids[:2] and body["truncated"] is True
    assert _map(client, headers, limit=5)["truncated"] is False


def test_flagged_attempt_carries_its_incident_behaviors(client, db_session):
    headers = _headers(client, db_session)
    alice = _user(db_session)
    flagged = _event(db_session, alice, score=70, action="step_up", minutes_ago=3)
    calm = _event(db_session, alice, minutes_ago=1)
    alert = Alert(
        login_event_id=flagged.id, user_id=alice.id, severity="high", risk_score=70, message="x", status="open",
        last_seen_at=flagged.created_at, explanation={"contributions": [{"source": "new_country", "label": "Quốc gia mới", "weight": 0.4, "group": "rule"}]},
    )
    db_session.add(alert)
    db_session.commit()

    points = {p["id"]: p for p in _map(client, headers)["points"]}
    assert points[flagged.id]["alert_id"] == alert.id and points[flagged.id]["behaviors"] == ["Quốc gia mới"]
    assert points[calm.id]["alert_id"] is None and points[calm.id]["behaviors"] == []


def _travel_alert(db, user, first, *, evidence):
    alert = Alert(
        login_event_id=first.id, user_id=user.id, severity="medium", risk_score=55, message="x", status="open",
        last_seen_at=datetime.now(timezone.utc), explanation={"contributions": [], "evidence": {"impossible_travel": evidence}},
    )
    db.add(alert)
    db.commit()
    return alert


def test_travel_line_is_built_from_the_two_real_attempts(client, db_session):
    headers = _headers(client, db_session)
    alice = _user(db_session)
    origin = _event(db_session, alice, coords=HANOI, minutes_ago=10)
    destination = _event(db_session, alice, ip="203.119.101.100", coords=SYDNEY, score=55, action="alert", minutes_ago=5)
    alert = _travel_alert(db_session, alice, destination, evidence={
        "distance_km": 7700.0, "elapsed_minutes": 5.0, "speed_kmh": 92400.0,
        "previous_latitude": HANOI[0], "previous_longitude": HANOI[1], "latitude": SYDNEY[0], "longitude": SYDNEY[1],
    })

    (travel,) = _map(client, headers)["travels"]
    assert travel["alert_id"] == alert.id and travel["username"] == "alice"
    assert travel["origin"]["login_event_id"] == origin.id and travel["destination"]["login_event_id"] == destination.id
    assert travel["origin"]["ip_address"] == "14.161.1.1" and travel["destination"]["ip_address"] == "203.119.101.100"
    assert (travel["distance_km"], travel["elapsed_minutes"], travel["speed_kmh"]) == (7700.0, 5.0, 92400.0)
    assert travel["risk_score"] == 55

    # Bộ lọc áp lên cả đường bay
    assert _map(client, headers, success=False)["travels"] == []
    assert _map(client, headers, risk_level="normal")["travels"] == []
    assert len(_map(client, headers, search="203.119")["travels"]) == 1


def test_no_fake_line_when_the_evidence_does_not_match_stored_attempts(client, db_session):
    headers = _headers(client, db_session)
    alice = _user(db_session)
    _event(db_session, alice, coords=(10.0, 106.0), minutes_ago=10)  # lần thử trước KHÔNG ở toạ độ bằng chứng ghi
    destination = _event(db_session, alice, coords=SYDNEY, score=55, action="alert", minutes_ago=5)
    _travel_alert(db_session, alice, destination, evidence={
        "previous_latitude": HANOI[0], "previous_longitude": HANOI[1], "latitude": SYDNEY[0], "longitude": SYDNEY[1],
    })
    lone = _user(db_session, "carol")
    only = _event(db_session, lone, coords=SYDNEY, minutes_ago=5)
    _travel_alert(db_session, lone, only, evidence={"latitude": SYDNEY[0], "longitude": SYDNEY[1]})  # thiếu điểm đầu

    assert _map(client, headers)["travels"] == []


def test_end_to_end_impossible_travel_from_the_real_pipeline(client, db_session, monkeypatch):
    """Hai lần đăng nhập thật qua pipeline (Hà Nội rồi Mỹ sau 5 phút) -> bản đồ có hai điểm và một đường nối."""
    from app.detection.geoip import lookup_ip

    if lookup_ip(HANOI_FPT_IP) is None or lookup_ip(GOOGLE_US_IP) is None:
        pytest.skip("cần GeoIP (GeoLite2-City) để có toạ độ")
    monkeypatch.setattr(hybrid_runtime, "_engine", hybrid_runtime.HybridEngine())
    monkeypatch.setattr("app.detection.pipeline.ml_model.predict", lambda features: None)
    headers = _headers(client, db_session)
    alice = _user(db_session)
    start = datetime.now(timezone.utc) - timedelta(minutes=30)
    for minutes, ip in ((0, HANOI_FPT_IP), (5, GOOGLE_US_IP)):
        asyncio.run(run_detection_pipeline(
            username="alice", user_id=alice.id, success=True, ip=ip, user_agent=CHROME_UA, timestamp=start + timedelta(minutes=minutes),
        ))

    body = _map(client, headers)
    assert len(body["points"]) == 2
    (travel,) = body["travels"]
    assert travel["origin"]["ip_address"] == HANOI_FPT_IP and travel["destination"]["ip_address"] == GOOGLE_US_IP
    assert travel["speed_kmh"] > 900
