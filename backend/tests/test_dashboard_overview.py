"""GET /dashboard/overview, thẻ số, biểu đồ chấm và bản đồ của dashboard đọc chung một cửa sổ thời gian."""

from datetime import datetime, timedelta, timezone

from app.models import Admin, AuditLog, BlocklistEntry, LoginEvent
from app.security import hash_password

ADMIN_PASSWORD = "MatKhauQuanTri123!"


def _admin_headers(client, db_session):
    db_session.add(Admin(username="admin", password_hash=hash_password(ADMIN_PASSWORD)))
    db_session.commit()
    token = client.post("/admin/login", json={"username": "admin", "password": ADMIN_PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _event(minutes_ago, *, action, score, success=False, username="alice", ip="203.0.113.5", lat=None, lon=None, synthetic=False):
    return LoginEvent(
        attempted_username=username, success=success, ip_address=ip, hybrid_action=action, hybrid_risk_score=score,
        latitude=lat, longitude=lon, city="Hanoi" if lat is not None else None, country="VN" if lat is not None else None,
        is_synthetic=synthetic, created_at=datetime.now(timezone.utc) - timedelta(minutes=minutes_ago),
    )


def test_requires_admin(client):
    assert client.get("/dashboard/overview").status_code == 401


def test_window_must_be_between_5_minutes_and_7_days(client, db_session):
    headers = _admin_headers(client, db_session)
    assert client.get("/dashboard/overview", params={"minutes": 4}, headers=headers).status_code == 422
    assert client.get("/dashboard/overview", params={"minutes": 10081}, headers=headers).status_code == 422


def test_counts_only_real_attempts_inside_the_window_by_decided_action(client, db_session):
    """Lịch sử giả lập nạp sẵn không vào các thẻ số (không qua bộ chấm điểm), chỉ đếm riêng."""
    headers = _admin_headers(client, db_session)
    db_session.add_all([
        _event(1, action="allow", score=5, success=True),
        _event(2, action="alert", score=40),
        _event(3, action="step_up", score=60, success=True),
        _event(4, action="lock", score=75),
        _event(5, action="lock", score=72),
        _event(6, action=None, score=None),  # lần thử thật nhưng khối chấm điểm lỗi
        _event(7, action=None, score=None, success=True, synthetic=True),  # lịch sử giả lập nạp sẵn
        _event(8, action=None, score=None, success=False, synthetic=True),
        _event(90, action="lock", score=99),  # ngoài cửa sổ 60 phút
    ])
    db_session.commit()

    body = client.get("/dashboard/overview", params={"minutes": 60}, headers=headers).json()

    assert body["window_minutes"] == 60
    assert body["totals"] == {
        "attempts": 6, "failed": 4, "allow": 1, "alert": 1, "step_up": 1, "lock": 2, "unscored": 1, "synthetic_history": 2,
        "rejected_while_blocked": 0,
    }
    assert body["action_bands"]["alert_at"] < body["action_bands"]["step_up_at"] < body["action_bands"]["lock_at"]


def test_counts_attempts_rejected_at_the_door_while_blocked(client, db_session):
    """Lần thử bị trả 423 không có hàng login_events, chỉ đếm được từ audit_log."""
    headers = _admin_headers(client, db_session)
    db_session.add_all([
        AuditLog(actor="system", action="reject_blocked_login", target_type="blocklist", detail={"ip": "203.0.113.5"}),
        AuditLog(actor="system", action="reject_blocked_login", target_type="blocklist", detail={"ip": "203.0.113.5"}),
        AuditLog(actor="admin", action="unlock", target_type="blocklist", detail={}),
    ])
    db_session.commit()

    body = client.get("/dashboard/overview", headers=headers).json()
    assert body["totals"]["rejected_while_blocked"] == 2


def test_active_blocks_exclude_expired_entries(client, db_session):
    headers = _admin_headers(client, db_session)
    now = datetime.now(timezone.utc)
    db_session.add_all([
        BlocklistEntry(kind="ip", value="203.0.113.5", added_by="system", expires_at=now + timedelta(minutes=30)),
        BlocklistEntry(kind="username", value="alice", added_by="system", expires_at=now + timedelta(minutes=10)),
        BlocklistEntry(kind="asn", value="64500", added_by="admin", expires_at=None),  # vĩnh viễn
        BlocklistEntry(kind="ip", value="198.51.100.7", added_by="system", expires_at=now - timedelta(minutes=1)),  # đã hết hạn
    ])
    db_session.commit()

    body = client.get("/dashboard/overview", headers=headers).json()
    assert body["active_blocks"] == {"total": 3, "ip": 1, "username": 1, "other": 1}


def test_points_are_individual_attempts_in_time_order_with_location(client, db_session):
    headers = _admin_headers(client, db_session)
    db_session.add_all([
        _event(1, action="lock", score=72, username="support", lat=21.03, lon=105.85),
        _event(10, action="allow", score=3, success=True, username="user020"),
    ])
    db_session.commit()

    points = client.get("/dashboard/overview", headers=headers).json()["points"]

    assert [p["username"] for p in points] == ["user020", "support"]  # cũ trước, mới sau
    assert points[0]["latitude"] is None
    assert points[1] | {"id": None, "created_at": None} == {
        "id": None, "created_at": None, "user_id": None, "username": "support", "ip_address": "203.0.113.5", "success": False, "score": 72,
        "action": "lock", "city": "Hanoi", "country": "VN", "latitude": 21.03, "longitude": 105.85,
    }


def test_points_are_capped_and_flagged_as_truncated(client, db_session, monkeypatch):
    monkeypatch.setattr("app.routers.dashboard.MAX_POINTS", 2)
    headers = _admin_headers(client, db_session)
    db_session.add_all([_event(m, action="alert", score=40 + m, username=f"u{m}") for m in (1, 2, 3)])
    db_session.commit()

    body = client.get("/dashboard/overview", headers=headers).json()
    assert body["points_truncated"] is True
    assert [p["username"] for p in body["points"]] == ["u2", "u1"]  # giữ các lần thử mới nhất
