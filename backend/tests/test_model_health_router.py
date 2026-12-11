"""GET /model-health: phiên bản mô hình và độ trôi PSI; chạy chậm nên chỉ có vài test."""

from datetime import datetime, timezone

from app.models import Admin, ModelRegistryEntry
from app.security import hash_password

ADMIN_PASSWORD = "MatKhauQuanTri123!"


def _admin_token(db_session, client):
    db_session.add(Admin(username="admin", password_hash=hash_password(ADMIN_PASSWORD)))
    db_session.commit()
    login = client.post("/admin/login", json={"username": "admin", "password": ADMIN_PASSWORD})
    return login.json()["access_token"]


def test_requires_admin_auth(client):
    assert client.get("/model-health").status_code == 401


def test_returns_registered_versions_and_a_drift_summary(client, db_session):
    """Dùng tên/phiên bản riêng để không đụng UNIQUE(name, version) với hàng `hybrid_cp2` tự đăng ký lúc startup."""
    token = _admin_token(db_session, client)
    db_session.add(ModelRegistryEntry(
        name="test_model", version="v1", artifact_path="x.joblib", is_active=False, trained_at=datetime.now(timezone.utc),
    ))
    db_session.commit()

    response = client.get("/model-health", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 200
    body = response.json()
    by_name = {v["name"]: v for v in body["versions"]}
    assert "test_model" in by_name and by_name["test_model"]["version"] == "v1" and by_name["test_model"]["is_active"] is False
    # DB test không có login_events thật nên PSI bị đánh dấu low_confidence.
    assert body["drift_low_confidence"] is True
    assert body["drift_n_current"] == 0
    assert isinstance(body["drift_top_features"], list) and len(body["drift_top_features"]) > 0
    # Trôi so trên chính hệ thống; khoảng cách tới RBA tách riêng.
    assert body["drift_n_reference"] == 0 and body["drift_reference_from"] is None
    # Không có bộ RBA thì endpoint vẫn trả 200, chỉ phần này trống.
    from ml.rba.build_features import MODEL_TABLE_PARQUET

    if MODEL_TABLE_PARQUET.is_file():
        assert body["rba_gap_n_reference"] > 0 and len(body["rba_gap_top_features"]) > 0
    else:
        assert body["rba_gap_n_reference"] == 0 and body["rba_gap_top_features"] == []
    assert "score_drift" in body and "domain_shift" in body
