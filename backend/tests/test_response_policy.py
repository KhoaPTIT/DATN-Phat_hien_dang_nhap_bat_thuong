"""Chính sách phản ứng theo kết quả mật khẩu, đi qua HTTP thật và bộ gộp thật (`combine_risk`), chỉ cố định xác suất của
mô hình: mật khẩu đúng thì tối đa hỏi OTP; mật khẩu sai mà ở mức xác thực thêm thì khoá IP nguồn, không khoá tài khoản."""

from app.detection import hybrid_runtime
from app.detection.hybrid.calibration import RuleWeights
from app.detection.hybrid.combine import combine_risk
from app.models import BlocklistEntry, User
from app.security import hash_password

PASSWORD = "CorrectHorse123"
CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
ATTACKER_IP = "203.0.113.77"


def _setup(db_session, monkeypatch, ml_probability):
    db_session.add(User(username="alice", password_hash=hash_password(PASSWORD)))
    db_session.commit()
    monkeypatch.setattr("app.routers.auth.resolve_client_ip", lambda request: ATTACKER_IP)
    engine = hybrid_runtime.get_engine()
    monkeypatch.setattr(
        engine, "evaluate",
        lambda features, hits, **kw: combine_risk(
            ml_probability=ml_probability, hits=[], weights=RuleWeights(), bands=engine.profile.bands, password_ok=kw.get("password_ok"),
        ),
    )


def _login(client, password):
    return client.post("/login", json={"username": "alice", "password": password}, headers={"user-agent": CHROME_UA})


def test_a_wrong_password_at_step_up_locks_the_source_ip_not_the_account(client, db_session, monkeypatch):
    _setup(db_session, monkeypatch, ml_probability=0.6)  # 60: mức xác thực thêm

    assert _login(client, "sai-mat-khau").status_code == 401

    blocks = {(b.kind, b.value) for b in db_session.query(BlocklistEntry).all()}
    assert blocks == {("ip", ATTACKER_IP)}  # tài khoản alice (nạn nhân) không bị khoá
    assert _login(client, PASSWORD).status_code == 423  # nguồn tấn công bị chặn ngay ở cửa


def test_a_correct_password_at_the_same_risk_is_asked_for_an_otp(client, db_session, monkeypatch):
    _setup(db_session, monkeypatch, ml_probability=0.6)

    body = _login(client, PASSWORD).json()

    assert body["step_up_required"] is True
    assert db_session.query(BlocklistEntry).count() == 0


def test_a_wrong_password_scored_at_lock_still_locks_only_the_ip_so_the_owner_can_log_in(client, db_session, monkeypatch):
    """Kẻ xấu gõ sai vài lần bằng script (điểm vượt ngưỡng khoá) không được làm chủ tài khoản bị khoá."""
    _setup(db_session, monkeypatch, ml_probability=0.9)  # 90: mức khoá

    assert _login(client, "sai-mat-khau").status_code == 401
    assert {(b.kind, b.value) for b in db_session.query(BlocklistEntry).all()} == {("ip", ATTACKER_IP)}

    monkeypatch.setattr("app.routers.auth.resolve_client_ip", lambda request: "198.51.100.20")  # chủ tài khoản, IP khác
    owner = _login(client, PASSWORD)
    assert owner.status_code == 200 and owner.json()["step_up_required"] is True  # không bị chặn; rủi ro cao nên hỏi OTP

