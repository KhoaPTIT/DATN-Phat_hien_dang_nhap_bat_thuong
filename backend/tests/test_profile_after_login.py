"""Hồ sơ tài khoản (thiết bị quen, vị trí quen, giờ quen) chỉ được bổ sung từ lần đăng nhập thật sự vào được.

Lần đúng mật khẩu nhưng bị khoá không được làm máy của người thử thành "thiết bị quen" (nếu không, kẻ đoán trúng mật khẩu
bị khoá xong quay lại sẽ không còn tín hiệu "thiết bị mới"). Lần phải xác thực thêm chỉ được ghi sau khi nhập đúng mã OTP."""

from app.detection import hybrid_runtime
from app.detection.hybrid import Contribution, RiskResult
from app.models import KnownDevice, User, UserBaseline
from app.security import hash_password

PASSWORD = "CorrectHorse123"
CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"


def _create_user(db_session, username="alice"):
    user = User(username=username, password_hash=hash_password(PASSWORD))
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def _force_action(monkeypatch, action, score=60):
    engine = hybrid_runtime.get_engine()
    result = RiskResult(
        score=score, action=action, probability=score / 100, ml_probability=None, rule_probability=score / 100,
        reputation_probability=0.0, overridden_by=None,
        contributions=(Contribution(source="test", label="ép hành động cho test", weight=score / 100, group="rule"),),
    )
    monkeypatch.setattr(engine, "evaluate", lambda features, hits, **kwargs: result)


def _login(client):
    return client.post("/login", json={"username": "alice", "password": PASSWORD}, headers={"user-agent": CHROME_UA})


def _profile(db_session, user):
    db_session.expire_all()
    devices = db_session.query(KnownDevice).filter(KnownDevice.user_id == user.id).all()
    baseline = db_session.query(UserBaseline).filter(UserBaseline.user_id == user.id).first()
    return devices, (baseline.successful_login_count if baseline else 0)


def test_an_allowed_login_adds_its_device_to_the_profile(client, db_session, monkeypatch):
    user = _create_user(db_session)
    _force_action(monkeypatch, "allow", score=5)

    assert _login(client).json()["success"] is True

    devices, count = _profile(db_session, user)
    assert [d.user_agent for d in devices] == [CHROME_UA] and count == 1


def test_an_alerted_login_still_gets_in_and_is_added_to_the_profile(client, db_session, monkeypatch):
    user = _create_user(db_session)
    _force_action(monkeypatch, "alert", score=40)

    assert _login(client).json()["success"] is True

    devices, count = _profile(db_session, user)
    assert len(devices) == 1 and count == 1


def test_a_locked_login_with_the_right_password_does_not_make_its_device_known(client, db_session, monkeypatch):
    user = _create_user(db_session)
    _force_action(monkeypatch, "lock", score=80)

    assert _login(client).status_code == 423

    devices, count = _profile(db_session, user)
    assert devices == [] and count == 0


def test_a_step_up_login_is_added_to_the_profile_only_after_the_right_otp(client, db_session, monkeypatch):
    user = _create_user(db_session)
    _force_action(monkeypatch, "step_up")
    login = _login(client).json()
    assert login["step_up_required"] is True
    assert _profile(db_session, user) == ([], 0)

    wrong = "000000" if login["demo_otp_code"] != "000000" else "111111"
    assert client.post("/login/verify-otp", json={"challenge_id": login["challenge_id"], "code": wrong}).json()["success"] is False
    assert _profile(db_session, user) == ([], 0)

    verified = client.post("/login/verify-otp", json={"challenge_id": login["challenge_id"], "code": login["demo_otp_code"]})
    assert verified.json()["success"] is True

    devices, count = _profile(db_session, user)
    assert [d.user_agent for d in devices] == [CHROME_UA] and count == 1


def test_the_pipeline_tells_the_scorer_whether_the_password_was_correct(client, db_session, monkeypatch):
    """Mật khẩu đúng thì bộ chấm chỉ được khoá khi có bằng chứng mạnh (hybrid/combine.py); pipeline phải truyền đúng cờ."""
    _create_user(db_session)
    engine = hybrid_runtime.get_engine()
    real_evaluate = engine.evaluate
    seen = []
    monkeypatch.setattr(engine, "evaluate", lambda *args, **kwargs: seen.append(kwargs.get("password_ok")) or real_evaluate(*args, **kwargs))

    client.post("/login", json={"username": "alice", "password": "sai-mat-khau"}, headers={"user-agent": CHROME_UA})
    _login(client)

    assert seen == [False, True]

