"""Gửi OTP qua SMTP và các bảo đảm an toàn của bước xác thực thêm.

Không test nào gửi email thật: `smtplib.SMTP` được thay bằng `FakeSMTP`.
"""

from __future__ import annotations

import logging
import re
import smtplib
import time
from datetime import datetime, timedelta, timezone

import pytest

from app.config import Settings
from app.detection import hybrid_runtime
from app.detection.hybrid import Contribution, RiskResult
from app.detection.response_execution import OTP_MAX_ATTEMPTS, OTP_MAX_SENDS_PER_WINDOW, OTP_TTL
from app.models import AuditLog, LoginEvent, OtpChallenge, User
from app.otp_delivery import EMAIL_SUBJECT, build_otp_email, mask_email, resolve_recipient
from app.security import hash_password

PASSWORD = "CorrectHorse123"
CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
DEMO_INBOX = "demo.inbox@example.com"
SMTP_SECRET = "abcd efgh ijkl mnop"


class FakeSMTP:
    """Thay `smtplib.SMTP`: ghi lại các bước và thư, có thể giả lập lỗi kết nối/đăng nhập."""

    sent: list = []
    calls: list = []
    fail_with: BaseException | None = None
    delay: float = 0.0

    def __init__(self, host, port, timeout=None):
        FakeSMTP.calls.append(("connect", host, port, timeout))
        if FakeSMTP.delay:
            time.sleep(FakeSMTP.delay)
        if isinstance(FakeSMTP.fail_with, (OSError, smtplib.SMTPConnectError)):
            raise FakeSMTP.fail_with

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def ehlo(self):
        FakeSMTP.calls.append(("ehlo",))

    def starttls(self, context=None):
        FakeSMTP.calls.append(("starttls",))

    def login(self, username, password):
        FakeSMTP.calls.append(("login", username, password))
        if isinstance(FakeSMTP.fail_with, smtplib.SMTPAuthenticationError):
            raise FakeSMTP.fail_with

    def send_message(self, message):
        FakeSMTP.sent.append(message)


def _smtp_settings(**overrides) -> Settings:
    values = dict(
        app_env="development", jwt_secret_key="k" * 48, otp_delivery_mode="smtp", smtp_host="smtp.gmail.com", smtp_port=587,
        smtp_use_tls=True, smtp_username="sender@example.com", smtp_password=SMTP_SECRET, smtp_from_email="sender@example.com",
        otp_demo_recipient=DEMO_INBOX, smtp_timeout_seconds=5,
    )
    values.update(overrides)
    return Settings(_env_file=None, **values)


@pytest.fixture()
def smtp_mode(monkeypatch):
    """Bật chế độ smtp và thay smtplib.SMTP bằng FakeSMTP; trả hàm đổi cấu hình giữa chừng."""
    FakeSMTP.sent, FakeSMTP.calls, FakeSMTP.fail_with, FakeSMTP.delay = [], [], None, 0.0
    monkeypatch.setattr("smtplib.SMTP", FakeSMTP)

    def use(settings: Settings) -> Settings:
        for target in ("app.routers.auth.get_settings", "app.otp_delivery.get_settings", "app.detection.response_execution.get_settings"):
            monkeypatch.setattr(target, lambda: settings)
        return settings

    use(_smtp_settings())
    return use


def _create_user(db_session, username="alice", email=None):
    user = User(username=username, password_hash=hash_password(PASSWORD), email=email)
    db_session.add(user)
    db_session.commit()
    return user


def _force_action(monkeypatch, action, score=60):
    engine = hybrid_runtime.get_engine()
    result = RiskResult(
        score=score, action=action, probability=score / 100, ml_probability=None, rule_probability=score / 100,
        reputation_probability=0.0, overridden_by=None,
        contributions=(Contribution(source="test", label="ép hành động cho test", weight=score / 100, group="rule"),),
    )
    monkeypatch.setattr(engine, "evaluate", lambda features, hits, **kwargs: result)


def _login(client, username="alice", **extra):
    return client.post("/login", json={"username": username, "password": PASSWORD, **extra}, headers={"user-agent": CHROME_UA})


def _verify(client, body, code):
    return client.post("/login/verify-otp", json={"challenge_id": body["challenge_id"], "challenge_token": body["challenge_token"], "code": code})


def _resend(client, body):
    return client.post("/login/resend-otp", json={"challenge_id": body["challenge_id"], "challenge_token": body["challenge_token"]})


def _code_in(message) -> str:
    text = message.get_body(preferencelist=("plain",)).get_content()
    return re.search(r"^\s+(\d{6})\s*$", text, re.MULTILINE).group(1)


def _age_challenges(db_session, seconds):
    """Lùi thời điểm phát mọi mã về quá khứ để thử thời gian chờ gửi lại."""
    for challenge in db_session.query(OtpChallenge).all():
        challenge.created_at = challenge.created_at - timedelta(seconds=seconds)
    db_session.commit()


def test_a_normal_login_needs_no_otp_and_sends_no_email(client, db_session, smtp_mode):
    _create_user(db_session)

    body = _login(client).json()

    assert body["success"] is True and body["step_up_required"] is False
    assert FakeSMTP.sent == [] and db_session.query(OtpChallenge).count() == 0


def test_a_wrong_password_never_sends_an_otp(client, db_session, smtp_mode, monkeypatch):
    _create_user(db_session)
    _force_action(monkeypatch, "step_up")

    response = client.post("/login", json={"username": "alice", "password": "sai-mat-khau"})

    assert response.status_code == 401
    assert FakeSMTP.sent == [] and db_session.query(OtpChallenge).count() == 0


def test_an_anomalous_login_sends_the_otp_by_email_and_never_returns_or_logs_it(client, db_session, smtp_mode, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    _create_user(db_session)
    _force_action(monkeypatch, "step_up")

    response = _login(client)

    body = response.json()
    assert response.status_code == 200
    assert body["success"] is False and body["step_up_required"] is True and body["challenge_token"]
    assert body["demo_otp_code"] is None and body["otp_delivery_failed"] is False
    assert body["otp_sent_to"] == mask_email(DEMO_INBOX) == "de***x@example.com"
    assert DEMO_INBOX not in response.text

    # smtp.gmail.com:587 + STARTTLS, App Password đã bỏ dấu cách.
    assert len(FakeSMTP.sent) == 1
    assert ("connect", "smtp.gmail.com", 587, 5) in FakeSMTP.calls and ("starttls",) in FakeSMTP.calls
    assert ("login", "sender@example.com", SMTP_SECRET.replace(" ", "")) in FakeSMTP.calls
    message = FakeSMTP.sent[0]
    assert message["To"] == DEMO_INBOX and message["Subject"] == EMAIL_SUBJECT
    code = _code_in(message)

    assert code not in response.text  # không có trong response
    assert code not in caplog.text and SMTP_SECRET.replace(" ", "") not in caplog.text  # không có trong log
    audit = db_session.query(AuditLog).filter(AuditLog.action == "otp_sent").one()
    assert code not in str(audit.detail) and audit.detail["to"] == body["otp_sent_to"]
    challenge = db_session.query(OtpChallenge).one()
    assert code not in challenge.code_hash and challenge.code_hash.startswith("hmac-sha256$")


def test_the_emailed_code_completes_the_login_and_cannot_be_reused(client, db_session, smtp_mode, monkeypatch):
    _create_user(db_session)
    _force_action(monkeypatch, "step_up")
    body = _login(client).json()
    code = _code_in(FakeSMTP.sent[0])

    first = _verify(client, body, code).json()
    replay = _verify(client, body, code).json()

    assert first["success"] is True
    assert replay["success"] is False
    event = db_session.query(LoginEvent).one()
    db_session.refresh(event)
    assert event.authenticated is True


def test_a_wrong_code_is_rejected_and_attempts_are_limited(client, db_session, smtp_mode, monkeypatch):
    _create_user(db_session)
    _force_action(monkeypatch, "step_up")
    body = _login(client).json()
    code = _code_in(FakeSMTP.sent[0])
    wrong = "000000" if code != "000000" else "111111"

    for _ in range(OTP_MAX_ATTEMPTS):
        assert _verify(client, body, wrong).json()["success"] is False

    assert _verify(client, body, code).json()["success"] is False  # hết lượt: mã đúng cũng không dùng được


def test_an_expired_code_is_rejected(client, db_session, smtp_mode, monkeypatch):
    _create_user(db_session)
    _force_action(monkeypatch, "step_up")
    body = _login(client).json()
    code = _code_in(FakeSMTP.sent[0])
    challenge = db_session.query(OtpChallenge).one()
    challenge.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db_session.commit()

    assert _verify(client, body, code).json()["success"] is False


def test_a_challenge_cannot_be_used_without_the_session_token_of_the_login_that_created_it(client, db_session, smtp_mode, monkeypatch):
    _create_user(db_session)
    _force_action(monkeypatch, "step_up")
    body = _login(client).json()
    code = _code_in(FakeSMTP.sent[0])

    forged = {**body, "challenge_token": "0" * 64}
    assert _verify(client, forged, code).json()["success"] is False
    assert _resend(client, forged).json()["success"] is False
    # Token sai không tiêu lượt đoán, nếu không người ngoài có thể dò challenge_id để khoá tài khoản khác.
    assert db_session.query(OtpChallenge).one().attempts == 0
    assert _verify(client, body, code).json()["success"] is True


def test_logging_in_again_does_not_skip_the_otp_and_invalidates_the_previous_code(client, db_session, smtp_mode, monkeypatch):
    _create_user(db_session)
    _force_action(monkeypatch, "step_up")
    first = _login(client).json()
    first_code = _code_in(FakeSMTP.sent[0])

    second = _login(client).json()

    assert second["success"] is False and second["step_up_required"] is True  # vẫn phải OTP, không được cho vào
    assert len(FakeSMTP.sent) == 2
    assert _verify(client, first, first_code).json()["success"] is False  # mã cũ hết hiệu lực khi phát mã mới
    assert db_session.query(LoginEvent).filter(LoginEvent.authenticated.is_(True)).count() == 0
    assert _verify(client, second, _code_in(FakeSMTP.sent[1])).json()["success"] is True


def test_resend_is_throttled_then_issues_a_new_code_and_retires_the_old_one(client, db_session, smtp_mode, monkeypatch):
    _create_user(db_session)
    _force_action(monkeypatch, "step_up")
    body = _login(client).json()
    old_code = _code_in(FakeSMTP.sent[0])

    too_soon = _resend(client, body)
    assert too_soon.status_code == 429 and too_soon.json()["resend_after_seconds"] > 0
    assert len(FakeSMTP.sent) == 1

    _age_challenges(db_session, 61)
    resent = _resend(client, body)
    new_body = resent.json()

    assert resent.status_code == 200 and new_body["step_up_required"] is True
    assert new_body["challenge_id"] != body["challenge_id"] and new_body["demo_otp_code"] is None
    assert len(FakeSMTP.sent) == 2 and FakeSMTP.sent[1]["To"] == DEMO_INBOX
    new_code = _code_in(FakeSMTP.sent[1])
    assert _verify(client, body, old_code).json()["success"] is False
    assert _resend(client, body).json()["success"] is False  # phiên cũ đã bị thay thế, không gửi lại từ đó được nữa
    assert _verify(client, new_body, new_code).json()["success"] is True
    assert _resend(client, new_body).json()["success"] is False  # đã xác thực xong, không gửi lại nữa


def test_sending_is_capped_per_account_even_by_logging_in_again(client, db_session, smtp_mode, monkeypatch):
    _create_user(db_session)
    _force_action(monkeypatch, "step_up")
    for _ in range(OTP_MAX_SENDS_PER_WINDOW):
        assert _login(client).json()["step_up_required"] is True

    capped = _login(client)

    assert capped.status_code == 429 and capped.json()["success"] is False
    assert len(FakeSMTP.sent) == OTP_MAX_SENDS_PER_WINDOW


def test_the_client_cannot_choose_where_the_code_is_sent(client, db_session, smtp_mode, monkeypatch):
    _create_user(db_session)
    _force_action(monkeypatch, "step_up")
    body = _login(client, email="attacker@example.com", recipient="attacker@example.com").json()

    assert FakeSMTP.sent[0]["To"] == DEMO_INBOX
    _age_challenges(db_session, 61)
    response = client.post("/login/resend-otp", json={"challenge_id": body["challenge_id"], "challenge_token": body["challenge_token"],
                                                      "email": "attacker@example.com"})
    assert response.status_code == 422 and len(FakeSMTP.sent) == 1


@pytest.mark.parametrize("failure", [
    ConnectionRefusedError("không kết nối được"),
    smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted"),
])
def test_an_smtp_failure_is_reported_and_never_falls_back_to_mock_or_lets_the_login_through(client, db_session, smtp_mode, monkeypatch, caplog, failure):
    caplog.set_level(logging.DEBUG)
    _create_user(db_session)
    _force_action(monkeypatch, "step_up")
    FakeSMTP.fail_with = failure

    response = _login(client)

    body = response.json()
    assert body["success"] is False and body["step_up_required"] is True
    assert body["otp_delivery_failed"] is True and body["demo_otp_code"] is None
    assert "Không gửi được mã xác thực" in body["message"]
    assert "535" not in response.text and "Password" not in response.text  # không lộ phản hồi của máy chủ SMTP
    assert SMTP_SECRET.replace(" ", "") not in caplog.text
    assert db_session.query(AuditLog).filter(AuditLog.action == "otp_delivery_failed").count() == 1
    assert db_session.query(LoginEvent).filter(LoginEvent.authenticated.is_(True)).count() == 0
    for guess in ("000000", "123456"):
        assert _verify(client, body, guess).json()["success"] is False

    # SMTP hoạt động lại thì gửi lại mã được.
    FakeSMTP.fail_with = None
    _age_challenges(db_session, 61)
    resent = _resend(client, body).json()
    assert resent["otp_delivery_failed"] is False and len(FakeSMTP.sent) == 1


def test_a_hanging_smtp_server_does_not_hang_the_login(client, db_session, smtp_mode, monkeypatch):
    _create_user(db_session)
    _force_action(monkeypatch, "step_up")
    monkeypatch.setattr("app.routers.auth.delivery_deadline", lambda: 0.2)
    FakeSMTP.delay = 1.5
    FakeSMTP.fail_with = TimeoutError("treo")  # luồng gửi còn chạy sau hạn chờ: không để nó ghi thư sang test sau

    started = time.monotonic()
    body = _login(client).json()

    assert time.monotonic() - started < 1.4
    assert body["otp_delivery_failed"] is True and body["step_up_required"] is True
    time.sleep(1.5)


def test_an_account_without_an_email_cannot_receive_a_code_when_no_demo_recipient_is_set(client, db_session, smtp_mode, monkeypatch):
    smtp_mode(_smtp_settings(otp_demo_recipient=""))
    _create_user(db_session, email=None)
    _force_action(monkeypatch, "step_up")

    body = _login(client).json()

    assert body["otp_delivery_failed"] is True and body["demo_otp_code"] is None and FakeSMTP.sent == []


def test_without_a_demo_recipient_the_code_goes_to_the_registered_email(client, db_session, smtp_mode, monkeypatch):
    smtp_mode(_smtp_settings(otp_demo_recipient=""))
    _create_user(db_session, email="alice@example.org")
    _force_action(monkeypatch, "step_up")

    body = _login(client).json()

    assert FakeSMTP.sent[0]["To"] == "alice@example.org" and body["otp_sent_to"] == "al***e@example.org"


def test_production_refuses_mock_delivery_and_a_demo_recipient_override():
    with pytest.raises(ValueError, match="OTP_DELIVERY_MODE=mock"):
        Settings(_env_file=None, app_env="production", jwt_secret_key="k" * 48, otp_delivery_mode="mock")
    with pytest.raises(ValueError, match="OTP_DEMO_RECIPIENT"):
        _smtp_settings(app_env="production")
    production = _smtp_settings(app_env="production", otp_demo_recipient="")
    assert resolve_recipient("owner@example.org", production) == "owner@example.org"


def test_smtp_mode_requires_credentials_and_hides_the_password():
    with pytest.raises(ValueError, match="SMTP_PASSWORD"):
        _smtp_settings(smtp_password="")
    with pytest.raises(ValueError, match="OTP_DELIVERY_MODE"):
        _smtp_settings(otp_delivery_mode="sms")
    settings = _smtp_settings()
    assert SMTP_SECRET not in repr(settings) and "abcdefghijklmnop" not in repr(settings)


def test_the_demo_recipient_is_used_only_outside_production():
    dev = _smtp_settings()
    assert resolve_recipient("owner@example.org", dev) == DEMO_INBOX
    assert resolve_recipient(None, _smtp_settings(otp_demo_recipient="")) is None


def test_the_email_is_in_vietnamese_with_the_code_and_validity():
    message = build_otp_email(to_address=DEMO_INBOX, display_name="user001", code="042857", ttl=OTP_TTL, settings=_smtp_settings())

    text = message.get_body(preferencelist=("plain",)).get_content()
    html = message.get_body(preferencelist=("html",)).get_content()
    assert message["Subject"] == "Mã xác thực đăng nhập"
    assert "Xin chào user001," in text and "042857" in text and "có hiệu lực trong 5 phút" in text
    assert "Vui lòng không chia sẻ mã xác thực này" in text and "Hệ thống phát hiện đăng nhập bất thường." in text
    assert "042857" in html and "<script" not in html


def test_mask_email_keeps_only_a_hint_of_the_address():
    assert mask_email("nguyenvana@gmail.com") == "ng***a@gmail.com"
    assert mask_email("ab@x.vn") == "a***@x.vn"
    assert mask_email("khong-phai-email") == "***"
