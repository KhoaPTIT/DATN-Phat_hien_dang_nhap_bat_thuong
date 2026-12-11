"""Fixture dùng chung: SQLite in-memory và fakeredis riêng cho mỗi test, không đụng Postgres/Redis dev."""

import os

# Luôn dùng chế độ OTP "mock" kể cả khi .env đặt smtp; đặt trước mọi import `app.*` vì cấu hình được cache.
os.environ["OTP_DELIVERY_MODE"] = "mock"
os.environ["OTP_DEMO_RECIPIENT"] = ""
os.environ["APP_ENV"] = "development"

import fakeredis  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app


class _DevRedisForbidden:
    """Thay cho client Redis dev thật trong suốt phiên test, mọi lời gọi đều lỗi rõ ràng."""

    def __getattr__(self, name):
        raise RuntimeError("Test đang gọi Redis dev THẬT (app.detection.rate_counter.redis_client) — phải dùng fixture fake_redis")


@pytest.fixture(autouse=True, scope="session")
def never_touch_dev_services():
    """Lưới an toàn: test lỡ rơi về Postgres/Redis dev (vd sau `monkeypatch.undo()`) sẽ lỗi ngay thay vì ghi vào dữ liệu thật."""
    from sqlalchemy import event

    import app.detection.rate_counter as rate_counter
    from app.database import engine as dev_engine

    def refuse_connection(*args, **kwargs):
        raise RuntimeError("Test đang kết nối Postgres dev THẬT (app.database.engine) — phải dùng SQLite của fixture db_session")

    event.listen(dev_engine, "do_connect", refuse_connection)
    real_redis = rate_counter.redis_client
    rate_counter.redis_client = _DevRedisForbidden()
    yield
    rate_counter.redis_client = real_redis
    event.remove(dev_engine, "do_connect", refuse_connection)


class _RealSmtpForbidden:
    def __init__(self, *args, **kwargs):
        raise RuntimeError("Test đang mở kết nối SMTP THẬT — phải thay app.otp_delivery.smtplib.SMTP bằng bản giả")


@pytest.fixture(autouse=True)
def never_send_real_email(monkeypatch):
    """Lưới an toàn: không test nào được gửi email thật."""
    monkeypatch.setattr("smtplib.SMTP", _RealSmtpForbidden)
    monkeypatch.setattr("smtplib.SMTP_SSL", _RealSmtpForbidden)


@pytest.fixture(autouse=True)
def fake_redis(monkeypatch):
    """Thay redis_client thật bằng fakeredis cho mọi test."""
    client = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr("app.detection.rate_counter.redis_client", client)
    yield client
    client.flushall()


@pytest.fixture()
def db_session(monkeypatch):
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    # Pipeline mở session riêng qua SessionLocal, không qua Depends(get_db), nên phải patch
    # để không ghi vào Postgres dev.
    monkeypatch.setattr("app.detection.pipeline.SessionLocal", TestingSessionLocal)
    # Sự kiện startup của app/main.py cũng mở session riêng qua SessionLocal.
    monkeypatch.setattr("app.main.SessionLocal", TestingSessionLocal)
    # Cache blocklist và rule config (TTL 15s) là biến module, phải xoá mỗi test
    # để không đọc dữ liệu của test trước.
    from app.detection.login_context import invalidate_global_counts
    from app.detection.rule_engine_runtime import invalidate_blocklist_cache, invalidate_rule_config_cache
    from app.routers.model_health import invalidate_drift_cache

    invalidate_blocklist_cache()
    invalidate_rule_config_cache()
    # Bộ đếm toàn cục cũng là biến module; các test dùng chung mốc giả nên bản đếm cũ dễ còn hạn.
    invalidate_global_counts()
    # Cache drift (TTL 600s) dễ rò rỉ giữa các test; giữ _reference_frame_cache vì dữ liệu train không đổi.
    invalidate_drift_cache()

    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def client(db_session):
    def _override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
