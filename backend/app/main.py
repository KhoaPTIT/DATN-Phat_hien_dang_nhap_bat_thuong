import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.config import get_settings
from app.database import SessionLocal
from app.routers import admin, alerts, auth, blocklist, campaigns, dashboard, events, model_health, rules, users, ws

settings = get_settings()
logger = logging.getLogger("main")


def _startup() -> None:
    """Nạp threat intel và mô hình hybrid khi khởi động; lỗi chỉ ghi log và engine chạy hồ sơ dự phòng không có ML."""
    from app.detection import hybrid_runtime, model_registry
    from app.detection.rule_engine_runtime import load_threat_intel_at_startup

    load_threat_intel_at_startup()
    db = SessionLocal()
    try:
        model_registry.ensure_registered(db)
        hybrid_runtime.load_at_startup(db)
    except Exception:  # noqa: BLE001 - không được chặn khởi động ứng dụng
        logger.exception("lỗi khi khởi tạo danh sách Tor/VPN và bộ chấm điểm")
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _startup()
    yield


app = FastAPI(title="Anomaly Login Detection API", version="0.1.0", lifespan=lifespan)


# JWT đi trong header nên không bật allow_credentials.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.frontend_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(auth.router)
app.include_router(admin.router)
app.include_router(events.router)
app.include_router(dashboard.router)
app.include_router(alerts.router)
app.include_router(campaigns.router)
app.include_router(blocklist.router)
app.include_router(rules.router)
app.include_router(model_health.router)
app.include_router(users.router)
app.include_router(ws.router)


@app.get("/health")
def health_check():
    """Kiểm tra backend còn sống và kết nối được DB."""
    db_ok = True
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    return {"status": "ok", "database": "connected" if db_ok else "unavailable"}
