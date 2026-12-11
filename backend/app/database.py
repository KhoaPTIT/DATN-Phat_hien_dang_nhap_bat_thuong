from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import get_settings

settings = get_settings()

# Pool mặc định (5 + 10) không đủ khi nhiều pipeline nền chạy đồng thời.
engine = create_engine(settings.database_url, pool_pre_ping=True, pool_size=20, max_overflow=20)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def get_db():
    """Mở một session DB cho mỗi request và đóng sau khi xong."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
