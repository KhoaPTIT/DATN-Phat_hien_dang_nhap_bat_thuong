"""Tính lại baseline cho mọi tài khoản từ login_events, dùng khi dữ liệu được nạp thẳng vào DB không qua /login."""

from __future__ import annotations

from app.database import SessionLocal
from app.detection.baseline import update_baseline_after_successful_login
from app.models import LoginEvent, User, UserBaseline


def main() -> None:
    db = SessionLocal()
    try:
        users = db.query(User).all()
        updated = 0

        for user in users:
            events = (
                db.query(LoginEvent)
                .filter(LoginEvent.user_id == user.id, LoginEvent.success.is_(True))
                .order_by(LoginEvent.created_at.asc())
                .all()
            )
            if not events:
                continue

            # Xoá baseline cũ để không cộng dồn khi chạy lại.
            db.query(UserBaseline).filter(UserBaseline.user_id == user.id).delete()
            db.flush()

            for event in events:
                update_baseline_after_successful_login(db, user, event)
            updated += 1

        db.commit()
        print(f"Đã tính lại baseline cho {updated} user (từ {len(users)} user tổng).")
    finally:
        db.close()


if __name__ == "__main__":
    main()
