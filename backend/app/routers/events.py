"""GET /login-events: bảng log đăng nhập phân trang, có bộ lọc, cho dashboard. Yêu cầu JWT admin."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_admin
from app.detection import hybrid_runtime
from app.models import LoginEvent
from app.schemas import ActionBandsOut, PaginatedLoginEvents

router = APIRouter()


@router.get("/login-events", response_model=PaginatedLoginEvents)
def list_login_events(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    username: str | None = Query(None, description="Lọc gần đúng theo username (không phân biệt hoa/thường)"),
    success: bool | None = Query(None, description="Lọc theo kết quả đăng nhập"),
    action: str | None = Query(
        None, pattern="^(allow|alert|step_up|lock)$",
        description="Lọc theo hành động mà hybrid risk engine đã quyết định cho lần thử (thay mức low/medium/high theo ngưỡng cứng 40/70)",
    ),
    is_synthetic: bool | None = Query(None, description="True = chỉ dữ liệu giả lập, False = chỉ dữ liệu thật"),
    db: Session = Depends(get_db),
    _admin: dict = Depends(require_admin),
):
    query = db.query(LoginEvent)

    if username:
        # Tìm chuỗi con đúng nghĩa: "%" và "_" người dùng gõ là ký tự thường, không phải ký tự đại diện của LIKE.
        escaped = username.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.filter(LoginEvent.attempted_username.ilike(f"%{escaped}%", escape="\\"))
    if success is not None:
        query = query.filter(LoginEvent.success.is_(success))
    if is_synthetic is not None:
        query = query.filter(LoginEvent.is_synthetic.is_(is_synthetic))
    if action is not None:
        # Lọc theo hành động đã lưu của từng lần thử, không tính lại từ điểm: hành động đã phản ánh ngưỡng riêng của tài
        # khoản và hành động tối thiểu của luật, hai thứ một ngưỡng điểm cố định không thấy được.
        query = query.filter(LoginEvent.hybrid_action == action)

    query = query.order_by(LoginEvent.created_at.desc(), LoginEvent.id.desc())  # id: thứ tự ổn định giữa các trang khi trùng thời điểm
    total = query.count()
    items = query.offset((page - 1) * page_size).limit(page_size).all()
    bands = hybrid_runtime.get_engine().profile.bands
    return PaginatedLoginEvents(
        items=items, total=total, page=page, page_size=page_size,
        action_bands=ActionBandsOut(alert_at=bands.alert_at, step_up_at=bands.step_up_at, lock_at=bands.lock_at),
    )
