"""Danh sách khoá tạm/chặn. GET /blocklist: xem; DELETE /blocklist/{id}: mở khoá trước hạn; POST /blocklist: quản trị viên chặn tay
một IP, dải CIDR, ASN hoặc tên đăng nhập. Yêu cầu JWT admin.
"""

import ipaddress
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_admin
from app.detection.engine.intel import Blocklist
from app.detection.rule_engine_runtime import invalidate_blocklist_cache
from app.models import AuditLog, BlocklistEntry
from app.schemas import BlocklistCreate, BlocklistEntryOut, PaginatedBlocklist
from app.utils.time import ensure_utc

router = APIRouter()

# Dải rộng hơn thế này chặn cả một phần lớn internet (gõ nhầm "/0" là khoá mọi người dùng, kể cả máy demo).
_MIN_PREFIX = {4: 8, 6: 16}


@router.get("/blocklist", response_model=PaginatedBlocklist)
def list_blocklist(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    active_only: bool = Query(True, description="Chỉ hiện mục còn hiệu lực (chưa hết hạn), bỏ để xem cả lịch sử đã hết hạn."),
    db: Session = Depends(get_db),
    _admin: dict = Depends(require_admin),
):
    query = db.query(BlocklistEntry)
    if active_only:
        now = datetime.now(timezone.utc)
        query = query.filter((BlocklistEntry.expires_at.is_(None)) | (BlocklistEntry.expires_at > now))
    query = query.order_by(BlocklistEntry.created_at.desc())

    total = query.count()
    items = query.offset((page - 1) * page_size).limit(page_size).all()
    return PaginatedBlocklist(items=items, total=total, page=page, page_size=page_size)


@router.delete("/blocklist/{entry_id}", status_code=204)
def unlock_blocklist_entry(entry_id: int, db: Session = Depends(get_db), admin: dict = Depends(require_admin)):
    entry = db.get(BlocklistEntry, entry_id)
    if entry is None:
        raise HTTPException(status_code=404, detail="Không thấy mục chặn")

    # Ghi lại toàn bộ chi tiết vào audit log trước khi xoá, xoá hàng thật (giống Blocklist.remove() trong bộ nhớ,
    # app/detection/engine/intel.py) nên đây là nơi duy nhất thông tin mục chặn còn được lưu lại sau khi mở khoá.
    db.add(AuditLog(
        actor=admin.get("username", "admin"), action="unlock", target_type="blocklist", target_id=entry.id,
        detail={"kind": entry.kind, "value": entry.value, "reason": entry.reason, "added_by": entry.added_by,
                "expires_at": entry.expires_at.isoformat() if entry.expires_at else None},
    ))
    db.delete(entry)
    db.commit()
    invalidate_blocklist_cache()


@router.post("/blocklist", response_model=BlocklistEntryOut, status_code=201)
def add_blocklist_entry(payload: BlocklistCreate, db: Session = Depends(get_db), admin: dict = Depends(require_admin)):
    try:
        value = Blocklist._normalize(payload.kind, payload.value)  # cùng dạng chuẩn mà cửa chặn và luật tra theo
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Giá trị không hợp lệ cho loại {payload.kind}") from exc
    if payload.kind == "cidr":
        network = ipaddress.ip_network(value)
        if network.prefixlen < _MIN_PREFIX[network.version]:
            raise HTTPException(status_code=422, detail=f"Dải quá rộng (tối thiểu /{_MIN_PREFIX[network.version]})")

    actor = admin.get("username", "admin")
    now = datetime.now(timezone.utc)
    expires_at = None if payload.duration_minutes is None else now + timedelta(minutes=payload.duration_minutes)
    entry = db.query(BlocklistEntry).filter(BlocklistEntry.kind == payload.kind, BlocklistEntry.value == value).first()
    if entry is not None and (entry.expires_at is None or ensure_utc(entry.expires_at) > now):
        raise HTTPException(status_code=409, detail="Nguồn này đang bị chặn")
    if entry is None:
        entry = BlocklistEntry(kind=payload.kind, value=value)
        db.add(entry)
    entry.reason, entry.added_by, entry.expires_at = payload.reason, actor, expires_at  # mục cũ đã hết hạn thì dùng lại (khoá duy nhất kind+value)
    try:
        db.flush()
    except IntegrityError as exc:  # một request đồng thời vừa chèn đúng mục này
        db.rollback()
        raise HTTPException(status_code=409, detail="Nguồn này đang bị chặn") from exc
    db.add(AuditLog(
        actor=actor, action="manual_block", target_type="blocklist", target_id=entry.id,
        detail={"kind": entry.kind, "value": entry.value, "reason": entry.reason, "expires_at": expires_at.isoformat() if expires_at else None},
    ))
    db.commit()
    db.refresh(entry)
    invalidate_blocklist_cache()
    return entry
