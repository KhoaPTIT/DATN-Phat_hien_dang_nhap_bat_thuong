"""ORM model của hệ thống; mô tả bảng ở docs/db-schema.md."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    and_,
    func,
    or_,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class User(Base):
    """Tài khoản người dùng cuối của web app mẫu, không phải admin."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # Hệ số trong công thức ưu tiên cảnh báo (novelty × độ tin cậy × importance).
    importance: Mapped[float] = mapped_column(Float, default=1.0, server_default="1.0", nullable=False)

    login_events: Mapped[list["LoginEvent"]] = relationship(back_populates="user")
    baseline: Mapped["UserBaseline"] = relationship(back_populates="user", uselist=False)
    known_devices: Mapped[list["KnownDevice"]] = relationship(back_populates="user")
    known_locations: Mapped[list["KnownLocation"]] = relationship(back_populates="user")
    alerts: Mapped[list["Alert"]] = relationship(back_populates="user")


class LoginEvent(Base):
    """Một lần thử đăng nhập, thành công hoặc thất bại."""

    __tablename__ = "login_events"
    __table_args__ = (
        Index("ix_login_events_user_created", "user_id", "created_at"),
        Index("ix_login_events_ip_address", "ip_address"),
        Index("ix_login_events_asn", "asn"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # NULL khi username không tồn tại; vẫn ghi để phát hiện dò tài khoản.
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    attempted_username: Mapped[str] = mapped_column(String(64), nullable=False)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False)

    ip_address: Mapped[str] = mapped_column(String(45), nullable=False)  # đủ chỗ cho IPv6
    user_agent: Mapped[str | None] = mapped_column(Text, nullable=True)
    device_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # NULL khi tra GeoIP thất bại.
    country: Mapped[str | None] = mapped_column(String(2), nullable=True)
    city: Mapped[str | None] = mapped_column(String(128), nullable=True)
    latitude: Mapped[float | None] = mapped_column(Float, nullable=True)
    longitude: Mapped[float | None] = mapped_column(Float, nullable=True)

    # Phân tích UA và tra ASN trong pipeline nền, cùng ý nghĩa với đặc trưng RBA. NULL khi thất bại.
    asn: Mapped[int | None] = mapped_column(Integer, nullable=True)
    os_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    browser_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    device_type: Mapped[str | None] = mapped_column(String(16), nullable=True)

    # Điểm rủi ro 0-100 và hành động do hybrid risk engine chấm; NULL khi khối chấm điểm lỗi.
    hybrid_risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    hybrid_action: Mapped[str | None] = mapped_column(String(16), nullable=True)

    # `success` chỉ là mật khẩu đúng; `authenticated` là đã thật sự vào được (NULL: không theo dõi, coi như `success`).
    # Lịch sử thành công phải đọc qua `completed_login()`, nếu không kẻ có mật khẩu bỏ dở bước OTP
    # sẽ biến thiết bị của mình thành "quen".
    authenticated: Mapped[bool | None] = mapped_column(Boolean, nullable=True)

    # Bằng chứng rút gọn của lần chấm, ghi cả khi dưới ngưỡng cảnh báo; NULL khi chấm điểm lỗi.
    risk_evidence: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    user: Mapped["User | None"] = relationship(back_populates="login_events")
    alerts: Mapped[list["Alert"]] = relationship(back_populates="login_event")


def completed_login(entity=None):
    """Điều kiện SQL "lần thử đã thật sự đăng nhập được". `entity`: bí danh của `LoginEvent`."""
    e = LoginEvent if entity is None else entity
    return and_(e.success.is_(True), or_(e.authenticated.is_(None), e.authenticated.is_(True)))


class UserBaseline(Base):
    """Hồ sơ hành vi bình thường của tài khoản."""

    __tablename__ = "user_baseline"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    avg_login_hour: Mapped[float | None] = mapped_column(Float, nullable=True)
    stddev_login_hour: Mapped[float | None] = mapped_column(Float, nullable=True)
    # dưới 10 thì còn ở chế độ học
    successful_login_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    first_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    user: Mapped["User"] = relationship(back_populates="baseline")


class KnownDevice(Base):

    __tablename__ = "known_devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    device_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    user_agent: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    user: Mapped["User"] = relationship(back_populates="known_devices")


class KnownLocation(Base):

    __tablename__ = "known_locations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    country: Mapped[str | None] = mapped_column(String(2), nullable=True)
    city: Mapped[str | None] = mapped_column(String(128), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    user: Mapped["User"] = relationship(back_populates="known_locations")


class Alert(Base):
    """Một sự cố: chuỗi lần thử khác `allow` của cùng tài khoản (hoặc cùng IP khi tên không tồn tại), mỗi lần cách
    lần trước không quá 15 phút. Cảnh báo tạo trước migration 7d2c1e5a9b30 giữ loại gốc trong `explanation.legacy_alert_type`.
    """

    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_open_incident", "user_id", "status", "last_seen_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    login_event_id: Mapped[int] = mapped_column(ForeignKey("login_events.id"), nullable=False, index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)

    # medium (alert) | high (step_up/lock); dữ liệu cũ có thể là low
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)

    rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True)  # luật đại diện (Incident.rule_id); None nếu chỉ có bằng chứng mô hình
    attack_family: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # {"contributions", "action", "forced_by", "evidence"}: bằng chứng của sự cố, hành động nặng nhất,
    # luật ép hành động và chi tiết theo luật.
    explanation: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    campaign_id: Mapped[int | None] = mapped_column(ForeignKey("campaigns.id"), nullable=True)
    # open | acknowledged | resolved | false_positive; cột `resolved` giữ để tương thích ngược
    status: Mapped[str] = mapped_column(String(16), server_default="open", nullable=False)
    feedback: Mapped[str | None] = mapped_column(Text, nullable=True)  # phản hồi ngắn của quản trị viên (đúng/sai cảnh báo, ghi chú)

    # độ tin cậy [0,1] của attack_family, chỉ là gợi ý
    attack_family_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    # mốc của cửa sổ gộp 15 phút
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, server_default="1", nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # dùng để sắp xếp GET /alerts
    priority_score: Mapped[float | None] = mapped_column(Float, nullable=True)

    resolved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )

    login_event: Mapped["LoginEvent"] = relationship(back_populates="alerts")
    user: Mapped["User | None"] = relationship(back_populates="alerts")
    campaign: Mapped["Campaign | None"] = relationship(back_populates="alerts")


class Admin(Base):
    """Tài khoản quản trị, tách biệt khỏi `users` của web app mẫu."""

    __tablename__ = "admins"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Campaign(Base):
    """Nhiều `Alert` của các tài khoản khác nhau dùng chung IP/ASN trong một cửa sổ thời gian."""

    __tablename__ = "campaigns"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    label: Mapped[str] = mapped_column(String(128), nullable=False)
    attack_family: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(16), server_default="open", nullable=False)  # open | closed
    alert_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    alerts: Mapped[list["Alert"]] = relationship(back_populates="campaign")


class BlocklistEntry(Base):
    """Danh sách chặn, nạp vào `Blocklist` trong bộ nhớ với cache TTL ngắn; mục còn hiệu lực bị `/login` từ chối (423).
    Mục do pipeline thêm khi `lock` có `added_by="system"` và luôn có hạn dùng.
    """

    __tablename__ = "blocklist"
    __table_args__ = (UniqueConstraint("kind", "value", name="uq_blocklist_kind_value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # ip | cidr | asn | username (app/detection/engine/intel.py BLOCK_KINDS)
    value: Mapped[str] = mapped_column(String(128), nullable=False)  # đã chuẩn hoá: IP/CIDR dạng chính tắc, ASN là số, username viết thường
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    added_by: Mapped[str] = mapped_column(String(64), server_default="admin", nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # None = vĩnh viễn
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class ResponseAction(Base):
    """Hành động ứng phó `step_up`/`lock`. `recommended`: chỉ ghi đề xuất; `executed`: đã thực thi, kèm `executed_at`."""

    __tablename__ = "response_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    login_event_id: Mapped[int | None] = mapped_column(ForeignKey("login_events.id"), nullable=True, index=True)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("alerts.id"), nullable=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)

    action: Mapped[str] = mapped_column(String(16), nullable=False)  # step_up | lock
    status: Mapped[str] = mapped_column(String(16), server_default="recommended", nullable=False)  # recommended | executed | reverted
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), server_default="system", nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    """Nhật ký thao tác; `actor` là "system" hoặc username quản trị viên."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)  # "login_event" | "alert" | "blocklist" | ...
    target_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)


class ModelRegistryEntry(Base):
    """Phiên bản mô hình; `is_active` đánh dấu bản đang dùng."""

    __tablename__ = "model_registry"
    __table_args__ = (UniqueConstraint("name", "version", name="uq_model_registry_name_version"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)  # "hybrid_cp2"
    version: Mapped[str] = mapped_column(String(64), nullable=False)  # "cp2"
    artifact_path: Mapped[str] = mapped_column(Text, nullable=False)
    profile_path: Mapped[str | None] = mapped_column(Text, nullable=True)  # trọng số luật + ngưỡng + hiệu chỉnh ML
    feature_signature: Mapped[str | None] = mapped_column(String(32), nullable=True)  # đối chiếu với ml.rba.features.feature_signature() để phát hiện lệch phiên bản
    metrics: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    trained_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class UserRiskProfile(Base):
    """Ngưỡng thích nghi theo tài khoản, tính từ phản hồi của quản trị viên.

    Chỉ nới lỏng ngưỡng hành động (threshold_delta ≥ 0), không huấn luyện lại mô hình; thắt chặt cần con người quyết định.
    Tài khoản chưa đủ phản hồi không có hàng và dùng ngưỡng nhóm.
    """

    __tablename__ = "user_risk_profiles"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    threshold_delta: Mapped[float] = mapped_column(Float, default=0.0, server_default="0.0", nullable=False)
    feedback_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    false_positive_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    user: Mapped["User"] = relationship()


class OtpChallenge(Base):
    """Bước xác thực thêm (`step_up`) cho lần đăng nhập đã đúng mật khẩu.

    `code_hash` = HMAC-SHA256 gắn với id challenge; hàng cũ băm bcrypt vẫn kiểm được.
    Mỗi lần gửi là một hàng mới, `created_at` dùng để giới hạn tần suất.
    """

    __tablename__ = "otp_challenges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    login_event_id: Mapped[int] = mapped_column(ForeignKey("login_events.id"), nullable=False, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    code_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class RuleOverride(Base):
    """Ghi đè chế độ hoặc tham số của một luật qua `/rules`; không có hàng thì dùng mặc định của registry."""

    __tablename__ = "rule_overrides"

    rule_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    mode: Mapped[str | None] = mapped_column(String(16), nullable=True)  # None = dùng default_mode của registry
    params: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # None = dùng defaults(); có thì ghi đè toàn bộ, không merge từng key
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
