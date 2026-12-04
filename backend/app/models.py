"""Schema 6 bảng gốc + `admins` + 5 bảng mới (`campaigns`, `blocklist`, `response_actions`,
`audit_log`, `model_registry`), xem mô tả đầy đủ ở docs/db-schema.md.

Quy ước: tên bảng số nhiều snake_case, PK luôn là `id` (trừ user_baseline
dùng user_id vì quan hệ 1-1), FK đặt tên `<bảng_số_ít>_id`, mọi timestamp
kết thúc bằng `_at`.
"""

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
    """Tài khoản của web app mẫu, người dùng cuối đăng nhập, không phải admin."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # Hệ số nhân trong công thức xếp hạng ưu tiên cảnh báo (novelty × độ tin cậy × importance, xem
    # app/detection/alert_intelligence.py). Demo không có khái niệm "tài khoản quan trọng" thật (không role/tier) nên
    # mặc định 1.0 cho mọi user, placeholder có chủ đích cho hệ thống thật (ví dụ gắn theo phòng ban/chức vụ từ HR),
    # chỉnh tay qua script/DB để kiểm chứng công thức hoạt động đúng khi khác nhau.
    importance: Mapped[float] = mapped_column(Float, default=1.0, server_default="1.0", nullable=False)

    login_events: Mapped[list["LoginEvent"]] = relationship(back_populates="user")
    baseline: Mapped["UserBaseline"] = relationship(back_populates="user", uselist=False)
    known_devices: Mapped[list["KnownDevice"]] = relationship(back_populates="user")
    known_locations: Mapped[list["KnownLocation"]] = relationship(back_populates="user")
    alerts: Mapped[list["Alert"]] = relationship(back_populates="user")


class LoginEvent(Base):
    """Một lần thử đăng nhập, thành công hay thất bại đều được ghi lại.

    Bảng quan trọng nhất của hệ thống: mọi rule truy vấn từ đây.
    """

    __tablename__ = "login_events"
    __table_args__ = (
        Index("ix_login_events_user_created", "user_id", "created_at"),
        Index("ix_login_events_ip_address", "ip_address"),
        Index("ix_login_events_asn", "asn"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Nullable: username gửi lên không tồn tại (dò tài khoản) vẫn phải log lại.
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    attempted_username: Mapped[str] = mapped_column(String(64), nullable=False)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False)

    ip_address: Mapped[str] = mapped_column(String(45), nullable=False)  # đủ chỗ cho IPv6
    user_agent: Mapped[str | None] = mapped_column(Text, nullable=True)
    device_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # Kết quả tra GeoIP, để NULL khi lookup thất bại thay vì raise lỗi.
    country: Mapped[str | None] = mapped_column(String(2), nullable=True)
    city: Mapped[str | None] = mapped_column(String(128), nullable=True)
    latitude: Mapped[float | None] = mapped_column(Float, nullable=True)
    longitude: Mapped[float | None] = mapped_column(Float, nullable=True)

    # --- parse UA + tra ASN trong pipeline nền, cùng schema với RBA (ml/rba/features.py) để đặc trưng
    # tính từ luồng thật và đặc trưng huấn luyện trên RBA có cùng ý nghĩa. NULL khi tra/parse thất bại, không raise.
    asn: Mapped[int | None] = mapped_column(Integer, nullable=True)
    os_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    browser_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    device_type: Mapped[str | None] = mapped_column(String(16), nullable=True)  # mobile | desktop | tablet | bot | unknown (app/utils/device.py)

    # Điểm rủi ro duy nhất (0-100) và hành động của lần thử, do hybrid risk engine chấm (app/detection/hybrid/).
    # hybrid_action: allow | alert | step_up | lock; step_up/lock được thực thi (response_actions, otp_challenges).
    # NULL ở lần thử cũ hơn hoặc khi khối chấm điểm lỗi.
    hybrid_risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    hybrid_action: Mapped[str | None] = mapped_column(String(16), nullable=True)

    # `success` chỉ là "mật khẩu đúng" (biết trước khi chấm điểm). Lần thử mật khẩu đúng chưa chắc đã vào được: bị khoá, hoặc
    # phải xác thực thêm mà chưa nhập đúng OTP. `authenticated`: True khi lần thử thật sự vào được (được cho qua, hoặc đã nhập
    # đúng OTP ở `POST /login/verify-otp`), False khi chưa/không vào được. NULL: không theo dõi (dữ liệu trước cột này, lịch sử
    # giả lập, bộ dữ liệu ngoại tuyến), coi như bằng `success`. Mọi lịch sử "đã đăng nhập thành công" (IP/thiết bị/quốc gia quen,
    # lần thành công gần nhất, giờ quen) đọc qua `completed_login()`, không đọc thẳng `success`: nếu không, kẻ có mật khẩu bỏ
    # qua OTP rồi đăng nhập lại sẽ thấy thiết bị/IP của mình đã thành "quen".
    authenticated: Mapped[bool | None] = mapped_column(Boolean, nullable=True)

    # Bằng chứng rút gọn của lần chấm (luật đã khớp, đóng góp điểm, luật ép hành động), ghi cho MỌI lần thử được chấm kể cả dưới ngưỡng
    # cảnh báo, để điều tra được lần "allow". NULL: lần thử cũ hơn cột này hoặc khối chấm điểm lỗi.
    risk_evidence: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # Đánh dấu dữ liệu giả lập để tách khỏi dữ liệu demo thật
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    user: Mapped["User | None"] = relationship(back_populates="login_events")
    alerts: Mapped[list["Alert"]] = relationship(back_populates="login_event")


def completed_login(entity=None):
    """Điều kiện SQL "lần thử đã thật sự đăng nhập vào được" (xem `LoginEvent.authenticated`). `entity`: bí danh của
    `LoginEvent` (truy vấn con), mặc định chính bảng."""
    e = LoginEvent if entity is None else entity
    return and_(e.success.is_(True), or_(e.authenticated.is_(None), e.authenticated.is_(True)))


class UserBaseline(Base):
    """Hồ sơ hành vi 'bình thường' của user, dùng cho behavioral scoring."""

    __tablename__ = "user_baseline"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    avg_login_hour: Mapped[float | None] = mapped_column(Float, nullable=True)
    stddev_login_hour: Mapped[float | None] = mapped_column(Float, nullable=True)
    # < 10 => vẫn ở "chế độ học" (mục 4.1), chưa áp rule phụ thuộc baseline.
    successful_login_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    first_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    user: Mapped["User"] = relationship(back_populates="baseline")


class KnownDevice(Base):
    """Thiết bị (theo fingerprint) đã từng đăng nhập thành công."""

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
    """Vị trí (quốc gia/thành phố) đã từng đăng nhập thành công."""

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
    """Một sự cố: chuỗi lần thử bị đánh giá khác `allow` của cùng một tài khoản (hoặc cùng IP khi tên đăng nhập không
    tồn tại), mỗi lần cách lần trước không quá 15 phút, `app/detection/alert_intelligence.py::Incident`.

    Chỉ còn một loại cảnh báo: cột `alert_type` (brute_force | credential_stuffing | impossible_travel | high_risk_score |
    ml_anomaly | hybrid_risk) bị xoá; cảnh báo cũ giữ loại gốc trong `explanation.legacy_alert_type` (migration
    7d2c1e5a9b30)."""

    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_open_incident", "user_id", "status", "last_seen_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    login_event_id: Mapped[int] = mapped_column(ForeignKey("login_events.id"), nullable=False, index=True)  # lần thử đầu tiên của sự cố
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)

    # medium (hành động nặng nhất là alert) | high (step_up/lock); cảnh báo cũ có thể là low
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)  # điểm cao nhất của sự cố
    message: Mapped[str] = mapped_column(Text, nullable=False)

    # --- gắn cảnh báo với luật/mô hình đã sinh ra nó và với chiến dịch ( gom thành campaign) ---
    rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True)  # luật đại diện (Incident.rule_id); None nếu chỉ có bằng chứng mô hình
    attack_family: Mapped[str | None] = mapped_column(String(64), nullable=True)  # họ tấn công gợi ý của lần thử điểm cao nhất
    # {"Contributions": mọi bằng chứng của sự cố (nguồn, nhãn, trọng số, nhóm), "action": hành động nặng nhất,
    # "forced_by": luật ép hành động đó, "evidence": chi tiết theo luật (vd toạ độ hai đầu của di chuyển bất khả thi)}
    explanation: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    campaign_id: Mapped[int | None] = mapped_column(ForeignKey("campaigns.id"), nullable=True)
    # open | acknowledged | resolved | false_positive, cờ `resolved` cũ giữ nguyên (tương thích ngược); `status` chi tiết hơn/14
    status: Mapped[str] = mapped_column(String(16), server_default="open", nullable=False)
    feedback: Mapped[str | None] = mapped_column(Text, nullable=True)  # phản hồi ngắn của quản trị viên (đúng/sai cảnh báo, ghi chú)

    # --- cảnh báo thông minh v2 (app/detection/alert_intelligence.py) ---
    # độ tin cậy [0,1] của attack_family (= trọng số của bằng chứng dẫn đầu trong RiskResult.contributions), luôn là gợi ý, không phải khẳng định
    attack_family_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    # số lần thử của sự cố và thời điểm (đăng nhập) của lần gần nhất, cửa sổ trượt 15 phút tính từ đây
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, server_default="1", nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # novelty_level × attack_family_confidence × User.importance, dùng để sắp xếp GET /alerts (mặc định), không thay severity/risk_score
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
    """Tài khoản quản trị, tách biệt hoàn toàn khỏi `users`
    (web app mẫu). Không liên kết FK với users/login_events/alerts.
    """

    __tablename__ = "admins"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


# Bảng phục vụ phản ứng, phản hồi và tương quan theo thời gian thực


class Campaign(Base):
    """Chiến dịch: nhiều `Alert` của các tài khoản khác nhau dùng chung hạ tầng (IP/ASN) trong một cửa sổ thời gian
    (`app/detection/pipeline.py::_correlate_campaign`)."""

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
    """Bản lưu DB của `app.detection.engine.intel.Blocklist` (trong bộ nhớ, dùng cho replay/test). Luồng thật nạp lại bảng này thành một
    `Blocklist` trong bộ nhớ mỗi lần chấm (có cache TTL ngắn, `app/detection/rule_engine_runtime.py`), vì `Blocklist.match()` cần tra cứu nhanh,
    không phải truy vấn SQL cho mỗi lần đăng nhập. `app/routers/auth.py` từ chối NGAY (HTTP 423, trước cả bước xác thực mật khẩu) một mục
    còn hiệu lực ở đây, hàng có thể do quản trị viên tự thêm (`added_by` khác "system") hoặc do pipeline tự động thêm khi hybrid risk engine
    đề xuất `lock` (`added_by="system"`, luôn có hạn dùng, xem `app/detection/response_execution.py`)."""

    __tablename__ = "blocklist"
    __table_args__ = (UniqueConstraint("kind", "value", name="uq_blocklist_kind_value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # ip | cidr | asn | username (app/detection/engine/intel.py BLOCK_KINDS)
    value: Mapped[str] = mapped_column(String(128), nullable=False)  # đã chuẩn hoá (Blocklist._normalize): IP/CIDR dạng chính tắc, ASN là số, username viết thường
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    added_by: Mapped[str] = mapped_column(String(64), server_default="admin", nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # None = vĩnh viễn
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class ResponseAction(Base):
    """Hành động ứng phó mà hybrid risk engine đề xuất khi điểm gộp đạt mức `step_up` hoặc `lock` (`app.detection.hybrid.combine_risk`),
    hoặc do luật ghi đè (`overridden_by`). `status='recommended'`, chỉ mới ghi nhận đề xuất (dùng khi đã có một hàng cùng alert từ trước, dedup
    trùng lặp không escalate thêm). `status='executed'` khi đã thực thi thật (`lock` → tạo/gia hạn `BlocklistEntry`,
    `app/detection/pipeline.py`; `step_up` → tạo `OtpChallenge`, `app/routers/auth.py`), `executed_at` đi kèm ghi lại lúc đó."""

    __tablename__ = "response_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    login_event_id: Mapped[int | None] = mapped_column(ForeignKey("login_events.id"), nullable=True, index=True)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("alerts.id"), nullable=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)

    action: Mapped[str] = mapped_column(String(16), nullable=False)  # step_up | lock (app.detection.hybrid.calibration.ACTIONS, trừ allow/alert)
    status: Mapped[str] = mapped_column(String(16), server_default="recommended", nullable=False)  # recommended | executed | reverted
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), server_default="system", nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    """Nhật ký thao tác chung: ai/cái gì làm gì lên tài nguyên nào. `actor='system'` khi hệ thống tự ghi (tạo
    `ResponseAction`; retrain ngưỡng định kỳ); `actor=<username admin>` khi quản trị viên thao tác tay
    (phản hồi "Đúng"/"Báo nhầm" trên alert, `POST /alerts/{id}/feedback`; thêm blocklist... sẽ ghi thêm khi router
    đó được xây)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)  # "system" hoặc username quản trị viên
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)  # "login_event" | "alert" | "blocklist" | ...
    target_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)


class ModelRegistryEntry(Base):
    """Phiên bản mô hình đã nạp ("nạp model theo phiên bản, fallback an toàn"). `is_active` đánh dấu phiên bản đang dùng; nạp lỗi (file
    thiếu/hỏng, `feature_signature` lệch) thì `app/detection/hybrid_runtime.py` bỏ qua ML, không sập luồng, giống triết lý `ml_model.py` tầng 3."""

    __tablename__ = "model_registry"
    __table_args__ = (UniqueConstraint("name", "version", name="uq_model_registry_name_version"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)  # "hybrid_cp2"
    version: Mapped[str] = mapped_column(String(64), nullable=False)  # "cp2"
    artifact_path: Mapped[str] = mapped_column(Text, nullable=False)
    profile_path: Mapped[str | None] = mapped_column(Text, nullable=True)  # app/detection/hybrid/profiles/*.json (trọng số luật + ngưỡng + hiệu chỉnh ML)
    feature_signature: Mapped[str | None] = mapped_column(String(32), nullable=True)  # ml.rba.features.feature_signature() lúc train, đối chiếu để phát hiện lệch phiên bản
    metrics: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    trained_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class UserRiskProfile(Base):
    """Ngưỡng thích NGHI theo từng tài khoản, suy ra định kỳ (không phải ngay khi bấm phản hồi -
    xem backend/scripts/retrain_from_feedback.py) từ lịch sử phản hồi quản trị viên trên `Alert.status`/`feedback`.
    Tài khoản chưa đủ phản hồi (`feedback_count` < ngưỡng tối thiểu, xem `app/detection/adaptive_threshold.py`) không
    có hàng ở đây, tự động dùng ngưỡng nhóm (mặc định toàn hệ thống trong hồ sơ hybrid đang active).

    Không phải retrain mô hình học máy (không đủ dữ liệu phản hồi thật để làm việc đó có ý nghĩa), chỉ điều chỉnh
    ngưỡng hành động (`ActionBands`), và chỉ nới lỏng (threshold_delta luôn ≥ 0): có bằng chứng báo nhầm nhiều thì tự
    động bớt nhạy hơn cho riêng tài khoản đó; không tự động thắt chặt xuống dưới mặc định nhóm dù phản hồi toàn
    "đúng", thắt chặt hơn mặc định cần con người quyết định, chỉ nới lỏng theo bằng chứng là hướng an toàn để tự động."""

    __tablename__ = "user_risk_profiles"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    threshold_delta: Mapped[float] = mapped_column(Float, default=0.0, server_default="0.0", nullable=False)
    feedback_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    false_positive_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    user: Mapped["User"] = relationship()


class OtpChallenge(Base):
    """Bước xác thực thêm khi hybrid risk engine đề xuất `step_up` cho một lần
    đăng nhập đã qua đúng mật khẩu. OTP giả lập, không gửi SMS/email thật (không có nhà cung cấp nào tích hợp),
    mã trả thẳng trong response của `POST /login` để demo tự dùng được (`app/detection/response_execution.py`), luôn
    ghi rõ đây là mô phỏng ở message trả về. `code_hash` băm bằng `app.security.hash_password` (bcrypt, thừa sức cho
    một mã 6 số, nhưng tái dùng đúng hàm đã có thay vì tự viết thêm)."""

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
    """Ghi đè chế độ (`enforce`\\|`shadow`\\|`off`) và/hoặc tham số của một luật (`app.detection.
    engine.registry.REGISTRY`), do quản trị viên đặt qua `GET/PUT/DELETE /rules`. Không có hàng = dùng mặc định của registry.
    Nạp lại thành `RuleConfig` mỗi lần chấm, có cache TTL ngắn (`app/detection/rule_engine_runtime.py`)."""

    __tablename__ = "rule_overrides"

    rule_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    mode: Mapped[str | None] = mapped_column(String(16), nullable=True)  # None = dùng default_mode của registry
    params: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # None = dùng defaults(); có thì GHI đè toàn bộ (không merge từng key)
    updated_by: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
