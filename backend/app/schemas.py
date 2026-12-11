"""Pydantic schema cho request/response, theo docs/api-contract.md."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field

from app.utils.device import describe_device


# Giới hạn 128 ký tự vì bcrypt chỉ dùng 72 byte đầu.
PASSWORD_MAX_LENGTH = 128


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=PASSWORD_MAX_LENGTH)


class LoginResponse(BaseModel):
    success: bool
    message: str
    # `challenge_token` gắn challenge với phiên vừa qua mật khẩu, bắt buộc ở verify/resend.
    # `demo_otp_code` chỉ có ở chế độ `mock`.
    step_up_required: bool = False
    challenge_id: int | None = None
    challenge_token: str | None = None
    demo_otp_code: str | None = None
    otp_sent_to: str | None = None
    otp_delivery_failed: bool = False
    resend_after_seconds: int | None = None
    locked: bool = False


class OtpVerifyRequest(BaseModel):
    """POST /login/verify-otp."""

    challenge_id: int = Field(gt=0)
    challenge_token: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=1, max_length=12)


class OtpResendRequest(BaseModel):
    """POST /login/resend-otp. Địa chỉ nhận do máy chủ quyết định, client không truyền được."""

    model_config = ConfigDict(extra="forbid")

    challenge_id: int = Field(gt=0)
    challenge_token: str = Field(min_length=1, max_length=128)


class AdminLoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=PASSWORD_MAX_LENGTH)


class AdminLoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class AdminLoginAttemptOut(BaseModel):
    """GET /admin/login-attempts, một lần thử đăng nhập quản trị, đọc từ `audit_log`."""

    id: int
    created_at: datetime
    outcome: str  # "success" | "failed" | "rejected"
    username: str
    ip: str
    user_agent: str | None = None
    familiar_ip: bool  # IP quen, được đếm riêng khi khoá
    refused_scope: str | None = None  # "ip" | "account" khi bị từ chối


class LoginEventOut(BaseModel):
    """Dùng cho GET /login-events: mỗi lần thử có một điểm rủi ro (`hybrid_risk_score`) và một hành động (`hybrid_action`)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int | None
    attempted_username: str
    success: bool
    ip_address: str
    country: str | None
    city: str | None
    is_synthetic: bool
    created_at: datetime

    asn: int | None = None
    os_name: str | None = None
    browser_name: str | None = None
    device_type: str | None = None
    hybrid_risk_score: int | None = None
    hybrid_action: str | None = None
    # `success`: mật khẩu đúng; `authenticated`: đã thật sự vào được (None: không theo dõi).
    authenticated: bool | None = None
    # None khi khối chấm điểm lỗi.
    risk_evidence: dict[str, Any] | None = None


class ActionBandsOut(BaseModel):
    """Ngưỡng hành động của hồ sơ hybrid đang dùng (ngưỡng nhóm, tài khoản có thể được nới riêng)."""

    alert_at: int
    step_up_at: int
    lock_at: int


class PaginatedLoginEvents(BaseModel):
    items: list[LoginEventOut]
    total: int
    page: int
    page_size: int
    action_bands: ActionBandsOut  # Biểu đồ vẽ theo ngưỡng đang dùng thay vì 40/70 cố định


class DashboardTotals(BaseModel):
    """Đếm lần thử trong cửa sổ của GET /dashboard/overview, theo hành động đã quyết định (`hybrid_action`)."""

    attempts: int  # lần thử thật (không tính lịch sử giả lập)
    failed: int
    allow: int
    alert: int
    step_up: int
    lock: int
    unscored: int  # lần thử thật nhưng không có điểm (khối chấm điểm lỗi)
    synthetic_history: int  # lịch sử giả lập nạp sẵn trong cửa sổ, không qua bộ chấm điểm
    rejected_while_blocked: int  # bị từ chối ở cửa (423), không có hàng login_events, đếm từ audit_log


class DashboardActiveBlocks(BaseModel):
    total: int
    ip: int
    username: int
    other: int  # cidr | asn, chỉ quản trị viên thêm tay


class DashboardPoint(BaseModel):
    """Một lần thử: một chấm trên biểu đồ điểm rủi ro và (nếu có toạ độ) trên bản đồ."""

    id: int
    created_at: datetime
    user_id: int | None  # None: tên đăng nhập không tồn tại
    username: str
    ip_address: str
    success: bool
    score: int | None
    action: str | None
    city: str | None
    country: str | None
    latitude: float | None
    longitude: float | None


class DashboardOverview(BaseModel):
    window_minutes: int
    since: datetime
    now: datetime
    totals: DashboardTotals
    active_blocks: DashboardActiveBlocks
    points: list[DashboardPoint]  # tối đa 500 lần thử gần nhất, tăng dần theo thời gian
    points_truncated: bool
    action_bands: ActionBandsOut


class AlertOut(BaseModel):
    """Dùng cho GET /alerts: một cảnh báo ứng với một sự cố."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    login_event_id: int
    user_id: int | None
    severity: str
    risk_score: int
    message: str
    resolved: bool
    created_at: datetime

    rule_id: str | None = None
    attack_family: str | None = None
    explanation: dict | None = None
    campaign_id: int | None = None
    status: str = "open"

    attack_family_confidence: float | None = None
    occurrence_count: int = 1
    last_seen_at: datetime | None = None
    priority_score: float | None = None


class AlertFeedbackRequest(BaseModel):
    """POST /alerts/{id}/feedback, quản trị viên xác nhận cảnh báo đúng hay báo nhầm."""

    correct: bool  # True = "Đúng" (cảnh báo hợp lý), False = "Báo nhầm"
    note: str | None = Field(default=None, max_length=500)


class PaginatedAlerts(BaseModel):
    items: list[AlertOut]
    total: int
    page: int
    page_size: int


class CampaignOut(BaseModel):
    """Dùng cho GET /campaigns, danh sách chiến dịch."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    label: str
    attack_family: str | None
    status: str
    alert_count: int
    targeted_accounts: int  # tính lúc truy vấn
    first_seen_at: datetime
    last_seen_at: datetime


class PaginatedCampaigns(BaseModel):
    items: list[CampaignOut]
    total: int
    page: int
    page_size: int


class CampaignTimelineItem(BaseModel):
    """Một alert trong timeline của chiến dịch."""

    alert_id: int
    user_id: int | None
    username: str | None  # None nếu tên đăng nhập không tồn tại
    attack_family: str | None
    severity: str
    risk_score: int
    message: str
    created_at: datetime


class CampaignGraphNode(BaseModel):
    id: str  # "user:alice" | "ip:1.2.3.4" | "asn:15169" | "device:mobile"
    kind: str  # "user" | "ip" | "asn" | "device"
    label: str


class CampaignGraphEdge(BaseModel):
    source: str
    target: str


class CampaignGraph(BaseModel):
    nodes: list[CampaignGraphNode]
    edges: list[CampaignGraphEdge]


class CampaignDetail(CampaignOut):
    """GET /campaigns/{id}, thêm timeline, danh sách tài khoản bị nhắm, đồ thị liên kết user-IP-ASN-thiết bị."""

    timeline: list[CampaignTimelineItem]
    targeted_usernames: list[str]
    graph: CampaignGraph


class BlocklistEntryOut(BaseModel):
    """Dùng cho GET /blocklist: các mục chặn (tự động và thủ công)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    kind: str  # ip | cidr | asn | username
    value: str
    reason: str | None
    added_by: str
    expires_at: datetime | None  # None = vĩnh viễn, chỉ quản trị viên đặt tay
    created_at: datetime


class BlocklistCreate(BaseModel):
    """POST /blocklist, quản trị viên chặn tay một nguồn. `duration_minutes` bỏ trống = vĩnh viễn (đến khi mở khoá)."""

    kind: Literal["ip", "cidr", "asn", "username"]
    value: str = Field(min_length=1, max_length=128)
    reason: str | None = Field(default=None, max_length=500)
    duration_minutes: int | None = Field(default=None, ge=1, le=525_600)


class PaginatedBlocklist(BaseModel):
    items: list[BlocklistEntryOut]
    total: int
    page: int
    page_size: int


class RuleParamOut(BaseModel):
    name: str
    kind: str  # suy từ kiểu của giá trị mặc định
    description: str
    unit: str
    minimum: float | None
    maximum: float | None
    default: Any
    value: Any  # override nếu có, mặc định nếu không


class RuleOut(BaseModel):
    """Dùng cho GET /rules: một luật với cấu hình hiệu lực (mặc định của registry ghép với ghi đè nếu có)."""

    id: str
    title: str
    category: str
    severity: str
    description: str
    notes: str
    techniques: list[str]
    needs: list[str]
    default_mode: str
    mode: str
    min_action: str | None = None  # None = chỉ là bằng chứng
    is_overridden: bool
    params: list[RuleParamOut]
    updated_by: str | None = None
    updated_at: datetime | None = None


class RuleUpdateRequest(BaseModel):
    """PUT /rules/{id}: chỉ đổi field có trong request. `params` ghi đè toàn bộ bộ tham số, không merge từng key."""

    mode: str | None = None
    params: dict[str, Any] | None = None


class ModelVersionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    version: str
    is_active: bool
    feature_signature: str | None
    metrics: dict | None
    trained_at: datetime | None
    created_at: datetime


class FeatureDriftOut(BaseModel):
    feature: str
    psi: float | None  # None = không đủ dữ liệu (NaN)
    verdict: str
    n_reference: int
    n_current: int


class ScoreDriftOut(BaseModel):
    """Trôi của điểm mô hình `hybrid_cp2` giữa hai cửa sổ log thật (dễ đọc hơn 50 đặc trưng)."""

    psi: float | None
    verdict: str
    ml_alert_share_reference: float | None  # tỉ lệ lần thử mà riêng hybrid_cp2 đủ cảnh báo, cửa sổ đầu
    ml_alert_share_current: float | None  # cửa sổ gần nhất


class DomainShiftOut(BaseModel):
    """Độ lệch miền đang dùng (đo trên bộ kịch bản có nhãn) và ước lượng lại từ log thật (trung vị lần thành công)."""

    success: float
    failure: float
    ci95_success: list[float] | None
    source: str | None
    live_estimate: float | None
    live_n: int


class ModelHealthOut(BaseModel):
    versions: list[ModelVersionOut]
    # Trôi: cửa sổ đầu so với cửa sổ gần nhất của log thật; khoảng cách với dữ liệu train RBA nằm ở rba_gap_*.
    drift_computed_at: datetime | None  # None = chưa từng tính
    drift_low_confidence: bool
    drift_n_reference: int
    drift_n_current: int
    drift_reference_from: datetime | None = None
    drift_reference_to: datetime | None = None
    drift_current_from: datetime | None = None
    drift_current_to: datetime | None = None
    drift_top_features: list[FeatureDriftOut]  # tối đa 15 đặc trưng trôi nhiều nhất, PSI giảm dần
    score_drift: ScoreDriftOut | None = None  # None = mô hình chưa nạp
    rba_gap_n_reference: int = 0
    rba_gap_top_features: list[FeatureDriftOut] = []  # khoảng cách train RBA -> cửa sổ gần nhất, không phải trôi
    domain_shift: DomainShiftOut | None = None


class KnownDeviceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    device_fingerprint: str
    user_agent: str | None
    first_seen_at: datetime
    last_seen_at: datetime

    @computed_field
    @property
    def label(self) -> str:
        return describe_device(self.user_agent)


class KnownLocationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    country: str | None
    city: str | None
    first_seen_at: datetime
    last_seen_at: datetime


class UserRiskProfileOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    threshold_delta: float
    feedback_count: int
    false_positive_count: int


class UserProfileOut(BaseModel):
    """GET /users/{id}/profile: timeline, cảnh báo, thiết bị và quốc gia quen của tài khoản."""

    id: int
    username: str
    created_at: datetime
    importance: float
    timeline: list[LoginEventOut]  # giới hạn số lượng trong router
    alerts: list[AlertOut]
    known_devices: list[KnownDeviceOut]
    known_locations: list[KnownLocationOut]
    risk_profile: UserRiskProfileOut | None  # None = chưa đủ phản hồi, dùng ngưỡng nhóm
    action_bands: ActionBandsOut  # ngưỡng nhóm + phần nới riêng nếu có
