"""Kiểu dữ liệu dùng chung của rule engine v2.

Luật chỉ thấy `LoginAttempt` và `AccountHistory`, không biết dữ liệu đến từ /login, log lịch sử hay RBA.
Thời gian là thời gian của sự kiện để replay log cũ cho cùng kết quả như lúc ghi.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from functools import cached_property
from typing import Any, Mapping

SEVERITIES = ("low", "medium", "high")
MODES = ("enforce", "shadow", "off")
# Hành động tối thiểu của luật xác định theo thứ tự tăng dần; khớp `calibration.ACTIONS` bỏ "allow".
MIN_ACTIONS = ("alert", "step_up", "lock")
DEVICE_TYPES = ("mobile", "desktop", "tablet", "bot", "unknown")


def ua_hash(user_agent: str | None) -> str:
    """Dấu vân tay 12 ký tự hex của User-Agent, rỗng nếu thiếu."""
    return hashlib.sha1(user_agent.encode("utf-8")).hexdigest()[:12] if user_agent else ""


@dataclass(frozen=True)
class LoginAttempt:
    """Một lần thử đăng nhập, đầu vào duy nhất của mọi luật."""

    ts: float  # epoch giây của sự kiện
    username: str  # tên đăng nhập người dùng gõ (kể cả tên không tồn tại)
    success: bool
    ip: str
    user_key: str | None = None  # định danh tài khoản khi tài khoản tồn tại; None nếu tên không tồn tại
    asn: int | None = None
    country: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    user_agent: str | None = None
    browser: str | None = None
    os: str | None = None
    device_type: str | None = None  # mobile | desktop | tablet | bot | unknown
    # Nhãn chỉ có ở replay, không luật nào được đọc (test kiểm bằng cách đổi nhãn).
    labels: Mapping[str, bool] = field(default_factory=dict, compare=False, repr=False)

    @property
    def user_exists(self) -> bool:
        return self.user_key is not None

    @cached_property
    def ua_hash(self) -> str:
        """Dấu vân tay User-Agent, tính một lần cho mỗi lần thử."""
        return ua_hash(self.user_agent)

    @property
    def has_geo(self) -> bool:
        return self.latitude is not None and self.longitude is not None

    @classmethod
    def from_request(
        cls,
        *,
        username: str,
        user_id: int | None,
        success: bool,
        ip: str,
        user_agent: str | None,
        timestamp: datetime,
        geo: Any = None,
        asn: int | None = None,
        labels: Mapping[str, bool] | None = None,
    ) -> "LoginAttempt":
        """Dựng từ dữ liệu của luồng /login; `geo` là `GeoResult` hoặc None. `labels` chỉ dành cho replay."""
        from app.utils.device import parse_user_agent

        parsed = parse_user_agent(user_agent)
        return cls(
            ts=timestamp.timestamp(),
            username=username,
            success=success,
            ip=ip,
            user_key=None if user_id is None else str(user_id),
            asn=asn,
            country=getattr(geo, "country", None),
            city=getattr(geo, "city", None),
            latitude=getattr(geo, "latitude", None),
            longitude=getattr(geo, "longitude", None),
            user_agent=user_agent,
            browser=parsed.browser,
            os=parsed.os,
            device_type=parsed.device_type,
            labels=dict(labels) if labels else {},
        )


@dataclass(slots=True)  # slots: replay giữ hàng triệu tài khoản, bỏ `__dict__` tiết kiệm hàng trăm MB
class AccountHistory:
    """Quá khứ của tài khoản mà luật cần."""

    last_event_ts: float | None = None  # lần thử gần nhất (mọi kết quả), cho impossible travel
    last_event_lat: float | None = None
    last_event_lon: float | None = None
    last_success_ts: float | None = None  # lần thành công gần nhất, cho tài khoản ngủ đông
    n_success: int = 0
    # Chỉ dùng phép `in`; tuple nhẹ hơn frozenset khi replay hàng triệu tài khoản.
    known_countries: tuple[str, ...] = ()  # quốc gia đã từng đăng nhập thành công
    known_devices: tuple[str, ...] = ()  # `ua_hash` đã từng đăng nhập thành công
    known_ips: tuple[str, ...] = ()  # IP đã từng đăng nhập thành công (`multi_account_success`)


@dataclass(frozen=True)
class Finding:
    """Kết quả thô của luật khi khớp; engine gắn thêm id, mức nghiêm trọng, MITRE và chế độ."""

    message: str
    evidence: Mapping[str, Any] = field(default_factory=dict)
    severity: str | None = None  # None = dùng mức mặc định của luật
    # False = khớp ở phạm vi ASN: vẫn là bằng chứng nhưng không ép hành động tối thiểu. Trên RBA phạm vi ASN
    # của nhồi thông tin/rải mật khẩu khớp 684/532 lần trên 10.000 đăng nhập hợp lệ, phạm vi IP chỉ 0,7/24.
    forces: bool = True


@dataclass(frozen=True)
class RuleHit:
    rule_id: str
    severity: str
    message: str
    evidence: Mapping[str, Any]
    mode: str  # enforce (bằng chứng + được ép hành động tối thiểu) | shadow (chỉ là bằng chứng)
    techniques: tuple[str, ...]
    forces: bool = True  # False thì kể cả ở chế độ enforce cũng không ép hành động

    @property
    def is_shadow(self) -> bool:
        return self.mode == "shadow"


@dataclass
class Evaluation:
    """Kết quả chấm một lần thử: luật khớp, luật bị bỏ qua vì thiếu dữ liệu và luật lỗi."""

    hits: list[RuleHit] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    elapsed_ms: float = 0.0

    @property
    def enforced(self) -> list[RuleHit]:
        return [h for h in self.hits if not h.is_shadow]

    @property
    def shadowed(self) -> list[RuleHit]:
        return [h for h in self.hits if h.is_shadow]

    def by_rule(self) -> dict[str, RuleHit]:
        return {h.rule_id: h for h in self.hits}
