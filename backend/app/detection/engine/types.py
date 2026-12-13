from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from functools import cached_property
from typing import Any, Mapping

SEVERITIES = ("low", "medium", "high")
MODES = ("enforce", "shadow", "off")
MIN_ACTIONS = ("alert", "step_up", "lock")
DEVICE_TYPES = ("mobile", "desktop", "tablet", "bot", "unknown")


def ua_hash(user_agent: str | None) -> str:
    return hashlib.sha1(user_agent.encode("utf-8")).hexdigest()[:12] if user_agent else ""


@dataclass(frozen=True)
class LoginAttempt:
    ts: float
    username: str
    success: bool
    ip: str
    user_key: str | None = None
    asn: int | None = None
    country: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    user_agent: str | None = None
    browser: str | None = None
    os: str | None = None
    device_type: str | None = None
    # Nhãn chỉ có ở replay, luật không được đọc.
    labels: Mapping[str, bool] = field(default_factory=dict, compare=False, repr=False)

    @property
    def user_exists(self) -> bool:
        return self.user_key is not None

    @cached_property
    def ua_hash(self) -> str:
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


@dataclass(slots=True)  # Dùng slots vì replay giữ hàng triệu tài khoản
class AccountHistory:
    last_event_ts: float | None = None
    last_event_lat: float | None = None
    last_event_lon: float | None = None
    last_success_ts: float | None = None
    n_success: int = 0
    known_countries: tuple[str, ...] = ()
    known_devices: tuple[str, ...] = ()
    known_ips: tuple[str, ...] = ()


@dataclass(frozen=True)
class Finding:
    message: str
    evidence: Mapping[str, Any] = field(default_factory=dict)
    severity: str | None = None
    # False khi khớp ở phạm vi ASN: vẫn là bằng chứng nhưng không ép hành động.
    forces: bool = True


@dataclass(frozen=True)
class RuleHit:
    rule_id: str
    severity: str
    message: str
    evidence: Mapping[str, Any]
    mode: str
    techniques: tuple[str, ...]
    forces: bool = True

    @property
    def is_shadow(self) -> bool:
        return self.mode == "shadow"


@dataclass
class Evaluation:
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
