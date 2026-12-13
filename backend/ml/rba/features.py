"""Đặc tả 50 đặc trưng v2; features_sql.py tính cùng đặc trưng bằng DuckDB và test kiểm tra hai bên bằng nhau."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Sequence

US_PER_SECOND = 1_000_000
W_1H = 3_600 * US_PER_SECOND
W_24H = 24 * W_1H
W_7D = 7 * W_24H
DAY_US = W_24H

ALPHA = 1.0  # Độ mạnh của prior toàn cục khi làm mịn p_user
NULL_KEY = "∅"
RBA_CATCHALL_USER_ID = -4324475583306591935  # Tài khoản không tồn tại được gom vào một user như RBA

NOVELTY_ATTRS = ("country", "asn", "ip", "ua", "browser", "os", "device", "browser_family", "os_family")
FREEMAN_ATTRS = ("ip", "country", "asn", "ua", "browser", "os", "device")

DEVICE_CODES = {"mobile": 0, "desktop": 1, "tablet": 2, "bot": 3, "unknown": 4}
DEVICE_CODE_MISSING = 5

_VERSION_SUFFIX = re.compile(r" +[0-9][0-9.]*$")

FEATURE_GROUPS: dict[str, list[str]] = {
    "cur": ["cur_success", "cur_device_code"],
    "novelty": [f"new_{a}" for a in NOVELTY_ATTRS],
    "history": ["u_n_attempts", "u_n_success", "u_age_days"],
    "rhythm": [
        "u_secs_since_last", "u_secs_since_last_success", "u_fail_streak", "u_attempts_1h",
        "u_attempts_24h", "u_fails_24h", "u_distinct_ips_24h", "u_distinct_countries_7d",
    ],
    "freeman": [f"llr_{a}" for a in FREEMAN_ATTRS] + ["llr_sum"],
    "rarity": [f"rare_{a}" for a in FREEMAN_ATTRS],
    "infra_ip": [
        "ip_attempts_1h", "ip_attempts_24h", "ip_fail_ratio_24h", "ip_distinct_users_24h",
        "ip_unknown_attempts_24h", "ip_distinct_ua_24h", "ip_prior_attempts_all",
    ],
    "infra_asn": [
        "asn_attempts_1h", "asn_attempts_24h", "asn_fail_ratio_24h", "asn_distinct_users_24h",
        "asn_distinct_ips_24h", "asn_unknown_share_24h",
    ],
}
FEATURE_NAMES: list[str] = [name for names in FEATURE_GROUPS.values() for name in names]
FEATURE_VERSION = "v2"


def feature_signature() -> str:
    return hashlib.sha1(",".join(FEATURE_NAMES).encode("utf-8")).hexdigest()[:12]


def strip_version(name: str) -> str:
    return _VERSION_SUFFIX.sub("", name)


@dataclass(frozen=True)
class EventRecord:
    ts_us: int
    user_id: int | None
    ip: str
    asn: int | None
    country: str | None
    ua: str | None
    browser: str | None
    os: str | None
    device_type: str | None
    success: bool


def attr_key(event: EventRecord, attr: str) -> str:
    if attr == "ip":
        return event.ip
    if attr == "asn":
        return NULL_KEY if event.asn is None else str(event.asn)
    if attr == "browser_family":
        return strip_version(event.browser if event.browser is not None else NULL_KEY)
    if attr == "os_family":
        return strip_version(event.os if event.os is not None else NULL_KEY)
    value = {
        "country": event.country, "ua": event.ua, "browser": event.browser, "os": event.os,
        "device": event.device_type,
    }[attr]
    return NULL_KEY if value is None else value


@dataclass
class GlobalCounts:
    total: int = 0
    by_attr: dict[str, Counter] = field(default_factory=lambda: {a: Counter() for a in FREEMAN_ATTRS})

    @classmethod
    def from_events(cls, events: Iterable[EventRecord]) -> "GlobalCounts":
        counts = cls()
        for e in events:
            counts.total += 1
            for a in FREEMAN_ATTRS:
                counts.by_attr[a][attr_key(e, a)] += 1
        return counts


@dataclass(frozen=True)
class UserHistory:
    """Quá khứ tài khoản dạng tổng hợp, đủ cho mọi đặc trưng mà không giữ danh sách sự kiện."""

    n_attempts: int
    n_success: int
    first_ts_us: int | None
    last_ts_us: int | None
    last_success_ts_us: int | None
    fail_streak: int
    success_counts: dict[str, Counter]
    attempts_1h: int
    attempts_24h: int
    fails_24h: int
    distinct_ips_24h: int
    distinct_countries_7d: int

    @classmethod
    def from_events(cls, t_us: int, events: Sequence[EventRecord]) -> "UserHistory":
        successes = [e for e in events if e.success]
        last_success = max((e.ts_us for e in successes), default=None)
        counts: dict[str, Counter] = {a: Counter() for a in FREEMAN_ATTRS}
        for e in successes:
            for a in FREEMAN_ATTRS:
                counts[a][attr_key(e, a)] += 1
        in_24h = [e for e in events if e.ts_us > t_us - W_24H]
        return cls(
            n_attempts=len(events),
            n_success=len(successes),
            first_ts_us=min((e.ts_us for e in events), default=None),
            last_ts_us=max((e.ts_us for e in events), default=None),
            last_success_ts_us=last_success,
            fail_streak=len(events) if last_success is None else sum(1 for e in events if e.ts_us > last_success),
            success_counts=counts,
            attempts_1h=sum(1 for e in events if e.ts_us > t_us - W_1H),
            attempts_24h=len(in_24h),
            fails_24h=sum(1 for e in in_24h if not e.success),
            distinct_ips_24h=len({e.ip for e in in_24h}),
            distinct_countries_7d=len({attr_key(e, "country") for e in events if e.ts_us > t_us - W_7D}),
        )

    def seen(self, attr: str, key: str) -> int:
        if attr in ("browser_family", "os_family"):
            full = self.success_counts["browser" if attr == "browser_family" else "os"]
            return sum(n for value, n in full.items() if strip_version(value) == key)
        return self.success_counts[attr][key]


@dataclass(frozen=True)
class InfraStats:
    attempts_1h: int
    attempts_24h: int
    fails_24h: int
    distinct_users_24h: int
    unknown_attempts_24h: int
    distinct_uas_24h: int
    distinct_ips_24h: int
    attempts_all: int | None

    @classmethod
    def from_events(cls, t_us: int, events: Sequence[EventRecord], *, with_all_time: bool = True) -> "InfraStats":
        in_24h = [e for e in events if e.ts_us > t_us - W_24H]
        return cls(
            attempts_1h=sum(1 for e in in_24h if e.ts_us > t_us - W_1H),
            attempts_24h=len(in_24h),
            fails_24h=sum(1 for e in in_24h if not e.success),
            distinct_users_24h=len({e.user_id for e in in_24h if e.user_id is not None}),
            unknown_attempts_24h=sum(1 for e in in_24h if e.user_id is None),
            distinct_uas_24h=len({attr_key(e, "ua") for e in in_24h}),
            distinct_ips_24h=len({e.ip for e in in_24h}),
            attempts_all=len(events) if with_all_time else None,
        )


@dataclass
class HistorySummary:
    user: UserHistory | None
    ip: InfraStats
    asn: InfraStats | None
    global_counts: GlobalCounts


def summarize_history(event: EventRecord, prior: Sequence[EventRecord]) -> HistorySummary:
    """Lọc toàn bộ sự kiện trước đó nên chậm, chỉ dùng cho test."""
    t = event.ts_us
    before = [e for e in prior if e.ts_us < t]
    user = None
    if event.user_id is not None:
        user = UserHistory.from_events(t, [e for e in before if e.user_id == event.user_id])
    asn = None
    if event.asn is not None:
        asn = InfraStats.from_events(t, [e for e in before if e.asn == event.asn], with_all_time=False)
    return HistorySummary(
        user=user,
        ip=InfraStats.from_events(t, [e for e in before if e.ip == event.ip]),
        asn=asn,
        global_counts=GlobalCounts.from_events(e for e in before if e.success and e.user_id is not None),
    )


def _ratio(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator > 0 else math.nan


def features_from_summary(event: EventRecord, summary: HistorySummary) -> dict[str, float]:
    t = event.ts_us
    nan = math.nan
    f: dict[str, float] = {name: nan for name in FEATURE_NAMES}

    f["cur_success"] = 1.0 if event.success else 0.0
    f["cur_device_code"] = float(DEVICE_CODES.get(event.device_type, DEVICE_CODE_MISSING))

    gc = summary.global_counts
    p_global = {a: (gc.by_attr[a][attr_key(event, a)] + 1.0) / (gc.total + 1.0) for a in FREEMAN_ATTRS}
    for a in FREEMAN_ATTRS:
        f[f"rare_{a}"] = -math.log(p_global[a])

    uh = summary.user
    if uh is not None:
        n_success = uh.n_success
        f["u_n_attempts"] = float(uh.n_attempts)
        f["u_n_success"] = float(n_success)

        for a in NOVELTY_ATTRS:
            f[f"new_{a}"] = 1.0 if uh.seen(a, attr_key(event, a)) == 0 else 0.0

        llr_total = 0.0
        for a in FREEMAN_ATTRS:
            seen = uh.seen(a, attr_key(event, a))
            p_user = (seen + ALPHA * p_global[a]) / (n_success + ALPHA)
            llr = math.log(p_global[a]) - math.log(p_user)
            f[f"llr_{a}"] = llr
            llr_total += llr
        f["llr_sum"] = llr_total

        if uh.n_attempts:
            f["u_age_days"] = (t - uh.first_ts_us) / DAY_US
            f["u_secs_since_last"] = (t - uh.last_ts_us) / US_PER_SECOND
        if n_success:
            f["u_secs_since_last_success"] = (t - uh.last_success_ts_us) / US_PER_SECOND
        f["u_fail_streak"] = float(uh.fail_streak)

        f["u_attempts_1h"] = float(uh.attempts_1h)
        f["u_attempts_24h"] = float(uh.attempts_24h)
        f["u_fails_24h"] = float(uh.fails_24h)
        f["u_distinct_ips_24h"] = float(uh.distinct_ips_24h)
        f["u_distinct_countries_7d"] = float(uh.distinct_countries_7d)

    ip = summary.ip
    f["ip_attempts_24h"] = float(ip.attempts_24h)
    f["ip_attempts_1h"] = float(ip.attempts_1h)
    f["ip_fail_ratio_24h"] = _ratio(ip.fails_24h, ip.attempts_24h)
    f["ip_distinct_users_24h"] = float(ip.distinct_users_24h)
    f["ip_unknown_attempts_24h"] = float(ip.unknown_attempts_24h)
    f["ip_distinct_ua_24h"] = float(ip.distinct_uas_24h)
    f["ip_prior_attempts_all"] = float(ip.attempts_all)

    if event.asn is not None:
        asn = summary.asn
        f["asn_attempts_24h"] = float(asn.attempts_24h)
        f["asn_attempts_1h"] = float(asn.attempts_1h)
        f["asn_fail_ratio_24h"] = _ratio(asn.fails_24h, asn.attempts_24h)
        f["asn_distinct_users_24h"] = float(asn.distinct_users_24h)
        f["asn_distinct_ips_24h"] = float(asn.distinct_ips_24h)
        f["asn_unknown_share_24h"] = _ratio(asn.unknown_attempts_24h, asn.attempts_24h)

    return f


def compute_features_spec(event: EventRecord, prior: Sequence[EventRecord]) -> dict[str, float]:
    return features_from_summary(event, summarize_history(event, prior))
