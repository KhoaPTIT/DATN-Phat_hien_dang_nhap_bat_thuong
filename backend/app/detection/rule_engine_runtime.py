"""Dựng `RuleEngine` cho luồng /login: cửa sổ thời gian trong Redis, lịch sử tài khoản đọc từ DB mỗi lần
để đúng cả khi chạy nhiều worker.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection import rate_counter
from app.detection.engine import Blocklist, RedisStore, RuleConfig, RuleEngine, ThreatIntel
from app.detection.engine.intel import BlockEntry
from app.detection.engine.types import AccountHistory, LoginAttempt
from app.detection.login_context import LoginContext, fetch_account_snapshot, shared_global_counts
from app.models import BlocklistEntry, RuleOverride
from app.utils.time import ensure_utc
from ml.rba.features import GlobalCounts

logger = logging.getLogger("rule_engine_runtime")

BLOCKLIST_CACHE_TTL_SECONDS = 15.0
RULE_CONFIG_CACHE_TTL_SECONDS = 15.0  # cần thấy thay đổi qua /rules tương đối nhanh
_THREAT_INTEL: ThreatIntel | None = None


def load_threat_intel_at_startup() -> ThreatIntel:
    global _THREAT_INTEL
    try:
        _THREAT_INTEL = ThreatIntel.load()
        logger.info("đã nạp threat intel: %s", _THREAT_INTEL.status())
    except Exception:  # noqa: BLE001 - danh sách lỗi/thiếu không được chặn khởi động; luật liên quan tự bỏ qua (Evaluation.skipped)
        logger.exception("lỗi khi nạp threat intel — luật Tor/datacenter/VPN sẽ bị bỏ qua")
        _THREAT_INTEL = ThreatIntel()
    return _THREAT_INTEL


def _get_threat_intel() -> ThreatIntel:
    if _THREAT_INTEL is None:
        return load_threat_intel_at_startup()
    return _THREAT_INTEL


@dataclass
class DbAccountHistory:
    """`HistoryProvider` đọc lịch sử tài khoản qua `AccountSnapshot`; `update()` là no-op."""

    db: Session
    before: datetime  # mốc của lần thử đang chấm
    preloaded: dict[str, AccountHistory | None] = field(default_factory=dict)

    def get(self, user_key: str | None) -> AccountHistory | None:
        if user_key is None:
            return None
        if user_key not in self.preloaded:
            try:
                user_id = int(user_key)
            except ValueError:
                return None
            self.preloaded[user_key] = fetch_account_snapshot(self.db, user_id, self.before).account_history()
        return self.preloaded[user_key]

    def update(self, attempt: LoginAttempt) -> None:
        pass


@dataclass
class SharedGlobalStats:
    """`GlobalStats` cho `rare_network_login`: số lần thành công theo ASN từ `GlobalCountsCache`."""

    db: Session
    before: datetime
    counts: GlobalCounts | None = None

    def _counts(self) -> GlobalCounts:
        if self.counts is None:
            self.counts = shared_global_counts(self.db, self.before)
        return self.counts

    @property
    def total_successes(self) -> int:
        return self._counts().total

    def asn_successes(self, asn: int) -> int:
        return self._counts().by_attr["asn"][str(asn)]  # khoá theo `attr_key` của đặc tả

    def update(self, attempt: LoginAttempt) -> None:
        pass


_blocklist_cache: Blocklist | None = None
_blocklist_cached_at = -1.0


def refresh_blocklist(db: Session, force: bool = False) -> Blocklist:
    """Dựng lại `Blocklist` từ bảng `blocklist` mỗi `BLOCKLIST_CACHE_TTL_SECONDS` giây."""
    global _blocklist_cache, _blocklist_cached_at
    now = time.monotonic()
    if not force and _blocklist_cache is not None and now - _blocklist_cached_at < BLOCKLIST_CACHE_TTL_SECONDS:
        return _blocklist_cache
    blocklist = Blocklist()
    for row in db.execute(select(BlocklistEntry)).scalars():
        expires_at = None if row.expires_at is None else ensure_utc(row.expires_at).timestamp()
        # Chuẩn hoá như `Blocklist.add` vì DB giữ nguyên giá trị lúc ghi.
        try:
            value = Blocklist._normalize(row.kind, row.value)
        except ValueError:
            logger.warning("bỏ qua mục blocklist id=%s không hợp lệ (%s=%r)", row.id, row.kind, row.value)
            continue
        blocklist.add_entry(BlockEntry(kind=row.kind, value=value, reason=row.reason or "", expires_at=expires_at, added_by=row.added_by))
    _blocklist_cache, _blocklist_cached_at = blocklist, now
    return blocklist


def invalidate_blocklist_cache() -> None:
    """Gọi ngay sau khi thêm/xoá mục chặn để không phải chờ hết TTL."""
    global _blocklist_cached_at
    _blocklist_cached_at = -1.0


_rule_config_cache: RuleConfig | None = None
_rule_config_cached_at = -1.0


def refresh_rule_config(db: Session, force: bool = False) -> RuleConfig:
    """Dựng lại `RuleConfig` từ bảng `rule_overrides` mỗi `RULE_CONFIG_CACHE_TTL_SECONDS` giây."""
    global _rule_config_cache, _rule_config_cached_at
    now = time.monotonic()
    if not force and _rule_config_cache is not None and now - _rule_config_cached_at < RULE_CONFIG_CACHE_TTL_SECONDS:
        return _rule_config_cache
    config = RuleConfig()
    for row in db.execute(select(RuleOverride)).scalars():
        if row.mode is not None:
            config.modes[row.rule_id] = row.mode
        if row.params is not None:
            config.params[row.rule_id] = dict(row.params)
    _rule_config_cache, _rule_config_cached_at = config, now
    return config


def invalidate_rule_config_cache() -> None:
    """Gọi ngay sau khi đổi cấu hình một luật."""
    global _rule_config_cached_at
    _rule_config_cached_at = -1.0


def build_rule_engine(
    db: Session, config: RuleConfig | None = None, *, before: datetime | None = None, context: LoginContext | None = None
) -> RuleEngine:
    """`RuleEngine` cho một lần chấm.

    `store` dựng mới trên `rate_counter.redis_client` để test thay được bằng fakeredis.
    `config=None` đọc `rule_overrides`; truyền `RuleConfig` khác để bỏ qua ghi đè (replay ngoại tuyến).
    """
    before = ensure_utc(before) if before is not None else datetime.now(timezone.utc)
    store = RedisStore(rate_counter.redis_client)
    resolved_config = refresh_rule_config(db) if config is None else config
    history = DbAccountHistory(db, before)
    stats = SharedGlobalStats(db, before)
    if context is not None:
        if context.attempt.user_key is not None:
            history.preloaded[context.attempt.user_key] = context.account_history
        stats.counts = context.summary.global_counts
    return RuleEngine(resolved_config, store=store, history=history, intel=_get_threat_intel(), blocklist=refresh_blocklist(db), stats=stats)
