"""Bộ chấm của rule engine v2: ghi lần thử vào chỉ mục cửa sổ thời gian, chạy các luật đang bật và trả các luật khớp.

Lần thử được ghi vào chỉ mục trước khi chấm nên số đếm đã gồm chính nó; lịch sử tài khoản thì chưa.
Luật thiếu dữ liệu bị bỏ qua kèm lý do, luật lỗi không ảnh hưởng luật khác.
"""

from __future__ import annotations

import logging
import time
from types import SimpleNamespace
from typing import Mapping

from app.detection.engine import indexes
from app.detection.engine.context import GlobalStats, HistoryProvider, MemoryGlobalStats, MemoryHistory
from app.detection.engine.intel import Blocklist, ThreatIntel
from app.detection.engine.registry import NEEDS, REGISTRY, RuleConfig, RuleContext, RuleSpec
from app.detection.engine.state import MemoryStore, WindowStore
from app.detection.engine.types import AccountHistory, Evaluation, Finding, LoginAttempt, RuleHit

logger = logging.getLogger("rule_engine")


class RuleEngine:
    def __init__(
        self,
        config: RuleConfig | None = None,
        *,
        store: WindowStore | None = None,
        history: HistoryProvider | None = None,
        intel: ThreatIntel | None = None,
        blocklist: Blocklist | None = None,
        stats: GlobalStats | None = None,
        registry: Mapping[str, RuleSpec] | None = None,
    ) -> None:
        self.registry = REGISTRY if registry is None else registry
        self.store = MemoryStore() if store is None else store
        self.history = MemoryHistory() if history is None else history
        self.intel = ThreatIntel() if intel is None else intel  # rỗng: luật hạ tầng bị bỏ qua vì chưa nạp danh sách
        self.blocklist = Blocklist() if blocklist is None else blocklist
        self.stats = MemoryGlobalStats() if stats is None else stats
        self.set_config(config or RuleConfig())

    def set_config(self, config: RuleConfig) -> None:
        """Áp cấu hình mới mà không mất trạng thái cửa sổ đã ghi."""
        self.config = config
        self._plan: list[tuple[RuleSpec, str, SimpleNamespace]] = []
        for spec in self.registry.values():
            mode = config.mode_of(spec)
            if mode != "off":
                self._plan.append((spec, mode, config.resolved_params(spec)))


    def _available(self, attempt: LoginAttempt, history: AccountHistory | None) -> dict[str, bool]:
        """Dữ liệu nào có ở lần thử này, tính một lần cho mọi luật (khoá là mã trong `registry.NEEDS`)."""
        loaded = self.intel.loaded
        return {
            "account": attempt.user_exists,
            "asn": attempt.asn is not None,
            "country": bool(attempt.country),
            "geo": attempt.has_geo,
            "user_agent": bool(attempt.user_agent),
            "history": history is not None,
            "tor_list": loaded.get("tor", False),
            "datacenter_list": loaded.get("datacenter", False),
            "vpn_list": loaded.get("vpn", False),
            "global_stats": True,
        }

    @staticmethod
    def _missing(spec: RuleSpec, available: dict[str, bool]) -> str | None:
        """Lý do luật phải bỏ qua vì thiếu dữ liệu, hoặc None nếu đủ."""
        for need in spec.needs:
            if not available[need]:
                return f"thiếu {NEEDS[need]}"
        return None


    def observe(self, attempt: LoginAttempt) -> None:
        """Ghi lần thử vào chỉ mục, lịch sử và thống kê mà không chạy luật. Replay dùng để mọi dòng đều được đếm."""
        indexes.record(self.store, attempt, self.history.get(attempt.user_key))
        self.history.update(attempt)
        self.stats.update(attempt)

    def probe(self, attempt: LoginAttempt) -> "Probe":
        """Mở lần thử để chấm với tham số tuỳ ý; thoát khối `with` thì cập nhật lịch sử như `evaluate`."""
        return Probe(self, attempt)


    def evaluate(self, attempt: LoginAttempt, record: bool = True) -> Evaluation:
        """Chấm một lần thử. `record=False` chỉ truy vấn, không đổi trạng thái."""
        started = time.perf_counter()
        history = self.history.get(attempt.user_key)  # cập nhật sau khi chấm
        if record:
            indexes.record(self.store, attempt, history)
        available = self._available(attempt, history)

        result = Evaluation()
        for spec, mode, params in self._plan:
            reason = self._missing(spec, available)
            if reason is not None:
                result.skipped[spec.id] = reason
                continue
            ctx = RuleContext(attempt, self.store, history, self.intel, self.blocklist, self.stats, params)
            try:
                finding = spec.evaluate(ctx)
            except Exception as exc:  # noqa: BLE001 - một luật lỗi không được chặn các luật còn lại hay luồng đăng nhập
                logger.exception("luật %s lỗi", spec.id)
                result.errors[spec.id] = f"{type(exc).__name__}: {exc}"
                continue
            if finding is not None:
                result.hits.append(RuleHit(spec.id, finding.severity or spec.severity, finding.message, dict(finding.evidence), mode, spec.techniques, finding.forces))

        if record:
            self.history.update(attempt)
            self.stats.update(attempt)
        result.elapsed_ms = (time.perf_counter() - started) * 1000
        return result


class Probe:
    """Lần thử đã ghi vào chỉ mục, sẵn sàng chạy luật với nhiều bộ tham số (`RuleEngine.probe`)."""

    def __init__(self, engine: RuleEngine, attempt: LoginAttempt) -> None:
        self.engine, self.attempt = engine, attempt
        self.history = engine.history.get(attempt.user_key)
        indexes.record(engine.store, attempt, self.history)
        self._available = engine._available(attempt, self.history)

    def __enter__(self) -> "Probe":
        return self

    def __exit__(self, *exc_info) -> bool:
        self.engine.history.update(self.attempt)
        self.engine.stats.update(self.attempt)
        return False

    def run(self, spec: RuleSpec, params: SimpleNamespace) -> Finding | None:
        """Kết quả của luật `spec` với `params`; None nếu thiếu dữ liệu hoặc không khớp. Lỗi của luật được ném ra."""
        if RuleEngine._missing(spec, self._available) is not None:
            return None
        e = self.engine
        return spec.evaluate(RuleContext(self.attempt, e.store, self.history, e.intel, e.blocklist, e.stats, params))
