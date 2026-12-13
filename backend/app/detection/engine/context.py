from __future__ import annotations

import sys
from collections import Counter
from typing import Protocol

from app.detection.engine.types import AccountHistory, LoginAttempt


class HistoryProvider(Protocol):
    def get(self, user_key: str | None) -> AccountHistory | None:
        ...

    def update(self, attempt: LoginAttempt) -> None:
        ...


class GlobalStats(Protocol):
    @property
    def total_successes(self) -> int: ...

    def asn_successes(self, asn: int) -> int: ...

    def update(self, attempt: LoginAttempt) -> None: ...


class MemoryHistory:
    def __init__(self) -> None:
        self._accounts: dict[str, AccountHistory] = {}

    def __len__(self) -> int:
        return len(self._accounts)

    def get(self, user_key: str | None) -> AccountHistory | None:
        return None if user_key is None else self._accounts.get(user_key)

    def update(self, attempt: LoginAttempt) -> None:
        if attempt.user_key is None:
            return
        h = self._accounts.setdefault(attempt.user_key, AccountHistory())
        h.last_event_ts = attempt.ts
        h.last_event_lat, h.last_event_lon = attempt.latitude, attempt.longitude
        if attempt.success:
            h.last_success_ts = attempt.ts
            h.n_success += 1
            if attempt.country and attempt.country not in h.known_countries:
                h.known_countries += (sys.intern(attempt.country),)  # Intern chuỗi vì nhiều tài khoản dùng chung vài trăm giá trị
            if attempt.ua_hash and attempt.ua_hash not in h.known_devices:
                h.known_devices += (sys.intern(attempt.ua_hash),)
            if attempt.ip not in h.known_ips:
                h.known_ips += (attempt.ip,)


class MemoryGlobalStats:
    def __init__(self) -> None:
        self._total = 0
        self._by_asn: Counter[int] = Counter()

    @property
    def total_successes(self) -> int:
        return self._total

    def asn_successes(self, asn: int) -> int:
        return self._by_asn.get(asn, 0)

    def update(self, attempt: LoginAttempt) -> None:
        if attempt.success and attempt.user_key is not None and attempt.asn is not None:
            self._total += 1
            self._by_asn[attempt.asn] += 1
