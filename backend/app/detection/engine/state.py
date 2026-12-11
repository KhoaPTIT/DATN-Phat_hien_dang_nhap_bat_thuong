"""Kho cửa sổ thời gian cho rule engine v2: đếm sự kiện (`log_*`) và giá trị khác nhau (`set_*`) trong khoảng gần đây.

Có hai bản cài đặt cùng ngữ nghĩa: `MemoryStore` cho replay/test và `RedisStore` (sorted set) cho luồng thật.
Thời gian luôn là thời gian của sự kiện, không phải giờ hệ thống.
"""

from __future__ import annotations

import time
import uuid
from abc import ABC, abstractmethod
from bisect import bisect_left, bisect_right, insort
from collections import OrderedDict

KEY_PREFIX = "rule:"
_EXPIRE_SLACK_SECONDS = 60


class WindowStore(ABC):
    @abstractmethod
    def log_add(self, key: str, ts: float, ttl: float) -> None:
        """Thêm mốc thời gian vào nhật ký `key`; mốc cũ hơn `ttl` giây so với `ts` bị bỏ."""

    @abstractmethod
    def log_count(self, key: str, since: float) -> int:
        """Số mốc có thời gian > `since`."""

    @abstractmethod
    def log_recent(self, key: str, n: int) -> list[float]:
        """`n` mốc gần nhất, xếp tăng dần theo thời gian."""

    @abstractmethod
    def set_add(self, key: str, ts: float, value: str, ttl: float) -> None:
        """Ghi nhận thấy `value` lúc `ts`; giá trị đã có thì cập nhật lần thấy cuối."""

    @abstractmethod
    def set_count(self, key: str, since: float, cap: int | None = None) -> int:
        """Số giá trị khác nhau có lần thấy cuối > `since`; nếu có `cap` thì trả `min(số thật, cap)`."""

    @abstractmethod
    def set_values(self, key: str, since: float, limit: int = 100) -> list[str]:
        """Tối đa `limit` giá trị (mới nhất trước) có lần thấy cuối > `since`."""


class MemoryStore(WindowStore):
    """`sweep_every`: dọn khoá quá hạn sau mỗi chừng này lần ghi (không ít hơn số khoá còn lại sau lần dọn trước,
    để chi phí chia đều O(1)). 0 = không dọn.
    """

    def __init__(self, sweep_every: int = 100_000) -> None:
        self._logs: dict[str, list[float]] = {}
        self._sets: dict[str, OrderedDict[str, float]] = {}
        self._expiry: dict[str, float] = {}  # khoá -> mốc mới nhất + ttl; sau thời điểm này khoá hết hiệu lực
        self._clock = float("-inf")  # thời gian sự kiện lớn nhất đã thấy, không phải giờ hệ thống
        self._sweep_every, self._writes, self._threshold = sweep_every, 0, sweep_every

    def _touch(self, key: str, ts: float, ttl: float) -> None:
        expiry = ts + ttl
        if expiry > self._expiry.get(key, float("-inf")):
            self._expiry[key] = expiry
        if ts > self._clock:
            self._clock = ts
        self._writes += 1
        if self._sweep_every and self._writes >= self._threshold:
            self.sweep()

    def sweep(self) -> int:
        """Xoá khoá mà mọi mốc đã quá `ttl` (cộng độ trễ cho phép như Redis); số đếm của luật không đổi. Trả số khoá đã xoá."""
        limit = self._clock - _EXPIRE_SLACK_SECONDS
        dead = [key for key, expiry in self._expiry.items() if expiry < limit]
        for key in dead:
            del self._expiry[key]
            self._logs.pop(key, None)
            self._sets.pop(key, None)
        self._writes, self._threshold = 0, max(self._sweep_every, len(self._expiry))  # lần dọn sau: khi số lần ghi bằng số khoá còn giữ
        return len(dead)

    def log_add(self, key: str, ts: float, ttl: float) -> None:
        times = self._logs.setdefault(key, [])
        if times and ts < times[-1]:
            insort(times, ts)  # hai tiến trình có thể lệch vài mili-giây: giữ mảng có thứ tự
        else:
            times.append(ts)
        cutoff = ts - ttl
        if times[0] < cutoff:
            del times[: bisect_left(times, cutoff)]
        self._touch(key, ts, ttl)

    def log_count(self, key: str, since: float) -> int:
        times = self._logs.get(key)
        return 0 if not times else len(times) - bisect_right(times, since)

    def log_recent(self, key: str, n: int) -> list[float]:
        times = self._logs.get(key)
        return [] if not times or n <= 0 else times[-n:]

    def set_add(self, key: str, ts: float, value: str, ttl: float) -> None:
        seen = self._sets.setdefault(key, OrderedDict())
        seen.pop(value, None)
        seen[value] = ts  # cuối OrderedDict = mới nhất
        cutoff = ts - ttl
        while seen:
            oldest = next(iter(seen.values()))
            if oldest >= cutoff:
                break
            seen.popitem(last=False)
        self._touch(key, ts, ttl)

    def set_count(self, key: str, since: float, cap: int | None = None) -> int:
        seen = self._sets.get(key)
        if not seen:
            return 0
        count = 0
        for last_seen in reversed(seen.values()):
            if last_seen <= since or (cap is not None and count >= cap):
                break
            count += 1
        return count

    def set_values(self, key: str, since: float, limit: int = 100) -> list[str]:
        seen = self._sets.get(key)
        if not seen:
            return []
        out: list[str] = []
        for value, last_seen in reversed(seen.items()):
            if last_seen <= since or len(out) >= limit:
                break
            out.append(value)
        return out

    def keys(self) -> int:
        """Số khoá đang giữ."""
        return len(self._expiry)


class RedisStore(WindowStore):
    """Cài đặt trên Redis sorted set; `client` là `redis.Redis(decode_responses=True)` hoặc fakeredis."""

    def __init__(self, client, prefix: str = KEY_PREFIX) -> None:
        self.client, self.prefix = client, prefix

    def _key(self, key: str) -> str:
        return f"{self.prefix}{key}"

    def _write(self, key: str, mapping: dict[str, float], ts: float, ttl: float) -> None:
        full = self._key(key)
        pipe = self.client.pipeline()
        pipe.zadd(full, mapping)
        pipe.zremrangebyscore(full, "-inf", ts - ttl - 1e-9)
        pipe.expire(full, int(ttl) + _EXPIRE_SLACK_SECONDS)
        pipe.execute()

    def log_add(self, key: str, ts: float, ttl: float) -> None:
        self._write(key, {f"{ts}:{uuid.uuid4().hex}": ts}, ts, ttl)  # uuid để hai lần thất bại cùng thời điểm không bị gộp

    def log_count(self, key: str, since: float) -> int:
        return int(self.client.zcount(self._key(key), f"({since}", "+inf"))

    def log_recent(self, key: str, n: int) -> list[float]:
        if n <= 0:
            return []
        rows = self.client.zrevrange(self._key(key), 0, n - 1, withscores=True)
        return sorted(float(score) for _, score in rows)

    def set_add(self, key: str, ts: float, value: str, ttl: float) -> None:
        self._write(key, {value: ts}, ts, ttl)  # zadd ghi đè điểm nên giữ lần thấy cuối

    def set_count(self, key: str, since: float, cap: int | None = None) -> int:
        count = int(self.client.zcount(self._key(key), f"({since}", "+inf"))
        return count if cap is None else min(count, cap)

    def set_values(self, key: str, since: float, limit: int = 100) -> list[str]:
        return list(self.client.zrevrangebyscore(self._key(key), "+inf", f"({since}", start=0, num=limit))


def now() -> float:
    """Giờ hệ thống, chỉ dùng cho luồng thật; replay truyền thời gian của sự kiện."""
    return time.time()
