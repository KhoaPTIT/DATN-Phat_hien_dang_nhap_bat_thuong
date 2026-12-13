"""Đo độ trễ theo giai đoạn; không khoá deque vì với GIL sai số chỉ là lỡ vài số đo."""

from __future__ import annotations

import time
from collections import deque
from contextlib import contextmanager
from typing import Iterator

MAX_SAMPLES = 5_000

_samples: dict[str, deque[float]] = {}


def record(stage: str, ms: float) -> None:
    bucket = _samples.get(stage)
    if bucket is None:
        bucket = _samples[stage] = deque(maxlen=MAX_SAMPLES)
    bucket.append(ms)


@contextmanager
def timer(stage: str) -> Iterator[None]:
    started = time.perf_counter()
    try:
        yield
    finally:
        record(stage, (time.perf_counter() - started) * 1000)


def _percentile(sorted_values: list[float], q: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, int(round(q * (len(sorted_values) - 1))))
    return sorted_values[idx]


def percentiles(stage: str) -> dict[str, float] | None:
    bucket = _samples.get(stage)
    if not bucket:
        return None
    values = sorted(bucket)
    return {
        "count": len(values), "mean_ms": round(sum(values) / len(values), 3), "p50_ms": round(_percentile(values, 0.50), 3),
        "p95_ms": round(_percentile(values, 0.95), 3), "p99_ms": round(_percentile(values, 0.99), 3), "max_ms": round(values[-1], 3),
    }


def snapshot() -> dict[str, dict[str, float]]:
    return {stage: stats for stage in list(_samples) if (stats := percentiles(stage)) is not None}


def reset() -> None:
    _samples.clear()
