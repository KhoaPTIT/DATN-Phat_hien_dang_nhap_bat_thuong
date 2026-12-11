"""Kết nối Redis dùng chung cho phần phát hiện; test và mô phỏng thay `redis_client` bằng fakeredis tại đây."""

from __future__ import annotations

import redis

from app.config import get_settings

_settings = get_settings()
redis_client = redis.Redis.from_url(_settings.redis_url, decode_responses=True)
