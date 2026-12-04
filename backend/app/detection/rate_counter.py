"""Kết nối Redis dùng chung cho phần phát hiện.

Các cửa sổ thời gian của luật nằm ở `app/detection/engine/state.py` (`RedisStore`); module này chỉ giữ kết nối mà
`rule_engine_runtime.build_rule_engine` dùng, để test và script mô phỏng thay `redis_client` bằng fakeredis ở một chỗ.
"""

from __future__ import annotations

import redis

from app.config import get_settings

_settings = get_settings()
redis_client = redis.Redis.from_url(_settings.redis_url, decode_responses=True)
