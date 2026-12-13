"""Small Redis cache with graceful degradation.

Redis is optional: when it is absent the dashboard reads PostgreSQL directly.
When present it absorbs repeated overview queries (the busiest page) and keeps
the Kubernetes demo honest about multi-replica cache sharing.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

from .config import settings

log = logging.getLogger("kestrel.cache")

_client = None
_disabled = not settings.redis_enabled


def _get_client():
    global _client, _disabled
    if _disabled:
        return None
    if _client is None:
        try:
            import redis

            _client = redis.Redis.from_url(
                settings.redis_url,
                socket_connect_timeout=1.5,
                socket_timeout=1.5,
                decode_responses=True,
            )
            _client.ping()
        except Exception as exc:  # pragma: no cover - optional dependency of infra
            log.warning("Redis unavailable, continuing without cache: %s", exc)
            _client = None
            _disabled = True
    return _client


def get_json(key: str) -> Any | None:
    client = _get_client()
    if client is None:
        return None
    try:
        raw = client.get(key)
        return json.loads(raw) if raw else None
    except Exception:
        return None


def set_json(key: str, value: Any, ttl: int = 8) -> None:
    client = _get_client()
    if client is None:
        return
    try:
        client.setex(key, ttl, json.dumps(value, default=str))
    except Exception:
        pass


def cached(key: str, ttl: int, producer: Callable[[], Any]) -> Any:
    hit = get_json(key)
    if hit is not None:
        return hit
    value = producer()
    set_json(key, value, ttl=ttl)
    return value


def ping() -> dict:
    client = _get_client()
    if client is None:
        return {"status": "disabled" if not settings.redis_enabled else "unavailable"}
    try:
        client.ping()
        return {"status": "ok"}
    except Exception:
        return {"status": "unavailable"}
