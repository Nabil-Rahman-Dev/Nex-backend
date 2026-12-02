"""Rate limiting.

``MemoryRateLimiter`` is per gateway worker process. For limits shared across
workers or hosts, configure ``security.rate_limit.redis_url_env`` (optional
Redis integration; install ``nexbackend[redis]``).
"""

from __future__ import annotations

import logging
import math
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from nexbackend.core.exceptions import ConfigError
from nexbackend.security.secrets import get_env_secret

if TYPE_CHECKING:
    from nexbackend.core.config import RateLimitConfig

log = logging.getLogger("nexbackend.ratelimit")


@dataclass(frozen=True)
class RateDecision:
    allowed: bool
    limit: int
    remaining: int
    retry_after: int = 0


class RateLimiter(ABC):
    @abstractmethod
    async def hit(self, key: str) -> RateDecision: ...

    async def close(self) -> None:  # pragma: no cover - default no-op
        return None


class MemoryRateLimiter(RateLimiter):
    """Sliding-window-counter limiter with O(1) memory per client."""

    def __init__(self, requests: int, window_seconds: int, *, max_keys: int = 100_000, clock: Callable[[], float] = time.time) -> None:
        self.limit = requests
        self.window = window_seconds
        self.max_keys = max_keys
        self._clock = clock
        self._data: dict[str, list[float]] = {}  # key -> [window_index, count, previous_count]

    async def hit(self, key: str) -> RateDecision:
        now = self._clock()
        window_index = int(now // self.window)
        entry = self._data.get(key)
        if entry is None or entry[0] < window_index - 1:
            entry = [window_index, 0, 0]
        elif entry[0] == window_index - 1:
            entry = [window_index, 0, entry[1]]
        self._data[key] = entry
        elapsed = (now % self.window) / self.window
        estimated = entry[2] * (1 - elapsed) + entry[1]
        if estimated >= self.limit:
            retry_after = max(1, math.ceil(self.window - (now % self.window)))
            decision = RateDecision(False, self.limit, 0, retry_after)
        else:
            entry[1] += 1
            decision = RateDecision(True, self.limit, max(0, int(self.limit - estimated - 1)))
        if len(self._data) > self.max_keys:
            self._evict(window_index)
        return decision

    def is_blocked(self, key: str) -> bool:
        """True when ``key`` is currently over its limit (does not count as a hit)."""
        entry = self._data.get(key)
        if entry is None:
            return False
        now = self._clock()
        window_index = int(now // self.window)
        if entry[0] == window_index:
            current, previous = entry[1], entry[2]
        elif entry[0] == window_index - 1:
            current, previous = 0, entry[1]
        else:
            return False
        elapsed = (now % self.window) / self.window
        return previous * (1 - elapsed) + current >= self.limit

    def _evict(self, window_index: int) -> None:
        for k in [k for k, v in self._data.items() if v[0] < window_index - 1]:
            del self._data[k]
        overflow = len(self._data) - self.max_keys
        if overflow > 0:
            for k in list(self._data)[: overflow + self.max_keys // 10]:
                del self._data[k]


class RedisRateLimiter(RateLimiter):
    """Fixed-window limiter shared through Redis. Fails open if Redis is unreachable."""

    def __init__(self, url: str, requests: int, window_seconds: int) -> None:
        try:
            from redis import asyncio as redis_asyncio
        except ImportError as exc:
            raise ConfigError("Redis rate limiting needs the optional dependency: pip install 'nexbackend[redis]'") from exc
        self.limit = requests
        self.window = window_seconds
        self._redis = redis_asyncio.from_url(url, socket_timeout=1.0, socket_connect_timeout=1.0)

    async def hit(self, key: str) -> RateDecision:
        now = time.time()
        index = int(now // self.window)
        redis_key = f"nexbackend:rl:{key}:{index}"
        try:
            count = await self._redis.incr(redis_key)
            if count == 1:
                await self._redis.expire(redis_key, self.window * 2)
        except Exception as exc:  # availability over strictness
            log.warning("redis rate limiter unavailable (%s); allowing request", type(exc).__name__)
            return RateDecision(True, self.limit, self.limit)
        if count > self.limit:
            return RateDecision(False, self.limit, 0, max(1, math.ceil(self.window - (now % self.window))))
        return RateDecision(True, self.limit, self.limit - count)

    async def close(self) -> None:
        await self._redis.aclose()


def build_rate_limiter(cfg: RateLimitConfig) -> RateLimiter | None:
    if not cfg.enabled:
        return None
    if cfg.redis_url_env:
        url = get_env_secret(cfg.redis_url_env)
        assert url is not None
        return RedisRateLimiter(url, cfg.requests, cfg.window_seconds)
    return MemoryRateLimiter(cfg.requests, cfg.window_seconds)


class ConnectionLimiter:
    """Caps simultaneous connections per key (used for WebSockets per client IP)."""

    def __init__(self, max_per_key: int) -> None:
        self.max = max_per_key
        self._counts: dict[str, int] = {}

    def acquire(self, key: str) -> bool:
        count = self._counts.get(key, 0)
        if count >= self.max:
            return False
        self._counts[key] = count + 1
        return True

    def release(self, key: str) -> None:
        remaining = self._counts.get(key, 0) - 1
        if remaining <= 0:
            self._counts.pop(key, None)
        else:
            self._counts[key] = remaining
