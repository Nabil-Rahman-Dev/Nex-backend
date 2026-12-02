"""Active health monitoring of backend instances."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Sequence
from typing import TYPE_CHECKING

from nexbackend.balancing.base import Backend

if TYPE_CHECKING:
    from nexbackend.core.config import HealthCheckConfig

log = logging.getLogger("nexbackend.health")

Probe = Callable[[Backend], Awaitable[bool]]


def make_http_probe(config: HealthCheckConfig) -> Probe:
    """Default probe: GET <health path>; 2xx/3xx means healthy."""
    import httpx

    async def probe(backend: Backend) -> bool:
        url = f"http://{backend.authority}{config.path}"
        try:
            async with httpx.AsyncClient(timeout=config.timeout, trust_env=False, follow_redirects=False) as client:
                response = await client.get(url)
            return response.status_code < 400
        except httpx.HTTPError as exc:
            backend.last_error = f"{type(exc).__name__}"
            return False

    return probe


class HealthMonitor:
    def __init__(self, backends: Sequence[Backend], config: HealthCheckConfig, probe: Probe | None = None) -> None:
        self.backends = list(backends)
        self.config = config
        self._probe = probe
        self._task: asyncio.Task[None] | None = None

    @property
    def probe(self) -> Probe:
        if self._probe is None:
            self._probe = make_http_probe(self.config)
        return self._probe

    async def check_backend(self, backend: Backend, *, initial: bool = False) -> bool:
        try:
            ok = await asyncio.wait_for(self.probe(backend), timeout=self.config.timeout + 1)
        except (asyncio.TimeoutError, Exception) as exc:  # a failing probe must never kill the monitor
            ok = False
            backend.last_error = type(exc).__name__
        if initial:
            # first observation sets state directly so that dead backends never receive traffic
            backend.healthy = ok
            backend.consecutive_failures = 0 if ok else 1
            backend.consecutive_successes = 1 if ok else 0
            if not ok:
                log.warning("backend %s is unhealthy at startup", backend.name)
            return ok
        changed = backend.record_probe(
            ok, self.config.unhealthy_threshold, self.config.healthy_threshold, backend.last_error if not ok else None
        )
        if changed is True:
            log.info("backend %s recovered and re-entered rotation", backend.name)
        elif changed is False:
            log.warning("backend %s marked unhealthy after %d failed checks", backend.name, self.config.unhealthy_threshold)
        return ok

    async def check_all(self, *, initial: bool = False) -> None:
        targets = [b for b in self.backends if b.enabled]
        await asyncio.gather(*(self.check_backend(b, initial=initial) for b in targets))

    async def run(self) -> None:
        while True:
            await asyncio.sleep(self.config.interval)
            await self.check_all()

    async def start(self) -> None:
        if not self.config.enabled or self._task is not None:
            return
        await self.check_all(initial=True)
        self._task = asyncio.create_task(self.run(), name="nexbackend-health-monitor")

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None
