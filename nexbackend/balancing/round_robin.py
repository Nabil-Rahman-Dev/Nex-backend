from __future__ import annotations

from collections.abc import Collection

from nexbackend.balancing.base import Backend, Balancer


class RoundRobinBalancer(Balancer):
    algorithm = "round_robin"

    def __init__(self, backends, *, health_aware: bool = True) -> None:
        super().__init__(backends, health_aware=health_aware)
        self._index = 0

    def select(self, client_ip: str | None = None, exclude: Collection[Backend] = ()) -> Backend | None:
        candidates = self.eligible(exclude)
        if not candidates:
            return None
        backend = candidates[self._index % len(candidates)]
        self._index += 1
        return backend
