"""Backend model and balancer base class."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from typing import Any


@dataclass(eq=False)
class Backend:
    """One upstream application instance and its runtime state."""

    name: str
    host: str
    port: int
    weight: int = 1
    enabled: bool = True
    healthy: bool = True
    active_connections: int = 0
    total_requests: int = 0
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    last_check: float | None = None
    last_error: str | None = None
    current_weight: int = field(default=0, repr=False)  # used by smooth weighted round robin

    @property
    def authority(self) -> str:
        host = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        return f"{host}:{self.port}"

    def record_probe(
        self,
        ok: bool,
        unhealthy_threshold: int,
        healthy_threshold: int,
        error: str | None = None,
    ) -> bool | None:
        """Record a health observation.

        Returns the new health state when it changed, otherwise ``None``.
        """
        self.last_check = time.time()
        if ok:
            self.consecutive_successes += 1
            self.consecutive_failures = 0
            self.last_error = None
            if not self.healthy and self.consecutive_successes >= healthy_threshold:
                self.healthy = True
                return True
        else:
            self.consecutive_failures += 1
            self.consecutive_successes = 0
            self.last_error = error
            if self.healthy and self.consecutive_failures >= unhealthy_threshold:
                self.healthy = False
                return False
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "address": self.authority,
            "weight": self.weight,
            "enabled": self.enabled,
            "healthy": self.healthy,
            "active_connections": self.active_connections,
            "total_requests": self.total_requests,
            "consecutive_failures": self.consecutive_failures,
            "last_check": self.last_check,
            "last_error": self.last_error,
        }


class Balancer(ABC):
    """Selects a backend for each request.

    A balancer distributes traffic across *existing* instances; it does not add
    application capacity.
    """

    algorithm: str = "base"

    def __init__(self, backends: Sequence[Backend], *, health_aware: bool = True) -> None:
        self.backends: list[Backend] = list(backends)
        self.health_aware = health_aware

    def eligible(self, exclude: Collection[Backend] = ()) -> list[Backend]:
        return [
            b
            for b in self.backends
            if b.enabled and (b.healthy or not self.health_aware) and b not in exclude
        ]

    @abstractmethod
    def select(self, client_ip: str | None = None, exclude: Collection[Backend] = ()) -> Backend | None:
        """Return the backend to use, or ``None`` when nothing is available."""

    def acquire(self, backend: Backend) -> None:
        backend.active_connections += 1
        backend.total_requests += 1

    def release(self, backend: Backend) -> None:
        backend.active_connections = max(0, backend.active_connections - 1)
