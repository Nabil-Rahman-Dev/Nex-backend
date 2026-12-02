from __future__ import annotations

from collections.abc import Collection

from nexbackend.balancing.base import Backend, Balancer


class LeastConnectionsBalancer(Balancer):
    """Pick the backend with the fewest active connections per unit of weight."""

    algorithm = "least_connections"

    def select(self, client_ip: str | None = None, exclude: Collection[Backend] = ()) -> Backend | None:
        candidates = self.eligible(exclude)
        if not candidates:
            return None
        order = {id(b): i for i, b in enumerate(self.backends)}
        return min(candidates, key=lambda b: (b.active_connections / b.weight, order[id(b)]))
