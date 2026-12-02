from __future__ import annotations

from collections.abc import Collection

from nexbackend.balancing.base import Backend, Balancer


class WeightedRoundRobinBalancer(Balancer):
    """Smooth weighted round robin (the algorithm Nginx uses).

    Heavier backends receive proportionally more requests and picks are
    interleaved rather than bursty.
    """

    algorithm = "weighted_round_robin"

    def select(self, client_ip: str | None = None, exclude: Collection[Backend] = ()) -> Backend | None:
        candidates = self.eligible(exclude)
        for backend in self.backends:
            if backend not in candidates:
                backend.current_weight = 0
        if not candidates:
            return None
        total = sum(b.weight for b in candidates)
        for backend in candidates:
            backend.current_weight += backend.weight
        best = max(candidates, key=lambda b: b.current_weight)
        best.current_weight -= total
        return best
