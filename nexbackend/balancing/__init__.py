"""Load-balancing algorithms."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from nexbackend.balancing.base import Backend, Balancer
from nexbackend.balancing.ip_hash import IPHashBalancer
from nexbackend.balancing.least_connections import LeastConnectionsBalancer
from nexbackend.balancing.round_robin import RoundRobinBalancer
from nexbackend.balancing.weighted import WeightedRoundRobinBalancer

if TYPE_CHECKING:
    from nexbackend.core.config import NexBackendConfig

ALGORITHMS: dict[str, type[Balancer]] = {
    "round_robin": RoundRobinBalancer,
    "weighted_round_robin": WeightedRoundRobinBalancer,
    "least_connections": LeastConnectionsBalancer,
    "ip_hash": IPHashBalancer,
}


def create_balancer(algorithm: str, backends: Sequence[Backend], *, health_aware: bool = True) -> Balancer:
    try:
        cls = ALGORITHMS[algorithm]
    except KeyError:
        raise ValueError(f"unknown load-balancing algorithm: {algorithm!r}") from None
    return cls(backends, health_aware=health_aware)


def backends_from_config(cfg: NexBackendConfig) -> list[Backend]:
    return [
        Backend(name=i.name, host=i.host, port=i.port, weight=i.weight, enabled=i.enabled)
        for i in cfg.servers.instances
    ]


def build_balancer(cfg: NexBackendConfig) -> Balancer:
    """Build the balancer described by the configuration."""
    backends = backends_from_config(cfg)
    if not cfg.load_balancer.enabled:
        first = next(b for b in backends if b.enabled)
        return create_balancer("round_robin", [first], health_aware=cfg.load_balancer.automatic_failover)
    return create_balancer(cfg.load_balancer.algorithm, backends, health_aware=cfg.load_balancer.automatic_failover)


__all__ = ["ALGORITHMS", "Backend", "Balancer", "backends_from_config", "build_balancer", "create_balancer"]
