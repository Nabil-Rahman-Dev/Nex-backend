"""Path- and host-based routing for the gateway."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from nexbackend.core.config import NexBackendConfig


def pattern_matches(pattern: str, path: str) -> bool:
    """``/api/*`` is a prefix match on ``/api/``; anything else is exact."""
    if pattern.endswith("*"):
        return path.startswith(pattern[:-1])
    return path == pattern


def normalize_host(host: str | None) -> str:
    if not host:
        return ""
    host = host.strip().lower()
    if host.startswith("["):  # [::1]:8000
        return host.split("]")[0].lstrip("[")
    return host.split(":")[0]


@dataclass(frozen=True)
class Route:
    kind: Literal["api", "websocket"]
    domains: tuple[str, ...]
    patterns: tuple[str, ...]
    timeout: float
    strip_prefix: str | None = None
    max_body_bytes: int | None = None
    max_message_bytes: int | None = None


class Router:
    def __init__(self, routes: list[Route], exempt_patterns: list[str], enforce_host: bool = False) -> None:
        self.routes = routes
        self.exempt_patterns = exempt_patterns
        self.enforce_host = enforce_host

    @classmethod
    def from_config(cls, cfg: NexBackendConfig) -> Router:
        routes: list[Route] = []
        if cfg.api.enabled:
            routes.append(
                Route(
                    "api",
                    tuple(cfg.api.domains),
                    tuple(cfg.api.paths),
                    cfg.api.timeout,
                    cfg.api.strip_prefix,
                    max_body_bytes=cfg.api.max_body_bytes,
                )
            )
        if cfg.websocket.enabled:
            routes.append(
                Route(
                    "websocket",
                    tuple(cfg.websocket.domains),
                    tuple(cfg.websocket.paths),
                    cfg.websocket.timeout,
                    cfg.websocket.strip_prefix,
                    max_message_bytes=cfg.websocket.max_message_bytes,
                )
            )
        return cls(routes, list(cfg.security.auth_exempt_paths), cfg.host_enforced)

    def match(self, kind: Literal["api", "websocket"], host: str | None, path: str) -> Route | None:
        wanted = normalize_host(host)
        for route in self.routes:
            if route.kind != kind:
                continue
            if self.enforce_host and route.domains and wanted not in route.domains:
                continue
            if any(pattern_matches(p, path) for p in route.patterns):
                return route
        return None

    def is_exempt(self, path: str) -> bool:
        return any(pattern_matches(p, path) for p in self.exempt_patterns)
