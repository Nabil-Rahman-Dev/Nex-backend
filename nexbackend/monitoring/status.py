"""Status collection and plain-text rendering for the CLI."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from nexbackend.core.config import NexBackendConfig

TOKEN_FILE = "management.token"
MANAGEMENT_PREFIX = "/_nexbackend"


def token_path(cfg: NexBackendConfig) -> Path:
    return cfg.state_dir / TOKEN_FILE


def read_token(cfg: NexBackendConfig) -> str | None:
    try:
        return token_path(cfg).read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def fetch_gateway_status(cfg: NexBackendConfig, timeout: float = 2.0) -> dict[str, Any] | None:
    """Ask the running gateway for live status (loopback + bearer token only)."""
    token = read_token(cfg)
    if not token:
        return None
    host = "127.0.0.1" if cfg.gateway.host in {"0.0.0.0", "::"} else cfg.gateway.host
    host = f"[{host}]" if ":" in host else host
    request = urllib.request.Request(
        f"http://{host}:{cfg.gateway.port}{MANAGEMENT_PREFIX}/status",
        headers={"Authorization": f"Bearer {token}"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:  # noqa: S310 - fixed loopback http URL
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError):
        return None


def config_backend_rows(cfg: NexBackendConfig) -> list[dict[str, Any]]:
    return [
        {
            "name": i.name,
            "address": f"{i.host}:{i.port}",
            "weight": i.weight,
            "enabled": i.enabled,
            "healthy": None,
            "active_connections": None,
            "total_requests": None,
            "last_error": None,
        }
        for i in cfg.servers.instances
    ]


def render_table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    cells = [[str(c) for c in row] for row in rows]
    widths = [max(len(h), *(len(r[i]) for r in cells)) if cells else len(h) for i, h in enumerate(headers)]
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    sep = "  ".join("-" * w for w in widths)
    body = ["  ".join(c.ljust(widths[i]) for i, c in enumerate(r)) for r in cells]
    return "\n".join([line, sep, *body])


def _yn(value: object) -> str:
    if value is None:
        return "unknown"
    return "yes" if value else "no"


def render_backends(rows: Sequence[dict[str, Any]]) -> str:
    table = [
        (
            r["name"],
            r["address"],
            r["weight"],
            "enabled" if r["enabled"] else "disabled",
            "-" if not r["enabled"] else ("unknown" if r["healthy"] is None else ("healthy" if r["healthy"] else "UNHEALTHY")),
            "-" if r["active_connections"] is None else r["active_connections"],
            "-" if r["total_requests"] is None else r["total_requests"],
            r["last_error"] or "",
        )
        for r in rows
    ]
    return render_table(["NAME", "ADDRESS", "WEIGHT", "STATE", "HEALTH", "ACTIVE", "TOTAL", "LAST ERROR"], table)
