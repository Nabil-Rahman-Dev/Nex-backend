"""Shared test helpers (no network, no root, no real system commands)."""

from __future__ import annotations

import copy
from collections.abc import Callable
from pathlib import Path
from typing import Any

from nexbackend.utils.subprocess import CommandResult, CommandRunner


class RecordingRunner(CommandRunner):
    """A CommandRunner that never touches the system.

    ``responses`` maps a command prefix to (returncode, stdout, stderr).
    ``hooks`` maps a command prefix to a callable invoked when it is "executed".
    """

    def __init__(self, responses=None, installed=(), dry_run=False, hooks=None):
        super().__init__(dry_run=dry_run)
        self.responses: dict[tuple[str, ...], tuple[int, str, str]] = responses or {}
        self.hooks: dict[tuple[str, ...], Callable[[tuple[str, ...]], None]] = hooks or {}
        self.executed: list[tuple[str, ...]] = []
        self.installed = set(installed)

    def which(self, name: str) -> str | None:
        return f"/usr/sbin/{name}" if name in self.installed else None

    def _execute(self, argv, timeout, env, input_text):
        self.executed.append(tuple(argv))
        for prefix, hook in self.hooks.items():
            if tuple(argv[: len(prefix)]) == prefix:
                hook(tuple(argv))
        for prefix, (rc, out, err) in self.responses.items():
            if tuple(argv[: len(prefix)]) == prefix:
                return CommandResult(tuple(argv), rc, out, err)
        return CommandResult(tuple(argv), 0, "", "")

    def ran(self, *prefix: str) -> bool:
        return any(tuple(c[: len(prefix)]) == prefix for c in self.executed)


def deep_merge(base: dict, extra: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def base_dict(**overrides: Any) -> dict:
    data = {
        "project": {"environment": "production"},
        "gateway": {"host": "127.0.0.1", "port": 8000, "workers": 1},
        "domains": [{"name": "api.example.com"}, {"name": "ws.example.com"}],
        "api": {"domain": "api.example.com", "paths": ["/api/*"]},
        "websocket": {"enabled": True, "domain": "ws.example.com", "paths": ["/ws/*"]},
        "servers": {
            "strategy": "round_robin",
            "instances": [
                {"name": "backend-1", "host": "127.0.0.1", "port": 5000},
                {"name": "backend-2", "host": "127.0.0.1", "port": 5001},
            ],
        },
        "ssl": {"email": "admin@example.com", "agree_tos": True},
    }
    return deep_merge(data, overrides)


def make_config(tmp_path: Path | None = None, **overrides: Any):
    from nexbackend.core.config import parse_config

    data = base_dict(**overrides)
    if tmp_path is not None:
        data = deep_merge(
            {
                "nginx": {"conf_dir": str(tmp_path / "conf.d"), "acme_webroot": str(tmp_path / "acme")},
                "ssl": {"live_dir": str(tmp_path / "live")},
                "backup": {"directory": str(tmp_path / "backups")},
                "logging": {"directory": str(tmp_path / "logs")},
                "project": {"state_directory": str(tmp_path / "state")},
            },
            data,
        )
    return parse_config(data, base_dir=tmp_path or Path.cwd())


def local_dict(ports: list[int], **overrides: Any) -> dict:
    """Config for a gateway that talks to local mock backends (no Nginx, no SSL, no domains)."""
    data = {
        "project": {"environment": "development"},
        "gateway": {"host": "127.0.0.1", "port": 8000, "workers": 1},
        "api": {"paths": ["/api/*"]},
        "websocket": {"enabled": True, "paths": ["/ws/*"]},
        "servers": {
            "strategy": "round_robin",
            "health_check": {"enabled": False, "interval": 0.3, "timeout": 0.2, "unhealthy_threshold": 1, "healthy_threshold": 1},
            "instances": [{"name": f"backend-{i + 1}", "host": "127.0.0.1", "port": p} for i, p in enumerate(ports)],
        },
        "nginx": {"enabled": False},
        "ssl": {"enabled": False},
        "systemd": {"enabled": False},
        "logging": {"enabled": False},
        "security": {"rate_limit": {"enabled": False}},
    }
    return deep_merge(data, overrides)
