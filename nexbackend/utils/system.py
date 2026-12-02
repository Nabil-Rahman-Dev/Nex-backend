"""Small, side-effect-light helpers for probing the host system."""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass
from pathlib import Path

SUPPORTED_RELEASES: frozenset[tuple[str, str]] = frozenset({("ubuntu", "22.04"), ("ubuntu", "24.04")})


@dataclass(frozen=True)
class OsRelease:
    id: str
    version_id: str
    pretty_name: str

    @property
    def supported(self) -> bool:
        return (self.id, self.version_id) in SUPPORTED_RELEASES


def parse_os_release(text: str) -> OsRelease:
    data: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        data[key.strip()] = value.strip().strip('"').strip("'")
    return OsRelease(
        id=data.get("ID", "unknown").lower(),
        version_id=data.get("VERSION_ID", "unknown"),
        pretty_name=data.get("PRETTY_NAME", data.get("NAME", "unknown")),
    )


def read_os_release(path: Path = Path("/etc/os-release")) -> OsRelease:
    try:
        return parse_os_release(path.read_text(encoding="utf-8"))
    except OSError:
        return OsRelease("unknown", "unknown", "unknown")


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def is_systemd_available() -> bool:
    return Path("/run/systemd/system").is_dir()


def tcp_reachable(host: str, port: int, timeout: float = 1.0) -> bool:
    """True when something accepts TCP connections on host:port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def port_in_use(port: int, host: str = "127.0.0.1", timeout: float = 0.5) -> bool:
    return tcp_reachable(host, port, timeout)


def resolve_host(name: str) -> list[str]:
    """Resolve a hostname to a sorted list of unique IP addresses ([] on failure)."""
    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return []
    return sorted({info[4][0] for info in infos})
