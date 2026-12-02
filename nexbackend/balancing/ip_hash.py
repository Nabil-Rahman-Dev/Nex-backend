from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Collection

from nexbackend.balancing.base import Backend, Balancer


def hash_key(client_ip: str | None) -> str:
    """IPv4 clients hash on their /24 (like Nginx ip_hash); IPv6 on the full address."""
    if not client_ip:
        return ""
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return client_ip
    if addr.version == 4:
        return ".".join(str(addr).split(".")[:3])
    return str(addr)


class IPHashBalancer(Balancer):
    """Sticky selection: the same client network keeps hitting the same backend.

    The hash is computed over all enabled backends so that a health flap does
    not reshuffle every client; if the chosen backend is unhealthy the next one
    is used. Weights are ignored.
    """

    algorithm = "ip_hash"

    def select(self, client_ip: str | None = None, exclude: Collection[Backend] = ()) -> Backend | None:
        pool = [b for b in self.backends if b.enabled and b not in exclude]
        if not pool:
            return None
        digest = hashlib.sha256(hash_key(client_ip).encode()).digest()
        start = int.from_bytes(digest[:8], "big") % len(pool)
        for offset in range(len(pool)):
            candidate = pool[(start + offset) % len(pool)]
            if candidate.healthy or not self.health_aware:
                return candidate
        return None
