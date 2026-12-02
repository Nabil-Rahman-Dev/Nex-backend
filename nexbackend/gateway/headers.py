"""Header sanitising at the trusted-proxy boundary.

Client-supplied forwarding headers (X-Forwarded-*, X-Real-IP, Forwarded) are
never passed on blindly. They are removed and replaced with values computed
from the actual TCP peer; a forwarded chain is only honoured when the peer is
in ``security.trusted_proxies``.
"""

from __future__ import annotations

from urllib.parse import unquote

import ipaddress
import re
import uuid
from collections.abc import Iterable, Sequence

HOP_BY_HOP = frozenset(
    {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"}
)
FORWARDING_HEADERS = frozenset(
    {"x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-forwarded-port", "x-forwarded-server", "x-real-ip", "forwarded"}
)
WS_HANDSHAKE_HEADERS = frozenset(
    {
        "host",
        "upgrade",
        "connection",
        "content-length",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-protocol",
        "sec-websocket-accept",
    }
)
REQUEST_ID_HEADER = "x-request-id"
CORRELATION_ID_HEADER = "x-correlation-id"
_ID_RE = re.compile(r"^[A-Za-z0-9._\-]{8,128}$")

Headers = Sequence[tuple[str, str]]


class TrustedProxies:
    def __init__(self, cidrs: Iterable[str]) -> None:
        self._nets = [ipaddress.ip_network(c, strict=False) for c in cidrs]

    def is_trusted(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        candidates = [addr]
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            candidates.append(addr.ipv4_mapped)
        return any(a in net for a in candidates for net in self._nets if a.version == net.version)


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def resolve_client_ip(peer_ip: str | None, xff: str | None, trusted: TrustedProxies) -> str:
    """Return the real client address.

    Walks X-Forwarded-For from the right, skipping trusted proxies, and only if
    the direct peer is itself trusted. Otherwise the TCP peer is the client.
    """
    peer = peer_ip or "unknown"
    if not peer_ip or not xff or not trusted.is_trusted(peer_ip):
        return peer
    hops = [h.strip() for h in xff.split(",") if h.strip()]
    for hop in reversed(hops):
        if not _valid_ip(hop):
            return peer
        if not trusted.is_trusted(hop):
            return hop
    return hops[0] if hops and _valid_ip(hops[0]) else peer


def pick_request_id(incoming: str | None) -> str:
    """Accept a sane incoming request id (e.g. from Nginx) or mint a new one."""
    if incoming and _ID_RE.match(incoming):
        return incoming
    return uuid.uuid4().hex


def is_safe_path(raw_path: str) -> bool:
    """Reject dot-segments, backslashes, NUL and control characters, however they are percent-encoded.

    The gateway matches routes and auth-exempt prefixes on the *decoded* path while the backend receives the
    *raw* one. A segment such as ``..%2f`` (or double-encoded ``%252e%252e``) must therefore be judged after
    decoding, otherwise a prefix like ``/api/public/*`` could be used to reach ``/api/admin`` unauthenticated.
    Encoded slashes alone stay allowed: they are legitimate inside a single path parameter.
    """
    current = raw_path
    for _ in range(4):  # decode repeatedly so double/triple encoding cannot hide a dot-segment
        if "\\" in current or any(ord(c) < 0x20 or ord(c) == 0x7F for c in current):
            return False
        if any(segment in {".", ".."} for segment in current.split("/")):
            return False
        decoded = unquote(current, errors="surrogateescape")
        if decoded == current:
            return True
        current = decoded
    return False  # still changing after 4 passes: nobody legitimate encodes a path that deeply


def apply_strip_prefix(raw_path: str, prefix: str | None) -> str:
    if not prefix:
        return raw_path
    if raw_path == prefix:
        return "/"
    if raw_path.startswith(prefix + "/"):
        return raw_path[len(prefix):]
    return raw_path


def _connection_tokens(raw: Headers) -> set[str]:
    return {t.strip().lower() for k, v in raw if k.lower() == "connection" for t in v.split(",") if t.strip()}


def sanitize_request_headers(
    raw: Headers,
    *,
    peer_ip: str | None,
    trusted: TrustedProxies,
    scheme: str,
    request_id: str,
    correlation_id: str,
    drop: Iterable[str] = (),
) -> list[tuple[str, str]]:
    """Build the header list sent to the backend."""
    conn_tokens = _connection_tokens(raw)
    drop_set = {d.lower() for d in drop}
    peer_trusted = trusted.is_trusted(peer_ip)
    incoming_xff = ", ".join(v for k, v in raw if k.lower() == "x-forwarded-for")
    incoming_proto = next((v for k, v in raw if k.lower() == "x-forwarded-proto"), "")
    host = next((v for k, v in raw if k.lower() == "host"), "")

    out: list[tuple[str, str]] = []
    for key, value in raw:
        lk = key.lower()
        if lk in HOP_BY_HOP or lk in conn_tokens or lk in FORWARDING_HEADERS or lk in drop_set:
            continue
        if lk in {REQUEST_ID_HEADER, CORRELATION_ID_HEADER}:
            continue
        out.append((key, value))

    client_ip = resolve_client_ip(peer_ip, incoming_xff, trusted)
    peer = peer_ip or "unknown"
    chain = f"{incoming_xff}, {peer}" if peer_trusted and incoming_xff else peer
    proto = incoming_proto.lower() if peer_trusted and incoming_proto.lower() in {"http", "https"} else scheme
    out.extend(
        [
            ("X-Forwarded-For", chain),
            ("X-Real-IP", client_ip),
            ("X-Forwarded-Proto", proto),
            ("X-Request-ID", request_id),
            ("X-Correlation-ID", correlation_id),
        ]
    )
    if host:
        out.append(("X-Forwarded-Host", host))
    return out


def filter_response_headers(raw: Headers) -> list[tuple[str, str]]:
    conn_tokens = _connection_tokens(raw)
    return [(k, v) for k, v in raw if k.lower() not in HOP_BY_HOP and k.lower() not in conn_tokens]


def websocket_upstream_headers(sanitized: Headers) -> list[tuple[str, str]]:
    """Headers for the upstream WebSocket handshake (the client library adds its own)."""
    return [(k, v) for k, v in sanitized if k.lower() not in WS_HANDSHAKE_HEADERS]
