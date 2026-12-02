"""Domain ownership verification (DNS TXT challenge).

Before NexBackend configures Nginx or requests a certificate for a domain, the
operator must prove control of it by publishing a TXT record:

    _nexbackend-challenge.<domain>   TXT   "nexbackend-verify=<token>"

The token is an HMAC of the domain under a secret key that only exists on this
server (``<state_dir>/verification.key``), so nobody else can guess it and a
token for one domain is useless for another. Lookups use a tiny built-in DNS
client (standard library only).
"""

from __future__ import annotations

import hmac
import hashlib
import os
import secrets
import socket
import struct
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from nexbackend.utils.system import resolve_host

if TYPE_CHECKING:
    from nexbackend.core.config import NexBackendConfig

KEY_FILE = "verification.key"
DEFAULT_PREFIX = "_nexbackend-challenge"
VALUE_PREFIX = "nexbackend-verify="
FALLBACK_RESOLVERS = ("1.1.1.1", "9.9.9.9")
TYPE_TXT = 16


class DnsError(Exception):
    """A DNS lookup failed or returned something unusable."""


# -- key and token ------------------------------------------------------------------------------
def load_or_create_key(state_dir: Path, *, create: bool = True) -> bytes | None:
    path = Path(state_dir) / KEY_FILE
    try:
        return bytes.fromhex(path.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        pass
    if not create:
        return None
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = secrets.token_bytes(32)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:  # another process won the race
        return bytes.fromhex(path.read_text(encoding="ascii").strip())
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(key.hex())
    return key


def challenge_token(key: bytes, domain: str) -> str:
    return hmac.new(key, f"nexbackend-domain-verification:{domain.lower()}".encode(), hashlib.sha256).hexdigest()[:40]


# -- minimal DNS client -----------------------------------------------------------------------------
def build_txt_query(name: str, txid: int) -> bytes:
    try:
        labels = name.rstrip(".").encode("ascii").split(b".")
    except UnicodeEncodeError as exc:
        raise DnsError("only ASCII domain names are supported") from exc
    qname = b""
    for label in labels:
        if not 0 < len(label) <= 63:
            raise DnsError("invalid DNS label length")
        qname += bytes([len(label)]) + label
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # recursion desired, one question
    return header + qname + b"\x00" + struct.pack("!HH", TYPE_TXT, 1)


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    end: int | None = None
    hops = 0
    while True:
        if offset >= len(data):
            raise DnsError("truncated DNS message")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DnsError("truncated DNS message")
            if end is None:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            hops += 1
            if hops > 20:
                raise DnsError("DNS compression loop")
            continue
        if length & 0xC0:
            raise DnsError("invalid DNS label")
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels), (end if end is not None else offset)


def is_truncated(data: bytes) -> bool:
    return len(data) >= 4 and bool(struct.unpack("!H", data[2:4])[0] & 0x0200)


def parse_txt_response(data: bytes, txid: int) -> list[str]:
    """Return the TXT strings in a DNS response ([] for NXDOMAIN / no records)."""
    if len(data) < 12:
        raise DnsError("DNS response too short")
    rid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    if rid != txid:
        raise DnsError("DNS transaction id mismatch")
    if not flags & 0x8000:
        raise DnsError("not a DNS response")
    rcode = flags & 0x000F
    if rcode == 3:
        return []
    if rcode != 0:
        raise DnsError(f"DNS server returned error code {rcode}")
    offset = 12
    for _ in range(qdcount):
        _, offset = _read_name(data, offset)
        offset += 4
    records: list[str] = []
    for _ in range(ancount):
        _, offset = _read_name(data, offset)
        if offset + 10 > len(data):
            raise DnsError("truncated DNS message")
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        if len(rdata) != rdlength:
            raise DnsError("truncated DNS message")
        offset += rdlength
        if rtype == TYPE_TXT:
            parts, i = [], 0
            while i < len(rdata):
                size = rdata[i]
                parts.append(rdata[i + 1:i + 1 + size])
                i += 1 + size
            records.append(b"".join(parts).decode("utf-8", "replace"))
    return records


def query_txt(name: str, resolver: str, timeout: float = 3.0, port: int = 53) -> list[str]:
    txid = secrets.randbelow(65536)
    query = build_txt_query(name, txid)
    try:
        family, _, _, _, addr = socket.getaddrinfo(resolver, port, type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, addr)
            data, _ = sock.recvfrom(4096)
        if is_truncated(data):  # retry over TCP
            with socket.create_connection((resolver, port), timeout=timeout) as tcp:
                tcp.sendall(struct.pack("!H", len(query)) + query)
                size = struct.unpack("!H", _recv_exact(tcp, 2))[0]
                data = _recv_exact(tcp, size)
    except OSError as exc:
        raise DnsError(f"{type(exc).__name__} talking to {resolver}") from exc
    return parse_txt_response(data, txid)


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = b""
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise DnsError("connection closed early")
        buf += chunk
    return buf


def system_resolvers(path: str = "/etc/resolv.conf") -> list[str]:
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [parts[1] for parts in (ln.split() for ln in lines) if len(parts) >= 2 and parts[0] == "nameserver"]


def lookup_txt(name: str, resolvers: Sequence[str], timeout: float = 3.0) -> list[str]:
    last: DnsError | None = None
    for resolver in resolvers:
        try:
            return query_txt(name, resolver, timeout)
        except DnsError as exc:
            last = exc
    raise last or DnsError("no DNS resolver available")


# -- verifier ------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Challenge:
    domain: str
    record_name: str
    record_value: str


@dataclass(frozen=True)
class VerificationResult:
    domain: str
    verified: bool
    message: str
    challenge: Challenge | None = None

    def instruction(self) -> str:
        if self.challenge is None:
            return f"{self.domain}: {self.message}"
        c = self.challenge
        return f"{self.domain}: {self.message}. Add a DNS TXT record  {c.record_name}  =  {c.record_value}"


class DomainVerifier:
    def __init__(
        self,
        state_dir: Path,
        *,
        prefix: str = DEFAULT_PREFIX,
        resolvers: Iterable[str] = (),
        timeout: float = 3.0,
        public_ip: str | None = None,
        lookup: Callable[[str], list[str]] | None = None,
        resolve: Callable[[str], list[str]] = resolve_host,
        create_key: bool = True,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.prefix = prefix
        self.resolvers = list(resolvers)
        self.timeout = timeout
        self.public_ip = public_ip
        self._lookup = lookup or self._dns_lookup
        self._resolve = resolve
        self.create_key = create_key

    @classmethod
    def from_config(cls, cfg: NexBackendConfig, *, create_key: bool = True, lookup: Callable[[str], list[str]] | None = None) -> DomainVerifier:
        v = cfg.verification
        return cls(cfg.state_dir, prefix=v.record_prefix, resolvers=v.resolvers, timeout=v.timeout, public_ip=cfg.ssl.public_ip, lookup=lookup, create_key=create_key)

    def _dns_lookup(self, name: str) -> list[str]:
        resolvers = self.resolvers or system_resolvers() or list(FALLBACK_RESOLVERS)
        return lookup_txt(name, resolvers, self.timeout)

    def challenge(self, domain: str) -> Challenge | None:
        key = load_or_create_key(self.state_dir, create=self.create_key)
        if key is None:
            return None
        domain = domain.lower()
        return Challenge(domain, f"{self.prefix}.{domain}", VALUE_PREFIX + challenge_token(key, domain))

    def verify(self, domain: str) -> VerificationResult:
        challenge = self.challenge(domain)
        if challenge is None:
            return VerificationResult(domain, False, "no verification key exists yet; run `nexbackend domains verify` to create the TXT record to publish")
        try:
            values = self._lookup(challenge.record_name)
        except DnsError as exc:
            return VerificationResult(domain, False, f"DNS lookup failed ({exc})", challenge)
        cleaned = [v.strip().strip('"') for v in values]
        if not any(hmac.compare_digest(v.encode(), challenge.record_value.encode()) for v in cleaned):
            reason = "TXT record not found" if not cleaned else "a TXT record exists but its value does not match"
            return VerificationResult(domain, False, reason, challenge)
        if self.public_ip and self.public_ip not in self._resolve(domain):
            return VerificationResult(domain, False, f"ownership proven, but the domain does not resolve to ssl.public_ip {self.public_ip}", challenge)
        return VerificationResult(domain, True, "ownership verified", challenge)
