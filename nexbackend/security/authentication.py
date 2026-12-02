"""Optional API-key and JWT (HMAC) authentication for the gateway.

Credentials come from environment variables, are compared in constant time and
are never logged.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from nexbackend.security.secrets import get_env_secret, get_env_secret_list

if TYPE_CHECKING:
    from nexbackend.core.config import ApiKeyConfig, JwtConfig, SecurityConfig


class AuthError(Exception):
    """Authentication failed. The message is safe to show to clients."""

    status_code = 401


@dataclass(frozen=True)
class AuthResult:
    method: str
    subject: str | None = None


def _b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


class ApiKeyAuthenticator:
    def __init__(self, header: str, keys: Iterable[str]) -> None:
        self.header = header.lower()
        self._digests = [hashlib.sha256(k.encode()).digest() for k in keys if k]
        if not self._digests:
            raise ValueError("at least one API key is required")

    def authenticate(self, headers: Mapping[str, str]) -> AuthResult:
        value = headers.get(self.header)
        if not value:
            raise AuthError("missing API key")
        digest = hashlib.sha256(value.encode()).digest()
        matched = False
        for known in self._digests:  # no early exit
            matched |= hmac.compare_digest(digest, known)
        if not matched:
            raise AuthError("invalid API key")
        return AuthResult("api_key")


_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


class JwtAuthenticator:
    def __init__(
        self,
        secret: str,
        algorithm: str = "HS256",
        issuer: str | None = None,
        audience: str | None = None,
        leeway: int = 10,
        clock: Any = time.time,
    ) -> None:
        if algorithm not in _HASHES:
            raise ValueError(f"unsupported JWT algorithm {algorithm}")
        self._secret = secret.encode()
        self.algorithm = algorithm
        self.issuer = issuer
        self.audience = audience
        self.leeway = leeway
        self._clock = clock

    def verify(self, token: str) -> dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 3:
            raise AuthError("malformed token")
        try:
            header = json.loads(_b64url_decode(parts[0]))
            payload = json.loads(_b64url_decode(parts[1]))
            signature = _b64url_decode(parts[2])
        except (ValueError, json.JSONDecodeError) as exc:
            raise AuthError("malformed token") from exc
        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise AuthError("malformed token")
        if header.get("alg") != self.algorithm:  # also rejects alg=none
            raise AuthError("unsupported token algorithm")
        expected = hmac.new(self._secret, f"{parts[0]}.{parts[1]}".encode(), _HASHES[self.algorithm]).digest()
        if not hmac.compare_digest(signature, expected):
            raise AuthError("invalid token signature")
        now = self._clock()
        exp, nbf = payload.get("exp"), payload.get("nbf")
        if exp is not None and (not isinstance(exp, (int, float)) or now > exp + self.leeway):
            raise AuthError("token expired")
        if nbf is not None and (not isinstance(nbf, (int, float)) or now < nbf - self.leeway):
            raise AuthError("token not yet valid")
        if self.issuer is not None and payload.get("iss") != self.issuer:
            raise AuthError("invalid token issuer")
        if self.audience is not None:
            aud = payload.get("aud")
            audiences = aud if isinstance(aud, list) else [aud]
            if self.audience not in audiences:
                raise AuthError("invalid token audience")
        return payload

    def authenticate(self, headers: Mapping[str, str]) -> AuthResult:
        auth = headers.get("authorization", "")
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise AuthError("missing bearer token")
        claims = self.verify(token.strip())
        sub = claims.get("sub")
        return AuthResult("jwt", str(sub) if sub is not None else None)


class Authenticator:
    """Accepts a request when *any* enabled method succeeds."""

    def __init__(self, api_key: ApiKeyAuthenticator | None, jwt: JwtAuthenticator | None) -> None:
        self.api_key = api_key
        self.jwt = jwt

    @property
    def enabled(self) -> bool:
        return self.api_key is not None or self.jwt is not None

    @property
    def stripped_headers(self) -> set[str]:
        """Credentials meant for the gateway only; not forwarded to backends."""
        return {self.api_key.header} if self.api_key else set()

    def authenticate(self, headers: Mapping[str, str]) -> AuthResult:
        last: AuthError | None = None
        for method in (self.api_key, self.jwt):
            if method is None:
                continue
            try:
                return method.authenticate(headers)
            except AuthError as exc:
                last = exc
        raise last or AuthError("authentication required")


def build_authenticator(cfg: SecurityConfig) -> Authenticator | None:
    api_key = None
    jwt = None
    ak: ApiKeyConfig = cfg.api_key
    jw: JwtConfig = cfg.jwt
    if ak.enabled:
        api_key = ApiKeyAuthenticator(ak.header, get_env_secret_list(ak.keys_env))
    if jw.enabled:
        secret = get_env_secret(jw.secret_env)
        assert secret is not None
        jwt = JwtAuthenticator(secret, jw.algorithm, jw.issuer, jw.audience, jw.leeway_seconds)
    if api_key is None and jwt is None:
        return None
    return Authenticator(api_key, jwt)
