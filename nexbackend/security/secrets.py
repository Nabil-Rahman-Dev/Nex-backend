"""Secret handling: redaction and environment-based secret loading.

Secrets are never read from config.yml. The config only holds the *name* of an
environment variable; this module resolves it at runtime.
"""

from __future__ import annotations

import os
import re
from typing import Any

from nexbackend.core.exceptions import ConfigError

REDACTED = "***REDACTED***"
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")

_SENSITIVE_WORDS = ("password", "passwd", "secret", "token", "api_key", "apikey", "authorization", "private_key", "privkey", "credential")

_PEM_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)
_AUTH_RE = re.compile(r"(?i)(authorization\s*[:=]\s*)(?:(?:bearer|basic)\s+)?[^\s,;\"']+")
_KV_RE = re.compile(
    r"(?i)\b([\w-]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|credential)[\w-]*)"
    r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
)
_URL_CRED_RE = re.compile(r"([a-z][a-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)", re.I)


def redact(text: str) -> str:
    """Mask credentials, private keys and URL passwords inside free text."""
    if not text:
        return text
    text = _PEM_RE.sub(REDACTED, text)
    text = _AUTH_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
    text = _KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    text = _URL_CRED_RE.sub(lambda m: f"{m.group(1)}{REDACTED}{m.group(3)}", text)
    return text


def is_sensitive_key(key: str) -> bool:
    lowered = key.lower().replace("-", "_")
    return any(word in lowered for word in _SENSITIVE_WORDS)


def redact_mapping(value: Any) -> Any:
    """Recursively mask values whose key looks sensitive."""
    if isinstance(value, dict):
        return {k: (REDACTED if isinstance(k, str) and is_sensitive_key(k) else redact_mapping(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_mapping(v) for v in value]
    if isinstance(value, str):
        return redact(value)
    return value


def get_env_secret(name: str, *, required: bool = True) -> str | None:
    """Return the secret stored in environment variable ``name``."""
    if not ENV_NAME_RE.match(name):
        raise ConfigError(f"invalid environment variable name: {name!r}")
    value = os.environ.get(name)
    if value is None or value == "":
        if required:
            raise ConfigError(f"environment variable {name} is not set (it must hold a secret required by config.yml)")
        return None
    return value


def get_env_secret_list(name: str, *, required: bool = True) -> list[str]:
    """Return a comma-separated secret list from the environment."""
    raw = get_env_secret(name, required=required)
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]
