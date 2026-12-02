"""Semantic validation on top of the schema.

``config.py`` rejects structurally invalid files. This module adds checks that
depend on the environment or on common mistakes (placeholder domains, missing
secrets, insecure combinations). Errors block ``setup``; warnings do not.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from nexbackend.core.config import NexBackendConfig, format_validation_error, load_config
from nexbackend.core.exceptions import ConfigError

__all__ = ["Issue", "format_validation_error", "semantic_issues", "validate_file"]

_PLACEHOLDER_RE = re.compile(r"(^|\.)example\.(com|org|net)$|(^|\.)(test|invalid|example|localhost)$")


@dataclass(frozen=True)
class Issue:
    level: Literal["error", "warning"]
    message: str
    code: str = ""  # "placeholder" | "env" | "" (other)


def _is_placeholder(domain: str) -> bool:
    return bool(_PLACEHOLDER_RE.search(domain.lower()))


def semantic_issues(cfg: NexBackendConfig, *, check_env: bool = True) -> list[Issue]:
    issues: list[Issue] = []
    will_issue = cfg.ssl.enabled and cfg.ssl.auto_issue

    for d in cfg.enabled_domains():
        if _is_placeholder(d.name):
            level = "error" if will_issue and d.ssl else "warning"
            issues.append(Issue(level, f"domain '{d.name}' is a placeholder; replace it with a domain you own", "placeholder"))
    if cfg.ssl.email and _is_placeholder(cfg.ssl.email.split("@")[-1]):
        level = "error" if will_issue else "warning"
        issues.append(Issue(level, "ssl.email is a placeholder; Let's Encrypt needs a real address for expiry notices", "placeholder"))

    if cfg.ssl.enabled and not cfg.nginx.enabled:
        issues.append(Issue("warning", "ssl.enabled is true but nginx.enabled is false; NexBackend only issues certificates through its managed Nginx"))
    if cfg.nginx.enabled and cfg.nginx.mode == "gateway":
        try:
            if ipaddress.ip_address(cfg.gateway.host).is_unspecified:
                issues.append(Issue("warning", "gateway.host is 0.0.0.0 while Nginx fronts it; bind to 127.0.0.1 so only Nginx can reach the gateway"))
        except ValueError:
            pass
    if cfg.nginx.enabled and not cfg.verification.enabled:
        issues.append(Issue("warning", "verification.enabled is false; domains are configured without proving ownership via DNS"))
    if cfg.nginx.auto_configure and not cfg.backup.enabled:
        issues.append(Issue("warning", "backup.enabled is false; a temporary snapshot is still used for rollback, but no restore point is kept"))
    if cfg.project.environment == "production" and not (cfg.security.api_key.enabled or cfg.security.jwt.enabled):
        issues.append(Issue("warning", "no gateway authentication is enabled (security.api_key / security.jwt); backends must authenticate requests themselves"))

    if check_env:
        sec = cfg.security
        if sec.api_key.enabled and not os.environ.get(sec.api_key.keys_env):
            issues.append(Issue("error", f"security.api_key is enabled but environment variable {sec.api_key.keys_env} is not set", "env"))
        if sec.jwt.enabled and not os.environ.get(sec.jwt.secret_env):
            issues.append(Issue("error", f"security.jwt is enabled but environment variable {sec.jwt.secret_env} is not set", "env"))
        if sec.rate_limit.enabled and sec.rate_limit.redis_url_env and not os.environ.get(sec.rate_limit.redis_url_env):
            issues.append(Issue("error", f"rate limit Redis URL variable {sec.rate_limit.redis_url_env} is not set", "env"))
    return issues


def validate_file(path: str | Path, *, check_env: bool = True) -> tuple[NexBackendConfig | None, list[Issue]]:
    """Load and validate a config file. Never raises for user mistakes."""
    try:
        cfg = load_config(path)
    except ConfigError as exc:
        messages = exc.issues or [str(exc)]
        return None, [Issue("error", m) for m in messages]
    return cfg, semantic_issues(cfg, check_env=check_env)
