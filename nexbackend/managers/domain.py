"""Domain-to-service mapping, DNS checks and SSL status."""

from __future__ import annotations

from dataclasses import dataclass

from nexbackend.core.config import NexBackendConfig
from nexbackend.managers.certbot import CertbotManager
from nexbackend.utils.system import resolve_host


@dataclass(frozen=True)
class DomainStatus:
    name: str
    enabled: bool
    services: list[str]
    ssl_requested: bool
    dns: list[str]
    cert_state: str
    cert_days: int | None


class DomainManager:
    def __init__(self, cfg: NexBackendConfig, certbot: CertbotManager) -> None:
        self.cfg = cfg
        self.certbot = certbot

    def status(self, *, with_dns: bool = True) -> list[DomainStatus]:
        ssl_domains = set(self.cfg.ssl_domains())
        out = []
        for d in self.cfg.domains:
            wants_ssl = d.name in ssl_domains
            if wants_ssl:
                cert = self.certbot.status(d.name)
                state, days = cert.state, cert.days_left
            else:
                state, days = "n/a", None
            out.append(
                DomainStatus(
                    d.name,
                    d.enabled,
                    self.cfg.services_for(d.name),
                    wants_ssl,
                    resolve_host(d.name) if with_dns and d.enabled else [],
                    state,
                    days,
                )
            )
        return out
