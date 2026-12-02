"""Let's Encrypt certificates through Certbot (HTTP-01, webroot).

NexBackend never disables certificate verification, never agrees to the
Let's Encrypt terms on the user's behalf (``ssl.agree_tos`` must be set by
the user) and never reads or copies private keys.

HTTP-01 needs the domain to resolve to this server and port 80 to be
reachable from the internet. Wildcard certificates, or servers that cannot
expose port 80, need the DNS-01 challenge, which is not automated here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from nexbackend.core.config import HOSTNAME_RE, NexBackendConfig
from nexbackend.core.exceptions import CertbotError
from nexbackend.managers.package import PackageManager
from nexbackend.security.secrets import redact
from nexbackend.utils.subprocess import CommandRunner
from nexbackend.utils.system import port_in_use, resolve_host

RENEW_THRESHOLD_DAYS = 30
DEPLOY_HOOK = "systemctl reload nginx"


@dataclass(frozen=True)
class CertStatus:
    domain: str
    exists: bool
    days_left: int | None
    expires: datetime | None

    @property
    def state(self) -> str:
        if not self.exists:
            return "missing"
        if self.days_left is None:
            return "unknown"
        if self.days_left < 0:
            return "EXPIRED"
        if self.days_left < RENEW_THRESHOLD_DAYS:
            return "renewal due"
        return "valid"


@dataclass(frozen=True)
class Prerequisite:
    ok: bool
    message: str


class CertbotManager:
    def __init__(self, cfg: NexBackendConfig, runner: CommandRunner, packages: PackageManager | None = None) -> None:
        self.cfg = cfg
        self.runner = runner
        self.packages = packages or PackageManager(runner)
        self.live_dir = Path(cfg.ssl.live_dir)

    # -- installation ------------------------------------------------------------
    def is_installed(self) -> bool:
        return self.runner.which("certbot") is not None

    def install(self) -> list[str]:
        return self.packages.install(["certbot"])

    # -- command construction (pure, unit-tested) ---------------------------------
    def build_issue_command(self, domain: str) -> list[str]:
        ssl = self.cfg.ssl
        if not HOSTNAME_RE.match(domain):
            raise CertbotError(f"invalid domain: {domain!r}")
        if not ssl.email:
            raise CertbotError("ssl.email is required")
        if not ssl.agree_tos:
            raise CertbotError("ssl.agree_tos must be true; NexBackend never accepts the Let's Encrypt terms for you")
        cmd = [
            "certbot", "certonly",
            "--webroot", "--webroot-path", self.cfg.nginx.acme_webroot,
            "--domain", domain,
            "--cert-name", domain,
            "--email", ssl.email,
            "--agree-tos", "--no-eff-email",
            "--non-interactive",
            "--keep-until-expiring",
            "--preferred-challenges", "http",
            "--deploy-hook", DEPLOY_HOOK,
        ]
        if ssl.staging:
            cmd.append("--staging")
        return cmd

    @staticmethod
    def build_renew_command(dry_run: bool = False) -> list[str]:
        cmd = ["certbot", "renew", "--non-interactive"]
        if dry_run:
            cmd.append("--dry-run")
        return cmd

    # -- certificate inspection -----------------------------------------------------
    def cert_path(self, domain: str) -> Path:
        return self.live_dir / domain / "fullchain.pem"

    def cert_exists(self, domain: str) -> bool:
        try:
            return self.cert_path(domain).is_file()
        except PermissionError:
            return False

    def status(self, domain: str) -> CertStatus:
        if not self.cert_exists(domain):
            return CertStatus(domain, False, None, None)
        result = self.runner.run(
            ["openssl", "x509", "-noout", "-enddate", "-in", str(self.cert_path(domain))], check=False, mutating=False
        )
        match = re.search(r"notAfter=(.+)", result.stdout)
        if not result.ok or not match:
            return CertStatus(domain, True, None, None)
        try:
            expires = datetime.strptime(match.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        except ValueError:
            return CertStatus(domain, True, None, None)
        days = (expires - datetime.now(timezone.utc)).days
        return CertStatus(domain, True, days, expires)

    def needs_issue(self, domain: str) -> bool:
        st = self.status(domain)
        return (not st.exists) or (st.days_left is not None and st.days_left < RENEW_THRESHOLD_DAYS)

    # -- prerequisites -----------------------------------------------------------------
    def check_prerequisites(self, domain: str) -> list[Prerequisite]:
        out: list[Prerequisite] = []
        ips = resolve_host(domain)
        if not ips:
            out.append(Prerequisite(False, f"{domain} does not resolve in DNS; create an A/AAAA record pointing to this server first"))
            return out
        out.append(Prerequisite(True, f"{domain} resolves to {', '.join(ips)}"))
        expected = self.cfg.ssl.public_ip
        if expected:
            if expected in ips:
                out.append(Prerequisite(True, f"DNS matches configured ssl.public_ip {expected}"))
            else:
                out.append(Prerequisite(False, f"{domain} resolves to {', '.join(ips)}, not ssl.public_ip {expected}"))
        else:
            out.append(Prerequisite(True, "DNS target not verified (set ssl.public_ip to enable this check)"))
        return out

    @staticmethod
    def port_80_listening() -> bool:
        return port_in_use(80)

    # -- actions ------------------------------------------------------------------------
    def issue(self, domain: str) -> bool:
        """Issue (or renew-if-due) a certificate. Returns True when certbot was invoked."""
        if not self.needs_issue(domain):
            return False
        failed = [p.message for p in self.check_prerequisites(domain) if not p.ok]
        if failed:
            raise CertbotError("; ".join(failed))
        Path(self.cfg.nginx.acme_webroot).mkdir(parents=True, exist_ok=True) if not self.runner.dry_run else None
        result = self.runner.run(self.build_issue_command(domain), check=False, timeout=600)
        if not result.ok:
            raise CertbotError(f"certbot failed for {domain}: {redact((result.stderr or result.stdout).strip())[-600:]}")
        return True

    def renew(self, dry_run: bool = False) -> str:
        cmd = self.build_renew_command(dry_run)
        result = self.runner.run(cmd, check=False, timeout=900, mutating=not dry_run)
        if not result.ok:
            raise CertbotError(f"certbot renew failed: {redact((result.stderr or result.stdout).strip())[-600:]}")
        return redact(result.stdout.strip())

    def ensure_renewal_timer(self) -> str:
        """Verify automatic renewal is scheduled; enable certbot.timer if it is not."""
        active = self.runner.run(["systemctl", "is-active", "--quiet", "certbot.timer"], check=False, mutating=False).ok
        if active:
            return "certbot.timer already active"
        self.runner.run(["systemctl", "enable", "--now", "certbot.timer"], check=False)
        return "enabled certbot.timer"

    def renewal_timer_active(self) -> bool:
        return self.runner.run(["systemctl", "is-active", "--quiet", "certbot.timer"], check=False, mutating=False).ok
