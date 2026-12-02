"""Setup engine (``nexbackend setup``) and system checks (``nexbackend check``).

Setup runs in a fixed, safe order, stops at the first hard failure, is
idempotent, and supports ``--dry-run`` (nothing on the system is modified).
"""

from __future__ import annotations

import http.client
import json
import os
import stat
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from nexbackend.backup.manager import BackupManager, sha256_file
from nexbackend.core.config import NexBackendConfig
from nexbackend.core.exceptions import (
    CertbotError,
    NexBackendError,
    PermissionDeniedError,
    SetupError,
    UnsupportedSystemError,
)
from nexbackend.core.store import MetadataStore
from nexbackend.core.validator import validate_file
from nexbackend.managers.certbot import CertbotManager
from nexbackend.managers.nginx import NginxManager
from nexbackend.managers.package import PackageManager
from nexbackend.managers.systemd import SystemdManager
from nexbackend.managers.verification import DomainVerifier
from nexbackend.security.secrets import redact
from nexbackend.utils.subprocess import CommandRunner
from nexbackend.utils.system import OsRelease, is_root, is_systemd_available, port_in_use, read_os_release, resolve_host, tcp_reachable

APPLIED_HASH_FILE = "applied-config.sha256"


@dataclass
class StepResult:
    name: str
    status: str  # ok | skipped | planned | warning | failed
    detail: str = ""


@dataclass
class SetupReport:
    dry_run: bool
    started_at: str
    steps: list[StepResult] = field(default_factory=list)
    planned_commands: list[str] = field(default_factory=list)

    @property
    def success(self) -> bool:
        return not any(s.status == "failed" for s in self.steps)

    def to_dict(self) -> dict:
        return {
            "dry_run": self.dry_run,
            "started_at": self.started_at,
            "success": self.success,
            "steps": [asdict(s) for s in self.steps],
            "planned_commands": self.planned_commands,
        }


@dataclass
class CheckResult:
    name: str
    status: str  # pass | warn | fail
    detail: str = ""


def _http_ok(host: str, port: int, path: str, timeout: float = 2.0) -> bool:
    try:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request("GET", path)
        status = conn.getresponse().status
        conn.close()
        return status < 400
    except (OSError, http.client.HTTPException):
        return False


class SetupEngine:
    def __init__(
        self,
        cfg: NexBackendConfig,
        config_path: Path,
        *,
        runner: CommandRunner | None = None,
        dry_run: bool = False,
        assume_yes: bool = False,
        confirm: Callable[[str], bool] | None = None,
        say: Callable[[str], None] = print,
        os_release: OsRelease | None = None,
        root: bool | None = None,
        show_config: bool = False,
        port_probe: Callable[[int], bool] = port_in_use,
        verifier: DomainVerifier | None = None,
    ) -> None:
        self.cfg = cfg
        self.config_path = Path(config_path)
        self.runner = runner or CommandRunner(dry_run=dry_run)
        self.dry_run = self.runner.dry_run
        self.assume_yes = assume_yes
        self.confirm = confirm
        self.say = say
        self.os_release = os_release
        self.is_root = is_root() if root is None else root
        self.show_config = show_config
        self.port_probe = port_probe

        self.packages = PackageManager(self.runner)
        self.certbot = CertbotManager(cfg, self.runner, self.packages)
        self.backups = BackupManager(cfg.backup_dir, cfg.backup.keep_last)
        self.nginx = NginxManager(cfg, self.runner, self.backups)
        self.systemd = SystemdManager(cfg, self.runner, self.config_path)
        self.verifier = verifier or DomainVerifier.from_config(cfg, create_key=not self.dry_run)
        self._need_reload = False

    # -- helpers ------------------------------------------------------------------------
    def _authorize(self, question: str) -> bool:
        if self.assume_yes:
            return True
        return bool(self.confirm and self.confirm(question))

    def _cert_ready(self) -> list[str]:
        return [d for d in self.cfg.ssl_domains() if self.certbot.cert_exists(d)]

    # -- steps ---------------------------------------------------------------------------
    def _validate(self) -> tuple[str, str]:
        cfg, issues = validate_file(self.config_path)
        errors = [i.message for i in issues if i.level == "error"]
        if cfg is None or errors:
            raise SetupError("configuration is invalid:\n  - " + "\n  - ".join(errors))
        warnings = [i.message for i in issues if i.level == "warning"]
        return ("warning" if warnings else "ok"), "; ".join(warnings) or "configuration is valid"

    def _check_os(self) -> tuple[str, str]:
        rel = self.os_release or read_os_release()
        if not rel.supported:
            raise UnsupportedSystemError(
                f"{rel.pretty_name} is not supported for server management (Ubuntu 22.04 and 24.04 only). "
                "No changes were made. The gateway itself can still run anywhere with `nexbackend start`."
            )
        return "ok", rel.pretty_name

    def _check_permissions(self) -> tuple[str, str]:
        mode = stat.S_IMODE(self.config_path.stat().st_mode)
        if mode & 0o002:
            raise PermissionDeniedError(f"{self.config_path} is world-writable; fix with: chmod 640 {self.config_path}")
        if not self.is_root:
            if self.dry_run:
                return "warning", "not running as root; the real setup needs sudo"
            raise PermissionDeniedError("setup changes system files and must run as root (use sudo)")
        return "ok", "running as root"

    def _check_ports(self) -> tuple[str, str]:
        problems = []
        gateway_running = self.systemd.is_installed() and self.systemd.is_active()
        if self.port_probe(self.cfg.gateway.port) and not gateway_running:
            problems.append(f"gateway port {self.cfg.gateway.port} is already in use")
        if self.cfg.nginx.enabled and not self.nginx.is_active():
            for port in (80, 443) if self.cfg.ssl_domains() else (80,):
                if self.port_probe(port):
                    problems.append(f"port {port} is in use by another process and Nginx is not running")
        if problems:
            raise SetupError("; ".join(problems) + ". Stop the conflicting service or change the configuration.")
        return "ok", "no port conflicts"

    def _confirm_domains(self) -> tuple[str, str]:
        domains = [d.name for d in self.cfg.enabled_domains()]
        if not domains or not self.cfg.nginx.enabled:
            return "skipped", "no domains to manage"
        listing = ", ".join(domains)
        if self.dry_run:
            return "planned", f"would ask you to confirm you are authorized to manage: {listing}"
        if not self._authorize(f"Do you own or have authorization to manage these domains: {listing}?"):
            raise SetupError("domain authorization was not confirmed; re-run interactively or pass --yes to confirm")
        return "ok", f"authorization confirmed for {listing}"

    def _verify_domains(self) -> tuple[str, str]:
        domains = [d.name for d in self.cfg.enabled_domains()]
        if not domains or not self.cfg.nginx.enabled:
            return "skipped", "no domains to verify"
        if not self.cfg.verification.enabled:
            return "warning", "domain ownership verification is DISABLED in config.yml; domains are configured unverified"
        unverified = [r for r in (self.verifier.verify(d) for d in domains) if not r.verified]
        if unverified:
            message = "domain ownership is not proven yet:\n  " + "\n  ".join(r.instruction() for r in unverified)
            if self.dry_run:
                return "warning", message + "\n  (the real setup will refuse to continue until this is fixed)"
            raise SetupError(message + "\n  Publish the record(s), wait for DNS to update, then re-run setup. `nexbackend domains verify` shows the records.")
        return "ok", f"ownership verified by DNS TXT record for {', '.join(domains)}"

    def _install_packages(self) -> tuple[str, str]:
        need: list[tuple[str, bool]] = []
        if self.cfg.nginx.enabled and not self.nginx.is_installed():
            need.append(("nginx", self.cfg.nginx.auto_install))
        if self.cfg.ssl_domains() and not self.certbot.is_installed():
            need.append(("certbot", self.cfg.ssl.auto_install))
        if not need:
            return "skipped", "required packages already installed"
        blocked = [n for n, allowed in need if not allowed]
        if blocked:
            raise SetupError(f"missing packages: {', '.join(blocked)}; install them manually or enable auto_install in config.yml")
        names = [n for n, _ in need]
        if not self.dry_run and not self._authorize(f"Install packages with apt: {', '.join(names)}?"):
            raise SetupError("package installation was not authorized; re-run interactively or pass --yes")
        installed = self.packages.install(names)
        if "nginx" in names and not self.dry_run:
            self.nginx.ensure_running()
        return ("planned" if self.dry_run else "ok"), f"{'would install' if self.dry_run else 'installed'}: {', '.join(installed or names)}"

    def _configure_nginx(self) -> tuple[str, str]:
        if not self.cfg.nginx.enabled:
            return "skipped", "nginx.enabled is false"
        if not self.cfg.nginx.auto_configure:
            return "skipped", "nginx.auto_configure is false; configuration was not touched"
        if not self.dry_run:
            self.nginx.verify_layout()
        files = self.nginx.render(self._cert_ready())
        if self.show_config:
            for name, content in files.items():
                self.say(f"\n--- {name} ---\n{content}")
        reload_now = self.cfg.nginx.auto_reload
        result = self.nginx.apply(files, reload=reload_now)
        self._need_reload = bool(result.changed or result.removed) and not reload_now
        routes = []
        if self.cfg.api.enabled:
            routes.append(f"API {', '.join(self.cfg.api.paths)}")
        if self.cfg.websocket.enabled:
            routes.append(f"WebSocket {', '.join(self.cfg.websocket.paths)}")
        verb = "would write" if result.planned else "wrote"
        if not (result.changed or result.removed):
            return "ok", "Nginx configuration already up to date"
        return ("planned" if result.planned else "ok"), (
            f"{verb} {len(result.changed)} file(s), remove {len(result.removed)}; routes: {'; '.join(routes)}; mode={self.cfg.nginx.mode}"
        )

    def _gateway_service(self) -> tuple[str, str]:
        if self.cfg.nginx.mode == "direct":
            return "skipped", "nginx.mode is 'direct'; the Python gateway is not used"
        if not self.cfg.systemd.enabled:
            return "skipped", "systemd.enabled is false; run `nexbackend start` yourself"
        if not self.dry_run and not is_systemd_available():
            return "warning", "systemd not available; run `nexbackend start` yourself"
        self.systemd.ensure_user()
        self.systemd.ensure_directories()
        unit_changed = self.systemd.install_unit()
        if self.dry_run:
            return "planned", "would install and start the gateway systemd service"
        self.systemd.enable()
        current = sha256_file(self.config_path)
        hash_file = self.cfg.state_dir / APPLIED_HASH_FILE
        previous = hash_file.read_text().strip() if hash_file.is_file() else None
        if not self.systemd.is_active():
            self.systemd.start()
            note = "started gateway service"
        elif unit_changed or previous != current:
            self.systemd.restart()
            note = "restarted gateway service to apply configuration"
        else:
            note = "gateway service already running with this configuration"
        hash_file.write_text(current, encoding="utf-8")
        return "ok", note

    def _ssl(self) -> tuple[str, str]:
        domains = self.cfg.ssl_domains()
        if not domains:
            return "skipped", "SSL is disabled or no domain requests it"
        if not self.cfg.ssl.auto_issue:
            return "skipped", "ssl.auto_issue is false; existing certificates (if any) are used"
        if not self.dry_run and not self.certbot.port_80_listening():
            self.say("  warning: nothing is listening on port 80 yet; HTTP-01 validation will fail if Nginx is not reachable")
        issued, valid, failed = [], [], []
        for domain in domains:
            try:
                if self.certbot.issue(domain):
                    issued.append(domain)
                else:
                    valid.append(domain)
            except CertbotError as exc:
                failed.append(f"{domain}: {exc}")
        if issued or (self.dry_run and not failed):
            files = self.nginx.render(set(self._cert_ready()) | set(issued))
            if self.show_config and self.dry_run:
                self.say("  (HTTPS configuration that would be applied after issuance)")
            if self.cfg.nginx.enabled and self.cfg.nginx.auto_configure:
                self.nginx.apply(files, reload=self.cfg.nginx.auto_reload)
        parts = []
        if issued:
            parts.append(f"{'would issue' if self.dry_run else 'issued'}: {', '.join(issued)}")
        if valid:
            parts.append(f"already valid: {', '.join(valid)}")
        if failed:
            parts.append("NOT issued (staying on HTTP): " + " | ".join(failed))
        status = "warning" if failed else ("planned" if self.dry_run and issued else "ok")
        return status, "; ".join(parts)

    def _renewal(self) -> tuple[str, str]:
        if not self.cfg.ssl_domains() or not self.cfg.ssl.auto_renew:
            return "skipped", "automatic renewal not requested"
        if self.dry_run:
            return "planned", "would verify/enable certbot.timer"
        return "ok", self.certbot.ensure_renewal_timer()

    def _final_nginx(self) -> tuple[str, str]:
        if not self.cfg.nginx.enabled or not self.cfg.nginx.auto_configure:
            return "skipped", "Nginx not managed"
        if self.dry_run:
            return "planned", "would run nginx -t and reload Nginx after changes"
        self.nginx.test()
        if self._need_reload:
            return "warning", "configuration is valid but nginx.auto_reload is false; run: systemctl reload nginx"
        return "ok", "nginx -t passed; Nginx is running the current configuration"

    def _verify(self) -> tuple[str, str]:
        if self.dry_run:
            return "skipped", "not verified in dry-run"
        problems = []
        if self.cfg.nginx.mode == "gateway" and self.cfg.systemd.enabled:
            host = "127.0.0.1" if self.cfg.gateway.host in {"0.0.0.0", "::"} else self.cfg.gateway.host
            if not tcp_reachable(host, self.cfg.gateway.port, 3.0):
                problems.append(f"gateway not reachable on {host}:{self.cfg.gateway.port}")
        hc = self.cfg.servers.health_check
        for inst in self.cfg.servers.instances:
            if not inst.enabled:
                continue
            ok = _http_ok(inst.host, inst.port, hc.path) if hc.enabled else tcp_reachable(inst.host, inst.port, 2.0)
            if not ok:
                problems.append(f"backend {inst.name} ({inst.host}:{inst.port}) is not healthy")
        if problems:
            return "warning", "; ".join(problems)
        return "ok", "gateway and all enabled backends respond"

    # -- orchestration ----------------------------------------------------------------------
    def run(self) -> SetupReport:
        report = SetupReport(self.dry_run, datetime.now(timezone.utc).isoformat(timespec="seconds"))
        steps: list[tuple[str, Callable[[], tuple[str, str]]]] = [
            ("1. Validate configuration", self._validate),
            ("2. Check Linux distribution", self._check_os),
            ("3. Check permissions", self._check_permissions),
            ("4. Detect port conflicts", self._check_ports),
            ("5. Confirm domain authorization", self._confirm_domains),
            ("6. Verify domain ownership (DNS TXT)", self._verify_domains),
            ("7. Install required packages", self._install_packages),
            ("8. Configure Nginx (API, WebSocket, load balancing)", self._configure_nginx),
            ("9. Gateway service", self._gateway_service),
            ("10. SSL certificates and HTTPS", self._ssl),
            ("11. Automatic renewal", self._renewal),
            ("12. Validate Nginx / reload", self._final_nginx),
            ("13. Verify gateway and backend health", self._verify),
        ]
        for name, step in steps:
            try:
                status, detail = step()
            except NexBackendError as exc:
                result = StepResult(name, "failed", redact(str(exc)))
            except Exception as exc:  # unexpected: report, never crash with a stack trace
                result = StepResult(name, "failed", redact(f"unexpected error: {type(exc).__name__}: {exc}"))
            else:
                result = StepResult(name, status, redact(detail))
            report.steps.append(result)
            self.say(f"[{result.status.upper():7}] {result.name}: {result.detail}")
            if result.status == "failed":
                break
        report.planned_commands = [" ".join(c) for c in self.runner.planned]
        self._save(report)
        return report

    def _save(self, report: SetupReport) -> None:
        if self.dry_run:
            return
        try:
            state = self.cfg.state_dir
            state.mkdir(parents=True, exist_ok=True)
            path = state / "setup-report.json"
            path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
            os.chmod(path, 0o600)
            MetadataStore(state / "nexbackend.db").add_setup_run(
                dry_run=False, status="success" if report.success else "failed", report=report.to_dict()
            )
        except OSError as exc:
            self.say(f"warning: could not save the setup report: {exc}")


# ---------------------------------------------------------------------------------------------
def run_checks(
    config_path: Path,
    *,
    runner: CommandRunner | None = None,
    os_release: OsRelease | None = None,
    root: bool | None = None,
    port_probe: Callable[[int], bool] = port_in_use,
) -> list[CheckResult]:
    """Validate configuration and the environment without changing anything."""
    runner = runner or CommandRunner(dry_run=True)
    out: list[CheckResult] = []
    cfg, issues = validate_file(config_path)
    if cfg is None:
        return [CheckResult("configuration", "fail", i.message) for i in issues]
    errors = [i for i in issues if i.level == "error"]
    for issue in issues:
        out.append(CheckResult("configuration", "fail" if issue.level == "error" else "warn", issue.message))
    if not errors:
        out.append(CheckResult("configuration", "pass", f"{config_path} is valid"))

    py_ok = sys.version_info >= (3, 12)
    out.append(CheckResult("python", "pass" if py_ok else "fail", f"Python {sys.version_info.major}.{sys.version_info.minor}"))
    rel = os_release or read_os_release()
    out.append(CheckResult("operating system", "pass" if rel.supported else "warn",
                           rel.pretty_name if rel.supported else f"{rel.pretty_name}: server management supports Ubuntu 22.04/24.04 only (the gateway still runs)"))
    is_r = is_root() if root is None else root
    out.append(CheckResult("privileges", "pass" if is_r else "warn", "root" if is_r else "not root; `nexbackend setup` needs sudo"))
    mode = stat.S_IMODE(Path(config_path).stat().st_mode)
    out.append(CheckResult("config permissions", "warn" if mode & 0o002 else "pass", "config file is world-writable" if mode & 0o002 else f"mode {mode:o}"))

    if cfg.nginx.enabled:
        have = runner.which("nginx") is not None
        out.append(CheckResult("nginx", "pass" if have else "warn", "installed" if have else ("will be installed by setup" if cfg.nginx.auto_install else "not installed and auto_install is off")))
    if cfg.ssl_domains():
        have = runner.which("certbot") is not None
        out.append(CheckResult("certbot", "pass" if have else "warn", "installed" if have else ("will be installed by setup" if cfg.ssl.auto_install else "not installed and auto_install is off")))
    out.append(CheckResult("systemd", "pass" if is_systemd_available() else "warn", "available" if is_systemd_available() else "not available; run the gateway with `nexbackend start`"))

    gw_busy = port_probe(cfg.gateway.port)
    out.append(CheckResult("gateway port", "warn" if gw_busy else "pass", f"port {cfg.gateway.port} is already in use (fine if the gateway is running)" if gw_busy else f"port {cfg.gateway.port} is free"))
    if cfg.nginx.enabled:
        for port in (80, 443) if cfg.ssl_domains() else (80,):
            busy = port_probe(port)
            out.append(CheckResult(f"port {port}", "pass", "in use (expected if Nginx is already running)" if busy else "free"))

    if cfg.nginx.enabled and cfg.verification.enabled:
        verifier = DomainVerifier.from_config(cfg, create_key=False)
        for d in cfg.enabled_domains():
            res = verifier.verify(d.name)
            out.append(CheckResult(f"ownership {d.name}", "pass" if res.verified else "warn", res.message if res.verified else res.instruction()))
    for name in cfg.ssl_domains():
        ips = resolve_host(name)
        out.append(CheckResult(f"dns {name}", "pass" if ips else "warn", ", ".join(ips) if ips else "does not resolve yet; certificates cannot be issued until it does"))
    for inst in cfg.servers.instances:
        if inst.enabled:
            up = tcp_reachable(inst.host, inst.port, 1.0)
            out.append(CheckResult(f"backend {inst.name}", "pass" if up else "warn", f"{inst.host}:{inst.port} " + ("accepts connections" if up else "is not reachable")))

    for label, path in (("state directory", cfg.state_dir), ("log directory", cfg.log_dir), ("backup directory", cfg.backup_dir)):
        probe = path
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        writable = os.access(probe, os.W_OK)
        out.append(CheckResult(label, "pass" if writable else "fail", f"{path} {'is writable' if writable else 'cannot be created (permission denied)'}"))
    return out
