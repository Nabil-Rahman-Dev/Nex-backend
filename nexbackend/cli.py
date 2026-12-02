"""Command-line interface for NexBackend."""

from __future__ import annotations

import argparse
import os
import secrets
import sys
import time
from collections import deque
from importlib import resources
from pathlib import Path

from nexbackend import BRANDING, __version__
from nexbackend.backup.manager import BackupManager
from nexbackend.backup.recovery import RecoveryManager
from nexbackend.core.config import NexBackendConfig, load_config
from nexbackend.core.engine import SetupEngine, run_checks
from nexbackend.core.exceptions import ConfigError, NexBackendError, PermissionDeniedError
from nexbackend.core.store import MetadataStore
from nexbackend.core.validator import semantic_issues
from nexbackend.managers.certbot import CertbotManager
from nexbackend.managers.domain import DomainManager
from nexbackend.managers.nginx import NginxManager
from nexbackend.managers.systemd import SystemdManager
from nexbackend.managers.verification import DomainVerifier
from nexbackend.monitoring.status import (
    config_backend_rows,
    fetch_gateway_status,
    render_backends,
    render_table,
    token_path,
)
from nexbackend.utils.logger import setup_logging
from nexbackend.utils.subprocess import CommandRunner
from nexbackend.utils.system import is_root

DEFAULT_CONFIG = "config.yml"


def banner() -> str:
    line = "=" * 44
    return f"{line}\n NexBackend {__version__}\n {BRANDING.splitlines()[0]}\n Project: NexBackend\n{line}"


def about() -> str:
    return (
        f"NexBackend {__version__}\n{BRANDING}\n\n"
        "A Python-powered API gateway, reverse proxy, load balancer and server automation tool:\n"
        "configure everything in one config.yml, then run `nexbackend check` and `nexbackend setup`.\n"
        "License: MIT. No performance figures or certifications are claimed."
    )


def _config_path(args: argparse.Namespace) -> Path:
    return Path(args.config or os.environ.get("NEXBACKEND_CONFIG") or DEFAULT_CONFIG)


def _load(args: argparse.Namespace) -> NexBackendConfig:
    return load_config(_config_path(args))


def _confirm(question: str) -> bool:
    if not sys.stdin.isatty():
        return False
    return input(f"{question} [y/N]: ").strip().lower() in {"y", "yes"}


def _table(headers: list[str], rows: list[list[object]]) -> None:
    print(render_table(headers, rows))


# -- commands -------------------------------------------------------------------------------
def cmd_init(args: argparse.Namespace) -> int:
    target = _config_path(args)
    if target.exists() and not args.force:
        print(f"error: {target} already exists (use --force to overwrite)", file=sys.stderr)
        return 1
    template = resources.files("nexbackend").joinpath("data/config.yml.example").read_text(encoding="utf-8")
    target.write_text(template, encoding="utf-8")
    os.chmod(target, 0o640)
    print(f"Created {target}. Edit it, then run: nexbackend check")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    results = run_checks(_config_path(args))
    icons = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}
    for r in results:
        print(f"[{icons[r.status]}] {r.name}: {r.detail}")
    failures = sum(r.status == "fail" for r in results)
    warnings = sum(r.status == "warn" for r in results)
    print(f"\n{failures} failure(s), {warnings} warning(s).")
    return 1 if failures else 0


def cmd_setup(args: argparse.Namespace) -> int:
    cfg = _load(args)
    engine = SetupEngine(
        cfg,
        _config_path(args),
        dry_run=args.dry_run,
        assume_yes=args.yes,
        confirm=_confirm,
        show_config=args.show_config,
    )
    if args.dry_run:
        print("DRY RUN: nothing on this system will be modified.\n")
    report = engine.run()
    if args.dry_run and report.planned_commands:
        print("\nCommands that would be executed:")
        for c in report.planned_commands:
            print(f"  $ {c}")
    print("\nSetup " + ("completed." if report.success else "FAILED. No further steps were run; changes made by Nginx steps were rolled back automatically."))
    return 0 if report.success else 1


def _write_token(cfg: NexBackendConfig) -> str:
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(32)
    path = token_path(cfg)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(token)
    os.chmod(path, 0o600)
    return token


def cmd_start(args: argparse.Namespace) -> int:
    cfg = _load(args)
    if args.service:
        SystemdManager(cfg, CommandRunner(), _config_path(args)).start()
        print("Started the NexBackend service via systemd.")
        return 0
    blockers = [i for i in semantic_issues(cfg) if i.level == "error" and i.code == "env"]
    if blockers:
        for b in blockers:
            print(f"error: {b.message}", file=sys.stderr)
        return 1
    setup_logging(
        level=cfg.logging.level,
        directory=cfg.log_dir,
        enabled=cfg.logging.enabled,
        access_log=cfg.logging.access_log,
        error_log=cfg.logging.error_log,
    )
    _write_token(cfg)
    os.environ["NEXBACKEND_CONFIG"] = str(cfg.config_path or _config_path(args))
    import uvicorn

    print(f"Starting gateway on {cfg.gateway.host}:{cfg.gateway.port} with {cfg.gateway.workers} worker(s). Press Ctrl+C to stop.")
    uvicorn.run(
        "nexbackend.gateway.app:app_from_env",
        factory=True,
        host=cfg.gateway.host,
        port=cfg.gateway.port,
        workers=cfg.gateway.workers,
        log_config=None,
        access_log=False,
        proxy_headers=False,
        server_header=False,
        ws_ping_interval=20,
        ws_ping_timeout=20,
        timeout_graceful_shutdown=15,
        limit_concurrency=cfg.gateway.max_concurrent_requests,
    )
    return 0


def _service_action(args: argparse.Namespace, verb: str) -> int:
    cfg = _load(args)
    manager = SystemdManager(cfg, CommandRunner(), _config_path(args))
    getattr(manager, verb)()
    print(f"Service {cfg.systemd.service_name}: {verb} done.")
    return 0


def cmd_reload(args: argparse.Namespace) -> int:
    cfg = _load(args)
    errors = [i for i in semantic_issues(cfg) if i.level == "error"]
    if errors:
        for e in errors:
            print(f"error: {e.message}", file=sys.stderr)
        return 1
    if not is_root():
        raise PermissionDeniedError("reload changes Nginx and must run as root (use sudo)")
    runner = CommandRunner()
    nginx = NginxManager(cfg, runner, BackupManager(cfg.backup_dir, cfg.backup.keep_last))
    certbot = CertbotManager(cfg, runner)
    ready = [d for d in cfg.ssl_domains() if certbot.cert_exists(d)]
    result = nginx.apply(nginx.render(ready), reload=True)
    print(f"Nginx: {len(result.changed)} file(s) updated, {len(result.removed)} removed, reload {'done' if result.reloaded else 'not needed'}.")
    print("Note: gateway configuration changes need `nexbackend restart`.")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    cfg = _load(args)
    runner = CommandRunner(dry_run=True)
    live = fetch_gateway_status(cfg)
    systemd = SystemdManager(cfg, runner, _config_path(args))
    nginx = NginxManager(cfg, runner)
    certbot = CertbotManager(cfg, runner)
    print(f"Gateway : {'RUNNING (uptime ' + str(live['uptime_seconds']) + 's, ' + live['algorithm'] + ')' if live else 'not reachable'}")
    if systemd.is_installed():
        print(f"Service : {cfg.systemd.service_name} is {'active' if systemd.is_active() else 'inactive'}")
    if cfg.nginx.enabled:
        print(f"Nginx   : {'active' if nginx.is_active() else 'inactive or not installed'}")
    if cfg.ssl_domains():
        print(f"Renewal : certbot.timer {'active' if certbot.renewal_timer_active() else 'NOT active'}")
    try:
        last = MetadataStore(cfg.state_dir / "nexbackend.db").last_setup_run() if (cfg.state_dir / "nexbackend.db").is_file() else None
    except Exception:
        last = None
    if last:
        print(f"Setup   : last run {last['created_at']} ({last['status']})")
    print("\nBackends:")
    print(render_backends(live["backends"] if live else config_backend_rows(cfg)))
    if not live:
        print("\n(Live health is only available while the gateway is running.)")
    return 0


def cmd_backends(args: argparse.Namespace) -> int:
    cfg = _load(args)
    live = fetch_gateway_status(cfg)
    print(render_backends(live["backends"] if live else config_backend_rows(cfg)))
    if not live:
        print("\n(gateway not reachable: showing configured instances only)")
    return 0


def _domains_verify(cfg: NexBackendConfig) -> int:
    domains = [d.name for d in cfg.enabled_domains()]
    if not domains:
        print("No enabled domains configured.")
        return 0
    verifier = DomainVerifier.from_config(cfg, create_key=True)
    unverified = 0
    for name in domains:
        result = verifier.verify(name)
        challenge = result.challenge
        print(name)
        if challenge:
            print(f"  TXT record name : {challenge.record_name}")
            print(f"  TXT record value: {challenge.record_value}")
        print(f"  status          : {'VERIFIED' if result.verified else 'NOT VERIFIED - ' + result.message}")
        unverified += not result.verified
    if unverified:
        print(f"\n{unverified} domain(s) not verified. Publish the TXT record(s) at your DNS provider, wait for propagation, then run this command again.")
    return 1 if unverified else 0


def cmd_domains(args: argparse.Namespace) -> int:
    cfg = _load(args)
    if getattr(args, "action", "list") == "verify":
        return _domains_verify(cfg)
    runner = CommandRunner(dry_run=True)
    rows = []
    for d in DomainManager(cfg, CertbotManager(cfg, runner)).status():
        cert = d.cert_state + (f" ({d.cert_days}d)" if d.cert_days is not None else "")
        rows.append([d.name, "yes" if d.enabled else "no", ",".join(d.services) or "-", "yes" if d.ssl_requested else "no", ",".join(d.dns) or "unresolved", cert])
    if not rows:
        print("No domains configured.")
        return 0
    _table(["DOMAIN", "ENABLED", "SERVICES", "SSL", "DNS", "CERTIFICATE"], rows)
    return 0


def cmd_ssl(args: argparse.Namespace) -> int:
    cfg = _load(args)
    if args.ssl_command == "renew":
        if not args.dry_run and not is_root():
            raise PermissionDeniedError("certificate renewal must run as root (use sudo)")
        certbot = CertbotManager(cfg, CommandRunner())
        print(certbot.renew(dry_run=args.dry_run) or "Renewal check completed.")
        return 0
    certbot = CertbotManager(cfg, CommandRunner(dry_run=True))
    rows = []
    for name in cfg.ssl_domains():
        st = certbot.status(name)
        rows.append([name, st.state, "-" if st.days_left is None else st.days_left, st.expires.strftime("%Y-%m-%d") if st.expires else "-"])
    if not rows:
        print("SSL is disabled or no domain requests it.")
        return 0
    _table(["DOMAIN", "STATE", "DAYS LEFT", "EXPIRES"], rows)
    print(f"\nAutomatic renewal timer: {'active' if certbot.renewal_timer_active() else 'NOT active (run nexbackend setup)'}")
    return 0


def _backup_files(cfg: NexBackendConfig, config_path: Path) -> list[Path]:
    runner = CommandRunner(dry_run=True)
    files = [config_path.resolve(), *NginxManager(cfg, runner).managed_files()]
    unit = SystemdManager(cfg, runner, config_path).unit_file
    if unit.is_file():
        files.append(unit)
    return files


def cmd_backup(args: argparse.Namespace) -> int:
    cfg = _load(args)
    manager = BackupManager(cfg.backup_dir, cfg.backup.keep_last, MetadataStore(cfg.state_dir / "nexbackend.db"))
    if args.list:
        records = manager.list()
        if not records:
            print("No backups yet.")
            return 0
        _table(["ID", "LABEL", "FILES"], [[r.id, r.label, len(r.entries)] for r in records])
        return 0
    record = manager.create(args.label, _backup_files(cfg, _config_path(args)))
    print(f"Backup {record.id} created with {len(record.entries)} file(s) in {record.directory}")
    return 0


def _print_backups(manager: BackupManager) -> int:
    records = manager.list()
    if not records:
        print("No backups yet.")
        return 0
    _table(["ID", "LABEL", "FILES"], [[r.id, r.label, len(r.entries)] for r in records])
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    cfg: NexBackendConfig | None = None
    try:
        cfg = _load(args)
    except ConfigError:
        if not args.backup_dir:  # a broken config.yml is exactly when you need --backup-dir
            raise
    directory = Path(args.backup_dir) if args.backup_dir else cfg.backup_dir  # type: ignore[union-attr]
    manager = BackupManager(directory, cfg.backup.keep_last if cfg else 10)
    if args.list:
        return _print_backups(manager)
    record = manager.get(args.backup_id)
    recovery = RecoveryManager(manager)
    print(f"Backup {record.id} ({record.label}) would restore:")
    for action in recovery.restore(record, dry_run=True):
        print(f"  - {action}")
    if not args.yes and not _confirm("Overwrite the current files with this backup?"):
        print("Aborted; nothing was changed.")
        return 1
    recovery.restore(record)
    print("Restored.")
    if cfg is not None and is_root() and cfg.nginx.enabled:
        runner = CommandRunner()
        result = runner.run(["nginx", "-t"], check=False, mutating=False)
        if result.ok:
            NginxManager(cfg, runner).reload()
            print("Nginx configuration validated and reloaded.")
        else:
            print("warning: nginx -t failed after restore; check the configuration manually.", file=sys.stderr)
            return 1
    return 0


def cmd_logs(args: argparse.Namespace) -> int:
    cfg = _load(args)
    path = cfg.log_dir / ("error.log" if args.error else "access.log")
    if not path.is_file():
        print(f"No log file at {path} yet.")
        return 1
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in deque(handle, maxlen=max(1, args.lines)):
            print(line.rstrip())
        if args.follow:
            try:
                while True:
                    line = handle.readline()
                    if line:
                        print(line.rstrip(), flush=True)
                    else:
                        time.sleep(0.5)
            except KeyboardInterrupt:
                pass
    return 0


def cmd_version(args: argparse.Namespace) -> int:
    print(f"NexBackend {__version__}\n{BRANDING}")
    return 0


def cmd_about(args: argparse.Namespace) -> int:
    print(about())
    return 0


# -- parser -----------------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-c", "--config", default=argparse.SUPPRESS, help=f"path to config.yml (default: $NEXBACKEND_CONFIG or ./{DEFAULT_CONFIG})")
    common.add_argument("--no-banner", action="store_true", default=argparse.SUPPRESS, help="do not print the startup banner")

    parser = argparse.ArgumentParser(
        prog="nexbackend",
        description="NexBackend: automatic backend gateway and server manager. " + BRANDING.splitlines()[0] + ".",
        epilog="Typical flow: nexbackend init -> edit config.yml -> nexbackend check -> sudo nexbackend setup",
    )
    parser.add_argument("-c", "--config", default=None, help=f"path to config.yml (default: $NEXBACKEND_CONFIG or ./{DEFAULT_CONFIG})")
    parser.add_argument("--no-banner", action="store_true", help="do not print the startup banner")
    parser.add_argument("--version", action="store_true", help="show the version and exit")
    parser.add_argument("--about", action="store_true", help="show project information and exit")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    def add(name: str, func, help_text: str) -> argparse.ArgumentParser:
        p = sub.add_parser(name, parents=[common], help=help_text, description=help_text)
        p.set_defaults(func=func)
        return p

    p = add("init", cmd_init, "create a documented sample config.yml")
    p.add_argument("--force", action="store_true", help="overwrite an existing file")
    add("check", cmd_check, "validate configuration, dependencies, ports, DNS and permissions (changes nothing)")
    p = add("setup", cmd_setup, "configure Nginx, routing, SSL and the gateway service (run with sudo)")
    p.add_argument("--dry-run", action="store_true", help="show proposed actions without modifying the system")
    p.add_argument("-y", "--yes", action="store_true", help="confirm domain authorization and package installation without prompting")
    p.add_argument("--show-config", action="store_true", help="print the generated Nginx configuration")
    p = add("start", cmd_start, "run the gateway in the foreground (or via systemd with --service)")
    p.add_argument("--service", action="store_true", help="start the installed systemd service instead")
    add("stop", lambda a: _service_action(a, "stop"), "stop the systemd gateway service")
    add("restart", lambda a: _service_action(a, "restart"), "restart the systemd gateway service")
    add("reload", cmd_reload, "re-apply the Nginx configuration and reload Nginx (gateway changes need restart)")
    add("status", cmd_status, "show gateway, Nginx, renewal and backend status")
    p = add("logs", cmd_logs, "show gateway logs")
    p.add_argument("-n", "--lines", type=int, default=50, help="number of lines (default 50)")
    p.add_argument("-f", "--follow", action="store_true", help="keep printing new lines")
    p.add_argument("--error", action="store_true", help="show the error log instead of the access log")
    p = add("domains", cmd_domains, "list domains, or prove ownership with `domains verify`")
    p.add_argument("action", nargs="?", choices=["list", "verify"], default="list", help="list (default) or verify (DNS TXT ownership proof)")
    add("backends", cmd_backends, "list backend instances and their health")
    p = add("ssl", cmd_ssl, "SSL certificate status and renewal")
    ssl_sub = p.add_subparsers(dest="ssl_command", metavar="status|renew", required=True)
    ssl_sub.add_parser("status", parents=[common], help="show certificate expiry")
    r = ssl_sub.add_parser("renew", parents=[common], help="run certbot renew")
    r.add_argument("--dry-run", action="store_true", help="test renewal without changing certificates")
    p = add("backup", cmd_backup, "back up config.yml and NexBackend-managed system files")
    p.add_argument("--label", default="manual", help="label for the backup")
    p.add_argument("--list", action="store_true", help="list existing backups")
    p = add("restore", cmd_restore, "restore a backup (latest by default)")
    p.add_argument("backup_id", nargs="?", help="backup id (see `nexbackend backup --list`)")
    p.add_argument("--backup-dir", help="backup directory to use when config.yml itself is broken")
    p.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    p.add_argument("--list", action="store_true", help="list existing backups")
    add("version", cmd_version, "show the version")
    add("about", cmd_about, "show project information")
    return parser


def run(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        return cmd_version(args)
    if args.about:
        return cmd_about(args)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    if not args.no_banner and args.command in {"check", "setup", "start"}:
        print(banner(), file=sys.stderr)
    try:
        return int(args.func(args) or 0)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        for issue in exc.issues:
            print(f"  - {issue}", file=sys.stderr)
        return 1
    except NexBackendError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
