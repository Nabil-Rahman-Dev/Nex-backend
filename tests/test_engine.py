import os
import stat

import yaml

from nexbackend.core.engine import SetupEngine, run_checks
from nexbackend.managers.verification import DomainVerifier
from nexbackend.utils.system import parse_os_release
from tests.helpers import RecordingRunner, base_dict, deep_merge

UBUNTU = parse_os_release('ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n')
DEBIAN = parse_os_release('ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n')
FAR = "notAfter=Jan  1 00:00:00 2099 GMT\n"


def write_config(tmp_path, **overrides):
    data = deep_merge(
        base_dict(
            domains=[{"name": "api.nexbackend-demo.net"}, {"name": "ws.nexbackend-demo.net"}],
            api={"domain": "api.nexbackend-demo.net"},
            websocket={"domain": "ws.nexbackend-demo.net"},
            ssl={"email": "ops@nexbackend-demo.net", "agree_tos": True},
        ),
        {
            "nginx": {"conf_dir": str(tmp_path / "conf.d"), "acme_webroot": str(tmp_path / "acme")},
            "ssl": {"live_dir": str(tmp_path / "live")},
            "backup": {"directory": str(tmp_path / "backups")},
            "logging": {"directory": str(tmp_path / "logs")},
            "project": {"state_directory": str(tmp_path / "state")},
            "systemd": {"enabled": False},
            "verification": {"enabled": False},
        },
    )
    data = deep_merge(data, overrides)
    path = tmp_path / "config.yml"
    path.write_text(yaml.safe_dump(data))
    os.chmod(path, 0o640)
    return path


def engine(tmp_path, runner=None, *, os_release=UBUNTU, root=True, dry_run=False, assume_yes=True, confirm=None, probe=lambda p: False, cfg_overrides=None, verifier=None):
    from nexbackend.core.config import load_config

    path = write_config(tmp_path, **(cfg_overrides or {}))
    cfg = load_config(path)
    log = []
    eng = SetupEngine(
        cfg, path, runner=runner or RecordingRunner(dry_run=dry_run), assume_yes=assume_yes, confirm=confirm,
        say=log.append, os_release=os_release, root=root, port_probe=probe, verifier=verifier,
    )
    eng.log = log
    return eng


def statuses(report):
    return {s.name.split(". ", 1)[1]: s.status for s in report.steps}


def test_dry_run_modifies_nothing_and_lists_planned_commands(tmp_path):
    runner = RecordingRunner(dry_run=True)  # nothing installed
    report = engine(tmp_path, runner, dry_run=True).run()
    assert report.success and report.dry_run
    assert not (tmp_path / "conf.d").exists() and not (tmp_path / "state").exists() and not (tmp_path / "acme").exists()
    planned = [" ".join(c) for c in runner.planned]
    assert any(c.startswith("apt-get install") and "nginx" in c and "certbot" in c for c in planned)
    assert any(c.startswith("certbot certonly") for c in planned) or any("certbot" in c for c in planned)
    assert not any(c[0] in {"apt-get", "certbot"} for c in runner.executed)


def test_unsupported_distribution_fails_safely_before_any_change(tmp_path):
    runner = RecordingRunner()
    report = engine(tmp_path, runner, os_release=DEBIAN).run()
    assert not report.success and len(report.steps) == 2
    assert "not supported" in report.steps[-1].detail
    assert runner.executed == []


def test_invalid_configuration_stops_at_step_one(tmp_path):
    eng = engine(tmp_path)
    eng.cfg.ssl.email = "admin@example.com"  # placeholder email + issuing enabled -> blocked at re-validation
    path = write_config(tmp_path, ssl={"email": "admin@example.com"})
    eng.config_path = path
    report = eng.run()
    assert not report.success and len(report.steps) == 1


def test_real_setup_requires_root_and_changes_nothing_without_it(tmp_path):
    runner = RecordingRunner()
    report = engine(tmp_path, runner, root=False).run()
    assert not report.success and "root" in report.steps[-1].detail
    assert runner.executed == [] and not (tmp_path / "conf.d").exists()


def test_world_writable_config_is_rejected(tmp_path):
    eng = engine(tmp_path)
    os.chmod(eng.config_path, 0o666)
    report = eng.run()
    assert not report.success and "world-writable" in report.steps[-1].detail


def test_port_conflict_is_detected(tmp_path):
    report = engine(tmp_path, probe=lambda port: port == 8000).run()
    assert not report.success and "8000" in report.steps[-1].detail


def test_domain_authorization_must_be_confirmed(tmp_path):
    runner = RecordingRunner()
    report = engine(tmp_path, runner, assume_yes=False, confirm=lambda q: False).run()
    assert not report.success and "authorization" in report.steps[-1].detail
    assert not (tmp_path / "conf.d").exists()
    assert not runner.ran("apt-get")


def test_package_installation_needs_authorization(tmp_path):
    asked = []
    runner = RecordingRunner()  # nginx/certbot missing
    eng = engine(tmp_path, runner, assume_yes=False, confirm=lambda q: asked.append(q) or ("domains" in q))
    report = eng.run()
    assert not report.success and any("Install packages" in q for q in asked)
    assert not runner.ran("apt-get")


def test_auto_install_off_reports_missing_packages(tmp_path):
    report = engine(tmp_path, cfg_overrides={"nginx": {"auto_install": False}}).run()
    assert not report.success and "nginx" in report.steps[-1].detail


def full_run_runner(tmp_path):
    def issue(argv):
        domain = argv[argv.index("--domain") + 1]
        d = tmp_path / "live" / domain
        d.mkdir(parents=True, exist_ok=True)
        (d / "fullchain.pem").write_text("dummy")

    return RecordingRunner(installed={"nginx", "certbot"}, responses={("openssl", "x509"): (0, FAR, "")}, hooks={("certbot", "certonly"): issue})


def test_full_setup_is_idempotent(tmp_path, monkeypatch):
    monkeypatch.setattr("nexbackend.managers.certbot.resolve_host", lambda name: ["203.0.113.10"])
    runner = full_run_runner(tmp_path)
    eng = engine(tmp_path, runner)
    report = eng.run()
    assert report.success, [s for s in report.steps if s.status == "failed"]

    api_conf = (tmp_path / "conf.d" / "nexbackend-api.nexbackend-demo.net.conf").read_text()
    assert "listen 443 ssl" in api_conf and "return 301" in api_conf  # HTTP first, HTTPS after issuance
    assert runner.ran("certbot", "certonly") and runner.ran("systemctl", "reload", "nginx")
    assert runner.ran("systemctl", "enable", "--now", "certbot.timer") or runner.ran("systemctl", "is-active", "--quiet", "certbot.timer")
    saved = tmp_path / "state" / "setup-report.json"
    assert saved.is_file() and stat.S_IMODE(saved.stat().st_mode) == 0o600
    assert "hunter" not in saved.read_text()

    runner.executed.clear()
    second = engine(tmp_path, runner).run()
    assert second.success
    assert not runner.ran("certbot", "certonly")
    assert not runner.ran("apt-get")
    assert not runner.ran("systemctl", "reload", "nginx")
    assert "up to date" in [s for s in second.steps if "Configure Nginx" in s.name][0].detail


def test_failed_issuance_keeps_http_and_reports_warning(tmp_path, monkeypatch):
    monkeypatch.setattr("nexbackend.managers.certbot.resolve_host", lambda name: [])
    runner = RecordingRunner(installed={"nginx", "certbot"})
    report = engine(tmp_path, runner).run()
    assert report.success
    ssl_step = [s for s in report.steps if "SSL" in s.name][0]
    assert ssl_step.status == "warning" and "NOT issued" in ssl_step.detail
    assert "listen 443" not in (tmp_path / "conf.d" / "nexbackend-api.nexbackend-demo.net.conf").read_text()
    assert not runner.ran("certbot", "certonly")


def test_nginx_validation_failure_aborts_and_rolls_back(tmp_path, monkeypatch):
    monkeypatch.setattr("nexbackend.managers.certbot.resolve_host", lambda name: ["203.0.113.10"])
    runner = RecordingRunner(installed={"nginx", "certbot"}, responses={("nginx", "-t"): (1, "", "bad config")})
    report = engine(tmp_path, runner).run()
    assert not report.success and "nginx -t" in report.steps[-1].detail
    assert list((tmp_path / "conf.d").glob("nexbackend-*")) == []
    assert not runner.ran("certbot", "certonly")


def test_show_config_prints_generated_files(tmp_path):
    eng = engine(tmp_path, RecordingRunner(dry_run=True), dry_run=True)
    eng.show_config = True
    eng.run()
    assert "NEXBACKEND-MANAGED" in "\n".join(eng.log)


# -- check command -------------------------------------------------------------------------------
def test_check_reports_without_changing_anything(tmp_path):
    path = write_config(tmp_path)
    runner = RecordingRunner(dry_run=True)
    results = run_checks(path, runner=runner, os_release=UBUNTU, root=True, port_probe=lambda p: False)
    names = {r.name for r in results}
    assert {"configuration", "python", "operating system", "privileges", "nginx", "certbot", "gateway port"} <= names
    assert not (tmp_path / "conf.d").exists()
    assert runner.executed == [] or all(c[0] in {"dpkg-query"} for c in runner.executed)


def test_check_flags_invalid_configuration(tmp_path):
    path = tmp_path / "config.yml"
    path.write_text(yaml.safe_dump({"gateway": {"port": 0}}))
    results = run_checks(path, os_release=UBUNTU, root=True)
    assert results and all(r.status == "fail" for r in results)


def test_check_warns_on_unsupported_os_but_does_not_fail(tmp_path):
    path = write_config(tmp_path)
    results = run_checks(path, runner=RecordingRunner(dry_run=True), os_release=DEBIAN, root=True, port_probe=lambda p: False)
    assert [r.status for r in results if r.name == "operating system"] == ["warn"]


# -- domain ownership verification ----------------------------------------------------------------
DOMAINS = ("api.nexbackend-demo.net", "ws.nexbackend-demo.net")


def prove_ownership(verifier, published, domains=DOMAINS):
    for d in domains:
        c = verifier.challenge(d)
        published[c.record_name] = [c.record_value]


def test_setup_refuses_unverified_domains_and_changes_nothing(tmp_path):
    published = {}
    verifier = DomainVerifier(tmp_path / "state", lookup=lambda name: published.get(name, []))
    runner = RecordingRunner(installed={"nginx", "certbot"})
    report = engine(tmp_path, runner, cfg_overrides={"verification": {"enabled": True}}, verifier=verifier).run()
    detail = report.steps[-1].detail
    assert not report.success and "ownership is not proven" in detail
    assert "_nexbackend-challenge.api.nexbackend-demo.net" in detail and "nexbackend-verify=" in detail
    assert not (tmp_path / "conf.d").exists()
    assert not runner.ran("apt-get") and not runner.ran("certbot")


def test_yes_flag_never_bypasses_verification(tmp_path):
    verifier = DomainVerifier(tmp_path / "state", lookup=lambda name: [])
    report = engine(tmp_path, assume_yes=True, cfg_overrides={"verification": {"enabled": True}}, verifier=verifier).run()
    assert not report.success


def test_partially_verified_domains_still_block(tmp_path):
    published = {}
    verifier = DomainVerifier(tmp_path / "state", lookup=lambda name: published.get(name, []))
    prove_ownership(verifier, published, DOMAINS[:1])
    report = engine(tmp_path, cfg_overrides={"verification": {"enabled": True}}, verifier=verifier).run()
    assert not report.success
    assert "ws.nexbackend-demo.net" in report.steps[-1].detail and "api.nexbackend-demo.net:" not in report.steps[-1].detail


def test_setup_proceeds_once_ownership_is_proven(tmp_path, monkeypatch):
    monkeypatch.setattr("nexbackend.managers.certbot.resolve_host", lambda name: ["203.0.113.10"])
    published = {}
    verifier = DomainVerifier(tmp_path / "state", lookup=lambda name: published.get(name, []))
    prove_ownership(verifier, published)
    report = engine(tmp_path, full_run_runner(tmp_path), cfg_overrides={"verification": {"enabled": True}}, verifier=verifier).run()
    assert report.success, [s for s in report.steps if s.status == "failed"]
    assert any("ownership verified" in s.detail for s in report.steps)
    assert (tmp_path / "conf.d" / "nexbackend-api.nexbackend-demo.net.conf").is_file()


def test_dry_run_reports_missing_verification_without_creating_a_key(tmp_path):
    verifier = DomainVerifier(tmp_path / "state", lookup=lambda n: [], create_key=False)
    runner = RecordingRunner(dry_run=True)
    report = engine(tmp_path, runner, dry_run=True, cfg_overrides={"verification": {"enabled": True}}, verifier=verifier).run()
    step = [s for s in report.steps if "ownership" in s.name][0]
    assert step.status == "warning" and "domains verify" in step.detail
    assert not (tmp_path / "state").exists()


def test_disabling_verification_is_allowed_but_flagged(tmp_path):
    report = engine(tmp_path, RecordingRunner(dry_run=True), dry_run=True).run()
    step = [s for s in report.steps if "ownership" in s.name][0]
    assert step.status == "warning" and "DISABLED" in step.detail


def test_check_reports_ownership_status(tmp_path):
    path = write_config(tmp_path, verification={"enabled": True})
    results = run_checks(path, runner=RecordingRunner(dry_run=True), os_release=UBUNTU, root=True, port_probe=lambda p: False)
    owned = [r for r in results if r.name.startswith("ownership ")]
    assert len(owned) == 2 and all(r.status == "warn" for r in owned)
