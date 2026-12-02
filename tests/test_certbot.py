import pytest

from nexbackend.core.exceptions import CertbotError
from nexbackend.managers.certbot import CertbotManager
from tests.helpers import RecordingRunner, make_config

FAR = "notAfter=Jan  1 00:00:00 2099 GMT\n"
PAST = "notAfter=Jan  1 00:00:00 2001 GMT\n"


def cert_manager(tmp_path, runner=None, **overrides):
    cfg = make_config(tmp_path, **overrides)
    runner = runner or RecordingRunner()
    return cfg, runner, CertbotManager(cfg, runner)


def put_cert(tmp_path, domain):
    d = tmp_path / "live" / domain
    d.mkdir(parents=True)
    (d / "fullchain.pem").write_text("dummy")


def test_issue_command_uses_config_email_webroot_and_safe_flags(tmp_path):
    cfg, _, certbot = cert_manager(tmp_path)
    cmd = certbot.build_issue_command("api.example.com")
    assert cmd[:2] == ["certbot", "certonly"]
    assert cmd[cmd.index("--email") + 1] == "admin@example.com"
    assert cmd[cmd.index("--domain") + 1] == "api.example.com"
    assert cmd[cmd.index("--webroot-path") + 1] == str(tmp_path / "acme")
    for flag in ("--agree-tos", "--non-interactive", "--keep-until-expiring", "--webroot"):
        assert flag in cmd
    assert cmd[cmd.index("--deploy-hook") + 1] == "systemctl reload nginx"
    assert "--staging" not in cmd


def test_staging_flag_only_when_requested(tmp_path):
    _, _, certbot = cert_manager(tmp_path, ssl={"staging": True})
    assert "--staging" in certbot.build_issue_command("api.example.com")


def test_never_disables_certificate_verification_or_touches_keys(tmp_path):
    _, _, certbot = cert_manager(tmp_path)
    joined = " ".join(certbot.build_issue_command("api.example.com") + certbot.build_renew_command(True))
    for forbidden in ("--no-verify", "--insecure", "--no-verify-ssl", "verify=False", "privkey", "--register-unsafely-without-email"):
        assert forbidden not in joined


def test_terms_must_be_accepted_by_the_user(tmp_path):
    _, _, certbot = cert_manager(tmp_path, ssl={"auto_issue": False, "agree_tos": False})
    with pytest.raises(CertbotError, match="agree_tos"):
        certbot.build_issue_command("api.example.com")


def test_email_is_required(tmp_path):
    _, _, certbot = cert_manager(tmp_path, ssl={"auto_issue": False, "email": None, "agree_tos": True})
    with pytest.raises(CertbotError, match="email"):
        certbot.build_issue_command("api.example.com")


@pytest.mark.parametrize("domain", ["bad domain", "a;b.com", "$(id).example.com", "-x.example.com", "single"])
def test_invalid_domains_are_rejected(tmp_path, domain):
    _, _, certbot = cert_manager(tmp_path)
    with pytest.raises(CertbotError):
        certbot.build_issue_command(domain)


def test_renew_commands():
    assert CertbotManager.build_renew_command() == ["certbot", "renew", "--non-interactive"]
    assert CertbotManager.build_renew_command(True)[-1] == "--dry-run"


def test_certificate_status_from_openssl(tmp_path):
    runner = RecordingRunner(responses={("openssl", "x509"): (0, FAR, "")})
    _, _, certbot = cert_manager(tmp_path, runner=runner)
    assert certbot.status("api.example.com").state == "missing"
    put_cert(tmp_path, "api.example.com")
    st = certbot.status("api.example.com")
    assert st.state == "valid" and st.days_left > 1000
    runner.responses = {("openssl", "x509"): (0, PAST, "")}
    assert certbot.status("api.example.com").state == "EXPIRED"


def test_valid_certificate_is_not_reissued(tmp_path):
    runner = RecordingRunner(responses={("openssl", "x509"): (0, FAR, "")})
    _, _, certbot = cert_manager(tmp_path, runner=runner)
    put_cert(tmp_path, "api.example.com")
    assert certbot.issue("api.example.com") is False
    assert not runner.ran("certbot")


def test_issue_is_blocked_when_dns_does_not_resolve(tmp_path, monkeypatch):
    monkeypatch.setattr("nexbackend.managers.certbot.resolve_host", lambda name: [])
    runner = RecordingRunner()
    _, _, certbot = cert_manager(tmp_path, runner=runner)
    with pytest.raises(CertbotError, match="does not resolve"):
        certbot.issue("api.example.com")
    assert not runner.ran("certbot")


def test_issue_is_blocked_when_dns_points_elsewhere(tmp_path, monkeypatch):
    monkeypatch.setattr("nexbackend.managers.certbot.resolve_host", lambda name: ["198.51.100.7"])
    runner = RecordingRunner()
    _, _, certbot = cert_manager(tmp_path, runner=runner, ssl={"public_ip": "203.0.113.10"})
    with pytest.raises(CertbotError, match="not ssl.public_ip"):
        certbot.issue("api.example.com")
    assert not runner.ran("certbot")


def test_issue_runs_certbot_when_prerequisites_pass(tmp_path, monkeypatch):
    monkeypatch.setattr("nexbackend.managers.certbot.resolve_host", lambda name: ["203.0.113.10"])
    runner = RecordingRunner()
    _, _, certbot = cert_manager(tmp_path, runner=runner, ssl={"public_ip": "203.0.113.10"})
    assert certbot.issue("api.example.com") is True
    assert runner.ran("certbot", "certonly")


def test_certbot_failure_is_reported_without_secrets(tmp_path, monkeypatch):
    monkeypatch.setattr("nexbackend.managers.certbot.resolve_host", lambda name: ["203.0.113.10"])
    runner = RecordingRunner(responses={("certbot", "certonly"): (1, "", "Challenge failed password=hunter2")})
    _, _, certbot = cert_manager(tmp_path, runner=runner)
    with pytest.raises(CertbotError) as info:
        certbot.issue("api.example.com")
    assert "Challenge failed" in str(info.value) and "hunter2" not in str(info.value)


def test_renewal_timer_is_enabled_only_when_inactive(tmp_path):
    runner = RecordingRunner(responses={("systemctl", "is-active"): (3, "", "")})
    _, _, certbot = cert_manager(tmp_path, runner=runner)
    assert "enabled" in certbot.ensure_renewal_timer()
    assert runner.ran("systemctl", "enable", "--now", "certbot.timer")
    runner2 = RecordingRunner()
    _, _, certbot2 = cert_manager(tmp_path, runner=runner2)
    assert "already active" in certbot2.ensure_renewal_timer()
    assert not runner2.ran("systemctl", "enable")


def test_renew_dry_run_is_read_only(tmp_path):
    runner = RecordingRunner(dry_run=True)
    _, _, certbot = cert_manager(tmp_path, runner=runner)
    certbot.renew(dry_run=True)
    assert runner.ran("certbot", "renew", "--non-interactive", "--dry-run")
