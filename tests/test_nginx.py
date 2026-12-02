import pytest

from nexbackend.backup.manager import BackupManager
from nexbackend.core.exceptions import NginxError
from nexbackend.managers.nginx import MARKER, UPSTREAM_FILE, NginxManager, _safe
from tests.helpers import RecordingRunner, make_config

OK_TEST = {("nginx", "-t"): (0, "", "syntax is ok")}


def render(tmp_path, cert_ready=(), **overrides):
    cfg = make_config(tmp_path, **overrides)
    return NginxManager(cfg, RecordingRunner()).render(cert_ready)


def test_files_carry_ownership_marker_and_branding(tmp_path):
    files = render(tmp_path)
    assert set(files) == {UPSTREAM_FILE, "nexbackend-api.example.com.conf", "nexbackend-ws.example.com.conf"}
    for content in files.values():
        assert MARKER in content.splitlines()[0]
        assert "Nabil Rahman" in content


def test_api_server_block(tmp_path):
    conf = render(tmp_path)["nexbackend-api.example.com.conf"]
    assert "server_name api.example.com;" in conf
    assert "location ^~ /api/ {" in conf
    assert "client_max_body_size 100m;" in conf
    assert "proxy_pass http://nexbackend_gateway;" in conf
    assert "proxy_read_timeout 60s;" in conf
    assert "/ws/" not in conf  # websocket lives on its own domain


def test_websocket_server_block_has_upgrade_headers(tmp_path):
    files = render(tmp_path)
    conf = files["nexbackend-ws.example.com.conf"]
    assert "location ^~ /ws/ {" in conf
    assert "proxy_set_header Upgrade $http_upgrade;" in conf
    assert "proxy_set_header Connection $nexbackend_connection_upgrade;" in conf
    assert "proxy_read_timeout 3600s;" in conf
    assert "map $http_upgrade $nexbackend_connection_upgrade" in files[UPSTREAM_FILE]


def test_forwarding_headers_are_overwritten_not_appended(tmp_path):
    conf = render(tmp_path)["nexbackend-api.example.com.conf"]
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in conf
    assert "$proxy_add_x_forwarded_for" not in conf
    assert "proxy_set_header X-Request-ID $request_id;" in conf


def test_internal_management_path_is_blocked(tmp_path):
    for name, conf in render(tmp_path).items():
        if name != UPSTREAM_FILE:
            assert "location ^~ /_nexbackend/ {\n        return 404;" in conf


def test_acme_challenge_location_and_http_proxy_before_certificate_exists(tmp_path):
    conf = render(tmp_path)["nexbackend-api.example.com.conf"]
    assert "location ^~ /.well-known/acme-challenge/" in conf
    assert "listen 443" not in conf
    assert "return 301" not in conf
    assert "location ^~ /api/" in conf  # still serves traffic over HTTP


def test_https_and_redirect_once_certificate_exists(tmp_path):
    conf = render(tmp_path, cert_ready={"api.example.com"})["nexbackend-api.example.com.conf"]
    assert "listen 443 ssl http2;" in conf
    assert f"ssl_certificate {tmp_path}/live/api.example.com/fullchain.pem;" in conf
    assert f"ssl_certificate_key {tmp_path}/live/api.example.com/privkey.pem;" in conf
    assert "return 301 https://$host$request_uri;" in conf
    assert "TLSv1.2 TLSv1.3" in conf
    assert "Strict-Transport-Security" not in conf


def test_redirect_and_hsts_are_configurable(tmp_path):
    conf = render(tmp_path, cert_ready={"api.example.com"}, ssl={"redirect_https": False, "hsts": True})["nexbackend-api.example.com.conf"]
    assert "return 301" not in conf
    assert conf.count("location ^~ /api/ {") == 2  # served on both 80 and 443
    assert "Strict-Transport-Security" in conf


def test_domain_without_ssl_stays_http_even_if_cert_listed(tmp_path):
    files = render(tmp_path, cert_ready={"api.example.com"}, domains=[{"name": "api.example.com", "ssl": False}, {"name": "ws.example.com"}])
    assert "listen 443" not in files["nexbackend-api.example.com.conf"]


def test_ipv6_listen_can_be_disabled(tmp_path):
    assert "[::]" not in render(tmp_path, nginx={"ipv6": False})["nexbackend-api.example.com.conf"]


def test_disabled_domain_gets_no_file(tmp_path):
    files = render(tmp_path, domains=[{"name": "api.example.com"}, {"name": "ws.example.com", "enabled": False}], websocket={"enabled": False})
    assert "nexbackend-ws.example.com.conf" not in files


def test_one_domain_can_serve_api_and_websocket(tmp_path):
    files = render(tmp_path, domains=[{"name": "app.example.com"}], api={"domain": "app.example.com"}, websocket={"domain": "app.example.com"})
    conf = files["nexbackend-app.example.com.conf"]
    assert "location ^~ /api/" in conf and "location ^~ /ws/" in conf


def test_exact_paths_use_exact_location(tmp_path):
    conf = render(tmp_path, api={"paths": ["/health", "/v1/*"]})["nexbackend-api.example.com.conf"]
    assert "location = /health {" in conf and "location ^~ /v1/ {" in conf


def test_gateway_mode_upstream(tmp_path):
    up = render(tmp_path, gateway={"port": 8123})[UPSTREAM_FILE]
    assert "upstream nexbackend_gateway" in up and "server 127.0.0.1:8123;" in up


def test_direct_mode_native_balancing(tmp_path):
    instances = [
        {"name": "a", "host": "127.0.0.1", "port": 5000, "weight": 3},
        {"name": "b", "host": "127.0.0.1", "port": 5001, "weight": 1},
        {"name": "c", "host": "127.0.0.1", "port": 5002, "enabled": False},
    ]
    up = render(tmp_path, nginx={"mode": "direct"}, servers={"strategy": "least_connections", "instances": instances}, load_balancer={"algorithm": "least_connections"})[UPSTREAM_FILE]
    assert "least_conn;" in up and "5002" not in up and "max_fails=3" in up
    up = render(tmp_path, nginx={"mode": "direct"}, servers={"strategy": "weighted_round_robin", "instances": instances}, load_balancer={"algorithm": "weighted_round_robin"})[UPSTREAM_FILE]
    assert "127.0.0.1:5000 weight=3" in up
    up = render(tmp_path, nginx={"mode": "direct"}, servers={"strategy": "ip_hash", "instances": instances}, load_balancer={"algorithm": "ip_hash"})[UPSTREAM_FILE]
    assert "ip_hash;" in up
    conf = render(tmp_path, nginx={"mode": "direct"})["nexbackend-api.example.com.conf"]
    assert "proxy_pass http://nexbackend_backends;" in conf


def test_direct_mode_strip_prefix_becomes_rewrite(tmp_path):
    conf = render(tmp_path, nginx={"mode": "direct"}, api={"strip_prefix": "/api"})["nexbackend-api.example.com.conf"]
    assert "rewrite ^/api/?(.*)$ /$1 break;" in conf


@pytest.mark.parametrize("bad", ["a; drop", "x{y}", "a b", "$(id)", "a\nb", "'quoted'"])
def test_unsafe_values_never_reach_the_template(bad):
    with pytest.raises(NginxError):
        _safe(bad)


# -- applying ----------------------------------------------------------------------------------
def applied(tmp_path, runner=None, **overrides):
    runner = runner or RecordingRunner(responses=dict(OK_TEST))
    cfg = make_config(tmp_path, **overrides)
    return cfg, runner, NginxManager(cfg, runner)


def test_apply_writes_validates_then_reloads(tmp_path):
    cfg, runner, nginx = applied(tmp_path)
    result = nginx.apply(nginx.render())
    assert sorted(result.changed) == sorted(["nexbackend-api.example.com.conf", "nexbackend-upstreams.conf", "nexbackend-ws.example.com.conf"])
    assert result.reloaded
    order = [c[:2] for c in runner.executed]
    assert order.index(("nginx", "-t")) < order.index(("systemctl", "reload"))
    assert (tmp_path / "conf.d" / UPSTREAM_FILE).is_file()


def test_apply_is_idempotent(tmp_path):
    cfg, runner, nginx = applied(tmp_path)
    nginx.apply(nginx.render())
    runner.executed.clear()
    result = nginx.apply(nginx.render())
    assert result.changed == [] and not result.reloaded
    assert runner.executed == []


def test_apply_refuses_to_overwrite_unmanaged_file(tmp_path):
    cfg, runner, nginx = applied(tmp_path)
    (tmp_path / "conf.d").mkdir()
    victim = tmp_path / "conf.d" / "nexbackend-api.example.com.conf"
    victim.write_text("server { listen 80; server_name mine; }\n")
    with pytest.raises(NginxError, match="not managed by NexBackend"):
        nginx.apply(nginx.render())
    assert victim.read_text().startswith("server { listen 80;")
    assert not (tmp_path / "conf.d" / UPSTREAM_FILE).exists()


def test_unmanaged_file_can_be_taken_over_with_backup_when_allowed(tmp_path):
    cfg, runner, nginx = applied(tmp_path, nginx={"preserve_existing_configs": False})
    (tmp_path / "conf.d").mkdir()
    victim = tmp_path / "conf.d" / "nexbackend-api.example.com.conf"
    victim.write_text("old unmanaged content")
    nginx.backups = BackupManager(cfg.backup_dir, 10)
    nginx.apply(nginx.render())
    assert MARKER in victim.read_text()
    records = nginx.backups.list()
    assert len(records) == 1
    stored = [e for e in records[0].entries if e.path == str(victim)][0]
    assert (records[0].directory / "files" / stored.stored_as).read_text() == "old unmanaged content"


def test_unrelated_nginx_files_are_never_touched(tmp_path):
    cfg, runner, nginx = applied(tmp_path)
    (tmp_path / "conf.d").mkdir()
    other = tmp_path / "conf.d" / "default.conf"
    other.write_text("server { listen 80 default_server; }\n")
    nginx.apply(nginx.render())
    nginx.apply(nginx.render())
    assert other.read_text() == "server { listen 80 default_server; }\n"


def test_failed_validation_rolls_everything_back(tmp_path):
    runner = RecordingRunner(responses={("nginx", "-t"): (1, "", "nginx: [emerg] unknown directive")})
    cfg, runner, nginx = applied(tmp_path, runner=runner)
    with pytest.raises(NginxError, match="nginx -t rejected"):
        nginx.apply(nginx.render())
    assert list((tmp_path / "conf.d").glob("*")) == []
    assert not runner.ran("systemctl", "reload")  # never reloaded a broken config


def test_rollback_restores_previous_managed_files(tmp_path):
    cfg, runner, nginx = applied(tmp_path)
    nginx.apply(nginx.render())
    path = tmp_path / "conf.d" / "nexbackend-api.example.com.conf"
    good = path.read_text()
    runner.responses = {("nginx", "-t"): (1, "", "broken")}
    with pytest.raises(NginxError):
        nginx.apply(nginx.render({"api.example.com"}))
    assert path.read_text() == good


def test_failed_reload_rolls_back(tmp_path):
    runner = RecordingRunner(responses={**OK_TEST, ("systemctl", "reload"): (1, "", "failed"), ("nginx", "-s"): (1, "", "failed")})
    cfg, runner, nginx = applied(tmp_path, runner=runner)
    with pytest.raises(NginxError, match="reload failed"):
        nginx.apply(nginx.render())
    assert list((tmp_path / "conf.d").glob("nexbackend-*")) == []


def test_removed_domains_remove_only_managed_files(tmp_path):
    cfg, runner, nginx = applied(tmp_path)
    nginx.apply(nginx.render())
    (tmp_path / "conf.d" / "nexbackend-hand-written.conf").write_text("# mine, no marker\n")
    shrunk = make_config(tmp_path, domains=[{"name": "api.example.com"}], websocket={"enabled": False})
    nginx2 = NginxManager(shrunk, runner)
    result = nginx2.apply(nginx2.render())
    assert result.removed == ["nexbackend-ws.example.com.conf"]
    assert not (tmp_path / "conf.d" / "nexbackend-ws.example.com.conf").exists()
    assert (tmp_path / "conf.d" / "nexbackend-hand-written.conf").exists()


def test_dry_run_writes_nothing_and_runs_nothing(tmp_path):
    runner = RecordingRunner(dry_run=True)
    cfg, runner, nginx = applied(tmp_path, runner=runner)
    result = nginx.apply(nginx.render())
    assert result.planned and result.changed
    assert not (tmp_path / "conf.d").exists()
    assert runner.executed == []


def test_auto_reload_can_be_disabled(tmp_path):
    cfg, runner, nginx = applied(tmp_path)
    result = nginx.apply(nginx.render(), reload=False)
    assert not result.reloaded and not runner.ran("systemctl", "reload")


def test_layout_check_requires_conf_d_include(tmp_path):
    cfg, runner, nginx = applied(tmp_path)
    (tmp_path / "nginx.conf").write_text("http { include /etc/nginx/sites-enabled/*; }\n")
    with pytest.raises(NginxError, match="does not include"):
        nginx.verify_layout()
    (tmp_path / "nginx.conf").write_text("http { include /etc/nginx/conf.d/*.conf; }\n")
    nginx.verify_layout()


def test_every_server_block_has_slow_client_protection(tmp_path):
    files = render(tmp_path, cert_ready={"api.example.com"})
    conf = files["nexbackend-api.example.com.conf"]
    assert conf.count("client_header_timeout 15s;") == 2  # http redirect block + https block
    assert conf.count("large_client_header_buffers 4 16k;") == 2
    assert "client_body_timeout 60s;" in files["nexbackend-ws.example.com.conf"]
