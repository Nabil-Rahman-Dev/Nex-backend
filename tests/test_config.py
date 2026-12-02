import os
from pathlib import Path

import pytest
import yaml

from nexbackend.core.config import load_config, parse_config, parse_size, to_nginx_size
from nexbackend.core.exceptions import ConfigError
from nexbackend.core.validator import semantic_issues, validate_file
from tests.helpers import base_dict, deep_merge, local_dict, make_config

ROOT = Path(__file__).resolve().parent.parent


def errors_of(**overrides):
    with pytest.raises(ConfigError) as info:
        parse_config(base_dict(**overrides))
    return "\n".join(info.value.issues)


def test_example_config_is_valid_and_documented():
    cfg = load_config(ROOT / "config.yml.example")
    assert cfg.project.developer == "Nabil Rahman"
    assert cfg.api.domains == ["api.example.com"]
    assert [i.name for i in cfg.servers.instances] == ["backend-1", "backend-2"]
    text = (ROOT / "config.yml.example").read_text()
    for section in ("gateway", "domains", "api", "websocket", "servers", "load_balancer", "nginx", "ssl", "security", "logging", "backup"):
        assert f"\n{section}:" in text


def test_packaged_example_matches_repository_example():
    assert (ROOT / "config.yml.example").read_text() == (ROOT / "nexbackend" / "data" / "config.yml.example").read_text()


def test_local_dev_example_is_valid():
    cfg = load_config(ROOT / "examples" / "local.yml")
    assert not cfg.nginx.enabled and not cfg.ssl.enabled


def test_minimal_local_config_needs_no_domains():
    cfg = parse_config(local_dict([5000]))
    assert cfg.domains == [] and cfg.api.domains == []


def test_unknown_keys_are_rejected_everywhere():
    assert "extra" in errors_of(gateway={"prot": 9000}).lower() or "prot" in errors_of(gateway={"prot": 9000})
    with pytest.raises(ConfigError):
        parse_config({**base_dict(), "surprise": True})


def test_servers_section_is_required():
    data = base_dict()
    del data["servers"]
    with pytest.raises(ConfigError):
        parse_config(data)


@pytest.mark.parametrize("port", [0, 65536, -1])
def test_invalid_ports(port):
    assert "gateway.port" in errors_of(gateway={"port": port})


def test_invalid_instance_fields():
    bad = {"servers": {"instances": [{"name": "bad name!", "host": "http://x", "port": 99999}]}}
    out = errors_of(**bad)
    assert "servers.instances[0]" in out


def test_invalid_domain_names():
    assert "invalid domain" in errors_of(domains=[{"name": "not a domain"}, {"name": "ws.example.com"}])


def test_domain_must_be_mapped_to_a_service():
    out = errors_of(domains=[{"name": "api.example.com"}, {"name": "ws.example.com"}, {"name": "orphan.example.com"}])
    assert "orphan.example.com" in out and "not mapped" in out


def test_service_domain_must_be_declared():
    assert "not listed" in errors_of(api={"domain": "other.example.com"})


def test_strategy_must_match_algorithm_while_balancer_enabled():
    assert "must match" in errors_of(servers={"strategy": "ip_hash"}, load_balancer={"algorithm": "round_robin"})
    cfg = make_config(servers={"strategy": "ip_hash"}, load_balancer={"enabled": False})
    assert cfg.effective_algorithm() == "round_robin"


def test_algorithm_aliases():
    cfg = make_config(servers={"strategy": "weighted"}, load_balancer={"algorithm": "weighted"})
    assert cfg.load_balancer.algorithm == "weighted_round_robin"


def test_duplicate_instances_rejected():
    inst = {"name": "a", "host": "127.0.0.1", "port": 5000}
    assert "duplicate" in errors_of(servers={"instances": [inst, {**inst, "name": "b"}]})


def test_gateway_loop_rejected():
    assert "loop" in errors_of(servers={"instances": [{"name": "self", "host": "127.0.0.1", "port": 8000}]})


def test_at_least_one_instance_enabled():
    cfg = base_dict()
    for i in cfg["servers"]["instances"]:
        i["enabled"] = False
    with pytest.raises(ConfigError):
        parse_config(cfg)


def test_trusting_every_proxy_is_rejected():
    assert "trust every address" in errors_of(security={"trusted_proxies": ["0.0.0.0/0"]})


def test_health_timeout_cannot_exceed_interval():
    assert "timeout" in errors_of(servers={"health_check": {"interval": 5, "timeout": 10}})


@pytest.mark.parametrize("pattern", ["api/*", "/api/**", "/a b/*", "/api/../x", "/api/*/x", "/api;rm/*", "/a//b"])
def test_bad_path_patterns(pattern):
    assert "path pattern" in errors_of(api={"paths": [pattern]})


def test_overlapping_api_and_websocket_paths():
    out = errors_of(api={"domain": "api.example.com"}, websocket={"domain": "api.example.com", "paths": ["/api/*"]}, domains=[{"name": "api.example.com"}])
    assert "overlap" in out


def test_ssl_requires_email_and_explicit_tos_acceptance():
    out = errors_of(ssl={"email": None, "agree_tos": False})
    assert "ssl.email" in out and "agree_tos" in out


def test_sizes():
    assert parse_size("100mb") == 100 * 1024**2
    assert parse_size("512k") == 512 * 1024
    assert parse_size("1g") == 1024**3
    assert to_nginx_size("100mb") == "100m"
    assert to_nginx_size("2048k") == "2m"
    for bad in ("abc", "0", "-5", "11g", "10 parsecs"):
        with pytest.raises(ValueError):
            parse_size(bad)


def test_yaml_cannot_execute_code(tmp_path):
    path = tmp_path / "evil.yml"
    path.write_text('x: !!python/object/apply:os.system ["touch /tmp/nexbackend-pwned"]\n')
    with pytest.raises(ConfigError):
        load_config(path)
    assert not os.path.exists("/tmp/nexbackend-pwned")


def test_loading_errors_are_friendly(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.yml")
    p = tmp_path / "list.yml"
    p.write_text("- a\n- b\n")
    with pytest.raises(ConfigError):
        load_config(p)
    p.write_text("a: [unclosed")
    with pytest.raises(ConfigError):
        load_config(p)


def test_relative_paths_resolve_against_config_directory(tmp_path):
    p = tmp_path / "config.yml"
    p.write_text(yaml.safe_dump(base_dict()))
    cfg = load_config(p)
    assert cfg.log_dir == tmp_path / "logs"
    assert cfg.resolve_path("/abs/dir") == Path("/abs/dir")


def test_placeholder_domains_and_email_block_certificate_issuance():
    cfg = make_config()
    issues = semantic_issues(cfg)
    assert any(i.level == "error" and i.code == "placeholder" for i in issues)
    relaxed = make_config(ssl={"auto_issue": False})
    assert not any(i.level == "error" for i in semantic_issues(relaxed))


def test_missing_secret_environment_variables_are_reported():
    cfg = make_config(security={"api_key": {"enabled": True, "keys_env": "NEXBACKEND_TEST_MISSING_KEYS"}})
    os.environ.pop("NEXBACKEND_TEST_MISSING_KEYS", None)
    assert any(i.code == "env" for i in semantic_issues(cfg))
    assert not any(i.code == "env" for i in semantic_issues(cfg, check_env=False))


def test_validate_file_never_raises_for_user_mistakes(tmp_path):
    p = tmp_path / "bad.yml"
    p.write_text(yaml.safe_dump(deep_merge(base_dict(), {"gateway": {"port": 0}})))
    cfg, issues = validate_file(p)
    assert cfg is None and issues and all(i.level == "error" for i in issues)


def test_verification_defaults_and_validation():
    cfg = make_config()
    assert cfg.verification.enabled and cfg.verification.record_prefix == "_nexbackend-challenge"
    assert "record_prefix" in errors_of(verification={"record_prefix": "bad prefix!"})
    assert "verification.resolvers" in errors_of(verification={"resolvers": ["not-an-ip"]})
    assert make_config(verification={"resolvers": ["1.1.1.1", "2606:4700:4700::1111"]}).verification.resolvers


def test_host_enforcement_follows_nginx_unless_set_explicitly():
    from nexbackend.gateway.router import Router

    assert make_config().host_enforced and Router.from_config(make_config()).enforce_host
    local = parse_config(local_dict([5000]))
    assert not local.host_enforced and not Router.from_config(local).enforce_host
    assert not make_config(gateway={"enforce_host": False}).host_enforced
    assert parse_config(local_dict([5000], gateway={"enforce_host": True})).host_enforced


def test_new_abuse_limits_have_sane_bounds():
    cfg = make_config()
    assert cfg.security.max_ws_connections_per_ip == 50 and cfg.security.auth_max_failures == 10
    assert cfg.gateway.max_concurrent_requests == 1000
    assert "max_ws_connections_per_ip" in errors_of(security={"max_ws_connections_per_ip": 0})
    assert "auth_max_failures" in errors_of(security={"auth_max_failures": 0})
    assert "max_concurrent_requests" in errors_of(gateway={"max_concurrent_requests": 1})


def test_disabled_verification_is_flagged_as_a_warning():
    issues = semantic_issues(make_config(verification={"enabled": False}), check_env=False)
    assert any("verification.enabled is false" in i.message for i in issues)
