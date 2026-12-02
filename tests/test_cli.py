import os

import pytest
import yaml

from nexbackend import __version__
from nexbackend.cli import build_parser, run
from nexbackend.core.config import load_config
from tests.helpers import base_dict


def test_version_and_about_carry_developer_branding(capsys):
    assert run(["--version"]) == 0
    out = capsys.readouterr().out
    assert __version__ in out and "Developed by Nabil Rahman" in out and "Project: NexBackend" in out
    assert run(["about"]) == 0
    assert "Nabil Rahman" in capsys.readouterr().out
    assert run(["version"]) == 0


def test_init_creates_a_valid_documented_config_and_refuses_to_overwrite(tmp_path, capsys):
    target = tmp_path / "config.yml"
    assert run(["init", "--config", str(target), "--no-banner"]) == 0
    assert oct(target.stat().st_mode & 0o777) == "0o640"
    assert load_config(target).project.developer == "Nabil Rahman"
    assert "# NexBackend configuration" in target.read_text()
    target.write_text("keep me")
    assert run(["init", "-c", str(target)]) == 1
    assert target.read_text() == "keep me"
    assert run(["init", "-c", str(target), "--force"]) == 0


def test_check_fails_with_exit_code_on_bad_config(tmp_path, capsys):
    bad = tmp_path / "config.yml"
    bad.write_text(yaml.safe_dump({"gateway": {"port": 0}}))
    assert run(["check", "-c", str(bad), "--no-banner"]) == 1
    assert "FAIL" in capsys.readouterr().out


def test_missing_config_gives_friendly_error(tmp_path, capsys):
    assert run(["status", "-c", str(tmp_path / "nope.yml")]) == 1
    assert "nexbackend init" in capsys.readouterr().err


def test_backends_command_lists_configured_instances_when_gateway_is_down(tmp_path, capsys):
    path = tmp_path / "config.yml"
    path.write_text(yaml.safe_dump(base_dict(project={"state_directory": str(tmp_path / "state")})))
    assert run(["backends", "-c", str(path)]) == 0
    out = capsys.readouterr().out
    assert "backend-1" in out and "backend-2" in out and "gateway not reachable" in out


def test_domains_command(tmp_path, capsys):
    path = tmp_path / "config.yml"
    path.write_text(yaml.safe_dump(base_dict(project={"state_directory": str(tmp_path / "state")})))
    assert run(["domains", "-c", str(path)]) == 0
    assert "api.example.com" in capsys.readouterr().out


def test_backup_restore_roundtrip_through_cli(tmp_path, capsys):
    path = tmp_path / "config.yml"
    backups = tmp_path / "bk"
    path.write_text(yaml.safe_dump(base_dict(project={"state_directory": str(tmp_path / "state")}, backup={"directory": str(backups)})))
    assert run(["backup", "-c", str(path), "--label", "before-edit"]) == 0
    original = path.read_text()
    path.write_text("broken: true\n")
    assert run(["restore", "--yes", "-c", str(path)]) == 1  # broken config: needs --backup-dir
    assert run(["restore", "--yes", "-c", str(path), "--backup-dir", str(backups)]) == 0
    assert path.read_text() == original
    assert run(["backup", "-c", str(path), "--list"]) == 0
    assert "before-edit" in capsys.readouterr().out


def test_restore_without_confirmation_changes_nothing(tmp_path, capsys):
    path = tmp_path / "config.yml"
    path.write_text(yaml.safe_dump(base_dict(project={"state_directory": str(tmp_path / "state")}, backup={"directory": str(tmp_path / "bk")})))
    assert run(["backup", "-c", str(path)]) == 0
    marker = path.read_text() + "\n# edited\n"
    path.write_text(marker)
    assert run(["restore", "-c", str(path)]) == 1  # non-interactive and no --yes
    assert path.read_text() == marker


@pytest.mark.parametrize("command", ["init", "check", "setup", "start", "stop", "restart", "reload", "status", "logs", "domains", "backends", "backup", "restore", "version", "about"])
def test_every_command_has_help(command, capsys):
    with pytest.raises(SystemExit) as info:
        build_parser().parse_args([command, "--help"])
    assert info.value.code == 0
    assert "usage" in capsys.readouterr().out.lower()


def test_ssl_subcommands_have_help(capsys):
    for args in (["ssl", "--help"], ["ssl", "status", "--help"], ["ssl", "renew", "--help"]):
        with pytest.raises(SystemExit):
            build_parser().parse_args(args)


def test_setup_dry_run_flag_parses():
    ns = build_parser().parse_args(["setup", "--dry-run", "--yes", "-c", "x.yml"])
    assert ns.dry_run and ns.yes and ns.config == "x.yml"


def test_environment_variable_selects_config(tmp_path, capsys):
    path = tmp_path / "from-env.yml"
    path.write_text(yaml.safe_dump(base_dict(project={"state_directory": str(tmp_path / "state")})))
    os.environ["NEXBACKEND_CONFIG"] = str(path)
    try:
        assert run(["backends"]) == 0
    finally:
        del os.environ["NEXBACKEND_CONFIG"]
