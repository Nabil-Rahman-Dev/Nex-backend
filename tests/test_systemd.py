import pytest

from nexbackend.core.exceptions import SetupError
from nexbackend.managers.systemd import SystemdManager
from tests.helpers import RecordingRunner, make_config


def test_unit_is_hardened_and_runs_unprivileged(tmp_path):
    cfg = make_config(tmp_path)
    (tmp_path / "config.yml").write_text("x: 1\n")
    unit = SystemdManager(cfg, RecordingRunner(), tmp_path / "config.yml", python="/opt/nexbackend/bin/python").render_unit()
    assert "User=nexbackend" in unit and "NoNewPrivileges=true" in unit
    assert f"ExecStart=/opt/nexbackend/bin/python -m nexbackend start --config {tmp_path}/config.yml" in unit
    assert "Restart=on-failure" in unit and "Nabil Rahman" in unit


def test_paths_with_unsafe_characters_are_refused(tmp_path):
    cfg = make_config(tmp_path)
    bad = tmp_path / "my config; rm -rf"
    bad.write_text("x: 1\n")
    with pytest.raises(SetupError):
        SystemdManager(cfg, RecordingRunner(), bad).render_unit()


def test_install_unit_is_idempotent(tmp_path):
    cfg = make_config(tmp_path)
    (tmp_path / "config.yml").write_text("x: 1\n")
    runner = RecordingRunner()
    mgr = SystemdManager(cfg, runner, tmp_path / "config.yml", unit_dir=tmp_path / "units")
    (tmp_path / "units").mkdir()
    assert mgr.install_unit() is True
    assert mgr.install_unit() is False
    assert [c for c in runner.executed if c[:2] == ("systemctl", "daemon-reload")] == [("systemctl", "daemon-reload")]


def test_control_requires_installed_unit(tmp_path):
    cfg = make_config(tmp_path)
    mgr = SystemdManager(cfg, RecordingRunner(), tmp_path / "config.yml", unit_dir=tmp_path / "units")
    with pytest.raises(SetupError, match="not installed"):
        mgr.restart()


def test_unit_drops_every_capability_and_restricts_the_sandbox(tmp_path):
    cfg = make_config(tmp_path)
    (tmp_path / "config.yml").write_text("x: 1\n")
    unit = SystemdManager(cfg, RecordingRunner(), tmp_path / "config.yml").render_unit()
    for line in ("CapabilityBoundingSet=\n", "AmbientCapabilities=\n", "PrivateDevices=true", "ProtectHome=read-only",
                 "RestrictNamespaces=true", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "LockPersonality=true"):
        assert line in unit
