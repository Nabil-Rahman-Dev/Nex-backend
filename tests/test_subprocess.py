import pytest

from nexbackend.core.exceptions import SystemCommandError
from nexbackend.utils.subprocess import CommandRunner


def test_rejects_string_commands_and_bad_arguments():
    runner = CommandRunner()
    for bad in ("echo hi", [], ["echo", 5], ["echo", "a\x00b"]):
        with pytest.raises(ValueError):
            runner.run(bad)


def test_shell_metacharacters_are_just_arguments():
    runner = CommandRunner()
    result = runner.run(["echo", "$(whoami); rm -rf / | cat"])
    assert result.stdout.strip() == "$(whoami); rm -rf / | cat"


def test_dry_run_skips_mutating_commands_but_runs_read_only_ones():
    runner = CommandRunner(dry_run=True)
    runner.run(["touch", "/nonexistent-dir/should-not-run"])
    assert runner.planned == [("touch", "/nonexistent-dir/should-not-run")]
    assert runner.history == []
    assert runner.run(["echo", "hi"], mutating=False).stdout.strip() == "hi"


def test_failed_command_raises_unless_check_is_false():
    runner = CommandRunner()
    with pytest.raises(SystemCommandError) as info:
        runner.run(["false"])
    assert info.value.returncode == 1
    assert runner.run(["false"], check=False).returncode == 1


def test_missing_command_is_reported_cleanly():
    with pytest.raises(SystemCommandError) as info:
        CommandRunner().run(["definitely-not-a-real-command-xyz"])
    assert info.value.returncode == 127


def test_timeout_is_enforced():
    with pytest.raises(SystemCommandError) as info:
        CommandRunner().run(["sleep", "5"], timeout=0.2)
    assert info.value.returncode == 124
