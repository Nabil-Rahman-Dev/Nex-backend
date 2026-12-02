import os

import pytest

from nexbackend.backup.manager import BackupManager
from nexbackend.backup.recovery import FileTransaction, RecoveryManager
from nexbackend.core.exceptions import BackupError


def test_backup_and_restore_roundtrip(tmp_path):
    existing = tmp_path / "site.conf"
    existing.write_text("original")
    os.chmod(existing, 0o640)
    missing = tmp_path / "new.conf"
    manager = BackupManager(tmp_path / "bk")
    record = manager.create("before-change", [existing, missing])

    existing.write_text("changed")
    missing.write_text("created later")
    actions = RecoveryManager(manager).restore(record)

    assert existing.read_text() == "original"
    assert oct(existing.stat().st_mode & 0o777) == "0o640"
    assert not missing.exists()
    assert len(actions) == 2


def test_restore_dry_run_changes_nothing(tmp_path):
    f = tmp_path / "a.conf"
    f.write_text("one")
    manager = BackupManager(tmp_path / "bk")
    record = manager.create("x", [f])
    f.write_text("two")
    RecoveryManager(manager).restore(record, dry_run=True)
    assert f.read_text() == "two"


def test_corrupt_backup_is_detected_before_anything_is_restored(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_text("A"), b.write_text("B")
    manager = BackupManager(tmp_path / "bk")
    record = manager.create("x", [a, b])
    (record.directory / "files" / record.entries[1].stored_as).write_text("tampered")
    a.write_text("A-modified")
    with pytest.raises(BackupError):
        RecoveryManager(manager).restore(record)
    assert a.read_text() == "A-modified"


def test_keep_last_prunes_oldest(tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    manager = BackupManager(tmp_path / "bk", keep_last=3)
    ids = [manager.create(f"run{i}", [f]).id for i in range(6)]
    remaining = [r.id for r in manager.list()]
    assert remaining == ids[-1:-4:-1]


def test_latest_and_lookup(tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    manager = BackupManager(tmp_path / "bk")
    first = manager.create("first", [f])
    second = manager.create("second", [f])
    assert manager.get().id == second.id
    assert manager.get(first.id).label == "first"
    with pytest.raises(BackupError):
        manager.get("20000101T000000000000Z-nope")


def test_private_keys_are_never_backed_up(tmp_path):
    key = tmp_path / "privkey.pem"
    key.write_text("-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----")
    manager = BackupManager(tmp_path / "bk")
    with pytest.raises(BackupError):
        manager.create("keys", [key])
    assert manager.list() == []


def test_backup_files_are_private(tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    record = BackupManager(tmp_path / "bk").create("x", [f])
    assert oct(record.directory.stat().st_mode & 0o777) == "0o700"
    assert oct((record.directory / "manifest.json").stat().st_mode & 0o777) == "0o600"


def test_transaction_rolls_back_on_error(tmp_path):
    existing = tmp_path / "keep.conf"
    existing.write_text("good")
    created = tmp_path / "created.conf"
    with pytest.raises(RuntimeError):
        with FileTransaction([existing, created], "tx"):
            existing.write_text("broken")
            created.write_text("new")
            raise RuntimeError("validation failed")
    assert existing.read_text() == "good"
    assert not created.exists()


def test_transaction_commits_when_block_succeeds_and_cleans_up(tmp_path):
    f = tmp_path / "f"
    f.write_text("old")
    with FileTransaction([f], "tx") as tx:
        f.write_text("new")
        tmp_snapshot = tx.record.directory.parent
    assert f.read_text() == "new"
    assert not tmp_snapshot.exists()


def test_transaction_with_persistent_backups_keeps_restore_point(tmp_path):
    f = tmp_path / "f"
    f.write_text("old")
    manager = BackupManager(tmp_path / "bk")
    with FileTransaction([f], "nginx", manager):
        f.write_text("new")
    assert len(manager.list()) == 1
