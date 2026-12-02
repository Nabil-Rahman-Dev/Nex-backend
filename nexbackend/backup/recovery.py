"""Restore and transactional rollback."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from types import TracebackType

from nexbackend.backup.manager import BackupManager, BackupRecord, sha256_file
from nexbackend.core.exceptions import BackupError


class RecoveryManager:
    def __init__(self, backups: BackupManager) -> None:
        self.backups = backups

    def restore(self, record: BackupRecord, *, dry_run: bool = False) -> list[str]:
        """Put every file in the record back exactly as it was. Returns the actions taken."""
        # verify everything first so a corrupt backup never half-restores
        for entry in record.entries:
            if entry.existed:
                stored = record.directory / "files" / (entry.stored_as or "")
                if not stored.is_file() or sha256_file(stored) != entry.sha256:
                    raise BackupError(f"backup {record.id} is corrupt: {entry.path}")
        actions: list[str] = []
        for entry in record.entries:
            dest = Path(entry.path)
            if entry.existed:
                actions.append(f"restore {dest}")
                if dry_run:
                    continue
                stored = record.directory / "files" / (entry.stored_as or "")
                dest.parent.mkdir(parents=True, exist_ok=True)
                tmp = dest.with_name(f".{dest.name}.nexbackend-restore")
                shutil.copyfile(stored, tmp)
                os.chmod(tmp, entry.mode if entry.mode is not None else 0o644)
                os.replace(tmp, dest)
            elif dest.exists():
                actions.append(f"remove {dest} (did not exist before)")
                if not dry_run:
                    dest.unlink()
        return actions


class FileTransaction:
    """Snapshot files, and restore them if the ``with`` block raises.

    A persistent backup is kept when ``backups`` is given; otherwise a temporary
    snapshot is used purely for rollback and deleted afterwards.
    """

    def __init__(self, files: list[Path], label: str, backups: BackupManager | None = None) -> None:
        self.files = [Path(f) for f in files]
        self.label = label
        self._persistent = backups
        self._tmpdir: str | None = None
        self.record: BackupRecord | None = None
        self.rolled_back = False

    def __enter__(self) -> FileTransaction:
        if self._persistent is not None:
            manager = self._persistent
        else:
            self._tmpdir = tempfile.mkdtemp(prefix="nexbackend-tx-")
            manager = BackupManager(Path(self._tmpdir), keep_last=5)
        self.record = manager.create(self.label, self.files)
        return self

    def rollback(self) -> None:
        if self.record is not None and not self.rolled_back:
            RecoveryManager(BackupManager(self.record.directory.parent)).restore(self.record)
            self.rolled_back = True

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> bool:
        try:
            if exc_type is not None:
                self.rollback()
        finally:
            if self._tmpdir:
                shutil.rmtree(self._tmpdir, ignore_errors=True)
        return False
