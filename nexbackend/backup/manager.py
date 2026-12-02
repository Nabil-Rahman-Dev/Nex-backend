"""File backups with a manifest, so changes can be rolled back exactly.

Only configuration files are backed up. Private key material is refused.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from nexbackend.core.exceptions import BackupError
from nexbackend.core.store import MetadataStore

_ID_RE = re.compile(r"^\d{8}T\d{12}Z-[a-z0-9-]{1,40}$")


@dataclass
class BackupEntry:
    path: str
    existed: bool
    sha256: str | None = None
    mode: int | None = None
    stored_as: str | None = None


@dataclass
class BackupRecord:
    id: str
    label: str
    created_at: str
    directory: Path
    entries: list[BackupEntry] = field(default_factory=list)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def _slug(label: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:40] or "backup"


def _is_private_key(path: Path) -> bool:
    name = path.name.lower()
    return "privkey" in name or name.endswith((".key", "_rsa", "_ed25519", "private.pem"))


class BackupManager:
    def __init__(self, directory: Path, keep_last: int = 10, store: MetadataStore | None = None) -> None:
        self.directory = Path(directory)
        self.keep_last = keep_last
        self.store = store

    def create(self, label: str, files: Iterable[Path]) -> BackupRecord:
        now = datetime.now(timezone.utc)
        backup_id = f"{now:%Y%m%dT%H%M%S%f}Z-{_slug(label)}"
        target = self.directory / backup_id
        try:
            target.mkdir(parents=True, exist_ok=False, mode=0o700)
            (target / "files").mkdir(mode=0o700)
        except OSError as exc:
            raise BackupError(f"cannot create backup directory {target}: {exc}") from exc

        record = BackupRecord(backup_id, label, now.isoformat(timespec="seconds"), target)
        seen: set[str] = set()
        for index, raw in enumerate(files):
            path = Path(os.path.abspath(raw))
            if str(path) in seen:
                continue
            seen.add(str(path))
            if _is_private_key(path):
                shutil.rmtree(target, ignore_errors=True)
                raise BackupError(f"refusing to back up private key material: {path.name}")
            if path.is_file():
                stored = f"{index:03d}-{path.name}"
                shutil.copy2(path, target / "files" / stored)
                os.chmod(target / "files" / stored, 0o600)
                record.entries.append(BackupEntry(str(path), True, sha256_file(path), stat.S_IMODE(path.stat().st_mode), stored))
            else:
                record.entries.append(BackupEntry(str(path), False))
        manifest = {"id": record.id, "label": label, "created_at": record.created_at, "entries": [asdict(e) for e in record.entries]}
        (target / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        os.chmod(target / "manifest.json", 0o600)
        if self.store:
            self.store.record_backup(backup_id, label, target, len(record.entries))
        self.prune()
        return record

    def _load(self, path: Path) -> BackupRecord | None:
        try:
            data = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
            return BackupRecord(
                data["id"], data["label"], data["created_at"], path, [BackupEntry(**e) for e in data["entries"]]
            )
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def list(self) -> list[BackupRecord]:
        if not self.directory.is_dir():
            return []
        records = []
        for child in sorted(self.directory.iterdir(), reverse=True):
            if child.is_dir() and _ID_RE.match(child.name):
                record = self._load(child)
                if record:
                    records.append(record)
        return records

    def get(self, backup_id: str | None = None) -> BackupRecord:
        records = self.list()
        if not records:
            raise BackupError("no backups found")
        if backup_id is None:
            return records[0]
        for record in records:
            if record.id == backup_id:
                return record
        raise BackupError(f"backup not found: {backup_id}")

    def prune(self) -> list[str]:
        removed: list[str] = []
        for record in self.list()[self.keep_last:]:
            shutil.rmtree(record.directory, ignore_errors=True)
            if self.store:
                self.store.forget_backup(record.id)
            removed.append(record.id)
        return removed
