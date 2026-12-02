"""Tiny SQLite store for local metadata (setup runs, backup index)."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS setup_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    dry_run INTEGER NOT NULL,
    status TEXT NOT NULL,
    report TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS backups (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    label TEXT NOT NULL,
    path TEXT NOT NULL,
    file_count INTEGER NOT NULL
);
"""


class MetadataStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with closing(self._connect()) as conn:
            conn.executescript(_SCHEMA)
            conn.commit()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=10)

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def add_setup_run(self, *, dry_run: bool, status: str, report: dict[str, Any]) -> int:
        with closing(self._connect()) as conn:
            cur = conn.execute(
                "INSERT INTO setup_runs (created_at, dry_run, status, report) VALUES (?, ?, ?, ?)",
                (self._now(), int(dry_run), status, json.dumps(report)),
            )
            conn.commit()
            return int(cur.lastrowid or 0)

    def last_setup_run(self) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT id, created_at, dry_run, status, report FROM setup_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
        if not row:
            return None
        return {"id": row[0], "created_at": row[1], "dry_run": bool(row[2]), "status": row[3], "report": json.loads(row[4])}

    def record_backup(self, backup_id: str, label: str, path: Path, file_count: int) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO backups (id, created_at, label, path, file_count) VALUES (?, ?, ?, ?, ?)",
                (backup_id, self._now(), label, str(path), file_count),
            )
            conn.commit()

    def forget_backup(self, backup_id: str) -> None:
        with closing(self._connect()) as conn:
            conn.execute("DELETE FROM backups WHERE id = ?", (backup_id,))
            conn.commit()
