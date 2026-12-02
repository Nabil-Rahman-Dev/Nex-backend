"""Structured logging with automatic secret redaction."""

from __future__ import annotations

import json
import logging
import logging.handlers
import sys
from datetime import datetime, timezone
from pathlib import Path

from nexbackend.security.secrets import redact, redact_mapping

_STANDARD_ATTRS = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime"}

ACCESS_LOGGER = "nexbackend.access"


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = redact(record.getMessage())
            record.args = ()
        except Exception:  # pragma: no cover - never break logging
            pass
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": redact(record.getMessage()),
        }
        for key, value in record.__dict__.items():
            if key not in _STANDARD_ATTRS and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exc"] = redact(self.formatException(record.exc_info))
        return json.dumps(redact_mapping(payload), default=str, ensure_ascii=False)


def _rotating(path: Path, level: int) -> logging.Handler:
    handler = logging.handlers.RotatingFileHandler(path, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8")
    handler.setLevel(level)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RedactingFilter())
    return handler


def setup_logging(
    *,
    level: str = "INFO",
    directory: Path | None = None,
    enabled: bool = True,
    access_log: bool = True,
    error_log: bool = True,
    console: bool = True,
    json_console: bool = False,
) -> None:
    """Configure the ``nexbackend`` logger tree. Safe to call repeatedly."""
    root = logging.getLogger("nexbackend")
    for handler in list(root.handlers):
        root.removeHandler(handler)
        handler.close()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    root.propagate = False

    if console:
        stream = logging.StreamHandler(sys.stderr)
        stream.setFormatter(JsonFormatter() if json_console else logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        stream.addFilter(RedactingFilter())
        root.addHandler(stream)

    access = logging.getLogger(ACCESS_LOGGER)
    for handler in list(access.handlers):
        access.removeHandler(handler)
        handler.close()
    access.propagate = False
    access.setLevel(logging.INFO)

    if enabled and directory is not None:
        directory.mkdir(parents=True, exist_ok=True)
        if error_log:
            root.addHandler(_rotating(directory / "error.log", logging.WARNING))
        if access_log:
            access.addHandler(_rotating(directory / "access.log", logging.INFO))
    if not access.handlers:
        access.addHandler(logging.NullHandler())
