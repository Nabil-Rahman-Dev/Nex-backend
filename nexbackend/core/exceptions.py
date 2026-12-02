"""Exception hierarchy for NexBackend."""

from __future__ import annotations

from collections.abc import Iterable, Sequence


class NexBackendError(Exception):
    """Base class for all expected NexBackend errors."""

    hint: str | None = None


class ConfigError(NexBackendError):
    """The configuration file is missing or invalid."""

    def __init__(self, message: str, issues: Iterable[str] | None = None) -> None:
        super().__init__(message)
        self.issues = list(issues or [])


class UnsupportedSystemError(NexBackendError):
    """The operating system is not supported for server management."""


class PermissionDeniedError(NexBackendError):
    """An operation needs privileges the current user does not have."""


class SystemCommandError(NexBackendError):
    """An external command failed."""

    def __init__(self, args: Sequence[str], returncode: int, stderr: str = "") -> None:
        from nexbackend.security.secrets import redact

        cmd = redact(" ".join(args))
        detail = redact(stderr.strip())[:500]
        super().__init__(f"command failed (exit {returncode}): {cmd}" + (f" -- {detail}" if detail else ""))
        self.args_list = list(args)
        self.returncode = returncode
        self.stderr = redact(stderr)


class PackageError(NexBackendError):
    """Package installation problem."""


class NginxError(NexBackendError):
    """Nginx configuration, validation or reload problem."""


class CertbotError(NexBackendError):
    """Certbot / Let's Encrypt problem."""


class BackupError(NexBackendError):
    """Backup or restore problem."""


class SetupError(NexBackendError):
    """The setup engine could not complete."""
