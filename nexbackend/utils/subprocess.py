"""Safe subprocess execution.

* Commands are argument *lists*; ``shell=True`` is never used.
* Nothing from config.yml is ever executed as a command.
* ``dry_run`` turns every mutating command into a logged no-op.
"""

from __future__ import annotations

import logging
import os
import shlex
import shutil
import subprocess as _sp
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from nexbackend.core.exceptions import SystemCommandError
from nexbackend.security.secrets import redact

log = logging.getLogger("nexbackend.subprocess")


@dataclass(frozen=True)
class CommandResult:
    args: tuple[str, ...]
    returncode: int
    stdout: str = ""
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0


@dataclass
class CommandRunner:
    dry_run: bool = False
    default_timeout: float = 300.0
    history: list[tuple[str, ...]] = field(default_factory=list)
    planned: list[tuple[str, ...]] = field(default_factory=list)

    def which(self, name: str) -> str | None:
        return shutil.which(name)

    @staticmethod
    def validate(args: Sequence[str]) -> tuple[str, ...]:
        if isinstance(args, str) or not args:
            raise ValueError("command must be a non-empty list of arguments (strings are rejected)")
        for arg in args:
            if not isinstance(arg, str):
                raise ValueError(f"command argument must be str, got {type(arg).__name__}")
            if "\x00" in arg:
                raise ValueError("command argument contains a NUL byte")
        return tuple(args)

    def run(
        self,
        args: Sequence[str],
        *,
        check: bool = True,
        timeout: float | None = None,
        env: Mapping[str, str] | None = None,
        mutating: bool = True,
        input_text: str | None = None,
    ) -> CommandResult:
        argv = self.validate(args)
        printable = redact(" ".join(shlex.quote(a) for a in argv))
        if self.dry_run and mutating:
            log.info("[dry-run] would run: %s", printable)
            self.planned.append(argv)
            return CommandResult(argv, 0, "", "")
        log.debug("running: %s", printable)
        result = self._execute(argv, timeout or self.default_timeout, env, input_text)
        self.history.append(argv)
        if check and result.returncode != 0:
            raise SystemCommandError(argv, result.returncode, result.stderr)
        return result

    def _execute(
        self,
        argv: tuple[str, ...],
        timeout: float,
        env: Mapping[str, str] | None,
        input_text: str | None,
    ) -> CommandResult:
        full_env = {**os.environ, "LC_ALL": "C", **(env or {})}
        try:
            proc = _sp.run(  # noqa: S603 - argv list, shell=False
                list(argv),
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False,
                env=full_env,
                input=input_text,
            )
        except FileNotFoundError as exc:
            raise SystemCommandError(argv, 127, f"command not found: {argv[0]}") from exc
        except _sp.TimeoutExpired as exc:
            raise SystemCommandError(argv, 124, f"timed out after {timeout:.0f}s") from exc
        return CommandResult(argv, proc.returncode, proc.stdout or "", proc.stderr or "")
