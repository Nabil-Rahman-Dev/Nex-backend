"""APT package installation (Ubuntu)."""

from __future__ import annotations

import re

from nexbackend.core.exceptions import PackageError
from nexbackend.utils.subprocess import CommandRunner

_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.\-]{1,63}$")


class PackageManager:
    def __init__(self, runner: CommandRunner) -> None:
        self.runner = runner
        self._updated = False

    def is_installed(self, package: str) -> bool:
        self._check(package)
        result = self.runner.run(["dpkg-query", "-W", "-f=${Status}", package], check=False, mutating=False)
        return result.ok and "install ok installed" in result.stdout

    @staticmethod
    def _check(package: str) -> None:
        if not _PKG_RE.match(package):
            raise PackageError(f"invalid package name: {package!r}")

    def install(self, packages: list[str]) -> list[str]:
        """Install the missing packages. Returns the ones that were (or would be) installed."""
        for p in packages:
            self._check(p)
        missing = [p for p in packages if not self.is_installed(p)]
        if not missing:
            return []
        env = {"DEBIAN_FRONTEND": "noninteractive"}
        if not self._updated:
            self.runner.run(["apt-get", "update"], env=env, timeout=600)
            self._updated = True
        self.runner.run(["apt-get", "install", "-y", "--no-install-recommends", *missing], env=env, timeout=900)
        return missing
