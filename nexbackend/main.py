"""Console-script entry point."""

from __future__ import annotations

import sys


def main() -> None:
    from nexbackend.cli import run

    sys.exit(run())
