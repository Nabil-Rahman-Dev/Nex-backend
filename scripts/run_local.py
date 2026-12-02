#!/usr/bin/env python3
"""Start two mock backends and the gateway locally (no root needed).

    python scripts/run_local.py [path/to/config.yml]

Developed by Nabil Rahman.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
config = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "examples" / "local.yml"
procs: list[subprocess.Popen] = []


def stop(*_: object) -> None:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
    sys.exit(0)


signal.signal(signal.SIGINT, stop)
signal.signal(signal.SIGTERM, stop)

for name, port in (("backend-1", 5000), ("backend-2", 5001)):
    procs.append(subprocess.Popen([sys.executable, "-m", "nexbackend.devtools.mock_backend", "--name", name, "--port", str(port)], cwd=ROOT))
time.sleep(1.0)
procs.append(subprocess.Popen([sys.executable, "-m", "nexbackend", "start", "--config", str(config), "--no-banner"], cwd=ROOT, env=os.environ.copy()))
print("Gateway: http://127.0.0.1:8000  (try: curl http://127.0.0.1:8000/api/hello)  Ctrl+C to stop")
procs[-1].wait()
stop()
