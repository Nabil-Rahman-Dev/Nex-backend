# Contributing to NexBackend

NexBackend was developed by Nabil Rahman. Contributions are welcome.

## Setup

```bash
git clone <your fork>
cd NexBackend
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

Tests need no root, no Nginx and no network access beyond localhost. System commands are mocked
(`tests/helpers.py::RecordingRunner`). **Never** write tests that issue real certificates or modify
the host's Nginx configuration.

## Guidelines

- Keep modules small and typed; no placeholder or TODO-only modules.
- Validate every external input; never build shell strings; use `CommandRunner`.
- Never log secrets; route messages through `redact()` where they may contain command output.
- Add tests with every behaviour change (including negative/security cases).
- Do not claim performance numbers without a reproducible benchmark.
- Update `README.md`, `docs/` and `CHANGELOG.md` when behaviour changes.
