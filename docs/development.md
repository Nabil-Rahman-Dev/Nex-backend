# Development

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest                      # unit + integration tests, no root, no external network
python scripts/run_local.py # mock backends + gateway
```

Integration tests (`tests/test_gateway.py`) start real uvicorn servers on ephemeral localhost ports
(mock backends from `nexbackend/devtools/mock_backend.py` plus the gateway). System-level tests use
`RecordingRunner` (`tests/helpers.py`), which never executes anything.

Rules: no placeholder modules; validate all input; never shell out with strings; never log secrets;
tests for every behaviour change; no unmeasured performance claims.
