import io
import json
import logging
import os

import pytest

from nexbackend.core.exceptions import ConfigError, SystemCommandError
from nexbackend.security.secrets import REDACTED, get_env_secret, get_env_secret_list, redact, redact_mapping
from nexbackend.utils.logger import JsonFormatter, RedactingFilter


@pytest.mark.parametrize(
    "text,secret",
    [
        ("login password=hunter2 ok", "hunter2"),
        ("api_key: abcdef123456", "abcdef123456"),
        ("Authorization: Bearer eyJhbGciOi.payload.sig", "eyJhbGciOi"),
        ("token=\"quoted secret value\"", "quoted secret value"),
        ("redis://user:s3cr3t@host:6379/0", "s3cr3t"),
        ("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----", "MIIEvQIBADANBg"),
        ("--password=abc123", "abc123"),
    ],
)
def test_redact_removes_secrets(text, secret):
    cleaned = redact(text)
    assert secret not in cleaned
    assert REDACTED in cleaned


def test_redact_leaves_ordinary_text_alone():
    assert redact("backend-1 is unhealthy at 127.0.0.1:5000") == "backend-1 is unhealthy at 127.0.0.1:5000"


def test_redact_mapping_masks_sensitive_keys_recursively():
    data = {"user": "bob", "password": "x", "nested": {"api_key": "y", "ok": 1}, "items": [{"token": "z"}]}
    cleaned = redact_mapping(data)
    assert cleaned["password"] == REDACTED
    assert cleaned["nested"]["api_key"] == REDACTED
    assert cleaned["items"][0]["token"] == REDACTED
    assert cleaned["user"] == "bob" and cleaned["nested"]["ok"] == 1


def test_env_secrets():
    os.environ["NEXBACKEND_TEST_SECRET"] = "a, b ,c"
    try:
        assert get_env_secret("NEXBACKEND_TEST_SECRET") == "a, b ,c"
        assert get_env_secret_list("NEXBACKEND_TEST_SECRET") == ["a", "b", "c"]
    finally:
        del os.environ["NEXBACKEND_TEST_SECRET"]
    with pytest.raises(ConfigError):
        get_env_secret("NEXBACKEND_TEST_SECRET")
    assert get_env_secret("NEXBACKEND_TEST_SECRET", required=False) is None
    with pytest.raises(ConfigError):
        get_env_secret("bad name; rm -rf /")


def test_json_logs_never_contain_secrets():
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RedactingFilter())
    logger = logging.getLogger("nexbackend.test-secrets")
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.INFO)
    logger.info("connecting with password=%s", "hunter2", extra={"api_key": "abc123", "path": "/ok"})
    line = stream.getvalue()
    assert "hunter2" not in line and "abc123" not in line
    assert json.loads(line)["path"] == "/ok"


def test_command_errors_do_not_leak_secrets():
    err = SystemCommandError(["tool", "--password=abc123"], 1, "failed: token=zzz999")
    assert "abc123" not in str(err) and "zzz999" not in str(err)
