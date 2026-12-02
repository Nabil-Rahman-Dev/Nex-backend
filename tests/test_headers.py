import pytest

from nexbackend.gateway.headers import (
    TrustedProxies,
    apply_strip_prefix,
    filter_response_headers,
    is_safe_path,
    pick_request_id,
    resolve_client_ip,
    sanitize_request_headers,
    websocket_upstream_headers,
)

LOCAL = TrustedProxies(["127.0.0.1", "10.0.0.0/8"])


def names(headers):
    return [k.lower() for k, _ in headers]


def value(headers, name):
    return next(v for k, v in headers if k.lower() == name)


def sanitize(raw, peer="203.0.113.50", trusted=LOCAL, **kw):
    return sanitize_request_headers(raw, peer_ip=peer, trusted=trusted, scheme="http", request_id="req-12345678", correlation_id="req-12345678", **kw)


def test_trusted_proxies_membership():
    assert LOCAL.is_trusted("127.0.0.1")
    assert LOCAL.is_trusted("10.20.30.40")
    assert LOCAL.is_trusted("::ffff:127.0.0.1")
    assert not LOCAL.is_trusted("8.8.8.8")
    assert not LOCAL.is_trusted("not-an-ip")
    assert not LOCAL.is_trusted(None)


def test_untrusted_peer_cannot_spoof_client_ip():
    assert resolve_client_ip("203.0.113.50", "6.6.6.6", LOCAL) == "203.0.113.50"


def test_trusted_proxy_chain_uses_rightmost_untrusted_hop():
    assert resolve_client_ip("127.0.0.1", "6.6.6.6, 198.51.100.9", LOCAL) == "198.51.100.9"
    assert resolve_client_ip("127.0.0.1", "198.51.100.9, 10.1.1.1", LOCAL) == "198.51.100.9"
    assert resolve_client_ip("127.0.0.1", None, LOCAL) == "127.0.0.1"


def test_malformed_forwarded_chain_falls_back_to_peer():
    assert resolve_client_ip("127.0.0.1", "garbage", LOCAL) == "127.0.0.1"


def test_spoofed_forwarding_headers_are_replaced_for_untrusted_peer():
    raw = [
        ("Host", "api.example.com"),
        ("X-Forwarded-For", "6.6.6.6"),
        ("X-Real-IP", "6.6.6.6"),
        ("X-Forwarded-Proto", "https"),
        ("X-Forwarded-Host", "evil.example"),
        ("Forwarded", "for=6.6.6.6"),
        ("Accept", "application/json"),
    ]
    out = sanitize(raw)
    assert value(out, "x-forwarded-for") == "203.0.113.50"
    assert value(out, "x-real-ip") == "203.0.113.50"
    assert value(out, "x-forwarded-proto") == "http"
    assert value(out, "x-forwarded-host") == "api.example.com"
    assert "forwarded" not in names(out)
    assert names(out).count("x-forwarded-for") == 1
    assert value(out, "accept") == "application/json"


def test_trusted_peer_chain_is_extended_and_proto_honoured():
    raw = [("Host", "api.example.com"), ("X-Forwarded-For", "198.51.100.9"), ("X-Forwarded-Proto", "https")]
    out = sanitize(raw, peer="127.0.0.1")
    assert value(out, "x-forwarded-for") == "198.51.100.9, 127.0.0.1"
    assert value(out, "x-real-ip") == "198.51.100.9"
    assert value(out, "x-forwarded-proto") == "https"


def test_trusted_peer_cannot_inject_bogus_proto():
    out = sanitize([("Host", "a.example.com"), ("X-Forwarded-Proto", "javascript")], peer="127.0.0.1")
    assert value(out, "x-forwarded-proto") == "http"


def test_hop_by_hop_headers_and_connection_tokens_are_removed():
    raw = [
        ("Host", "a.example.com"),
        ("Connection", "keep-alive, X-Secret-Hop"),
        ("X-Secret-Hop", "1"),
        ("Keep-Alive", "timeout=5"),
        ("TE", "trailers"),
        ("Upgrade", "h2c"),
        ("Proxy-Authorization", "Basic abc"),
        ("Transfer-Encoding", "chunked"),
        ("Content-Type", "text/plain"),
    ]
    out = names(sanitize(raw))
    for gone in ("connection", "x-secret-hop", "keep-alive", "te", "upgrade", "proxy-authorization", "transfer-encoding"):
        assert gone not in out
    assert "content-type" in out and "host" in out


def test_client_supplied_request_ids_are_replaced():
    out = sanitize([("Host", "a"), ("X-Request-ID", "attacker"), ("X-Correlation-ID", "bad value")])
    assert value(out, "x-request-id") == "req-12345678"
    assert names(out).count("x-request-id") == 1


def test_gateway_credentials_can_be_dropped():
    out = sanitize([("Host", "a"), ("X-API-Key", "secret"), ("Authorization", "Bearer t")], drop={"x-api-key"})
    assert "x-api-key" not in names(out)
    assert "authorization" in names(out)


def test_pick_request_id():
    assert pick_request_id("abcDEF123-_.") == "abcDEF123-_."
    for bad in (None, "", "short", "has space in it", "line\nbreak123", "x" * 200):
        generated = pick_request_id(bad)
        assert generated != bad and len(generated) == 32


@pytest.mark.parametrize(
    "path,ok",
    [
        ("/api/users", True),
        ("/api/a..b", True),
        ("/api/file.tar.gz", True),
        ("/api/../admin", False),
        ("/api/./x", False),
        ("/api/%2e%2e/admin", False),
        ("/api/%2E%2e/admin", False),
        ("/api/.%2e/admin", False),
        ("/api\\x", False),
        ("/api/%5cadmin", False),
        ("/api/x%00", False),
        # encoded slashes must not hide dot-segments from the check (backends decode %2f to "/")
        ("/api/..%2fadmin", False),
        ("/api/..%2Fadmin", False),
        ("/api/%2e%2e%2fadmin", False),
        ("/api/public/..%2f..%2fadmin", False),
        ("/api/%252e%252e/admin", False),
        ("/api/%252e%252e%252fadmin", False),
        ("/api/x%255cadmin", False),
        # an encoded slash on its own is legitimate (e.g. an id containing "/")
        ("/api/files/a%2fb", True),
        ("/api/search/100%25", True),
        ("/api/\x01", False),
    ],
)
def test_is_safe_path(path, ok):
    assert is_safe_path(path) is ok


def test_apply_strip_prefix():
    assert apply_strip_prefix("/api/users", "/api") == "/users"
    assert apply_strip_prefix("/api", "/api") == "/"
    assert apply_strip_prefix("/apix/users", "/api") == "/apix/users"
    assert apply_strip_prefix("/api/users", None) == "/api/users"


def test_response_headers_keep_duplicates_and_drop_hop_by_hop():
    raw = [("Set-Cookie", "a=1"), ("Set-Cookie", "b=2"), ("Connection", "close, X-Hop"), ("X-Hop", "1"), ("Content-Length", "5"), ("Transfer-Encoding", "chunked")]
    out = filter_response_headers(raw)
    assert [v for k, v in out if k == "Set-Cookie"] == ["a=1", "b=2"]
    assert names(out) == ["set-cookie", "set-cookie", "content-length"]


def test_websocket_upstream_headers_drop_handshake_fields():
    raw = [("Host", "a"), ("Origin", "https://app.example.com"), ("Sec-WebSocket-Key", "k"), ("Sec-WebSocket-Version", "13"), ("Upgrade", "websocket"), ("Cookie", "s=1")]
    out = names(websocket_upstream_headers(raw))
    assert out == ["origin", "cookie"]
