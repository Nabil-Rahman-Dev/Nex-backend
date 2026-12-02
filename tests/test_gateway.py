"""End-to-end gateway tests against real mock backends (no root, no external network)."""

import hashlib
import os
import time
from collections import Counter
from types import SimpleNamespace

import httpx
import pytest
from websockets.exceptions import ConnectionClosed
from websockets.sync.client import connect as ws_connect

from nexbackend.core.config import parse_config
from nexbackend.devtools.mock_backend import create_mock_app
from nexbackend.gateway.app import create_app
from nexbackend.utils.logger import setup_logging
from tests.helpers import local_dict
from tests.servers import ServerThread, raw_http
from tests.test_auth import make_jwt

FAST_HEALTH = {"servers": {"health_check": {"enabled": True, "interval": 0.2, "timeout": 0.2, "unhealthy_threshold": 1, "healthy_threshold": 1}}}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def wait_until(predicate, timeout=8.0, interval=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


@pytest.fixture
def cluster():
    servers, clients = [], []

    def factory(n=2, management_token=None, **overrides):
        backends = [ServerThread(create_mock_app(f"backend-{i + 1}")).start() for i in range(n)]
        servers.extend(backends)
        cfg = parse_config(local_dict([b.port for b in backends], **overrides))
        gateway = ServerThread(create_app(cfg, management_token=management_token)).start()
        servers.append(gateway)
        client = httpx.Client(base_url=gateway.url, trust_env=False, timeout=15)
        clients.append(client)
        return SimpleNamespace(backends=backends, gateway=gateway, client=client, port=gateway.port, url=gateway.url, cfg=cfg)

    yield factory
    for client in clients:
        client.close()
    for server in reversed(servers):
        server.stop()


def backend_names(c, count=6, path="/api/echo"):
    return [c.client.get(path).json()["backend"] for _ in range(count)]


# -- HTTP forwarding ---------------------------------------------------------------------------------
def test_methods_query_string_path_and_body_are_preserved(cluster):
    c = cluster(1)
    for method in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        body = None if method == "GET" else b'{"n": 1}'
        r = c.client.request(method, "/api/echo/users?a=1&b=two%20words", content=body, headers={"content-type": "application/json"} if body else None)
        data = r.json()
        assert r.status_code == 200
        assert (data["method"], data["path"], data["query"]) == (method, "/api/echo/users", "a=1&b=two%20words")
        assert data["body_sha256"] == sha(body or b"")
        assert data["headers"].get("content-type") == ("application/json" if body else None)


def test_options_is_forwarded(cluster):
    assert cluster(1).client.options("/api/echo").json()["method"] == "OPTIONS"


def test_percent_encoding_is_not_altered(cluster):
    data = cluster(1).client.get("/api/files/a%20b%2Fc").json()
    assert data["raw_path"] == "/api/files/a%20b%2Fc"


def test_strip_prefix_only_when_explicitly_configured(cluster):
    assert cluster(1).client.get("/api/echo/x").json()["path"] == "/api/echo/x"
    stripped = cluster(1, api={"strip_prefix": "/api"})
    assert stripped.client.get("/api/echo/x").json()["path"] == "/echo/x"


def test_multipart_file_upload_is_forwarded_byte_for_byte(cluster):
    c = cluster(1)
    payload = os.urandom(300_000)
    request = c.client.build_request("POST", "/api/upload", files={"file": ("blob.bin", payload, "application/octet-stream")}, data={"title": "x"})
    sent = request.read()
    data = c.client.send(request).json()
    assert data["body_sha256"] == sha(sent) and data["body_length"] == len(sent)
    assert data["headers"]["content-type"].startswith("multipart/form-data; boundary=")


def test_chunked_upload_streams_through(cluster):
    c = cluster(1)
    chunks = [os.urandom(50_000) for _ in range(5)]
    data = c.client.post("/api/upload", content=iter(chunks)).json()
    assert data["body_sha256"] == sha(b"".join(chunks))


def test_large_response_is_streamed_intact(cluster):
    c = cluster(1)
    total = 0
    with c.client.stream("GET", "/api/stream") as response:
        assert response.headers["content-length"] == str(80 * 65536)
        for chunk in response.iter_bytes():
            total += len(chunk)
    assert total == 80 * 65536


def test_backend_status_codes_pass_through(cluster):
    c = cluster(1)
    assert c.client.get("/api/status/418").status_code == 418
    assert c.client.get("/api/status/204").status_code == 204
    assert c.client.get("/api/status/500").status_code == 500


def test_unmatched_routes_and_docs_are_404(cluster):
    c = cluster(1)
    r = c.client.get("/other")
    assert r.status_code == 404 and r.json()["error"]["request_id"] == r.headers["x-request-id"]
    for path in ("/docs", "/openapi.json", "/redoc"):
        assert c.client.get(path).status_code == 404


def test_upstream_timeout_returns_504(cluster):
    c = cluster(1, api={"timeout": 0.5})
    assert c.client.get("/api/slow?delay=3").status_code == 504


def test_request_body_limit_returns_413(cluster):
    c = cluster(1, api={"max_body_size": "1k"})
    assert c.client.post("/api/echo", content=b"x" * 5000).status_code == 413
    assert c.client.post("/api/echo", content=b"x" * 500).status_code == 200


def test_path_traversal_is_rejected(cluster):
    c = cluster(1)
    for path in (b"/api/../admin", b"/api/%2e%2e/admin", b"/api/%2E%2e/admin", b"/api/./x"):
        reply = raw_http(c.port, b"GET " + path + b" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        assert reply.startswith(b"HTTP/1.1 400"), path


def test_encoded_slash_traversal_cannot_use_an_auth_exempt_prefix(cluster):
    """The auth-exempt check sees the decoded path, the backend gets the raw one: they must not disagree."""
    os.environ["NEXBACKEND_TEST_EXEMPT"] = "k1"
    try:
        c = cluster(1, security={"api_key": {"enabled": True, "keys_env": "NEXBACKEND_TEST_EXEMPT"}, "auth_exempt_paths": ["/api/public/*"]})
        for path in (b"/api/public/..%2fecho", b"/api/public/..%2Fecho", b"/api/public/%2e%2e%2fecho"):
            reply = raw_http(c.port, b"GET " + path + b" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            assert reply.startswith(b"HTTP/1.1 400"), (path, reply[:60])
        assert c.client.get("/api/public/info").status_code == 200  # the legitimate exempt path still works
    finally:
        del os.environ["NEXBACKEND_TEST_EXEMPT"]


def test_host_enforcement(cluster):
    c = cluster(1, gateway={"enforce_host": True}, api={"domain": "api.example.com"})
    assert c.client.get("/api/echo", headers={"Host": "api.example.com"}).status_code == 200
    assert c.client.get("/api/echo", headers={"Host": "api.example.com:443"}).status_code == 200
    assert c.client.get("/api/echo", headers={"Host": "evil.example.org"}).status_code == 404


# -- headers -------------------------------------------------------------------------------------------
def test_spoofed_forwarding_headers_are_replaced_when_peer_is_untrusted(cluster):
    c = cluster(1, security={"trusted_proxies": ["192.0.2.1"]})
    spoof = {"X-Forwarded-For": "6.6.6.6", "X-Real-IP": "6.6.6.6", "Forwarded": "for=6.6.6.6", "X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "https"}
    h = c.client.get("/api/echo", headers=spoof).json()["headers"]
    assert h["x-forwarded-for"] == "127.0.0.1" and h["x-real-ip"] == "127.0.0.1"
    assert "forwarded" not in h and h["x-forwarded-proto"] == "http"
    assert h["x-forwarded-host"] == f"127.0.0.1:{c.port}"


def test_trusted_proxy_chain_is_honoured(cluster):
    c = cluster(1)  # 127.0.0.1 is trusted by default
    h = c.client.get("/api/echo", headers={"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "https"}).json()["headers"]
    assert h["x-real-ip"] == "203.0.113.9"
    assert h["x-forwarded-for"] == "203.0.113.9, 127.0.0.1"
    assert h["x-forwarded-proto"] == "https"


def test_request_ids_are_generated_validated_and_propagated(cluster):
    c = cluster(1)
    r = c.client.get("/api/echo")
    assert len(r.headers["x-request-id"]) == 32
    assert r.json()["headers"]["x-request-id"] == r.headers["x-request-id"]
    good = c.client.get("/api/echo", headers={"X-Request-ID": "client-req-12345"})
    assert good.headers["x-request-id"] == "client-req-12345"
    bad = c.client.get("/api/echo", headers={"X-Request-ID": "bad id!"})
    assert bad.headers["x-request-id"] != "bad id!" and len(bad.headers["x-request-id"]) == 32
    assert good.headers["x-correlation-id"] == "client-req-12345"


def test_hop_by_hop_headers_are_not_forwarded(cluster):
    c = cluster(1)
    h = c.client.get("/api/echo", headers={"Connection": "keep-alive, X-Secret-Hop", "X-Secret-Hop": "1", "TE": "trailers"}).json()["headers"]
    assert "x-secret-hop" not in h and "te" not in h


def test_backend_cookies_are_never_shared_between_clients(cluster):
    c = cluster(1)
    first = c.client.get("/api/echo")
    assert "session=backend-1-secret" in first.headers["set-cookie"]
    with httpx.Client(base_url=c.url, trust_env=False) as stranger:
        assert "cookie" not in stranger.get("/api/echo").json()["headers"]


# -- load balancing & failover ----------------------------------------------------------------------
def test_round_robin_distributes_evenly(cluster):
    c = cluster(2)
    assert Counter(backend_names(c, 6)) == {"backend-1": 3, "backend-2": 3}


def test_weighted_distribution(cluster):
    backends = [ServerThread(create_mock_app(f"backend-{i + 1}")).start() for i in range(2)]
    try:
        data = local_dict([b.port for b in backends], load_balancer={"algorithm": "weighted_round_robin"})
        data["servers"]["strategy"] = "weighted_round_robin"
        data["servers"]["instances"][0]["weight"] = 3
        gateway = ServerThread(create_app(parse_config(data))).start()
        try:
            with httpx.Client(base_url=gateway.url, trust_env=False) as client:
                names = [client.get("/api/echo").json()["backend"] for _ in range(8)]
        finally:
            gateway.stop()
    finally:
        for b in backends:
            b.stop()
    assert Counter(names) == {"backend-1": 6, "backend-2": 2}


def test_connection_failure_fails_over_transparently(cluster):
    c = cluster(2)
    c.backends[0].stop()
    names = backend_names(c, 6)
    assert set(names) == {"backend-2"}


def test_all_backends_down_returns_502_when_health_checks_are_off(cluster):
    c = cluster(2)
    for b in c.backends:
        b.stop()
    r = c.client.get("/api/echo")
    assert r.status_code == 502 and "request_id" in r.json()["error"]


def test_unhealthy_backend_is_removed_and_reinstated(cluster):
    c = cluster(2, **FAST_HEALTH)
    assert wait_until(lambda: len(set(backend_names(c, 4))) == 2)
    httpx.post(c.backends[0].url + "/__control/sick")
    assert wait_until(lambda: set(backend_names(c, 6)) == {"backend-2"})
    httpx.post(c.backends[0].url + "/__control/heal")
    assert wait_until(lambda: len(set(backend_names(c, 4))) == 2)


def test_no_traffic_and_503_when_every_backend_is_unhealthy(cluster):
    c = cluster(2, **FAST_HEALTH)
    for b in c.backends:
        httpx.post(b.url + "/__control/sick")
    assert wait_until(lambda: c.client.get("/api/echo").status_code == 503)
    r = c.client.get("/api/echo")
    assert r.headers["retry-after"] == "5"
    for b in c.backends:
        httpx.post(b.url + "/__control/heal")
    assert wait_until(lambda: c.client.get("/api/echo").status_code == 200)


def test_dead_backend_is_detected_at_startup(cluster):
    backends = [ServerThread(create_mock_app("backend-1")).start()]
    dead_port = backends[0].port
    backends[0].stop()
    live = ServerThread(create_mock_app("backend-2")).start()
    try:
        cfg = parse_config(local_dict([dead_port, live.port], **FAST_HEALTH))
        gateway = ServerThread(create_app(cfg, management_token="tok")).start()
        try:
            with httpx.Client(base_url=gateway.url, trust_env=False) as client:
                status = client.get("/_nexbackend/status", headers={"Authorization": "Bearer tok"}).json()
                assert [b["healthy"] for b in status["backends"]] == [False, True]
        finally:
            gateway.stop()
    finally:
        live.stop()


# -- security ---------------------------------------------------------------------------------------------
def test_rate_limit_returns_429_with_retry_after(cluster):
    c = cluster(1, security={"rate_limit": {"enabled": True, "requests": 3, "window_seconds": 60}})
    codes = [c.client.get("/api/echo").status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]
    assert c.client.get("/api/echo").headers["retry-after"].isdigit()


def test_api_key_authentication(cluster):
    os.environ["NEXBACKEND_TEST_KEYS"] = "k1, k2"
    try:
        c = cluster(1, security={"api_key": {"enabled": True, "keys_env": "NEXBACKEND_TEST_KEYS"}, "auth_exempt_paths": ["/api/public/*"]})
        denied = c.client.get("/api/echo")
        assert denied.status_code == 401 and denied.headers["www-authenticate"] == "Bearer"
        assert c.client.get("/api/echo", headers={"X-API-Key": "wrong"}).status_code == 401
        ok = c.client.get("/api/echo", headers={"X-API-Key": "k2"})
        assert ok.status_code == 200 and "x-api-key" not in ok.json()["headers"]
        assert c.client.get("/api/public/info").status_code == 200
    finally:
        del os.environ["NEXBACKEND_TEST_KEYS"]


def test_jwt_authentication(cluster):
    os.environ["NEXBACKEND_TEST_JWT"] = "jwt-secret"
    try:
        c = cluster(1, security={"jwt": {"enabled": True, "secret_env": "NEXBACKEND_TEST_JWT"}})
        token = make_jwt({"sub": "alice", "exp": time.time() + 60}, secret="jwt-secret")
        assert c.client.get("/api/echo").status_code == 401
        assert c.client.get("/api/echo", headers={"Authorization": "Bearer " + make_jwt({"sub": "x"}, secret="nope")}).status_code == 401
        ok = c.client.get("/api/echo", headers={"Authorization": f"Bearer {token}"})
        assert ok.status_code == 200 and ok.json()["headers"]["authorization"] == f"Bearer {token}"
    finally:
        del os.environ["NEXBACKEND_TEST_JWT"]


def test_management_endpoint_needs_token_loopback_and_no_proxy_headers(cluster):
    c = cluster(1, management_token="s3cret")
    ok = c.client.get("/_nexbackend/status", headers={"Authorization": "Bearer s3cret"})
    assert ok.status_code == 200 and ok.json()["backends"][0]["name"] == "backend-1"
    assert c.client.get("/_nexbackend/status").status_code == 404
    assert c.client.get("/_nexbackend/status", headers={"Authorization": "Bearer wrong"}).status_code == 404
    assert c.client.get("/_nexbackend/status", headers={"Authorization": "Bearer s3cret", "X-Forwarded-For": "1.2.3.4"}).status_code == 404
    assert c.client.get("/_nexbackend/anything").status_code == 404  # never forwarded to a backend


def test_management_endpoint_is_disabled_without_a_token(cluster):
    c = cluster(1)
    assert c.client.get("/_nexbackend/status", headers={"Authorization": "Bearer anything"}).status_code == 404


def test_access_log_omits_query_strings(cluster, tmp_path):
    setup_logging(directory=tmp_path, console=False)
    try:
        c = cluster(1, logging={"enabled": True, "directory": str(tmp_path)})
        c.client.get("/api/echo?token=SECRET123&x=1")
        assert wait_until(lambda: (tmp_path / "access.log").is_file() and "/api/echo" in (tmp_path / "access.log").read_text())
        text = (tmp_path / "access.log").read_text()
        assert "SECRET123" not in text and "request_id" in text
    finally:
        setup_logging(console=False, enabled=False)


# -- WebSocket ----------------------------------------------------------------------------------------------
def ws_url(c, path="/ws/chat"):
    return f"ws://127.0.0.1:{c.port}{path}"


def test_websocket_text_and_binary_round_trip(cluster):
    c = cluster(1)
    with ws_connect(ws_url(c), open_timeout=5) as ws:
        ws.send("hello")
        assert ws.recv(timeout=5) == "backend-1:hello"
        ws.send(b"\x00\x01\x02")
        assert ws.recv(timeout=5) == b"\x00\x01\x02"
        for i in range(20):
            ws.send(f"m{i}")
        assert [ws.recv(timeout=5) for _ in range(20)] == [f"backend-1:m{i}" for i in range(20)]


def test_websocket_connections_are_load_balanced(cluster):
    c = cluster(2)
    seen = set()
    sockets = [ws_connect(ws_url(c), open_timeout=5) for _ in range(4)]
    try:
        for ws in sockets:
            ws.send("x")
            seen.add(ws.recv(timeout=5).split(":")[0])
    finally:
        for ws in sockets:
            ws.close()
    assert seen == {"backend-1", "backend-2"}


def test_websocket_subprotocol_is_negotiated(cluster):
    with ws_connect(ws_url(cluster(1)), subprotocols=["chat.v1"], open_timeout=5) as ws:
        assert ws.subprotocol == "chat.v1"


def test_websocket_fails_over_to_a_live_backend(cluster):
    c = cluster(2)
    c.backends[0].stop()
    for _ in range(4):
        with ws_connect(ws_url(c), open_timeout=5) as ws:
            ws.send("ping")
            assert ws.recv(timeout=5) == "backend-2:ping"


def test_websocket_is_rejected_when_no_backend_is_available(cluster):
    c = cluster(1)
    c.backends[0].stop()
    with pytest.raises(Exception):
        ws_connect(ws_url(c), open_timeout=5)


def test_websocket_on_unrouted_path_is_rejected(cluster):
    with pytest.raises(Exception):
        ws_connect(ws_url(cluster(1), "/nope"), open_timeout=5)


def test_websocket_idle_timeout_closes_the_connection(cluster):
    c = cluster(1, websocket={"timeout": 1})
    with ws_connect(ws_url(c), open_timeout=5) as ws:
        ws.send("a")
        assert ws.recv(timeout=5) == "backend-1:a"
        with pytest.raises(ConnectionClosed):
            ws.recv(timeout=6)


def test_websocket_client_disconnect_releases_the_backend_connection(cluster):
    c = cluster(1)
    with ws_connect(ws_url(c), open_timeout=5) as ws:
        ws.send("x")
        ws.recv(timeout=5)
    # a fresh connection keeps working after the previous one closed
    with ws_connect(ws_url(c), open_timeout=5) as ws:
        ws.send("y")
        assert ws.recv(timeout=5) == "backend-1:y"


def test_websocket_requires_authentication_when_enabled(cluster):
    os.environ["NEXBACKEND_TEST_WSKEYS"] = "wskey"
    try:
        c = cluster(1, security={"api_key": {"enabled": True, "keys_env": "NEXBACKEND_TEST_WSKEYS"}})
        with pytest.raises(Exception):
            ws_connect(ws_url(c), open_timeout=5)
        with ws_connect(ws_url(c), open_timeout=5, additional_headers={"X-API-Key": "wskey"}) as ws:
            ws.send("hi")
            assert ws.recv(timeout=5) == "backend-1:hi"
    finally:
        del os.environ["NEXBACKEND_TEST_WSKEYS"]


def test_websocket_connections_per_ip_are_capped(cluster):
    c = cluster(1, security={"max_ws_connections_per_ip": 2})
    first = ws_connect(ws_url(c), open_timeout=5)
    second = ws_connect(ws_url(c), open_timeout=5)
    try:
        with pytest.raises(Exception):
            ws_connect(ws_url(c), open_timeout=5)
        first.close()
        assert wait_until(lambda: _can_connect(c))
    finally:
        second.close()


def _can_connect(c):
    try:
        with ws_connect(ws_url(c), open_timeout=3) as ws:
            ws.send("x")
            return ws.recv(timeout=3).endswith(":x")
    except Exception:
        return False


def test_repeated_failed_authentication_locks_the_client_out(cluster):
    os.environ["NEXBACKEND_TEST_LOCK"] = "right-key"
    try:
        c = cluster(1, security={"api_key": {"enabled": True, "keys_env": "NEXBACKEND_TEST_LOCK"}, "auth_max_failures": 3, "auth_failure_window_seconds": 60})
        assert [c.client.get("/api/echo", headers={"X-API-Key": "guess"}).status_code for _ in range(3)] == [401, 401, 401]
        locked = c.client.get("/api/echo", headers={"X-API-Key": "right-key"})
        assert locked.status_code == 429 and locked.headers["retry-after"] == "60"
    finally:
        del os.environ["NEXBACKEND_TEST_LOCK"]


def test_successful_requests_do_not_count_toward_the_lockout(cluster):
    os.environ["NEXBACKEND_TEST_LOCK2"] = "right-key"
    try:
        c = cluster(1, security={"api_key": {"enabled": True, "keys_env": "NEXBACKEND_TEST_LOCK2"}, "auth_max_failures": 3})
        assert all(c.client.get("/api/echo", headers={"X-API-Key": "right-key"}).status_code == 200 for _ in range(10))
    finally:
        del os.environ["NEXBACKEND_TEST_LOCK2"]


def test_unknown_host_is_refused_when_nginx_is_managed(cluster):
    c = cluster(1, nginx={"enabled": True}, domains=[{"name": "api.example.com", "ssl": False}], api={"domain": "api.example.com"}, websocket={"enabled": False}, ssl={"enabled": False})
    assert c.client.get("/api/echo", headers={"Host": "api.example.com"}).status_code == 200
    assert c.client.get("/api/echo", headers={"Host": "attacker.example.net"}).status_code == 404


# -- stale pooled keep-alive connections ---------------------------------------------------------------
def _drop_first_upstream_call(monkeypatch):
    """Make the first proxied upstream call fail like a connection the backend already closed."""
    calls = {"n": 0}
    original = httpx.AsyncClient.send

    async def flaky_send(self, request, **kwargs):
        if request.url.path.startswith("/api/echo"):
            calls["n"] += 1
            if calls["n"] == 1:
                raise httpx.RemoteProtocolError("Server disconnected without sending a response.")
        return await original(self, request, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "send", flaky_send)
    return calls


def test_get_is_replayed_once_after_a_dropped_pooled_connection(cluster, monkeypatch):
    calls = _drop_first_upstream_call(monkeypatch)
    c = cluster(1)
    r = c.client.get("/api/echo")
    assert r.status_code == 200 and calls["n"] == 2


def test_post_is_never_replayed_after_a_dropped_connection(cluster, monkeypatch):
    calls = _drop_first_upstream_call(monkeypatch)
    c = cluster(1)
    r = c.client.post("/api/echo", content=b'{"pay": 1}')
    assert r.status_code == 502 and calls["n"] == 1
