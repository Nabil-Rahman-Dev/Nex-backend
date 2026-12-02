"""WebSocket proxy: client <-> gateway <-> backend, with idle timeout and cleanup."""

from __future__ import annotations

import asyncio
import logging
import time

from starlette.websockets import WebSocket, WebSocketState
from websockets.asyncio.client import connect
from websockets.exceptions import InvalidHandshake, WebSocketException

from nexbackend.balancing.base import Backend, Balancer
from nexbackend.gateway.headers import (
    TrustedProxies,
    apply_strip_prefix,
    is_safe_path,
    sanitize_request_headers,
    websocket_upstream_headers,
)
from nexbackend.gateway.router import Route

log = logging.getLogger("nexbackend.websocket")

_UNSENDABLE_CLOSE_CODES = {1005, 1006, 1015}


class WebSocketProxy:
    def __init__(self, balancer: Balancer, trusted: TrustedProxies, strip_headers: set[str] | None = None) -> None:
        self.balancer = balancer
        self.trusted = trusted
        self.strip_headers = strip_headers or set()

    async def handle(self, ws: WebSocket, route: Route) -> None:
        state = ws.state
        scope = ws.scope
        raw_path = (scope.get("raw_path") or scope["path"].encode()).decode("latin-1")
        if not is_safe_path(raw_path):
            await ws.close(code=1008)
            return
        path = apply_strip_prefix(raw_path, route.strip_prefix)
        query = scope.get("query_string", b"").decode("latin-1")

        raw_headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in scope["headers"]]
        sanitized = sanitize_request_headers(
            raw_headers,
            peer_ip=state.peer_ip,
            trusted=self.trusted,
            scheme="wss" if scope.get("scheme") == "wss" else "ws",
            request_id=state.request_id,
            correlation_id=state.correlation_id,
            drop=self.strip_headers,
        )
        upstream_headers = websocket_upstream_headers(sanitized)
        subprotocols = list(scope.get("subprotocols") or []) or None

        tried: list[Backend] = []
        upstream = None
        backend: Backend | None = None
        for _ in range(min(3, max(1, len(self.balancer.backends)))):
            backend = self.balancer.select(state.client_ip, exclude=tried)
            if backend is None:
                break
            tried.append(backend)
            self.balancer.acquire(backend)
            uri = f"ws://{backend.authority}{path}" + (f"?{query}" if query else "")
            try:
                upstream = await connect(
                    uri,
                    additional_headers=upstream_headers,
                    subprotocols=subprotocols,
                    open_timeout=min(10.0, route.timeout),
                    ping_interval=20,
                    ping_timeout=20,
                    max_size=route.max_message_bytes or 1_048_576,
                    compression=None,
                )
                break
            except (OSError, asyncio.TimeoutError, InvalidHandshake, WebSocketException) as exc:
                self.balancer.release(backend)
                log.warning("websocket backend %s unavailable (%s)", backend.name, type(exc).__name__)
                upstream = None

        if upstream is None or backend is None:
            await ws.close(code=1013)  # try again later
            return

        state.backend = backend.name
        last_activity = time.monotonic()
        close_code, close_reason = 1000, ""

        def touch() -> None:
            nonlocal last_activity
            last_activity = time.monotonic()

        async def client_to_upstream() -> None:
            while True:
                message = await ws.receive()
                if message["type"] == "websocket.disconnect":
                    return
                if message.get("text") is not None:
                    await upstream.send(message["text"])
                elif message.get("bytes") is not None:
                    await upstream.send(message["bytes"])
                touch()

        async def upstream_to_client() -> None:
            nonlocal close_code
            async for data in upstream:
                if isinstance(data, str):
                    await ws.send_text(data)
                else:
                    await ws.send_bytes(data)
                touch()
            if upstream.close_code and upstream.close_code not in _UNSENDABLE_CLOSE_CODES:
                close_code = upstream.close_code

        async def idle_watchdog() -> None:
            nonlocal close_code, close_reason
            while True:
                await asyncio.sleep(min(route.timeout, 5.0))
                if time.monotonic() - last_activity > route.timeout:
                    close_code, close_reason = 1001, "idle timeout"
                    return

        try:
            await ws.accept(subprotocol=upstream.subprotocol, headers=[(b"x-request-id", state.request_id.encode())])
            tasks = [asyncio.create_task(c()) for c in (client_to_upstream, upstream_to_client, idle_watchdog)]
            try:
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        except Exception as exc:  # never leak a stack trace to the client
            log.warning("websocket proxy error: %s", type(exc).__name__)
            close_code = 1011
        finally:
            self.balancer.release(backend)
            try:
                await upstream.close()
            except Exception:  # pragma: no cover
                pass
            if ws.application_state == WebSocketState.CONNECTED:
                try:
                    await ws.close(code=close_code, reason=close_reason)
                except RuntimeError:
                    pass
