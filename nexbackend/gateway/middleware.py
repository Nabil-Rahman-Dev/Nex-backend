"""Pure-ASGI middleware: request ids, client IP resolution and access logging.

Written as raw ASGI (not BaseHTTPMiddleware) so streamed responses and
WebSockets are never buffered.
"""

from __future__ import annotations

import logging
import time

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from nexbackend.gateway.headers import (
    CORRELATION_ID_HEADER,
    REQUEST_ID_HEADER,
    TrustedProxies,
    pick_request_id,
    resolve_client_ip,
)
from nexbackend.utils.logger import ACCESS_LOGGER

access_log = logging.getLogger(ACCESS_LOGGER)


class RequestContextMiddleware:
    def __init__(self, app: ASGIApp, trusted: TrustedProxies, access_logging: bool = True) -> None:
        self.app = app
        self.trusted = trusted
        self.access_logging = access_logging

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        request_id = pick_request_id(headers.get(REQUEST_ID_HEADER))
        correlation_id = pick_request_id(headers.get(CORRELATION_ID_HEADER)) if headers.get(CORRELATION_ID_HEADER) else request_id
        peer = scope["client"][0] if scope.get("client") else None
        client_ip = resolve_client_ip(peer, headers.get("x-forwarded-for"), self.trusted)

        state = scope.setdefault("state", {})
        state.update(request_id=request_id, correlation_id=correlation_id, client_ip=client_ip, peer_ip=peer, backend=None)

        if scope["type"] == "websocket":
            await self.app(scope, receive, send)
            return

        started = time.perf_counter()
        status_holder = {"status": 0}

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
                response_headers = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.lower() not in {REQUEST_ID_HEADER.encode(), CORRELATION_ID_HEADER.encode()}
                ]
                response_headers.append((REQUEST_ID_HEADER.encode(), request_id.encode()))
                response_headers.append((CORRELATION_ID_HEADER.encode(), correlation_id.encode()))
                message = {**message, "headers": response_headers}
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            if self.access_logging:
                backend = state.get("backend")
                access_log.info(
                    "request",
                    extra={
                        "request_id": request_id,
                        "correlation_id": correlation_id,
                        "client_ip": client_ip,
                        "method": scope.get("method"),
                        "path": scope.get("path"),  # query string deliberately omitted: it may contain secrets
                        "status": status_holder["status"],
                        "duration_ms": round((time.perf_counter() - started) * 1000, 2),
                        "backend": backend,
                    },
                )
