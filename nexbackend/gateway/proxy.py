"""Streaming HTTP reverse proxy."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from http.cookiejar import CookiePolicy
from typing import Any

import httpx
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse

from nexbackend.balancing.base import Backend, Balancer
from nexbackend.core.config import HealthCheckConfig
from nexbackend.gateway.headers import (
    TrustedProxies,
    apply_strip_prefix,
    filter_response_headers,
    is_safe_path,
    sanitize_request_headers,
)
from nexbackend.gateway.router import Route

log = logging.getLogger("nexbackend.proxy")

MAX_ATTEMPTS = 3


class BodyTooLarge(Exception):
    pass


class _NoCookies(CookiePolicy):
    """The shared client must never store cookies; they would leak between users."""

    netscape = True
    rfc2965 = False
    hide_cookie2 = False

    def set_ok(self, cookie: Any, request: Any) -> bool:
        return False

    def return_ok(self, cookie: Any, request: Any) -> bool:
        return False

    def domain_return_ok(self, domain: str, request: Any) -> bool:
        return False

    def path_return_ok(self, path: str, request: Any) -> bool:
        return False


def error_response(status: int, message: str, request_id: str | None = None, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse({"error": {"status": status, "message": message, "request_id": request_id}}, status_code=status, headers=headers)


class ProxyService:
    def __init__(
        self,
        balancer: Balancer,
        trusted: TrustedProxies,
        *,
        max_connections: int,
        health: HealthCheckConfig,
        strip_headers: set[str] | None = None,
    ) -> None:
        self.balancer = balancer
        self.trusted = trusted
        self.health = health
        self.strip_headers = strip_headers or set()
        self.client = httpx.AsyncClient(
            limits=httpx.Limits(max_connections=max_connections, max_keepalive_connections=max(10, max_connections // 2)),
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(60),
        )
        self.client.headers.clear()  # no httpx default Accept/User-Agent injected into proxied requests
        self.client.cookies.jar.set_policy(_NoCookies())

    async def aclose(self) -> None:
        await self.client.aclose()

    def mark_failure(self, backend: Backend, reason: str) -> None:
        """Passive health signal. Only used when active checks can bring the backend back."""
        if self.health.enabled:
            changed = backend.record_probe(False, self.health.unhealthy_threshold, self.health.healthy_threshold, reason)
            if changed is False:
                log.warning("backend %s marked unhealthy after passive failures (%s)", backend.name, reason)

    @staticmethod
    async def _limited_body(request: Request, limit: int | None) -> AsyncIterator[bytes]:
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if limit is not None and total > limit:
                raise BodyTooLarge
            yield chunk

    async def forward(self, request: Request, route: Route) -> Response:
        state = request.state
        request_id: str = state.request_id
        scope = request.scope

        raw_path = (scope.get("raw_path") or scope["path"].encode()).decode("latin-1")
        if not is_safe_path(raw_path):
            return error_response(400, "invalid request path", request_id)
        upstream_path = apply_strip_prefix(raw_path, route.strip_prefix)
        query = scope.get("query_string", b"").decode("latin-1")

        raw_headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in scope["headers"]]
        headers = sanitize_request_headers(
            raw_headers,
            peer_ip=state.peer_ip,
            trusted=self.trusted,
            scheme=scope.get("scheme", "http"),
            request_id=request_id,
            correlation_id=state.correlation_id,
            drop=self.strip_headers,
        )
        lower = {k.lower(): v for k, v in headers}
        if "accept-encoding" not in lower:
            headers.append(("Accept-Encoding", "identity"))  # we stream raw bytes; never inject compression

        # Body presence must come from the ORIGINAL request headers: sanitising strips the hop-by-hop
        # Transfer-Encoding header, which would otherwise make chunked uploads look body-less.
        original = {k.lower(): v for k, v in raw_headers}
        content_length = original.get("content-length")
        if content_length is not None:
            if not content_length.isdigit():
                return error_response(400, "invalid Content-Length", request_id)
            if route.max_body_bytes is not None and int(content_length) > route.max_body_bytes:
                return error_response(413, "request body too large", request_id)
        has_body = (content_length not in (None, "0")) or "chunked" in original.get("transfer-encoding", "").lower()
        body = self._limited_body(request, route.max_body_bytes) if has_body else None

        timeout = httpx.Timeout(route.timeout, connect=min(5.0, route.timeout))
        tried: list[Backend] = []
        attempts = min(MAX_ATTEMPTS, max(1, len(self.balancer.backends)))
        stale_retried = False
        for _ in range(attempts + 1):  # +1: one extra replay is allowed for a stale pooled connection
            backend = self.balancer.select(state.client_ip, exclude=tried)
            if backend is None:
                break
            tried.append(backend)
            self.balancer.acquire(backend)
            url = f"http://{backend.authority}{upstream_path}" + (f"?{query}" if query else "")
            released = False

            def release(b: Backend = backend) -> None:
                nonlocal released
                if not released:
                    released = True
                    self.balancer.release(b)

            try:
                upstream_request = self.client.build_request(
                    request.method, url, headers=headers, content=body, timeout=timeout
                )
                upstream = await self.client.send(upstream_request, stream=True)
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                release()
                self.mark_failure(backend, type(exc).__name__)
                log.warning("backend %s refused the connection (%s); trying another", backend.name, type(exc).__name__)
                continue
            except BodyTooLarge:
                release()
                return error_response(413, "request body too large", request_id)
            except httpx.TimeoutException:
                release()
                return error_response(504, "backend timed out", request_id)
            except (httpx.RemoteProtocolError, httpx.ReadError) as exc:
                release()
                # A pooled keep-alive connection the backend already closed. Replaying is only safe
                # for idempotent requests without a body; anything else must not be repeated.
                if body is None and not stale_retried and request.method in {"GET", "HEAD", "OPTIONS"}:
                    stale_retried = True
                    log.warning("backend %s dropped a pooled connection (%s); retrying", backend.name, type(exc).__name__)
                    tried.remove(backend)
                    continue
                log.warning("backend %s error: %s", backend.name, type(exc).__name__)
                return error_response(502, "bad gateway", request_id)
            except httpx.HTTPError as exc:
                release()
                log.warning("backend %s error: %s", backend.name, type(exc).__name__)
                return error_response(502, "bad gateway", request_id)

            state.backend = backend.name

            async def stream_body(resp: httpx.Response = upstream) -> AsyncIterator[bytes]:
                try:
                    async for chunk in resp.aiter_raw():
                        yield chunk
                finally:
                    await resp.aclose()
                    release()

            response = StreamingResponse(stream_body(), status_code=upstream.status_code)
            response.raw_headers = [
                (k.lower().encode("latin-1"), v.encode("latin-1"))
                for k, v in filter_response_headers(upstream.headers.multi_items())
            ]
            return response

        if not tried:
            return error_response(503, "no healthy backend available", request_id, {"Retry-After": "5"})
        return error_response(502, "all backend attempts failed", request_id)
