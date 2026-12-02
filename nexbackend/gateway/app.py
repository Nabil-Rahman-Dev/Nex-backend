"""FastAPI application factory for the gateway."""

from __future__ import annotations

import asyncio
import hmac
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.websockets import WebSocket

from nexbackend import __version__
from nexbackend.balancing import Balancer, build_balancer
from nexbackend.core.config import NexBackendConfig, load_config
from nexbackend.gateway.headers import TrustedProxies
from nexbackend.gateway.middleware import RequestContextMiddleware
from nexbackend.gateway.proxy import ProxyService, error_response
from nexbackend.gateway.router import Router
from nexbackend.gateway.websocket import WebSocketProxy
from nexbackend.monitoring.health import HealthMonitor, Probe
from nexbackend.monitoring.status import MANAGEMENT_PREFIX, read_token
from nexbackend.security.authentication import AuthError, build_authenticator
from nexbackend.security.rate_limit import ConnectionLimiter, MemoryRateLimiter, build_rate_limiter
from nexbackend.utils.logger import setup_logging

log = logging.getLogger("nexbackend.gateway")

HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
LOOPBACK = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}
_PROXY_HEADERS = {"x-forwarded-for", "x-real-ip", "forwarded", "x-forwarded-host", "x-forwarded-proto"}


def create_app(
    cfg: NexBackendConfig,
    *,
    balancer: Balancer | None = None,
    management_token: str | None = None,
    health_probe: Probe | None = None,
) -> FastAPI:
    balancer = balancer or build_balancer(cfg)
    trusted = TrustedProxies(cfg.security.trusted_proxies)
    router = Router.from_config(cfg)
    authenticator = build_authenticator(cfg.security)
    limiter = build_rate_limiter(cfg.security.rate_limit)
    sec = cfg.security
    auth_failures = MemoryRateLimiter(sec.auth_max_failures, sec.auth_failure_window_seconds) if authenticator else None
    ws_connections = ConnectionLimiter(sec.max_ws_connections_per_ip)
    strip = authenticator.stripped_headers if authenticator else set()
    proxy = ProxyService(
        balancer, trusted, max_connections=cfg.gateway.max_connections, health=cfg.servers.health_check, strip_headers=strip
    )
    ws_proxy = WebSocketProxy(balancer, trusted, strip)
    monitor = HealthMonitor(balancer.backends, cfg.servers.health_check, health_probe)
    started_at = time.time()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await monitor.start()
        log.info("gateway ready: %d backend(s), algorithm=%s", len(balancer.backends), balancer.algorithm)
        try:
            yield
        finally:
            await monitor.stop()
            await proxy.aclose()
            if limiter is not None:
                await limiter.close()

    app = FastAPI(title="NexBackend Gateway", version=__version__, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.add_middleware(RequestContextMiddleware, trusted=trusted, access_logging=cfg.logging.enabled and cfg.logging.access_log)

    def management_allowed(headers: dict[str, str], peer: str | None, supplied: str) -> bool:
        if not management_token or peer not in LOOPBACK:
            return False
        if any(h in headers for h in _PROXY_HEADERS):  # request came through a proxy, so it is not local
            return False
        return hmac.compare_digest(supplied.encode(), management_token.encode())

    @app.get(MANAGEMENT_PREFIX + "/status", include_in_schema=False)
    async def status(request: Request) -> Response:
        supplied = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        peer = request.client.host if request.client else None
        if not management_allowed({k.lower(): v for k, v in request.headers.items()}, peer, supplied):
            return JSONResponse({"error": {"status": 404, "message": "not found"}}, status_code=404)
        return JSONResponse(
            {
                "version": __version__,
                "uptime_seconds": round(time.time() - started_at, 1),
                "algorithm": balancer.algorithm,
                "health_checks": cfg.servers.health_check.enabled,
                "backends": [b.to_dict() for b in balancer.backends],
            }
        )

    async def guard(request_id: str, client_ip: str, path: str, headers: dict[str, str]) -> Response | None:
        """Rate limit + authentication shared by HTTP and WebSocket."""
        if limiter is not None:
            decision = await limiter.hit(client_ip)
            if not decision.allowed:
                return error_response(429, "rate limit exceeded", request_id, {"Retry-After": str(decision.retry_after)})
        if authenticator is not None and not router.is_exempt(path):
            if auth_failures is not None and auth_failures.is_blocked(client_ip):
                log.warning("blocking %s: too many failed authentication attempts", client_ip)
                return error_response(429, "too many failed authentication attempts", request_id, {"Retry-After": str(sec.auth_failure_window_seconds)})
            try:
                authenticator.authenticate(headers)
            except AuthError as exc:
                if auth_failures is not None:
                    await auth_failures.hit(client_ip)
                return error_response(exc.status_code, str(exc), request_id, {"WWW-Authenticate": "Bearer"})
        return None

    @app.api_route("/{full_path:path}", methods=HTTP_METHODS, include_in_schema=False)
    async def http_gateway(request: Request, full_path: str) -> Response:
        state = request.state
        path = request.scope["path"]
        if path.startswith(MANAGEMENT_PREFIX + "/") or path == MANAGEMENT_PREFIX:
            return error_response(404, "not found", state.request_id)
        route = router.match("api", request.headers.get("host"), path)
        if route is None:
            return error_response(404, "no route matches this request", state.request_id)
        rejected = await guard(state.request_id, state.client_ip, path, {k.lower(): v for k, v in request.headers.items()})
        if rejected is not None:
            return rejected
        return await proxy.forward(request, route)

    @app.websocket("/{full_path:path}")
    async def ws_gateway(websocket: WebSocket, full_path: str) -> None:
        state = websocket.state
        path = websocket.scope["path"]
        route = router.match("websocket", websocket.headers.get("host"), path)
        if route is None or path.startswith(MANAGEMENT_PREFIX):
            await websocket.close(code=1008)
            return
        rejected = await guard(state.request_id, state.client_ip, path, {k.lower(): v for k, v in websocket.headers.items()})
        if rejected is not None:
            await websocket.close(code=1008)
            return
        if not ws_connections.acquire(state.client_ip):
            log.warning("websocket limit reached for %s", state.client_ip)
            await websocket.close(code=1013)
            return
        try:
            await ws_proxy.handle(websocket, route)
        finally:
            ws_connections.release(state.client_ip)

    app.state.balancer = balancer
    app.state.monitor = monitor
    return app


def app_from_env() -> FastAPI:
    """uvicorn factory used by ``nexbackend start`` (works with multiple workers)."""
    path = os.environ.get("NEXBACKEND_CONFIG", "config.yml")
    cfg = load_config(path)
    setup_logging(
        level=cfg.logging.level,
        directory=cfg.log_dir,
        enabled=cfg.logging.enabled,
        access_log=cfg.logging.access_log,
        error_log=cfg.logging.error_log,
    )
    return create_app(cfg, management_token=read_token(cfg))
