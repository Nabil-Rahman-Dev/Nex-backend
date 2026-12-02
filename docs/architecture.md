# Architecture

Developed by Nabil Rahman, project NexBackend.

## Layers

```
nexbackend/
  core/        config models, validator, setup engine, metadata store, exceptions
  gateway/     ASGI app, router, streaming proxy, WebSocket proxy, header sanitising, middleware
  balancing/   Backend model + four algorithms
  monitoring/  health monitor, status rendering
  security/    rate limiting, API-key/JWT auth, secret handling
  managers/    nginx, certbot, domain, systemd, package (privileged server management)
  backup/      backup manager, recovery and file transactions
  utils/       logger (JSON + redaction), safe subprocess runner, system probes
  devtools/    mock backend for local development and tests
```

The gateway layers never import the managers; the managers never import the gateway. The gateway
can run without root on any OS.

## HTTP request lifecycle

1. `RequestContextMiddleware` (pure ASGI, no buffering) resolves the real client IP, validates or mints `X-Request-ID`, and logs the request (path only, never the query) when it finishes.
2. `/_nexbackend/*` is handled locally or answered with 404. It is never proxied.
3. `Router` matches the path (and the host when `gateway.enforce_host`).
4. Rate limit (per client IP) and authentication run.
5. `ProxyService.forward`: reject unsafe paths, apply `strip_prefix` if configured, sanitise headers, enforce the body limit, ask the balancer for a backend and stream the request. A connection failure marks the backend and retries another one (max 3 attempts).
6. The response is streamed back unmodified (hop-by-hop headers removed, duplicate headers such as `Set-Cookie` preserved).

## WebSocket lifecycle

Same routing/guards, then the gateway connects to a backend *before* accepting the client (so a dead
backend yields a rejected handshake, not a silent hang), negotiates the subprotocol, and runs three tasks:
client→backend, backend→client and an idle watchdog. Whichever ends first cancels the rest; both sockets are closed and the balancer's connection count is released.

## Health model

`Backend.record_probe` implements the thresholds. The monitor checks once at startup (setting state
directly so dead backends never get traffic) and then every `interval` seconds. Connect failures seen
by the proxy count as passive failures; recovery always requires the configured number of successful active checks.

## Setup engine and safety

`SetupEngine` runs fixed steps in order and stops at the first hard failure. Nginx changes go through
`NginxManager.apply`: ownership check → `FileTransaction` snapshot (persistent backup when enabled,
temporary otherwise) → atomic writes → `nginx -t` → reload; any exception restores the snapshot and
re-validates. Certificates are issued in two phases: HTTP config with the ACME location first, HTTPS
config after the certificate exists. All system commands go through `CommandRunner`
(list arguments, `shell=False`, dry-run aware, injectable for tests).
