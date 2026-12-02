# Changelog

All notable changes to NexBackend are documented here. Developed by Nabil Rahman.

## [Unreleased]

### Security
- **Auth-exempt prefix bypass via encoded slashes**: `is_safe_path` did not decode `%2f`, so a request such as `/api/public/..%2fadmin` was judged on the decoded path by the auth-exempt check (matching `/api/public/*`, authentication skipped) while the backend received the raw path. Dot-segments are now detected after repeated percent-decoding (also covering `%252e%252e`), and such requests get `400`. Encoded slashes inside a single path parameter remain allowed.

### Fixed
- **Chunked uploads lost their body**: request body presence was computed after hop-by-hop headers (including `Transfer-Encoding`) were stripped, so `Transfer-Encoding: chunked` requests reached the backend empty. It is now computed from the original request headers.
- A backend closing a pooled keep-alive connection no longer causes an immediate 502 for `GET`/`HEAD`/`OPTIONS` requests without a body; the request is replayed once. Other methods are never replayed.
- Mock backend no longer sends a body with `204`/`304`/`1xx` responses (it corrupted the connection).
- Test harness starts uvicorn with `proxy_headers=False`, matching production, so trusted-proxy tests no longer depend on uvicorn's default.

## [0.2.0] - Domain verification and security hardening

### Added
- **Domain ownership verification**: `setup` refuses to configure Nginx or request certificates until a DNS TXT record (`_nexbackend-challenge.<domain>`) with a server-secret HMAC token is published. New command `nexbackend domains verify`; `check` reports verification status. Built-in standard-library DNS TXT client.
- Gateway hardening: per-IP WebSocket connection cap, lock-out after repeated failed API-key/JWT attempts, global concurrency limit, automatic Host enforcement when Nginx is managed.
- Nginx hardening: slow-client (slowloris) timeouts and header-buffer limits.
- systemd hardening: empty capability set, private devices, read-only home, namespace/address-family restrictions.

## [0.1.0] - Initial release

### Added
- YAML configuration with strict validation (`nexbackend init`, `check`).
- Asynchronous streaming HTTP reverse proxy and WebSocket proxy (FastAPI, HTTPX, websockets).
- Load balancing: round robin, weighted round robin, least connections, IP hash; health-aware routing and automatic failover.
- Active health monitoring with failure/recovery thresholds.
- Header sanitising at the trusted-proxy boundary, request/correlation IDs, request-size limits, rate limiting (in-memory; optional Redis), optional API-key and JWT (HMAC) authentication.
- Ubuntu 22.04/24.04 automation: Nginx install and managed configuration, Let's Encrypt (Certbot, HTTP-01) issuance, HTTPS redirect, renewal timer check, systemd service.
- Backups with manifests, rollback on failed `nginx -t` / reload, `backup` and `restore` commands.
- `setup --dry-run`, idempotent setup, setup report.
- Local development mode with mock backends; pytest suite with mocked system commands; GitHub Actions workflow.
