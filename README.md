# NexBackend

**Developed by Nabil Rahman**
**Project: NexBackend**

NexBackend is a Python-powered API gateway, reverse proxy, load balancer and server-automation tool.
You describe your infrastructure in one `config.yml`; NexBackend validates it, configures Nginx and
Let's Encrypt on Ubuntu, and runs an asynchronous Python gateway that proxies HTTP and WebSocket
traffic to your backend instances with health-aware load balancing and automatic failover.

```bash
nexbackend init          # create a documented config.yml
nexbackend check         # validate config, dependencies, ports, DNS, permissions (changes nothing)
sudo nexbackend setup    # configure Nginx, routing, SSL and the gateway service
nexbackend status        # live gateway / backend status
```

> **Project status: v0.2.0.** The automated tests mock every Nginx, Certbot, apt and
> systemd command. Try `setup` on a disposable Ubuntu VM (`--dry-run` first) before using it in
> production. No performance figures are claimed; none have been benchmarked.

## Contents

[Features](#features) · [Architecture](#architecture) · [Requirements](#requirements) ·
[Installation](#installation) · [Configuration](#configuration-guide) · [Local development](#local-development-guide) ·
[Ubuntu production setup](#ubuntu-production-setup) · [Nginx automation](#nginx-automation) ·
[SSL](#certbot-and-ssl-setup) · [API gateway](#api-gateway-usage) · [WebSocket](#websocket-usage) ·
[Load balancing](#load-balancing-configuration) · [CLI reference](#cli-command-reference) ·
[Security](#security-guidance) · [Troubleshooting](#troubleshooting) · [Limitations](#limitations)

## Features

| Area | Status | Notes |
|---|---|---|
| YAML config with strict validation | Implemented | unknown keys rejected, cross-field checks, no code execution |
| HTTP reverse proxy | Implemented | streaming bodies, all common methods, query/body/headers preserved, multipart uploads, timeouts, 502/503/504/413/429 handling |
| WebSocket proxy | Implemented | handshake and subprotocol forwarding, text/binary, ping/pong, idle timeout, cleanup |
| Load balancing | Implemented | round robin, weighted round robin, least connections, IP hash; per-instance enable/disable |
| Health monitoring and failover | Implemented | active checks with thresholds, passive connect-failure detection, retry on another backend |
| Request / correlation IDs | Implemented | validated, propagated to backends, returned to clients |
| Header sanitising, trusted proxies | Implemented | see [Security](#security-guidance) |
| Rate limiting | Implemented | in-memory per worker; optional Redis (shared) |
| API-key / JWT (HMAC) auth | Implemented | optional; secrets from environment variables |
| Nginx install + managed config | Implemented | Ubuntu 22.04 / 24.04, ownership markers, backup, `nginx -t`, rollback |
| Domain ownership verification | Implemented | DNS TXT challenge required before Nginx/SSL changes |
| Let's Encrypt via Certbot | Implemented | HTTP-01 (webroot), DNS prerequisite checks, HTTPS redirect, renewal timer check |
| systemd service for the gateway | Implemented | unprivileged user, hardened unit |
| Backup / restore / rollback | Implemented | manifest + checksums, automatic rollback on failure |
| `setup --dry-run`, idempotent setup | Implemented | |
| DNS-01 / wildcard certificates | Planned | use certbot manually today |
| Other Linux distributions | Planned | unsupported systems fail safely |
| Metrics endpoint (Prometheus) | Planned | |
| Per-route rate limits | Planned | |
| TLS to backends, gRPC, raw TCP | Not planned for 0.x | |

## Architecture

```mermaid
flowchart LR
    C[Clients] -->|HTTP/HTTPS/WS| N[Nginx<br/>managed by NexBackend]
    N -->|loopback, sanitised headers| G[NexBackend gateway<br/>FastAPI + Uvicorn]
    G --> R{Router<br/>domain + path}
    R --> RL[Rate limit + auth]
    RL --> LB[Load balancer<br/>RR / WRR / LC / IP hash]
    LB --> B1[Backend 1]
    LB --> B2[Backend 2]
    LB --> B3[Backend N]
    H[Health monitor] -.checks.-> B1
    H -.checks.-> B2
    H -.checks.-> B3
    H -.marks healthy / unhealthy.-> LB
    CLI[nexbackend CLI] -->|setup| N
    CLI -->|issue / renew| CB[Certbot + Let's Encrypt]
    CB -.certificates.-> N
    CLI -->|backup / rollback| BK[(Backups)]
    CLI -->|status, loopback + token| G
```

Two modes, selected with `nginx.mode`:

- `gateway` (default): Nginx → Python gateway → backends. Gives health-aware balancing, retries, request IDs, rate limiting and authentication.
- `direct`: Nginx → backends using Nginx's own balancing (`least_conn`, `ip_hash`, weights). Simpler, but Nginx open source only detects failures passively.

The privileged server management (`managers/`, `core/engine.py`) is separate from the gateway
(`gateway/`, `balancing/`, `monitoring/`, `security/`), so the gateway can be developed and tested
without root. See [docs/architecture.md](docs/architecture.md).

## Requirements

- Python **3.12+**
- Server automation: **Ubuntu 22.04 or 24.04**, root privileges, systemd, public DNS records for your domains, ports 80/443 reachable from the internet (HTTP-01)
- The gateway alone runs on any OS with Python 3.12 (no root needed)
- Ubuntu 24.04 ships Python 3.12. On 22.04 install it from the deadsnakes PPA first.

## Installation

```bash
# from source (recommended while the project is unreleased)
git clone <your-repository-url> NexBackend && cd NexBackend
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"          # add ".[redis]" for the optional Redis rate limiter
nexbackend --version
```

Production install (Ubuntu): `sudo scripts/install_ubuntu.sh` installs into `/opt/nexbackend` and links `/usr/local/bin/nexbackend`.

## Configuration guide

`nexbackend init` writes a fully commented `config.yml` (also available as `config.yml.example`).
Sections: `project`, `gateway`, `domains`, `api`, `websocket`, `servers`, `load_balancer`, `nginx`,
`ssl`, `security`, `logging`, `backup`, `systemd`. A field-by-field reference is in
[docs/configuration.md](docs/configuration.md).

Important rules enforced at validation time:

- Every enabled domain must be mapped to `api.domain` and/or `websocket.domain`.
- `servers.strategy` must equal `load_balancer.algorithm` while the balancer is enabled.
- `ssl.auto_issue` requires `ssl.email` and `ssl.agree_tos: true`. You accept the Let's Encrypt terms yourself.
- Placeholder domains (`example.com`) block certificate issuance.
- Secrets are never stored in the file, only the names of environment variables that hold them.

## Local development guide

No root, no Nginx, no certificates:

```bash
pip install -e ".[dev]"
python scripts/run_local.py          # two mock backends (5000, 5001) + gateway on 8000
curl http://127.0.0.1:8000/api/echo/hello
curl http://127.0.0.1:8000/ws/ -i    # use a WebSocket client for /ws/...
nexbackend backends -c examples/local.yml
```

Run the tests (all system commands are mocked; nothing touches Nginx or Let's Encrypt):

```bash
pytest
```

The suite covers API forwarding (methods, queries, bodies, uploads, streaming), header handling,
WebSocket proxying, all four balancing algorithms, unhealthy-backend removal and recovery, failover,
configuration validation, Nginx rendering/apply/rollback, Certbot command construction, backups and
rollback, authentication, rate limiting and the setup engine (including dry run).

## Ubuntu production setup

```bash
sudo scripts/install_ubuntu.sh
sudo nexbackend init -c /etc/nexbackend/config.yml    # edit domains, email, backends
sudo chown root:nexbackend /etc/nexbackend 2>/dev/null || true
nexbackend check -c /etc/nexbackend/config.yml
sudo nexbackend setup -c /etc/nexbackend/config.yml --dry-run
sudo nexbackend setup -c /etc/nexbackend/config.yml
nexbackend status -c /etc/nexbackend/config.yml
```

Before `setup`: create DNS A/AAAA records for each domain, open ports 80 and 443 in your firewall
(NexBackend never changes firewall rules), and use absolute production paths for state and logs,
e.g. `project.state_directory: /var/lib/nexbackend` and `logging.directory: /var/log/nexbackend`.
Secrets go in `/etc/nexbackend/nexbackend.env` (mode `600`), loaded by the systemd unit.

What `setup` does, in order: validate config → check distribution → check permissions → detect port
conflicts → confirm domain authorization → **verify domain ownership via DNS TXT** → install packages (asks first) → write Nginx config
(HTTP + ACME) → install/start the gateway service → request certificates (only if DNS prerequisites
pass) → switch Nginx to HTTPS + redirect → verify the renewal timer → `nginx -t` + reload → verify
backends → save a report. Re-running it changes nothing that is already correct.

## Domain ownership verification

NexBackend will not touch Nginx or ask Let's Encrypt for a certificate for a domain you cannot prove
you control. This stops someone from pointing NexBackend at a domain that is not theirs.

```bash
nexbackend domains verify      # prints one TXT record per domain, and whether it is already published
```

Publish each record at your DNS provider, for example:

```
Name : _nexbackend-challenge.api.yourdomain.com
Type : TXT
Value: nexbackend-verify=<token printed by the command>
```

The token is an HMAC of the domain under a secret key stored in `state/verification.key`
(mode 600, never backed up), so it cannot be guessed and cannot be reused for another domain.
`setup` re-checks it every time; `--yes` skips prompts but **never** skips verification. Optional:
set `ssl.public_ip` to also require that the domain resolves to this server.

## Nginx automation

- Files are written to `nginx.conf_dir` (default `/etc/nginx/conf.d`) as `nexbackend-*.conf`, each starting with an ownership marker.
- Existing files without the marker are never overwritten while `preserve_existing_configs: true`. Unrelated sites are never touched.
- Before every change a backup is taken; the new config is validated with `nginx -t`; Nginx is reloaded only on success; any failure restores the previous files and re-validates.
- Generated: server blocks per domain, ACME challenge location, HTTP→HTTPS redirect, upload limits, timeouts, WebSocket upgrade headers (+ `map`), `X-Forwarded-*` overwrite, request IDs, a 404 for `/_nexbackend/`, upstream definitions.

## Certbot and SSL setup

NexBackend uses Certbot's webroot mode (HTTP-01), then generates and validates the HTTPS Nginx
configuration itself. Certificates are skipped, with a clear message, when DNS does not resolve (or
does not match `ssl.public_ip`). The `certbot.timer` renewal timer is verified and enabled; a deploy
hook reloads Nginx after renewals. Use `ssl.staging: true` while testing to avoid Let's Encrypt rate
limits. **HTTP-01 cannot issue wildcard certificates or work without public port 80; those need
DNS-01, which NexBackend does not automate.**

```bash
nexbackend ssl status
sudo nexbackend ssl renew --dry-run
```

## API gateway usage

Routes come from `api.paths` (`/api/*` = prefix match, otherwise exact). The original path, query
string and body are forwarded unchanged unless `api.strip_prefix` is set. Responses are streamed;
`Content-Encoding` is passed through untouched. Request bodies above `api.max_body_size` get `413`;
backend timeouts give `504`; unreachable backends are retried on another instance, then `502`; no
healthy backend gives `503` with `Retry-After`. Every response carries `X-Request-ID` and
`X-Correlation-ID`, which are also sent to the backend.

Optional gateway authentication (`security.api_key`, `security.jwt`) protects routes except
`security.auth_exempt_paths`.

## WebSocket usage

`websocket.paths` route to the same balancer. The gateway forwards the handshake (origin, cookies,
subprotocols), relays text and binary messages in both directions, enforces an idle timeout
(`websocket.timeout`), keeps connections alive with ping/pong, and cleans up both sides on
disconnect. Nginx receives the correct `Upgrade`/`Connection` configuration automatically. Browsers
cannot set custom headers on WebSockets, so API-key auth suits server-side clients; use cookies or
validate a token in your backend for browser clients.

## Load-balancing configuration

```yaml
servers:
  strategy: weighted_round_robin
  instances:
    - {name: backend-1, host: 127.0.0.1, port: 5000, weight: 3}
    - {name: backend-2, host: 127.0.0.1, port: 5001, weight: 1}
load_balancer: {enabled: true, algorithm: weighted_round_robin, automatic_failover: true}
```

`round_robin`, `weighted_round_robin` (smooth, like Nginx), `least_connections` (per weight),
`ip_hash` (sticky per client network; ignores weights). A load balancer **distributes traffic across
instances you already run; it does not add capacity.** NexBackend does not start your backends.

## CLI command reference

| Command | Purpose |
|---|---|
| `nexbackend init [--force]` | create a documented `config.yml` |
| `nexbackend check` | validate config, dependencies, ports, DNS, permissions |
| `nexbackend setup [--dry-run] [--yes] [--show-config]` | configure the server (sudo) |
| `nexbackend start [--service]` | run the gateway in the foreground, or start the systemd service |
| `nexbackend stop` / `restart` | control the systemd service |
| `nexbackend reload` | re-apply Nginx config and reload Nginx (gateway changes need `restart`) |
| `nexbackend status` | gateway, service, Nginx, renewal and backend health |
| `nexbackend logs [-n N] [-f] [--error]` | show access/error logs |
| `nexbackend domains` | domain → service mapping, DNS, certificate state |
| `nexbackend backends` | backend instances and health |
| `nexbackend ssl status` / `ssl renew [--dry-run]` | certificate status / renewal |
| `nexbackend backup [--label X] [--list]` | back up config and managed files |
| `nexbackend restore [ID] [--yes] [--backup-dir D]` | restore a backup (confirms first) |
| `nexbackend version` / `about` | version and branding |

Global options: `-c/--config PATH` (or `$NEXBACKEND_CONFIG`), `--no-banner`, `--version`, `--about`.

## Security guidance

See [SECURITY.md](SECURITY.md). Highlights: no shell from YAML; secrets only via environment
variables and always redacted in logs; client forwarding headers are replaced, not trusted; path
traversal blocked; management endpoint is loopback + token only and blocked in Nginx; TLS
verification is never disabled; private keys are never read or backed up; the firewall is never
changed; existing Nginx files are never overwritten without the ownership marker.

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `setup` stops at "Check Linux distribution" | not Ubuntu 22.04/24.04; the gateway still runs with `nexbackend start` |
| Certificate "NOT issued" | DNS missing or wrong (`ssl.public_ip`), port 80 closed, or Let's Encrypt rate limit (use `ssl.staging: true`) |
| `nginx -t rejected the configuration` | setup rolled back automatically; run `nexbackend setup --show-config --dry-run`; check other site configs |
| "refusing to overwrite … not managed by NexBackend" | a file with the same name exists; rename it or set `nginx.preserve_existing_configs: false` (a backup is made) |
| 503 `no healthy backend available` | all instances failed health checks; check `nexbackend backends` and your `/health` endpoint |
| 502 | backend refused connections; verify host/port |
| `status` says gateway not reachable | not running, or the state directory differs from the service's |
| WebSocket closes after a while | `websocket.timeout` (idle) reached; send application pings |
| `environment variable … is not set` | add it to `/etc/nexbackend/nexbackend.env` and restart |

## Limitations

- Ubuntu 22.04/24.04 only for server automation; Python 3.12+ required.
- HTTP-01 only; no wildcard certificates; DNS-01 is manual.
- In-memory rate limits are per worker process; use Redis to share them.
- Nginx `direct` mode has passive failure detection only.
- Retries happen only for connection failures, never mid-request.
- Backends are reached over plain HTTP/WS (no TLS to upstream).
- Gateway configuration changes need a service restart (no hot reload).
- Not benchmarked; no throughput or latency claims.

## License

MIT, see [LICENSE](LICENSE). Developed by Nabil Rahman.
