# Configuration reference

`config.yml.example` is the annotated source of truth. Unknown keys are rejected.

| Section.key | Default | Meaning |
|---|---|---|
| project.environment | production | development / staging / production |
| project.state_directory | state | management token, setup report, SQLite metadata |
| gateway.host / port | 127.0.0.1 / 8000 | gateway bind address |
| gateway.workers | 2 | uvicorn workers (health state and in-memory rate limits are per worker) |
| gateway.timeout | 60 | default upstream timeout (s) |
| gateway.max_connections | 200 | upstream pool size per worker |
| gateway.enforce_host | automatic | see below |
| domains[].name / enabled / ssl | - / true / true | managed domains |
| api.enabled / domain / paths | true / - / [/api/*] | `domain` accepts one name or a list |
| api.timeout / max_body_size | 60 / 100mb | `413` above the limit |
| api.strip_prefix | unset | explicit rewrite, e.g. `/api` |
| websocket.* | disabled by default in code, enabled in the example | `timeout` is an idle timeout |
| servers.strategy | round_robin | must equal `load_balancer.algorithm` while enabled |
| servers.health_check.* | enabled, /health, 10s, 5s, 3, 2 | `timeout <= interval` |
| servers.instances[] | required | name, host, port, weight (1-100), enabled |
| load_balancer.algorithm | round_robin | round_robin, weighted_round_robin, least_connections, ip_hash |
| load_balancer.automatic_failover | true | route only to healthy instances |
| nginx.mode | gateway | `gateway` or `direct` |
| nginx.auto_install / auto_configure / auto_reload | true | each step can be disabled |
| nginx.preserve_existing_configs | true | never take over unmanaged files |
| ssl.email / agree_tos | - / false | required for issuance; you accept the terms |
| ssl.auto_issue / auto_renew / redirect_https | true | |
| ssl.staging / hsts / public_ip | false / false / unset | testing CA, HSTS opt-in, DNS target check |
| verification.enabled / record_prefix / resolvers / timeout | true / _nexbackend-challenge / system / 3 | DNS TXT ownership proof required by `setup` |
| gateway.max_concurrent_requests | 1000 | per-worker concurrency cap (503 above it) |
| gateway.enforce_host | automatic | true when Nginx is managed; set explicitly to override |
| security.max_ws_connections_per_ip | 50 | simultaneous WebSockets per client IP |
| security.auth_max_failures / auth_failure_window_seconds | 10 / 300 | lock-out after repeated failed authentication |
| security.rate_limit.* | enabled, 100 per 60s | `redis_url_env` for shared limits |
| security.trusted_proxies | [127.0.0.1] | only these may supply `X-Forwarded-For` |
| security.api_key / jwt | disabled | secrets read from the named environment variables |
| logging.* | INFO, `logs` | `access.log` and `error.log` (JSON lines) |
| backup.* | enabled, `backups`, keep 10 | |
| systemd.* | enabled, nexbackend | service name, user, group |

Relative directories resolve against the directory containing `config.yml`.
