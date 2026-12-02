# Security policy

NexBackend was developed by Nabil Rahman. It runs privileged operations (`nexbackend setup` needs root), so security reports are taken seriously.

## Reporting a vulnerability

Please do **not** open a public issue for security problems. Use GitHub's private
"Report a vulnerability" feature on the repository (Security tab) and include steps to reproduce,
the affected version and the impact. If that is unavailable, contact the maintainer privately.

## Security model

- **No shell from YAML.** Configuration values are validated and never executed. All system commands are fixed argument lists run with `shell=False`.
- **Strict validation.** Unknown keys, malformed domains, paths, hosts and sizes are rejected before any change is made. Values rendered into Nginx/systemd files are re-checked against an allow-list.
- **Secrets stay out of config.** API keys, the JWT secret and a Redis URL are read from environment variables named in `config.yml`. Logs and error messages are redacted (passwords, tokens, `Authorization`, private keys, URL credentials). Access logs omit query strings.
- **Forwarding headers.** Client-supplied `X-Forwarded-*`, `X-Real-IP` and `Forwarded` are removed and recomputed from the real TCP peer. A forwarded chain is honoured only from `security.trusted_proxies`. Nginx overwrites `X-Forwarded-For` with `$remote_addr`.
- **Path safety.** Dot-segments (including `%2e`), backslashes and control characters are rejected so a route such as `/api/*` cannot be used to reach other backend paths.
- **Management endpoint.** `/_nexbackend/status` requires loopback, no proxy headers and a random bearer token stored in a `0600` file. Nginx also returns 404 for `/_nexbackend/`.
- **Domain ownership.** NexBackend configures Nginx and requests certificates only for domains whose ownership was proven through a DNS TXT challenge (HMAC token from a server-local secret key).
- **Abuse limits.** Rate limiting per IP, a per-IP WebSocket connection cap, lock-out after repeated failed authentication, a global concurrency limit, request/body size limits, slow-client timeouts in Nginx, and automatic Host-header enforcement when Nginx is managed.
- **Certificates.** TLS verification is never disabled. NexBackend never reads or backs up private keys, never accepts the Let's Encrypt terms on your behalf (`ssl.agree_tos` must be set by you) and never asks for an email password.
- **Safe changes.** Existing Nginx files are never overwritten unless NexBackend created them (ownership marker). Every change is backed up, validated with `nginx -t`, and rolled back if validation or reload fails.
- **Least privilege.** The gateway runs as an unprivileged system user with `NoNewPrivileges`. The firewall is never changed automatically.
- **Local development needs no root.**

## Operator checklist

1. Bind the gateway to `127.0.0.1` when Nginx fronts it.
2. Keep `config.yml` at mode `640` and the environment file at `600`.
3. Open ports 80/443 yourself (NexBackend will not).
4. Enable gateway authentication or authenticate inside your backends.
5. Only manage domains you own; `setup` asks you to confirm.
6. Test on a disposable Ubuntu VM before production.
