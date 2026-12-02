"""Configuration models for NexBackend (Pydantic v2).

Every field is validated; unknown keys are rejected so typos never silently
change behaviour. Nothing in the configuration is ever executed.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, ValidationError, field_validator, model_validator

from nexbackend.core.exceptions import ConfigError

MAX_CONFIG_BYTES = 1_048_576

HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$")
INTERNAL_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
PATH_PATTERN_RE = re.compile(r"^/[A-Za-z0-9._~/\-]*\*?$")
PREFIX_RE = re.compile(r"^/[A-Za-z0-9._~/\-]*[A-Za-z0-9._~\-]$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SIZE_RE = re.compile(r"^(\d+)\s*([kmg]?)b?$", re.I)
SERVICE_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,40}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")

Algorithm = Literal["round_robin", "weighted_round_robin", "least_connections", "ip_hash"]
_ALGORITHM_ALIASES = {
    "roundrobin": "round_robin",
    "weighted": "weighted_round_robin",
    "wrr": "weighted_round_robin",
    "leastconn": "least_connections",
    "least_conn": "least_connections",
    "iphash": "ip_hash",
}


def parse_size(value: str) -> int:
    """Parse '100mb' / '512k' / '1g' / '1048576' into bytes."""
    match = SIZE_RE.match(str(value).strip())
    if not match:
        raise ValueError(f"invalid size {value!r}; use e.g. 10mb, 512k, 1g")
    number, unit = int(match.group(1)), match.group(2).lower()
    size = number * {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[unit]
    if size <= 0:
        raise ValueError("size must be greater than zero")
    if size > 10 * 1024**3:
        raise ValueError("size must not exceed 10 GiB")
    return size


def to_nginx_size(value: str) -> str:
    size = parse_size(value)
    for suffix, factor in (("g", 1024**3), ("m", 1024**2), ("k", 1024)):
        if size % factor == 0:
            return f"{size // factor}{suffix}"
    return str(size)


def _normalize_algorithm(value: object) -> object:
    if isinstance(value, str):
        key = value.strip().lower().replace("-", "_").replace(" ", "_")
        return _ALGORITHM_ALIASES.get(key, key)
    return value


def _check_path_pattern(pattern: str) -> str:
    if not PATH_PATTERN_RE.match(pattern) or ".." in pattern or "//" in pattern:
        raise ValueError(
            f"invalid path pattern {pattern!r}: it must start with '/', may only end with one '*', "
            "and may only contain letters, digits and . _ ~ - /"
        )
    return pattern


def _check_host(value: str) -> str:
    value = value.strip().lower()
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    if INTERNAL_HOST_RE.match(value):
        return value
    raise ValueError(f"invalid host {value!r}: use an IP address or a plain hostname (no scheme, port or path)")


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProjectConfig(_Base):
    name: str = Field("NexBackend", min_length=1, max_length=64)
    developer: str = Field("Nabil Rahman", min_length=1, max_length=64)
    environment: Literal["development", "staging", "production"] = "production"
    state_directory: str = "state"


class GatewayConfig(_Base):
    host: str = "127.0.0.1"
    port: int = Field(8000, ge=1, le=65535)
    workers: int = Field(2, ge=1, le=64)
    timeout: float = Field(60, gt=0, le=3600)
    max_connections: int = Field(200, ge=10, le=10000)
    max_concurrent_requests: int = Field(1000, ge=10, le=100000)
    enforce_host: bool | None = None  # None: enforced automatically when Nginx is managed

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        return _check_host(v)


class DomainConfig(_Base):
    name: str
    enabled: bool = True
    ssl: bool = True

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip().lower()
        if not HOSTNAME_RE.match(v):
            raise ValueError(f"invalid domain name {v!r} (expected something like api.example.com)")
        return v


class _ServiceConfig(_Base):
    enabled: bool = True
    domain: list[str] | None = None
    paths: list[str] = Field(min_length=1)
    timeout: float = Field(60, gt=0, le=86400)
    strip_prefix: str | None = None

    @field_validator("domain", mode="before")
    @classmethod
    def _listify(cls, v: object) -> object:
        if v is None:
            return None
        return [v] if isinstance(v, str) else v

    @field_validator("domain")
    @classmethod
    def _domains(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        out = []
        for item in v:
            item = item.strip().lower()
            if not HOSTNAME_RE.match(item):
                raise ValueError(f"invalid domain name {item!r}")
            out.append(item)
        if len(set(out)) != len(out):
            raise ValueError("duplicate domain in list")
        return out

    @field_validator("paths")
    @classmethod
    def _paths(cls, v: list[str]) -> list[str]:
        for p in v:
            _check_path_pattern(p)
        if len(set(v)) != len(v):
            raise ValueError("duplicate path pattern")
        return v

    @field_validator("strip_prefix")
    @classmethod
    def _strip(cls, v: str | None) -> str | None:
        if v is not None and (not PREFIX_RE.match(v) or ".." in v or "//" in v):
            raise ValueError("strip_prefix must look like /api (no trailing slash or wildcard)")
        return v

    @property
    def domains(self) -> list[str]:
        return self.domain or []


class ApiConfig(_ServiceConfig):
    paths: list[str] = Field(default_factory=lambda: ["/api/*"], min_length=1)
    max_body_size: str = "100mb"

    @field_validator("max_body_size")
    @classmethod
    def _size(cls, v: str) -> str:
        parse_size(v)
        return v

    @property
    def max_body_bytes(self) -> int:
        return parse_size(self.max_body_size)


class WebsocketConfig(_ServiceConfig):
    paths: list[str] = Field(default_factory=lambda: ["/ws/*"], min_length=1)
    timeout: float = Field(3600, gt=0, le=86400)
    max_message_bytes: int = Field(1_048_576, ge=1024, le=64 * 1024 * 1024)


class HealthCheckConfig(_Base):
    enabled: bool = True
    path: str = "/health"
    interval: float = Field(10, ge=0.1, le=3600)
    timeout: float = Field(5, ge=0.1, le=300)
    unhealthy_threshold: int = Field(3, ge=1, le=100)
    healthy_threshold: int = Field(2, ge=1, le=100)

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        if not re.match(r"^/[A-Za-z0-9._~/\-]*$", v) or ".." in v:
            raise ValueError("health check path must start with '/' and contain only safe characters")
        return v

    @model_validator(mode="after")
    def _timeout_le_interval(self) -> HealthCheckConfig:
        if self.timeout > self.interval:
            raise ValueError("health_check.timeout must not exceed health_check.interval")
        return self


class InstanceConfig(_Base):
    name: str
    host: str
    port: int = Field(ge=1, le=65535)
    weight: int = Field(1, ge=1, le=100)
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not NAME_RE.match(v):
            raise ValueError("instance name may only contain letters, digits, '_', '.', '-'")
        return v

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        return _check_host(v)


class ServersConfig(_Base):
    strategy: Algorithm = "round_robin"
    health_check: HealthCheckConfig = Field(default_factory=HealthCheckConfig)
    instances: list[InstanceConfig] = Field(min_length=1)

    @field_validator("strategy", mode="before")
    @classmethod
    def _strategy(cls, v: object) -> object:
        return _normalize_algorithm(v)


class LoadBalancerConfig(_Base):
    enabled: bool = True
    algorithm: Algorithm = "round_robin"
    automatic_failover: bool = True

    @field_validator("algorithm", mode="before")
    @classmethod
    def _algorithm(cls, v: object) -> object:
        return _normalize_algorithm(v)


class NginxConfig(_Base):
    enabled: bool = True
    auto_install: bool = True
    auto_configure: bool = True
    auto_reload: bool = True
    preserve_existing_configs: bool = True
    mode: Literal["gateway", "direct"] = "gateway"
    conf_dir: str = "/etc/nginx/conf.d"
    acme_webroot: str = "/var/www/nexbackend-acme"
    ipv6: bool = True

    @field_validator("conf_dir", "acme_webroot")
    @classmethod
    def _abs(cls, v: str) -> str:
        if not v.startswith("/") or re.search(r"[\s;{}\"'$\\]", v) or ".." in v:
            raise ValueError("must be an absolute path without spaces or special characters")
        return v


class SslConfig(_Base):
    enabled: bool = True
    provider: Literal["letsencrypt"] = "letsencrypt"
    tool: Literal["certbot"] = "certbot"
    email: str | None = None
    auto_install: bool = True
    auto_issue: bool = True
    auto_renew: bool = True
    agree_tos: bool = False
    redirect_https: bool = True
    staging: bool = False
    hsts: bool = False
    public_ip: str | None = None
    live_dir: str = "/etc/letsencrypt/live"

    @field_validator("email")
    @classmethod
    def _email(cls, v: str | None) -> str | None:
        if v is not None and not EMAIL_RE.match(v):
            raise ValueError("invalid email address")
        return v

    @field_validator("public_ip")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        if v is not None:
            ipaddress.ip_address(v)
        return v

    @field_validator("live_dir")
    @classmethod
    def _live(cls, v: str) -> str:
        if not v.startswith("/") or re.search(r"[\s;{}\"'$\\]", v) or ".." in v:
            raise ValueError("must be an absolute path without spaces or special characters")
        return v


class VerificationConfig(_Base):
    enabled: bool = True
    record_prefix: str = "_nexbackend-challenge"
    resolvers: list[str] = Field(default_factory=list)
    timeout: float = Field(3.0, ge=0.5, le=10)

    @field_validator("record_prefix")
    @classmethod
    def _prefix(cls, v: str) -> str:
        v = v.strip().lower()
        if not re.match(r"^_?[a-z0-9][a-z0-9-]{0,40}$", v):
            raise ValueError("record_prefix may only contain letters, digits and '-' (optionally starting with '_')")
        return v

    @field_validator("resolvers")
    @classmethod
    def _resolvers(cls, v: list[str]) -> list[str]:
        for item in v:
            ipaddress.ip_address(item)
        return v


class RateLimitConfig(_Base):
    enabled: bool = True
    requests: int = Field(100, ge=1, le=1_000_000)
    window_seconds: int = Field(60, ge=1, le=86400)
    redis_url_env: str | None = None


class ApiKeyConfig(_Base):
    enabled: bool = False
    header: str = "X-API-Key"
    keys_env: str = "NEXBACKEND_API_KEYS"

    @field_validator("header")
    @classmethod
    def _header(cls, v: str) -> str:
        if not HEADER_NAME_RE.match(v):
            raise ValueError("invalid header name")
        return v


class JwtConfig(_Base):
    enabled: bool = False
    secret_env: str = "NEXBACKEND_JWT_SECRET"
    algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    issuer: str | None = None
    audience: str | None = None
    leeway_seconds: int = Field(10, ge=0, le=300)


class SecurityConfig(_Base):
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)
    trusted_proxies: list[str] = Field(default_factory=lambda: ["127.0.0.1"])
    api_key: ApiKeyConfig = Field(default_factory=ApiKeyConfig)
    jwt: JwtConfig = Field(default_factory=JwtConfig)
    auth_exempt_paths: list[str] = Field(default_factory=list)
    max_ws_connections_per_ip: int = Field(50, ge=1, le=10000)
    auth_max_failures: int = Field(10, ge=1, le=1000)
    auth_failure_window_seconds: int = Field(300, ge=10, le=86400)

    @field_validator("trusted_proxies")
    @classmethod
    def _proxies(cls, v: list[str]) -> list[str]:
        out = []
        for item in v:
            net = ipaddress.ip_network(item, strict=False)
            if net.prefixlen == 0:
                raise ValueError(f"{item} would trust every address as a proxy; list specific proxies instead")
            out.append(str(net))
        return out

    @field_validator("auth_exempt_paths")
    @classmethod
    def _exempt(cls, v: list[str]) -> list[str]:
        return [_check_path_pattern(p) for p in v]


class LoggingConfig(_Base):
    enabled: bool = True
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    access_log: bool = True
    error_log: bool = True
    directory: str = "logs"

    @field_validator("level", mode="before")
    @classmethod
    def _level(cls, v: object) -> object:
        return v.upper() if isinstance(v, str) else v


class BackupConfig(_Base):
    enabled: bool = True
    directory: str = "backups"
    before_changes: bool = True
    keep_last: int = Field(10, ge=1, le=1000)


class SystemdConfig(_Base):
    enabled: bool = True
    service_name: str = "nexbackend"
    user: str = "nexbackend"
    group: str = "nexbackend"

    @field_validator("service_name")
    @classmethod
    def _svc(cls, v: str) -> str:
        if not SERVICE_RE.match(v):
            raise ValueError("invalid systemd service name")
        return v

    @field_validator("user", "group")
    @classmethod
    def _user(cls, v: str) -> str:
        if not USER_RE.match(v):
            raise ValueError("invalid user/group name")
        return v


class NexBackendConfig(_Base):
    project: ProjectConfig = Field(default_factory=ProjectConfig)
    gateway: GatewayConfig = Field(default_factory=GatewayConfig)
    domains: list[DomainConfig] = Field(default_factory=list)
    api: ApiConfig = Field(default_factory=ApiConfig)
    websocket: WebsocketConfig = Field(default_factory=lambda: WebsocketConfig(enabled=False))
    servers: ServersConfig
    load_balancer: LoadBalancerConfig = Field(default_factory=LoadBalancerConfig)
    nginx: NginxConfig = Field(default_factory=NginxConfig)
    ssl: SslConfig = Field(default_factory=SslConfig)
    verification: VerificationConfig = Field(default_factory=VerificationConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    backup: BackupConfig = Field(default_factory=BackupConfig)
    systemd: SystemdConfig = Field(default_factory=SystemdConfig)

    _base_dir: Path = PrivateAttr(default_factory=Path.cwd)
    _config_path: Path | None = PrivateAttr(default=None)

    # -- cross-field validation ---------------------------------------------
    @model_validator(mode="after")
    def _cross_validate(self) -> NexBackendConfig:
        errs: list[str] = []
        names = [d.name for d in self.domains]
        if len(set(names)) != len(names):
            errs.append("domains: duplicate domain names")
        enabled = [d for d in self.domains if d.enabled]
        needs_domains = self.nginx.enabled or self.ssl.enabled
        if needs_domains and not enabled:
            errs.append("at least one enabled entry under 'domains' is required when nginx or ssl is enabled")
        if not (self.api.enabled or self.websocket.enabled):
            errs.append("at least one of 'api' or 'websocket' must be enabled")

        known = {d.name for d in enabled}
        mapped: set[str] = set()
        for label, svc in (("api", self.api), ("websocket", self.websocket)):
            if not svc.enabled:
                continue
            if needs_domains and not svc.domains:
                errs.append(f"{label}.domain is required when nginx or ssl is enabled")
            for dom in svc.domains:
                if (needs_domains or self.domains) and dom not in known:
                    errs.append(f"{label}.domain '{dom}' is not listed (and enabled) under 'domains'")
                mapped.add(dom)
        if needs_domains:
            for d in enabled:
                if d.name not in mapped:
                    errs.append(f"domain '{d.name}' is not mapped to any enabled service (api.domain / websocket.domain)")

        if self.api.enabled and self.websocket.enabled:
            shared = (set(self.api.domains) & set(self.websocket.domains)) or (not self.api.domains and not self.websocket.domains)
            if shared and set(self.api.paths) & set(self.websocket.paths):
                errs.append("api.paths and websocket.paths overlap on the same domain; routing would be ambiguous")

        inst = self.servers.instances
        iname = [i.name for i in inst]
        if len(set(iname)) != len(iname):
            errs.append("servers.instances: duplicate instance names")
        addr = [(i.host, i.port) for i in inst]
        if len(set(addr)) != len(addr):
            errs.append("servers.instances: duplicate host:port")
        if not any(i.enabled for i in inst):
            errs.append("servers.instances: at least one instance must be enabled")
        for i in inst:
            if i.enabled and i.port == self.gateway.port and i.host in {"127.0.0.1", "localhost", self.gateway.host}:
                errs.append(f"instance '{i.name}' uses the gateway's own address {i.host}:{i.port}; this would loop")

        if self.load_balancer.enabled and self.servers.strategy != self.load_balancer.algorithm:
            errs.append(
                f"servers.strategy ({self.servers.strategy}) must match load_balancer.algorithm "
                f"({self.load_balancer.algorithm}) while the load balancer is enabled"
            )
        if self.ssl.enabled and self.ssl.auto_issue:
            if not self.ssl.email:
                errs.append("ssl.email is required when ssl.auto_issue is true (Let's Encrypt registration email)")
            if not self.ssl.agree_tos:
                errs.append("ssl.agree_tos must be true to request certificates (you must accept the Let's Encrypt terms yourself)")
        if errs:
            raise ValueError("\n".join(errs))
        return self

    # -- helpers --------------------------------------------------------------
    @property
    def base_dir(self) -> Path:
        return self._base_dir

    @property
    def config_path(self) -> Path | None:
        return self._config_path

    def bind(self, base_dir: Path, config_path: Path | None = None) -> NexBackendConfig:
        self._base_dir = base_dir
        self._config_path = config_path
        return self

    def resolve_path(self, value: str) -> Path:
        p = Path(value).expanduser()
        return p if p.is_absolute() else self._base_dir / p

    @property
    def state_dir(self) -> Path:
        return self.resolve_path(self.project.state_directory)

    @property
    def log_dir(self) -> Path:
        return self.resolve_path(self.logging.directory)

    @property
    def backup_dir(self) -> Path:
        return self.resolve_path(self.backup.directory)

    def enabled_domains(self) -> list[DomainConfig]:
        return [d for d in self.domains if d.enabled]

    def ssl_domains(self) -> list[str]:
        if not self.ssl.enabled:
            return []
        return [d.name for d in self.enabled_domains() if d.ssl]

    def services_for(self, domain: str) -> list[str]:
        out = []
        if self.api.enabled and domain in self.api.domains:
            out.append("api")
        if self.websocket.enabled and domain in self.websocket.domains:
            out.append("websocket")
        return out

    @property
    def host_enforced(self) -> bool:
        """Whether the gateway only routes requests whose Host matches the service domain."""
        return self.nginx.enabled if self.gateway.enforce_host is None else self.gateway.enforce_host

    def effective_algorithm(self) -> str:
        return self.load_balancer.algorithm if self.load_balancer.enabled else "round_robin"


# -- loading ----------------------------------------------------------------
def format_validation_error(exc: ValidationError) -> list[str]:
    messages: list[str] = []
    for err in exc.errors():
        loc = ""
        for part in err.get("loc", ()):
            loc += f"[{part}]" if isinstance(part, int) else (f".{part}" if loc else str(part))
        msg = str(err.get("msg", "invalid value"))
        if msg.startswith("Value error, "):
            msg = msg[len("Value error, "):]
        for line in msg.splitlines():
            messages.append(f"{loc}: {line}" if loc else line)
    return messages


def parse_config(data: object, base_dir: Path | None = None, config_path: Path | None = None) -> NexBackendConfig:
    if not isinstance(data, dict):
        raise ConfigError("the top level of config.yml must be a mapping of sections")
    try:
        cfg = NexBackendConfig.model_validate(data)
    except ValidationError as exc:
        issues = format_validation_error(exc)
        raise ConfigError(f"invalid configuration ({len(issues)} problem(s))", issues) from exc
    return cfg.bind(base_dir or Path.cwd(), config_path)


def load_config(path: str | Path) -> NexBackendConfig:
    p = Path(path).expanduser()
    if not p.is_file():
        raise ConfigError(f"configuration file not found: {p} (run `nexbackend init` to create one)")
    if p.stat().st_size > MAX_CONFIG_BYTES:
        raise ConfigError(f"configuration file is larger than {MAX_CONFIG_BYTES} bytes")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {p}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{p} is not valid UTF-8") from exc
    return parse_config({} if data is None else data, p.resolve().parent, p.resolve())
