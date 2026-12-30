"""型付き設定をコンパイルし、実行モードごとに API 境界で検証する。"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, fields
from functools import lru_cache
from ipaddress import ip_address
from os import PathLike
from pathlib import Path
from typing import Any, Literal

from .contracts import decode, load_validators

Capability = Literal[
    "http1", "tls", "sse", "websocket", "basic_waf", "ip_rate_limit",
    "route_rate_limit", "systemd_workers",
]
Mode = Literal["http", "sse", "websocket"]
RateKey = Literal["global", "ip", "route"]
RuleAction = Literal["log", "deny"]
_CAPABILITIES = frozenset(("http1", "tls", "sse", "websocket"))
_MANAGED_CAPABILITIES = _CAPABILITIES | {
    "basic_waf", "ip_rate_limit", "route_rate_limit", "systemd_workers",
}
_CONTRACTS = Path(__file__).resolve().parents[2] / "contracts"
_WIRE_LIMIT = 1 << 20
_REFERENCE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_PATH_SEGMENT = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=:@-]+")


class ConfigError(ValueError):
    """設定データが不正。"""


class ConfigPolicyError(ConfigError):
    """指定された運用モードでは利用できない設定。"""


@dataclass(frozen=True, slots=True)
class TLS:
    certificate_ref: str
    key_ref: str


@dataclass(frozen=True, slots=True)
class Limits:
    body_bytes: int = 8 * 1024 * 1024
    in_flight_per_worker: int = 64
    long_lived_per_worker: int = 16
    queue_per_worker: int = 16
    queue_timeout_ms: int = 50
    stream_buffer_bytes: int = 64 * 1024


@dataclass(frozen=True, slots=True)
class Route:
    id: str
    prefix: str
    mode: Mode = "http"
    idle_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class Rate:
    keys: tuple[RateKey, ...]
    per_second: int
    burst: int


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    route: str
    methods: tuple[str, ...]
    action: RuleAction


@dataclass(frozen=True, slots=True)
class PostgreSQL:
    name: str
    upstream_ref: str
    env: str
    mode: Literal["session", "direct", "transaction"] = "session"
    max_connections: int = 4
    acquire_timeout_ms: int = 2000
    statement_timeout_ms: int = 5000


@dataclass(frozen=True, slots=True)
class SQLite:
    name: str
    path: str
    max_connections: int = 4
    busy_timeout_ms: int = 100


@dataclass(frozen=True, slots=True)
class ScyllaDB:
    name: str
    contact_points: tuple[str, ...]
    local_dc: str
    keyspace: str
    credentials_ref: str
    max_pending: int = 32
    request_timeout_ms: int = 2000


_DATABASE_TYPES = {PostgreSQL: "postgresql", SQLite: "sqlite", ScyllaDB: "scylladb"}


@dataclass(frozen=True, slots=True)
class Runtime:
    app: str
    workers: int = 1
    listen: str = "127.0.0.1:8443"
    hosts: tuple[str, ...] = ("localhost",)
    tls: TLS | None = None
    limits: Limits = field(default_factory=Limits)
    routes: tuple[Route, ...] = ()
    required_capabilities: tuple[Capability, ...] = ()
    rates: tuple[Rate, ...] = ()
    rules: tuple[Rule, ...] = ()
    databases: tuple[PostgreSQL | SQLite | ScyllaDB, ...] = ()


@lru_cache(maxsize=1)
def _validator():
    return load_validators(_CONTRACTS)["config"]


def is_reference(value: str) -> bool:
    """ASCII のモジュール・属性の参照形式を検査する。"""
    parts = value.split(":")
    return len(value) <= 256 and len(parts) == 2 and all(
        _REFERENCE.fullmatch(part) for part in parts
    )


def _listen_is_loopback(value: str) -> bool:
    host, _, port = value.rpartition(":")
    if host.startswith("[") and host.endswith("]") and ":" in host:
        host = host[1:-1]
    elif ":" in host:
        raise ConfigError("listen は IPv6 アドレスを角括弧で囲んでください")
    try:
        address = ip_address(host)
    except ValueError:
        raise ConfigError("listen は数値の IP アドレスとポートを指定してください") from None
    if int(port) > 65535:
        raise ConfigError("listen のポートは 0〜65535 で指定してください")
    return address.is_loopback


def _validate_prefix(prefix: str, index: int) -> None:
    if prefix == "/":
        return
    if prefix == "/__unifasty" or prefix.startswith("/__unifasty/"):
        raise ConfigPolicyError(f"routes[{index}].prefix に予約済みの経路は指定できません")
    segments = prefix[1:].removesuffix("/").split("/")
    if any(part in (".", "..") or not _PATH_SEGMENT.fullmatch(part) for part in segments):
        raise ConfigError(f"routes[{index}].prefix はリテラルのパス区画を指定してください")


def _validate_managed_policies(data: dict[str, Any], route_ids: set[str]) -> None:
    rule_ids = set()
    for index, rule in enumerate(data["rules"]):
        if rule["id"] in rule_ids:
            raise ConfigError(f"rules[{index}].id が重複しています")
        rule_ids.add(rule["id"])
        if rule["route"] not in route_ids:
            raise ConfigError(f"rules[{index}].route は宣言済みの経路 ID を指定してください")
        if len(set(rule["methods"])) != len(rule["methods"]):
            raise ConfigError(f"rules[{index}].methods に重複があります")

    rate_sets = set()
    for index, rate in enumerate(data["rates"]):
        keys = frozenset(rate["keys"])
        if len(keys) != len(rate["keys"]) or ("global" in keys and len(keys) > 1):
            raise ConfigError(f"rates[{index}].keys は global、ip、route、ip と route のいずれかです")
        if keys in rate_sets:
            raise ConfigError(f"rates[{index}].keys の組み合わせが重複しています")
        rate_sets.add(keys)


def _validate_databases(databases: dict[str, Any]) -> None:
    if sum(map(len, databases.values())) > 64:
        raise ConfigPolicyError("databases はプローブの上限である 64 接続名以下にしてください")
    names = set()
    for kind, items in databases.items():
        for index, item in enumerate(items):
            if item["name"] in names:
                raise ConfigError(f"databases.{kind}[{index}].name が重複しています")
            names.add(item["name"])

    variables = set()
    for index, item in enumerate(databases.get("postgresql", ())):
        if item["env"] in variables:
            raise ConfigError(f"databases.postgresql[{index}].env が重複しています")
        variables.add(item["env"])
        if item["mode"] == "transaction":
            raise ConfigPolicyError(f"databases.postgresql[{index}].mode の transaction は P6 の対象です")


def _validate_policy(data: dict[str, Any], *, managed: bool) -> None:
    if not is_reference(data["app"]):
        raise ConfigError("app は module:attribute 形式で指定してください")
    if not _listen_is_loopback(data["listen"]):
        raise ConfigPolicyError("listen はループバックアドレスを指定してください")
    if not managed and data["workers"] != 1:
        raise ConfigPolicyError("workers は P1 では 1 を指定してください")
    if managed and data["workers"] > 16:
        raise ConfigPolicyError("workers は P2 では 16 以下を指定してください")
    unsupported = () if managed else ("rates", "rules", "databases")
    for name in unsupported:
        if data.get(name):
            raise ConfigPolicyError(f"{name} は現在の運用モードでは空にしてください")
    if data["audit"]["required"] or "fasty_safety_baseline" in data["audit"]:
        raise ConfigPolicyError("audit は現在の運用モードでは required=false のみ指定できます")

    caps = data["required_capabilities"]
    available_caps = _MANAGED_CAPABILITIES if managed else _CAPABILITIES
    if not available_caps.issuperset(caps):
        raise ConfigPolicyError("required_capabilities には現在の運用モードの対応機能のみ指定してください")
    if len(set(caps)) != len(caps):
        raise ConfigError("required_capabilities に重複があります")
    if "tls" in caps and "tls" not in data:
        raise ConfigError("required_capabilities の tls には tls の設定が必要です")

    hosts = set()
    for index, host in enumerate(data["hosts"]):
        if not all(_HOST_LABEL.fullmatch(label) for label in host.split(".")):
            raise ConfigError(f"hosts[{index}] は DNS ホスト名または IPv4 を指定してください")
        if host.lower() in hosts:
            raise ConfigError(f"hosts[{index}] が重複しています")
        hosts.add(host.lower())

    ids = set()
    prefixes = set()
    for index, route in enumerate(data["routes"]):
        _validate_prefix(route["prefix"], index)
        if route["id"] in ids:
            raise ConfigError(f"routes[{index}].id が重複しています")
        if route["prefix"] in prefixes:
            raise ConfigError(f"routes[{index}].prefix が重複しています")
        ids.add(route["id"])
        prefixes.add(route["prefix"])
    if managed:
        _validate_managed_policies(data, ids)
        _validate_databases(data.get("databases", {}))

    limits = data["limits"]
    active = limits["in_flight_per_worker"] + limits["long_lived_per_worker"]
    buffer_size = limits["stream_buffer_bytes"]
    workers = data["workers"]
    if buffer_size < 1024:
        raise ConfigPolicyError("limits.stream_buffer_bytes は 1024 以上を指定してください")
    if workers * (active + limits["queue_per_worker"]) > 1024:
        raise ConfigPolicyError("limits の通常・長時間・待ちの枠は合計 1024 以下にしてください")
    if workers * 2 * active * buffer_size > 128 * 1024 * 1024:
        raise ConfigPolicyError("limits の双方向バッファ予算を 128 MiB 以下にしてください")


def _validate(data: Any, *, managed: bool) -> dict[str, Any]:
    error = next(_validator().iter_errors(data), None)
    if error is not None:
        location = "config"
        for part in error.absolute_path:
            location += f"[{part}]" if isinstance(part, int) else f".{part}"
        raise ConfigError(f"{location} が設定スキーマに適合しません")
    _validate_policy(data, managed=managed)
    return data


def compile_config(config: Runtime, *, managed: bool = False) -> dict[str, Any]:
    """型付き宣言を検証し、版 1 の JSON 互換データに変換する。"""
    if type(config) is not Runtime:
        raise ConfigError("config には Runtime を指定してください")
    for name in ("hosts", "routes", "required_capabilities", "rates", "rules"):
        value = getattr(config, name)
        if type(value) is not tuple:
            raise ConfigError(f"{name} は tuple で指定してください")
        if len(value) > _validator().schema["properties"][name]["maxItems"]:
            raise ConfigError(f"{name} が設定スキーマの件数上限を超えています")
    if type(config.limits) is not Limits:
        raise ConfigError("limits には Limits を指定してください")
    if config.tls is not None and type(config.tls) is not TLS:
        raise ConfigError("tls には TLS を指定してください")

    routes = []
    for index, route in enumerate(config.routes):
        if type(route) is not Route:
            raise ConfigError(f"routes[{index}] には Route を指定してください")
        item = {"id": route.id, "prefix": route.prefix, "mode": route.mode}
        if route.idle_seconds is not None:
            item["idle_seconds"] = route.idle_seconds
        routes.append(item)

    rates = []
    for index, rate in enumerate(config.rates):
        if type(rate) is not Rate or type(rate.keys) is not tuple:
            raise ConfigError(f"rates[{index}] には keys が tuple の Rate を指定してください")
        rates.append({"keys": list(rate.keys), "per_second": rate.per_second, "burst": rate.burst})

    rules = []
    for index, rule in enumerate(config.rules):
        if type(rule) is not Rule or type(rule.methods) is not tuple:
            raise ConfigError(f"rules[{index}] には methods が tuple の Rule を指定してください")
        rules.append({"id": rule.id, "route": rule.route, "methods": list(rule.methods), "action": rule.action})

    if type(config.databases) is not tuple or len(config.databases) > 64:
        raise ConfigError("databases には 64 件以下の tuple を指定してください")
    databases: dict[str, list[dict[str, Any]]] = {}
    for index, config_db in enumerate(config.databases):
        kind = _DATABASE_TYPES.get(type(config_db))
        if kind is None:
            raise ConfigError(f"databases[{index}] には DB 設定型を指定してください")
        item = {entry.name: getattr(config_db, entry.name) for entry in fields(config_db)}
        if type(config_db) is ScyllaDB:
            if type(config_db.contact_points) is not tuple:
                raise ConfigError(f"databases[{index}].contact_points には tuple を指定してください")
            item["contact_points"] = list(config_db.contact_points)
        databases.setdefault(kind, []).append(item)

    data = {
        "schema_version": 1,
        "app": config.app,
        "workers": config.workers,
        "listen": config.listen,
        "hosts": list(config.hosts),
        "limits": {item.name: getattr(config.limits, item.name) for item in fields(Limits)},
        "routes": routes,
        "rates": rates,
        "rules": rules,
        "audit": {"required": False},
        "required_capabilities": list(config.required_capabilities),
    }
    if config.tls is not None:
        data["tls"] = {"certificate_ref": config.tls.certificate_ref, "key_ref": config.tls.key_ref}
    if databases:
        data["databases"] = databases
    _validate(data, managed=managed)

    inferred = {"http1"}
    if config.tls is not None:
        inferred.add("tls")
    inferred.update(item["mode"] for item in routes if item["mode"] != "http")
    if config.workers > 1:
        inferred.add("systemd_workers")
    if rules:
        inferred.add("basic_waf")
    for rate in rates:
        inferred.update(f"{key}_rate_limit" for key in rate["keys"] if key != "global")
    data["required_capabilities"] = sorted(inferred.union(config.required_capabilities))
    return data


def load_config_bytes(data: bytes, *, managed: bool = False) -> dict[str, Any]:
    """検証済み署名と同じバイト列から設定を再検証する。"""
    try:
        value = decode(data)
    except ValueError:
        raise ConfigError("設定ファイルは 1 MiB 以下の UTF-8 JSON を指定してください") from None
    return _validate(value, managed=managed)


def load_config(path: str | PathLike[str], *, managed: bool = False) -> dict[str, Any]:
    """コンパイル済み JSON 設定を再検証する。Python モジュールは読み込まない。"""
    try:
        with Path(path).open("rb") as source:
            data = source.read(_WIRE_LIMIT + 1)
    except (OSError, ValueError):
        raise ConfigError("設定ファイルは 1 MiB 以下の UTF-8 JSON を指定してください") from None
    return load_config_bytes(data, managed=managed)
