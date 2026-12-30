"""標準 DB の設定型とワーカーごとの接続管理。"""

from __future__ import annotations

import asyncio
import os
import re
import stat
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from threading import Event, Thread
from typing import Any

from ..config import ConfigPolicyError, PostgreSQL, ScyllaDB, SQLite
from ..contracts import decode

__all__ = ["DBRegistry", "PostgreSQL", "SQLite", "ScyllaDB", "validate_budgets"]

_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_MAX_SECRET = 16 * 1024
_MAX_CA = 1024 * 1024
_MAX_JSON_INT = 9007199254740991
_PG_HEALTH_INTERVAL = 15


class DatabaseLifecycleError(RuntimeError):
    """秘密を含まない DB ライフサイクルの失敗。"""


def validate_budgets(
    current_config: dict | None, candidate_config: dict, budgets: Mapping[str, int],
) -> dict[str, int]:
    """同時に常駐する世代の接続枠・未完了枠を DB 名単位で検査する。"""
    reservations: dict[str, int] = {}
    kinds: dict[str, str] = {}
    for config in (current_config, candidate_config):
        if config is None:
            continue
        for kind, items in config.get("databases", {}).items():
            field = "max_pending" if kind == "scylladb" else "max_connections"
            for item in items:
                name = item["name"]
                if kinds.setdefault(name, kind) != kind:
                    raise ConfigPolicyError("世代間で DB 名の種別を変更できません")
                reservations[name] = reservations.get(name, 0) + config["workers"] * item[field]
    for name, reserved in reservations.items():
        capacity = budgets.get(name)
        if type(capacity) is not int or not reserved <= capacity <= _MAX_JSON_INT:
            raise ConfigPolicyError(f"databases.{name} の二世代分の容量が不足または未申告です")
    return reservations


def _open_credential(root: Path | None, ref: str, size_limit: int) -> tuple[Path, int]:
    if root is None or not root.is_absolute() or not _REF.fullmatch(ref):
        raise DatabaseLifecycleError("DB の資格情報参照が不正です")
    path = root / ref
    if path.is_symlink():
        raise DatabaseLifecycleError("DB の資格情報には通常ファイルが必要です")
    descriptor = os.open(
        path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
    )
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or not 1 <= metadata.st_size <= size_limit
            or (os.name == "posix" and metadata.st_mode & 0o077)
        ):
            raise DatabaseLifecycleError("DB の資格情報の種類、権限またはサイズが不正です")
    except BaseException:
        os.close(descriptor)
        raise
    return path, descriptor


def _read_credential(root: Path | None, ref: str) -> bytes:
    _, descriptor = _open_credential(root, ref, _MAX_SECRET)
    with os.fdopen(descriptor, "rb") as source:
        data = source.read(_MAX_SECRET + 1)
    if not 1 <= len(data) <= _MAX_SECRET:
        raise DatabaseLifecycleError("DB の資格情報のサイズが不正です")
    return data


class DBRegistry:
    """アプリの lifespan と同じ期間だけ DB を提供する。"""

    def __init__(
        self, config: dict, *, credentials_dir: Path | None = None,
        release_root: Path | None = None, config_revision: int = 1,
    ) -> None:
        if type(config_revision) is not int or not 0 <= config_revision <= _MAX_JSON_INT:
            raise ValueError("DB の設定版が範囲外です")
        self._entries = config.get("databases", {})
        self._credentials_dir = credentials_dir
        self._release_root = release_root
        self._config_revision = config_revision
        self._adapters: dict[tuple[str, str], Any] = {}
        self._original_env: dict[str, str | None] = {}
        self._close_requested = Event()
        self._finished: asyncio.Future | None = None

    def __bool__(self) -> bool:
        return any(self._entries.values())

    def _make_adapter(self, kind: str, item: dict) -> tuple[Any, tuple, dict]:
        if kind == "sqlite":
            from .sqlite import SQLite as SQLiteAdapter

            return SQLiteAdapter(**item), (), {"release_root": self._release_root}
        if kind == "postgresql":
            from .postgres import PostgreSQL as PostgreSQLAdapter

            dsn = _read_credential(self._credentials_dir, item["upstream_ref"]).decode("utf-8").rstrip("\r\n")
            return PostgreSQLAdapter(**item), (dsn,), {}

        from .scylla import ScyllaDB as ScyllaDBAdapter

        credentials = decode(_read_credential(self._credentials_dir, item["credentials_ref"]))
        if (
            not isinstance(credentials, dict)
            or set(credentials) != {"username", "password", "ca_ref"}
            or any(not isinstance(value, str) or not value or "\0" in value for value in credentials.values())
        ):
            raise DatabaseLifecycleError("ScyllaDB の資格情報の形式が不正です")
        ca_file, descriptor = _open_credential(self._credentials_dir, credentials["ca_ref"], _MAX_CA)
        os.close(descriptor)
        return ScyllaDBAdapter(**item), (), {
            "username": credentials["username"], "password": credentials["password"], "ca_file": ca_file,
        }

    def _lifecycle(
        self, loop: asyncio.AbstractEventLoop, started: asyncio.Future, finished: asyncio.Future,
    ) -> None:
        adapters = {}
        environment = {}
        close_ok = True

        def complete(future, result):
            def publish():
                if not future.done():
                    future.set_result(result)

            with suppress(RuntimeError):
                loop.call_soon_threadsafe(publish)

        try:
            for kind, items in self._entries.items():
                for item in items:
                    if self._close_requested.is_set():
                        return
                    adapter, args, kwargs = self._make_adapter(kind, item)
                    adapters[kind, item["name"]] = adapter
                    adapter.start(*args, **kwargs)
                    if kind == "postgresql":
                        environment[item["env"]] = args[0]
            complete(started, (adapters, environment))
            if "postgresql" in self._entries:
                self._observe_postgresql(adapters)
            else:
                self._close_requested.wait()
        except Exception:
            # ドライバー例外に SQL、接続先の情報や秘密が含まれる場合がある。
            pass
        finally:
            for adapter in reversed(adapters.values()):
                try:
                    adapter.close()
                except Exception:
                    close_ok = False
            complete(started, None)
            complete(finished, close_ok)

    def _observe_postgresql(self, adapters: dict) -> None:
        while not self._close_requested.wait(_PG_HEALTH_INTERVAL):
            for item in self._entries["postgresql"]:
                if self._close_requested.is_set():
                    return
                adapter = adapters["postgresql", item["name"]]
                # 採取失敗時は直前の観測時刻を残し、他の DB の採取を続ける。
                with suppress(Exception):
                    adapter.refresh_health(timeout_seconds=0.5)

    async def start(self) -> None:
        if not self:
            return
        if self._finished is not None or self._close_requested.is_set():
            raise DatabaseLifecycleError("DB 起動はワーカーごとに一度だけ実行できます")
        loop = asyncio.get_running_loop()
        started = loop.create_future()
        self._finished = loop.create_future()
        # ネイティブ接続の終了待ちでワーカーのライフサイクル期限を延ばさない。
        Thread(
            target=self._lifecycle, args=(loop, started, self._finished), daemon=True, name="unifasty-db",
        ).start()
        result = await started
        if result is None:
            raise DatabaseLifecycleError("DB を初期化できません")
        self._adapters, environment = result
        for variable, value in environment.items():
            self._original_env[variable] = os.environ.get(variable)
            os.environ[variable] = value

    def request_close(self) -> None:
        self._close_requested.set()
        for variable, value in self._original_env.items():
            if value is None:
                os.environ.pop(variable, None)
            else:
                os.environ[variable] = value
        self._original_env.clear()

    async def close(self) -> None:
        self.request_close()
        if self._finished is not None:
            async with asyncio.timeout(30):
                if not await asyncio.shield(self._finished):
                    raise DatabaseLifecycleError("DB を終了できません")

    def sqlite(self, name: str):
        return self._adapters["sqlite", name]

    def scylla(self, name: str):
        return self._adapters["scylladb", name]

    def postgresql(self, name: str):
        return self._adapters["postgresql", name]

    def status(self) -> list[dict]:
        readings = []
        for kind, items in self._entries.items():
            for item in items:
                name = item["name"]
                adapter = self._adapters.get((kind, name))
                status = adapter.status() if adapter is not None else {}
                state = status.get("state", "unknown")
                if state == "closed":
                    state = "unavailable"
                reading = {
                    "name": name, "kind": kind, "config_revision": self._config_revision,
                    "state": state, "retire_eligible": False,
                }
                # DSN を利用する既存ドライバーの接続は管理アダプターから観測できない。
                if kind != "postgresql":
                    reading["retire_eligible"] = status.get("retirable", False)
                    if "active" in status:
                        reading["in_use"] = status["active"]
                    if "waiting" in status:
                        reading["waiting"] = status["waiting"]
                if "last_observed_unix_ms" in status:
                    reading["last_observed_unix_ms"] = status["last_observed_unix_ms"]
                readings.append(reading)
        return readings
