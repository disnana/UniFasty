"""PostgreSQL worker leases and a foreground PgBouncer session configuration."""

from __future__ import annotations

import asyncio
import math
import os
import re
from contextlib import asynccontextmanager, contextmanager
from ipaddress import ip_address
from pathlib import Path
from threading import Lock
from time import monotonic, time
from urllib.parse import parse_qsl, urlsplit

_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_PG_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}")
_ENV = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
_PATH = re.compile(r"/[A-Za-z0-9_./-]+")
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}")


def _bounded(value: int, limit: int, field: str) -> None:
    if type(value) is not int or not 1 <= value <= limit:
        raise ValueError(f"PostgreSQL {field} is outside the supported range")


class PgBouncer:
    """One fixed, UDS-only session relay, supervised by its caller."""

    def __init__(
        self,
        *,
        name: str,
        upstream_host: str,
        upstream_port: int,
        upstream_database: str,
        socket_dir: Path,
        port: int,
        auth_file: Path,
        tls_ca: Path,
        max_clients: int,
        max_servers: int,
        acquire_timeout_ms: int,
        statement_timeout_ms: int,
        stats_user: str | None = None,
    ):
        if not _REF.fullmatch(name) or name.lower() == "pgbouncer":
            raise ValueError("invalid PgBouncer database alias")
        if not _HOST.fullmatch(upstream_host) or not _PG_NAME.fullmatch(upstream_database):
            raise ValueError("invalid PgBouncer upstream")
        if stats_user is not None and not _PG_NAME.fullmatch(stats_user):
            raise ValueError("invalid PgBouncer stats user")
        for path in (socket_dir, auth_file, tls_ca):
            if not _PATH.fullmatch(str(path)) or ".." in Path(path).parts:
                raise ValueError("PgBouncer paths must be absolute and safe for INI")
        _bounded(upstream_port, 65535, "upstream_port")
        _bounded(port, 65535, "port")
        _bounded(max_clients, 65536, "max_clients")
        _bounded(max_servers, max_clients, "max_servers")
        _bounded(acquire_timeout_ms, 86400000, "acquire_timeout_ms")
        _bounded(statement_timeout_ms, 86400000, "statement_timeout_ms")
        self._config = (
            f"[databases]\n{name} = host={upstream_host} port={upstream_port} "
            f"dbname={upstream_database} pool_size={max_servers} max_db_connections={max_servers}\n"
            f"\n[pgbouncer]\nlisten_port = {port}\nunix_socket_dir = {socket_dir}\n"
            "unix_socket_mode = 0770\npool_mode = session\nauth_type = scram-sha-256\n"
            f"auth_file = {auth_file}\nmax_client_conn = {max_clients}\n"
            f"default_pool_size = {max_servers}\nreserve_pool_size = 0\n"
            f"query_wait_timeout = {acquire_timeout_ms / 1000:.3f}\n"
            f"server_connect_timeout = {acquire_timeout_ms / 1000:.3f}\n"
            f"client_login_timeout = {acquire_timeout_ms / 1000:.3f}\n"
            f"query_timeout = {(statement_timeout_ms + acquire_timeout_ms) / 1000:.3f}\n"
            f"server_tls_sslmode = verify-full\nserver_tls_ca_file = {tls_ca}\n"
            "log_connections = 0\nlog_disconnections = 0\n"
        )
        if stats_user is not None:
            self._config += f"stats_users = {stats_user}\n"

    def configuration(self) -> str:
        """Render references to protected host files without reading them."""
        return self._config

    @staticmethod
    def command(config: Path, binary: Path = Path("/usr/bin/pgbouncer")) -> tuple[str, ...]:
        """Build the foreground command for a dedicated non-root unit."""
        if not config.is_absolute() or not binary.is_absolute():
            raise ValueError("PgBouncer configuration and executable require absolute paths")
        if not config.is_file() or not binary.is_file() or not os.access(binary, os.X_OK):
            raise FileNotFoundError("PgBouncer configuration or executable unavailable")
        return (str(binary), str(config))

    @classmethod
    def launch(cls, config: Path, binary: Path = Path("/usr/bin/pgbouncer")) -> None:
        """Replace the launcher process, leaving restart ownership with the unit."""
        if os.geteuid() == 0:
            raise PermissionError("PgBouncer requires a dedicated non-root identity")
        args = cls.command(config, binary)
        os.execv(args[0], args)


class PostgreSQL:
    def __init__(
        self,
        *,
        name: str,
        upstream_ref: str,
        env: str,
        mode: str = "session",
        max_connections: int = 8,
        acquire_timeout_ms: int = 2000,
        statement_timeout_ms: int = 10000,
    ):
        if not _REF.fullmatch(name) or not _REF.fullmatch(upstream_ref) or not _ENV.fullmatch(env):
            raise ValueError("invalid PostgreSQL reference or environment name")
        if mode not in {"session", "direct"}:
            raise ValueError("PostgreSQL mode requires an enabled capability")
        _bounded(max_connections, 65536, "max_connections")
        _bounded(acquire_timeout_ms, 86400000, "acquire_timeout_ms")
        _bounded(statement_timeout_ms, 86400000, "statement_timeout_ms")
        self.name = name
        self.upstream_ref = upstream_ref
        self.env = env
        self.mode = mode
        self.max_connections = max_connections
        self.acquire_timeout_ms = acquire_timeout_ms
        self.statement_timeout_ms = statement_timeout_ms
        self._lock = Lock()
        self._dsn: str | None = None
        self._closed = False
        self._starting = False
        self._degraded = False
        self._active = 0
        self._refused = 0
        self._observed_ms: int | None = None

    def validate_dsn(self, dsn: str) -> None:
        from psycopg import ProgrammingError
        from psycopg.conninfo import conninfo_to_dict

        # Both supported drivers accept the URI form. A resolved reference has
        # exactly one explicit destination; no service lookup or alternate host.
        if not dsn.startswith(("postgres://", "postgresql://")) or "#" in dsn:
            raise ValueError("PostgreSQL requires a connection URI")
        try:
            uri = urlsplit(dsn)
            options = parse_qsl(uri.query, keep_blank_values=True, strict_parsing=True)
            query_keys = {key for key, _ in options}
            if (
                len(query_keys) != len(options)
                or (uri.hostname and "host" in query_keys)
                or (uri.port and "port" in query_keys)
                or (uri.username is not None and "user" in query_keys)
                or (uri.password is not None and "password" in query_keys)
                or (uri.path not in {"", "/"} and "dbname" in query_keys)
            ):
                raise ValueError("repeated connection parameters")
            params = conninfo_to_dict(dsn)
        except (ProgrammingError, ValueError):
            raise ValueError("invalid PostgreSQL connection URI") from None
        supported = {"host", "port", "dbname", "user", "password", "sslmode", "sslrootcert", "sslcert", "sslkey"}
        host = params.get("host", "")
        port = params.get("port", "")
        if (params.keys() - supported or not host or "," in host or not port.isascii()
                or not port.isdecimal() or len(port) > 5 or not 1 <= int(port) <= 65535
                or not params.get("user") or not params.get("dbname")
                or params["dbname"].lower() == "pgbouncer"):
            raise ValueError("PostgreSQL requires one explicit data endpoint")
        if self.mode == "session":
            if os.environ.get("PGHOSTADDR") or os.environ.get("PGSERVICE"):
                raise ValueError("PostgreSQL session mode requires a fixed environment")
            try:
                is_loopback = ip_address(host).is_loopback
            except ValueError:
                is_loopback = False
            if not is_loopback and not _PATH.fullmatch(host):
                raise ValueError("PostgreSQL session mode requires a local PgBouncer endpoint")

    async def _open_asyncpg(self, dsn: str):
        import asyncpg

        return await asyncpg.connect(
            dsn, timeout=self.acquire_timeout_ms / 1000,
            command_timeout=self.statement_timeout_ms / 1000,
        )

    async def _probe(self, dsn: str, timeout_seconds: float) -> None:
        async with asyncio.timeout(timeout_seconds):
            connection = await self._open_asyncpg(dsn)
            try:
                result = await connection.fetchval("SELECT 1")
                if result != 1:
                    raise RuntimeError("unexpected PostgreSQL probe result")
            finally:
                connection.terminate()

    def start(self, dsn: str | None = None) -> None:
        with self._lock:
            if self._closed or self._starting or self._dsn is not None:
                raise RuntimeError("PostgreSQL adapter cannot start in its current state")
            self._starting = True
        try:
            dsn = os.environ.get(self.env) if dsn is None else dsn
            if not dsn:
                raise ValueError("PostgreSQL connection reference is unavailable")
            self.validate_dsn(dsn)
            try:
                asyncio.run(self._probe(dsn, self.acquire_timeout_ms / 1000))
            except Exception:
                self._availability(True)
                raise RuntimeError("PostgreSQL readiness probe failed") from None
            with self._lock:
                if self._closed:
                    raise RuntimeError("PostgreSQL closed during startup")
                self._dsn = dsn
                self._degraded = False
                self._observed_ms = int(time() * 1000)
        finally:
            with self._lock:
                self._starting = False

    def _reserve(self) -> str:
        with self._lock:
            if self._closed or self._dsn is None:
                raise RuntimeError("PostgreSQL adapter is unavailable")
            if self._active >= self.max_connections:
                self._refused += 1
                raise TimeoutError("PostgreSQL connection limit reached")
            self._active += 1
            return self._dsn

    def _availability(self, degraded: bool) -> None:
        with self._lock:
            self._degraded = degraded
            self._observed_ms = int(time() * 1000)

    def _release(self) -> None:
        with self._lock:
            self._active -= 1

    def refresh_health(self, *, timeout_seconds: float = 0.5) -> None:
        """Probe the selected data route with one spare slot, without waiting for a lease."""
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("PostgreSQL health timeout must be positive and finite")
        with self._lock:
            if self._closed or self._dsn is None or self._active >= self.max_connections:
                return
            dsn = self._dsn
            self._active += 1
        try:
            asyncio.run(self._probe(dsn, min(timeout_seconds, self.acquire_timeout_ms / 1000)))
        except Exception:
            self._availability(True)
        else:
            self._availability(False)
        finally:
            self._release()

    @contextmanager
    def connect(self):
        """Lease a native psycopg connection on the calling thread."""
        from psycopg import Connection

        dsn = self._reserve()
        connection = None
        connected = False
        try:
            deadline = monotonic() + self.acquire_timeout_ms / 1000
            # libpq applies a two-second minimum for connection establishment.
            connection = Connection.connect(
                dsn, autocommit=True, connect_timeout=max(2, (self.acquire_timeout_ms + 999) // 1000),
            )
            connection.execute("SELECT set_config('statement_timeout', %s, false)", (str(self.statement_timeout_ms),))
            if monotonic() >= deadline:
                raise TimeoutError("PostgreSQL connection deadline expired")
            connection.autocommit = False
            connected = True
            self._availability(False)
            yield connection
        except BaseException:
            if not connected or connection.closed:
                self._availability(True)
            raise
        finally:
            try:
                if connection is not None:
                    connection.close()
            finally:
                self._release()

    @asynccontextmanager
    async def async_connect(self):
        """Lease a native asyncpg connection on the calling event loop."""
        dsn = self._reserve()
        connection = None
        connected = False
        try:
            async with asyncio.timeout(self.acquire_timeout_ms / 1000):
                connection = await self._open_asyncpg(dsn)
                await connection.fetchval(
                    "SELECT set_config('statement_timeout', $1, false)", str(self.statement_timeout_ms),
                )
            connected = True
            self._availability(False)
            yield connection
        except BaseException:
            if not connected or connection.is_closed():
                self._availability(True)
            raise
        finally:
            try:
                if connection is not None:
                    # Immediate teardown bounds lease cleanup after cancellation.
                    connection.terminate()
            finally:
                self._release()

    def status(self) -> dict[str, str | int | bool]:
        with self._lock:
            if self._closed:
                state = "closed"
            elif self._dsn is None or self._degraded:
                state = "unavailable"
            else:
                state = "ready"
            result = {
                "name": self.name,
                "kind": "postgresql",
                "mode": self.mode,
                "state": state,
                "active": self._active,
                "waiting": 0,
                "refused": self._refused,
                "retirable": self._closed and not self._starting and self._active == 0,
            }
            if self._observed_ms is not None:
                result["last_observed_unix_ms"] = self._observed_ms
            return result

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._dsn = None
