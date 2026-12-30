"""Bounded access to an existing local SQLite database."""

from __future__ import annotations

from collections.abc import Callable
import math
import sqlite3
import stat
from pathlib import Path
from threading import Lock
from time import monotonic
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from sqlalchemy.engine import Engine


class SQLiteIdentity(NamedTuple):
    path: Path
    device: int
    inode: int


def _identity(path: Path) -> SQLiteIdentity:
    canonical = path.resolve(strict=True)
    metadata = canonical.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size == 0:
        raise ValueError("SQLite requires an initialized database file")
    return SQLiteIdentity(canonical, metadata.st_dev, metadata.st_ino)


class _Cursor(sqlite3.Cursor):
    def execute(self, sql, parameters=(), /):
        return self.connection._call(super().execute, sql, parameters)

    def executemany(self, sql, parameters, /):
        return self.connection._call(super().executemany, sql, parameters)

    def executescript(self, sql_script, /):
        return self.connection._call(super().executescript, sql_script)

    def fetchone(self):
        return self.connection._call(super().fetchone)

    def fetchmany(self, size=None):
        if size is None:
            return self.connection._call(super().fetchmany)
        return self.connection._call(super().fetchmany, size)

    def fetchall(self):
        return self.connection._call(super().fetchall)

    def __next__(self):
        return self.connection._call(super().__next__)


class _Connection(sqlite3.Connection):
    def __init__(self, *args, owner, deadline, **kwargs):
        super().__init__(*args, **kwargs)
        self._owner = owner
        self._deadline = deadline
        self._released = False

    def _call(self, operation, *args, allow_cleanup=False):
        if self._deadline is not None:
            remaining = self._deadline - monotonic()
            if remaining <= 0 and not allow_cleanup:
                raise TimeoutError("SQLite operation deadline expired")
            busy_ms = min(self._owner.busy_timeout_ms, max(0, math.floor(remaining * 1000)))
            # Use the base cursor so this PRAGMA bypasses the deadline wrapper.
            cursor = super().cursor()
            try:
                cursor.execute(f"PRAGMA busy_timeout = {busy_ms}")
            finally:
                cursor.close()
        started = monotonic()
        try:
            return operation(*args)
        except sqlite3.Error as error:
            self._owner._record_error(error, started)
            raise

    def cursor(self, factory=_Cursor):
        return super().cursor(factory)

    def execute(self, sql, parameters=(), /):
        return self.cursor().execute(sql, parameters)

    def executemany(self, sql, parameters, /):
        return self.cursor().executemany(sql, parameters)

    def executescript(self, sql_script, /):
        return self.cursor().executescript(sql_script)

    def commit(self):
        return self._call(super().commit)

    def rollback(self):
        return self._call(super().rollback, allow_cleanup=True)

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is None:
            try:
                self.commit()
            except (sqlite3.Error, TimeoutError):
                self.rollback()
                raise
        else:
            self.rollback()

    def close(self):
        super().close()
        if not self._released:
            self._released = True
            self._owner._release()


class SQLite:
    def __init__(self, *, name: str, path: str | Path, max_connections: int, busy_timeout_ms: int):
        self.name = name
        self.path = Path(path)
        if not self.path.is_absolute():
            raise ValueError("SQLite path must be absolute")
        if type(max_connections) is not int or not 1 <= max_connections <= 65536:
            raise ValueError("SQLite max_connections is outside the supported range")
        if type(busy_timeout_ms) is not int or not 1 <= busy_timeout_ms <= 86400000:
            raise ValueError("SQLite busy_timeout_ms is outside the supported range")
        self.max_connections = max_connections
        self.busy_timeout_ms = busy_timeout_ms
        self._lock = Lock()
        self._identity: SQLiteIdentity | None = None
        self._closed = False
        self._active = 0
        self._refused = 0
        self._busy = 0
        self._busy_operation_ms = 0
        self._failed = False

    def start(self, *, expected_identity: SQLiteIdentity | None = None, release_root: Path | None = None):
        with self._lock:
            if self._closed or self._identity is not None:
                raise RuntimeError("SQLite adapter cannot start in its current state")
            identity = _identity(self.path)
            if release_root is not None and identity.path.is_relative_to(release_root.resolve()):
                raise ValueError("SQLite database must be outside the release store")
            if expected_identity is not None and identity != expected_identity:
                raise ValueError("SQLite database identity changed")
            connection = sqlite3.connect(
                identity.path.as_uri() + "?mode=rw", uri=True, timeout=self.busy_timeout_ms / 1000,
            )
            try:
                connection.execute("PRAGMA schema_version").fetchone()
                if _identity(self.path) != identity:
                    raise ValueError("SQLite database identity changed during startup")
            finally:
                connection.close()
            self._identity = identity

    @property
    def identity(self) -> SQLiteIdentity:
        if self._identity is None:
            raise RuntimeError("SQLite adapter has not started")
        return self._identity

    def verify_shared(self, other: SQLite) -> None:
        identity = self.identity
        if identity != other.identity or _identity(self.path) != identity or _identity(other.path) != identity:
            raise ValueError("SQLite generations must share the same database file and path")

    def connect(self, *, deadline: float | None = None) -> sqlite3.Connection:
        """Open an exclusive lease on the current thread; release it with close()."""
        if deadline is not None and not math.isfinite(deadline):
            raise ValueError("SQLite deadline must be finite")
        with self._lock:
            if self._closed or self._identity is None:
                raise RuntimeError("SQLite adapter is unavailable")
            if deadline is not None and deadline <= monotonic():
                self._refused += 1
                raise TimeoutError("SQLite connection deadline expired")
            if self._active == self.max_connections:
                self._refused += 1
                raise TimeoutError("SQLite connection limit reached")
            self._active += 1
        connection = None
        try:
            identity = self.identity
            if _identity(self.path) != identity:
                raise ValueError("SQLite database identity changed")
            timeout = self.busy_timeout_ms / 1000
            if deadline is not None:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise TimeoutError("SQLite connection deadline expired")
                timeout = min(timeout, remaining)
            connection = sqlite3.connect(
                identity.path.as_uri() + "?mode=rw", uri=True, timeout=timeout,
                factory=lambda *args, **kwargs: _Connection(*args, owner=self, deadline=deadline, **kwargs),
            )
            if _identity(self.path) != identity:
                raise ValueError("SQLite database identity changed during connection")
        except BaseException:
            with self._lock:
                self._failed = True
            if connection is None:
                self._release()
            else:
                connection.close()
            raise
        return connection

    def sqlalchemy_engine(self, *, deadline: Callable[[], float | None] | None = None) -> Engine:
        """Use the same budget and keep DB-API connections on their creator thread."""
        from sqlalchemy import create_engine
        from sqlalchemy.pool import NullPool

        def connect():
            return self.connect(deadline=deadline() if deadline is not None else None)

        return create_engine("sqlite://", creator=connect, poolclass=NullPool, hide_parameters=True)

    def _release(self):
        with self._lock:
            self._active -= 1

    def _record_error(self, error: sqlite3.Error, started: float):
        code = getattr(error, "sqlite_errorcode", 0) & 0xFF
        with self._lock:
            if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                self._busy += 1
                self._busy_operation_ms += int((monotonic() - started) * 1000)
            if code in (sqlite3.SQLITE_READONLY, sqlite3.SQLITE_FULL, sqlite3.SQLITE_IOERR,
                        sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
                self._failed = True

    def status(self) -> dict[str, str | int | bool]:
        with self._lock:
            file_changed = False
            if self._identity is not None and not self._closed:
                try:
                    file_changed = _identity(self.path) != self._identity
                except (OSError, ValueError, RuntimeError):
                    file_changed = True
                if file_changed:
                    self._failed = True
            state = "closed" if self._closed else "unavailable" if self._identity is None or self._failed else "ready"
            return {
                "name": self.name,
                "kind": "sqlite",
                "state": state,
                "active": self._active,
                "waiting": 0,
                "refused": self._refused,
                "busy": self._busy,
                "busy_operation_ms": self._busy_operation_ms,
                "retirable": self._active == 0 and not file_changed,
            }

    def close(self):
        with self._lock:
            self._closed = True
