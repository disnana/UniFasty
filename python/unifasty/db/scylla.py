"""Worker-local shard-aware CQL sessions with a finite request budget."""

from __future__ import annotations

import math
import ssl
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from threading import Event, Lock
from time import time
from typing import TYPE_CHECKING, Sequence

if TYPE_CHECKING:
    from cassandra.cluster import Session

_DRIVER_VERSION = "3.29.11"


class ScyllaDB:
    def __init__(
        self, *, name: str, contact_points: Sequence[str], local_dc: str,
        keyspace: str, credentials_ref: str, max_pending: int, request_timeout_ms: int,
        username: str | None = None, password: str | None = None,
        ca_file: str | Path | None = None,
    ):
        if isinstance(contact_points, str) or not contact_points or len(contact_points) > 32:
            raise ValueError("ScyllaDB requires between 1 and 32 contact points")
        if type(max_pending) is not int or not 1 <= max_pending <= 65536:
            raise ValueError("ScyllaDB max_pending is outside the supported range")
        if type(request_timeout_ms) is not int or not 1 <= request_timeout_ms <= 86400000:
            raise ValueError("ScyllaDB request_timeout_ms is outside the supported range")
        self.name = name
        self.contact_points = tuple(contact_points)
        self.local_dc = local_dc
        self.keyspace = keyspace
        self.credentials_ref = credentials_ref
        self.max_pending = max_pending
        self._timeout = request_timeout_ms / 1000
        self._credentials = (username, password, ca_file)
        self._lock = Lock()
        self._session: Session | None = None
        self._closed = False
        self._active = 0
        self._refused = 0
        self._timeouts = 0
        self._unavailable = 0
        self._observed_hosts: set = set()
        self._recovered = 0

    def start(
        self, *, username: str | None = None, password: str | None = None,
        ca_file: str | Path | None = None,
    ) -> None:
        if username is None and password is None and ca_file is None:
            username, password, ca_file = self._credentials
        if (username is None) != (password is None):
            raise ValueError("ScyllaDB requires both parts of the credentials")
        if username is not None and ca_file is None:
            raise ValueError("ScyllaDB credentials require a trusted TLS CA")
        try:
            version("cassandra-driver")
        except PackageNotFoundError:
            pass
        else:
            raise RuntimeError("ScyllaDB requires exclusive use of the cassandra package")
        try:
            driver_version = version("scylla-driver")
        except PackageNotFoundError:
            driver_version = None
        if driver_version != _DRIVER_VERSION:
            raise RuntimeError(f"ScyllaDB requires scylla-driver=={_DRIVER_VERSION}")

        from cassandra.auth import PlainTextAuthProvider
        from cassandra.cluster import (
            EXEC_PROFILE_DEFAULT, Cluster, ControlConnectionQueryFallback, ExecutionProfile,
        )
        from cassandra.policies import (
            DCAwareRoundRobinPolicy, FallthroughRetryPolicy, NoSpeculativeExecutionPolicy,
            TokenAwarePolicy,
        )

        with self._lock:
            if self._closed or self._session is not None:
                raise RuntimeError("ScyllaDB adapter cannot start in its current state")
            ssl_context = ssl.create_default_context(cafile=str(ca_file)) if ca_file is not None else None
            auth = PlainTextAuthProvider(username, password) if username is not None else None
            profile = ExecutionProfile(
                load_balancing_policy=TokenAwarePolicy(DCAwareRoundRobinPolicy(local_dc=self.local_dc)),
                retry_policy=FallthroughRetryPolicy(),
                speculative_execution_policy=NoSpeculativeExecutionPolicy(),
                request_timeout=self._timeout,
            )
            cluster = Cluster(
                self.contact_points, ssl_context=ssl_context, auth_provider=auth,
                execution_profiles={EXEC_PROFILE_DEFAULT: profile},
                connect_timeout=5, control_connection_timeout=2,
                allow_control_connection_query_fallback=ControlConnectionQueryFallback.Disabled,
            )
            try:
                session = cluster.connect(self.keyspace)
                if not self._up_pools(session):
                    raise RuntimeError("No ScyllaDB node in the configured datacenter is available")
                # Session.prepare uses its own timeout, even with execution profiles.
                session._default_timeout = self._timeout
                self._track_prepare(session)
                session.add_request_init_listener(self._track_request)
            except BaseException:
                cluster.shutdown()
                raise
            self._session = session
            self._observed_hosts = set(self._up_pools(session))
            self._credentials = (None, None, None)

    @property
    def session(self) -> Session:
        with self._lock:
            if self._session is None or self._session.is_shutdown:
                raise RuntimeError("ScyllaDB session is unavailable")
            return self._session

    @staticmethod
    def _up_pools(session: Session) -> dict:
        return {
            host: pool for host, pool in session.get_pool_state().items()
            if host.is_up and pool["open_count"] and not pool["shutdown"]
        }

    def _orphan_count(self, session: Session) -> int:
        return sum(
            len(streams) for pool in session.get_pool_state().values()
            for streams in pool.get("orphan_requests", ())
        )

    def _acquire(self) -> None:
        with self._lock:
            if self._session is None or self._session.is_shutdown:
                raise RuntimeError("ScyllaDB session is unavailable")
            if self._active + self._orphan_count(self._session) >= self.max_pending:
                self._refused += 1
                raise TimeoutError("ScyllaDB pending request limit reached")
            self._active += 1

    def _release(self, error: BaseException | None = None) -> None:
        from cassandra import OperationTimedOut, Timeout, Unavailable

        with self._lock:
            self._active -= 1
            if isinstance(error, (Timeout, OperationTimedOut)):
                self._timeouts += 1
            elif isinstance(error, Unavailable):
                self._unavailable += 1

    def _track_prepare(self, session: Session) -> None:
        prepare = session.prepare

        def bounded_prepare(query, custom_payload=None, keyspace=None):
            self._acquire()
            try:
                result = prepare(query, custom_payload=custom_payload, keyspace=keyspace)
            except BaseException as error:
                self._release(error)
                raise
            self._release()
            return result

        session.prepare = bounded_prepare

    def _track_request(self, future) -> None:
        # The driver's native request-init hook runs before the initial send.
        try:
            if future.timeout is None or not math.isfinite(future.timeout) or not 0 < future.timeout <= self._timeout:
                raise ValueError("ScyllaDB query timeout exceeds the worker request budget")
            self._acquire()
        except BaseException:
            future._cancel_timer()
            raise

        fetch_next = future.start_fetching_next_page
        result = future.result
        lease = Lock()
        completed = Event()
        leased = True

        def finish(error=None):
            nonlocal leased
            with lease:
                if not leased:
                    return
                leased = False
                self._release(error)
                completed.set()

        def bounded_page():
            nonlocal leased
            with lease:
                if leased:
                    raise RuntimeError("ScyllaDB request is already pending")
                self._acquire()
                leased = True
                completed.clear()
            try:
                # 3.29.11 retains the canceled timer and the first page's timestamp.
                future._timer = None
                future._start_time = time()
                fetch_next()
            except BaseException as error:
                finish(error)
                raise

        def bounded_result():
            try:
                return result()
            finally:
                # The driver wakes result() before calling completion callbacks.
                # Wait for this page's slot to be returned before the caller starts another one.
                if future._event.is_set() and not completed.wait(self._timeout):
                    raise TimeoutError("ScyllaDB completion callback did not run")

        future.start_fetching_next_page = bounded_page
        future.result = bounded_result
        future.add_callbacks(lambda _: finish(), finish)

    def status(self) -> dict[str, str | int | bool]:
        with self._lock:
            session = self._session
            up_pools = self._up_pools(session) if session is not None else {}
            orphaned = self._orphan_count(session) if session is not None else 0
            self._recovered += len(up_pools.keys() - self._observed_hosts)
            self._observed_hosts = set(up_pools)
            state = "closed" if self._closed else "ready" if up_pools else "unavailable"
            return {
                "name": self.name, "kind": "scylladb", "state": state,
                "active": self._active, "waiting": 0, "refused": self._refused,
                "timeouts": self._timeouts, "unavailable": self._unavailable,
                "local_nodes": len(up_pools),
                "connections": sum(pool["open_count"] for pool in up_pools.values()),
                "observed_recoveries": self._recovered, "orphaned": orphaned,
                "retirable": self._active == orphaned == 0, "last_observed_unix_ms": int(time() * 1000),
            }

    def close(self) -> None:
        with self._lock:
            session = self._session
            self._session = None
            self._closed = True
            self._credentials = (None, None, None)
        if session is not None:
            session.cluster.shutdown()
