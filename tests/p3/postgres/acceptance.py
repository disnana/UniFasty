"""P3 F: test real PostgreSQL and two isolated session relays."""

from __future__ import annotations

import asyncio
import os
import platform
import pwd
import secrets
import signal
import subprocess
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.parse import quote, urlencode

import asyncpg
import psycopg
from psycopg import sql
from psycopg.rows import dict_row

from unifasty.db.postgres import PgBouncer, PostgreSQL


def command(*argv: str, as_user: str | None = None) -> None:
    prefix = ("su-exec", as_user) if as_user else ()
    result = subprocess.run(
        (*prefix, *argv), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20,
    )
    if result.returncode:
        raise RuntimeError(f"fixture command {argv[0]} failed ({result.returncode})")


def owned(path: Path, username: str, mode: int) -> None:
    account = pwd.getpwnam(username)
    os.chown(path, account.pw_uid, account.pw_gid)
    path.chmod(mode)


def eventually(check, seconds: float = 5):
    deadline = monotonic() + seconds
    while monotonic() < deadline:
        result = check()
        if result:
            return result
        sleep(0.02)
    raise AssertionError(f"timed out waiting for {check.__name__}")


@contextmanager
def server(root: Path):
    data = root / "data"
    socket = root / "db"
    socket.mkdir()
    owned(socket, "postgres", 0o770)
    pwfile = root / "init.pw"
    pwfile.write_text(secrets.token_urlsafe(24), encoding="ascii")
    owned(pwfile, "postgres", 0o600)
    data.mkdir()
    owned(data, "postgres", 0o700)
    command(
        "initdb", "-D", str(data), "--auth-local=trust", "--auth-host=scram-sha-256",
        "--pwfile", str(pwfile), "--no-sync", as_user="postgres",
    )
    pwfile.unlink()
    key, cert = data / "tls.key", root / "tls.crt"
    command(
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", str(key), "-out", str(cert),
    )
    owned(key, "postgres", 0o600)
    port = 55432
    command(
        "pg_ctl", "-D", str(data), "-l", str(data / "pg.log"), "-w", "-t", "10",
        "-o", f"-h 127.0.0.1 -p {port} -k {socket} -c ssl=on -c ssl_cert_file={cert} -c ssl_key_file={key}",
        "start", as_user="postgres",
    )
    try:
        with psycopg.connect(
            host=str(socket), port=port, user="postgres", dbname="postgres", autocommit=True,
        ) as observer:
            yield observer, port, cert
    finally:
        command("pg_ctl", "-D", str(data), "-m", "immediate", "-w", "-t", "10", "stop", as_user="postgres")


def configure_db(observer, root: Path):
    password = secrets.token_urlsafe(24)
    stats_password = secrets.token_urlsafe(24)
    observer.execute(sql.SQL("CREATE ROLE lab LOGIN PASSWORD {}").format(sql.Literal(password)))
    observer.execute("ALTER ROLE lab SET statement_timeout='2000ms'")
    observer.execute("CREATE SEQUENCE commit_attempts")
    observer.execute("CREATE TABLE ledger (id int PRIMARY KEY, attempt bigint NOT NULL)")
    observer.execute("GRANT INSERT, SELECT ON ledger TO lab")
    observer.execute("GRANT USAGE ON SEQUENCE commit_attempts TO lab")
    observer.execute("""
        CREATE FUNCTION wait_at_commit() RETURNS trigger AS $$
        BEGIN
            PERFORM pg_advisory_xact_lock(71004);
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """)
    observer.execute("""
        CREATE CONSTRAINT TRIGGER hold_commit AFTER INSERT ON ledger
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION wait_at_commit()
    """)
    auth = root / "users"
    auth.write_text(f'"lab" "{password}"\n"lab_stats" "{stats_password}"\n', encoding="ascii")
    owned(auth, "pgbouncer", 0o600)
    return auth, password, stats_password


def uri(socket: Path, port: int, user: str, password: str, database: str) -> str:
    endpoint = urlencode({"host": str(socket), "port": port})
    return f"postgresql://{user}:{quote(password, safe='')}@/{database}?{endpoint}"


@contextmanager
def relay(root: Path, name: str, port: int, upstream: int, auth: Path, cert: Path):
    socket = root / name
    socket.mkdir()
    owned(socket, "pgbouncer", 0o770)
    config = root / f"{name}.ini"
    configuration = PgBouncer(
        name=name, upstream_host="127.0.0.1", upstream_port=upstream, upstream_database="postgres",
        socket_dir=socket, port=port, auth_file=auth, tls_ca=cert, max_clients=8, max_servers=1,
        acquire_timeout_ms=1000, statement_timeout_ms=2000, stats_user="lab_stats",
    )
    config.write_text(configuration.configuration(), encoding="ascii")
    process = subprocess.Popen(
        ("su-exec", "pgbouncer", *PgBouncer.command(config)),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        def listening():
            if process.poll() is not None:
                raise RuntimeError(f"relay {name} exited during launch")
            return (socket / f".s.PGSQL.{port}").exists()

        eventually(listening)
        yield process, socket
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)


def adapter(name: str, dsn: str) -> PostgreSQL:
    connection = PostgreSQL(
        name=name, upstream_ref=name, env=f"LAB_{name.upper()}", max_connections=1,
        acquire_timeout_ms=2000, statement_timeout_ms=2000,
    )
    connection.start(dsn)
    assert connection.status()["state"] == "ready"
    return connection


def exercise_dsn_guards(connection, dsn):
    localhost = "postgresql://lab@127.0.0.1:56432/old"
    for rejected in (
        "postgresql://lab@192.0.2.2:55432/postgres",
        f"{localhost}?host=192.0.2.2",
        f"{localhost}?hostaddr=192.0.2.2",
        localhost.replace("/old", "/pgbouncer"),
        f"{dsn}&port=55432",
    ):
        try:
            connection.validate_dsn(rejected)
        except ValueError:
            continue
        raise AssertionError("an ambiguous or unmanaged PostgreSQL endpoint was accepted")
    print("postgresql_dsn_guards=pass", flush=True)


def exercise_sync(connection, dsn, stats_dsn, observer):
    with psycopg.connect(stats_dsn, autocommit=True, row_factory=dict_row) as stats:
        assert stats.execute("SHOW CONFIG").fetchall()
        with connection.connect() as session:
            session.execute("CREATE TEMP TABLE session_data (value int)")
            session.execute("INSERT INTO session_data VALUES (37)")
            assert session.execute("SHOW statement_timeout").fetchone() == ("2s",)
            session.commit()
            assert session.execute("SELECT value FROM session_data").fetchone() == (37,)
            pid = session.execute("SELECT pg_backend_pid()").fetchone()[0]
            assert observer.execute("SELECT ssl FROM pg_stat_ssl WHERE pid=%s", (pid,)).fetchone() == (True,)
            app_pools = [row for row in stats.execute("SHOW POOLS") if row["user"] == "lab"]
            assert len(app_pools) == 1 and app_pools[0]["sv_active"] == 1
            try:
                with connection.connect():
                    raise AssertionError("worker connection limit did not reject the additional lease")
            except TimeoutError:
                pass
            assert connection.status()["refused"] == 1
            began = monotonic()
            try:
                with psycopg.connect(dsn, connect_timeout=3) as waiting:
                    waiting.execute("SELECT 1")
                raise AssertionError("PgBouncer granted a second backend")
            except psycopg.OperationalError:
                elapsed = monotonic() - began
                assert 0.8 <= elapsed < 3, elapsed
    print(f"psycopg_auth_session_tls=pass worker_rejected=1 pool_timeout_ms={int(elapsed * 1000)}", flush=True)


async def exercise_async(connection, dsn, bad_dsn, stats_dsn):
    try:
        invalid = await asyncpg.connect(bad_dsn, timeout=3)
    except (asyncpg.InvalidPasswordError, asyncpg.ProtocolViolationError) as error:
        assert "authentication failed" in str(error)
    else:
        invalid.terminate()
        raise AssertionError("PgBouncer accepted invalid credentials")
    async with connection.async_connect() as session:
        await session.execute("CREATE TEMP TABLE session_data (value int)")
        async with session.transaction():
            await session.execute("INSERT INTO session_data VALUES ($1)", 42)
        statement = await session.prepare("SELECT value FROM session_data WHERE value = $1")
        assert await statement.fetchval(42) == 42
        assert await session.fetchval("SHOW statement_timeout") == "2s"
        with psycopg.connect(stats_dsn, autocommit=True, row_factory=dict_row) as stats:
            def app_pool():
                return [row for row in stats.execute("SHOW POOLS") if row["user"] == "lab"]

            pools = app_pool()
            assert len(pools) == 1 and pools[0]["sv_active"] == 1
            began = monotonic()
            waiting = await asyncpg.connect(dsn, timeout=3)
            pending = asyncio.create_task(waiting.execute("SELECT 1", timeout=3))
            try:
                while not pending.done() and monotonic() - began < 0.8:
                    if any(pool["cl_waiting"] == 1 for pool in app_pool()):
                        break
                    await asyncio.sleep(0.02)
                else:
                    raise AssertionError("PgBouncer did not report the queued asyncpg client")
                try:
                    await pending
                    raise AssertionError("PgBouncer granted a second backend")
                except asyncpg.ConnectionDoesNotExistError:
                    assert waiting.is_closed()
                except asyncpg.PostgresError as error:
                    assert "query_wait_timeout" in str(error)
                elapsed = monotonic() - began
                assert 0.8 <= elapsed < 3, elapsed
            finally:
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
                await waiting.close(timeout=3)
    assert connection.status()["active"] == 0
    print(f"asyncpg_auth_session_prepared=pass pool_timeout_ms={int(elapsed * 1000)}", flush=True)


async def planned_async_switch(old, old_process, new, observer):
    async with old.async_connect() as session:
        old_pid = await session.fetchval("SELECT pg_backend_pid()")
        await session.execute("CREATE TEMP TABLE switch_marker (value int)")
        await session.execute("INSERT INTO switch_marker VALUES (7)")
        old.close()
        old_process.send_signal(signal.SIGTERM)
        async with new.async_connect() as candidate:
            assert await candidate.fetchval("SELECT pg_backend_pid()") != old_pid
            assert await candidate.fetchval("SELECT to_regclass('switch_marker')") is None
            assert await session.fetchval("SELECT value FROM switch_marker") == 7
            assert not old.status()["retirable"]
            assert old_process.poll() is None
    assert old_process.wait(timeout=5) == 0
    eventually(lambda: observer.execute(
        "SELECT 1 FROM pg_stat_activity WHERE pid=%s", (old_pid,),
    ).fetchone() is None)
    assert old.status()["retirable"]
    print("asyncpg_planned_separate_relay_switch=pass old_session_drained=1 old_backend_released=1", flush=True)


def drop_commit_response(process, observer, pid, marker, pending_done):
    def waiting_to_commit():
        return observer.execute(
            "SELECT wait_event_type FROM pg_stat_activity WHERE pid=%s AND rtrim(query, ';')='COMMIT'", (pid,),
        ).fetchone() == ("Lock",)

    eventually(waiting_to_commit)
    process.send_signal(signal.SIGSTOP)
    observer.execute("SELECT pg_advisory_unlock(71004)")

    def commit_visible():
        return observer.execute("SELECT attempt FROM ledger WHERE id=%s", (marker,)).fetchone() == (marker,)

    eventually(commit_visible)
    assert not pending_done()
    process.kill()
    process.wait(timeout=5)


def ambiguous_commit(connection, process, observer, live):
    observer.execute("SELECT pg_advisory_lock(71004)")
    with ThreadPoolExecutor(max_workers=1) as pool, connection.connect() as session:
        session.execute("INSERT INTO ledger VALUES (1, nextval('commit_attempts'))")
        pid = session.execute("SELECT pg_backend_pid()").fetchone()[0]
        pending = pool.submit(session.commit)
        try:
            drop_commit_response(process, observer, pid, 1, pending.done)
            try:
                pending.result(timeout=5)
                raise AssertionError("client received COMMIT success despite the disconnected relay")
            except psycopg.OperationalError:
                assert session.closed
        finally:
            if process.poll() is None:
                process.kill()
            observer.execute("SELECT pg_advisory_unlock_all()")
    try:
        with connection.connect():
            raise AssertionError("failed relay was bypassed")
    except psycopg.OperationalError:
        pass
    assert connection.status()["state"] == "unavailable"
    connection.refresh_health()
    assert connection.status()["state"] == "unavailable"
    with live.connect() as session:
        assert session.execute("SELECT count(*), max(attempt) FROM ledger").fetchone() == (1, 1)
    attempts = observer.execute("SELECT last_value FROM commit_attempts").fetchone()[0]
    assert attempts == 1
    print("psycopg_commit_applied=1 commit_response_lost=1 replayed=0 fallback=0", flush=True)


async def ambiguous_async_commit(connection, process, observer, live):
    observer.execute("SELECT pg_advisory_lock(71004)")
    async with connection.async_connect() as session:
        transaction = session.transaction()
        await transaction.start()
        await session.execute("INSERT INTO ledger VALUES (2, nextval('commit_attempts'))")
        pid = await session.fetchval("SELECT pg_backend_pid()")
        pending = asyncio.create_task(transaction.commit())
        try:
            await asyncio.to_thread(drop_commit_response, process, observer, pid, 2, pending.done)
            try:
                await asyncio.wait_for(pending, timeout=5)
                raise AssertionError("client received COMMIT success despite the disconnected relay")
            except asyncpg.ConnectionDoesNotExistError:
                assert session.is_closed()
        finally:
            if process.poll() is None:
                process.kill()
            observer.execute("SELECT pg_advisory_unlock_all()")
            if not pending.done():
                pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
    await asyncio.to_thread(connection.refresh_health)
    assert connection.status()["state"] == "unavailable"
    async with live.async_connect() as session:
        assert await session.fetchval("SELECT count(*) FROM ledger") == 2
    assert observer.execute("SELECT last_value FROM commit_attempts").fetchone() == (2,)
    print("asyncpg_commit_applied=1 commit_response_lost=1 replayed=0", flush=True)


def main():
    with TemporaryDirectory(dir="/lab") as temp, ExitStack() as stack:
        root = Path(temp)
        root.chmod(0o755)
        observer, port, cert = stack.enter_context(server(root))
        auth, password, stats_password = configure_db(observer, root)
        old_process, old_socket = stack.enter_context(relay(root, "old", 56432, port, auth, cert))
        dsn = uri(old_socket, 56432, "lab", password, "old")
        bad_dsn = uri(old_socket, 56432, "lab", secrets.token_urlsafe(24), "old")
        stats_dsn = uri(old_socket, 56432, "lab_stats", stats_password, "pgbouncer")
        version = subprocess.check_output(("pgbouncer", "--version"), text=True).splitlines()[0]
        print(
            f"python={platform.python_version()} postgresql={observer.info.server_version} {version} "
            f"psycopg={psycopg.__version__} asyncpg={asyncpg.__version__}",
            flush=True,
        )
        old = adapter("old", dsn)
        stack.callback(old.close)
        exercise_dsn_guards(old, dsn)
        exercise_sync(old, dsn, stats_dsn, observer)
        asyncio.run(exercise_async(old, dsn, bad_dsn, stats_dsn))
        with old.connect() as session:
            old_pid = session.execute("SELECT pg_backend_pid()").fetchone()[0]
            session.execute("CREATE TEMP TABLE switch_marker (value int)")
            session.execute("INSERT INTO switch_marker VALUES (7)")
            session.commit()
            _, socket = stack.enter_context(relay(root, "new", 56433, port, auth, cert))
            new = adapter("new", uri(socket, 56433, "lab", password, "new"))
            stack.callback(new.close)
            old.close()
            old_process.send_signal(signal.SIGTERM)
            with new.connect() as candidate:
                assert candidate.execute("SELECT pg_backend_pid()").fetchone()[0] != old_pid
                assert candidate.execute("SELECT to_regclass('switch_marker')").fetchone() == (None,)
                assert session.execute("SELECT value FROM switch_marker").fetchone() == (7,)
                assert not old.status()["retirable"]
                assert old_process.poll() is None
        assert old_process.wait(timeout=5) == 0

        def old_backend_released():
            return observer.execute("SELECT 1 FROM pg_stat_activity WHERE pid=%s", (old_pid,)).fetchone() is None

        eventually(old_backend_released)
        assert old.status()["retirable"]
        print("planned_separate_relay_switch=pass old_session_drained=1 old_backend_released=1", flush=True)
        async_old_process, socket = stack.enter_context(relay(root, "asyncold", 56436, port, auth, cert))
        async_old = adapter("asyncold", uri(socket, 56436, "lab", password, "asyncold"))
        stack.callback(async_old.close)
        asyncio.run(planned_async_switch(async_old, async_old_process, new, observer))
        fault_process, socket = stack.enter_context(relay(root, "fault", 56434, port, auth, cert))
        fault = adapter("fault", uri(socket, 56434, "lab", password, "fault"))
        stack.callback(fault.close)
        ambiguous_commit(fault, fault_process, observer, new)
        fault_process, socket = stack.enter_context(relay(root, "asyncfault", 56435, port, auth, cert))
        fault = adapter("asyncfault", uri(socket, 56435, "lab", password, "asyncfault"))
        stack.callback(fault.close)
        asyncio.run(ambiguous_async_commit(fault, fault_process, observer, new))


if __name__ == "__main__":
    main()
