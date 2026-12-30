import asyncio
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from threading import Event
from unittest.mock import Mock, patch

from unifasty import Runtime
from unifasty import worker
from unifasty.adapter import WorkerAdapter, WorkerIdentity
from unifasty.config import ConfigError, ConfigPolicyError, compile_config, load_config_bytes
from unifasty.contracts import load_validators
from unifasty.db import DBRegistry, PostgreSQL, SQLite, ScyllaDB, validate_budgets

IDENTITY = WorkerIdentity("release", "generation", "worker", "slot", "start")
CONTRACTS = Path(__file__).resolve().parents[2] / "contracts"
PG = PostgreSQL("orders", "orders-private", "UNIFASTY_TEST_DATABASE_URL")
SQLITE = SQLite("cache", "/test/cache.db")
SCYLLA = ScyllaDB("events", ("db1", "db2"), "dc1", "events", "events-private")


def config(*databases, workers=1):
    return compile_config(Runtime("sample:app", workers=workers, databases=databases), managed=True)


class DatabaseConfigTest(unittest.TestCase):
    def test_schema_round_trip_is_opt_in(self):
        runtime = Runtime("sample:app", databases=(PG, SQLITE, SCYLLA))
        data = compile_config(runtime, managed=True)
        encoded = json.dumps(data).encode()
        self.assertEqual(list(data["databases"]), ["postgresql", "sqlite", "scylladb"])
        self.assertEqual(data["databases"]["scylladb"][0]["contact_points"], ["db1", "db2"])
        self.assertEqual(load_config_bytes(encoded, managed=True), data)
        with self.assertRaisesRegex(ConfigPolicyError, "databases"):
            load_config_bytes(encoded)
        with self.assertRaisesRegex(ConfigPolicyError, "databases"):
            compile_config(runtime)

    def test_rejects_ambiguous_or_unsupported_databases(self):
        invalid = (
            (PG, replace(SQLITE, name=PG.name)),
            (PG, replace(PG, name="other")),
            (replace(PG, mode="transaction"),),
            (replace(SQLITE, max_connections=True),),
            (replace(SCYLLA, contact_points=["db1"]),),
        )
        for definitions in invalid:
            with self.subTest(definitions=definitions), self.assertRaisesRegex(ConfigError, "databases"):
                config(*definitions)
        data = config(*(replace(SQLITE, name=f"cache-{i}") for i in range(64)))
        data["databases"]["postgresql"] = config(PG)["databases"]["postgresql"]
        with self.assertRaisesRegex(ConfigPolicyError, "64"):
            load_config_bytes(json.dumps(data).encode(), managed=True)

    def test_budget_covers_both_generations(self):
        current = config(PG, SQLITE, workers=2)
        candidate = config(PG, SCYLLA, workers=3)
        limits = {"orders": 20, "cache": 8, "events": 96}
        self.assertEqual(validate_budgets(current, candidate, limits), limits)
        for invalid in (dict(limits, orders=19), dict(limits, cache=True), {"orders": 20, "cache": 8}):
            with self.subTest(invalid=invalid), self.assertRaises(ConfigPolicyError):
                validate_budgets(current, candidate, invalid)
        with self.assertRaisesRegex(ConfigPolicyError, "種別"):
            validate_budgets(current, config(replace(SQLITE, name=PG.name)), limits)
        self.assertEqual(validate_budgets(None, config(), {}), {})


class RegistryTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def file_config(self, *, create):
        data = config(SQLITE)
        database = self.root / "cache.db"
        if create:
            connection = sqlite3.connect(database)
            try:
                connection.execute("CREATE TABLE fixture (id INTEGER)")
            finally:
                connection.close()
        data["databases"]["sqlite"][0]["path"] = str(database)
        return data

    async def test_real_sqlite_available_during_app_lifespan_and_reported_in_probe(self):
        data = self.file_config(create=True)
        registry = DBRegistry(data, config_revision=42)
        messages = asyncio.Queue()
        sent = asyncio.Queue()
        scope = {"type": "lifespan", "state": {}}

        async def app(scope, receive, send):
            self.assertEqual((await receive())["type"], "lifespan.startup")
            self.assertIs(scope["state"]["unifasty_db"], registry)
            connection = registry.sqlite("cache").connect()
            try:
                self.assertEqual(connection.execute("SELECT count(*) FROM fixture").fetchone(), (0,))
                await send({"type": "lifespan.startup.complete"})
                self.assertEqual((await receive())["type"], "lifespan.shutdown")
            finally:
                connection.close()
            await send({"type": "lifespan.shutdown.complete"})

        adapter = WorkerAdapter(app, IDENTITY, data, registry)
        task = asyncio.create_task(adapter(scope, messages.get, sent.put))
        try:
            await messages.put({"type": "lifespan.startup"})
            self.assertEqual((await asyncio.wait_for(sent.get(), 2))["type"], "lifespan.startup.complete")
            probe = adapter.probe()
            load_validators(CONTRACTS)["probe"].validate(probe)
            self.assertEqual(probe["databases"], [{
                "name": "cache", "kind": "sqlite", "config_revision": 42, "state": "ready",
                "retire_eligible": False, "in_use": 1, "waiting": 0,
            }])
        finally:
            await messages.put({"type": "lifespan.shutdown"})
            await asyncio.wait_for(task, 2)
        self.assertEqual((await sent.get())["type"], "lifespan.shutdown.complete")
        with self.assertRaises(RuntimeError):
            registry.sqlite("cache").connect()
        self.assertEqual(adapter.probe()["databases"][0]["state"], "unavailable")

    async def test_sqlite_file_inside_release_is_rejected(self):
        data = self.file_config(create=True)
        registry = DBRegistry(data, release_root=self.root)
        await self.assert_start_failed(data, registry)

    async def test_startup_failure_closes_prior_adapters_and_does_not_publish_secret(self):
        data = config(PG, SQLITE)
        data["databases"]["sqlite"][0]["path"] = str(self.root / "missing.db")
        (self.root / PG.upstream_ref).write_text("fixture-secret", encoding="utf-8")
        (self.root / PG.upstream_ref).chmod(0o600)
        registry = DBRegistry(data, credentials_dir=self.root)
        with patch("unifasty.db.postgres.PostgreSQL") as mocked:
            before = os.environ.get(PG.env)
            await self.assert_start_failed(data, registry)
            self.assertEqual(os.environ.get(PG.env), before)
            mocked.return_value.start.assert_called_once_with("fixture-secret")
            mocked.return_value.close.assert_called_once()
        self.assertFalse((self.root / "missing.db").exists())

    async def test_private_credentials_are_resolved_for_the_selected_adapters(self):
        dsn = "postgresql://fixture:fixture@127.0.0.1:6432/fixture"
        for ref, material in (
            (PG.upstream_ref, dsn),
            (SCYLLA.credentials_ref, json.dumps({"username": "fixture", "password": "fixture", "ca_ref": "test-ca"})),
            ("test-ca", "fixture CA material"),
        ):
            path = self.root / ref
            path.write_text(material, encoding="utf-8")
            path.chmod(0o600)
        registry = DBRegistry(config(PG, SCYLLA), credentials_dir=self.root)
        observed = {
            "state": "ready", "retirable": True, "active": 0, "waiting": 0, "last_observed_unix_ms": 100,
        }
        refreshing = Event()
        with patch.dict(os.environ, {PG.env: "old-value"}), \
             patch("unifasty.db._PG_HEALTH_INTERVAL", 0.01), \
             patch("unifasty.db.postgres.PostgreSQL") as postgres, \
             patch("unifasty.db.scylla.ScyllaDB") as scylla:
            postgres.return_value.status.return_value = observed
            postgres.return_value.refresh_health.side_effect = lambda **_: refreshing.set()
            scylla.return_value.status.return_value = observed
            await registry.start()
            try:
                self.assertEqual(os.environ[PG.env], dsn)
                postgres.return_value.start.assert_called_once_with(dsn)
                scylla.return_value.start.assert_called_once_with(
                    username="fixture", password="fixture", ca_file=self.root / "test-ca",
                )
                pg_status, scylla_status = registry.status()
                self.assertFalse(pg_status["retire_eligible"])
                self.assertNotIn("in_use", pg_status)
                self.assertTrue(scylla_status["retire_eligible"])
                self.assertEqual(scylla_status["in_use"], 0)
                self.assertNotIn("fixture", json.dumps(registry.status()))
                self.assertTrue(await asyncio.to_thread(refreshing.wait, 2))
                postgres.return_value.refresh_health.assert_called_with(timeout_seconds=0.5)
            finally:
                await registry.close()
            self.assertEqual(os.environ[PG.env], "old-value")
            postgres.return_value.close.assert_called_once()
            scylla.return_value.close.assert_called_once()

    async def test_timeout_defers_cleanup_until_native_start_returns(self):
        entered, release, closed = Event(), Event(), Event()
        data = self.file_config(create=False)
        registry = DBRegistry(data)

        def start(**_):
            entered.set()
            release.wait(3)

        fake = Mock()
        fake.start.side_effect = start
        fake.close.side_effect = closed.set
        try:
            with patch("unifasty.db.sqlite.SQLite", return_value=fake):
                task = asyncio.create_task(registry.start())
                self.assertTrue(await asyncio.to_thread(entered.wait, 2))
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                registry.request_close()
                self.assertFalse(closed.is_set())
                release.set()
                await asyncio.wait_for(registry.close(), 2)
        finally:
            release.set()
        fake.close.assert_called_once()

    async def assert_start_failed(self, data, registry):
        inbox, outbox = asyncio.Queue(), asyncio.Queue()
        await inbox.put({"type": "lifespan.startup"})

        async def app(*_):
            self.fail("app started before database")

        adapter = WorkerAdapter(app, IDENTITY, data, registry)
        await asyncio.wait_for(adapter({"type": "lifespan"}, inbox.get, outbox.put), 2)
        self.assertEqual(await outbox.get(), {"type": "lifespan.startup.failed"})
        self.assertFalse(adapter.ready)


class WorkerArgumentsTest(unittest.TestCase):
    def test_managed_worker_preserves_explicit_release_and_generation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            slot = root / "0"
            slot.mkdir()
            start = "ab" * 16
            (slot / "current.json").write_text(json.dumps({"start_id": start}), encoding="utf-8")
            config_file = root / "config.json"
            config_file.write_text(json.dumps(config()), encoding="utf-8")
            args = [
                "--config", str(config_file), "--pool-root", str(root), "--index", "0",
                "--signature", str(root / "config.sig"), "--public-key", str(root / "key"),
                "--release-id", "release-b", "--generation-id", "generation-b", "--config-revision", "27",
            ]
            with patch.object(worker.sys, "platform", "linux"), \
                 patch.object(worker.os, "geteuid", return_value=1000, create=True), \
                 patch.object(worker.os, "getuid", return_value=1000, create=True), \
                 patch.object(worker, "version", side_effect=worker.PINNED.get), \
                 patch("unifasty.signed.verify"), \
                 patch.object(worker, "_private_listener", return_value=nullcontext(Mock())), \
                 patch.object(worker, "_serve", return_value=0) as serve:
                self.assertEqual(worker.main(args), 0)
            self.assertEqual(serve.call_args.args[1], WorkerIdentity(
                "release-b", "generation-b", "worker-0", "slot-0", start,
            ))
            self.assertEqual(serve.call_args.kwargs["config_revision"], 27)
