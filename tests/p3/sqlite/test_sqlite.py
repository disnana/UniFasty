"""P3 F。別プロセスの sqlite3 と SQLAlchemy から同じファイルを使う。"""

from contextlib import closing
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest

from sqlalchemy.exc import OperationalError

from unifasty.db.sqlite import SQLite


def adapter(path, *, busy_timeout_ms=150):
    return SQLite(name="synthetic", path=path, max_connections=1, busy_timeout_ms=busy_timeout_ms)


def write_from_a(directory, mode):
    root = Path(directory)
    db = adapter(root / "app.db")
    db.start()
    with closing(db.connect()) as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("INSERT INTO items VALUES (1)")
        if mode == "ack_lost":
            connection.commit()
        (root / "ready").touch()
        deadline = monotonic() + 15
        while not (root / "release").exists():
            if monotonic() >= deadline:
                raise TimeoutError("親プロセスの解放待ちが上限を超えました")
            sleep(0.01)
        connection.commit()
    db.close()


class SQLiteTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.path = self.root / "app.db"
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("CREATE TABLE items (id INTEGER PRIMARY KEY)")
            connection.commit()

    def start_a(self, mode, manager):
        child = subprocess.Popen([sys.executable, __file__, str(self.root), mode])
        self.addCleanup(self.stop_child, child)
        deadline = monotonic() + 8
        while not (self.root / "ready").exists() and child.poll() is None and monotonic() < deadline:
            sleep(0.01)
        self.assertTrue((self.root / "ready").exists())
        self.assertIsNone(child.poll())
        self.assertEqual(manager.identity.path, self.path.resolve())
        return child

    @staticmethod
    def stop_child(child):
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)

    def test_sqlalchemy_contends_with_old_sqlite3_generation(self):
        old = adapter(self.path)
        old.start()
        new = adapter(self.path)
        new.start(expected_identity=old.identity)
        old.verify_shared(new)
        engine = new.sqlalchemy_engine()
        self.addCleanup(engine.dispose)
        process = self.start_a("hold_lock", old)
        with engine.begin() as connection:
            started = monotonic()
            with self.assertRaises(OperationalError) as failure:
                connection.exec_driver_sql("INSERT INTO items VALUES (2)")
            elapsed = monotonic() - started
        self.assertEqual(failure.exception.orig.sqlite_errorcode, sqlite3.SQLITE_BUSY)
        self.assertGreaterEqual(elapsed, 0.075)
        self.assertLess(elapsed, 2)
        self.assertEqual(new.status()["busy"], 1)
        self.assertEqual(new.status()["active"], 0)
        (self.root / "release").touch()
        self.assertEqual(process.wait(timeout=5), 0)
        with engine.begin() as connection:
            connection.exec_driver_sql("INSERT INTO items VALUES (2)")
        with closing(old.connect()) as connection:
            self.assertEqual(connection.execute("SELECT id FROM items ORDER BY id").fetchall(), [(1,), (2,)])
            self.assertEqual(connection.execute("PRAGMA journal_mode").fetchone(), ("delete",))
        self.assertEqual(new.status()["active"], 0)
        print(f"SQLAlchemy SQLITE_BUSY: {elapsed * 1000:.0f} ms, busy_timeout=150 ms")

    def test_missing_file_after_restart_is_not_recreated(self):
        old = adapter(self.path)
        old.start()
        identity = old.identity
        self.path.rename(self.root / "archived.db")
        self.assertEqual(old.status()["state"], "unavailable")
        self.assertFalse(old.status()["retirable"])
        old.close()
        with self.assertRaises(FileNotFoundError):
            adapter(self.path).start(expected_identity=identity)
        self.assertFalse(self.path.exists())
        self.path.touch()
        with self.assertRaises(ValueError):
            adapter(self.path).start(expected_identity=identity)
        self.assertEqual(self.path.stat().st_size, 0)

    @unittest.skipIf(sys.platform == "win32", "Linux の開いたファイル名の差し替えを検証する")
    def test_status_refuses_replaced_file_during_active_connection(self):
        old = adapter(self.path)
        old.start()
        replacement = self.root / "replacement.db"
        with closing(sqlite3.connect(replacement)) as connection:
            connection.execute("CREATE TABLE items (id INTEGER PRIMARY KEY)")
            connection.commit()

        with closing(old.connect()):
            self.assertEqual(old.status()["state"], "ready")
            replacement.replace(self.path)
            new = adapter(self.path)
            new.start()
            self.assertNotEqual(new.identity.inode, old.identity.inode)
            self.assertEqual(new.status()["state"], "ready")
            replaced = old.status()
            self.assertEqual(replaced["state"], "unavailable")
            self.assertEqual(replaced["active"], 1)
            self.assertFalse(replaced["retirable"])

        self.assertEqual(old.status()["active"], 0)
        self.assertFalse(old.status()["retirable"])

    def test_budget_and_deadline(self):
        db = adapter(self.path, busy_timeout_ms=3000)
        db.start()
        process = self.start_a("hold_lock", db)
        started = monotonic()
        with closing(db.connect(deadline=started + 0.100)) as connection:
            self.assertFalse(db.status()["retirable"])
            with self.assertRaises(TimeoutError):
                db.connect()
            with self.assertRaises(sqlite3.OperationalError) as failure:
                connection.execute("INSERT INTO items VALUES (2)")
            self.assertEqual(failure.exception.sqlite_errorcode, sqlite3.SQLITE_BUSY)
        elapsed = monotonic() - started
        self.assertGreaterEqual(elapsed, 0.050)
        self.assertLess(elapsed, 1)
        with self.assertRaises(TimeoutError):
            db.connect(deadline=monotonic())
        self.assertEqual(db.status()["refused"], 2)
        self.assertTrue(db.status()["retirable"])
        (self.root / "release").touch()
        self.assertEqual(process.wait(timeout=5), 0)
        print(f"sqlite3 SQLITE_BUSY: {elapsed * 1000:.0f} ms, deadline=100 ms, busy_timeout=3000 ms")

    def test_lost_commit_response_retains_original_write(self):
        db = adapter(self.path)
        db.start()
        child = self.start_a("ack_lost", db)
        self.stop_child(child)
        new = adapter(self.path)
        new.start(expected_identity=db.identity)
        engine = new.sqlalchemy_engine(deadline=lambda: monotonic() + 5)
        self.addCleanup(engine.dispose)
        with engine.connect() as connection:
            self.assertEqual(list(connection.exec_driver_sql("SELECT id FROM items")), [(1,)])


if __name__ == "__main__":
    if len(sys.argv) == 3:
        write_from_a(*sys.argv[1:])
    else:
        unittest.main()
