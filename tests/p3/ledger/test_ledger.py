"""P3 E。実プロセスを停止し、台帳と独立した模擬入口を再照合する。"""

from contextlib import closing, contextmanager
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest

from unifasty.ledger import Ledger, LedgerBlocked, LedgerBusy, LedgerConflict


GENESIS = {"revision": 0, "digest": "0" * 64}
PAYLOAD = {"revision": 1, "previous_digest": GENESIS["digest"], "generation": "b", "percent": 5}


def ack(payload):
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return {"revision": payload["revision"], "digest": sha256(encoded).hexdigest()}


class Edge:
    """入口の durable ACK と適用回数だけを再現する。"""

    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS applications (revision INTEGER, digest TEXT)")

    def inspect(self):
        with closing(sqlite3.connect(self.path)) as db:
            latest = db.execute("SELECT revision, digest FROM applications ORDER BY rowid DESC").fetchone()
        return dict(zip(("revision", "digest"), latest)) if latest else GENESIS.copy()

    def apply(self, payload):
        current = self.inspect()
        if current != {"revision": payload["revision"] - 1, "digest": payload["previous_digest"]}:
            raise AssertionError("模擬入口への重複適用または前版の不一致")
        applied = ack(payload)
        self.write(applied)
        return applied

    def write(self, applied):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO applications VALUES (?, ?)", (applied["revision"], applied["digest"]))

    def count(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT count(*) FROM applications").fetchone()[0]


def run_child(directory, stop_at):
    path = Path(directory)
    edge = Edge(path / "edge.db")

    def boundary(name):
        if name == stop_at:
            (path / "paused").write_text(name, encoding="utf-8")
            deadline = monotonic() + 15
            while monotonic() < deadline:
                sleep(0.05)
            raise AssertionError("停止境界で親プロセスを待てなかった")

    class InterruptedLedger(Ledger):
        @contextmanager
        def _writer(self):
            with super()._writer() as db:
                commit_count = 0

                def trace(sql):
                    if sql == "COMMIT":
                        nonlocal commit_count
                        commit_count += 1
                        boundary("before_intent_commit" if commit_count == 1 else "before_ack_commit")

                db.set_trace_callback(trace)
                yield db

        def _commit(self, db, pending):
            boundary("after_ack")
            response = super()._commit(db, pending)
            boundary("after_ack_commit")
            return response

    def apply(payload):
        boundary("after_intent_commit")
        result = edge.apply(payload)
        boundary("before_ack")
        return result

    ledger = InterruptedLedger(path / "ledger.db")
    assert ledger.publish("deploy", 0, PAYLOAD, apply, edge.inspect) == ack(PAYLOAD)


class LedgerTests(unittest.TestCase):
    def test_crash_boundaries_reconcile_without_duplicate_apply(self):
        boundaries = {
            "before_intent_commit": (GENESIS, GENESIS),
            "after_intent_commit": (GENESIS, ack(PAYLOAD)),
            "before_ack": (ack(PAYLOAD), ack(PAYLOAD)),
            "after_ack": (ack(PAYLOAD), ack(PAYLOAD)),
            "before_ack_commit": (ack(PAYLOAD), ack(PAYLOAD)),
            "after_ack_commit": (ack(PAYLOAD), ack(PAYLOAD)),
        }
        for stage, (at_crash, at_recovery) in boundaries.items():
            with self.subTest(stage=stage), TemporaryDirectory() as temporary:
                directory = Path(temporary)
                child = subprocess.Popen([sys.executable, __file__, temporary, stage])
                try:
                    deadline = monotonic() + 8
                    while not (directory / "paused").exists() and monotonic() < deadline:
                        if child.poll() is not None:
                            self.fail(f"{stage}: 子プロセスが途中で終了した")
                        sleep(0.01)
                    self.assertTrue((directory / "paused").exists(), stage)
                    edge = Edge(directory / "edge.db")
                    ledger = Ledger(directory / "ledger.db")
                    with self.assertRaises(LedgerBusy):
                        ledger.recover(edge.apply, edge.inspect)
                finally:
                    child.kill()
                    child.wait(timeout=5)
                self.assertNotEqual(child.returncode, 0)
                self.assertEqual(edge.inspect(), at_crash)
                self.assertEqual(ledger.recover(edge.apply, edge.inspect), at_recovery)
                self.assertEqual(ledger.publish("deploy", 0, PAYLOAD, edge.apply, edge.inspect), ack(PAYLOAD))
                self.assertEqual(edge.count(), 1)

    def test_unknown_revision_blocks_after_restart(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / "ledger.db"
            ledger = Ledger(path)
            edge = Edge(directory / "edge.db")

            def lost_apply(payload):
                raise ConnectionError("接続断")

            with self.assertRaises(ConnectionError):
                ledger.publish("deploy", 0, PAYLOAD, lost_apply, edge.inspect)
            edge.write({"revision": 2, "digest": "2" * 64})
            with self.assertRaises(LedgerBlocked):
                Ledger(path).recover(edge.apply, edge.inspect)
            with self.assertRaises(LedgerBlocked):
                Ledger(path).publish("deploy", 0, PAYLOAD, edge.apply, edge.inspect)
            self.assertEqual(edge.inspect(), {"revision": 2, "digest": "2" * 64})
            self.assertEqual(edge.count(), 1)

    def test_replay_keeps_original_revision_and_rejects_conflicting_payload(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            ledger = Ledger(directory / "ledger.db")
            edge = Edge(directory / "edge.db")
            first = ledger.publish("deploy", 0, PAYLOAD, edge.apply, edge.inspect)
            ledger.require_canary(1, "b")
            revert = {"revision": 2, "previous_digest": first["digest"], "generation": "a", "percent": 100}
            ledger.publish("rollback", 1, revert, edge.apply, edge.inspect)
            with self.assertRaises(LedgerConflict):
                ledger.require_canary(2, "a")
            self.assertEqual(ledger.publish("deploy", 0, PAYLOAD, edge.apply, edge.inspect), first)
            with self.assertRaises(LedgerConflict):
                ledger.publish("deploy", 0, {**PAYLOAD, "percent": 25}, edge.apply, edge.inspect)
            with self.assertRaises(LedgerConflict):
                ledger.publish("stale", 0, PAYLOAD, edge.apply, edge.inspect)
            self.assertEqual(edge.inspect(), ack(revert))
            self.assertEqual(edge.count(), 2)

    def test_rollback_requires_the_same_candidate_throughout_the_canary(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            ledger = Ledger(directory / "ledger.db")
            edge = Edge(directory / "edge.db")
            for revision, weight in enumerate((5, 25, 100), start=1):
                payload = dict(revision=revision, generation="b", percent=weight,
                               previous_digest=edge.inspect()["digest"])
                ledger.publish(f"step{revision}", revision - 1, payload, edge.apply, edge.inspect)
                ledger.require_canary(revision, "b")
                with self.assertRaises(LedgerConflict):
                    ledger.require_canary(revision, "a")
                with self.assertRaises(LedgerConflict):
                    ledger.require_canary(revision - 1, "b")

    def test_corrupt_pending_intent_is_not_sent(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / "ledger.db"
            ledger = Ledger(path)
            edge = Edge(directory / "edge.db")

            def lost_apply(payload):
                raise ConnectionError("接続断")

            with self.assertRaises(ConnectionError):
                ledger.publish("deploy", 0, PAYLOAD, lost_apply, edge.inspect)
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE operations SET digest = ?", ("8" * 64,))
            with self.assertRaises(LedgerBlocked):
                Ledger(path).recover(edge.apply, edge.inspect)
            self.assertEqual(edge.inspect(), GENESIS)
            self.assertEqual(edge.count(), 0)


if __name__ == "__main__":
    if len(sys.argv) == 3:
        run_child(*sys.argv[1:])
    else:
        unittest.main()
