"""Durable publication of the local A/B routing snapshot."""

from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3


_GENESIS = {"revision": 0, "digest": "0" * 64}
_MAX_REVISION = (1 << 53) - 1
_SCHEMA_VERSION = 1
_SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE operations (
    operation_id TEXT PRIMARY KEY NOT NULL,
    revision INTEGER UNIQUE NOT NULL,
    payload TEXT NOT NULL,
    digest TEXT NOT NULL,
    committed INTEGER NOT NULL CHECK (committed IN (0, 1))
);
CREATE UNIQUE INDEX one_pending ON operations (committed) WHERE committed = 0;
CREATE TABLE ledger_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    blocked_reason TEXT
);
INSERT INTO ledger_state (id) VALUES (1);
PRAGMA user_version = 1;
"""


class LedgerError(RuntimeError):
    """Publication could not continue."""


class LedgerBusy(LedgerError):
    """Another writer holds the ledger lock."""


class LedgerConflict(LedgerError):
    """The proposed operation does not match the recorded revision or intent."""


class LedgerBlocked(LedgerError):
    """Manual reconciliation is required before publishing another snapshot."""


class Ledger:
    def __init__(self, path: Path):
        self.path = path.resolve()

    def publish(
        self,
        operation_id: str,
        expected_revision: int,
        payload: dict,
        apply: Callable[[dict], dict],
        inspect: Callable[[], dict],
    ) -> dict:
        """Record and publish an intent, or return the ACK of the same operation."""
        serialized = self._serialize(operation_id, expected_revision, payload)
        digest = hashlib.sha256(serialized.encode()).hexdigest()
        with self._writer() as db:
            recorded = db.execute(
                "SELECT * FROM operations WHERE operation_id = ?", (operation_id,)
            ).fetchone()
            if recorded is not None:
                self._recorded_payload(recorded)
                if recorded["payload"] != serialized:
                    raise LedgerConflict("operation ID already belongs to another intent")
                if recorded["committed"]:
                    return self._ack(recorded)
                return self._reconcile(db, recorded, apply, inspect)

            if self._pending(db) is not None:
                raise LedgerConflict("recover the pending operation before publishing")
            latest = self._latest(db)
            if latest != self._previous(json.loads(serialized)):
                raise LedgerConflict("snapshot predecessor does not match the ledger")
            observed = self._validate_ack(inspect())
            if observed != latest:
                self._block(db, observed, "inspect diverged from the committed snapshot")

            with db:
                db.execute(
                    "INSERT INTO operations VALUES (?, ?, ?, ?, 0)",
                    (operation_id, expected_revision + 1, serialized, digest),
                )
            return self._apply(db, self._pending(db), apply)

    def recover(self, apply: Callable[[dict], dict], inspect: Callable[[], dict]) -> dict:
        """Reconcile the recorded intent with the snapshot actually visible at the edge."""
        with self._writer() as db:
            pending = self._pending(db)
            if pending is not None:
                return self._reconcile(db, pending, apply, inspect)
            observed = self._validate_ack(inspect())
            if observed != self._latest(db):
                self._block(db, observed, "inspect diverged from the committed snapshot")
            return observed

    def require_canary(self, expected_revision: int, candidate: str) -> None:
        """復帰操作そのものを再度巻き戻して昇格判定を飛ばすことを防ぐ。"""
        with self._writer() as db:
            if self._pending(db) is not None or self._latest(db)["revision"] != expected_revision:
                raise LedgerConflict("reconcile before rollback")
            rows = db.execute(
                "SELECT * FROM operations ORDER BY revision DESC LIMIT 3"
            ).fetchall()
            if not rows:
                raise LedgerConflict("no deployment to roll back")
            latest = self._recorded_payload(rows[0])
            chain = {5: (5,), 25: (25, 5), 100: (100, 25, 5)}.get(latest["percent"])
            if not chain or len(rows) < len(chain):
                raise LedgerConflict("no matching canary")
            expected = self._ack(rows[0])
            for row, weight in zip(rows, chain):
                payload = self._recorded_payload(row)
                if (self._ack(row) != expected or payload["generation"] != candidate
                        or payload["percent"] != weight):
                    raise LedgerConflict("no matching canary")
                expected = self._previous(payload)

    @contextmanager
    def _writer(self) -> Iterator[sqlite3.Connection]:
        lock_path = self.path.with_name(f"{self.path.name}.lock")
        with lock_path.open("a+b") as lock:
            try:
                # ファイルは残し、同じパスを使うすべての書き手が同じロックを取る。
                if os.name == "nt":
                    import msvcrt

                    lock.seek(0)
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                raise LedgerBusy("could not acquire the ledger writer lock") from error

            with closing(sqlite3.connect(self.path, timeout=2.0)) as db:
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA synchronous = EXTRA")
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version == 0:
                    with db:
                        db.executescript(_SCHEMA)
                elif version != _SCHEMA_VERSION:
                    raise LedgerBlocked("unsupported on-disk ledger version")
                state = db.execute(
                    "SELECT blocked_reason FROM ledger_state WHERE id = 1"
                ).fetchone()
                if state is None:
                    raise LedgerBlocked("ledger is missing its reconciliation state")
                reason = state[0]
                if reason is not None:
                    raise LedgerBlocked(reason)
                yield db

    def _reconcile(self, db, pending, apply, inspect) -> dict:
        previous = self._previous(self._recorded_payload(pending))
        if previous != self._latest(db):
            raise LedgerBlocked("pending intent does not match the ledger predecessor")
        observed = self._validate_ack(inspect())
        if observed == self._ack(pending):
            return self._commit(db, pending)
        if observed == previous:
            return self._apply(db, pending, apply)
        self._block(db, observed, "inspect matches neither the intent nor its predecessor")

    def _apply(self, db, pending, apply) -> dict:
        observed = self._validate_ack(apply(self._recorded_payload(pending)))
        if observed != self._ack(pending):
            self._block(db, observed, "edge ACK does not match the intent")
        return self._commit(db, pending)

    def _commit(self, db, pending) -> dict:
        with db:
            db.execute(
                "UPDATE operations SET committed = 1 WHERE operation_id = ?",
                (pending["operation_id"],),
            )
        return self._ack(pending)

    @staticmethod
    def _block(db, observed, reason) -> None:
        message = f'{reason} (revision={observed["revision"]}, digest={observed["digest"]})'
        with db:
            db.execute("UPDATE ledger_state SET blocked_reason = ? WHERE id = 1", (message,))
        raise LedgerBlocked(message)

    @staticmethod
    def _pending(db) -> sqlite3.Row | None:
        return db.execute("SELECT * FROM operations WHERE committed = 0").fetchone()

    def _latest(self, db) -> dict:
        row = db.execute(
            "SELECT * FROM operations WHERE committed = 1 ORDER BY revision DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return _GENESIS.copy()
        self._recorded_payload(row)
        return self._ack(row)

    def _recorded_payload(self, row: sqlite3.Row) -> dict:
        try:
            payload = json.loads(row["payload"])
            canonical = self._serialize(row["operation_id"], row["revision"] - 1, payload)
        except (TypeError, ValueError, RecursionError):
            raise LedgerBlocked("ledger contains an invalid intent") from None
        if canonical != row["payload"] or hashlib.sha256(canonical.encode()).hexdigest() != row["digest"]:
            raise LedgerBlocked("ledger intent digest does not match its payload")
        return payload

    @staticmethod
    def _ack(recorded) -> dict:
        return {"revision": recorded["revision"], "digest": recorded["digest"]}

    @staticmethod
    def _previous(payload) -> dict:
        return {"revision": payload["revision"] - 1, "digest": payload["previous_digest"]}

    @staticmethod
    def _validate_ack(ack: dict) -> dict:
        if (
            type(ack) is not dict
            or ack.keys() != {"revision", "digest"}
            or type(ack["revision"]) is not int
            or not 0 <= ack["revision"] <= _MAX_REVISION
            or not _valid_digest(ack["digest"])
        ):
            raise LedgerError("edge did not provide a valid revision and digest")
        return ack

    @staticmethod
    def _serialize(operation_id: str, expected_revision: int, payload: dict) -> str:
        if not isinstance(operation_id, str) or re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", operation_id
        ) is None:
            raise ValueError("invalid operation ID")
        if type(expected_revision) is not int or not 0 <= expected_revision < _MAX_REVISION:
            raise ValueError("invalid expected revision")
        if (
            type(payload) is not dict
            or payload.keys() != {"revision", "previous_digest", "generation", "percent"}
            or type(payload["revision"]) is not int
            or payload["revision"] != expected_revision + 1
            or not _valid_digest(payload["previous_digest"])
            or payload["generation"] not in ("a", "b")
            or type(payload["percent"]) is not int
            or not 0 <= payload["percent"] <= 100
        ):
            raise ValueError("invalid snapshot payload")
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _valid_digest(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None
