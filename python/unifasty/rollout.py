"""Single-host, two-generation release control. Never accepts a network address."""
import argparse
import json
import os
from pathlib import Path
import socket
import stat
import struct
import sys
import time
import uuid

from .contracts import decode
from .ledger import Ledger

ACTIONS = ("inspect", "plan", "deploy", "rollback", "recover")


def _receive(sock, n):
    if not 0 < n <= 1048576:
        raise ValueError("invalid frame length")
    buf = bytearray()
    while len(buf) < n:
        data = sock.recv(n - len(buf))
        if not data:
            raise ConnectionError("incomplete reply")
        buf.extend(data)
    return bytes(buf)


def _ack(state):
    return {name: state[name] for name in ("revision", "digest")}


class Controller:
    def __init__(self, root):
        self.root = Path(root)
        info = self.root.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise PermissionError("private control directory required")
        self.ledger = Ledger(self.root / "ledger.sqlite3")

    def rpc(self, op, **fields):
        raw = json.dumps(dict(op=op, **fields), separators=(",", ":")).encode()
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(4)
            sock.connect(str(self.root / "control.sock"))
            _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != os.geteuid():
                raise PermissionError("unexpected gateway identity")
            sock.sendall(struct.pack(">I", len(raw)) + raw)
            state = decode(_receive(sock, struct.unpack(">I", _receive(sock, 4))[0]))
        if "error" in state:
            raise RuntimeError("gateway refused operation: " + str(state["error"]))
        return state

    def inspect(self):
        return self.rpc("inspect")

    def _apply(self, payload):
        return _ack(self.rpc("apply", payload=payload))

    def recover(self):
        return self.ledger.recover(self._apply, lambda: _ack(self.inspect()))

    def publish(self, expected, generation, percent):
        current = self.inspect()
        if current["revision"] != expected:
            raise ValueError("stale deployment revision")
        other = "b" if generation == "a" else "a"
        for slot, weight in ((generation, percent), (other, 100 - percent)):
            if weight and not current["ready_" + slot]:
                raise RuntimeError("target not ready")
        payload = dict(revision=expected + 1, previous_digest=current["digest"],
                       generation=generation, percent=percent)
        return self.ledger.publish(uuid.uuid4().hex, expected, payload, self._apply,
                                   lambda: _ack(self.inspect()))

    def _probe(self, slot, index):
        import httpx
        directory = self.root / slot / str(index)
        pointer = directory / "current.json"
        start = _document(pointer, 4096)["start_id"]
        if len(start) != 32 or any(c not in "0123456789abcdef" for c in start):
            raise ValueError("invalid start id")
        transport = httpx.HTTPTransport(uds=str(directory / start / "worker.sock"))
        with httpx.Client(transport=transport, timeout=0.5) as client:
            with client.stream("GET", "http://localhost/__unifasty/probe") as response:
                response.raise_for_status()
                raw = bytearray()
                for block in response.iter_raw():
                    if len(raw) + len(block) > 65536:
                        raise ValueError("oversize probe")
                    raw.extend(block)
                probe = decode(bytes(raw))
        if (probe["start_id"] != start or probe["generation_id"] != slot
                or probe["slot_id"] != f"slot-{index}"
                or _document(pointer, 4096)["start_id"] != start):
            raise ValueError("worker changed during inspection")
        return probe

    def check_workers(self, slot, release_id):
        cfg = _config(self.root, slot)
        expected = {(kind, entry["name"]) for kind, entries in cfg.get("databases", {}).items()
                    for entry in entries}
        for index in range(cfg["workers"]):
            probe = self._probe(slot, index)
            if (probe["release_id"] != release_id or not probe["ready"]
                    or not probe["lifespan_started"]
                    or {(db["kind"], db["name"]) for db in probe["databases"]} != expected
                    or any(db["state"] != "ready" for db in probe["databases"])):
                raise RuntimeError("worker or database not ready")

    def drained(self, slot, workers):
        if slot not in ("a", "b") or workers != _config(self.root, slot)["workers"]:
            raise ValueError("invalid worker pool")
        state = self.inspect()
        weight = state["percent"] if state["generation"] == slot else 100 - state["percent"]
        if weight or state["active_" + slot] or state.get("fallback") == slot:
            return False
        for index in range(workers):
            probe = self._probe(slot, index)
            if probe["active_asgi"] != 0 or any(
                not db["retire_eligible"] or db.get("in_use") != 0 or db.get("waiting") != 0
                for db in probe["databases"]
            ):
                return False
        final = self.inspect()
        return (final["revision"] == state["revision"] and final.get("fallback") != slot
                and not final["active_" + slot])

    def drain_status(self, slot, started, *, long_lived=False):
        import httpx
        try:
            if self.drained(slot, _config(self.root, slot)["workers"]):
                return "drained"
        except (KeyError, TypeError, ValueError, OSError, RuntimeError, httpx.HTTPError):
            return "held"
        elapsed = time.monotonic() - started
        return "draining" if 0 <= elapsed < (1800 if long_lived else 120) else "held"


def _document(path, limit=1048576):
    with path.open("rb") as source:
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("oversize control document")
    return decode(raw)


def _config(root, slot):
    from .config import load_config
    if slot not in ("a", "b"):
        raise ValueError("invalid slot")
    return load_config(root / slot / "release/config.json", managed=True)


def _policy(root):
    policy = _document(root / "policy.json")
    if (not isinstance(policy, dict) or set(policy) != {"revoked", "revisions", "budgets"}
            or not isinstance(policy["revoked"], list)
            or not all(isinstance(item, str) for item in policy["revoked"])
            or not all(isinstance(policy[field], dict) for field in ("revisions", "budgets"))):
        raise ValueError("invalid deployment policy")
    return policy


def plan(root, public_key, *, rollback_to=None):
    from .release import verify_release, validate_pair

    root = Path(root)
    policy = _policy(root)
    versions = [verify_release(root / g / "release", public_key) for g in "ab"]
    revoked = set(policy["revoked"])
    if rollback_to is not None:
        # 撤退元の失効は、健全な復帰先への切替を妨げない。
        revoked &= {versions[("a", "b").index(rollback_to)]["release_id"]}
    validate_pair(*versions, revoked, database_revisions=policy["revisions"])
    configs = [_config(root, slot) for slot in "ab"]
    if configs[0] != configs[1]:
        raise ValueError("gateway config must remain stable")
    if configs[0].get("databases"):
        from .db import validate_budgets
        validate_budgets(*configs, policy["budgets"])
    return [v["release_id"] for v in versions]


def rollback(control, public_key, expected, target):
    ids = plan(control.root, public_key, rollback_to=target)
    state = control.inspect()
    if state["revision"] == 0 or state["generation"] == target:
        raise ValueError("not a previous generation")
    control.ledger.require_canary(expected, state["generation"])
    control.check_workers(target, ids[("a", "b").index(target)])
    return control.publish(expected, target, 100)


class Promotion:
    """Drive one measured rollout. Each transition uses the last acknowledged revision."""
    steps = ((5, False), (25, False), (100, False), (100, True))

    def __init__(self, controller, public_key, candidate, baseline):
        self.control = controller
        self.key = public_key
        self.candidate = candidate
        self.previous = "a" if candidate == "b" else "b"
        self.baseline = baseline
        self.outcome = "pending"
        self.phase = -1

    def begin(self, expected=None):
        self.ids = dict(zip("ab", plan(self.control.root, self.key), strict=True))
        state = self.control.inspect()
        if expected is not None and state["revision"] != expected:
            raise ValueError("stale deployment revision")
        if state["percent"] != (0 if state["generation"] == self.candidate else 100):
            raise RuntimeError("rollout already in progress")
        if not state["ready_" + self.previous]:
            raise RuntimeError("no healthy fallback")
        for slot, release_id in self.ids.items():
            self.control.check_workers(slot, release_id)
        self.revision = self.control.recover()["revision"]
        if self.revision != state["revision"]:
            raise RuntimeError("recheck recovered state")
        self.outcome = "running"
        self._advance()

    def _advance(self):
        from .gates import Stage
        self.phase += 1
        if self.phase == len(self.steps):
            self.control.rpc("disarm", revision=self.revision)
            self.outcome = "promoted"
            return
        percent, observing = self.steps[self.phase]
        if not observing:
            ack = self.control.publish(self.revision, self.candidate, percent)
            self.revision = ack["revision"]
        self.stage = Stage(percent, time.monotonic(), self.baseline, observing)
        self._arm()
        self.next_tick = time.monotonic() + 1

    def _arm(self):
        self.control.rpc("arm", revision=self.revision, generation=self.previous, seconds=5)

    def record(self, latency_ms, failed):
        self.stage.record(time.monotonic(), latency_ms, failed)

    def due(self):
        return time.monotonic() >= self.next_tick

    def tick(self):
        if self.outcome != "running":
            return
        state = self.control.inspect()
        if state["revision"] != self.revision:
            self.outcome = "blocked"
            return
        revoked = _policy(self.control.root)["revoked"]
        eligible = state["ready_" + self.previous] and self.ids[self.previous] not in revoked
        ready = state["ready_" + self.candidate] and self.ids[self.candidate] not in revoked
        if not eligible:
            self.control.rpc("disarm", revision=self.revision)
            self.outcome = "blocked"
            return
        action = self.stage.decide(time.monotonic(), ready, eligible)
        self.next_tick = time.monotonic() + 1
        if action == "wait":
            self._arm()
            return
        if action == "blocked":
            self.outcome = "blocked"
            return
        if action == "rollback":
            rollback(self.control, self.key, self.revision, self.previous)
            self.outcome = "rolled_back"
        else:
            if list(self.ids.values()) != plan(self.control.root, self.key):
                raise RuntimeError("release changed during deployment")
            for slot, release_id in self.ids.items():
                self.control.check_workers(slot, release_id)
            self._advance()


def _run(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=ACTIONS)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--expect-revision", type=int)
    parser.add_argument("--generation", choices=("a", "b"))
    args = parser.parse_args(argv)
    if sys.platform != "linux" or os.geteuid() == 0 or os.getuid() != os.geteuid():
        parser.error("requires a non-privileged Linux user")
    control = Controller(args.root)
    if args.action == "inspect":
        result = control.inspect()
    else:
        if not args.public_key:
            parser.error("public key required")
        if args.action in ("plan", "recover"):
            result = plan(args.root, args.public_key)
            if args.action == "recover":
                result = control.recover()
        else:
            if args.expect_revision is None or not args.generation:
                parser.error("expected revision and generation required")
            if args.action == "rollback":
                result = rollback(control, args.public_key, args.expect_revision, args.generation)
            else:
                from .measurements import run_deploy
                result = run_deploy(control, args.public_key, args.generation, args.expect_revision)
    print(json.dumps(result))
    return int(args.action == "deploy" and result["outcome"] != "promoted")


def main(argv=None):
    import httpx
    try:
        return _run(argv)
    except (ValueError, RuntimeError, OSError, KeyError, TypeError, httpx.HTTPError) as error:
        print(json.dumps({"outcome": "blocked", "error": type(error).__name__}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
