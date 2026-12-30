"""Two independent, offline-built A/B updates on a real local gateway."""
import argparse
import asyncio
from contextlib import ExitStack
from datetime import datetime, timezone, timedelta
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import sqlite3
import subprocess as sp
import sys
import tempfile
import time
import uuid
import venv

import httpx
from websockets.asyncio.client import connect

from unifasty import Runtime, Route
from unifasty.config import SQLite, compile_config, ConfigPolicyError
from unifasty.gates import Window
from unifasty.release import tree_digest
from unifasty.rollout import Controller, plan, Promotion, rollback
from unifasty.release import ReleaseError

ROOT = Path(__file__).resolve().parents[3]
APP = """
import asyncio
import idna
import os
from pathlib import Path
from contextlib import closing
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
app = FastAPI()
version = ("CODE", idna.__version__)

@app.get("/")
async def echo(i: int, hold: bool=False):
    if hold:
        gate = Path(os.environ["UF_TEST_GATE"])
        (gate / "entered").touch()
        async with asyncio.timeout(8):
            while not (gate / "resume").exists():
                await asyncio.sleep(.01)
    else:
        await asyncio.sleep(0)
    return [i, *version]

@app.post("/mark")
def mark(request: Request):
    with closing(request.state.unifasty_db.sqlite("shared").connect()) as db, db:
        db.execute("insert into marks values (?,?)", version)
        return db.execute("select * from marks order by rowid").fetchall()

@app.websocket("/ws")
async def channel(ws: WebSocket):
    await ws.accept()
    try:
        while True:
            await ws.receive_text()
            await ws.send_json(version)
    except WebSocketDisconnect:
        pass
"""


def command(*args, **kwargs):
    return sp.check_output(args, timeout=90, **kwargs)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def environment_digest(root):
    digest = hashlib.sha256()
    for item in sorted(root.rglob("*")):
        digest.update(item.relative_to(root).as_posix().encode() + b"\0")
        if item.is_symlink():
            digest.update(b"L" + os.readlink(item).encode() + b"\0")
        elif item.is_file():
            digest.update(b"F" + bytes.fromhex(sha(item)))
        else:
            digest.update(b"D")
    return digest.hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, sort_keys=True))


def build(root, slot, code, dep, cfg):
    directory = root / slot
    release = directory / "release"
    app = release / "app"
    app.mkdir(parents=True)
    (app / "fixture.py").write_text(APP.replace("CODE", code))
    python = release / "venv/bin/python"
    venv.create(release / "venv", symlinks=True)
    wheels = Path(os.environ["UF_WHEELS"])
    rows = []
    for pin in (ROOT / "poc/requirements-linux.lock").read_text().splitlines():
        name, version = pin.split("==")
        if name == "idna":
            version = dep
        wheel, = wheels.glob(f"{name.lower().replace('-', '_')}-{version}-*.whl")
        rows.append(f"{name}=={version} --hash=sha256:{sha(wheel)}")
    lock = release / "requirements.lock"
    lock.write_text("\n".join(rows) + "\n")
    env = dict(os.environ, PYTHONPATH=os.environ["PIP_WHEEL"], PIP_CONFIG_FILE="/dev/null")
    command(python, "-m", "pip", "install", "--no-cache-dir", "--no-index", "--require-hashes",
            "--no-compile", "--only-binary=:all:", "--find-links", wheels, "-r", lock, env=env)
    command(python, "-m", "pip", "check", env=env)
    inventory = json.loads(command(python, "-m", "pip", "inspect", "--local", env=env))
    packages = [{"name": i["metadata"]["name"], "version": i["metadata"]["version"]}
                for i in inventory["installed"] if i["metadata"]["name"] != "pip"]
    assert len(packages) == len(rows)
    write(release / "inventory.json", {"packages": packages})
    write(release / "config.json", cfg)
    now = datetime.now(timezone.utc)
    write(release / "audit.json", dict(schema_version=1, status="approved",
          inventory_digest=sha(release / "inventory.json"), evaluated_at=now.isoformat(),
          expires_at=(now + timedelta(hours=3)).isoformat()))
    artifacts = {"app_digest": tree_digest(app), "lock_digest": sha(lock)}
    for kind in ("inventory", "config", "audit"):
        artifacts[kind + "_digest"] = sha(release / (kind + ".json"))
    compat = dict(min_revision=1, max_revision=1)
    write(release / "release.json", dict(schema_version=1, release_id=slot,
          python_version=platform.python_version(), python_abi="cp%d%d" % sys.version_info[:2], artifacts=artifacts,
          signature=dict(signing_key_ref="test", signature_ref="release"),
          required_edge_capabilities=cfg["required_capabilities"],
          required_control_capabilities=["generation_rollout", "managed_sqlite"],
          database_compatibility=[dict(name="shared", kind="sqlite", read=compat, write=compat)]))
    for kind in ("config", "release"):
        command("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", root / "key",
                "-in", release / (kind + ".json"), "-out", release / (kind + ".sig"))
    for item in release.rglob("*"):
        if not item.is_symlink():
            item.chmod(0o555 if item.is_dir() or os.access(item, os.X_OK) else 0o444)
    release.chmod(0o555)
    start = uuid.uuid4().hex
    (directory / "0" / start).mkdir(mode=0o700, parents=True)
    write(directory / "0/current.json", {"start_id": start})
    return artifacts


def stop(process):
    if process.poll() is None:
        process.terminate()
        process.wait(timeout=40)


def thaw(root):
    for item in root.rglob("*"):
        if not item.is_symlink() and item.is_dir():
            item.chmod(0o700)


async def interruptions(ctrl, entry, stack, pub, policy):
    """通常の無停止試験から分離し、制御と入口を実際に停止する。"""
    base = [sys.executable, "-m", "unifasty"]
    common = ["--root", ctrl.root, "--public-key", pub]
    assert json.loads(command(*base, "plan", *common)) == ["a", "b"]
    process = sp.Popen([*base, "deploy", *common, "--expect-revision", "0", "--generation", "b"],
                       stdin=sp.PIPE, stdout=sp.PIPE)
    stack.callback(stop, process)
    process.stdin.write(b'{"count":1400,"error_ppm":0,"p95_us":150000}\n')
    process.stdin.flush()
    for _ in range(200):
        if ctrl.inspect()["fallback"] == "a":
            break
        await asyncio.sleep(.1)
    else:
        raise AssertionError("CLI did not enter canary")
    process.stdin.close()
    assert process.wait(timeout=8) == 1
    assert json.loads(process.stdout.read())["outcome"] == "input_closed"
    assert ctrl.inspect()["percent"] == 5
    await asyncio.sleep(5.1)
    assert ctrl.inspect()["fallback"] is None
    assert json.loads(command(*base, "rollback", *common, "--expect-revision", "1",
                              "--generation", "a"))["revision"] == 2

    # 入口の ACK 受信後、台帳確定前に制御プロセスを停止する。
    source = """
import os, sys
from unifasty.rollout import Controller
class Interrupt(Controller):
    def _apply(self, payload):
        super()._apply(payload)
        os._exit(71)
Interrupt(sys.argv[1]).publish(2, "b", 5)
"""
    assert sp.run([sys.executable, "-c", source, ctrl.root], timeout=10).returncode == 71
    before = ctrl.inspect()
    assert before["revision"] == 3
    entry.kill()
    entry.wait(timeout=10)
    restart = sp.Popen(entry.args, stderr=sp.DEVNULL)
    stack.callback(stop, restart)
    for _ in range(150):
        assert restart.poll() is None
        await asyncio.sleep(.1)
        try:
            state = ctrl.inspect()
        except (FileNotFoundError, ConnectionRefusedError):
            continue
        if state["ready_a"] and state["ready_b"]:
            break
    else:
        raise AssertionError("gateway restart timed out")
    for _ in range(2):
        ack = json.loads(command(*base, "recover", *common))
        assert ack == {"revision": 3, "digest": before["digest"]}
    assert rollback(ctrl, pub, 3, "a")["revision"] == 4
    job = Promotion(ctrl, pub, "b", Window(1000, 0, 20))
    job.begin(expected=4)
    policy("b")
    job.tick()
    assert job.outcome == "rolled_back" and ctrl.inspect()["revision"] == 6
    policy()
    job = Promotion(ctrl, pub, "b", Window(1000, 0, 20))
    job.begin(expected=6)
    policy("a")
    job.tick()
    assert job.outcome == "blocked" and ctrl.inspect()["fallback"] is None
    assert ctrl.inspect()["revision"] == 7
    restart.kill()
    restart.wait(timeout=10)
    (ctrl.root / "routing.json").rename(ctrl.root / "missing-snapshot")
    assert sp.run(entry.args, timeout=10, stderr=sp.DEVNULL).returncode != 0
    assert not (ctrl.root / "routing.json").exists()
    print("PASS CLI EOF, lease expiry, ACK loss, gateway restart, reconciliation, revocations")


async def exercise(root, gateway, mode, full, stack, faults=False):
    stack.callback(thaw, root)
    pub = root / "pub"
    command("openssl", "genpkey", "-algorithm", "ed25519", "-out", root / "key")
    command("openssl", "pkey", "-in", root / "key", "-pubout", "-outform", "DER", "-out", pub)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{s.getsockname()[1]}"
    database = root / "shared.sqlite"
    with sqlite3.connect(database) as db:
        db.execute("create table marks (code text, dependency text)")
    db.close()
    cfg = compile_config(Runtime(app="fixture:app", listen=address, hosts=("127.0.0.1",),
                                 databases=(SQLite("shared", str(database)),),
                                 routes=(Route("chat", "/ws", "websocket"),)), managed=True)
    versions = {"a": ["v1", "3.21"], "b": ["v2", "3.21"] if mode == "code" else ["v1", "3.22"]}
    before = build(root, "a", *versions["a"], cfg)
    after = build(root, "b", *versions["b"], cfg)
    assert (before["app_digest"] != after["app_digest"]) == (mode == "code")
    assert (before["lock_digest"] != after["lock_digest"]) == (mode == "dependency")
    (root / "key").unlink()
    def policy(*revoked, budget=8):
        write(root / "policy.json", dict(revoked=list(revoked), budgets={"shared": budget},
                                         revisions={"shared": 1}))
    policy(budget=7)
    try:
        plan(root, pub)
    except ConfigPolicyError:
        pass
    else:
        raise AssertionError("overcommitted DB")
    policy()
    assert plan(root, pub) == ["a", "b"]
    original = tree_digest(root / "a/release/app")
    original_env = environment_digest(root / "a/release/venv")
    workers = {}
    for slot in "ba":
        release = root / slot / "release"
        common = ["--config", release / "config.json", "--public-key", pub,
                  "--signature", release / "config.sig"]
        env = dict(os.environ, PYTHONPATH=f"{ROOT}/python:{release}/app", PYTHONNOUSERSITE="1",
                   UF_TEST_GATE=str(root))
        launch = [release / "venv/bin/python", "-B", "-m", "unifasty.worker",
            *common, "--pool-root", root / slot, "--index", "0", "--generation-id", slot,
            "--release-id", slot, "--release-root", release, "--config-revision", "1"]
        if faults and slot == "b":
            # 異なる venv の取り違え、および棚卸しにない配布物の混入を起動前に拒否する。
            unexpected = root / "extra" / "unexpected-1.0.dist-info"
            unexpected.mkdir(parents=True)
            (unexpected / "METADATA").write_text("Name: unexpected\nVersion: 1.0\n")
            for executable, path in ((root / "a/release/venv/bin/python", env["PYTHONPATH"]),
                                     (launch[0], f"{env['PYTHONPATH']}:{unexpected.parent}")):
                refusal = sp.run([executable, *launch[1:]], timeout=15, stderr=sp.PIPE,
                                 env=dict(env, PYTHONPATH=path))
                assert refusal.returncode == 2 and b"ReleaseError" in refusal.stderr
        workers[slot] = sp.Popen(launch, env=env)
        stack.callback(stop, workers[slot])
    entry = sp.Popen([gateway, *common, "--rollout-root", root], stderr=sp.DEVNULL)
    stack.callback(stop, entry)
    ctrl = Controller(root)
    for _ in range(100):
        assert all(p.poll() is None for p in [entry, *workers.values()])
        if (root / "control.sock").exists():
            state = ctrl.inspect()
            if state["ready_a"] and state["ready_b"]:
                break
        await asyncio.sleep(.2)
    else:
        raise RuntimeError("not ready")
    print(mode, "both ready", flush=True)
    if faults:
        await interruptions(ctrl, entry, stack, pub, policy)
        assert original_env == environment_digest(root / "a/release/venv")
        return
    async with httpx.AsyncClient(base_url="http://" + address, trust_env=False, timeout=5,
                                 limits=httpx.Limits(max_connections=32, max_keepalive_connections=32)) as client:
        index = 0
        async def marks(sequence):
            response = await client.post("/mark")
            assert response.raise_for_status().json() == [versions[g] for g in sequence]

        await marks("a")

        async def sample(hold=False):
            nonlocal index
            index += 1
            expected = index
            start = time.monotonic()
            response = await client.get("/", params={"i": expected, "hold": hold})
            duration = (time.monotonic() - start) * 1000
            data = response.raise_for_status().json()
            assert data[0] == expected and data[1:] in versions.values()
            return ("a" if data[1:] == versions["a"] else "b"), duration

        async def batch():
            return await asyncio.gather(*(sample() for _ in range(24)))

        async with connect("ws://" + address + "/ws", proxy=None, open_timeout=3) as ws:
            async def heartbeat():
                await ws.send("id")
                assert json.loads(await asyncio.wait_for(ws.recv(), 3)) == versions["a"]

            await heartbeat()
            if full:
                times = []
                end = time.monotonic() + 300
                report = time.monotonic() + 60
                while time.monotonic() < end:
                    times.extend(d for slot, d in await batch() if slot == "a")
                    if time.monotonic() >= report:
                        await heartbeat()
                        print(mode, "baseline requests", index, flush=True)
                        report += 60
                    await asyncio.sleep(.02)
                baseline = Window(len(times), 0, sorted(times)[(95 * len(times) + 99) // 100 - 1])
                print(mode, "baseline", baseline, flush=True)
                job = Promotion(ctrl, pub, "b", baseline)
                job.begin()
                count = 0
                report = time.monotonic() + 60
                while job.outcome == "running":
                    for slot, ms in await batch():
                        if slot == "b":
                            count += 1
                            job.record(ms, False)
                    if job.due():
                        await heartbeat()
                        prior = job.phase
                        measured = job.stage
                        job.tick()
                        if prior != job.phase or job.outcome != "running":
                            print(mode, "gate", prior, job.outcome, json.dumps(measured.diagnostics()), flush=True)
                        if time.monotonic() >= report:
                            print(mode, "phase", prior, "total", index, "candidate/min", count, flush=True)
                            report += 60
                            count = 0
                        if prior != job.phase:
                            print(mode, job.phase, index, flush=True)
                    await asyncio.sleep(.02)
                assert job.outcome == "promoted", job.outcome
            else:
                for revision, weight in enumerate((5, 25, 100)):
                    ctrl.publish(revision, "b", weight)
                    await batch()
            assert ctrl.drain_status("a", time.monotonic() - 1801, long_lived=True) == "held"
            assert (await sample())[0] == "b"
            await marks("ab")
            await heartbeat()
        for _ in range(50):
            if ctrl.drained("a", 1):
                break
            await asyncio.sleep(.05)
        else:
            raise AssertionError("A never drained")
        policy("a")
        try:
            rollback(ctrl, pub, 3, "a")
        except ReleaseError:
            assert ctrl.inspect()["revision"] == 3
        else:
            raise AssertionError("revoked fallback")
        policy("b")
        pending = asyncio.create_task(sample(hold=True))
        async with asyncio.timeout(2):
            while not (root / "entered").exists():
                await asyncio.sleep(.01)
        assert ctrl.inspect()["active_b"] >= 1
        rollback(ctrl, pub, 3, "a")
        policy()
        assert (await sample())[0] == "a"
        await marks("aba")
        assert not pending.done() and ctrl.inspect()["active_b"] >= 1
        assert not ctrl.drained("b", 1)
        (root / "resume").touch()
        assert (await pending)[0] == "b"
        assert ctrl.drained("b", 1)
        # Deliberately withdraw the candidate after a new canary starts.
        job = Promotion(ctrl, pub, "b", Window(300, 0, 10))
        job.begin()
        stop(workers["b"])
        for _ in range(40):
            if not ctrl.inspect()["ready_b"]:
                break
            await asyncio.sleep(.05)
        assert ctrl.inspect()["fallback"] == "a"
        assert all(slot == "a" for slot, _ in await batch())
        for _ in range(12):
            await asyncio.sleep(.5)
            job.tick()
            if job.outcome != "running":
                break
        assert job.outcome == "rolled_back", job.outcome
        assert job.stage.diagnostics()["reason"] == "readiness_failed"
        assert (await sample())[0] == "a"
        assert original == tree_digest(root / "a/release/app")
        assert original_env == environment_digest(root / "a/release/venv")
        assert plan(root, pub) == ["a", "b"]
        print("PASS", mode, "full" if full else "smoke", index, "requests", ctrl.inspect(), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("gateway", type=Path)
    parser.add_argument("mode", choices=("code", "dependency"))
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--full", action="store_true")
    group.add_argument("--faults", action="store_true")
    args = parser.parse_args()
    if not __debug__ or os.geteuid() == 0:
        sys.exit("requires assertions and non-root")
    with tempfile.TemporaryDirectory(dir="/tmp") as directory, ExitStack() as stack:
        asyncio.run(exercise(Path(directory), args.gateway, args.mode, args.full, stack, args.faults))
