"""Isolated non-root systemd user session only. No permanent units or credentials."""
from array import array
from contextlib import ExitStack, contextmanager
import fcntl
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import termios
import tempfile
import time

import httpx

ROOT = Path(__file__).resolve().parents[2]


def run(*args):
    return sp.run(args, check=True, timeout=15, stdout=sp.PIPE, text=True).stdout.strip()


def ctl(*args):
    return run("systemctl", "--user", *args)


def wait(fn, message, seconds=35):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        try:
            if result := fn():
                print("PASS", message, flush=True)
                return result
        except (httpx.HTTPError, ValueError, FileNotFoundError):
            pass
        time.sleep(0.25)
    raise RuntimeError(message)


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=12)
        except sp.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
            raise


@contextmanager
def dependency_listener(path):
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        try:
            listener.listen(16)
            yield
        finally:
            path.unlink()


def check_dependency(client, path, identities, latest_status, audit):
    def dependency_workers(status, availability):
        seen = set()
        for _ in range(8):
            response = client.get("/shared-dependency")
            body = response.json()
            assert response.status_code == status and body["dependency"] == availability
            seen.add(body["pid"])
            if seen == identities:
                return
        raise RuntimeError(f"Shared dependency {availability} on worker PIDs {seen}, expected {identities}")

    with dependency_listener(path):
        dependency_workers(200, "available")

    before = latest_status()
    audit_before = audit.read_bytes()
    dependency_workers(503, "unavailable")
    live = set()
    for _ in range(8):
        response = client.get("/")
        assert response.status_code == 200
        live.add(response.json())
    assert live == identities

    def unchanged_during_outage():
        status = latest_status()
        assert status["status"] == "ok"
        for original, current in zip(before["workers"], status["workers"], strict=True):
            for field in ("slot", "unit", "pid", "start_id", "state"):
                assert original[field] == current[field]
        assert audit.read_bytes() == audit_before
        return status["updated_at_ms"] >= before["updated_at_ms"] + 2_000

    wait(unchanged_during_outage, "shared dependency unavailable, both workers stay healthy", 8)
    with dependency_listener(path):
        dependency_workers(200, "available")
    assert audit.read_bytes() == audit_before
    print("PASS shared dependency restored", flush=True)


def check_observation(client, sink, capacity, identities):
    deadline = time.monotonic() + 15
    for _ in range(512):
        assert time.monotonic() < deadline, "observation saturation traffic timed out"
        assert client.post("/").status_code == 403

    def pipe_full():
        unread = array("i", [0])
        fcntl.ioctl(sink, termios.FIONREAD, unread, True)
        return capacity - unread[0] < 64

    wait(pipe_full, "unread observation pipe saturated", 5)
    response = client.get("/")
    assert response.status_code == 200 and response.json() in identities

    os.set_blocking(sink.fileno(), False)
    pending = b""

    def reports_drops():
        nonlocal pending
        try:
            pending += os.read(sink.fileno(), capacity)
        except BlockingIOError:
            return False
        *rows, pending = pending.split(b"\n")
        return any(json.loads(row)["dropped"] > 0 for row in rows)

    wait(reports_drops, "requests continue with blocked observations and drops are reported", 5)


def exhaust_restart_budget(units, pid, latest_status, cli_status, get, audit):
    previous, peer = latest_status()["workers"]
    assert previous["state"] == peer["state"] == "running"
    start_ids = {previous["start_id"], peer["start_id"]}

    def after_kill():
        status = latest_status()
        victim, survivor = status["workers"]
        for field in ("slot", "unit", "state", "pid", "start_id"):
            assert survivor[field] == peer[field]
        if victim["state"] == "isolated":
            return status
        if victim["state"] == "running" and victim["start_id"] != previous["start_id"]:
            return status
        return None

    for _ in range(5):
        assert previous["pid"] == pid(0) > 0
        ctl("kill", "--kill-whom=main", "--signal=SIGKILL", units[0])
        status = wait(after_kill, "failed slot reconciled with its observed restart budget", 25)
        current = status["workers"][0]
        if current["state"] == "isolated":
            break
        assert current["start_id"] not in start_ids
        start_ids.add(current["start_id"])
        previous = current
        wait(lambda: get().json() == current["pid"], "fresh start identity is routable")
    else:
        raise RuntimeError("Worker restart budget did not exhaust after five failures")

    assert current["attempts_in_window"] == 5
    assert current["pid"] == pid(0) == 0
    assert current["start_id"] == previous["start_id"]
    assert cli_status()["workers"][0] == current
    audit_before = audit.read_bytes()

    last_checked = status["updated_at_ms"]

    def stays_isolated():
        nonlocal last_checked
        newest = latest_status()
        assert newest["workers"][0] == current
        assert newest["workers"][1]["start_id"] == peer["start_id"]
        assert audit.read_bytes() == audit_before
        assert pid(0) == 0 and pid(1) == peer["pid"]
        # Sample per observed control tick, not per polling iteration. Repeating
        # requests on an unchanged snapshot charges the independent IP budget.
        if newest["updated_at_ms"] == last_checked:
            return False
        last_checked = newest["updated_at_ms"]
        for _ in range(3):
            response = get()
            assert response.status_code == 200, f"survivor HTTP {response.status_code}"
            assert response.json() == peer["pid"]
        return newest["updated_at_ms"] >= status["updated_at_ms"] + 3_000

    wait(stays_isolated, "restart budget exhausted, healthy peer keeps serving", 10)


def exercise(area, binary):
    prefix = "unifasty-" + area.name
    units = [f"{prefix}@{i}.service" for i in range(2)]
    unit_dir = Path(os.environ["XDG_RUNTIME_DIR"]) / "systemd/user"
    unit_dir.mkdir(parents=True, exist_ok=True)
    template = unit_dir / f"{prefix}@.service"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    address = f"127.0.0.1:{port}"
    key, pub, sig = [area / name for name in ("key", "pub", "sig")]
    cfg = area / "config.json"
    dependency = area / "dependency.sock"
    audit = area / "audit.jsonl"
    settings = json.loads(run(sys.executable, "-m", "unifasty", "check", "settings:config", "--json"))
    settings.update(workers=2, app="fixture:app", listen=address,
                    routes=[dict(id="root", prefix="/", mode="http")],
                    rules=[dict(id="deny", route="root", methods=["POST"], action="deny")],
                    rates=[dict(keys=["ip"], per_second=1, burst=60)])
    cfg.write_text(json.dumps(settings))
    run("openssl", "genpkey", "-algorithm", "ed25519", "-out", key)
    run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", pub)
    run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", cfg, "-out", sig)
    key.unlink()
    args = f"--config {cfg} --public-key {pub} --signature {sig} --pool-root {area}"
    manage_args = ["bash", "scripts/manage", area, "2", prefix]
    control_dir = ROOT / "control"

    def pid(i):
        return int(ctl("show", "--value", "-p", "MainPID", units[i]))

    def latest_status():
        return json.loads((area / "status.json").read_bytes())

    def cli_status():
        return json.loads(run(sys.executable, "-m", "unifasty", "status",
                              "--root", area, "--json"))

    def stop_workers():
        ctl("stop", *units)
        for unit in units:
            if ctl("show", "--value", "-p", "ActiveState", unit) == "failed":
                ctl("reset-failed", unit)

    with ExitStack() as cleanup:
        cleanup.callback(ctl, "daemon-reload")
        with template.open("x") as f:
            cleanup.callback(template.unlink)
            f.write(f"""[Service]
Type=exec
Restart=no
NoNewPrivileges=yes
RuntimeMaxSec=240
UMask=0077
Environment="PYTHONPATH={ROOT}/python:{ROOT}/tests/p2" PYTHONDONTWRITEBYTECODE=1
Environment="UF_TEST_DEPENDENCY={dependency}"
ExecStart="{sys.executable}" -m unifasty.worker {args} --index %i
""")
        ctl("daemon-reload")
        cleanup.callback(stop_workers)

        def manage():
            child = sp.Popen(manage_args, cwd=control_dir)
            cleanup.callback(stop, child)
            return child

        manager = manage()
        gateway = sp.Popen([binary, *args.split()], stderr=sp.PIPE)
        cleanup.callback(gateway.stderr.close)
        cleanup.callback(stop, gateway)
        pipe_capacity = fcntl.fcntl(gateway.stderr, fcntl.F_SETPIPE_SZ, 4096)
        with httpx.Client(base_url="http://" + address, timeout=2, trust_env=False) as client:
            def get():
                # Poll at most twice per second until each worker is ready.
                # Leave burst capacity for the assertions and the final 429 test.
                time.sleep(0.25)
                return client.get("/")

            seen = set()

            def balanced():
                r = get()
                if r.status_code == 200:
                    seen.add(r.json())
                return len(seen) == 2

            wait(balanced, "two live workers")
            assert seen == {pid(0), pid(1)}

            def status_converges():
                status = latest_status()
                workers = status["workers"]
                if (status["status"] == "ok" and [w["unit"] for w in workers] == units
                        and all(w["state"] == "running" and w["start_id"] for w in workers)
                        and {w["pid"] for w in workers} == seen):
                    return status
                return None

            status = wait(status_converges, "initial worker status converged")
            assert cli_status()["workers"] == status["workers"]
            assert {w["pid"] for w in status["workers"]} == seen
            print("PASS status PID agreement")
            duplicate = sp.run(manage_args, cwd=control_dir, timeout=10, check=False)
            assert duplicate.returncode == 1 and manager.poll() is None
            print("PASS second control process refused")
            assert client.post("/").status_code == 403
            print("PASS WAF")
            check_observation(client, gateway.stderr, pipe_capacity, seen)
            check_dependency(client, dependency, seen, latest_status, audit)
            old = pid(0)
            ctl("kill", "--kill-whom=main", "--signal=SIGKILL", units[0])
            wait(lambda: pid(0) not in (0, old), "worker replaced")
            new = pid(0)
            wait(lambda: get().json() == new, "replacement routable")
            seen.remove(old)
            seen.add(new)
            replacement = wait(status_converges, "replacement PID and start identity converge")
            assert replacement["workers"][0]["start_id"] != status["workers"][0]["start_id"]
            assert replacement["workers"][1]["start_id"] == status["workers"][1]["start_id"]
            assert manager.poll() is None
            stop(manager)
            assert get().status_code == 200
            print("PASS control stopped, data plane active")
            ctl("stop", *units)
            wait(lambda: get().status_code == 503, "all down returns 503")
            assert audit.stat().st_size > 0
            audit.rename(area / "saved-audit")
            audit.mkdir()
            manager = manage()
            time.sleep(5)
            assert pid(0) == pid(1) == 0
            wait(lambda: latest_status()["status"] == "audit_unavailable",
                 "status converges while audit is unavailable", 8)
            print("PASS unavailable audit prevents restart")
            stop(manager)
            audit.rmdir()
            (area / "saved-audit").rename(audit)
            manager = manage()
            seen.clear()
            wait(balanced, "control restart reconciliation", 55)
            assert seen == {pid(0), pid(1)}
            recovered = wait(status_converges, "worker status converges after control restart")
            assert cli_status()["workers"] == recovered["workers"]
            assert {w["start_id"] for w in recovered["workers"]}.isdisjoint(
                w["start_id"] for w in replacement["workers"]
            )
            exhaust_restart_budget(units, pid, latest_status, cli_status, get, audit)
            assert 429 in [client.get("/").status_code for _ in range(75)]
            print("PASS IP rate limit")


if __name__ == "__main__":
    if (sys.platform != "linux" or not __debug__ or not os.getuid() or not os.geteuid()
            or len(sys.argv) != 2 or not Path(sys.argv[1]).is_absolute()):
        sys.exit("Run unprivileged with assertions enabled and an absolute gateway path")
    os.environ["PYTHONPATH"] = f"{ROOT}/python:{ROOT}/examples/minimal"
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="uf") as folder:
        exercise(Path(folder), sys.argv[1])
