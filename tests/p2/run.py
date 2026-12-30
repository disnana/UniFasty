"""Isolated non-root systemd user session only. No permanent units or credentials."""
import json
import os
from pathlib import Path
import signal
import socket
import subprocess as sp
import sys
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
            if fn():
                print("PASS", message, flush=True)
                return
        except (httpx.HTTPError, ValueError, FileNotFoundError):
            pass
        time.sleep(0.25)
    raise RuntimeError(message)


def stop(child):
    if child and child.poll() is None:
        child.terminate()
        child.wait(timeout=12)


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
    with template.open("x") as f:
        f.write(f"""[Service]
Type=exec
Restart=no
NoNewPrivileges=yes
RuntimeMaxSec=240
UMask=0077
Environment="PYTHONPATH={ROOT}/python:{ROOT}/tests/p2" PYTHONDONTWRITEBYTECODE=1
ExecStart="{sys.executable}" -m unifasty.worker {args} --index %i
""")
    manager = gateway = None

    def manage():
        return sp.Popen(["flock", "-n", "-F", area / "lock", "mix", "run",
                         "scripts/manage.exs", area, "2", prefix], cwd=ROOT / "control")

    def pid(i):
        return int(ctl("show", "--value", "-p", "MainPID", units[i]))

    try:
        ctl("daemon-reload")
        manager = manage()
        gateway = sp.Popen([binary, *args.split()], stderr=sp.DEVNULL)
        with httpx.Client(base_url="http://" + address, timeout=2, trust_env=False) as client:
            def get():
                return client.get("/")

            seen = set()

            def balanced():
                r = get()
                if r.status_code == 200:
                    seen.add(r.json())
                return len(seen) == 2

            wait(balanced, "two live workers")
            assert seen == {pid(0), pid(1)}
            status = json.loads(run(sys.executable, "-m", "unifasty", "status",
                                    "--root", area, "--json"))
            assert {w["pid"] for w in status["workers"]} == seen
            print("PASS status PID agreement")
            assert client.post("/").status_code == 403
            print("PASS WAF")
            old = pid(0)
            ctl("kill", "--signal=SIGKILL", units[0])
            wait(lambda: pid(0) not in (0, old), "worker replaced")
            new = pid(0)
            wait(lambda: get().json() == new, "replacement routable")
            assert manager.poll() is None
            stop(manager)
            assert get().status_code == 200
            print("PASS control stopped, data plane active")
            ctl("stop", *units)
            wait(lambda: get().status_code == 503, "all down returns 503")
            audit = area / "audit.jsonl"
            assert audit.stat().st_size > 0
            audit.rename(area / "saved-audit")
            audit.mkdir()
            manager = manage()
            time.sleep(5)
            assert pid(0) == pid(1) == 0
            print("PASS unavailable audit prevents restart")
            stop(manager)
            audit.rmdir()
            (area / "saved-audit").rename(audit)
            manager = manage()
            seen.clear()
            wait(balanced, "control restart reconciliation", 55)
            assert 429 in [get().status_code for _ in range(75)]
            print("PASS IP rate limit")
    finally:
        stop(manager)
        stop(gateway)
        ctl("stop", *units)
        template.unlink()
        ctl("daemon-reload")


if __name__ == "__main__":
    if not __debug__ or not os.getuid() or not Path(sys.argv[1]).is_absolute():
        sys.exit("Run unprivileged with assertions enabled and an absolute gateway path")
    os.environ["PYTHONPATH"] = f"{ROOT}/python:{ROOT}/examples/minimal"
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="uf") as folder:
        exercise(Path(folder), sys.argv[1])
