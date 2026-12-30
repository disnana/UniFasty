#!/usr/bin/env python3
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import http.client
from importlib.metadata import version
import json
import math
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import perf_counter, sleep

from p1_bench_app import PATH, PAYLOAD


ROOT = Path(__file__).resolve().parents[2]
HOST = "127.0.0.1"
TIMEOUT_SECONDS = 2
RSS_SAMPLE_SECONDS = 0.1
UVICORN = [
    sys.executable, "-m", "uvicorn", "p1_bench_app:app",
    "--workers", "1", "--loop", "asyncio", "--http", "h11",
    "--lifespan", "on", "--no-access-log", "--no-proxy-headers",
]


def write_gateway_config(path, port):
    path.write_text(json.dumps({
        "schema_version": 1,
        "app": "p1_bench_app:app",
        "workers": 1,
        "listen": f"{HOST}:{port}",
        "hosts": [HOST],
        "limits": {
            "body_bytes": 1048576,
            "in_flight_per_worker": 64,
            "long_lived_per_worker": 16,
            "queue_per_worker": 16,
            "queue_timeout_ms": 50,
            "stream_buffer_bytes": 65536,
        },
        "routes": [{"id": "small", "prefix": PATH, "mode": "http"}],
        "rates": [],
        "rules": [],
        "audit": {"required": False},
        "required_capabilities": ["http1"],
    }), encoding="utf-8")


def write_nginx_config(path, port):
    path.write_text(f"""
daemon off;
master_process off;
worker_processes 1;
pid nginx.pid;
error_log stderr warn;
events {{ worker_connections 512; }}
http {{
    access_log off;
    client_body_temp_path client_body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    uwsgi_temp_path uwsgi;
    scgi_temp_path scgi;
    client_max_body_size 1m;
    keepalive_timeout 0;
    server {{
        listen {HOST}:{port};
        location / {{
            proxy_pass http://unix:{path.parent / "worker.sock"}:;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header Connection close;
            proxy_buffering off;
            proxy_request_buffering off;
            proxy_next_upstream off;
        }}
    }}
}}
""", encoding="utf-8")


def commands(case, directory, port, args):
    upstream = directory / "worker.sock"
    if case == "U":
        return {"uvicorn": [*UVICORN, "--host", HOST, "--port", str(port)]}
    if case == "N":
        config = directory / "nginx.conf"
        write_nginx_config(config, port)
        return {
            "uvicorn": [*UVICORN, "--uds", str(upstream)],
            "nginx": [str(args.nginx), "-p", f"{directory}/", "-c", str(config), "-e", "stderr"],
        }
    config = directory / "config.json"
    write_gateway_config(config, port)
    return {
        "unifasty_worker": [
            sys.executable, "-m", "unifasty.worker", "--config", str(config), "--uds", str(upstream),
        ],
        "gateway": [str(args.gateway), "--config", str(config), "--uds", str(upstream)],
    }


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def request(port):
    started = perf_counter()
    connection = http.client.HTTPConnection(HOST, port, timeout=TIMEOUT_SECONDS)
    try:
        connection.request("GET", PATH, headers={"Host": HOST, "Connection": "close"})
        with connection.getresponse() as response:
            body = response.read(len(PAYLOAD) + 1)
            if response.status != 200:
                outcome = f"http_{response.status}"
            elif response.version != 11 or body != PAYLOAD:
                outcome = "response_mismatch"
            else:
                outcome = "ok"
    except TimeoutError:
        outcome = "timeout"
    except (http.client.HTTPException, OSError) as exc:
        outcome = type(exc).__name__
    finally:
        connection.close()
    return outcome, (perf_counter() - started) * 1000


def readiness(processes, port):
    deadline = perf_counter() + 10
    while perf_counter() < deadline:
        for name, process in processes.items():
            if process.poll() is not None:
                raise RuntimeError(f"{name} exited with {process.returncode}")
        outcome, _ = request(port)
        if outcome == "ok":
            return
        sleep(0.05)
    raise RuntimeError(f"readiness failed ({outcome})")


def load(pool, port, clients, requests):
    def client(count):
        return [request(port) for _ in range(count)]

    per_client, extra = divmod(requests, clients)
    batches = pool.map(client, (per_client + (index < extra) for index in range(clients)))
    return [sample for batch in batches for sample in batch]


def cpu_seconds(pid):
    # comm フィールドには空白や閉じ括弧が入ることがある。
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def rss_kib(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    raise RuntimeError(f"RSS unavailable for pid {pid}")


def measure(pool, processes, port, args):
    pids = {name: proc.pid for name, proc in processes.items()}
    pids["client"] = os.getpid()
    finished = Event()
    rss_samples = [{name: rss_kib(pid) for name, pid in pids.items()}]
    sampling_errors = []

    def sample_rss():
        while not finished.wait(RSS_SAMPLE_SECONDS):
            try:
                rss_samples.append({name: rss_kib(pid) for name, pid in pids.items()})
            except (OSError, RuntimeError) as exc:
                sampling_errors.append(str(exc))
                break

    sampler = Thread(target=sample_rss)
    sampler.start()
    try:
        before = {name: cpu_seconds(pid) for name, pid in pids.items()}
        started = perf_counter()
        attempts = load(pool, port, args.clients, args.requests)
        elapsed = perf_counter() - started
        after = {}
        final_rss = {}
        for name, pid in pids.items():
            try:
                after[name] = cpu_seconds(pid)
                final_rss[name] = rss_kib(pid)
            except (OSError, RuntimeError) as exc:
                sampling_errors.append(str(exc))
    finally:
        finished.set()
        sampler.join()
    if len(final_rss) == len(pids):
        rss_samples.append(final_rss)

    successes = [latency for outcome, latency in attempts if outcome == "ok"]
    failures = Counter(outcome for outcome, _ in attempts if outcome != "ok")
    resources = {}
    for name in pids:
        resources[name] = {
            "cpu_seconds": round(after[name] - before[name], 3) if name in after else None,
            "sampled_peak_rss_kib": max(sample[name] for sample in rss_samples),
        }
    server_cpu = [resources[name]["cpu_seconds"] for name in processes]
    cpu_total = round(sum(server_cpu), 3) if None not in server_cpu else None
    return {
        "elapsed_seconds": elapsed,
        "issued": len(attempts),
        "success": len(successes),
        "failures_by_outcome": dict(failures),
        "success_rps": len(successes) / elapsed,
        "success_latency_ms": percentiles(successes),
        "all_latency_ms": percentiles([latency for _, latency in attempts]),
        "server_cpu_seconds": cpu_total,
        "server_cpu_seconds_per_1000_success": (
            cpu_total * 1000 / len(successes) if successes and cpu_total is not None else None
        ),
        "sampled_peak_server_rss_sum_kib": max(
            sum(sample[name] for name in processes) for sample in rss_samples
        ),
        "rss_sample_count": len(rss_samples),
        "resources": resources,
        "sampling_errors": sampling_errors,
    }


def percentiles(latencies):
    if not latencies:
        return None
    ordered = sorted(latencies)
    return {
        f"p{q}": ordered[math.ceil(q * len(ordered) / 100) - 1]
        for q in (50, 95, 99)
    }


def run_case(case, args):
    result = {"case": case}
    with TemporaryDirectory(prefix="unifasty-p1-", dir="/tmp") as name:
        directory = Path(name)
        logs = {}
        try:
            with socket.socket() as reservation:
                reservation.bind((HOST, 0))
                port = reservation.getsockname()[1]
                launch = commands(case, directory, port, args)
            result["commands"] = launch
            result["listen"] = f"{HOST}:{port}"
            with ExitStack() as stack:
                processes = {}
                for label, command in launch.items():
                    log = directory / f"{label}.log"
                    logs[label] = log
                    with log.open("wb") as output:
                        process = subprocess.Popen(
                            command, cwd=directory, env=args.child_env,
                            stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                        )
                    stack.callback(stop, process)
                    processes[label] = process
                readiness(processes, port)
                with ThreadPoolExecutor(max_workers=args.clients) as pool:
                    warmup = load(pool, port, args.clients, args.warmup)
                    result["warmup_outcomes"] = dict(Counter(outcome for outcome, _ in warmup))
                    result.update(measure(pool, processes, port, args))
                result["unexpected_exits"] = {
                    name: process.returncode for name, process in processes.items()
                    if process.poll() is not None
                }
        except (OSError, RuntimeError) as exc:
            result["error"] = str(exc)
            result["startup_log_tail"] = {
                label: log.read_bytes()[-4096:].decode("utf-8", errors="replace")
                for label, log in logs.items() if log.exists()
            }
    return result


def main():
    parser = argparse.ArgumentParser(description="隔離 Linux 上での P1 U/N/R 初回計測")
    parser.add_argument("--gateway", required=True, type=Path)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--requests", type=int, default=3000)
    parser.add_argument("--warmup", type=int, default=300)
    parser.add_argument("--clients", type=int, default=8)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() == 0:
        parser.error("非特権ユーザーの Linux が必要です")
    for path in (args.gateway, args.nginx):
        if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
            parser.error(f"実行可能ファイルの絶対パスが必要です ({path})")
    if not (1 <= args.clients <= 64 and 1 <= args.requests <= 100000 and 0 <= args.warmup <= 10000):
        parser.error("clients は 1〜64、requests は 1〜100000、warmup は 0〜10000")
    args.child_env = dict(os.environ, PYTHONPATH=os.pathsep.join((
        str(ROOT / "python"), str(ROOT / "bench" / "p1"),
    )))
    with args.gateway.open("rb") as binary:
        gateway_digest = hashlib.file_digest(binary, "sha256").hexdigest()
    nginx_version = subprocess.run(
        [str(args.nginx), "-v"], text=True, capture_output=True, timeout=5, check=False,
    )
    results = [run_case(case, args) for case in ("U", "N", "R")]
    print(json.dumps({
        "stage": "P1 exploratory",
        "kernel": platform.uname().release,
        "machine": platform.machine(),
        "cpu_affinity": sorted(os.sched_getaffinity(0)),
        "python": platform.python_version(),
        "packages": {name: version(name) for name in ("fastapi", "starlette", "uvicorn", "h11")},
        "nginx_version": (nginx_version.stdout + nginx_version.stderr).strip(),
        "gateway_sha256": gateway_digest,
        "workload": {
            "workers": 1,
            "client_protocol": "HTTP/1.1",
            "client_keep_alive": False,
            "tls": False,
            "clients": args.clients,
            "requests_per_case": args.requests,
            "warmup_requests_per_case": args.warmup,
            "response_body_bytes": len(PAYLOAD),
            "timeout_seconds_per_socket_operation": TIMEOUT_SECONDS,
            "rss_sample_seconds": RSS_SAMPLE_SECONDS,
        },
        "results": results,
    }, ensure_ascii=False, indent=2))
    return int(any(
        "error" in row or row["success"] != args.requests or row["sampling_errors"]
        or row["unexpected_exits"] or set(row["warmup_outcomes"]) - {"ok"}
        for row in results
    ))


if __name__ == "__main__":
    sys.exit(main())
