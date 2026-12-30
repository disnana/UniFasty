"""Linux の実プロセスで Uvicorn 直結と P1 ゲートウェイ経由を比較する。"""

import argparse
import asyncio
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import http.client
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import socket
import ssl
import subprocess
import sys
import tempfile
from time import monotonic, sleep
from urllib.parse import urlsplit

import httpx
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent
HOST = "127.0.0.1"
TIMEOUT = 3
STARTUP_TIMEOUT = 15
VERSIONS = {
    "fastapi": "0.136.1",
    "starlette": "0.47.3",
    "h11": "0.16.0",
    "uvicorn": "0.47.0",
    "httpx": "0.28.1",
    "websockets": "15.0.1",
}


@dataclass(frozen=True)
class Endpoint:
    name: str
    port: int
    markers: Path
    tls: ssl.SSLContext | None

    @property
    def scheme(self):
        return "https" if self.tls else "http"

    @property
    def authority(self):
        return f"{HOST}:{self.port}"

    def client(self):
        return httpx.Client(
            base_url=f"{self.scheme}://{self.authority}",
            timeout=TIMEOUT,
            trust_env=False,
            verify=self.tls if self.tls else True,
        )


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def eventually(predicate, seconds, message):
    deadline = monotonic() + seconds
    while not predicate():
        if monotonic() >= deadline:
            raise AssertionError(message)
        sleep(0.025)


def loopback_ports():
    with socket.socket() as first, socket.socket() as second:
        first.bind((HOST, 0))
        second.bind((HOST, 0))
        return first.getsockname()[1], second.getsockname()[1]


def write_config(path, port, tls):
    config = {
        "schema_version": 1,
        "app": "p1_fixture:app",
        "workers": 1,
        "listen": f"{HOST}:{port}",
        "hosts": [HOST],
        "limits": {
            "body_bytes": 65536,
            "in_flight_per_worker": 16,
            "long_lived_per_worker": 4,
            "queue_per_worker": 0,
            "queue_timeout_ms": 100,
            "stream_buffer_bytes": 8192,
        },
        "routes": [
            {"id": "http", "prefix": "/", "mode": "http"},
            {"id": "events", "prefix": "/events", "mode": "sse", "idle_seconds": 15},
            {"id": "chat", "prefix": "/chat", "mode": "websocket", "idle_seconds": 15},
        ],
        "rates": [],
        "rules": [],
        "audit": {"required": False},
        "required_capabilities": ["http1", "sse", "websocket"],
    }
    if tls:
        config["tls"] = {"certificate_ref": "p1-cert", "key_ref": "p1-key"}
        config["required_capabilities"].append("tls")
    path.write_text(json.dumps(config), encoding="utf-8")


def generate_certificate(directory):
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", str(key), "-out", str(cert),
        ],
        check=True,
        timeout=STARTUP_TIMEOUT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    return cert, key


@contextmanager
def process(directory, name, command, markers=None):
    environment = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join(map(str, (ROOT / "python", FIXTURES))),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if markers is not None:
        markers.mkdir()
        environment["UNIFASTY_P1_MARKERS"] = str(markers)
    with (directory / f"{name}.log").open("w+b") as log:
        child = subprocess.Popen(
            command, env=environment, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
        )
        completed = False
        try:
            yield child
            completed = True
        finally:
            running = child.poll() is None
            if running:
                child.terminate()
            try:
                code = child.wait(timeout=STARTUP_TIMEOUT)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=TIMEOUT)
                raise AssertionError(f"{name}: SIGTERM 後の終了待ちが期限超過") from None
            finally:
                if not completed or not running:
                    log.seek(0)
                    print(f"{name} log:\n{log.read(16384).decode(errors='replace')}", file=sys.stderr)
            if completed:
                require(running and code in (0, -15), f"{name}: 終了コード {code}")
                if markers is not None:
                    require((markers / "shutdown").exists(), f"{name}: lifespan shutdown 未観測")


def wait_for_ready(endpoint, *children):
    with endpoint.client() as client:
        def ready():
            for child in children:
                require(child.poll() is None, f"{endpoint.name}: 準備前に子プロセスが終了")
            try:
                response = client.get("/ready")
                return (
                    response.status_code == 200
                    and response.json() == {"started": True}
                    and (endpoint.markers / "startup").exists()
                )
            except httpx.TransportError:
                return False

        eventually(ready, STARTUP_TIMEOUT, f"{endpoint.name}: 起動待ちが期限超過")


def check_scope(endpoint):
    target = "/mounted/capture/%E3%81%82%20b/?tag=x%20y&tag=z"
    wire = (
        f"POST {target} HTTP/1.1\r\nHost: {endpoint.authority}\r\n"
        "X-P1-Marker: one\r\nX-P1-Marker: two\r\n"
        "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        "9\r\nsynthetic\r\n8\r\n payload\r\n0\r\n\r\n"
    ).encode("ascii")
    with ExitStack() as stack:
        stream = stack.enter_context(socket.create_connection((HOST, endpoint.port), TIMEOUT))
        if endpoint.tls:
            stream = stack.enter_context(endpoint.tls.wrap_socket(stream, server_hostname=HOST))
        client, server = list(stream.getsockname()), list(stream.getpeername())
        stream.sendall(wire)
        with http.client.HTTPResponse(stream, method="POST") as response:
            response.begin()
            require(response.status == 200, f"scope HTTP {response.status}")
            scope = json.loads(response.read(8192))
    headers = scope.pop("headers")
    host = [value for name, value in headers if name == "host"]
    marker = [value for name, value in headers if name == "x-p1-marker"]
    require(host == [endpoint.authority], f"scope Host {host!r}")
    require(marker == ["one", "two"], f"scope 重複ヘッダー {marker!r}")
    require(len(headers) == 3, f"scope ヘッダー数 {len(headers)}")
    expected = {
        "type": "http", "http_version": "1.1", "method": "POST", "scheme": endpoint.scheme,
        "path": "/mounted/capture/あ b/", "root_path": "/mounted",
        "raw_path": "/mounted/capture/%E3%81%82%20b/", "query": "tag=x%20y&tag=z",
        "client": client, "server": server, "body_matches": True,
    }
    require(scope == expected, f"scope 差分 {scope!r} / 期待値 {expected!r}")


def check_redirect_and_cookies(endpoint):
    with endpoint.client() as client:
        response = client.get("/mounted/cookies?tag=x%20y")
        require(response.status_code == 307, f"redirect HTTP {response.status_code}")
        location = urlsplit(response.headers["location"])
        expected = (endpoint.scheme, endpoint.authority, "/mounted/cookies/", "tag=x%20y")
        actual = (location.scheme, location.netloc, location.path, location.query)
        require(actual == expected, f"redirect の Location {actual!r}")
        response = client.get(response.headers["location"])
        require(response.status_code == 200, f"cookies HTTP {response.status_code}")
        require(response.text == "cookie fixture", "cookies 応答本文")
        cookies = response.headers.get_list("set-cookie")
        require([value.split(";", 1)[0] for value in cookies] == ["alpha=first", "beta=second"],
                f"Set-Cookie の重複と順序 {cookies!r}")


def check_background(endpoint):
    with endpoint.client() as client:
        response = client.post("/background")
        require(response.status_code == 204, f"background HTTP {response.status_code}")
    eventually(lambda: (endpoint.markers / "background").is_file(), TIMEOUT, "背景処理 未観測")


def event(lines, expected):
    require(next(lines) == f"data: {expected}" and next(lines) == "", f"SSE {expected} 未観測")


def check_sse(endpoint):
    with endpoint.client() as client, client.stream("GET", "/events") as response:
        require(response.status_code == 200, f"SSE HTTP {response.status_code}")
        require(response.headers["content-type"].startswith("text/event-stream"), "SSE media type")
        lines = response.iter_lines()
        event(lines, "first")
        release = client.post("/release")
        require(release.status_code == 204, f"release HTTP {release.status_code}")
        event(lines, "second")
        require(next(lines, None) is None, "SSE 最終イベント後に余分な行")


def check_disconnect(endpoint):
    with endpoint.client() as client:
        with client.stream("GET", "/events/disconnect") as response:
            require(response.status_code == 200, f"切断用 SSE HTTP {response.status_code}")
            event(response.iter_lines(), "waiting")
        eventually(lambda: client.get("/observed").json()["disconnect"], TIMEOUT,
                   "HTTP クライアント切断後に ASGI http.disconnect を受信しなかった")


async def websocket_session(endpoint, *, server_closes):
    scheme = "wss" if endpoint.tls else "ws"
    kwargs = {"ssl": endpoint.tls} if endpoint.tls else {}
    async with connect(
        f"{scheme}://{endpoint.authority}/chat?tag=x%20y",
        subprotocols=["p1"], compression=None, proxy=None, open_timeout=TIMEOUT,
        close_timeout=TIMEOUT, **kwargs,
    ) as websocket:
        require(websocket.subprotocol == "p1", "サブプロトコルの選択")
        scope = json.loads(await asyncio.wait_for(websocket.recv(), TIMEOUT))
        expected = {
            "type": "websocket", "http_version": "1.1", "scheme": scheme, "path": "/chat",
            "root_path": "", "raw_path": "/chat", "query": "tag=x%20y",
            "client": list(websocket.local_address), "server": list(websocket.remote_address),
        }
        require(scope == expected, f"WebSocket scope 差分 {scope!r} / 期待値 {expected!r}")
        await asyncio.wait_for(websocket.send("synthetic text"), TIMEOUT)
        require(await asyncio.wait_for(websocket.recv(), TIMEOUT) == "synthetic text", "WebSocket テキスト往復")
        await asyncio.wait_for(websocket.send(b"\x00\x01\xff"), TIMEOUT)
        require(await asyncio.wait_for(websocket.recv(), TIMEOUT) == b"\x00\x01\xff", "WebSocket バイナリ往復")
        if server_closes:
            await asyncio.wait_for(websocket.send("close"), TIMEOUT)
            try:
                await asyncio.wait_for(websocket.recv(), TIMEOUT)
            except ConnectionClosed as exc:
                require(exc.rcvd is not None and (exc.rcvd.code, exc.rcvd.reason) == (1000, "fixture done"),
                        f"WebSocket サーバー Close {exc.rcvd}")
            else:
                raise AssertionError("WebSocket サーバー Close を受信しなかった")
        else:
            await websocket.close(code=1000, reason="fixture client done")
            require(websocket.close_code == 1000, f"WebSocket クライアント Close {websocket.close_code}")


def check_websocket(endpoint):
    async def sessions():
        await websocket_session(endpoint, server_closes=True)
        await websocket_session(endpoint, server_closes=False)

    asyncio.run(sessions())
    with endpoint.client() as client:
        eventually(lambda: client.get("/observed").json()["ws_client_close"], TIMEOUT,
                   "WebSocket Close 1000 が ASGI websocket.disconnect に届かなかった")


def check_unsupported(endpoint):
    with endpoint.client() as client:
        response = client.post("/background", headers={"Expect": "100-continue"}, content=b"")
        require(response.status_code == 417, f"非対応 Expect HTTP {response.status_code}")
        response = client.get("/__unifasty/probe")
        require(400 <= response.status_code < 500, f"公開側予約パス HTTP {response.status_code}")


def run_phase(directory, gateway, certificate=None):
    directory.mkdir(mode=0o700)
    direct_port, gateway_port = loopback_ports()
    tls = ssl.create_default_context(cafile=str(certificate[0])) if certificate else None
    direct = Endpoint("uvicorn", direct_port, directory / "direct", tls)
    forwarded = Endpoint("gateway", gateway_port, directory / "worker", tls)
    config, uds = directory / "config.json", directory / "app.sock"
    write_config(config, gateway_port, bool(tls))
    direct_cmd = [
        sys.executable, "-m", "uvicorn", "p1_fixture:app", "--host", HOST, "--port", str(direct_port),
        "--http", "h11", "--ws", "websockets", "--ws-per-message-deflate", "false",
        "--interface", "asgi3", "--loop", "asyncio", "--lifespan", "on",
        "--no-access-log", "--no-proxy-headers", "--no-server-header", "--no-date-header",
    ]
    gateway_cmd = [str(gateway), "--config", str(config), "--uds", str(uds)]
    if certificate:
        cert, key = map(str, certificate)
        direct_cmd.extend(["--ssl-certfile", cert, "--ssl-keyfile", key])
        gateway_cmd.extend(["--cert", cert, "--key", key])
    worker_cmd = [
        sys.executable, "-m", "unifasty.worker", "--config", str(config), "--uds", str(uds),
    ]
    cases = (
        ("scope", check_scope),
        ("redirect/set-cookie", check_redirect_and_cookies),
        ("background", check_background),
        ("sse-sequential", check_sse),
        ("http-disconnect", check_disconnect),
        ("websocket", check_websocket),
    )
    failed = []
    with ExitStack() as stack:
        direct_process = stack.enter_context(process(directory, "direct", direct_cmd, direct.markers))
        wait_for_ready(direct, direct_process)
        worker_process = stack.enter_context(process(directory, "worker", worker_cmd, forwarded.markers))
        edge_process = stack.enter_context(process(directory, "gateway", gateway_cmd))
        wait_for_ready(forwarded, worker_process, edge_process)
        for endpoint, checks in ((direct, cases), (forwarded, (*cases, ("unsupported", check_unsupported)))):
            for name, check in checks:
                label = f"{endpoint.scheme} {endpoint.name} {name}"
                try:
                    check(endpoint)
                except Exception as exc:
                    failed.append(label)
                    print(f"FAIL {label} {type(exc).__name__} {exc}", file=sys.stderr, flush=True)
                else:
                    print(f"PASS {label}", flush=True)
    print(f"PASS {direct.scheme} lifespan.startup/lifespan.shutdown uvicorn + worker", flush=True)
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", type=Path, required=True, help="Linux ゲートウェイ実行ファイルの絶対パス")
    args = parser.parse_args()
    require(sys.platform == "linux", "この試験は Linux の Unix socket と実プロセスを使う")
    require(args.gateway.is_absolute() and args.gateway.is_file(), "ゲートウェイ実行ファイルを確認してください")
    installed = {name: version(name) for name in VERSIONS}
    require(installed == VERSIONS, f"依存バージョン差分 {installed!r} / 期待値 {VERSIONS!r}")
    print(f"Python {platform.python_version()} Linux {platform.release()} | "
          + " ".join(f"{name}={value}" for name, value in installed.items()), flush=True)
    failed = []
    with tempfile.TemporaryDirectory(prefix="unifasty-p1-", dir="/tmp") as temporary:
        directory = Path(temporary)
        certificate = generate_certificate(directory)
        for phase, cert in (("plain", None), ("tls", certificate)):
            try:
                failed.extend(run_phase(directory / phase, args.gateway, cert))
            except Exception as exc:
                failed.append(phase)
                print(f"FAIL {phase} {type(exc).__name__} {exc}", file=sys.stderr, flush=True)
    require(not failed, f"P1 受入失敗 {', '.join(failed)}")
    print("PASS P1 Uvicorn 直結とゲートウェイ経由の通信契約", flush=True)


if __name__ == "__main__":
    main()
