"""P0-A HTTP/1.1 fixture runner for the loopback TCP PoC."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from http.client import HTTPResponse
from importlib.metadata import version
from pathlib import Path
from queue import Empty, Queue
import argparse
import json
import os
import socket
import subprocess
import sys
from threading import Thread
from time import monotonic, sleep

from fastapi import FastAPI, Request
import uvicorn

ROOT = Path(__file__).resolve().parent
DEADLINE = 5
WIRE_LIMIT = 4096
CLIENT_PORT = b"x-unifasty-poc-client-port"
SERVER_PORT = b"x-unifasty-poc-server-port"
FRAMING_NAMES = ("host", "content-length", "transfer-encoding")
TRANSPORT_FIELDS = {"connection", "content-length", "transfer-encoding"}
VERSIONS = {
    "fastapi": "0.136.1",
    "starlette": "0.47.3",
    "uvicorn": "0.47.0",
    "h11": "0.16.0",
}


@dataclass(frozen=True)
class Fixture:
    name: str
    method: str = "GET"
    target: str = "/capture/item"
    path: str = "/capture/item"
    host: str = "fixture.test"
    fields: tuple[tuple[str, str], ...] = ()
    wire_body: bytes = b""
    body_length: int = 0
    status: int = 200
    fragment_head: bool = False

    def wire(self):
        headers = [f"{self.method} {self.target} HTTP/1.1", f"Host: {self.host}"]
        if self.status == 200 and not any(name.lower() == "connection" for name, _ in self.fields):
            headers.append("Connection: close")
        headers.extend(f"{name}: {value}" for name, value in self.fields)
        return ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + self.wire_body

    @property
    def framing(self):
        return {
            name: [value for key, value in (("host", self.host), *self.fields) if key.lower() == name]
            for name in FRAMING_NAMES
        }


FIXTURES = (
    Fixture("origin-form"),
    Fixture(
        "percent-encoded-target-and-repeatable-field",
        target="/capture/%E3%81%82%20b?tag=x%20y&tag=z",
        path="/capture/あ b",
        fields=(("X-Fixture-Marker", "first"), ("x-fixture-marker", "second")),
        fragment_head=True,
    ),
    Fixture(
        "content-length",
        method="POST",
        fields=(("Content-Length", "5"),),
        wire_body=b"abcde",
        body_length=5,
    ),
    Fixture(
        "chunked",
        method="POST",
        fields=(("Transfer-Encoding", "chunked"),),
        wire_body=b"2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n",
        body_length=5,
    ),
    Fixture(
        "connection-nominated-field",
        fields=(("Connection", "close, X-Hop-Marker"), ("X-Hop-Marker", "local")),
    ),
    Fixture("host-allowlist", host="other.test", status=400),
    Fixture(
        "unsupported-expectation",
        method="POST",
        fields=(("Expect", "100-continue"), ("Content-Length", "0")),
        status=417,
    ),
)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


class ScopeRecorder:
    def __init__(self, forwarded):
        self.calls = 0
        self.forwarded = forwarded
        self.app = FastAPI()
        self.app.add_api_route("/capture/{segment}", self.capture, methods=["GET", "POST"])

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            self.calls += 1
            forwarded = {
                name: value for name, value in scope["headers"] if name in (CLIENT_PORT, SERVER_PORT)
            }
            if self.forwarded:
                scope = {
                    **scope,
                    "client": ("127.0.0.1", int(forwarded[CLIENT_PORT])),
                    "server": ("127.0.0.1", int(forwarded[SERVER_PORT])),
                    "headers": [
                        (name, value)
                        for name, value in scope["headers"]
                        if name not in (CLIENT_PORT, SERVER_PORT)
                    ],
                }
        await self.app(scope, receive, send)

    async def capture(self, request: Request):
        scope = request.scope
        body = await request.body()
        return {
            **{key: scope[key] for key in (
                "type", "http_version", "method", "scheme", "path", "root_path", "client", "server"
            )},
            "raw_path": scope["raw_path"].decode("ascii"),
            "query_string": scope["query_string"].decode("ascii"),
            "headers": [
                (name.decode("ascii"), value.decode("ascii"))
                for name, value in scope["headers"]
            ],
            "body_length": len(body),
            "fixture_body_matches": body in (b"", b"abcde"),
        }


@contextmanager
def worker(*, forwarded):
    recorder = ScopeRecorder(forwarded)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        port = listener.getsockname()[1]
        configuration = uvicorn.Config(
            recorder, http="h11", ws="none", loop="asyncio", interface="asgi3",
            proxy_headers=False, access_log=False, log_level="warning",
        )
        server = uvicorn.Server(configuration)
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = monotonic() + DEADLINE
            while not server.started:
                require(thread.is_alive() and monotonic() < deadline, "Uvicorn did not start")
                sleep(0.01)
            yield port, recorder
        finally:
            server.should_exit = True
            thread.join(DEADLINE)
            require(not thread.is_alive(), "Uvicorn did not shut down")


@contextmanager
def rust_server(binary, *arguments):
    with subprocess.Popen([binary, *arguments], stdout=subprocess.PIPE, text=True) as process:
        line = Queue(maxsize=1)
        Thread(target=lambda: line.put(process.stdout.readline()), daemon=True).start()
        try:
            try:
                port = int(line.get(timeout=DEADLINE))
            except (Empty, ValueError) as exc:
                raise RuntimeError("Rust HTTP fixture listener did not start") from exc
            yield port
        finally:
            process.terminate()
            try:
                process.wait(timeout=DEADLINE)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=DEADLINE)


def request(port, fixture, *, must_close=False):
    with socket.create_connection(("127.0.0.1", port), timeout=DEADLINE) as stream:
        local = list(stream.getsockname())
        peer = list(stream.getpeername())
        wire = fixture.wire()
        if fixture.fragment_head:
            stream.sendall(wire[:16])
            sleep(0.03)
            wire = wire[16:]
        stream.sendall(wire)
        with HTTPResponse(stream, method=fixture.method) as response:
            response.begin()
            status = response.status
            connection = response.getheader("Connection")
            output = response.read(WIRE_LIMIT + 1)
        require(len(output) <= WIRE_LIMIT, f"{fixture.name}: response limit exceeded")
        if must_close:
            require(connection == "close", f"{fixture.name}: missing Connection: close")
            require(stream.recv(1) == b"", f"{fixture.name}: socket did not reach EOF")
        if status == 200:
            output = json.loads(output)
        return status, output, local, peer


def field_values(headers, field):
    return [value for name, value in headers if name == field]


def comparable_scope(scope, extra_fields=()):
    ignored = TRANSPORT_FIELDS.union(extra_fields)
    return {
        **scope,
        "client": scope["client"][0],
        "server": scope["server"][0],
        "headers": [(name, value) for name, value in scope["headers"] if name not in ignored],
    }


def check_fixture(fixture, hyper, direct, forwarded, recorder):
    hyper_status, parsed, _, _ = request(hyper, fixture)
    direct_status, scope, local, peer = request(direct, fixture)
    calls = recorder.calls
    gateway_status, relayed, gateway_local, gateway_peer = request(
        forwarded, fixture, must_close=fixture.status != 200,
    )
    require((hyper_status, direct_status, gateway_status) == (200, 200, fixture.status),
            f"{fixture.name}: observed status {(hyper_status, direct_status, gateway_status)}")
    require((parsed["method"], parsed["http_version"], parsed["target"]) ==
            (fixture.method, "1.1", fixture.target), f"{fixture.name}: Hyper request identity")
    require(parsed["received_headers"] == {k: len(v) for k, v in fixture.framing.items()},
            f"{fixture.name}: pre-normalization httparse cardinality")
    require(parsed["framing"] == fixture.framing, f"{fixture.name}: Hyper framing")
    for field, values in fixture.framing.items():
        require(field_values(scope["headers"], field) == values,
                f"{fixture.name}: direct h11 framing for {field}")
    marker = [value for name, value in fixture.fields if name.lower() == "x-fixture-marker"]
    require(parsed["marker"] == field_values(scope["headers"], "x-fixture-marker") == marker,
            f"{fixture.name}: repeatable header values")
    require(scope["client"] == local and scope["server"] == peer,
            f"{fixture.name}: direct socket metadata")
    for observed in (parsed, scope):
        require(observed["body_length"] == fixture.body_length and observed["fixture_body_matches"],
                f"{fixture.name}: observed message body")

    if fixture.status != 200:
        require(calls == recorder.calls, f"{fixture.name}: rejection reached the worker")
        print(f"PASS {fixture.name}: Hyper=200 h11=200 entry={gateway_status} close=EOF worker=0")
        return

    require(recorder.calls == calls + 1, f"{fixture.name}: expected one worker dispatch")
    require(relayed["client"] == gateway_local and relayed["server"] == gateway_peer,
            f"{fixture.name}: reconstructed socket metadata")
    raw_path, _, query = fixture.target.partition("?")
    require((relayed["path"], relayed["raw_path"], relayed["query_string"]) ==
            (fixture.path, raw_path, query), f"{fixture.name}: ASGI path semantics")
    require((relayed["type"], relayed["scheme"], relayed["root_path"]) == ("http", "http", ""),
            f"{fixture.name}: ASGI transport metadata")
    require(relayed["method"] == fixture.method and relayed["http_version"] == "1.1",
            f"{fixture.name}: forwarded method and version")
    expected_length = [str(fixture.body_length)] if fixture.body_length else []
    require(field_values(relayed["headers"], "content-length") == expected_length,
            f"{fixture.name}: upstream content length")
    require(field_values(relayed["headers"], "transfer-encoding") == [],
            f"{fixture.name}: upstream transfer coding")
    require(field_values(relayed["headers"], "connection") == [],
            f"{fixture.name}: upstream Connection field")
    extra = ("x-hop-marker",) if fixture.name == "connection-nominated-field" else ()
    if extra:
        require(field_values(scope["headers"], extra[0]) == ["local"] and
                field_values(relayed["headers"], extra[0]) == [],
                f"{fixture.name}: Connection-nominated field removal")
    require(comparable_scope(scope, extra) == comparable_scope(relayed),
            f"{fixture.name}: forwarded ASGI scope and body differ")
    print(f"PASS {fixture.name}: Hyper=200 h11=200 entry=200 scope=match")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="build from cached Cargo packages")
    args = parser.parse_args()
    for name, required_version in VERSIONS.items():
        require(version(name) == required_version, f"{name}: expected {required_version}")
    print(f"Python {sys.version.split()[0]} | " + " ".join(f"{k}={v}" for k, v in VERSIONS.items()),
          flush=True)
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    cargo = ["cargo", "build", "--locked", "--manifest-path", str(ROOT / "Cargo.toml"),
             "--target-dir", str(target)]
    if args.offline:
        cargo.append("--offline")
    subprocess.run(cargo, check=True)
    suffix = ".exe" if sys.platform == "win32" else ""
    binary = target / "debug" / f"unifasty-p0-http{suffix}"
    with ExitStack() as stack:
        direct, _ = stack.enter_context(worker(forwarded=False))
        upstream, recorder = stack.enter_context(worker(forwarded=True))
        hyper = stack.enter_context(rust_server(binary))
        forwarded = stack.enter_context(rust_server(binary, str(upstream)))
        failures = []
        for fixture in FIXTURES:
            try:
                check_fixture(fixture, hyper, direct, forwarded, recorder)
            except (AssertionError, OSError, ValueError) as exc:
                failures.append(fixture.name)
                print(f"FAIL {fixture.name}: {exc}", file=sys.stderr)
        require(not failures, f"failed fixtures: {', '.join(failures)}")
    print(f"PASS {len(FIXTURES)}/{len(FIXTURES)} loopback HTTP/1.1 fixtures")


if __name__ == "__main__":
    main()
