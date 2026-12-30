"""The ASGI boundary for a worker reached only through its private UDS."""

from __future__ import annotations

import asyncio
import ipaddress
import json
from contextlib import suppress
from dataclasses import asdict, dataclass

from uvicorn._types import ASGI3Application, ASGIReceiveCallable, ASGISendCallable, Scope

from .db import DBRegistry, DatabaseLifecycleError

INTERNAL_PREFIX = b"x-unifasty-"
RESERVED_PATH = "/__unifasty"
PROBE_PATH = RESERVED_PATH + "/probe"
STARTUP_TIMEOUT = 60
SHUTDOWN_TIMEOUT = 30


@dataclass(frozen=True)
class WorkerIdentity:
    release_id: str
    generation_id: str
    worker_id: str
    slot_id: str
    start_id: str


def _starts_at_boundary(path: bytes, prefix: bytes) -> bool:
    return path == prefix or (
        path.startswith(prefix) and (prefix.endswith(b"/") or path[len(prefix)] == ord("/"))
    )


def _address(metadata: dict[bytes, bytes], side: bytes) -> tuple[str, int]:
    ip_bytes = metadata[INTERNAL_PREFIX + side + b"-ip"]
    port_bytes = metadata[INTERNAL_PREFIX + side + b"-port"]
    if len(ip_bytes) > 45 or b"%" in ip_bytes:
        raise ValueError("invalid IP address")
    ip = str(ipaddress.ip_address(ip_bytes.decode("ascii")))
    if not 1 <= len(port_bytes) <= 5 or not port_bytes.isdigit():
        raise ValueError("invalid port")
    port = int(port_bytes)
    if not 1 <= port <= 65535:
        raise ValueError("invalid port")
    return ip, port


def _restore_scope(scope: Scope) -> Scope:
    metadata: dict[bytes, bytes] = {}
    headers = []
    for name, value in scope["headers"]:
        normalized = name.lower()
        if normalized.startswith(INTERNAL_PREFIX):
            if normalized in metadata:
                raise ValueError("duplicate internal header")
            metadata[normalized] = value
        else:
            headers.append((name, value))
    if len(metadata) != 5:
        raise ValueError("invalid internal headers")
    scheme = metadata[INTERNAL_PREFIX + b"scheme"]
    if scheme not in (b"http", b"https"):
        raise ValueError("invalid scheme")
    return {
        **scope,
        "headers": headers,
        "scheme": {b"http": "ws", b"https": "wss"}[scheme]
        if scope["type"] == "websocket"
        else scheme.decode("ascii"),
        "client": _address(metadata, b"client"),
        "server": _address(metadata, b"server"),
    }


async def _http_response(send, status: int, body: bytes = b"", headers=()) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-length", str(len(body)).encode("ascii")), *headers],
        }
    )
    await send({"type": "http.response.body", "body": body})


async def _reject(scope: Scope, send: ASGISendCallable, status: int) -> None:
    if scope["type"] == "websocket":
        if "websocket.http.response" in scope.get("extensions", {}):
            await send({"type": "websocket.http.response.start", "status": status, "headers": []})
            await send({"type": "websocket.http.response.body", "body": b""})
            return
        await send({"type": "websocket.close", "code": 1013 if status == 503 else 1008})
        return
    await _http_response(send, status)


class WorkerAdapter:
    def __init__(
        self,
        app: ASGI3Application,
        identity: WorkerIdentity,
        config: dict,
        databases: DBRegistry | None = None,
    ) -> None:
        self.app = app
        self.identity = identity
        self.lifespan_started = False
        self.ready = False
        self.active_asgi = 0
        self.active_long_lived = 0
        self.probing = False
        self.databases = databases if databases is not None else DBRegistry(config)
        self.normal_limit = config["limits"]["in_flight_per_worker"]
        self.long_lived_limit = config["limits"]["long_lived_per_worker"]
        self.routes = sorted(
            [(route["prefix"].encode("ascii"), route["mode"]) for route in config["routes"]],
            key=lambda route: len(route[0]),
            reverse=True,
        )

    def _is_long_lived(self, scope: Scope) -> bool:
        if scope["type"] == "websocket":
            return True
        raw_path = scope.get("raw_path") or scope["path"].encode("utf-8")
        for prefix, mode in self.routes:
            if _starts_at_boundary(raw_path, prefix):
                return mode == "sse"
        return False

    def probe(self) -> dict:
        return {
            "schema_version": 1,
            **asdict(self.identity),
            "lifespan_started": self.lifespan_started,
            "ready": self.ready,
            "active_asgi": self.active_asgi,
            "databases": self.databases.status(),
        }

    async def _serve_probe(self, scope: Scope, send: ASGISendCallable) -> None:
        if (
            scope["type"] != "http"
            or scope["path"] != PROBE_PATH
            or scope["query_string"]
            or any(name.lower().startswith(INTERNAL_PREFIX) for name, _ in scope["headers"])
        ):
            await _reject(scope, send, 404)
            return
        if scope["method"] != "GET":
            await _http_response(send, 405, headers=[(b"allow", b"GET")])
            return
        if self.probing:
            await _http_response(send, 503)
            return
        self.probing = True
        try:
            async with asyncio.timeout(0.5):
                body = json.dumps(self.probe(), separators=(",", ":")).encode("ascii")
                await _http_response(
                    send,
                    200 if self.ready else 503,
                    body,
                    headers=[(b"content-type", b"application/json"), (b"cache-control", b"no-store")],
                )
        finally:
            self.probing = False

    async def _serve_lifespan(
        self, scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable
    ) -> None:
        async with asyncio.timeout(STARTUP_TIMEOUT) as deadline:
            startup = None

            async def observe_receive():
                nonlocal startup
                if startup is None:
                    message = await receive()
                else:
                    message, startup = startup, None
                if message["type"] == "lifespan.shutdown":
                    self.ready = False
                    deadline.reschedule(asyncio.get_running_loop().time() + SHUTDOWN_TIMEOUT)
                return message

            async def observe_send(message):
                event = message["type"]
                if event in ("lifespan.startup.failed", "lifespan.shutdown.failed", "lifespan.shutdown.complete"):
                    try:
                        await self.databases.close()
                    except DatabaseLifecycleError:
                        if event == "lifespan.shutdown.complete":
                            event = "lifespan.shutdown.failed"
                if event in ("lifespan.startup.failed", "lifespan.shutdown.failed"):
                    await send({"type": event})
                else:
                    await send(message)
                if event == "lifespan.startup.complete":
                    self.lifespan_started = True
                    self.ready = True
                    deadline.reschedule(None)

            try:
                if self.databases:
                    startup = await receive()
                    if startup["type"] != "lifespan.startup":
                        raise ValueError("invalid lifespan event")
                    try:
                        await self.databases.start()
                    except DatabaseLifecycleError:
                        await send({"type": "lifespan.startup.failed"})
                        return
                    scope.setdefault("state", {})["unifasty_db"] = self.databases
                try:
                    await self.app(scope, observe_receive, observe_send)
                except Exception:
                    with suppress(DatabaseLifecycleError, TimeoutError):
                        await self.databases.close()
                    raise
                await self.databases.close()
            finally:
                self.ready = False
                self.lifespan_started = False
                self.databases.request_close()

    async def __call__(
        self, scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable
    ) -> None:
        if scope["type"] == "lifespan":
            await self._serve_lifespan(scope, receive, send)
            return
        if scope["type"] not in ("http", "websocket"):
            raise ValueError("unsupported ASGI scope type")
        path = scope["path"]
        if path == RESERVED_PATH or path.startswith(RESERVED_PATH + "/"):
            await self._serve_probe(scope, send)
            return
        try:
            restored = _restore_scope(scope)
        except (KeyError, ValueError):
            await _reject(scope, send, 400)
            return
        long_lived = self._is_long_lived(restored)
        active = self.active_long_lived if long_lived else self.active_asgi - self.active_long_lived
        limit = self.long_lived_limit if long_lived else self.normal_limit
        if not self.ready or active >= limit:
            await _reject(scope, send, 503)
            return
        self.active_asgi += 1
        self.active_long_lived += long_lived
        try:
            await self.app(restored, receive, send)
        finally:
            self.active_long_lived -= long_lived
            self.active_asgi -= 1
