import asyncio
import json
import unittest
from pathlib import Path

from unifasty.adapter import PROBE_PATH, WorkerAdapter, WorkerIdentity
from unifasty.contracts import load_validators

IDENTITY = WorkerIdentity("release", "generation", "worker", "slot", "start")
CONFIG = {
    "limits": {"in_flight_per_worker": 1, "long_lived_per_worker": 1},
    "routes": [
        {"prefix": "/events", "mode": "sse"},
        {"prefix": "/events/once", "mode": "http"},
    ],
}
ORDINARY = [(b"host", b"local.test"), (b"x-value", b"first"), (b"x-value", b"second")]
METADATA = [
    (b"X-UniFasty-Client-IP", b"::1"),
    (b"x-unifasty-client-port", b"39000"),
    (b"x-unifasty-server-ip", b"127.0.0.1"),
    (b"x-unifasty-server-port", b"8443"),
    (b"x-unifasty-scheme", b"https"),
]


def request(path="/test", kind="http", headers=None, query=b"", raw_path=None):
    return {
        "type": kind,
        "method": "GET",
        "path": path,
        "raw_path": raw_path or path.encode(),
        "root_path": "",
        "query_string": query,
        "headers": ORDINARY + METADATA if headers is None else headers,
        "extensions": {"websocket.http.response": {}} if kind == "websocket" else {},
    }


def recorder():
    sent = []

    async def send(message):
        sent.append(message)

    return send, sent


async def never_receive():
    raise AssertionError("this request should not receive an ASGI event")


class AdapterTest(unittest.IsolatedAsyncioTestCase):
    async def start(self, app):
        adapter = WorkerAdapter(app, IDENTITY, CONFIG)
        inbox = asyncio.Queue()
        outbox = asyncio.Queue()
        task = asyncio.create_task(adapter({"type": "lifespan"}, inbox.get, outbox.put))
        self.addAsyncCleanup(self.stop, task, inbox, outbox)
        await inbox.put({"type": "lifespan.startup"})
        message = await asyncio.wait_for(outbox.get(), 1)
        self.assertEqual(message["type"], "lifespan.startup.complete")
        self.assertTrue(adapter.ready)
        return adapter

    async def stop(self, task, inbox, outbox):
        try:
            await inbox.put({"type": "lifespan.shutdown"})
            message = await asyncio.wait_for(outbox.get(), 1)
            self.assertEqual(message["type"], "lifespan.shutdown.complete")
        finally:
            await asyncio.wait_for(task, 1)

    @staticmethod
    async def lifespan(receive, send):
        for stage in ("startup", "shutdown"):
            message = await receive()
            assert message["type"] == f"lifespan.{stage}"
            await send({"type": f"lifespan.{stage}.complete"})

    async def test_restores_scope_and_preserves_messages(self):
        observed = []

        async def app(scope, receive, send):
            if scope["type"] == "lifespan":
                await self.lifespan(receive, send)
            else:
                observed.append((scope, receive, send))

        adapter = await self.start(app)
        for kind, scheme in (("http", "https"), ("websocket", "wss")):
            with self.subTest(kind=kind):
                scope = request("/a b", kind=kind, query=b"x=%FF", raw_path=b"/a%20b")
                out, _ = recorder()
                await adapter(scope, never_receive, out)
                restored, receive, send = observed[-1]
                self.assertIs(receive, never_receive)
                self.assertIs(send, out)
                self.assertEqual(restored, {
                    **scope,
                    "headers": ORDINARY,
                    "scheme": scheme,
                    "client": ("::1", 39000),
                    "server": ("127.0.0.1", 8443),
                })
                self.assertEqual(scope["headers"], ORDINARY + METADATA)

    async def test_rejects_incomplete_duplicate_and_invalid_metadata(self):
        async def app(scope, receive, send):
            self.assertEqual(scope["type"], "lifespan")
            await self.lifespan(receive, send)

        adapter = await self.start(app)
        for suffix in (
            [],
            [(b"x-unifasty-another", b"value")],
            [(b"x-unifasty-client-ip", b"::2")],
            [(b"x-unifasty-scheme", b"wss")],
        ):
            out, sent = recorder()
            await adapter(request(headers=METADATA[:-1] + suffix), never_receive, out)
            self.assertEqual(sent[0]["status"], 400)
        for field, invalid in ((0, b"::1%lo"), (1, b"0"), (1, b"65536"), (1, b"+80"), (4, b"WSS")):
            headers = METADATA.copy()
            headers[field] = (headers[field][0], invalid)
            out, sent = recorder()
            await adapter(request(headers=headers), never_receive, out)
            self.assertEqual(sent[0]["status"], 400)
        self.assertEqual(adapter.active_asgi, 0)

    async def test_worker_slots_cover_background_work_and_release_on_cancel(self):
        final_body_sent = asyncio.Event()
        sse_entered = asyncio.Event()
        release_regular = asyncio.Event()
        release_sse = asyncio.Event()

        async def app(scope, receive, send):
            if scope["type"] == "lifespan":
                await self.lifespan(receive, send)
            elif scope["path"] == "/events/feed":
                sse_entered.set()
                await release_sse.wait()
            else:
                await send({"type": "http.response.start", "status": 200})
                await send({"type": "http.response.body", "body": b"ok"})
                final_body_sent.set()
                await release_regular.wait()

        adapter = await self.start(app)
        send, sent = recorder()
        regular = asyncio.create_task(adapter(request(), never_receive, send))
        sse = asyncio.create_task(adapter(request("/events/feed"), never_receive, send))
        try:
            await asyncio.wait_for(final_body_sent.wait(), 1)
            await asyncio.wait_for(sse_entered.wait(), 1)
            await adapter(request("/events/once"), never_receive, send)
            await adapter(request("/events-extra"), never_receive, send)
            await adapter(request("/socket", kind="websocket"), never_receive, send)
            self.assertEqual(adapter.active_asgi, 2)
            self.assertEqual(adapter.active_long_lived, 1)
            self.assertEqual([item["status"] for item in sent if "status" in item], [200, 503, 503, 503])
            await adapter(request(PROBE_PATH, headers=[]), never_receive, send)
            payload = json.loads(sent[-1]["body"])
            validator = load_validators(Path(__file__).resolve().parents[2] / "contracts")["probe"]
            validator.validate(payload)
            self.assertEqual(payload["active_asgi"], 2)
            self.assertEqual(payload["start_id"], "start")
            self.assertTrue(payload["ready"])
        finally:
            release_regular.set()
            sse.cancel()
            outcomes = await asyncio.wait_for(asyncio.gather(regular, sse, return_exceptions=True), 1)
        self.assertIsNone(outcomes[0])
        self.assertIsInstance(outcomes[1], asyncio.CancelledError)
        self.assertEqual(adapter.active_asgi, 0)
        self.assertEqual(adapter.active_long_lived, 0)

    async def test_application_exception_releases_slot_and_probe_path_is_reserved(self):
        async def app(scope, receive, send):
            if scope["type"] == "lifespan":
                await self.lifespan(receive, send)
            else:
                raise RuntimeError("application error")

        adapter = await self.start(app)
        send, sent = recorder()
        with self.assertRaisesRegex(RuntimeError, "application error"):
            await adapter(request(), never_receive, send)
        self.assertEqual(adapter.active_asgi, 0)
        await adapter(request(PROBE_PATH, headers=[], query=b"test"), never_receive, send)
        await adapter(request(PROBE_PATH), never_receive, send)
        await adapter(request("/__unifasty/other"), never_receive, send)
        self.assertEqual([item["status"] for item in sent if "status" in item], [404, 404, 404])

    async def test_lifespan_shutdown_drops_readiness_before_application_returns(self):
        shutdown_received = asyncio.Event()
        finish_shutdown = asyncio.Event()
        inbox = asyncio.Queue()
        outbox = asyncio.Queue()

        async def app(scope, receive, send):
            await receive()
            await send({"type": "lifespan.startup.complete"})
            await receive()
            shutdown_received.set()
            await finish_shutdown.wait()
            await send({"type": "lifespan.shutdown.complete"})

        adapter = WorkerAdapter(app, IDENTITY, CONFIG)
        task = asyncio.create_task(adapter({"type": "lifespan"}, inbox.get, outbox.put))
        try:
            await inbox.put({"type": "lifespan.startup"})
            await asyncio.wait_for(outbox.get(), 1)
            self.assertTrue(adapter.ready)
            await inbox.put({"type": "lifespan.shutdown"})
            await asyncio.wait_for(shutdown_received.wait(), 1)
            self.assertFalse(adapter.ready)
            send, sent = recorder()
            await adapter(request(PROBE_PATH, headers=[]), never_receive, send)
            self.assertEqual(sent[0]["status"], 503)
            self.assertFalse(json.loads(sent[1]["body"])["ready"])
        finally:
            finish_shutdown.set()
            await asyncio.wait_for(task, 1)
        self.assertFalse(adapter.lifespan_started)
