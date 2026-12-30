"""P0 C: Uvicorn の実 UDS における三つの終了競合を検証する。"""

import asyncio
import signal
import sys
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory


PINS = {"fastapi": "0.136.1", "starlette": "0.47.3", "uvicorn": "0.47.0", "h11": "0.16.0"}
CASES = ("final-body", "disconnect", "before-asgi")
CASE_TIMEOUT = 15
GRACE_TIMEOUT = 5
BODY = b"p0-drain"


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def worker(case, socket_path):
    from fastapi import BackgroundTasks, FastAPI, Request
    from starlette.responses import Response
    from uvicorn import Config, Server
    from uvicorn.protocols.http.h11_impl import RequestResponseCycle

    active = 0
    app = FastAPI()

    def emit(event):
        print(f"EVENT {event}", flush=True)

    async def hold():
        token = await asyncio.to_thread(sys.stdin.buffer.readline, 32)
        check(token == b"continue\n", "検証側からの再開通知がない")

    async def background():
        emit("background.start")
        await hold()
        emit("background.end")

    @app.get("/")
    async def endpoint(request: Request, tasks: BackgroundTasks):
        if case == "disconnect":
            await request.body()
            emit("disconnect.ready")
            message = await request.receive()
            check(message["type"] == "http.disconnect", "http.disconnect が届かなかった")
            emit("disconnect.received")
            await hold()
        tasks.add_task(background)
        return Response(BODY, background=tasks)

    async def adapter(scope, receive, send):
        nonlocal active

        if scope["type"] == "lifespan":
            async def observe_receive():
                message = await receive()
                if message["type"] == "lifespan.shutdown":
                    emit("lifespan.shutdown")
                return message

            async def observe_send(message):
                await send(message)
                if message["type"] == "lifespan.shutdown.complete":
                    emit("lifespan.shutdown.complete")

            await app(scope, observe_receive, observe_send)
            return

        async def observe_body(message):
            await send(message)
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                emit("body.end")
                if case == "final-body":
                    await hold()

        active += 1
        emit("app.enter")
        try:
            await app(scope, receive, observe_body)
        finally:
            active -= 1
            emit("app.return")

    if case == "before-asgi":
        # 試験用の同期点。h11 が作成・計上したタスクを本来の ASGI 呼出し前で止める。
        original_run_asgi = RequestResponseCycle.run_asgi

        async def wait_before_asgi(cycle, application):
            emit("asgi.pending")
            await hold()
            await original_run_asgi(cycle, application)

        RequestResponseCycle.run_asgi = wait_before_asgi

    class ObservedServer(Server):
        async def startup(self, sockets=None):
            await super().startup(sockets)
            if self.started:
                emit("ready")

        async def _wait_tasks_to_complete(self):
            emit(f"shutdown.wait active={active} tasks={len(self.server_state.tasks)}")
            await super()._wait_tasks_to_complete()

    config = Config(
        adapter,
        uds=socket_path,
        http="h11",
        ws="none",
        interface="asgi3",
        lifespan="on",
        loop="asyncio",
        proxy_headers=False,
        access_log=False,
        timeout_graceful_shutdown=GRACE_TIMEOUT,
    )
    ObservedServer(config).run()


async def read_response(reader):
    headers = await reader.readuntil(b"\r\n\r\n")
    check(headers.startswith(b"HTTP/1.1 200 "), "HTTP 200 が届かなかった")
    check(await reader.readexactly(len(BODY)) == BODY, "最終 body が一致しない")


async def run_case(case):
    with TemporaryDirectory(prefix="uf-drain-") as directory:
        socket_path = str(Path(directory) / "worker.sock")
        process = await asyncio.create_subprocess_exec(
            sys.executable, str(Path(__file__).resolve()), "--worker", case, socket_path,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        events = []
        writer = None

        async def read_line():
            raw = await process.stdout.readline()
            if not raw:
                return None
            line = raw.decode(errors="replace").strip()
            print(f"[{case}] {line}", flush=True)
            check(not line.startswith("ERROR:"), f"worker error: {line}")
            if line.startswith("EVENT "):
                events.append(line.removeprefix("EVENT "))
            return line

        async def expect_line(suffix):
            while (line := await read_line()) is not None:
                if line.endswith(suffix):
                    return
            raise AssertionError(f"worker 終了前に {suffix} を観測できなかった")

        async def resume():
            process.stdin.write(b"continue\n")
            await process.stdin.drain()

        try:
            async with asyncio.timeout(CASE_TIMEOUT):
                await expect_line("EVENT ready")
                reader, writer = await asyncio.open_unix_connection(socket_path)
                writer.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                await writer.drain()

                if case == "final-body":
                    await expect_line("EVENT body.end")
                    await read_response(reader)
                elif case == "disconnect":
                    await expect_line("EVENT disconnect.ready")
                    writer.close()
                    await writer.wait_closed()
                    await expect_line("EVENT disconnect.received")
                else:
                    await expect_line("EVENT asgi.pending")

                print(f"[{case}] SEND SIGTERM", flush=True)
                process.send_signal(signal.SIGTERM)
                active = 0 if case == "before-asgi" else 1
                await expect_line(f"EVENT shutdown.wait active={active} tasks=1")
                if case == "before-asgi":
                    await expect_line("Waiting for connections to close. (CTRL+C to force quit)")
                    await resume()
                    await read_response(reader)
                await expect_line("Waiting for background tasks to complete. (CTRL+C to force quit)")
                if case != "before-asgi":
                    await resume()
                check("lifespan.shutdown" not in events, "lifespan が処理完了より先に始まった")
                if "background.start" not in events:
                    await expect_line("EVENT background.start")
                await resume()

                await expect_line(f"Finished server process [{process.pid}]")
                while await read_line() is not None:
                    pass
                return_code = await process.wait()
                # Uvicorn は正常な終了処理後に元の SIGTERM を再送する。
                check(return_code == -signal.SIGTERM, f"予期しない worker 終了値 {return_code}")
                shutdown = f"shutdown.wait active={active} tasks=1"
                expected = {
                    "final-body": ["app.enter", "body.end", shutdown, "background.start"],
                    "disconnect": ["app.enter", "disconnect.ready", "disconnect.received",
                                   shutdown, "body.end", "background.start"],
                    "before-asgi": ["asgi.pending", shutdown, "app.enter", "body.end", "background.start"],
                }[case]
                check(events == ["ready", *expected, "background.end", "app.return",
                                  "lifespan.shutdown", "lifespan.shutdown.complete"],
                      f"イベントの順序または回数が一致しない: {events}")
                print(f"PASS {case} (returncode={return_code})", flush=True)
        except TimeoutError as exc:
            raise AssertionError(f"{CASE_TIMEOUT} 秒以内に完了しなかった: {events}") from exc
        finally:
            if writer is not None:
                writer.close()
            process.stdin.close()
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await asyncio.wait_for(process.wait(), timeout=2)


async def main():
    if sys.platform != "linux":
        print("Linux の UDS と SIGTERM を使う試験です。", file=sys.stderr)
        return 2
    installed = {name: version(name) for name in PINS}
    check(installed == PINS, f"依存版が一致しない: {installed}")
    print(f"Linux {sys.version.split()[0]} {installed}", flush=True)
    failed = False
    for case in CASES:
        try:
            await run_case(case)
        except Exception as exc:
            print(f"FAIL {case}: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            failed = True
    return int(failed)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--worker":
        worker(sys.argv[2], sys.argv[3])
    else:
        raise SystemExit(asyncio.run(main()))
