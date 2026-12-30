"""合成データだけを使う P1 の FastAPI アプリ。"""

import asyncio
from contextlib import asynccontextmanager
import os
from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, Request, Response, WebSocket
from starlette.responses import StreamingResponse


HTTP_FIELDS = ("type", "http_version", "method", "scheme", "path", "root_path")
WS_FIELDS = ("type", "http_version", "scheme", "path", "root_path")


def marker(name):
    Path(os.environ["UNIFASTY_P1_MARKERS"], name).touch()


@asynccontextmanager
async def lifespan(app):
    app.state.release = asyncio.Event()
    app.state.disconnect = asyncio.Event()
    app.state.ws_client_close = asyncio.Event()
    marker("startup")
    try:
        yield
    finally:
        marker("shutdown")


def scope_view(scope, fields):
    return {
        **{name: scope[name] for name in fields},
        "raw_path": scope["raw_path"].decode("ascii"),
        "query": scope["query_string"].decode("ascii"),
        "client": list(scope["client"]) if scope["client"] else None,
        "server": list(scope["server"]) if scope["server"] else None,
    }


app = FastAPI(lifespan=lifespan)
mounted = FastAPI()
app.mount("/mounted", mounted)


@app.get("/ready")
async def ready():
    return {"started": hasattr(app.state, "release")}


@mounted.post("/capture/{segment}/")
async def capture(request: Request):
    body = await request.body()
    return {
        **scope_view(request.scope, HTTP_FIELDS),
        "headers": [
            [name.decode("ascii"), value.decode("ascii")]
            for name, value in request.scope["headers"]
            if name not in {b"connection", b"content-length", b"transfer-encoding"}
        ],
        "body_matches": body == b"synthetic payload",
    }


@mounted.get("/cookies/")
async def cookies():
    response = Response("cookie fixture")
    response.set_cookie("alpha", "first")
    response.set_cookie("beta", "second")
    return response


@app.post("/background")
async def background(tasks: BackgroundTasks):
    tasks.add_task(marker, "background")
    return Response(status_code=204)


@app.get("/events")
async def events():
    async def produce():
        yield b"data: first\n\n"
        await asyncio.wait_for(app.state.release.wait(), timeout=8)
        yield b"data: second\n\n"

    return StreamingResponse(produce(), media_type="text/event-stream")


@app.post("/release")
async def release():
    app.state.release.set()
    return Response(status_code=204)


class ObserveDisconnect(Response):
    async def __call__(self, scope, receive, send):
        await send({
            "type": "http.response.start",
            "status": 200,
            "headers": [(b"content-type", b"text/event-stream")],
        })
        await send({
            "type": "http.response.body",
            "body": b"data: waiting\n\n",
            "more_body": True,
        })
        async with asyncio.timeout(8):
            while (await receive())["type"] != "http.disconnect":
                pass
        app.state.disconnect.set()


@app.get("/events/disconnect")
async def disconnect_stream():
    return ObserveDisconnect()


@app.get("/observed")
async def observed():
    return {
        "disconnect": app.state.disconnect.is_set(),
        "ws_client_close": app.state.ws_client_close.is_set(),
    }


@app.websocket("/chat")
async def chat(socket: WebSocket):
    await socket.accept(subprotocol="p1")
    await socket.send_json(scope_view(socket.scope, WS_FIELDS))
    await socket.send_text(await socket.receive_text())
    await socket.send_bytes(await socket.receive_bytes())
    message = await socket.receive()
    if message["type"] == "websocket.disconnect":
        if message["code"] == 1000:
            app.state.ws_client_close.set()
    elif message.get("text") == "close":
        await socket.close(code=1000, reason="fixture done")
