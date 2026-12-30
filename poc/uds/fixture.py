"""Synthetic ASGI probe. The launcher has already relinquished execution."""

import json
import os
import socket


async def app(scope, receive, send):
    if scope["type"] == "lifespan":
        assert (await receive())["type"] == "lifespan.startup"
        await send({"type": "lifespan.startup.complete"})
        assert (await receive())["type"] == "lifespan.shutdown"
        await send({"type": "lifespan.shutdown.complete"})
        return

    assert scope["type"] == "http"
    if scope["method"] != "GET" or scope["path"] != "/probe":
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b""})
        return

    fd = int(os.environ["POC_FD"])
    with socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        assert listener.getsockname() == os.environ["POC_SOCKET"]
        assert listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1

    body = json.dumps({
        "pid": os.getpid(),
        "uid": os.getuid(),
        "gid": os.getgid(),
        "boot_id": os.environ["POC_BOOT_ID"],
        "start_id": os.environ["POC_START_ID"],
        "invocation_id": os.environ["INVOCATION_ID"],
        "listener": os.readlink(f"/proc/self/fd/{fd}"),
    }).encode("ascii")
    headers = [(b"content-length", str(len(body)).encode("ascii"))]
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    await send({"type": "http.response.body", "body": body})
