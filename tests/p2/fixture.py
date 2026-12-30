import os
import socket

from fastapi import FastAPI
from fastapi.responses import JSONResponse

app = FastAPI()


@app.get("/")
def identity():
    return os.getpid()


@app.get("/shared-dependency")
def shared_dependency():
    with socket.socket(socket.AF_UNIX) as probe:
        probe.settimeout(0.2)
        try:
            probe.connect(os.environ["UF_TEST_DEPENDENCY"])
        except OSError:
            return JSONResponse({"pid": os.getpid(), "dependency": "unavailable"}, status_code=503)
    return {"pid": os.getpid(), "dependency": "available"}
