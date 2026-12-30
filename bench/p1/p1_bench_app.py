from fastapi import FastAPI
from fastapi.responses import Response

PAYLOAD = b'{"data":"' + b"x" * 1013 + b'"}'
PATH = "/small"
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.get(PATH)
async def small():
    return Response(PAYLOAD, media_type="application/json")
