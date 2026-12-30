import os
from fastapi import FastAPI

app = FastAPI()


@app.get("/")
def identity():
    return os.getpid()
