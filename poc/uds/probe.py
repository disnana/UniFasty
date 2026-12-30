"""Check one UDS result while running under one fixed test role."""

import errno
from http.client import HTTPResponse
import json
import os
import socket
import stat
import sys


def main():
    path, expected, *identity = sys.argv[1:]
    if expected in ("path-visible", "path-hidden"):
        try:
            mode = os.stat(path).st_mode
        except PermissionError:
            if expected == "path-hidden":
                return
            raise
        if expected == "path-visible" and stat.S_ISSOCK(mode):
            return
        raise RuntimeError(f"path visibility did not match {expected}")

    failures = {"denied": errno.EACCES, "refused": errno.ECONNREFUSED, "absent": errno.ENOENT}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(0.5)
        try:
            client.connect(path)
        except OSError as error:
            if error.errno == failures.get(expected):
                return
            raise
        if expected != "ready":
            raise RuntimeError(f"connect succeeded but expected {expected}")
        client.sendall(b"GET /probe HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        with HTTPResponse(client) as response:
            response.begin()
            if response.status != 200 or response.length is None or not 0 < response.length < 4096:
                raise RuntimeError(f"unexpected probe status or length: {response.status}")
            result = json.loads(response.read())
    pid, uid, gid, boot_id, start_id, invocation_id = identity
    actual = tuple(result[k] for k in ("pid", "uid", "gid", "boot_id", "start_id", "invocation_id"))
    if actual != (int(pid), int(uid), int(gid), boot_id, start_id, invocation_id):
        raise RuntimeError(f"worker identity mismatch: {actual}")
    if not result["listener"].startswith("socket:["):
        raise RuntimeError("the launcher descriptor is not a socket")
    print(result["listener"])


if __name__ == "__main__":
    main()
