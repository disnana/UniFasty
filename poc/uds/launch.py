"""P0 B fixture: bind under the worker UID and exec single-process Uvicorn."""

import errno
import importlib.metadata
import os
from pathlib import Path
import socket
import subprocess
import sys


def main():
    acl_tool, ingress_uid, monitor_uid = sys.argv[1:]
    if os.geteuid() == 0 or importlib.metadata.version("uvicorn") != "0.47.0":
        raise RuntimeError("this fixture requires a non-root UID and Uvicorn 0.47.0")

    path = os.environ["POC_SOCKET"]
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(path)
        os.chmod(path, 0o600)
        subprocess.run(
            [acl_tool, "-m", f"u:{ingress_uid}:rw-,u:{monitor_uid}:rw-,m::rw-", path],
            check=True,
            timeout=2,
        )
        listener.listen(16)
        fd = listener.fileno()
        for entry in Path("/proc/self/fd").iterdir():
            other_fd = int(entry.name)
            if other_fd >= 3 and other_fd != fd:
                try:
                    os.set_inheritable(other_fd, False)
                except OSError as error:
                    if error.errno != errno.EBADF:  # procfs directory FD may already be closed
                        raise
        os.set_inheritable(fd, True)
        env = {
            "POC_SOCKET": path,
            "POC_FD": str(fd),
            "POC_BOOT_ID": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "POC_START_ID": os.environ["POC_START_ID"],
            "INVOCATION_ID": os.environ["INVOCATION_ID"],
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
        }
        os.execve(
            sys.executable,
            [
                sys.executable, "-m", "uvicorn", "fixture:app", "--fd", str(fd),
                "--workers", "1", "--interface", "asgi3", "--loop", "asyncio",
                "--http", "h11", "--ws", "none", "--lifespan", "on",
                "--no-proxy-headers", "--no-access-log", "--backlog", "16",
                "--limit-concurrency", "8", "--timeout-keep-alive", "1",
                "--timeout-graceful-shutdown", "2",
            ],
            env,
        )


if __name__ == "__main__":
    main()
