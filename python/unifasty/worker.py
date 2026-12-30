"""Run one unprivileged P1 ASGI worker with a private Unix listener."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import re
import socket
import stat
import sys
from contextlib import contextmanager
from importlib.metadata import version
from pathlib import Path
from uuid import uuid4

from uvicorn import Config, Server
from uvicorn.importer import import_from_string

from .adapter import SHUTDOWN_TIMEOUT, WorkerAdapter, WorkerIdentity
from .config import load_config
from .db import DBRegistry

PINNED = {"uvicorn": "0.47.0", "h11": "0.16.0", "websockets": "15.0.1"}
GRACEFUL_SHUTDOWN = 30


def _identity_component(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", value):
        raise argparse.ArgumentTypeError("expected 1–64 ASCII identity characters")
    return value


def _revision(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,16}", value) or int(value) > 9007199254740991:
        raise argparse.ArgumentTypeError("expected an unsigned 53-bit revision")
    return int(value)


@contextmanager
def _private_listener(path: Path):
    directory = path.parent.resolve(strict=True)
    owner = directory.stat()
    if owner.st_uid != os.geteuid() or not stat.S_ISDIR(owner.st_mode) or owner.st_mode & 0o077:
        raise PermissionError("the socket parent must be a private worker-owned directory")
    path = directory / path.name
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        old_umask = os.umask(0o077)
        try:
            listener.bind(str(path))
        finally:
            os.umask(old_umask)
        created = path.lstat()
        try:
            path.chmod(0o600)
            listener.setblocking(False)
            yield listener
        finally:
            try:
                current = path.lstat()
                if os.path.samestat(created, current):
                    path.unlink()
            except FileNotFoundError:
                pass


class _PrivateUvicornLogs(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # Protocol errors and app exceptions can include request data.
        record.msg = "Uvicorn reported a warning" if record.levelno < logging.ERROR else "Uvicorn reported an error"
        record.args = ()
        record.exc_info = record.exc_text = record.stack_info = None
        if hasattr(record, "color_message"):
            record.color_message = record.msg
        return True


class _WorkerServer(Server):
    async def shutdown(self, sockets=None) -> None:
        async with asyncio.timeout(GRACEFUL_SHUTDOWN + SHUTDOWN_TIMEOUT + 1):
            await super().shutdown(sockets)


def _serve(
    config: dict, identity: WorkerIdentity, listener: socket.socket, *,
    config_revision: int = 1, release_root: Path | None = None,
) -> int:
    def import_app():
        app = import_from_string(config["app"])
        if not callable(app):
            raise TypeError("the ASGI application must be callable")
        return app

    credential_directory = os.environ.get("CREDENTIALS_DIRECTORY")
    databases = DBRegistry(
        config, credentials_dir=Path(credential_directory) if credential_directory else None,
        release_root=release_root, config_revision=config_revision,
    )
    if databases:
        loaded_app = None

        async def app(scope, receive, send):
            nonlocal loaded_app
            if loaded_app is None:
                loaded_app = import_app()
            await loaded_app(scope, receive, send)
    else:
        app = import_app()
    adapter = WorkerAdapter(app, identity, config, databases)
    limits = config["limits"]
    uvicorn_config = Config(
        adapter,
        interface="asgi3",
        loop="asyncio",
        http="h11",
        ws="websockets",
        ws_per_message_deflate=False,
        ws_max_size=min(limits["body_bytes"], limits["stream_buffer_bytes"]),
        ws_max_queue=1,
        lifespan="on",
        workers=1,
        proxy_headers=False,
        access_log=False,
        log_level="warning",
        server_header=False,
        date_header=False,
        h11_max_incomplete_event_size=16 * 1024,
        # 入口の待機列は接続前に消費される。UDS には割当済みの同時要求と
        # 監視・更新制御のプローブが一度に到着し得る。
        backlog=min(2048, limits["in_flight_per_worker"] + limits["long_lived_per_worker"] + 8),
        limit_concurrency=limits["in_flight_per_worker"] + limits["long_lived_per_worker"] + 8,
        timeout_keep_alive=5,
        timeout_graceful_shutdown=GRACEFUL_SHUTDOWN,
    )
    server = _WorkerServer(uvicorn_config)
    error_logger = logging.getLogger("uvicorn.error")
    log_filter = _PrivateUvicornLogs()
    error_logger.addFilter(log_filter)
    try:
        server.run(sockets=[listener])
    finally:
        databases.request_close()
        error_logger.removeFilter(log_filter)
    return int(not server.started or server.lifespan.should_exit)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--uds", type=Path)
    mode.add_argument("--pool-root", type=Path)
    parser.add_argument("--index", type=int)
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--signature", type=Path)
    parser.add_argument("--release-id", type=_identity_component)
    parser.add_argument("--generation-id", type=_identity_component, default="fixed")
    parser.add_argument("--worker-id", type=_identity_component, default="worker-1")
    parser.add_argument("--slot-id", type=_identity_component, default="slot-1")
    parser.add_argument("--start-id", type=_identity_component, default=uuid4().hex)
    parser.add_argument("--config-revision", type=_revision)
    parser.add_argument("--release-root", type=Path)
    args = parser.parse_args(argv)
    if sys.platform != "linux" or os.geteuid() == 0 or os.geteuid() != os.getuid():
        parser.error("the P1 worker requires Linux and an unprivileged UID")
    try:
        if any(version(name) != expected for name, expected in PINNED.items()):
            parser.error("the P1 worker requires the pinned dependencies")
        if args.pool_root is None:
            if any(x is not None for x in (args.public_key, args.signature, args.index, args.release_root)):
                parser.error("managed options require --pool-root")
            config = load_config(args.config)
        else:
            from .signed import verify
            from .config import load_config_bytes
            from .contracts import decode

            if args.public_key is None or args.signature is None or args.index is None:
                parser.error("managed worker requires --public-key, --signature and --index")
            with args.config.open("rb") as source:
                data = source.read(1048577)
            if len(data) > 1048576:
                raise ValueError("oversize config")
            verify(data, args.public_key, args.signature)
            if args.release_root is not None:
                from .release import verify_running_environment
                verify_running_environment(args.release_root, args.public_key, args.release_id, data)
            config = load_config_bytes(data, managed=True)
            if not 0 <= args.index < config["workers"]:
                raise ValueError("invalid slot")
            slot = args.pool_root / str(args.index)
            with (slot / "current.json").open("rb") as source:
                pointer = decode(source.read(4097))
            if not isinstance(pointer, dict) or set(pointer) != {"start_id"}:
                raise ValueError("invalid pointer")
            start = pointer["start_id"]
            if not isinstance(start, str) or not re.fullmatch("[a-f0-9]{32}", start):
                raise ValueError("invalid start identity")
            args.uds = slot / start / "worker.sock"
            args.start_id = start
            args.worker_id = f"worker-{args.index}"
            args.slot_id = f"slot-{args.index}"
    except (OSError, ValueError) as error:
        print(f"worker configuration failed ({type(error).__name__})", file=sys.stderr)
        return 2
    release_id = args.release_id or ("p1" if args.pool_root is None else "p2")
    identity = WorkerIdentity(release_id, args.generation_id, args.worker_id, args.slot_id, args.start_id)
    try:
        with _private_listener(args.uds) as listener:
            return _serve(
                config, identity, listener,
                config_revision=config["schema_version"] if args.config_revision is None else args.config_revision,
                release_root=args.release_root,
            )
    except Exception:
        print("worker startup or shutdown failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
