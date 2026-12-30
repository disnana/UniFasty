"""信頼済みの設定宣言の検証と管理状態の参照を行う CLI。"""

import argparse
import contextlib
import importlib
import json
import os
from pathlib import Path
import re
import stat
import sys

from .config import ConfigError, ConfigPolicyError, compile_config, is_reference
from .contracts import decode

_STATUS_LIMIT = 1 << 20
_CONTROLLER_STATES = frozenset((
    "ok", "unit_state_unavailable", "audit_unavailable", "recovery_state_invalid",
    "shared_failure", "storage_unavailable", "start_result_unknown",
))
_WORKER_STATES = frozenset(("running", "starting", "stopping", "down", "backoff", "isolated", "unknown"))
_UNIT = re.compile(r"[A-Za-z0-9_.@-]{1,247}\.service")
_START_ID = re.compile(r"[a-f0-9]{32}")


class StatusError(ValueError):
    """管理状態を読み取れない。"""


def _privileged() -> bool:
    if os.name == "posix":
        return os.getuid() == 0 or os.geteuid() == 0
    if os.name == "nt":
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return True


def _check(reference: str, *, managed: bool) -> dict:
    if not is_reference(reference):
        raise ConfigError("設定は module:config 形式で指定してください")
    if _privileged():
        raise ConfigPolicyError("設定の評価は非特権のローカルユーザーで実行してください")

    module, attribute = reference.split(":")
    try:
        with open(os.devnull, "w", encoding="utf-8") as discard:
            with contextlib.redirect_stdout(discard), contextlib.redirect_stderr(discard):
                config = importlib.import_module(module)
                for part in attribute.split("."):
                    config = getattr(config, part)
    except (Exception, SystemExit):
        raise ConfigError("設定モジュールを評価できません。参照名と Runtime 宣言を確認してください") from None
    return compile_config(config, managed=managed)


def _status_fields(data: object) -> dict:
    if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1:
        raise StatusError("status.json は対応する版の状態データを指定してください")

    updated_at = data.get("updated_at_ms")
    state = data.get("status")
    workers = data.get("workers")
    if (type(updated_at) is not int or updated_at < 0
            or not isinstance(state, str) or state not in _CONTROLLER_STATES
            or not isinstance(workers, list) or len(workers) > 32):
        raise StatusError("status.json の管理状態が不正です")

    records = []
    slots = set()
    for worker in workers:
        if not isinstance(worker, dict):
            raise StatusError("status.json のワーカー状態が不正です")
        slot = worker.get("slot")
        unit = worker.get("unit")
        start_id = worker.get("start_id")
        worker_state = worker.get("state")
        pid = worker.get("pid")
        attempts = worker.get("attempts_in_window")
        if (type(slot) is not int or not 0 <= slot < 32 or slot in slots
                or not isinstance(unit, str) or not _UNIT.fullmatch(unit)
                or "start_id" not in worker
                or (start_id is not None and (not isinstance(start_id, str) or not _START_ID.fullmatch(start_id)))
                or not isinstance(worker_state, str) or worker_state not in _WORKER_STATES
                or type(pid) is not int or pid < 0
                or type(attempts) is not int or attempts < 0):
            raise StatusError("status.json のワーカー状態が不正です")
        slots.add(slot)
        records.append({"slot": slot, "unit": unit, "start_id": start_id,
                        "state": worker_state, "pid": pid, "attempts_in_window": attempts})
    return {"version": 1, "updated_at_ms": updated_at, "status": state, "workers": records}


def _status(root: Path) -> dict:
    if sys.platform != "linux":
        raise ConfigPolicyError("管理状態の参照には Linux が必要です")
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        directory = os.open(root, flags | os.O_DIRECTORY)
        try:
            owner = os.fstat(directory)
            if owner.st_uid != os.geteuid() or stat.S_IMODE(owner.st_mode) != 0o700:
                raise ConfigPolicyError("管理ディレクトリは実行ユーザーの所有で権限 0700 が必要です")

            fd = os.open("status.json", flags | os.O_NONBLOCK, dir_fd=directory)
            with os.fdopen(fd, "rb") as source:
                owner = os.fstat(source.fileno())
                if (not stat.S_ISREG(owner.st_mode) or owner.st_uid != os.geteuid()
                        or stat.S_IMODE(owner.st_mode) != 0o600):
                    raise ConfigPolicyError("status.json は実行ユーザーの所有で権限 0600 の通常ファイルが必要です")
                data = source.read(_STATUS_LIMIT + 1)
        finally:
            os.close(directory)
        value = decode(data)
    except ConfigPolicyError:
        raise
    except (OSError, ValueError):
        raise StatusError("管理ディレクトリの status.json を読み取れません") from None
    return _status_fields(value)


def main(argv: list[str] | None = None) -> int:
    from .rollout import ACTIONS, main as rollout_main
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ACTIONS:
        return rollout_main(argv)
    parser = argparse.ArgumentParser(prog="python -m unifasty")
    commands = parser.add_subparsers(dest="command", required=True)
    for action in ACTIONS:
        commands.add_parser(action, help="P3 のローカル更新制御")
    check = commands.add_parser("check", help="信頼済みのローカル設定を検証する")
    check.add_argument("reference", metavar="module:config")
    check.add_argument("--managed", action="store_true", help="管理モードとして検証する")
    check.add_argument("--json", action="store_true", required=True)
    status = commands.add_parser("status", help="最後に保存された管理状態を読み取る")
    status.add_argument("--root", type=Path, required=True)
    status.add_argument("--json", action="store_true", required=True)
    args = parser.parse_args(argv)

    try:
        result = _check(args.reference, managed=args.managed) if args.command == "check" else _status(args.root)
    except ConfigPolicyError as error:
        print(error, file=sys.stderr)
        return 3
    except ConfigError as error:
        print(error, file=sys.stderr)
        return 2
    except StatusError as error:
        print(error, file=sys.stderr)
        return 5
    print(json.dumps(result, ensure_ascii=True, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
