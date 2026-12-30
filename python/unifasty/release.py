"""承認済みリリースの成果物と新旧世代の適格性を検証する。"""
from __future__ import annotations

import os
import stat
import sys
import sysconfig
from collections.abc import Mapping
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from hashlib import sha256
from pathlib import Path

from .config import ConfigError, load_config_bytes
from .contracts import decode, load_validators
from .signed import verify

_CONTRACTS = Path(__file__).resolve().parents[2] / "contracts"
_METADATA_LIMIT = 1 << 20
_LOCK_LIMIT = 4 << 20
_APP_BYTES_LIMIT = 512 << 20
_APP_ENTRIES_LIMIT = 8192
_APP_DEPTH_LIMIT = 32
_APP_PATH_LIMIT = 4096
_READ_BLOCK = 64 << 10
_AUDIT_MAX_AGE = timedelta(hours=24)
_EDGE_CAPABILITIES = frozenset({
    "http1", "tls", "sse", "websocket", "basic_waf", "ip_rate_limit", "route_rate_limit",
})
_CONTROL_CAPABILITIES = frozenset({
    "systemd_workers", "generation_rollout", "managed_postgresql", "managed_sqlite", "managed_scylladb",
})


class ReleaseError(ValueError):
    """成果物または適用の前提が承認条件を満たしていない。"""


@lru_cache(maxsize=1)
def _validators():
    return load_validators(_CONTRACTS)


def _plain(info: os.stat_result) -> bool:
    return not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _directory(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or not _plain(info):
        raise ReleaseError("成果物は通常のディレクトリに置いてください")


def _file(path: Path, limit: int) -> os.stat_result:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or not _plain(info) or info.st_nlink != 1
            or info.st_size > limit):
        raise ReleaseError("成果物のファイル種別またはサイズが許容範囲外です")
    return info


@contextmanager
def _open_file(path: Path, info: os.stat_result):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        actual = os.fstat(source.fileno())
        if (not stat.S_ISREG(actual.st_mode) or not os.path.samestat(info, actual)
                or actual.st_size != info.st_size or actual.st_nlink != 1):
            raise ReleaseError("成果物が読み取り前に変更されました")
        yield source
        actual = os.fstat(source.fileno())
        if actual.st_size != info.st_size or actual.st_mtime_ns != info.st_mtime_ns:
            raise ReleaseError("成果物が読み取り中に変更されました")


def _read(path: Path, limit: int) -> bytes:
    info = _file(path, limit)
    with _open_file(path, info) as source:
        data = source.read(info.st_size + 1)
    if len(data) != info.st_size:
        raise ReleaseError("成果物の読み取りサイズが宣言と異なります")
    return data


def tree_digest(path: Path) -> str:
    """相対パスとファイル内容を深さ優先で SHA-256 に固定する。"""
    digest = sha256(b"unifasty-app-tree-v1\0")
    count = 0
    remaining = _APP_BYTES_LIMIT

    def visit(directory: Path, depth: int) -> None:
        nonlocal count, remaining
        if depth > _APP_DEPTH_LIMIT:
            raise ReleaseError("アプリ成果物の階層が上限を超えました")
        _directory(directory)
        paths = []
        with os.scandir(directory) as entries:
            for entry in entries:
                count += 1
                if count > _APP_ENTRIES_LIMIT:
                    raise ReleaseError("アプリ成果物の件数が上限を超えました")
                child = directory / entry.name
                relative = child.relative_to(path).as_posix().encode("utf-8")
                if len(relative) > _APP_PATH_LIMIT:
                    raise ReleaseError("アプリ成果物の相対パスが上限を超えました")
                paths.append((relative, child))

        for relative, child in sorted(paths):
            is_directory = stat.S_ISDIR(child.lstat().st_mode)
            digest.update(b"D" if is_directory else b"F")
            digest.update(len(relative).to_bytes(4, "big"))
            digest.update(relative)
            if is_directory:
                visit(child, depth + 1)
                continue

            info = _file(child, remaining)
            contents = sha256()
            with _open_file(child, info) as source:
                unread = info.st_size
                while unread:
                    block = source.read(min(unread, _READ_BLOCK))
                    if not block:
                        raise ReleaseError("アプリ成果物の読み取りサイズが宣言と異なります")
                    contents.update(block)
                    unread -= len(block)
                if source.read(1):
                    raise ReleaseError("アプリ成果物の読み取りサイズが宣言と異なります")
            remaining -= info.st_size
            digest.update(contents.digest())

    try:
        visit(path, 0)
    except (OSError, UnicodeError):
        raise ReleaseError("アプリ成果物を読み取れません") from None
    return digest.hexdigest()


def _contract(data: bytes, name: str) -> dict:
    value = _json(data)
    if not _validators()[name].is_valid(value):
        raise ReleaseError(f"成果物が {name} 契約を満たしていません")
    return value


def _json(data: bytes) -> dict:
    try:
        value = decode(data)
    except ValueError:
        raise ReleaseError("成果物の JSON 形式が不正です") from None
    if not isinstance(value, dict):
        raise ReleaseError("成果物の JSON オブジェクトがありません")
    return value


def _instant(value: object) -> datetime:
    try:
        if not isinstance(value, str) or len(value) > 64:
            raise ValueError
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is None:
            raise ValueError
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ReleaseError("監査証跡の時刻が不正です") from None


def _validate_audit(audit: dict, inventory_digest: str, now: datetime) -> None:
    if (type(audit.get("schema_version")) is not int or audit["schema_version"] != 1
            or audit.get("status") != "approved" or audit.get("inventory_digest") != inventory_digest):
        raise ReleaseError("棚卸しに対応する承認済み監査証跡がありません")
    evaluated = _instant(audit.get("evaluated_at"))
    expires = _instant(audit.get("expires_at"))
    if not evaluated <= now < expires or not timedelta(0) < expires - evaluated <= _AUDIT_MAX_AGE:
        raise ReleaseError("監査証跡が有効期間外です")


def _requirements(release: dict) -> tuple[set[str], set[str]]:
    edge = release["required_edge_capabilities"]
    control = release["required_control_capabilities"]
    if len(set(edge)) != len(edge) or len(set(control)) != len(control):
        raise ReleaseError("必須機能の宣言が重複しています")
    return set(edge), set(control)


def _databases(release: dict) -> dict[str, dict]:
    entries = {}
    for db in release["database_compatibility"]:
        if db["name"] in entries:
            raise ReleaseError("DB 互換宣言の接続名が重複しています")
        for access in ("read", "write"):
            if db[access]["min_revision"] > db[access]["max_revision"]:
                raise ReleaseError("DB 互換宣言の revision 範囲が不正です")
        entries[db["name"]] = db
    return entries


def verify_release(directory: Path, public_key: Path, *, now: datetime | None = None) -> dict:
    """不変ストアに格納済みの成果物を読み取り、署名済み宣言を返す。"""
    now = datetime.now(timezone.utc) if now is None else now
    if now.utcoffset() is None:
        raise ReleaseError("検証時刻にはタイムゾーンが必要です")
    try:
        _directory(directory)
        raw = _read(directory / "release.json", _METADATA_LIMIT)
        signature = directory / "release.sig"
        _file(signature, 64)
        try:
            verify(raw, public_key, signature)
        except ValueError:
            raise ReleaseError("リリースの署名を検証できません") from None
        release = _contract(raw, "release")

        version = ".".join(map(str, sys.version_info[:3]))
        free_threaded = "t" if sysconfig.get_config_var("Py_GIL_DISABLED") else ""
        debug = "d" if hasattr(sys, "gettotalrefcount") else ""
        abi = f"cp{sys.version_info.major}{sys.version_info.minor}{free_threaded}{debug}"
        if (sys.implementation.name != "cpython" or sys.version_info.releaselevel != "final"
                or release["python_version"] != version or release["python_abi"] != abi):
            raise ReleaseError("リリースの Python 版または ABI が一致しません")

        digests = release["artifacts"]
        files = {}
        for kind, name, limit in (
            ("lock", "requirements.lock", _LOCK_LIMIT),
            ("inventory", "inventory.json", _METADATA_LIMIT),
            ("config", "config.json", _METADATA_LIMIT),
            ("audit", "audit.json", _METADATA_LIMIT),
        ):
            data = _read(directory / name, limit)
            if sha256(data).hexdigest() != digests[f"{kind}_digest"]:
                raise ReleaseError(f"{name} の digest が一致しません")
            files[kind] = data
        if tree_digest(directory / "app") != digests["app_digest"]:
            raise ReleaseError("アプリ成果物の digest が一致しません")
    except OSError:
        raise ReleaseError("リリースの成果物を読み取れません") from None

    inventory = _json(files["inventory"])
    packages = inventory.get("packages")
    if not isinstance(packages, list) or len(packages) > 2048:
        raise ReleaseError("棚卸しの配布物一覧が不正です")
    for package in packages:
        if not isinstance(package, dict) or any(
            not isinstance(package.get(field), str) or not 0 < len(package[field]) <= 128
            for field in ("name", "version")
        ):
            raise ReleaseError("棚卸しの配布物名または版が不正です")
    _validate_audit(_json(files["audit"]), digests["inventory_digest"], now)
    try:
        config = load_config_bytes(files["config"], managed=True)
    except ConfigError:
        raise ReleaseError("リリースの実行設定が管理モードの要件を満たしていません") from None
    edge, control = _requirements(release)
    if set(config["required_capabilities"]) - (edge | control):
        raise ReleaseError("設定に必要な機能がリリースに宣言されていません")
    declared = {name: db["kind"] for name, db in _databases(release).items()}
    configured = {}
    for kind, entries in config.get("databases", {}).items():
        for db in entries:
            if db["name"] in configured:
                raise ReleaseError("DB 設定の接続名が重複しています")
            configured[db["name"]] = kind
    if declared != configured:
        raise ReleaseError("DB 設定と互換宣言の接続名または種別が一致しません")
    return release


def verify_running_environment(directory: Path, public_key: Path, release_id: str, config: bytes) -> None:
    """worker 自身が起動した venv と署名済みの配布物一覧を照合する。"""
    from importlib.metadata import distributions
    import re

    release = verify_release(directory, public_key)
    if (release["release_id"] != release_id
            or sha256(config).hexdigest() != release["artifacts"]["config_digest"]
            or sys.prefix == sys.base_prefix
            or Path(sys.prefix).resolve() != (directory / "venv").resolve(strict=True)):
        raise ReleaseError("起動中の世代、設定または仮想環境が一致しません")

    def normalized(name):
        return re.sub(r"[-_.]+", "-", name).lower()

    inventory = _json(_read(directory / "inventory.json", _METADATA_LIMIT))
    expected = [(normalized(item["name"]), item["version"]) for item in inventory["packages"]]
    if len({name for name, _ in expected}) != len(expected):
        raise ReleaseError("配布物名が重複しています")
    actual = []
    for package in distributions():
        if len(actual) >= 2048 or not package.name or not package.version:
            raise ReleaseError("起動環境の配布物を確定できません")
        actual.append((normalized(package.name), package.version))
    if sorted(actual) != sorted(expected):
        raise ReleaseError("起動環境と承認済みの棚卸しが一致しません")


def validate_pair(
    old: dict,
    new: dict,
    revoked: set[str],
    *,
    database_revisions: Mapping[str, int] | None = None,
    edge_capabilities: frozenset[str] = _EDGE_CAPABILITIES,
    control_capabilities: frozenset[str] = _CONTROL_CAPABILITIES,
) -> None:
    """検証済みの新旧宣言を、失効・利用可能な機能・現行 DB revision と照合する。"""
    for release in (old, new):
        if not _validators()["release"].is_valid(release):
            raise ReleaseError("世代の宣言が release 契約を満たしていません")
        if release["release_id"] in revoked:
            raise ReleaseError("失効済みのリリースは配備・復帰に使えません")
        edge, control = _requirements(release)
        if edge - edge_capabilities or control - control_capabilities:
            raise ReleaseError("世代の必須機能が現在の構成にありません")
        if {f"managed_{db['kind']}" for db in release["database_compatibility"]} - control:
            raise ReleaseError("DB の管理機能がリリースに宣言されていません")

    if old["release_id"] == new["release_id"] and old != new:
        raise ReleaseError("同じリリース ID に異なる宣言が割り当てられています")

    old_db, new_db = _databases(old), _databases(new)
    if old_db.keys() != new_db.keys():
        raise ReleaseError("新旧世代で DB の接続名が一致しません")
    revisions = {} if database_revisions is None else database_revisions
    for name, first in old_db.items():
        second = new_db[name]
        if first["kind"] != second["kind"]:
            raise ReleaseError("新旧世代で DB の種別が一致しません")
        revision = revisions.get(name)
        if type(revision) is not int or any(
            not db[access]["min_revision"] <= revision <= db[access]["max_revision"]
            for db in (first, second) for access in ("read", "write")
        ):
            raise ReleaseError("現行 DB revision を新旧両世代が読み書きできません")
