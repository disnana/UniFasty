"""隔離 CI での Python 依存棚卸しと公開判定。"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
from queue import Empty, Queue
import re
import stat
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
from typing import Callable, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.tags import Tag
from packaging.utils import canonicalize_name
from packaging.version import Version

from .config import is_reference

_DATA_LIMIT = 4 << 20
_PACKAGE_LIMIT = 2048
_BATCH_SIZE = 100
_REQUEST_BUDGET = 512
_HEX_DIGEST = re.compile(r"[a-f0-9]{64}")
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_PUBLIC_OSV = "https://api.osv.dev"
_ENV_KEYS = (
    "implementation_name", "implementation_version", "os_name", "platform_machine",
    "platform_release", "platform_system", "platform_version", "python_full_version",
    "platform_python_implementation", "python_version", "sys_platform",
)


class EvidenceError(ValueError):
    """CI の証跡が不足、矛盾、または評価不能。"""


def _list(value: object) -> list:
    if not isinstance(value, list):
        raise EvidenceError("期待した JSON 配列がありません")
    return value


def _mapping(value: object) -> dict:
    if not isinstance(value, dict):
        raise EvidenceError("期待した JSON オブジェクトがありません")
    return value


def _id(value: object) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise EvidenceError("識別子の形式が不正です")
    return value


def _version(value: object) -> Version:
    if not isinstance(value, str) or len(value) > 128:
        raise EvidenceError("Python パッケージ版の形式が不正です")
    try:
        return Version(value)
    except ValueError:
        raise EvidenceError("Python パッケージ版の形式が不正です") from None


def _digest(value: object) -> str:
    if not isinstance(value, str) or not _HEX_DIGEST.fullmatch(value):
        raise EvidenceError("SHA-256 digest の形式が不正です")
    return value


def _evidence_digest(value: object) -> str:
    return sha256(_evidence_bytes(value)).hexdigest()


def _evidence_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError("JSON のキーが重複しています")
        result[key] = value
    return result


def _json_object(raw: bytes) -> dict:
    if len(raw) > _DATA_LIMIT:
        raise EvidenceError("JSON 応答がサイズ上限を超えました")
    try:
        return _mapping(json.loads(raw, object_pairs_hook=_unique_object))
    except (ValueError, RecursionError):
        raise EvidenceError("CI ツールの JSON 応答を解釈できません") from None


def _capture(command: list[str], timeout: float = 30) -> tuple[int, bytes]:
    """標準出力を有限サイズで採取し、診断原文を破棄する。"""
    deadline = monotonic() + timeout
    data: Queue[bytes | None] = Queue(maxsize=1)
    try:
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL)
    except OSError:
        raise EvidenceError("CI ツールを起動できません") from None
    pipe = child.stdout
    assert pipe is not None

    def receive() -> None:
        with pipe:
            try:
                data.put(pipe.read(_DATA_LIMIT + 1))
            except OSError:
                data.put(None)

    Thread(target=receive, daemon=True).start()
    try:
        raw = data.get(timeout=max(0, deadline - monotonic()))
        if raw is None or len(raw) > _DATA_LIMIT:
            raise EvidenceError("CI ツールの標準出力を上限内で採取できません")
        return child.wait(timeout=max(0, deadline - monotonic())), raw
    except (Empty, subprocess.TimeoutExpired):
        raise EvidenceError("CI ツールの待機時間が上限を超えました") from None
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


@dataclass(frozen=True)
class LockEntry:
    name: str
    version: str
    source: str  # 審査済み配布元に割り当てた識別子
    wheel_digest: str
    reason: str  # direct / transitive
    extras: tuple[str, ...] = ()
    private: bool = False


@dataclass(frozen=True)
class Installed:
    name: str
    version: str
    source: str
    wheel_digest: str
    reason: str
    private: bool
    extras: tuple[str, ...]
    requires: tuple[str, ...]


@dataclass(frozen=True)
class Inventory:
    packages: tuple[Installed, ...]
    environment: tuple[tuple[str, str], ...]
    pip_version: str

    def as_dict(self) -> dict:
        return asdict(self)

    @property
    def digest(self) -> str:
        return _evidence_digest(self.as_dict())


def _requirement(value: object) -> Requirement:
    if not isinstance(value, str) or len(value) > 4096:
        raise EvidenceError("依存条件の形式が不正です")
    try:
        required = Requirement(value)
    except ValueError:
        raise EvidenceError("依存条件の形式が不正です") from None
    if required.url:
        raise EvidenceError("直接 URL の依存は個別の出所審査が必要です")
    return required


def _active_requirements(
    values: Sequence[object], environment: dict[str, str], extras: tuple[str, ...],
) -> tuple[str, ...]:
    active = []
    for value in values:
        required = _requirement(value)
        if required.marker is None or any(
            required.marker.evaluate(environment | {"extra": extra}) for extra in ("", *extras)
        ):
            required.marker = None
            active.append(str(required))
    return tuple(sorted(set(active)))


def inventory_from_inspect(
    report: dict, lock: Sequence[LockEntry], verified_wheels: Mapping[str, str],
) -> Inventory:
    """検証済み wheel から隔離構築した対象を pip inspect v1 と突合する。"""
    if report.get("version") != "1":
        raise EvidenceError("pip inspect の JSON 版に対応していません")
    installed = _list(report.get("installed"))
    if not 0 < len(lock) <= _PACKAGE_LIMIT or len(installed) > _PACKAGE_LIMIT:
        raise EvidenceError("棚卸しの件数が許容範囲外です")
    expected = {canonicalize_name(_id(item.name)): item for item in lock}
    if len(expected) != len(lock):
        raise EvidenceError("lock 内の配布物名が重複しています")

    inspection_env = _mapping(report.get("environment"))
    environment = {key: inspection_env.get(key) for key in _ENV_KEYS}
    if any(not isinstance(value, str) or len(value) > 512 for value in environment.values()):
        raise EvidenceError("pip inspect の対象環境が不明です")
    actual = {}
    for entry in installed:
        record = _mapping(entry)
        metadata = _mapping(record.get("metadata"))
        name = canonicalize_name(_id(metadata.get("name")))
        if name in actual:
            raise EvidenceError("実環境の配布物名が重複しています")
        actual[name] = (record, metadata)

    if expected.keys() != actual.keys():
        missing = sorted(expected.keys() - actual.keys())
        extra = sorted(actual.keys() - expected.keys())
        raise EvidenceError(f"lock と実環境に差があります (欠落={missing}, 余剰={extra})")

    packages = []
    for name, item in sorted(expected.items()):
        record, metadata = actual[name]
        version = _version(metadata.get("version"))
        if version != _version(item.version):
            raise EvidenceError(f"lock と実環境の版が一致しません ({name})")
        wheel_digest = _digest(item.wheel_digest)
        if "direct_url" in record or verified_wheels.get(name) != wheel_digest:
            raise EvidenceError(f"配布物の出所を確認できません ({name})")
        if item.reason not in ("direct", "transitive") or type(item.private) is not bool:
            raise EvidenceError(f"lock の導入情報が不正です ({name})")
        extras = tuple(sorted({canonicalize_name(_id(extra)) for extra in item.extras}))
        available_extras = {canonicalize_name(_id(extra))
                            for extra in _list(metadata.get("provides_extra", []))}
        if set(extras) - available_extras:
            raise EvidenceError(f"lock の extras を実環境で確認できません ({name})")
        requires = _active_requirements(_list(metadata.get("requires_dist", [])), environment, extras)
        packages.append(Installed(name, str(version), _id(item.source), wheel_digest, item.reason,
                                  item.private, extras, requires))

    by_name = {item.name: item for item in packages}
    for item in packages:
        _check_requirements(item.requires, by_name)
    return Inventory(tuple(packages), tuple(sorted(environment.items())), str(_version(report.get("pip_version"))))


def _check_requirements(values: Sequence[str], packages: Mapping[str, Installed]) -> None:
    for value in values:
        required = _requirement(value)
        target = canonicalize_name(required.name)
        installed = packages.get(target)
        if (installed is None or not required.specifier.contains(installed.version, prereleases=True)
                or {canonicalize_name(extra) for extra in required.extras} - set(installed.extras)):
            raise EvidenceError(f"lock の依存辺が実環境と一致しません ({target})")


def inspect_environment(
    python: Path, lock: Sequence[LockEntry], verified_wheels: Mapping[str, str],
    *, ci_python: Path | None = None,
) -> Inventory:
    # venv/bin/python は基底 Python へのリンクでも、起動パスにより環境を選択する。
    target = str(python.absolute())
    if ci_python is None:
        command = [target, "-I", "-m", "pip"]
    else:
        command = [str(ci_python.absolute()), "-I", "-m", "pip", "--python", target]
    status, raw = _capture([*command, "inspect", "--local"])
    if status:
        raise EvidenceError("pip inspect が失敗しました")
    return inventory_from_inspect(_json_object(raw), lock, verified_wheels)


def _instant(value: object) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise EvidenceError("時刻の形式が不正です")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError
        return parsed.astimezone(timezone.utc)
    except ValueError:
        raise EvidenceError("時刻の形式が不正です") from None


def _clock(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise EvidenceError("評価時刻にはタイムゾーンが必要です")
    return now.astimezone(timezone.utc)


@dataclass(frozen=True)
class Affected:
    package: str
    versions: tuple[str, ...]
    ranges: tuple[tuple[tuple[str, str], ...], ...]

    def matches(self, version: Version) -> bool:
        matched = version in tuple(_version(value) for value in self.versions)
        for events in self.ranges:
            limits = [_version(value) for key, value in events if key == "limit" and value != "*"]
            has_limit = any(key == "limit" for key, _ in events)
            if has_limit and not (any(version < limit for limit in limits)
                                  or ("limit", "*") in events):
                continue
            inside = False
            for key, value in events:
                if key == "introduced" and (value == "0" or version >= _version(value)):
                    inside = True
                elif key == "fixed" and version >= _version(value):
                    inside = False
                elif key == "last_affected" and version > _version(value):
                    inside = False
            matched = matched or inside
        return matched


@dataclass(frozen=True)
class Advisory:
    id: str
    modified: str
    aliases: tuple[str, ...]
    withdrawn: str | None
    affected: tuple[Affected, ...]

    def matches(self, package: str, version: Version) -> bool:
        return any(item.package == package and item.matches(version) for item in self.affected)


def _ordered_events(value: object) -> tuple[tuple[str, str], ...]:
    events = []
    for entry in _list(value):
        event = _mapping(entry)
        if len(event) != 1:
            raise EvidenceError("OSV の範囲イベントが不正です")
        key, bound = next(iter(event.items()))
        if key not in ("introduced", "fixed", "last_affected", "limit"):
            raise EvidenceError("OSV の範囲イベントに対応していません")
        if (key, bound) not in (("introduced", "0"), ("limit", "*")):
            _version(bound)
        events.append((key, bound))
    # OSV はイベントの配列順に依存せず、版順で評価する。
    limits = sorted(event for event in events if event[0] == "limit")
    intervals = sorted((event for event in events if event[0] != "limit"),
                       key=lambda event: (event != ("introduced", "0"), _version(event[1])))
    if not intervals or any((key == "introduced") != (index % 2 == 0)
                            for index, (key, _) in enumerate(intervals)):
        raise EvidenceError("OSV の影響区間の境界が不正です")
    bounds = [_version(bound) for key, bound in intervals if (key, bound) != ("introduced", "0")]
    if len(set(bounds)) != len(bounds):
        raise EvidenceError("OSV の影響区間の境界が重複しています")
    kinds = {key for key, _ in intervals}
    if {"fixed", "last_affected"} <= kinds:
        raise EvidenceError("OSV の範囲に fixed と last_affected が混在しています")
    return tuple(intervals + limits)


def advisory_from_osv(value: dict, *, packages: set[str]) -> Advisory:
    affected = []
    for entry in _list(value.get("affected", [])):
        item = _mapping(entry)
        package = _mapping(item.get("package", {}))
        if package.get("ecosystem") != "PyPI":
            continue
        name = canonicalize_name(_id(package.get("name")))
        if name not in packages:
            continue
        versions = tuple(sorted({str(_version(version)) for version in _list(item.get("versions", []))}))
        ranges = []
        for raw in _list(item.get("ranges", [])):
            os_range = _mapping(raw)
            if os_range.get("type") != "ECOSYSTEM":
                raise EvidenceError(f"PyPI の OSV 範囲に対応していません ({name})")
            ranges.append(_ordered_events(os_range.get("events")))
        if not versions and not ranges:
            raise EvidenceError(f"PyPI の OSV 影響版が不明です ({name})")
        affected.append(Affected(name, versions, tuple(sorted(ranges))))

    modified = _instant(value.get("modified")).isoformat()
    withdrawn = _instant(value["withdrawn"]).isoformat() if "withdrawn" in value else None
    return Advisory(_id(value.get("id")), modified,
                    tuple(sorted({_id(alias) for alias in _list(value.get("aliases", []))})),
                    withdrawn, tuple(sorted(affected, key=lambda entry: (entry.package, entry.versions, entry.ranges))))


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _osv_origin(value: str) -> str:
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment):
        raise EvidenceError("OSV 配布元には承認済みの HTTPS origin が必要です")
    return f"https://{parsed.netloc}"


def _request_json(origin: str, path: str, payload: dict | None, timeout: float) -> dict:
    request = Request(
        origin + path,
        data=None if payload is None else json.dumps(payload).encode(),
        headers={"Accept": "application/json", "Content-Type": "application/json"},
    )
    result: Queue[dict | Exception] = Queue(maxsize=1)

    def receive() -> None:
        try:
            with build_opener(_NoRedirects()).open(request, timeout=timeout) as response:
                deadline = monotonic() + timeout
                data = bytearray()
                while len(data) <= _DATA_LIMIT and monotonic() < deadline:
                    chunk = response.read1(min(65536, _DATA_LIMIT + 1 - len(data)))
                    if not chunk:
                        result.put(_json_object(data))
                        return
                    data.extend(chunk)
                raise EvidenceError("OSV の応答が採取上限を超えました")
        except Exception as error:
            result.put(error)

    Thread(target=receive, daemon=True).start()
    try:
        outcome = result.get(timeout=timeout)
    except Empty:
        raise EvidenceError("OSV の応答が採取期限を超えました") from None
    if isinstance(outcome, Exception):
        raise outcome
    return outcome


@dataclass(frozen=True)
class Finding:
    ids: tuple[str, ...]
    packages: tuple[str, ...]


def _findings(advisories: tuple[Advisory, ...], packages: Sequence[Installed]) -> tuple[Finding, ...]:
    groups: list[tuple[set[str], set[str]]] = []
    for advisory in advisories:
        if advisory.withdrawn:
            continue
        impacted = {pkg.name for pkg in packages if advisory.matches(pkg.name, _version(pkg.version))}
        if not impacted:
            continue
        identifiers = {advisory.id, *advisory.aliases}
        for previous_ids, previous_packages in groups[:]:
            if previous_ids & identifiers:
                groups.remove((previous_ids, previous_packages))
                identifiers.update(previous_ids)
                impacted.update(previous_packages)
        groups.append((identifiers, impacted))
    return tuple(sorted(
        (Finding(tuple(sorted(ids)), tuple(sorted(names))) for ids, names in groups),
        key=lambda item: item.ids,
    ))


@dataclass(frozen=True)
class OSVScan:
    inventory_digest: str
    checked_at: str
    advisories: tuple[Advisory, ...]
    findings: tuple[Finding, ...]
    unevaluated: tuple[str, ...]

    @property
    def digest(self) -> str:
        return _evidence_digest(asdict(self))

    def require_clear(self, inventory: Inventory, *, now: datetime | None = None) -> None:
        age = _clock(now) - _instant(self.checked_at)
        if self.inventory_digest != inventory.digest or not timedelta(0) <= age < timedelta(hours=24):
            raise EvidenceError("対象の棚卸しと新しい OSV 評価が必要です")
        if self.findings or self.unevaluated:
            raise EvidenceError("OSV の未解決または未評価の依存があります")


def scan_osv(
    inventory: Inventory,
    *,
    private_origin: str | None = None,
    now: datetime | None = None,
    request: Callable[[str, str, dict | None, float], dict] = _request_json,
) -> OSVScan:
    """隔離 CI 用。失敗した走査は証跡を発行せず、配備を保留する。"""
    checked = _clock(now)
    origin = _osv_origin(private_origin) if private_origin is not None else None
    if origin is not None and urlsplit(origin).hostname.rstrip(".").lower() == "api.osv.dev":
        raise EvidenceError("非公開依存には組織内の OSV 配布元が必要です")
    if not 0 < len(inventory.packages) <= _PACKAGE_LIMIT:
        raise EvidenceError("OSV 走査件数が許容範囲外です")
    deadline = monotonic() + 60
    attempts = 0

    def call(source: str, path: str, payload: dict | None = None) -> dict:
        nonlocal attempts
        for retry in range(3):
            remaining = deadline - monotonic()
            if attempts >= _REQUEST_BUDGET or remaining <= 0:
                break
            attempts += 1
            try:
                return _mapping(request(source, path, payload, min(5.0, remaining)))
            except HTTPError as error:
                status = error.code
                error.close()
                if status not in (429, 500, 502, 503, 504):
                    break
            except (URLError, OSError):
                pass
            if retry < 2:
                sleep(min(0.1 * (retry + 1), max(0, deadline - monotonic())))
        raise EvidenceError("OSV の照会が上限内に完了しません")

    advisories: list[Advisory] = []
    for source, private in ((_PUBLIC_OSV, False), (origin, True)):
        if source is None:
            continue
        packages = tuple(pkg for pkg in inventory.packages if pkg.private == private)
        names = {pkg.name for pkg in packages}
        references: dict[str, str] = {}
        reported: set[tuple[str, str]] = set()
        for offset in range(0, len(packages), _BATCH_SIZE):
            queries = [
                {"version": pkg.version, "package": {"name": pkg.name, "ecosystem": "PyPI"}}
                for pkg in packages[offset:offset + _BATCH_SIZE]
            ]
            tokens: set[tuple[str, str]] = set()
            while queries:
                results = _list(call(source, "/v1/querybatch", {"queries": queries}).get("results"))
                if len(results) != len(queries):
                    raise EvidenceError("OSV の応答件数が照会件数と一致しません")
                next_queries = []
                for query, result in zip(queries, results):
                    package_name = query["package"]["name"]
                    result = _mapping(result)
                    if result.keys() - {"vulns", "next_page_token"}:
                        raise EvidenceError("OSV のパッケージ応答の形式が不正です")
                    for raw in _list(result.get("vulns", [])):
                        record = _mapping(raw)
                        identifier = _id(record.get("id"))
                        modified = _instant(record.get("modified")).isoformat()
                        if references.setdefault(identifier, modified) != modified:
                            raise EvidenceError("OSV の照会中に advisory が更新されました")
                        reported.add((package_name, identifier))
                        if len(references) > _REQUEST_BUDGET or len(reported) > _REQUEST_BUDGET * _BATCH_SIZE:
                            raise EvidenceError("OSV の照会件数が上限を超えました")
                    if "next_page_token" in result:
                        token = result["next_page_token"]
                        if (not isinstance(token, str) or not 0 < len(token) <= 4096
                                or (package_name, token) in tokens):
                            raise EvidenceError("OSV のページ位置が不正です")
                        tokens.add((package_name, token))
                        next_queries.append({**query, "page_token": token})
                queries = next_queries
        by_id = {}
        for identifier, modified in sorted(references.items()):
            advisory = advisory_from_osv(call(source, f"/v1/vulns/{identifier}"), packages=names)
            if advisory.id != identifier or advisory.modified != modified:
                raise EvidenceError("OSV の照会結果と advisory が一致しません")
            by_id[identifier] = advisory
        by_package = {pkg.name: pkg for pkg in packages}
        for package_name, identifier in reported:
            advisory = by_id[identifier]
            if not advisory.withdrawn and not advisory.matches(package_name, _version(by_package[package_name].version)):
                raise EvidenceError("OSV の照会結果と影響範囲が一致しません")
        advisories.extend(by_id.values())

    records = tuple(sorted(advisories, key=lambda item: (item.id, item.modified)))
    missing = tuple(sorted(pkg.name for pkg in inventory.packages if pkg.private and origin is None))
    return OSVScan(inventory.digest, checked.isoformat(), records, _findings(records, inventory.packages), missing)


@dataclass(frozen=True)
class WheelCandidate:
    version: str
    source: str
    tags: frozenset[Tag]
    requires_python: str = ""
    yanked: bool = False


@dataclass(frozen=True)
class CandidateReport:
    status: str
    versions: tuple[str, ...]
    parents: tuple[str, ...]


def candidate_versions(
    inventory: Inventory,
    scan: OSVScan,
    package: str,
    candidates: Sequence[WheelCandidate],
    compatible_tags: set[Tag],
    *,
    direct_requirements: Sequence[str] = (),
) -> CandidateReport:
    """既存の親制約を保つ一配布物の更新候補を抽出する。候補 lock は CI で再照合する。"""
    if scan.inventory_digest != inventory.digest or scan.unevaluated:
        raise EvidenceError("対象の棚卸しと依存評価が一致しません")
    name = canonicalize_name(_id(package))
    installed = next((pkg for pkg in inventory.packages if pkg.name == name), None)
    if installed is None:
        raise EvidenceError("候補を評価する配布物が実環境にありません")
    active_direct = _active_requirements(direct_requirements, dict(inventory.environment), ())
    direct = tuple(
        requirement for value in active_direct
        if canonicalize_name((requirement := _requirement(value)).name) == name
    )
    if installed.reason == "direct" and not direct:
        raise EvidenceError("直接依存の宣言がありません")
    parent_constraints = {
        item.name: relevant
        for item in inventory.packages
        if (relevant := tuple(req for value in item.requires
                              if canonicalize_name((req := _requirement(value)).name) == name))
    }
    blocking_constraints = (*direct, *(req for rules in parent_constraints.values() for req in rules))
    python = _version(dict(inventory.environment)["python_full_version"])
    current = _version(installed.version)
    available = set()
    allowed = set()
    for wheel in candidates:
        version = _version(wheel.version)
        if (wheel.source != installed.source or wheel.yanked or version <= current
                or version.is_prerelease or not wheel.tags & compatible_tags):
            continue
        try:
            if not SpecifierSet(wheel.requires_python).contains(python, prereleases=True):
                continue
        except ValueError:
            raise EvidenceError("候補 wheel の Requires-Python が不正です") from None
        if any(advisory.matches(name, version) for advisory in scan.advisories if not advisory.withdrawn):
            continue
        available.add(version)
        if all(req.specifier.contains(version, prereleases=False) for req in blocking_constraints):
            allowed.add(version)
    status = "candidate" if allowed else "constraint_conflict" if available else "no_fix"
    return CandidateReport(status, tuple(map(str, sorted(allowed))), tuple(sorted(parent_constraints)))


@dataclass(frozen=True)
class FastyAudit:
    app: str
    tool_version: str
    baseline_digest: str
    report_digest: str
    status: str

    @property
    def digest(self) -> str:
        return _evidence_digest(asdict(self))

    def require_clear(self) -> None:
        if self.status != "passed":
            raise EvidenceError("fasty-safety の監査が合格していません")


def audit_fasty_safety(
    executable: Path, *, app: str, tool_version: str, baseline: Path, baseline_digest: str,
) -> FastyAudit:
    """隔離 CI で承認済み基準を固定して audit を実行する。"""
    _digest(baseline_digest)
    if not is_reference(app):
        raise EvidenceError("監査対象のアプリ参照が不正です")
    version = str(_version(tool_version))
    try:
        if not stat.S_ISREG(baseline.stat().st_mode):
            raise EvidenceError("fasty-safety の承認済み基準は通常ファイルが必要です")
        with baseline.open("rb") as stream:
            source = stream.read(_DATA_LIMIT + 1)
        tool = str(executable.resolve(strict=True))
    except OSError:
        raise EvidenceError("fasty-safety または承認済み基準が見つかりません") from None
    if len(source) > _DATA_LIMIT or sha256(source).hexdigest() != baseline_digest:
        raise EvidenceError("fasty-safety の承認済み基準が一致しません")
    with TemporaryDirectory() as temporary:
        frozen = Path(temporary) / "reviewed.json"
        frozen.write_bytes(source)
        status, output = _capture([tool, "audit", app, "--baseline", str(frozen), "--json"])
        with frozen.open("rb") as stream:
            if stream.read(_DATA_LIMIT + 1) != source:
                raise EvidenceError("fasty-safety の監査中に基準が変更されました")
    if status not in (0, 1):
        raise EvidenceError("fasty-safety が対象または基準を評価できません")
    result = _json_object(output)
    passed = result.get("passed")
    changes = _list(result.get("design_changes"))
    if type(passed) is not bool or (status == 0) != passed or (passed and changes):
        raise EvidenceError("fasty-safety の終了値と監査結果が一致しません")
    classification = "passed" if passed else "design_changed" if changes else "audit_failed"
    return FastyAudit(app, version, baseline_digest, sha256(output).hexdigest(), classification)


def release_evidence(
    inventory: Inventory,
    scan: OSVScan,
    *,
    fasty: FastyAudit | None = None,
    required_fasty_baseline: str | None = None,
    now: datetime | None = None,
) -> tuple[bytes, bytes]:
    """署名済み配布物に含める inventory.json と audit.json のバイト列を作る。"""
    scan.require_clear(inventory, now=now)
    if required_fasty_baseline is not None and (
        fasty is None or fasty.baseline_digest != _digest(required_fasty_baseline)
    ):
        raise EvidenceError("指定された fasty-safety 基準の監査が必要です")
    evaluated = _instant(scan.checked_at)
    audit = {
        "schema_version": 1,
        "status": "approved",
        "evaluated_at": evaluated.isoformat(),
        "expires_at": (evaluated + timedelta(hours=24)).isoformat(),
        "inventory_digest": inventory.digest,
        "osv_digest": scan.digest,
    }
    if fasty is not None:
        fasty.require_clear()
        audit["fasty_safety_digest"] = fasty.digest
        audit["fasty_safety_baseline_digest"] = fasty.baseline_digest
    return _evidence_bytes(inventory.as_dict()), _evidence_bytes(audit)
