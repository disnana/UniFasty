"""P3 F の棚卸し、OSV、fasty-safety。外部サービスを使わない。"""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import URLError
import venv
from zipfile import ZipFile

from packaging.markers import default_environment
from packaging.tags import Tag

from unifasty.dependencies import (
    EvidenceError, LockEntry, WheelCandidate, audit_fasty_safety, candidate_versions,
    inspect_environment, inventory_from_inspect, release_evidence, scan_osv,
)


NOW = datetime(2026, 12, 30, 0, 0, tzinfo=timezone.utc)
MODIFIED = "2026-12-29T18:00:00Z"
TAG = Tag("py3", "none", "any")


def inventory(lock=None, report=None):
    if lock is None:
        lock = (
            LockEntry("Parent", "1.0", "approved", "1" * 64, "direct"),
            LockEntry("child", "1.0", "approved", "2" * 64, "transitive"),
        )
    if report is None:
        report = inspection()
    return inventory_from_inspect(report, lock, {entry.name.lower(): entry.wheel_digest for entry in lock})


def inspection():
    return {
        "version": "1",
        "pip_version": "25.1.1",
        "environment": default_environment(),
        "installed": [
            {"metadata": {"name": "Parent", "version": "1.0",
                          "requires_dist": ["Child<2", "Absent; python_version<'3'"]}},
            {"metadata": {"name": "child", "version": "1.0"}},
        ],
    }


def advisory(identifier="SYNTHETIC-1", *, events=None, aliases=(), withdrawn=False):
    ranges = [{"type": "ECOSYSTEM", "events": events or [{"introduced": "0"}]}]
    return {
        "id": identifier,
        "modified": MODIFIED,
        "aliases": list(aliases),
        **({"withdrawn": MODIFIED} if withdrawn else {}),
        "affected": [{"package": {"ecosystem": "PyPI", "name": "child"}, "ranges": ranges}],
    }


def osv_fixture(records, *, paginate=False):
    def request(origin, path, payload, timeout):
        if path == "/v1/querybatch":
            pages = []
            for query in payload["queries"]:
                if query["package"]["name"] != "child":
                    pages.append({})
                elif paginate and "page_token" not in query:
                    pages.append({"next_page_token": "child-page"})
                else:
                    pages.append({"vulns": [{"id": record["id"], "modified": record["modified"]}
                                           for record in records]})
            return {"results": pages}
        if path.startswith("/v1/vulns/"):
            return next(record for record in records if path.endswith("/" + record["id"]))
        raise AssertionError(path)
    return request


class DependencyTests(unittest.TestCase):
    def test_inventory_rejects_missing_origin_and_transitive_conflict(self):
        original = inventory()
        self.assertEqual(original.packages[0].name, "child")
        for case in ("missing", "extra", "origin", "conflict"):
            with self.subTest(case=case):
                report = inspection()
                if case == "missing":
                    report["installed"].pop()
                elif case == "extra":
                    report["installed"].append({"metadata": {"name": "extra", "version": "1"}})
                elif case == "origin":
                    report["installed"][1]["direct_url"] = {"url": "file:///synthetic"}
                else:
                    report["installed"][0]["metadata"]["requires_dist"] = ["child>=2"]
                with self.assertRaises(EvidenceError):
                    inventory(report=report)
        self.assertEqual(original.digest, inventory().digest)

    def test_osv_pagination_aliases_withdrawal_and_multiple_ranges(self):
        original = inventory()
        records = (
            advisory("SYNTHETIC-1", events=[
                {"fixed": "1.1"}, {"introduced": "1.3"}, {"introduced": "0"}, {"fixed": "1.5"}
            ], aliases=("SYNTHETIC-ALIAS",)),
            advisory("SYNTHETIC-2", events=[{"introduced": "0"}, {"last_affected": "1.0"}],
                     aliases=("SYNTHETIC-ALIAS",)),
            advisory("SYNTHETIC-3", withdrawn=True),
        )
        scan = scan_osv(original, now=NOW, request=osv_fixture(records, paginate=True))
        self.assertEqual(len(scan.advisories), 3)
        self.assertEqual(len(scan.findings), 1)
        self.assertEqual(scan.findings[0].ids, ("SYNTHETIC-1", "SYNTHETIC-2", "SYNTHETIC-ALIAS"))
        self.assertEqual(scan.findings[0].packages, ("child",))
        wheels = [
            WheelCandidate("1.8", "approved", frozenset({TAG}), ">=120"),
            WheelCandidate("1.7", "approved", frozenset({TAG}), yanked=True),
            WheelCandidate("1.6a1", "approved", frozenset({TAG})),
            WheelCandidate("1.5", "wrong-source", frozenset({TAG})),
            WheelCandidate("1.4", "approved", frozenset({TAG})),
            WheelCandidate("1.1", "approved", frozenset({TAG})),
            WheelCandidate("1.2", "approved", frozenset({TAG})),
        ]
        result = candidate_versions(original, scan, "Child", wheels, {TAG})
        self.assertEqual(result.status, "candidate")
        self.assertEqual(result.versions, ("1.1", "1.2"))
        self.assertEqual(result.parents, ("parent",))
        with self.assertRaises(EvidenceError):
            scan.require_clear(original, now=NOW)

    def test_osv_no_fix_and_constraint_conflict(self):
        original = inventory()
        wheel = WheelCandidate("2.0", "approved", frozenset({TAG}))
        for status, events in (("no_fix", None), ("constraint_conflict", [{"introduced": "0"}, {"fixed": "2.0"}])):
            with self.subTest(status=status):
                scan = scan_osv(original, now=NOW, request=osv_fixture([advisory(events=events)]))
                report = candidate_versions(original, scan, "child", [wheel], {TAG})
                self.assertEqual(report.status, status)
                self.assertEqual(report.versions, ())
                self.assertEqual(report.parents, ("parent",))

    def test_private_name_is_routed_only_to_reviewed_origin(self):
        report = inspection()
        lock = (
            LockEntry("Parent", "1.0", "approved", "1" * 64, "direct", private=True),
            LockEntry("child", "1.0", "approved", "2" * 64, "transitive"),
        )
        original = inventory(lock, report)
        calls = []

        def request(origin, path, payload, timeout):
            calls.extend((origin, query["package"]["name"]) for query in payload["queries"])
            return {"results": [{} for query in payload["queries"]]}

        missing = scan_osv(original, now=NOW, request=request)
        self.assertEqual(missing.unevaluated, ("parent",))
        with self.assertRaises(EvidenceError):
            missing.require_clear(original, now=NOW)
        calls.clear()
        scan_osv(original, now=NOW, private_origin="https://osv.example.test", request=request).require_clear(
            original, now=NOW
        )
        self.assertEqual(calls, [("https://api.osv.dev", "child"), ("https://osv.example.test", "parent")])
        with self.assertRaises(EvidenceError):
            scan_osv(original, now=NOW, private_origin="https://API.OSV.DEV.:443", request=request)

    def test_osv_retry_and_detail_drift(self):
        original = inventory()
        record = advisory()
        fixture = osv_fixture([record])
        attempts = []

        def request(origin, path, payload, timeout):
            attempts.append(path)
            if len(attempts) == 1:
                raise URLError("offline")
            result = fixture(origin, path, payload, timeout)
            if path.startswith("/v1/vulns/"):
                return {**result, "modified": "2026-12-29T19:00:00Z"}
            return result

        with self.assertRaisesRegex(EvidenceError, "一致"):
            scan_osv(original, now=NOW, request=request)
        self.assertEqual(attempts, ["/v1/querybatch", "/v1/querybatch", "/v1/vulns/SYNTHETIC-1"])

    def test_fasty_diff_blocks_and_reviewed_baseline_is_preserved(self):
        original = inventory()
        clear = scan_osv(original, now=NOW, request=osv_fixture([]))
        with TemporaryDirectory() as temporary:
            baseline = Path(temporary) / "reviewed.json"
            baseline.write_bytes(b'{"approved":true}')
            expected = sha256(baseline.read_bytes()).hexdigest()

            def capture(command):
                self.assertEqual(command[1:4], ["audit", "example:app", "--baseline"])
                self.assertEqual(command[5:], ["--json"])
                self.assertEqual(Path(command[4]).read_bytes(), baseline.read_bytes())
                return 1, b'{"passed":false,"design_changes":[{"kind":"changed"}]}'

            with patch("unifasty.dependencies._capture", side_effect=capture):
                failed = audit_fasty_safety(Path(sys.executable), app="example:app", tool_version="0.5",
                                            baseline=baseline, baseline_digest=expected)
            self.assertEqual(failed.status, "design_changed")
            with self.assertRaises(EvidenceError):
                release_evidence(original, clear, fasty=failed, required_fasty_baseline=expected, now=NOW)
            with patch("unifasty.dependencies._capture", return_value=(0, b'{"passed":true,"design_changes":[]}')):
                passed = audit_fasty_safety(Path(sys.executable), app="example:app", tool_version="0.5",
                                            baseline=baseline, baseline_digest=expected)
            self.assertEqual(sha256(baseline.read_bytes()).hexdigest(), expected)
            inventory_bytes, audit_bytes = release_evidence(
                original, clear, fasty=passed, required_fasty_baseline=expected, now=NOW
            )
            evidence = json.loads(audit_bytes)
            self.assertEqual(evidence["inventory_digest"], sha256(inventory_bytes).hexdigest())
            self.assertEqual(evidence["fasty_safety_baseline_digest"], expected)
            self.assertEqual(evidence["status"], "approved")
            with self.assertRaises(EvidenceError):
                release_evidence(original, clear, required_fasty_baseline=expected, now=NOW)
            with self.assertRaises(EvidenceError):
                release_evidence(original, clear, now=NOW + timedelta(hours=24, seconds=1))
            replacement = deepcopy(inspection())
            replacement["installed"][0]["metadata"]["requires_dist"] = ["Child<3"]
            with self.assertRaises(EvidenceError):
                release_evidence(inventory(report=replacement), clear, now=NOW)

    def test_pip_inspects_two_isolated_offline_environments(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            wheelhouse = root / "wheelhouse"
            wheelhouse.mkdir()
            parent = build_wheel(wheelhouse, "p3synthetic_parent", "1.0", "p3synthetic-child<2")
            old_child = build_wheel(wheelhouse, "p3synthetic_child", "1.0")
            new_child = build_wheel(wheelhouse, "p3synthetic_child", "1.1")
            oldest = make_environment(root / "a", wheelhouse, (parent, old_child))
            before = tree_digest(root / "a")
            fresh = make_environment(root / "b", wheelhouse, (parent, new_child))
            self.assertEqual(before, tree_digest(root / "a"))
            self.assertNotEqual(oldest.digest, fresh.digest)
            difference = [(a.name, a.version, b.version) for a, b in zip(oldest.packages, fresh.packages) if a != b]
            self.assertEqual(difference, [("p3synthetic-child", "1.0", "1.1")])


def build_wheel(directory, name, version, requirement=None):
    stem = f"{name}-{version}"
    wheel = directory / f"{stem}-py3-none-any.whl"
    info = f"{stem}.dist-info"
    with ZipFile(wheel, "w") as package:
        metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        if requirement:
            metadata += f"Requires-Dist: {requirement}\n"
        package.writestr(f"{info}/METADATA", metadata)
        package.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        package.writestr(f"{info}/RECORD", f"{info}/METADATA,,\n{info}/WHEEL,,\n{info}/RECORD,,\n")
    return LockEntry(name.replace("_", "-"), version, "approved", sha256(wheel.read_bytes()).hexdigest(),
                     "direct" if requirement else "transitive")


def make_environment(path, wheelhouse, lock):
    venv.EnvBuilder(with_pip=False).create(path)
    python = path / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    requirements = path.parent / f"{path.name}.lock"
    requirements.write_text("".join(f"{item.name}=={item.version} --hash=sha256:{item.wheel_digest}\n"
                                    for item in lock), encoding="utf-8")
    command = [sys.executable, "-I", "-m", "pip", "--python", str(python)]
    subprocess.run([*command, "install", "--no-index", "--find-links", str(wheelhouse),
                    "--only-binary=:all:", "--require-hashes", "-r", str(requirements)],
                   check=True, stdout=subprocess.DEVNULL, timeout=45)
    subprocess.run([*command, "check"], check=True, stdout=subprocess.DEVNULL, timeout=20)
    return inspect_environment(python, lock, {item.name: item.wheel_digest for item in lock},
                               ci_python=Path(sys.executable))


def tree_digest(path):
    return tuple((file.relative_to(path), sha256(file.read_bytes()).hexdigest())
                 for file in sorted(path.rglob("*")) if file.is_file())


if __name__ == "__main__":
    unittest.main()
