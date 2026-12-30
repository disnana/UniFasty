from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
from tempfile import TemporaryDirectory
import unittest

from unifasty.config import Runtime, SQLite, compile_config
from unifasty.contracts import decode
from unifasty.release import ReleaseError, tree_digest, validate_pair, verify_release

_NOW = datetime(2026, 12, 30, 8, tzinfo=timezone.utc)
_CASES = Path(__file__).resolve().parents[2] / "contracts" / "cases.json"


def _release():
    return next(case["value"] for case in decode(_CASES.read_bytes()) if case["name"] == "release-v1")


class ReleasePairTest(unittest.TestCase):
    def test_requires_live_revision_in_both_read_and_write_ranges(self):
        old = _release()
        new = deepcopy(old)
        new["release_id"] = "release-b"
        revisions = {"orders": 2, "cache": 2, "events": 2}
        validate_pair(old, new, set(), database_revisions=revisions)
        for name in revisions:
            with self.subTest(database=name), self.assertRaisesRegex(ReleaseError, "revision"):
                validate_pair(old, new, set(), database_revisions=revisions | {name: 4})
        with self.assertRaisesRegex(ReleaseError, "revision"):
            validate_pair(old, new, set())
        new["database_compatibility"][0]["write"]["min_revision"] = 3
        with self.assertRaisesRegex(ReleaseError, "revision"):
            validate_pair(old, new, set(), database_revisions=revisions)

    def test_rejects_revoked_generation_and_missing_capability(self):
        old = _release()
        new = deepcopy(old)
        new["release_id"] = "release-b"
        for release in (old, new):
            with self.assertRaisesRegex(ReleaseError, "失効"):
                validate_pair(old, new, {release["release_id"]})
        new["required_edge_capabilities"].append("ja4")
        with self.assertRaisesRegex(ReleaseError, "必須機能"):
            validate_pair(old, new, set())

    def test_rejects_reuse_of_release_id_for_different_artifacts(self):
        old = _release()
        new = deepcopy(old)
        new["artifacts"]["app_digest"] = "0" * 64
        with self.assertRaisesRegex(ReleaseError, "同じリリース ID"):
            validate_pair(old, new, set())


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL が必要です")
class SignedReleaseTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name) / "release"
        self.directory.mkdir()
        self.key = Path(work.name) / "public.der"
        self.private = Path(work.name) / "private.pem"
        self.openssl("genpkey", "-algorithm", "ED25519", "-out", str(self.private))
        self.openssl("pkey", "-in", str(self.private), "-pubout", "-outform", "DER", "-out", str(self.key))

        app = self.directory / "app"
        app.mkdir()
        (app / "demo.py").write_text("raise RuntimeError('do not import')\n", encoding="utf-8")
        (self.directory / "requirements.lock").write_bytes(b"# synthetic lock\n")
        inventory = self.write_json("inventory.json", {"packages": []})
        self.write_json("config.json", compile_config(Runtime(app="demo:app"), managed=True))
        self.audit = {
            "schema_version": 1,
            "status": "approved",
            "evaluated_at": (_NOW - timedelta(hours=1)).isoformat(),
            "expires_at": (_NOW + timedelta(hours=1)).isoformat(),
            "inventory_digest": sha256(inventory).hexdigest(),
        }
        self.write_json("audit.json", self.audit)
        self.release = _release()
        self.release["required_edge_capabilities"] = ["http1"]
        self.release["required_control_capabilities"] = []
        self.release["database_compatibility"] = []
        self.release["python_version"] = ".".join(map(str, sys.version_info[:3]))
        free_threaded = "t" if sysconfig.get_config_var("Py_GIL_DISABLED") else ""
        debug = "d" if hasattr(sys, "gettotalrefcount") else ""
        self.release["python_abi"] = f"cp{sys.version_info.major}{sys.version_info.minor}{free_threaded}{debug}"
        self.sign()

    def openssl(self, *arguments):
        subprocess.run(
            ["openssl", *arguments], cwd=self.directory, check=True, timeout=5,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    def write_json(self, name, value):
        data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        (self.directory / name).write_bytes(data)
        return data

    def sign(self):
        digests = {"app_digest": tree_digest(self.directory / "app")}
        for kind, name in (
            ("lock", "requirements.lock"), ("inventory", "inventory.json"),
            ("config", "config.json"), ("audit", "audit.json"),
        ):
            digests[f"{kind}_digest"] = sha256((self.directory / name).read_bytes()).hexdigest()
        self.release["artifacts"] = digests
        self.write_json("release.json", self.release)
        self.openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(self.private),
                     "-in", "release.json", "-out", "release.sig")

    def test_verifies_immutable_artifacts_without_importing_application(self):
        before = {path: path.read_bytes() for path in self.directory.rglob("*") if path.is_file()}
        self.assertEqual(verify_release(self.directory, self.key, now=_NOW), self.release)
        after = {path: path.read_bytes() for path in self.directory.rglob("*") if path.is_file()}
        self.assertEqual(before, after)

    def test_rejects_each_artifact_mutation(self):
        for name in ("requirements.lock", "config.json", "inventory.json", "audit.json", "app/demo.py"):
            path = self.directory / name
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            with self.subTest(artifact=name), self.assertRaisesRegex(ReleaseError, "digest"):
                verify_release(self.directory, self.key, now=_NOW)
            path.write_bytes(original)
        path = self.directory / "release.json"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ReleaseError, "署名"):
            verify_release(self.directory, self.key, now=_NOW)

    def test_requires_fresh_approval_for_this_inventory(self):
        with self.assertRaisesRegex(ReleaseError, "有効期間"):
            verify_release(self.directory, self.key, now=_NOW + timedelta(hours=1))
        with self.assertRaisesRegex(ReleaseError, "有効期間"):
            verify_release(self.directory, self.key, now=_NOW - timedelta(hours=2))
        self.audit["expires_at"] = (_NOW + timedelta(days=2)).isoformat()
        self.write_json("audit.json", self.audit)
        self.sign()
        with self.assertRaisesRegex(ReleaseError, "有効期間"):
            verify_release(self.directory, self.key, now=_NOW)
        self.audit["inventory_digest"] = "a" * 64
        self.write_json("audit.json", self.audit)
        self.sign()
        with self.assertRaisesRegex(ReleaseError, "監査証跡"):
            verify_release(self.directory, self.key, now=_NOW)

    def test_rejects_mismatched_abi_and_undeclared_database(self):
        abi = self.release["python_abi"]
        self.release["python_abi"] = "cp39"
        self.sign()
        with self.assertRaisesRegex(ReleaseError, "ABI"):
            verify_release(self.directory, self.key, now=_NOW)
        self.release["python_abi"] = abi
        config = compile_config(Runtime(app="demo:app", databases=(SQLite("cache", "/srv/db/cache"),)),
                                managed=True)
        self.write_json("config.json", config)
        self.sign()
        with self.assertRaisesRegex(ReleaseError, "DB 設定と互換宣言"):
            verify_release(self.directory, self.key, now=_NOW)


class AppTreeTest(unittest.TestCase):
    def test_binds_names_contents_and_empty_directories(self):
        with TemporaryDirectory() as work:
            tree = Path(work)
            (tree / "before").write_bytes(b"abc")
            original = tree_digest(tree)
            (tree / "before").rename(tree / "after")
            renamed = tree_digest(tree)
            self.assertNotEqual(original, renamed)
            (tree / "subdir").mkdir()
            self.assertNotEqual(renamed, tree_digest(tree))

    def test_rejects_linked_artifact(self):
        with TemporaryDirectory() as work:
            tree = Path(work)
            target = tree / "data"
            target.write_bytes(b"example")
            try:
                (tree / "link").symlink_to(target)
            except (NotImplementedError, OSError):
                self.skipTest("シンボリックリンクを作成できません")
            with self.assertRaises(ReleaseError):
                tree_digest(tree)

    def test_rejects_hard_linked_artifact(self):
        with TemporaryDirectory() as work:
            tree = Path(work)
            target = tree / "data"
            target.write_bytes(b"example")
            try:
                os.link(target, tree / "link")
            except (NotImplementedError, PermissionError):
                self.skipTest("ハードリンクを作成できません")
            with self.assertRaises(ReleaseError):
                tree_digest(tree)
