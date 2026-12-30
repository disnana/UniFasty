import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from unifasty.signed import verify


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL が必要です")
class SignedConfigTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.data = b'{"schema_version":1}\n'
        (self.work / "config").write_bytes(self.data)
        self.key = self.work / "public.der"
        self.sig = self.work / "config.sig"
        self.generate_key("private.pem", self.key.name)
        self.openssl(
            "pkeyutl", "-sign", "-rawin", "-inkey", "private.pem",
            "-in", "config", "-out", self.sig.name,
        )

    def openssl(self, *args):
        subprocess.run(
            ["openssl", *args],
            cwd=self.work,
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )

    def generate_key(self, private_name, public_name):
        self.openssl("genpkey", "-algorithm", "ED25519", "-out", private_name)
        self.openssl("pkey", "-in", private_name, "-pubout", "-outform", "DER", "-out", public_name)

    def test_verifies_exact_bytes(self):
        verify(self.data, self.key, self.sig)
        with self.assertRaisesRegex(ValueError, "署名"):
            verify(self.data.rstrip(), self.key, self.sig)
        self.generate_key("other.pem", "other.der")
        with self.assertRaisesRegex(ValueError, "署名"):
            verify(self.data, self.work / "other.der", self.sig)

    def test_rejects_malformed_and_missing_artifacts(self):
        key = self.key.read_bytes()
        for invalid in (key[12:], key + b"\x00", key[:8] + b"\x6e" + key[9:]):
            with self.subTest(key_length=len(invalid)), self.assertRaisesRegex(ValueError, "公開鍵"):
                self.key.write_bytes(invalid)
                verify(self.data, self.key, self.sig)
        self.key.write_bytes(key)
        sig = self.sig.read_bytes()
        for invalid in (sig[1:], sig + b"\x00", bytes([sig[0] ^ 1]) + sig[1:]):
            with self.subTest(sig_length=len(invalid)), self.assertRaisesRegex(ValueError, "署名"):
                self.sig.write_bytes(invalid)
                verify(self.data, self.key, self.sig)
        self.sig.unlink()
        with self.assertRaisesRegex(ValueError, "署名"):
            verify(self.data, self.key, self.sig)

    def test_fails_closed_if_openssl_cannot_finish(self):
        for error in (FileNotFoundError(), subprocess.TimeoutExpired("openssl", 5)):
            with self.subTest(error=type(error)), self.assertRaisesRegex(ValueError, "検証できません"):
                with patch("unifasty.signed.subprocess.run", side_effect=error):
                    verify(self.data, self.key, self.sig)
