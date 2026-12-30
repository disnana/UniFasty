"""コンパイル済み設定のバイト列を承認鍵で検証する。"""

import stat
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

# RFC 8410 §4 の固定長 DER ヘッダー。末尾 32 バイトが公開鍵。
_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_SPKI_SIZE = 44
_SIGNATURE_SIZE = 64
_TIMEOUT_SECONDS = 5


def _read_exact(path: Path, size: int, error: str) -> bytes:
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size != size:
            raise ValueError(error)
        with path.open("rb") as source:
            data = source.read(size + 1)
    except OSError:
        raise ValueError(error) from None
    if len(data) != size:
        raise ValueError(error)
    return data


def verify(data: bytes, key: Path, sig: Path) -> None:
    """Ed25519 DER 公開鍵と 64 バイトの分離署名を検証する。"""
    key_error = "設定の署名検証用公開鍵が不正です"
    public_key = _read_exact(key, _SPKI_SIZE, key_error)
    if not public_key.startswith(_SPKI_PREFIX):
        raise ValueError(key_error)
    signature = _read_exact(sig, _SIGNATURE_SIZE, "設定の署名が不正です")
    try:
        # OpenSSL 3.0 の Ed25519 one-shot API は入力長を得るため通常ファイルを使う。
        # 検証済みの形式と読み込んだバイト列を、そのまま子プロセスへ渡す。
        with TemporaryDirectory(prefix="unifasty-verify-") as directory:
            work = Path(directory)
            (work / "config").write_bytes(data)
            (work / "public.der").write_bytes(public_key)
            (work / "config.sig").write_bytes(signature)
            result = subprocess.run(
                [
                    "openssl", "pkeyutl", "-verify", "-rawin",
                    "-keyform", "DER", "-pubin", "-inkey", "public.der",
                    "-sigfile", "config.sig", "-in", "config",
                ],
                cwd=work,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=_TIMEOUT_SECONDS,
                check=False,
            )
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("設定の署名を検証できません") from None
    if result.returncode != 0:
        raise ValueError("設定の署名が不正です")
