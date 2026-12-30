"""信頼できる同一ホストの測定プロセスから、パイプで NDJSON を受け取る。

最初の行は変更前の通常 HTTP の基準値。例は次の通り。
    {"count":250,"error_ppm":1000,"p95_us":12000}
各サンプルは候補の完了要求 1 件。例は次の通り。
    {"generation":"b","revision":1,"completed_ns":12345678,"latency_us":9000,"failed":false}
時刻は同じホストの単調時計のナノ秒値。failed は 5xx、転送失敗、
タイムアウトを合算する。通常 HTTP の集計元、測定範囲、レコードの真正性と
一意性は測定側が管理する。配信中は測定プロセスのパイプを開いた状態にする。
段階開始前、異なる世代・版、受信時に 2 秒を超えた測定は使わない。
窓は制御側の受信時刻で集計する。
EOF や入力異常で処理を停止した場合は、最後に適用した経路を保持する。
"""

import os
import select
import stat
import sys
import time

from .contracts import decode
from .gates import Window


_POLL_MS = 1000
_BASELINE_SECONDS = 30
_MAX_LINE_BYTES = 1024
_READ_BYTES = 65536
_MAX_SAMPLE_AGE_NS = 2_000_000_000
_MAX_INTEGER = (1 << 53) - 1


class _Pipe:
    def __init__(self, fd: int) -> None:
        if not hasattr(select, "poll") or not stat.S_ISFIFO(os.fstat(fd).st_mode):
            raise ValueError("deploy measurements require a Linux stdin pipe")
        self._fd = fd
        self._poller = select.poll()
        self._poller.register(fd, select.POLLIN)
        self._close_events = select.POLLHUP | select.POLLERR | select.POLLNVAL

    def _events(self, timeout_ms: int) -> int:
        events = self._poller.poll(timeout_ms)
        return events[0][1] if events else 0

    def closed(self) -> bool:
        return bool(self._events(0) & self._close_events)

    def read(self, timeout_ms: int) -> bytes | None:
        events = self._events(timeout_ms)
        if events & self._close_events:
            return b""
        if events & select.POLLIN:
            return os.read(self._fd, _READ_BYTES)
        return None


class _Lines:
    def __init__(self) -> None:
        self._tail = b""

    def feed(self, chunk: bytes) -> list[bytes]:
        *lines, self._tail = (self._tail + chunk).split(b"\n")
        if len(self._tail) > _MAX_LINE_BYTES or any(len(line) > _MAX_LINE_BYTES for line in lines):
            raise ValueError("measurement line exceeds its size limit")
        return lines


def _object(line: bytes, keys: set[str]) -> dict:
    try:
        value = decode(line)
    except ValueError:
        raise ValueError("invalid measurement JSON") from None
    if type(value) is not dict or value.keys() != keys:
        raise ValueError("invalid measurement fields")
    return value


def _integer(value, minimum=0, maximum=_MAX_INTEGER) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("invalid measurement integer")
    return value


def _baseline(line: bytes) -> Window:
    value = _object(line, {"count", "error_ppm", "p95_us"})
    return Window(
        _integer(value["count"], 200),
        _integer(value["error_ppm"], maximum=1_000_000) / 1_000_000,
        _integer(value["p95_us"]) / 1000,
    )


def _record(promotion, line: bytes) -> None:
    value = _object(line, {"generation", "revision", "completed_ns", "latency_us", "failed"})
    generation = value["generation"]
    revision = _integer(value["revision"])
    completed_ns = _integer(value["completed_ns"], maximum=(1 << 63) - 1)
    latency_us = _integer(value["latency_us"])
    failed = value["failed"]
    if generation not in ("a", "b") or type(failed) is not bool:
        raise ValueError("invalid measurement generation or failure flag")
    age_ns = time.monotonic_ns() - completed_ns
    if (
        generation == promotion.candidate
        and revision == promotion.revision
        and 0 <= age_ns <= _MAX_SAMPLE_AGE_NS
        and completed_ns >= round(promotion.stage.started * 1_000_000_000)
    ):
        promotion.record(latency_us / 1000, failed)


def _run_deploy(control, public_key, candidate, expected, pipe):
    from .rollout import Promotion

    lines = _Lines()
    promotion = None
    started = time.monotonic()
    while True:
        chunk = pipe.read(_POLL_MS)
        if chunk == b"" or pipe.closed():
            return {"outcome": "input_closed"}
        if promotion is None and time.monotonic() - started >= _BASELINE_SECONDS:
            return {"outcome": "baseline_timeout"}
        for line in lines.feed(chunk or b""):
            if promotion is None:
                promotion = Promotion(control, public_key, candidate, _baseline(line))
                promotion.begin(expected=expected)
            else:
                _record(promotion, line)
        if promotion is not None and promotion.due():
            if pipe.closed():
                return {"outcome": "input_closed"}
            phase = promotion.phase
            promotion.tick()
            if promotion.outcome != "running":
                return {"outcome": promotion.outcome, "phase": phase,
                        "gate": None if promotion.outcome == "blocked" else promotion.stage.diagnostics()}


def run_deploy(control, public_key, candidate, expected):
    """Execute the operator-driven measured deployment and return its outcome."""
    return _run_deploy(control, public_key, candidate, expected, _Pipe(sys.stdin.fileno()))
