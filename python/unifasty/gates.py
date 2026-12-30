"""Deterministic canary and observation gates for the local control plane."""

from dataclasses import dataclass, field
from fractions import Fraction
from functools import cached_property
from math import isfinite
from typing import Literal


_WINDOW_SECONDS = 60
_WINDOW_MIN_REQUESTS = 200
_STAGE_MIN_REQUESTS = 1000
_CANARY_SECONDS = 300
_OBSERVATION_SECONDS = 900
_DEADLINE_SECONDS = 1800
_MAX_WINDOW_REQUESTS = 600_000


@dataclass(frozen=True)
class Window:
    count: int
    error_rate: float
    p95_ms: float

    def __post_init__(self) -> None:
        if (
            type(self.count) is not int
            or self.count < 0
            or not 0 <= self.error_rate <= 1
            or not isfinite(self.p95_ms)
            or self.p95_ms < 0
        ):
            raise ValueError("invalid baseline window")


@dataclass
class _Samples:
    latencies: list[float] = field(default_factory=list)
    failures: int = 0
    invalid: bool = False

    def record(self, latency_ms: float, failed: bool) -> None:
        if self.invalid:
            return
        if (
            len(self.latencies) >= _MAX_WINDOW_REQUESTS
            or not isfinite(latency_ms)
            or latency_ms < 0
            or type(failed) is not bool
        ):
            self.invalid = True
            self.latencies.clear()
            return
        self.latencies.append(latency_ms)
        self.failures += failed

    @cached_property
    def summary(self) -> Window | None:
        count = len(self.latencies)
        if self.invalid or count < _WINDOW_MIN_REQUESTS:
            return None
        # 最近傍順位法で 95 パーセンタイルを取る。
        rank = (95 * count + 99) // 100
        return Window(count, self.failures / count, sorted(self.latencies)[rank - 1])


class Stage:
    def __init__(
        self, percent: int, started: float, baseline: Window, observing: bool = False
    ) -> None:
        if type(percent) is not int or percent not in (5, 25, 100):
            raise ValueError("invalid canary weight")
        if observing and percent != 100:
            raise ValueError("observation requires 100% weight")
        if not isfinite(started):
            raise ValueError("invalid start time")
        self.percent = percent
        self.started = started
        self.baseline = baseline
        self.observing = observing
        self._last_time = started
        self._clock_invalid = False
        self._windows: dict[int, _Samples] = {}
        self._count = 0

    def record(self, now: float, latency_ms: float, failed: bool) -> None:
        """Record a completed ordinary request in monotonic time order."""
        elapsed = self._elapsed(now)
        if elapsed is None or elapsed >= _DEADLINE_SECONDS:
            return
        minute = int(elapsed // _WINDOW_SECONDS)
        samples = self._windows.get(minute)
        if samples is None:
            self._windows = {
                index: window for index, window in self._windows.items() if index >= minute - 2
            }
            samples = self._windows[minute] = _Samples()
        samples.record(latency_ms, failed)
        if not samples.invalid:
            self._count = min(self._count + 1, _STAGE_MIN_REQUESTS)

    def decide(
        self, now: float, ready: bool = True, eligible: bool = True
    ) -> Literal["wait", "advance", "rollback", "blocked"]:
        """Evaluate the stage; ready includes mandatory checks, eligible is for the fallback."""
        elapsed = self._elapsed(now)
        fallback = "rollback" if eligible else "blocked"
        if not ready:
            return fallback
        if elapsed is None:
            return "wait"
        if elapsed > _DEADLINE_SECONDS:
            return fallback

        minute = int(elapsed // _WINDOW_SECONDS)
        previous = self._degraded(minute - 2)
        recent = self._degraded(minute - 1)
        if previous is True and recent is True:
            return fallback
        minimum = _OBSERVATION_SECONDS if self.observing else _CANARY_SECONDS
        if (
            elapsed >= minimum
            and self._count >= _STAGE_MIN_REQUESTS
            and previous is False
            and recent is False
        ):
            return "advance"
        return fallback if elapsed == _DEADLINE_SECONDS else "wait"

    def _elapsed(self, now: float) -> float | None:
        elapsed = now - self.started
        if not isfinite(elapsed) or now < self._last_time:
            self._clock_invalid = True
        if self._clock_invalid:
            return None
        self._last_time = now
        return elapsed

    def _degraded(self, minute: int) -> bool | None:
        samples = self._windows.get(minute)
        if samples is None or self.baseline.count < _WINDOW_MIN_REQUESTS:
            return None
        window = samples.summary
        if window is None:
            return None
        return (
            Fraction(str(window.error_rate)) > Fraction(str(self.baseline.error_rate)) + Fraction(1, 100)
            or Fraction(str(window.p95_ms)) > Fraction(str(self.baseline.p95_ms)) * Fraction(3, 2)
        )
