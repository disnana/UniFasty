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
        if self.invalid or not count:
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
        self._last_decision: Literal["wait", "advance", "rollback", "blocked"] | None = None
        self._decision_reason: str | None = None
        self._decision_windows: tuple[tuple[int, _Samples | None], ...] = ()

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
        minute = int(elapsed // _WINDOW_SECONDS) if elapsed is not None else 0
        self._decision_windows = tuple(
            (index, self._windows.get(index)) for index in range(max(0, minute - 2), minute)
        )
        if not ready:
            return self._decision(fallback, "readiness_failed")
        if elapsed is None:
            return self._decision("wait", "clock_invalid")
        if elapsed > _DEADLINE_SECONDS:
            return self._decision(fallback, "deadline_reached")

        previous = self._degraded(minute - 2)
        recent = self._degraded(minute - 1)
        if previous is True and recent is True:
            return self._decision(fallback, "consecutive_degradation")
        minimum = _OBSERVATION_SECONDS if self.observing else _CANARY_SECONDS
        if (
            elapsed >= minimum
            and self._count >= _STAGE_MIN_REQUESTS
            and previous is False
            and recent is False
        ):
            return self._decision("advance", "passed")
        if elapsed == _DEADLINE_SECONDS:
            return self._decision(fallback, "deadline_reached")
        if previous is None or recent is None or self._count < _STAGE_MIN_REQUESTS:
            return self._decision("wait", "insufficient_samples")
        if previous or recent:
            return self._decision("wait", "degraded_window")
        return self._decision("wait", "minimum_duration")

    def diagnostics(self) -> dict[str, object]:
        """Return the last decision and aggregate measurements for its closed windows."""
        windows = []
        for minute, samples in self._decision_windows:
            summary = samples.summary if samples is not None else None
            count = summary.count if summary is not None else None
            if samples is None:
                count = 0
            windows.append(
                {
                    "minute": minute,
                    "count": count,
                    "p95_ms": summary.p95_ms if summary is not None else None,
                    "error_rate": summary.error_rate if summary is not None else None,
                }
            )
        return {"decision": self._last_decision, "reason": self._decision_reason, "windows": windows}

    def _decision(
        self, decision: Literal["wait", "advance", "rollback", "blocked"], reason: str
    ) -> Literal["wait", "advance", "rollback", "blocked"]:
        self._last_decision = decision
        self._decision_reason = reason
        return decision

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
        if window is None or window.count < _WINDOW_MIN_REQUESTS:
            return None
        return (
            Fraction(str(window.error_rate)) > Fraction(str(self.baseline.error_rate)) + Fraction(1, 100)
            or Fraction(str(window.p95_ms)) > Fraction(str(self.baseline.p95_ms)) * Fraction(3, 2)
        )
