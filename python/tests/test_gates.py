import unittest
from unittest.mock import patch

from unifasty.gates import Stage, Window


BASELINE = Window(200, 0.09, 10)


def record(stage, minute, count=200, failures=0, latency_ms=10, slowest=0):
    now = stage.started + minute * 60 + 1
    for index in range(count):
        stage.record(now, 16 if index >= count - slowest else latency_ms, index < failures)


class GateTest(unittest.TestCase):
    def test_each_canary_weight_requires_five_minutes(self):
        for percent in (5, 25, 100):
            with self.subTest(percent=percent):
                stage = Stage(percent, 4000, BASELINE)
                for minute in range(5):
                    record(stage, minute)
                self.assertEqual(stage.decide(4299.99), "wait")
                self.assertEqual(stage.decide(4300), "advance")

    def test_exact_thresholds_are_healthy(self):
        stage = Stage(5, 0, BASELINE)
        for minute in range(5):
            record(stage, minute, failures=20, latency_ms=15, slowest=10)
        self.assertEqual(stage.decide(300), "advance")

    def test_backout_requires_two_consecutive_degraded_windows(self):
        for sample in ({"failures": 21}, {"slowest": 11}):
            with self.subTest(sample=sample):
                stage = Stage(25, 0, BASELINE)
                record(stage, 0, **sample)
                record(stage, 1)
                self.assertEqual(stage.decide(120), "wait")
                record(stage, 2, **sample)
                self.assertEqual(stage.decide(180), "wait")
                record(stage, 3, **sample)
                self.assertEqual(stage.decide(240), "rollback")
                self.assertEqual(stage.decide(240, eligible=False), "blocked")

    def test_a_degraded_window_holds_promotion(self):
        stage = Stage(5, 0, BASELINE)
        for minute in range(4):
            record(stage, minute)
        record(stage, 4, failures=21)
        self.assertEqual(stage.decide(300), "wait")
        record(stage, 5)
        record(stage, 6)
        self.assertEqual(stage.decide(420), "advance")

    def test_two_healthy_windows_cannot_replace_the_total(self):
        stage = Stage(5, 0, BASELINE)
        for minute in range(3):
            record(stage, minute, 199)
        record(stage, 3)
        record(stage, 4)
        self.assertEqual(stage.decide(300), "wait")
        record(stage, 5)
        self.assertEqual(stage.decide(360), "advance")

    def test_low_flow_and_an_ineligible_rollback(self):
        stage = Stage(5, 0, BASELINE)
        record(stage, 0, 1000)
        record(stage, 27)
        record(stage, 28, 199)
        record(stage, 29)
        self.assertEqual(stage.decide(1799), "wait")
        self.assertEqual(stage.decide(1800), "rollback")
        self.assertEqual(stage.decide(1800, eligible=False), "blocked")

    def test_missing_window_and_short_baseline(self):
        for baseline in (BASELINE, Window(199, 0, 10)):
            with self.subTest(baseline=baseline):
                stage = Stage(5, 0, baseline)
                record(stage, 2, 800)
                record(stage, 4)
                self.assertEqual(stage.decide(300), "wait")
                record(stage, 5)
                expected = "advance" if baseline == BASELINE else "wait"
                self.assertEqual(stage.decide(360), expected)

    def test_observation_keeps_a_separate_fifteen_minute_window(self):
        stage = Stage(100, 0, BASELINE, observing=True)
        for minute in (*range(5), 13, 14):
            record(stage, minute)
        self.assertEqual(stage.decide(899), "wait")
        self.assertEqual(stage.decide(900), "advance")

    def test_readiness_failure_ignores_the_sample_minimum(self):
        stage = Stage(100, 0, BASELINE, observing=True)
        self.assertEqual(stage.decide(0, ready=False), "rollback")
        self.assertEqual(stage.decide(0, ready=False, eligible=False), "blocked")

    def test_clock_regression_freezes_promotion(self):
        stage = Stage(25, 0, BASELINE)
        for minute in range(5):
            record(stage, minute)
        self.assertEqual(stage.decide(120), "wait")
        self.assertEqual(stage.decide(300), "wait")
        self.assertEqual(stage.decide(300, ready=False), "rollback")

    def test_overflow_discards_the_window_instead_of_biasing_the_metrics(self):
        with patch("unifasty.gates._MAX_WINDOW_REQUESTS", 210):
            stage = Stage(5, 0, BASELINE)
            for minute in range(4):
                record(stage, minute)
            record(stage, 4, 211)
            self.assertEqual(stage.decide(300), "wait")
            record(stage, 5)
            record(stage, 6)
            self.assertEqual(stage.decide(420), "advance")
