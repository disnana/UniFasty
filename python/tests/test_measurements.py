import json
import os
import select
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from unifasty import measurements
from unifasty.gates import Window


BASELINE = b'{"count":200,"error_ppm":10000,"p95_us":4500}\n'


def sample(**overrides):
    value = dict(generation="b", revision=12, completed_ns=9_000_000_000,
                 latency_us=2500, failed=True)
    return json.dumps(value | overrides).encode() + b"\n"


class MeasurementTest(unittest.TestCase):
    def setUp(self):
        self.promotion = Mock(candidate="b", revision=12, outcome="running",
                              stage=SimpleNamespace(started=8.5))
        self.promotion.due.return_value = False
        factory = patch("unifasty.rollout.Promotion", return_value=self.promotion)
        self.factory = self.enterContext(factory)
        self.enterContext(patch("unifasty.measurements.time.monotonic_ns", return_value=10**10))

    def run_deploy(self, pipe):
        return measurements._run_deploy("control", "key", "b", 11, pipe)

    def test_receives_fragmented_records_and_checks_every_sample(self):
        stream = Mock()
        stream.closed.return_value = False
        stream.read.side_effect = [
            BASELINE[:15],
            BASELINE[15:] + sample(generation="a") + sample(revision=11) + sample()[:11],
            sample()[11:] + sample(completed_ns=8_400_000_000),
            sample(completed_ns=7_000_000_000) + sample(completed_ns=11_000_000_000),
            b"",
        ]
        self.assertEqual(self.run_deploy(stream), {"outcome": "input_closed"})
        self.factory.assert_called_once_with("control", "key", "b", Window(200, 0.01, 4.5))
        self.promotion.begin.assert_called_once_with(expected=11)
        self.promotion.record.assert_called_once_with(2.5, True)

    def test_idle_stream_still_ticks_and_reports_terminal_outcome(self):
        stream = Mock()
        stream.closed.return_value = False
        stream.read.side_effect = [BASELINE, None]
        self.promotion.due.side_effect = [False, True]

        def rollback():
            self.promotion.outcome = "rolled_back"

        self.promotion.tick.side_effect = rollback
        self.promotion.phase = 1
        self.promotion.stage.diagnostics = Mock(return_value={"reason": "readiness_failed"})
        self.assertEqual(self.run_deploy(stream), {
            "outcome": "rolled_back", "phase": 1, "gate": {"reason": "readiness_failed"},
        })
        self.promotion.tick.assert_called_once_with()

    def test_eof_stops_a_due_decision(self):
        stream = Mock()
        stream.closed.side_effect = [False, False, True]
        stream.read.side_effect = [BASELINE, None]
        self.promotion.due.side_effect = [False, True]
        self.assertEqual(self.run_deploy(stream), {"outcome": "input_closed"})
        self.promotion.tick.assert_not_called()

    def test_baseline_wait_is_bounded(self):
        stream = Mock()
        stream.closed.return_value = False
        stream.read.return_value = None
        with patch("unifasty.measurements.time.monotonic", side_effect=[0, 31]):
            self.assertEqual(self.run_deploy(stream), {"outcome": "baseline_timeout"})
        self.factory.assert_not_called()

    def test_invalid_baseline_cannot_start_a_rollout(self):
        for line in (
            b'{"count":199,"error_ppm":10000,"p95_us":4500}\n',
            b'{"count":200,"count":201,"error_ppm":10000,"p95_us":4500}\n',
            b'{"count":200,"error_ppm":NaN,"p95_us":4500}\n',
            b'{"count":200,"error_ppm":10000,"p95_us":4500,"extra":1}\n',
            b"x" * 1025,
        ):
            with self.subTest(line=line[:32]), self.assertRaises(ValueError):
                stream = Mock()
                stream.closed.return_value = False
                stream.read.return_value = line
                self.run_deploy(stream)
        self.factory.assert_not_called()

    def test_invalid_sample_stops_before_tick(self):
        stream = Mock()
        stream.closed.return_value = False
        stream.read.return_value = BASELINE + sample(failed=1)
        with self.assertRaises(ValueError):
            self.run_deploy(stream)
        self.promotion.record.assert_not_called()
        self.promotion.tick.assert_not_called()

    @unittest.skipUnless(hasattr(select, "poll"), "poll を使う Linux のパイプが必要")
    def test_closed_pipe_reports_eof_even_with_buffered_records(self):
        read_fd, write_fd = os.pipe()
        try:
            pipe = measurements._Pipe(read_fd)
            os.write(write_fd, BASELINE)
            os.close(write_fd)
            write_fd = None
            self.assertEqual(pipe.read(0), b"")
            self.assertTrue(pipe.closed())
        finally:
            if write_fd is not None:
                os.close(write_fd)
            os.close(read_fd)
