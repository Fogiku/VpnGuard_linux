"""Exercise the proposed RSS criterion with a deterministic clock."""

from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch

import build_runtime as runtime
import runtime_soak as soak


class Clock:
    def __init__(self):
        self.now = 0

    def wait(self, seconds):
        self.now += seconds

    def time(self):
        return self.now


class RuntimeSoak(unittest.TestCase):
    def test_rollup_requires_rss_in_kib(self):
        self.assertEqual(soak.rss_kib("Pss: 5 kB\nRss:  12 kB\n"), 12)
        for text in ("", "VmRSS: 88 kB", "Rss: 0 kB", "Rss: 6 MB", "Rss: -8 kB"):
            with self.subTest(text=text), self.assertRaises(RuntimeError):
                soak.rss_kib(text)

    def test_snapshot_rejects_socket_and_excludes_descriptor_names(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(soak, "Path", return_value=Path(tmp)):
            root = Path(tmp) / "42"
            (root / "fd").mkdir(parents=True)
            (root / "smaps_rollup").write_text("Rss: 123 kB\n")
            (root / "fd" / "0").symlink_to("local-path")
            self.assertEqual(soak.snapshot(42, lambda pid: 7), {"rss_kib": 123, "threads": 7, "fds": 1})
            (root / "fd" / "1").symlink_to("socket:[123]")
            with self.assertRaisesRegex(RuntimeError, "socket"):
                soak.snapshot(42, lambda pid: 7)

    def test_short_run_has_no_day_verdict_and_records_last_partial_interval(self):
        clock = Clock()
        readings = iter([100, 160, 120, 115])
        result = soak.measure(11, 3, 5, clock.wait, lambda: {"rss_kib": next(readings)}, clock.time)
        self.assertEqual(clock.now, 14)
        self.assertEqual([s["elapsed_ms"] for s in result["samples"]], [0, 5000, 10000, 11000])
        self.assertEqual(result["rss_peak_kib"], 160)
        self.assertEqual(result["rss_growth_percent"], 15)
        self.assertIsNone(result["rss_24h_within_10_percent"])

    def test_full_day_limit_compares_unrounded_values(self):
        for final, within in [(990000, True), (1100000, True), (1100001, False)]:
            clock = Clock()

            def sample():
                return {"rss_kib": final if clock.now >= 60 + soak.DAY else 1000000}

            result = soak.measure(soak.DAY, 60, 60, clock.wait, sample, clock.time)
            self.assertEqual(len(result["samples"]), 1441)
            self.assertIs(result["rss_24h_within_10_percent"], within)

    def test_skipped_interval_invalidates_result(self):
        clock = Clock()
        with self.assertRaisesRegex(RuntimeError, "deadline"):
            soak.measure(10, 1, 5, lambda delay: clock.wait(delay + 5),
                         lambda: {"rss_kib": 123}, clock.time)

    def test_normal_exit_immediately_after_ready_is_not_a_completed_run(self):
        with tempfile.TemporaryDirectory() as root:
            binary = Path(root) / "early-exit"
            ready = '{"schema":"vpnguard.core-runtime.v1","mode":"isolated","state":"ready"}'
            binary.write_text(f"#!/bin/sh\necho '{ready}'\n")
            binary.chmod(0o700)
            with self.assertRaisesRegex(RuntimeError, "before a signal"):
                runtime.run_once(binary, root, signal.SIGTERM, soak=(10, 1, 5))

    def test_invalid_timing(self):
        for args in [(0, 1, 1), (86401, 1, 1), (60, 0, 1), (60, 1, 0), (5, 1, 6), (90, 1, 61)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                soak.validate(*args)
