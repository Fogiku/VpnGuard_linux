import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import core_snapshot as snap


class FieldSnapshot(unittest.TestCase):
    def test_no_secrets_or_identifiers(self):
        def output(*cmd):
            if cmd[0] == "ip":
                return '[{"address":"192.0.2.1","ifname":"private"}]'
            if cmd[0] == "nft":
                return '{"nftables":[{"table":{"family":"inet","name":"private"}}]}'
            if "list-units" in cmd:
                return "vpnguard-update-private.timer loaded active waiting private"
            if "show" in cmd:
                return "0"
            self.fail(cmd)

        with tempfile.TemporaryDirectory() as d, patch.object(snap, "command", output):
            (Path(d) / "routes-pending.json").write_text("private")
            (Path(d) / "config.json").write_text("192.0.2.1")
            report = snap.snapshot(Path(d))
        self.assertEqual(report["network"]["ipv6"], {"rules": 1, "routes": 1})
        self.assertFalse(report["network"]["nftTables"]["inetVpnGuard"])
        self.assertEqual(report["activeTimers"]["update"], 1)
        self.assertIsNone(report["pendingFiles"])
        self.assertIsNone(report["runningMatches1_9_173"])
        self.assertIsNone(report["sameBinary"])
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn("192.0.2.1", json.dumps(report))

    def test_missing_and_malformed_are_unknown(self):
        for value in ("denied", "{}", "null", '{"nftables":[null]}'):
            with patch.object(snap, "command", return_value=value):
                report = snap.snapshot(Path("/does-not-exist"))
                self.assertIsNone(report["network"]["nftTables"])
                self.assertIsNone(report["network"]["ipv4"]["routes"])
                self.assertIsNone(report["activeTimers"])
                self.assertIsNone(report["pendingFiles"])
                self.assertIsNone(report["service"])

    def test_changed_pid_and_different_artifacts(self):
        with patch.object(snap, "service_pid", side_effect=[os.getpid(), 0]):
            self.assertIsNone(snap.probe(lambda: snap.live_binary(Path("."))))
        with patch.object(snap, "command", side_effect=FileNotFoundError), \
                patch.object(snap.platform, "machine", return_value="x86_64"), \
                patch.object(snap, "digest", return_value="a" * 64), \
                patch.object(snap, "live_binary", return_value={
                    "activePid": True, "sha256": snap.REFERENCE["amd64"]}):
            report = snap.snapshot(Path("/does-not-exist"))
        self.assertFalse(report["sameBinary"])
        self.assertTrue(report["runningMatches1_9_173"])

    def test_service_data_matches_only_the_selected_directory(self):
        self.assertEqual(snap.service_options([]), (False, Path("/var/lib/vpnguard")))
        self.assertEqual(snap.service_options(["-sim"]), (True, Path("data-sim")))
        self.assertEqual(snap.service_options(["--sim=false", "-data=/custom"]), (False, Path("/custom")))
        with self.assertRaises(ValueError):
            snap.service_options(["--unknown"])
        with tempfile.TemporaryDirectory() as d:
            proc = Path(d)
            data = proc / "root" / "private"
            data.mkdir(parents=True)
            (proc / "cmdline").write_bytes(b"svc\0--sim\0--listen=:8766\0--data\0/private\0")
            (data / "routes-pending.json").write_text("private")
            self.assertFalse(snap.check_data(proc, proc)["dataMatches"])
            options = snap.check_data(proc, data)
            self.assertEqual(options, {"dataMatches": True, "simulated": True})
            with patch.object(snap, "command", side_effect=FileNotFoundError), \
                    patch.object(snap, "live_binary", return_value={"sha256": None, "options": options}):
                report = snap.snapshot(data)
            self.assertTrue(report["pendingFiles"]["routes"])
            self.assertNotIn("private", json.dumps(report))

    def test_bounded_and_read_only(self):
        with tempfile.TemporaryDirectory() as d:
            fifo = Path(d) / "pipe"
            os.mkfifo(fifo)
            self.assertIsNone(snap.probe(lambda: snap.digest(fifo)))
        with patch.object(snap, "LIMIT", 8):
            self.assertIsNone(snap.probe(lambda: snap.command("printf", "123456789")))
        self.assertIsNone(snap.probe(lambda: snap.command("false")))
