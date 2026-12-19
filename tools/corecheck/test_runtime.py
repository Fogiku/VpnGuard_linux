"""Offline regression checks for the stage 02 build and process verifier."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import build_runtime as runtime


class IsolatedRuntime(unittest.TestCase):
    def test_graph_rejects_indirect_dependencies_and_missing_kernel(self):
        packages = "std:syscall std:os vpnguard/cmd/vpnguard-core vpnguard/internal/core/kernel"
        runtime.check_graph(packages)
        for extra in ("vpnguard", "vpnguard/internal/provider", "example.org/library",
                      "std:net", "std:os/exec", "std:plugin", "std:runtime/cgo"):
            with self.subTest(extra=extra), self.assertRaises(RuntimeError):
                runtime.check_graph(packages + " " + extra)
        with self.assertRaises(RuntimeError):
            runtime.check_graph("vpnguard/cmd/vpnguard-core")

    def test_live_thread_snapshot(self):
        safe = dict(Uid="1000 1000 1000 1000", Gid="1000 1000 1000 1000", Groups="",
                    CapInh="0", CapPrm="0", CapEff="0", CapAmb="0", CapBnd="ff", NoNewPrivs="1")
        runtime.check_credentials(safe)
        for key in ("Uid", "Gid"):
            for i in range(4):
                fields = safe[key].split()
                fields[i] = "0"
                with self.subTest(key=key, i=i), self.assertRaises(RuntimeError):
                    runtime.check_credentials(dict(safe, **{key: " ".join(fields)}))
        for key, value in (("Groups", "1000 0"), ("Gid", "1000"), ("NoNewPrivs", "0"),
                           ("CapInh", "01"), ("CapEff", "04"), ("CapPrm", "ff"), ("CapAmb", "10")):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                runtime.check_credentials(dict(safe, **{key: value}))

    def test_lifecycle_record(self):
        line = '{"schema":"vpnguard.core-runtime.v1","mode":"isolated","state":"ready"}'
        runtime.check_state(line.encode() + b"\n", "ready")
        for actual in (line.replace("isolated", "other"), line.replace("ready", "stopped"),
                       line.replace("v1", "v2"), line[:-1] + ',"unexpected":true}'):
            with self.assertRaises(RuntimeError):
                runtime.check_state(actual.encode() + b"\n", "ready")
        for actual in (line, line + "\n\n", line + "\n" + line + "\n",
                       '{"state":"stopped",' + line[1:] + "\n"):
            with self.subTest(actual=actual), self.assertRaises(RuntimeError):
                runtime.check_state(actual.encode(), "ready")

    def test_fragmented_readiness_and_eof(self):
        selector, stream = Mock(), Mock()
        chunks = [b'{"schema":"vpnguard.core-runtime.v1",', b'"mode":"isolated","state":"ready"}', b"\n"]
        with patch.object(runtime.os, "read", side_effect=chunks):
            runtime.read_ready(selector, stream)
        for incomplete in ([chunks[0], b""], [b"x" * 4096]):
            with patch.object(runtime.os, "read", side_effect=incomplete), self.assertRaises(RuntimeError):
                runtime.read_ready(selector, stream)

    def test_fragment_does_not_restart_the_timeout(self):
        with patch.object(runtime.time, "monotonic", side_effect=[0, 1, runtime.TIMEOUT]), \
                patch.object(runtime.os, "read", return_value=b"{"), self.assertRaises(TimeoutError):
            runtime.read_ready(Mock(), Mock())

    def test_commit_is_not_claimed_for_unverified_sources(self):
        with tempfile.TemporaryDirectory() as root, patch.object(runtime, "ROOT", Path(root)), \
                patch.object(runtime.shutil, "which", return_value="/usr/bin/git"), \
                patch.object(runtime.subprocess, "check_output") as git:
            self.assertIsNone(runtime.source_commit())
            git.assert_not_called()
            (Path(root) / ".git").touch()
            git.side_effect = [" M go.mod", "", "a" * 40 + "\n"]
            self.assertIsNone(runtime.source_commit())
            self.assertEqual(runtime.source_commit(), "a" * 40)
