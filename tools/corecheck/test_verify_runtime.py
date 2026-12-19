"""The verifier must not execute a downloaded binary to identify it."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import verify_runtime as artifact


class CoreArtifact(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.binary = self.root / artifact.BINARY
        header = bytearray(64)
        header[:7] = b"\x7fELF\x02\x01\x01"
        header[18] = 62
        self.binary.write_bytes(header)
        self.source = "a" * 40
        self.report = {
            "schema": "vpnguard.core-check.v1", "mode": "isolated", "target": "linux/amd64",
            "source": self.source, "sha256": hashlib.sha256(header).hexdigest(), "identical_builds": True,
            "lifecycle": {"sigterm": 50, "sigint": 50, "credentials_checked": True,
                          "inherited_socket_rejected": True, "closed_pipe": ["ready", "stopped"]},
            "soak": {"scope": "idle", "duration_s": 20, "interval_s": 5, "warmup_s": 3,
                     "rss_peak_kib": 100, "rss_growth_percent": 0, "rss_24h_within_10_percent": None,
                     "samples": [{"elapsed_ms": i * 5000, "rss_kib": 100, "threads": 7, "fds": 6}
                                 for i in range(5)]},
        }
        self.seal()

    def seal(self, raw=None):
        data = raw or json.dumps(self.report).encode()
        (self.root / "checks.json").write_bytes(data)
        a = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        b = hashlib.sha256(data).hexdigest()
        manifest = f"{a}  vpnguard-core\n{b}  checks.json\n".encode()
        (self.root / "SHA256SUMS").write_bytes(manifest)
        self.pin = hashlib.sha256(manifest).hexdigest()

    def verify(self, arch="amd64"):
        artifact.verify(self.root, arch, self.source, self.pin)

    def test_non_executable_input(self):
        self.verify()
        with self.assertRaisesRegex(ValueError, "ELF"):
            self.verify("arm64")

    def test_tampering_and_replaced_manifest(self):
        trusted = self.pin
        self.binary.write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.verify()
        self.seal()
        with self.assertRaisesRegex(ValueError, "untrusted"):
            artifact.verify(self.root, "amd64", self.source, trusted)

    def test_wrong_report_even_with_valid_checksums(self):
        for key, value in (("source", "b"*40), ("target", "linux/arm64"), ("sha256", "0"*64),
                           ("identical_builds", False), ("mode", "other")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.seal(json.dumps(dict(self.report, **{key: value})).encode())
                self.verify()
        self.seal(b'{"mode":"other",' + json.dumps(self.report).encode()[1:])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.verify()

    def test_incomplete_or_contradictory_evidence(self):
        for part, key, value in (("soak", "samples", []), ("soak", "rss_peak_kib", 101),
                                 ("soak", "rss_24h_within_10_percent", True),
                                 ("lifecycle", "sigint", 49), ("lifecycle", "credentials_checked", False),
                                 ("lifecycle", "inherited_socket_rejected", False)):
            changed = dict(self.report, **{part: dict(self.report[part], **{key: value})})
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.seal(json.dumps(changed).encode())
                self.verify()

    def test_extra_file_and_symlink(self):
        extra = self.root / "extra"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "regular files"):
            self.verify()
        extra.unlink()
        self.binary.unlink()
        self.binary.symlink_to("checks.json")
        with self.assertRaisesRegex(ValueError, "regular files"):
            self.verify()
