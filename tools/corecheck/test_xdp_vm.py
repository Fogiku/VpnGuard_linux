"""Offline regression checks for the diskless XDP guest and its evidence."""
import json
from pathlib import Path
import tempfile
import unittest

from xdp import vm


class VM(unittest.TestCase):
    def setUp(self):
        self.result = dict(kernelSelftest=True, possibleCPUs=2, frames=2827,
                           events=2141, lost=684, fallback=2, cases=31,
                           rollback=True, recovered=True, attached=False)

    def transcript(self):
        return "VG_KERNEL 6.12-test\n" + json.dumps(self.result) + (
            "\nVG_SAMPLING 28 4 13 15\nVG_COMPLETE 12345 2048\n")

    def test_guest_isolation(self):
        cmd = vm.command(Path("kernel"), Path("ramdisk"))
        self.assertIn("-nodefaults", cmd)
        self.assertIn("-no-user-config", cmd)
        for option in ("-nic", "-monitor", "-display"):
            self.assertEqual(cmd[cmd.index(option)+1], "none")
        for option in ("-drive", "-hda", "-netdev", "-device", "-virtfs", "-enable-kvm"):
            self.assertNotIn(option, cmd)
        self.assertIn("accel=tcg", cmd[cmd.index("-machine")+1])
        for path in ["../init", "/dev", "dir//file", "./test", "x\x00"]:
            with self.assertRaises(ValueError):
                vm.archive({path: b""})
        archive = vm.archive({"init": b"test"})
        self.assertTrue(archive.startswith(b"070701"))
        self.assertIn(b"TRAILER!!!", archive)

    def test_results(self):
        log = self.transcript()
        result = vm.summary([vm.parse(log), vm.parse(log.replace("12345", "12347"))])
        self.assertEqual(result["elapsedUs"]["median"], 12346)
        self.assertFalse(result["attachAuthorized"])
        with self.assertRaises(ValueError):
            vm.summary([vm.parse(log), vm.parse(log.replace("6.12", "6.13"))])
        for bad in (log*2, log+"VG_FAILED\n", log+"Kernel panic", log.replace("13 15", "12 16"),
                    log.replace("2141", "2142"), log.replace("false", "true"),
                    log.replace("true", "1"), log.replace("VG_COMPLETE", "missing"),
                    log.replace("{", '{"events":2141,')):
            with self.assertRaises(ValueError):
                vm.parse(bad)

    def test_kernel_digest(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            src = root / "example"
            src.write_bytes(bytes(0x202) + b"HdrS")
            with self.assertRaises(ValueError):
                vm.stage_kernel(src, root, "0"*64)
            self.assertEqual(vm.stage_kernel(src, root, vm.digest(src)).read_bytes(), src.read_bytes())
