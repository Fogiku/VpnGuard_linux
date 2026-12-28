"""Offline loader checks only. No BPF load, attachment or privileged operation."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from xdp import build, corpus, loader


class Loader(unittest.TestCase):
    def test_map_lifecycle_with_native_packets(self):
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "model"
            corpus.header(Path(work) / "corpus.h")
            subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-std=gnu11",
                            "-I", work, "session_test.c", "session.c", "matrix.c", "-o", exe],
                           cwd=loader.HERE, check=True)
            subprocess.run([exe], check=True)

    def setUp(self):
        self.clang = build.compiler()

    def dependencies(self):
        if not os.environ.get("CLANG") and (not shutil.which(self.clang) or "bpfel" not in
                subprocess.check_output([self.clang, "-print-targets"], text=True)):
            self.skipTest("clang with bpfel target required for embedded ELF")
        probe = subprocess.run(["cc", "-E", "-x", "c", "-"], input="#include <bpf/libbpf.h>\n",
                               text=True, capture_output=True)
        if probe.returncode:
            self.skipTest("libbpf 1.x development headers required for the loader")

    def test_inspect_embedded_object_and_reject_external_input(self):
        self.dependencies()
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "probe"
            loader.compile_probe(exe, self.clang)
            info = json.loads(subprocess.check_output([exe, "--inspect"]))
            self.assertEqual(info, {"abi": 1, "maps": 4, "program": "vg_observe",
                                    "kernelSelftest": False, "attached": False})
            for args in ([], ["--attach"], ["--inspect", "external.o"]):
                result = subprocess.run([exe, *args], capture_output=True)
                self.assertEqual(result.returncode, 2)
            symbols = subprocess.check_output(["nm", "-D", exe], text=True)
            self.assertIn("bpf_prog_test_run_opts", symbols)
            self.assertNotRegex(symbols, "attach|detach|bpf_obj_pin|bpf_obj_get@|bpf_link_create")

    def test_unexpected_map_rejected_before_kernel_test(self):
        self.dependencies()
        real_build = build.build

        def incompatible(path, clang):
            real_build(path, clang)
            obj = path.read_bytes()
            self.assertIn(b"vg_slots", obj)
            path.write_bytes(obj.replace(b"vg_slots", b"vg_wrong"))

        with tempfile.TemporaryDirectory() as work, patch.object(build, "build", incompatible):
            exe = Path(work) / "probe"
            with self.assertRaises(subprocess.CalledProcessError) as failure:
                loader.compile_probe(exe, self.clang)
            self.assertEqual(failure.exception.returncode, 1)
            self.assertEqual(failure.exception.cmd[-1], "--inspect")
            self.assertFalse(exe.exists())
