"""Build and replace one test module with only its public Go dependencies."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def copy_inputs(tree):
    # The public side has no external dependencies. Do not copy the product's
    # go.mod, module cache, internal packages, commands, or sibling modules.
    (tree / "go.mod").write_text("module vpnguard\n\ngo 1.26.0\n", encoding="utf-8")
    for package in ("contracts/rpc","contracts/events", "sdk/v1", "modules/probe"):
        (tree / package).mkdir(parents=True)
        for source in (ROOT / package).glob("*.go"):
            if not source.name.endswith("_test.go"):
                shutil.copyfile(source, tree / package / source.name)
    shutil.copyfile(ROOT / "modules/probe/go.mod", tree / "modules/probe/go.mod")


class ModuleBuild(unittest.TestCase):
    def test_independent_update_and_rollback(self):
        with tempfile.TemporaryDirectory() as work:
            tree = Path(work)
            copy_inputs(tree)
            env = dict(os.environ, GOENV="off", GOWORK="off", GOFLAGS="", GOTOOLCHAIN="local",
                       CGO_ENABLED="0", GOPROXY="off", GONOPROXY="none", GOSUMDB="off",
                       GOMODCACHE=str(tree / "empty-cache"))
            binaries = {}
            for version in ("1.0.0", "1.1.0"):
                target = tree / f"probe-{version}"
                subprocess.run(
                    ["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                     "-ldflags", f"-X main.version={version}", "-o", str(target), "."],
                    cwd=tree / "modules/probe", env=env, check=True, timeout=120)
                binaries[version] = (target, hashlib.sha256(target.read_bytes()).digest())

            self.assertNotEqual(binaries["1.0.0"][1], binaries["1.1.0"][1])
            for version in ("1.0.0", "1.1.0", "1.0.0"):
                binary, digest = binaries[version]
                self.assertEqual(hashlib.sha256(binary.read_bytes()).digest(), digest)
                output = subprocess.check_output([str(binary)], cwd=tree, env={}, text=True, timeout=5)
                self.assertEqual(output, f"probe {version} sdk=1 generation=23 stopped\n")


if __name__ == "__main__":
    unittest.main()
