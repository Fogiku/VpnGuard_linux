"""Exercise both directions of the private lifecycle protocol, offline.

Requires the preceding SDK commit in local Git history. Neither source tree
is changed. The host test signs the opposite revision's actual probe binary.
"""

import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
BASE = "ca6b93da872a27e7cf438d99e18585dc3c6f2c6a"
INPUTS = ("go.mod", "go.sum", "contracts", "sdk/v1", "modules/probe",
          "internal/core/moduleloader", "internal/core/moduleipc")


def check():
    env = dict(os.environ, GOPROXY="off", GOWORK="off", GOTOOLCHAIN="local",
               CGO_ENABLED="0", GOFLAGS="", GOENV="off")
    with tempfile.TemporaryDirectory() as work:
        previous, current = Path(work) / "previous", Path(work) / "current"
        raw = subprocess.check_output(["git", "archive", BASE, "--", *INPUTS], cwd=ROOT)
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            archive.extractall(previous, filter="data")
        current.mkdir()
        for path in INPUTS:
            source = ROOT / path
            if source.is_dir():
                shutil.copytree(source, current / path)
            else:
                shutil.copyfile(source, current / path)

        # Each probe has its own Go module. Point only its replace directive
        # at the matching SDK. The host still links its own contracts.
        for host, guest in ((current, previous), (previous, current)):
            module = host / "modules/probe"
            sibling = Path(work) / (host.name + "-original")
            module.rename(sibling)
            guest_module = Path(work) / (guest.name + "-original")
            if not guest_module.exists():
                guest_module = guest / "modules/probe"
            shutil.copytree(guest_module, module)
            subprocess.run(["go", "mod", "edit", "-replace=vpnguard=" + str(guest)],
                           cwd=module, env=env, check=True)
            result = subprocess.run(
                ["go", "test", "-mod=readonly", "-count=1", "-v",
                 "-run", "^TestProbePipes$", "./internal/core/moduleipc"],
                cwd=host, env=env, timeout=180, check=True, stdout=subprocess.PIPE,
                text=True)
            if "--- PASS: TestProbePipes " not in result.stdout:
                raise RuntimeError("lifecycle fixture was skipped")
            print(f"PASS host={host.name} probe/SDK={guest.name} baseline={BASE}")


if __name__ == "__main__":
    check()
