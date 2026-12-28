"""Rebuild the 1.9 agent without Platform Core sources, assets or test tools."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
CORE = ("cmd/vpnguard-flowfeed", "cmd/vpnguard-controller", "internal/controller", "internal/linkstate", "cmd/vpnguard-routepilot", "cmd/vpnguard-gateway", "internal/gateway", "cmd/vpnguard-core", "cmd/vpnguard-net", "cmd/vpnguard-updater", "internal/core", "internal/executor",
        "internal/netapi", "contracts", "sdk", "modules", "adapters")


def agent_input(name):
    # This field inventory is already embedded in 1.9 via core_report.go.
    if name == "tools/corecheck/core_snapshot.py":
        return True
    return not any(name == path or name.startswith(path + "/")
                   for path in (*CORE, "tools/corecheck", "docs/core-v2"))


def copy_agent(root, destination):
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=root)
    for name in os.fsdecode(tracked).split("\0"):
        if not name or not agent_input(name):
            continue
        source = root / name
        if source.is_symlink() or not source.is_file():
            raise RuntimeError(f"expected regular tracked file: {name}")
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)


def build_agent(tree, output):
    # The integration job has already populated the module cache.
    env = dict(os.environ, GOWORK="off", GOENV="off", GOTOOLCHAIN="local",
               CGO_ENABLED="0", GOOS="linux", GOPROXY="off", GONOPROXY="none", GOFLAGS="")
    subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                    "-o", str(output), "."], cwd=tree, env=env, check=True)
    with output.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(root):
    with tempfile.TemporaryDirectory() as work:
        temp = Path(work)
        isolated = temp / "agent"
        copy_agent(root, isolated)
        full = build_agent(root, temp / "full")
        standalone = build_agent(isolated, temp / "standalone")
        if full != standalone:
            raise RuntimeError("1.9 agent changed when Platform Core files were removed")
        print(f"PASS 1.9 agent with and without Core, sha256={full}")


if __name__ == "__main__":
    verify(ROOT)
