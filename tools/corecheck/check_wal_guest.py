"""Exercise an interrupted SQLite WAL frame inside a diskless Linux guest."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from xdp import vm


def verify(log):
    lines = log.splitlines()
    if (lines.count("VG_WAL_COMPLETE") != 1 or "VG_WAL_FAILED" in log
            or "Kernel panic" in log or "--- FAIL:" in log
            or log.count("kernel ENOSPC on 16777216-byte private tmpfs") != 1
            or log.count("--- PASS: TestGuestWAL ") != 1):
        raise RuntimeError("unconfirmed guest recovery")


def run(args):
    if os.geteuid() == 0:
        raise ValueError("use an unprivileged user")
    here = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        kernel = vm.stage_kernel(args.kernel, root, args.kernel_sha256)
        init, probe = root / "init", root / "probe"
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-static", "-O2",
                        here / "storage" / "wal_guest_init.c", "-o", init], check=True)
        subprocess.run(["go", "test", "-c", "-mod=readonly", "-tags=walguest", "-o", probe,
                        "./internal/core/store"], cwd=here.parents[1], check=True,
                       env=dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH="amd64"))
        image = root / "initramfs"
        image.write_bytes(vm.archive({"init": init.read_bytes(), "probe": probe.read_bytes()}))
        command = vm.command(kernel, image, args.roms, args.bios)
        command[command.index("-append")+1] = "console=ttyS0 quiet panic=-1 rdinit=/init -- vg-wal-guest"
        result = subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        output = result.stdout.decode(errors="replace")
        print(output, flush=True)
        result.check_returncode()
        verify(output)
        print("Verified WAL recovery on Linux kernel SHA-256", vm.digest(kernel))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument("--kernel-sha256")
    parser.add_argument("--roms", type=Path)
    parser.add_argument("--bios", type=Path)
    options = parser.parse_args()
    for name in ("kernel", "roms", "bios"):
        if value := getattr(options, name):
            setattr(options, name, value.resolve(strict=True))
    run(options)
