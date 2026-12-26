"""Restart a disposable 64-profile Core pilot and check isolation and persistence."""
import argparse
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import tempfile
import time

from runtime_soak import rss_kib


def check(binary, duration):
    profiles = ["home", "office"] + [f"p{i:02}" for i in range(62)]
    expected = [{"scope": key, "revision": int(key in ("home", "office")),
                 "generation": 1 + int(key in ("home", "office"))} for key in profiles]

    def run(status, *args):
        p = subprocess.run([binary, *args], capture_output=True, timeout=30)
        if p.returncode != status:
            raise RuntimeError(f"{args[0]} returned {p.returncode}, expected {status}: {p.stderr[:256]!r}")

    def event(proc, state):
        line = bytearray()
        deadline = time.monotonic() + 30
        while len(line) < 8192:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([proc.stdout], [], [], remaining)[0]:
                raise TimeoutError(state)
            part = os.read(proc.stdout.fileno(), 8192 - len(line))
            if not part:
                raise RuntimeError(f"closed before {state}")
            line.extend(part)
            if b"\n" in line:
                break
        if not line.endswith(b"\n") or line.count(b"\n") != 1 or json.loads(line) != {
                "schema": "vpnguard.core-fleet.v1", "state": state, "profiles": expected}:
            raise RuntimeError(f"invalid {state} report")

    with tempfile.TemporaryDirectory() as work:
        root = Path(work) / "fleet"
        run(0, "--pilot-fleet-init", root, *reversed(profiles))
        for name, parallel in (("home", "4"), ("office", "6")):
            run(0, "--pilot-fleet-set", root, name, "0", parallel, "50", "one")
        run(1, "--pilot", root)
        for sig in (signal.SIGKILL, signal.SIGTERM, signal.SIGINT):
            with subprocess.Popen([binary, "--pilot-fleet", root], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as proc:
                try:
                    event(proc, "ready")
                    run(1, "--pilot-fleet", root)
                    run(1, "--pilot-fleet-set", root, "home", "1", "8", "120", "two")
                    if sig == signal.SIGTERM and duration:
                        observe(proc, root / "store", duration)
                    proc.send_signal(sig)
                    if sig != signal.SIGKILL:
                        event(proc, "stopped")
                    code = -int(sig) if sig == signal.SIGKILL else 0
                    if proc.wait(timeout=30) != code or proc.stdout.read() or proc.stderr.read():
                        raise RuntimeError(f"unexpected shutdown after {sig.name}")
                finally:
                    if proc.poll() is None:
                        proc.kill()
            print("PASS", sig.name, flush=True)
        run(0, "--pilot-fleet-set", root, "home", "0", "4", "50", "one")
        run(1, "--pilot-fleet-set", root, "home", "0", "6", "50", "one")
        print("PASS 64 profiles, two edits, recovery, idempotency, conflict, exclusive owner")


def observe(proc, directory, seconds):
    # This is an idle observation, not a workload or a 24-hour SLO result.
    start = time.monotonic()
    while True:
        elapsed = time.monotonic() - start
        files = {f.name: f.stat().st_size for f in directory.glob("*.db*")}
        rss = rss_kib(Path(f"/proc/{proc.pid}/smaps_rollup").read_text())
        print(json.dumps({"elapsed_s": round(elapsed, 2), "rss_kib": rss, "bytes": files}), flush=True)
        if elapsed >= seconds:
            return
        if select.select([proc.stdout, proc.stderr], [], [], min(seconds - elapsed, 5))[0]:
            raise RuntimeError("unexpected output or exit during idle observation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--idle-seconds", type=int, default=0)
    args = parser.parse_args()
    if not 0 <= args.idle_seconds <= 86400:
        parser.error("idle time must be between 0 and 86400 seconds")
    check(args.binary.resolve(strict=True), args.idle_seconds)
