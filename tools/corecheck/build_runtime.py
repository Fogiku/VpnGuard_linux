"""Build the stage 02 Linux test artifact offline and check its actual lifecycle."""

import hashlib
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
COMMAND = "cmd/vpnguard-core"
PACKAGES = (COMMAND, "internal/core/kernel")
BINARY = "vpnguard-core"
TIMEOUT = 10


def check_state(line, state):
    expected = {"schema": "vpnguard.core-runtime.v1", "mode": "isolated", "state": state}
    if json.loads(line) != expected:
        raise RuntimeError(f"expected {state}, got {line!r}")


def check_threads(pid):
    # Read back the live process independently of its own ready message.
    tasks = Path(f"/proc/{pid}/task")
    checked = 0
    for task in tasks.iterdir():
        try:
            status = dict(line.split(":", 1) for line in (task / "status").read_text().splitlines())
        except FileNotFoundError:
            continue  # transient runtime worker
        if status["NoNewPrivs"].strip() != "1":
            raise RuntimeError("thread can acquire privileges")
        for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
            if int(status[key], 16):
                raise RuntimeError(f"nonzero thread {key}")
        checked += 1
    if not checked:
        raise RuntimeError("no live threads found")
    print(f"PASS NoNewPrivs and zero capabilities on {checked} threads")


def smoke(binary, cwd):
    def invoke(*args):
        return subprocess.run([binary, *args], cwd=cwd, env={}, capture_output=True,
                              timeout=TIMEOUT, text=True)

    for args in ([], ["--unknown"], ["--check", "--run"]):
        result = invoke(*args)
        if result.returncode != 2 or result.stdout:
            raise RuntimeError(f"unexpected result for {args}: {result}")
    result = invoke("--check")
    if result.returncode or result.stderr:
        raise RuntimeError(result.stderr)
    first, last = result.stdout.splitlines()
    check_state(first, "ready")
    check_state(last, "stopped")

    for sig in (signal.SIGTERM, signal.SIGINT):
        with subprocess.Popen([binary, "--run"], cwd=cwd, env={}, stdout=subprocess.PIPE,
                              text=True) as proc:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    if not selector.select(TIMEOUT):
                        raise TimeoutError("no readiness notification")
                    check_state(os.read(proc.stdout.fileno(), 4096), "ready")
                    if selector.select(0.1):
                        raise RuntimeError("runtime did not wait for a signal")
                check_threads(proc.pid)
                proc.send_signal(sig)
                output, _ = proc.communicate(timeout=TIMEOUT)
                if proc.returncode:
                    raise RuntimeError(f"exit {proc.returncode} after {sig.name}")
                check_state(output, "stopped")
            finally:
                if proc.poll() is None:
                    proc.kill()
    if any(cwd.iterdir()):
        raise RuntimeError("runtime created files in its working directory")


def build(out):
    if sys.platform != "linux" or os.geteuid() == 0:
        raise SystemExit("use a non-root Linux build runner")
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise SystemExit("use an empty artifact directory")
    with tempfile.TemporaryDirectory() as work:
        temp = Path(work)
        src = temp / "src"
        src.mkdir()
        shutil.copyfile(ROOT / "go.mod", src / "go.mod")
        for pkg in PACKAGES:
            shutil.copytree(ROOT / pkg, src / pkg)
        env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOENV="off",
                   GONOPROXY="none", GOFLAGS="-mod=readonly", CGO_ENABLED="0", GOPROXY="off",
                   GOMODCACHE=str(temp / "modcache"), GOOS="linux")
        # Always exercise the native binary, even with GOARCH set by the caller.
        env.pop("GOARCH", None)

        def go(*args, cwd=src):
            return subprocess.check_output(["go", *args], env=env, cwd=cwd, text=True)

        expected = {"vpnguard/" + pkg for pkg in PACKAGES}
        for source in (ROOT, src):
            deps = go("list", "-buildvcs=false", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}",
                      "./" + COMMAND, cwd=source)
            if set(deps.split()) != expected:
                raise RuntimeError(f"unexpected Core dependency graph: {deps}")
        binary = temp / BINARY
        go("build", "-trimpath", "-buildvcs=false", "-o", str(binary), "./" + COMMAND)
        # A local dependency, embedding rule or build tag must not produce
        # a different artifact when the legacy sources are present.
        full = temp / "full"
        go("build", "-trimpath", "-buildvcs=false", "-o", str(full), "./" + COMMAND, cwd=ROOT)
        if full.read_bytes() != binary.read_bytes():
            raise RuntimeError("minimal and full Core builds differ")
        print(go("version", "-m", str(binary)))
        empty = temp / "runtime"
        empty.mkdir()
        smoke(binary, empty)
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        shutil.copy2(binary, out / BINARY)
        (out / "SHA256SUMS").write_text(f"{digest}  {BINARY}\n", encoding="ascii")
        print(f"PASS check, SIGTERM, SIGINT, sha256={digest}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 tools/corecheck/build_runtime.py EMPTY_DIRECTORY")
    build(Path(sys.argv[1]).resolve())
