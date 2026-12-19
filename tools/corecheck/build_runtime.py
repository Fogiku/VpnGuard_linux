"""Build the stage 02 Linux test artifact offline and check its actual lifecycle."""

import argparse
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


def check_credentials(status):
    if status["NoNewPrivs"].strip() != "1":
        raise RuntimeError("thread can acquire privileges")
    for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
        if int(status[key], 16):
            raise RuntimeError(f"nonzero thread {key}")
    for key in ("Uid", "Gid", "Groups"):
        ids = status[key].split()
        if (key != "Groups" and len(ids) != 4) or any(int(v) <= 0 for v in ids):
            raise RuntimeError(f"unexpected thread {key}")


def check_threads(pid):
    # Read back the live process independently of its own ready message.
    tasks = Path(f"/proc/{pid}/task")
    checked = 0
    for task in tasks.iterdir():
        try:
            status = dict(line.split(":", 1) for line in (task / "status").read_text().splitlines())
        except FileNotFoundError:
            continue  # transient runtime worker
        check_credentials(status)
        checked += 1
    if not checked:
        raise RuntimeError("no live threads found")
    return checked


def check_closed_output(binary, cwd):
    # Closing the reader before spawn avoids racing the first notification.
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb") as stream:
        result = subprocess.run([binary, "--check"], cwd=cwd, env={}, stdout=stream,
                                stderr=subprocess.PIPE, timeout=TIMEOUT)
    if result.returncode != 1 or b"broken pipe" not in result.stderr:
        raise RuntimeError(f"closed stdout at ready: {result}")


def run_once(binary, cwd, sig, close_reader=False):
    with subprocess.Popen([binary, "--run"], cwd=cwd, env={}, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                if not selector.select(TIMEOUT):
                    raise TimeoutError("no readiness notification")
                check_state(os.read(proc.stdout.fileno(), 4096), "ready")
                if selector.select(0.1):
                    raise RuntimeError("runtime did not wait for a signal")
            threads = check_threads(proc.pid)
            if close_reader:
                proc.stdout.close()
            proc.send_signal(sig)
            output, error = proc.communicate(timeout=TIMEOUT)
            if close_reader:
                if proc.returncode != 1 or b"broken pipe" not in error:
                    raise RuntimeError(f"closed stdout at stopped: {proc.returncode}, {error!r}")
            else:
                if proc.returncode or error:
                    raise RuntimeError(f"exit {proc.returncode} after {sig.name}: {error!r}")
                check_state(output, "stopped")
            return threads
        finally:
            if proc.poll() is None:
                proc.kill()


def smoke(binary, cwd, cycles):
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

    check_closed_output(binary, cwd)
    run_once(binary, cwd, signal.SIGTERM, close_reader=True)
    signals = (signal.SIGTERM, signal.SIGINT)
    observed = [run_once(binary, cwd, signals[i % 2]) for i in range(cycles)]
    print(f"PASS {cycles} cycles, {min(observed)}–{max(observed)} threads per snapshot, "
          "NoNewPrivs, zero capabilities, closed output at ready and stopped")
    if any(cwd.iterdir()):
        raise RuntimeError("runtime created files in its working directory")
    return {"sigterm": (cycles + 1) // 2, "sigint": cycles // 2,
            "threads_min": min(observed), "threads_max": max(observed),
            "credentials_checked": True, "closed_pipe": ["ready", "stopped"]}


def check_graph(deps):
    # Also inspect indirect imports in the target-specific standard library.
    expected = {"vpnguard/" + pkg for pkg in PACKAGES}
    packages = set(deps.split())
    if {p for p in packages if not p.startswith("std:")} != expected:
        raise RuntimeError("unexpected Core dependency graph")
    blocked = packages.intersection({"std:net", "std:os/exec", "std:plugin", "std:runtime/cgo"})
    if blocked:
        raise RuntimeError(f"unexpected runtime dependencies: {sorted(blocked)}")


def source_commit():
    # Allow offline builds from an unpacked source tree. Do not attribute
    # local changes to the last commit.
    if not (ROOT / ".git").exists() or not shutil.which("git"):
        return None
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()
    if git("status", "--porcelain", "--untracked-files=all", "--", "go.mod", *PACKAGES,
           "tools/corecheck/build_runtime.py"):
        return None
    return git("rev-parse", "HEAD")


def build(out, cycles=2, expected_arch=None):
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

        arch = go("env", "GOARCH").strip()
        if expected_arch and arch != expected_arch:
            raise RuntimeError(f"expected native {expected_arch}, got {arch}")
        source = source_commit()
        if os.environ.get("GITHUB_ACTIONS") == "true" and source != os.environ["GITHUB_SHA"]:
            raise RuntimeError("checkout does not match the workflow commit")
        for tree in (ROOT, src):
            deps = go("list", "-buildvcs=false", "-deps", "-f",
                      "{{if .Standard}}std:{{end}}{{.ImportPath}}", "./" + COMMAND, cwd=tree)
            check_graph(deps)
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
        checks = smoke(binary, empty, cycles)
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        shutil.copy2(binary, out / BINARY)
        report = {"schema": "vpnguard.core-check.v1", "mode": "isolated",
                  "source": source, "go": go("env", "GOVERSION").strip(),
                  "target": "linux/" + arch, "sha256": digest,
                  "identical_builds": True, "lifecycle": checks}
        evidence = out / "checks.json"
        evidence.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="ascii")
        sums = f"{digest}  {BINARY}\n{hashlib.sha256(evidence.read_bytes()).hexdigest()}  checks.json\n"
        (out / "SHA256SUMS").write_text(sums, encoding="ascii")
        print(f"PASS check, SIGTERM, SIGINT, sha256={digest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, metavar="EMPTY_DIRECTORY")
    parser.add_argument("--cycles", type=int, default=2, help="alternating SIGTERM / SIGINT runs")
    parser.add_argument("--expect-arch", choices=("amd64", "arm64"))
    args = parser.parse_args()
    if args.cycles < 2:
        parser.error("at least two cycles are required to test both signals")
    build(args.out.resolve(), args.cycles, args.expect_arch)
