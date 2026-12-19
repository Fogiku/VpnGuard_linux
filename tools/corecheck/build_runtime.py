"""Build the stage 02 Linux test artifact offline and check its actual lifecycle."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

import runtime_soak


ROOT = Path(__file__).resolve().parents[2]
COMMAND = "cmd/vpnguard-core"
PACKAGES = (COMMAND, "internal/core/kernel")
BINARY = "vpnguard-core"
TIMEOUT = 10


def check_state(line, state):
    expected = {"schema": "vpnguard.core-runtime.v1", "mode": "isolated", "state": state}

    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise RuntimeError("duplicate lifecycle field")
        return obj

    if not line.endswith(b"\n") or line.count(b"\n") != 1 or len(line) > 4096:
        raise RuntimeError(f"expected one complete {state} line")
    if json.loads(line.decode("utf-8"), object_pairs_hook=unique) != expected:
        raise RuntimeError(f"expected {state} notification")


def read_ready(selector, stdout):
    # A pipe read need not contain the whole line. Fragmentation must neither
    # reset the timeout nor let an unterminated record count as readiness.
    deadline = time.monotonic() + TIMEOUT
    line = bytearray()
    while len(line) < 4096:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not selector.select(remaining):
            raise TimeoutError("no complete readiness notification")
        data = os.read(stdout.fileno(), 4096 - len(line))
        if not data:
            raise RuntimeError("runtime closed stdout before ready")
        line.extend(data)
        if b"\n" in line:
            check_state(line, "ready")
            return
    raise RuntimeError("readiness notification too long")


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


def check_inherited_socket(binary, cwd):
    # Local socketpair only. No listener or gateway is involved.
    child, peer = socket.socketpair()
    with child, peer:
        for mode, kwargs in (("--check", {"pass_fds": (child.fileno(),)}),
                             ("--run", {"stdin": child})):
            result = subprocess.run([binary, mode], cwd=cwd, env={}, capture_output=True,
                                    timeout=TIMEOUT, **kwargs)
            if result.returncode != 1 or result.stdout or b"inherited socket" not in result.stderr:
                raise RuntimeError(f"unexpected result with inherited socket: {result}")


def run_once(binary, cwd, sig, close_reader=False, soak=None, on_sample=None):
    with subprocess.Popen([binary, "--run"], cwd=cwd, env={}, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                read_ready(selector, proc.stdout)
                selector.register(proc.stderr, selectors.EVENT_READ)

                def wait(seconds):
                    if selector.select(seconds):
                        raise RuntimeError("runtime exited or produced output before a signal")

                if soak:
                    result = runtime_soak.measure(
                        *soak, wait, lambda: runtime_soak.snapshot(proc.pid, check_threads),
                        on_sample=on_sample,
                    )
                else:
                    wait(0.1)
                    result = check_threads(proc.pid)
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
            return result
        finally:
            if proc.poll() is None:
                proc.kill()


def smoke(binary, cwd, cycles):
    def invoke(*args):
        return subprocess.run([binary, *args], cwd=cwd, env={}, capture_output=True,
                              timeout=TIMEOUT)

    for args in ([], ["--unknown"], ["--check", "--run"]):
        result = invoke(*args)
        if result.returncode != 2 or result.stdout:
            raise RuntimeError(f"unexpected result for {args}: {result}")
    result = invoke("--check")
    if result.returncode or result.stderr:
        raise RuntimeError(result.stderr)
    first, last = result.stdout.splitlines(keepends=True)
    check_state(first, "ready")
    check_state(last, "stopped")

    check_inherited_socket(binary, cwd)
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
            "credentials_checked": True, "inherited_socket_rejected": True,
            "closed_pipe": ["ready", "stopped"]}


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
           "tools/corecheck/build_runtime.py", "tools/corecheck/runtime_soak.py"):
        return None
    return git("rev-parse", "HEAD")


def build(out, cycles=2, expected_arch=None, soak=None, progress=None):
    if sys.platform != "linux" or os.geteuid() == 0:
        raise SystemExit("use a non-root Linux build runner")
    if progress is not None:
        if not soak or progress.resolve().is_relative_to(out.resolve()):
            raise SystemExit("use --progress-jsonl outside the artifact directory with --soak-seconds")
        if progress.exists() or progress.is_symlink() or not progress.parent.is_dir():
            raise SystemExit("choose a new progress file in an existing directory")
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
        report = {"schema": "vpnguard.core-check.v1", "mode": "isolated",
                  "source": source, "go": go("env", "GOVERSION").strip(),
                  "target": "linux/" + arch, "sha256": digest,
                  "identical_builds": True, "lifecycle": checks}
        if soak:
            print(f"Observing one idle Core for {soak[0]} seconds after warmup", flush=True)
            with runtime_soak.journal(progress, report, soak) as on_sample:
                report["soak"] = run_once(binary, empty, signal.SIGTERM, soak=soak, on_sample=on_sample)
                if any(empty.iterdir()):
                    raise RuntimeError("runtime created files during observation")
        evidence = out / "checks.json"
        shutil.copy2(binary, out / BINARY)
        evidence.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="ascii")
        sums = f"{digest}  {BINARY}\n{hashlib.sha256(evidence.read_bytes()).hexdigest()}  checks.json\n"
        (out / "SHA256SUMS").write_text(sums, encoding="ascii")
        if soak and report["soak"]["rss_24h_within_10_percent"] is False:
            raise RuntimeError("24-hour RSS growth exceeds 10%, see checks.json")
        print(f"PASS check, SIGTERM, SIGINT, sha256={digest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, metavar="EMPTY_DIRECTORY")
    parser.add_argument("--cycles", type=int, default=2, help="alternating SIGTERM / SIGINT runs")
    parser.add_argument("--expect-arch", choices=("amd64", "arm64"))
    parser.add_argument("--soak-seconds", type=int, help="observe one additional process for up to 24 h")
    parser.add_argument("--warmup-seconds", type=int, help="warmup before the first reading (default 60)")
    parser.add_argument("--sample-seconds", type=int, help="sampling interval (default up to 60)")
    parser.add_argument("--progress-jsonl", type=Path, help="new live observation log outside the artifact directory")
    args = parser.parse_args()
    if args.cycles < 2:
        parser.error("at least two cycles are required to test both signals")
    soak = None
    if args.soak_seconds is not None:
        warmup = args.warmup_seconds if args.warmup_seconds is not None else 60
        interval = args.sample_seconds if args.sample_seconds is not None else min(60, args.soak_seconds)
        soak = (args.soak_seconds, warmup, interval)
        try:
            runtime_soak.validate(*soak)
        except ValueError as exc:
            parser.error(str(exc))
    elif args.warmup_seconds is not None or args.sample_seconds is not None:
        parser.error("warmup and sample intervals require --soak-seconds")

    def terminate(signum, frame):
        # Unwind run_once so an interrupted long test cannot leave an idle child.
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    build(args.out.resolve(), args.cycles, args.expect_arch, soak, args.progress_jsonl)
