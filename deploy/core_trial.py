"""Isolated trial. Read a pinned distribution on stdin, never load gateway data."""
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import selectors
import socket
import subprocess
import sys
import tarfile
import tempfile

VERSION = "1.9.186-experimental.1"
BINARIES = {
    "amd64": ("1c8c37c89899feeead636d7c6a3aabd2da13e5ab4a64547b893069f1f727701b",
              "3e9dcd99ffad44c96f3f1633df59f602fe8bce3101af11b5e5c02b02eb0bdaed"),
    "arm64": ("87c9f12fd357c79559db09deec83b0723a85119346a790514116c0312af3af0a",
              "3c8c5d532f21a019ff42b9d107562b500750a97fdf0d843431b32398880879aa"),
}


def require(ok):
    if not ok:
        raise ValueError("invalid trial result")


def binaries(stream, directory, arch):
    names = ("vpnguard-core", "vpnguard-core-pilot")
    prefix = f"vpnguard-linux-{VERSION}-{arch}/"
    wanted = {prefix + n: (directory/n, h) for n, h in zip(names, BINARIES[arch])}
    with tarfile.open(fileobj=stream, mode="r|gz") as tar:
        for item in tar:
            if item.name not in wanted:
                continue
            path, digest = wanted.pop(item.name)
            require(item.isreg() and 0 < item.size <= 24 * 1024 * 1024)
            with tar.extractfile(item) as source, path.open("xb") as dest:
                sha = hashlib.sha256()
                while chunk := source.read(65536):
                    sha.update(chunk)
                    dest.write(chunk)
            require(path.stat().st_size == item.size and sha.hexdigest() == digest)
            path.chmod(0o500)
    require(not wanted)
    return tuple(directory/name for name in names)


def routes():
    # Two artificial clients. Check both sides of address and port boundaries.
    profiles, cases = [], []
    for i in range(2):
        member = dict(Client=f"c{i}", Ingress="copy")
        default = "direct" if i == 0 else "block"
        rule = dict(ID="r0_tcp", Source="legacy", Priority=1, Client="", Ingress="",
                    Class="", Direction="out", Protocol="tcp", Src="0.0.0.0/0",
                    Dst="198.51.100.0/24", FirstPort=8000, LastPort=8099,
                    Target=dict(Action="block", Exit="", Reserve=""))
        profiles.append(dict(Fence=dict(Scope=f"p{i}", Base=0, Generation=1, Epoch=1),
                             Members=[member], Rules=[rule] if i == 0 else [],
                             Default=dict(Action=default, Exit="", Reserve="")))
        addrs = ["0.0.0.0", "255.255.255.255"]
        ports = [1, 65535]
        if i == 0:
            addrs += ["198.51.99.255", "198.51.100.0", "198.51.100.1", "198.51.100.254",
                      "198.51.100.255", "198.51.101.0"]
            ports += [7999, 8000, 8099, 8100]
        for proto in ("tcp", "udp"):
            for dst in addrs:
                for port in ports:
                    match = i == 0 and proto == "tcp" and dst.startswith("198.51.100.") and 8000 <= port <= 8099
                    flow = dict(Member=member, Class="", Direction="out", Protocol=proto,
                                Src="192.0.2.1", Dst=dst, DstPort=port)
                    cases.append(dict(Index=i, Flow=flow, Action="block" if match else default,
                                      RuleID="r0_tcp" if match else ""))
    require(len(cases) == 104)
    return dict(Profiles=profiles, Cases=cases)


def check_fleet(exe, root, opts):
    with subprocess.Popen([exe, "--pilot-fleet", root], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, **opts) as proc:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                require(sel.select(12))
            ready = proc.stdout.readline(4096)
            proc.terminate()
            stopped, _ = proc.communicate(timeout=10)
            require(proc.returncode == 0)
            for state, line in (("ready", ready), ("stopped", stopped)):
                expect = [dict(scope="home", revision=1, generation=2),
                          dict(scope="office", revision=1, generation=2)]
                require(json.loads(line) == dict(schema="vpnguard.core-fleet.v1", state=state, profiles=expect))
        finally:
            if proc.poll() is None:
                proc.kill()


def trial(stream):
    stage = "isolation"
    try:
        require(os.geteuid() != 0 and os.getegid() != 0 and 0 not in os.getgroups())
        for family in (socket.AF_INET, socket.AF_UNIX):
            try:
                with socket.socket(family, socket.SOCK_STREAM):
                    return "isolation"
            except OSError as exc:
                require(exc.errno == errno.EPERM)
        arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
        os.umask(0o077)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            stage = "archive"
            core, pilot = binaries(stream, work, arch)
            opts = dict(cwd=work, env={"TMPDIR": tmp, "GOMAXPROCS": "2"}, stderr=subprocess.DEVNULL)

            def run(*args, data=b""):
                return subprocess.run(args, input=data, stdout=subprocess.PIPE, check=True,
                                      timeout=30, **opts).stdout

            stage = "runtime"
            for exe in (core, pilot):
                rows = [json.loads(line) for line in run(exe, "--check").splitlines()]
                require(rows == [dict(schema="vpnguard.core-runtime.v1", mode="isolated", state=s)
                                 for s in ("ready", "stopped")])
            stage = "profiles"
            raw = json.dumps([f"p{i:02d}" for i in range(64)], separators=(",", ":")).encode()
            require(run(pilot, "--pilot-check-profiles", data=raw) ==
                    f"vpnguard.profile-copy.v1 64 {hashlib.sha256(raw).hexdigest()}\n".encode())
            stage = "routes"
            raw = json.dumps(routes(), separators=(",", ":")).encode()
            require(run(pilot, "--pilot-check-routes", data=raw) ==
                    f"vpnguard.route-copy.v1 2 104 {hashlib.sha256(raw).hexdigest()}\n".encode())
            stage = "reopen"
            root = work/"fleet"
            run(pilot, "--pilot-fleet-init", root, "home", "office")
            for scope, parallel in (("home", "4"), ("home", "4"), ("office", "3")):
                run(pilot, "--pilot-fleet-set", root, scope, "0", parallel, "50", "operation-"+scope)
            check_fleet(pilot, root, opts)
            check_fleet(pilot, root, opts)
            stage = "cleanup"
        return "passed"
    except (OSError, KeyError, ValueError, EOFError, tarfile.TarError, subprocess.SubprocessError):
        return stage


if __name__ == "__main__":
    result = trial(sys.stdin.buffer)
    print(result, flush=True)
    sys.exit(0 if result == "passed" else 1)
