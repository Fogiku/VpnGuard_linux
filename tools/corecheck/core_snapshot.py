#!/usr/bin/env python3
"""Offline inventory of VpnGuard Linux. Only sanitized aggregates go to stdout."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import selectors
import stat
import subprocess
import time

REFERENCE = {
    "amd64": "9c6881b33ef58b348c76b2e86de41f9339c89089353dfdb3933871529b8ab07d",
    "arm64": "d8dbd6c7c0b6db08894f0ac5ac32d65e92281dbefa6c185ab3789cf0f007d60d",
}
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "SYSTEMD_COLORS": "0"}
LIMIT = 4 << 20
JOURNALS = ("routes", "netplan", "release", "wg")
TIMERS = ("routes", "netplan", "update")


def command(*args):
    """Bound local command output and runtime. Never forward diagnostics."""
    deadline = time.monotonic() + 5
    output = bytearray()
    with subprocess.Popen(args, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc, selectors.DefaultSelector() as poll:
        try:
            poll.register(proc.stdout, selectors.EVENT_READ)
            while poll.select(max(0, deadline - time.monotonic())):
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    if proc.wait(timeout=max(0, deadline - time.monotonic())):
                        raise OSError("command failed")
                    return output.decode("utf-8")
                output.extend(chunk)
                if len(output) > LIMIT or time.monotonic() >= deadline:
                    break
            raise OSError("limit")
        finally:
            if proc.poll() is None:
                proc.kill()


def probe(read):
    try:
        return read()
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired, RecursionError):
        return None


def digest(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 256 << 20:
            raise ValueError()
        value = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            chunk = handle.read(min(1 << 20, remaining))
            if not chunk:
                raise ValueError()
            value.update(chunk)
            remaining -= len(chunk)
        after = path.stat()
        if not os.path.samestat(before, after) or before.st_mtime_ns != after.st_mtime_ns:
            raise ValueError()
        return value.hexdigest()


def service_pid():
    pid = int(command("systemctl", "show", "vpnguard.service", "--property=MainPID", "--value"))
    if pid < 0:
        raise ValueError()
    return pid


def service_options(argv):
    # Recognize the daemon flags only. Do not follow arbitrary paths supplied
    # by a process or include arguments in the report.
    args = iter(argv)
    sim, directory = False, ""
    for arg in args:
        name, sep, value = arg.partition("=")
        if name in ("--data", "-data", "--listen", "-listen"):
            if not sep:
                value = next(args, None)
                if value is None:
                    raise ValueError()
            if name.endswith("data"):
                directory = value
        elif name in ("--sim", "-sim"):
            if sep and value.lower() not in ("true", "t", "1", "false", "f", "0"):
                raise ValueError()
            sim = not sep or value.lower() in ("true", "t", "1")
        elif arg == "--":
            break
        else:
            raise ValueError()
    return sim, Path(directory or ("data-sim" if sim else "/var/lib/vpnguard"))


def check_data(process, data):
    raw = (process / "cmdline").read_bytes()
    if not raw.endswith(b"\0") or len(raw) <= 1:
        raise ValueError()
    sim, folder = service_options(raw[:-1].decode().split("\0")[1:])
    base = process / "root" if folder.is_absolute() else process / "cwd"
    relative = folder.relative_to("/") if folder.is_absolute() else folder
    if ".." in relative.parts:
        raise ValueError()
    # Compare inodes across the service and collector mount namespaces.
    return {"simulated": sim, "dataMatches": probe(lambda: data.samefile(base / relative))}


def live_binary(data):
    pid = service_pid()
    if pid == 0:
        return {"activePid": False, "sha256": None}
    path = Path("/proc") / str(pid) / "exe"
    before = path.stat()
    sha = digest(path)
    options = probe(lambda: check_data(path.parent, data))
    if pid != service_pid() or not os.path.samestat(before, path.stat()):
        raise ValueError("process changed")
    return {"activePid": True, "sha256": sha, "options": options}


def timers():
    lines = command("systemctl", "list-units", "--type=timer", "--state=active,activating",
                    "--plain", "--no-pager", "--no-legend", "vpnguard-*.timer")
    counts = dict.fromkeys((*TIMERS, "other"), 0)
    for line in lines.splitlines():
        if not line.strip():
            continue
        name = line.split()[0]
        if not name.startswith("vpnguard-") or not name.endswith(".timer"):
            raise ValueError()
        key = next((k for k in TIMERS if name.startswith("vpnguard-" + k + "-")), "other")
        counts[key] += 1
    return counts


def journals(directory):
    names = set(os.listdir(directory))
    return {k: k + "-pending.json" in names for k in JOURNALS}


def ip_count(*args):
    rows = json.loads(command("ip", "-j", *args))
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError()
    return len(rows)


def nft_tables():
    items = json.loads(command("nft", "-j", "list", "tables"))["nftables"]
    if not isinstance(items, list) or any(not isinstance(i, dict) for i in items):
        raise ValueError()
    tables = [i["table"] for i in items if "table" in i]
    return {"total": len(tables), "inetVpnGuard": any(
        t["family"] == "inet" and t["name"] == "vpnguard" for t in tables)}


def nic_inventory():
    # Do not export interface names, addresses, PCI paths or serial numbers.
    rows = []
    for path in Path("/sys/class/net").iterdir():
        if not (path / "device").exists():
            continue
        driver = probe(lambda: (path / "device/driver").resolve(strict=True).name)
        rows.append({
            "driver": driver if driver in {"igc", "igb", "e1000e", "ixgbe", "i40e", "ice",
                                           "r8169", "r8125", "r8152", "virtio_net"} else "other",
            "rxQueues": len(list((path / "queues").glob("rx-*"))),
            "txQueues": len(list((path / "queues").glob("tx-*"))),
            "mtu": probe(lambda: int((path / "mtu").read_text())),
        })
    return sorted(rows, key=lambda item: json.dumps(item, sort_keys=True))


def snapshot(data):
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine(), "other")
    release = re.match(r"\d+\.\d+(?:\.\d+)?", platform.release())
    installed = probe(lambda: digest(Path("/usr/local/bin/vpnguard")))
    live = probe(lambda: live_binary(data))
    options = (live or {}).get("options") or {}
    running = live and live["sha256"]
    network = {"links": probe(lambda: ip_count("link", "show")), "nftTables": probe(nft_tables)}
    for family in ("4", "6"):
        network["ipv" + family] = {
            "rules": probe(lambda: ip_count("-" + family, "rule", "show")),
            "routes": probe(lambda: ip_count("-" + family, "route", "show", "table", "all")),
        }
    return {
        "schema": "vpnguard.inventory.v1",
        "capturedUtc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "arch": arch, "kernel": release[0] if release else None,
        "intelN200": probe(lambda: bool(re.search(r"\bIntel\b.*\bN200\b", Path("/proc/cpuinfo").read_text()))),
        "logicalCPUs": os.cpu_count(), "nics": probe(nic_inventory),
        "installedSha256": installed, "service": live,
        "sameBinary": running == installed if running and installed else None,
        "runningMatches1_9_173": running == REFERENCE[arch] if running and arch in REFERENCE else None,
        "activeTimers": probe(timers),
        "pendingFiles": probe(lambda: journals(data)) if options.get("dataMatches") else None,
        "network": network,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=Path("/var/lib/vpnguard"))
    print(json.dumps(snapshot(parser.parse_args().data), indent=2))
