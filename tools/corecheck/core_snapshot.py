#!/usr/bin/env python3
"""Offline inventory of VpnGuard Linux. Separate local name lookup from exportable aggregates."""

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
DEADLINE = None
TIMERS = ("routes", "netplan", "update")


def command(*args):
    """Bound local command output and runtime. Never forward diagnostics."""
    now = time.monotonic()
    deadline = min(now + (1 if args[0] == "ethtool" else 4), DEADLINE or now + 5)
    if now >= deadline:
        raise OSError("budget")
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
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.TimeoutExpired, RecursionError):
        return None


def digest(path, nofollow=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | (os.O_NOFOLLOW if nofollow else 0)), "rb") as handle:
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


def process_nnp(process):
    line = re.search(r"^NoNewPrivs:[ \t]*([01])$", (process / "status").read_text(), re.M)
    return line[1] == "1" if line else None


def process_sandbox(process):
    text = (process / "status").read_text()
    mask = re.search(r"^CapEff:[ \t]*([a-fA-F0-9]{1,16})$", text, re.M)
    mode = re.search(r"^Seccomp:[ \t]*([012])$", text, re.M)
    return {"seccomp": int(mode[1]) if mode else None,
            "effective": {name: bool(int(mask[1], 16) & (1 << bit))
                          for name, bit in (("netAdmin", 12), ("netRaw", 13), ("sysAdmin", 21),
                                            ("perfmon", 38), ("bpf", 39))} if mask else None}


def live_binary(data):
    pid = service_pid()
    if pid == 0:
        return {"activePid": False, "sha256": None}
    path = PROC / str(pid) / "exe"
    before = path.stat()
    sha = digest(path)
    options = probe(lambda: check_data(path.parent, data))
    sandbox = probe(lambda: process_sandbox(path.parent))
    nnp = probe(lambda: process_nnp(path.parent))
    if pid != service_pid() or not os.path.samestat(before, path.stat()):
        raise ValueError("process changed")
    return {"activePid": True, "sha256": sha, "options": options, "noNewPrivs": nnp, "sandbox": sandbox}


def properties(unit, keys):
    raw = command("systemctl", "show", unit, "--property=" + ",".join(keys), "--no-pager")
    return dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)


def service_action(props):
    # systemd may include arguments and credentials. Only return fixed categories.
    raw = props.get("ExecStart", "")
    path = re.search(r"(?:^|\{\s*)path=([^\s;]+)", raw)
    if not path:
        return None
    exe = Path(path[1]).name
    if exe in {"python", "python3"}:
        match = re.search(r"argv\[\]=\S+\s+(?:-[IBu]+\s+)*(\S+)", raw)
        if match:
            name = Path(match[1]).name
            return {"route-guard.py": "routeGuard", "route_guard.py": "routeGuard",
                    "guarded_update.py": "updateGuard", "repository_install.py": "installer"}.get(name, "python")
        return "python"
    return {"ip": "routing", "nft": "firewall", "systemctl": "serviceControl",
            "vpnguard": "agent", "meduzavpnd": "meduza", "wg-quick": "wireguard",
            "bash": "shell", "sh": "shell", "dash": "shell"}.get(exe, "other")


def recovery_summary(directory, counts, pending, expected):
    def helper():
        path = directory / "route-guard.py"
        try:
            meta = path.lstat()
        except FileNotFoundError:
            return "absent"
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > 1 << 20:
            return "unexpected"
        return "matches" if digest(path, nofollow=True) == expected else "different"

    checks = {"routeHelper": probe(helper) if expected else None, "pairs": None}
    if counts is None or pending is None:
        return checks
    pairs = {}
    for key, journal in (("routes", "routes"), ("netplan", "netplan"), ("update", "release")):
        n = counts[key]
        if n > 1:
            pairs[key] = "multipleTimers"
        elif n:
            pairs[key] = "bothSeen" if pending[journal] else "timerOnly"
        else:
            pairs[key] = "journalOnly" if pending[journal] else "idle"
    checks["pairs"] = pairs
    return checks


def execution_signals(props):
    # Only literal argument hints. Do not read or execute arbitrary scripts.
    text = " ".join(props.get(k, "") for k in ("ExecStartPre", "ExecStart", "ExecStartPost"))
    queues = sorted({int(m) for m in re.findall(r"(?:^|\s)--qnum(?:=|\s+)(200|208)(?=\s|$)", text)})
    return {"queueArguments": queues,
            "nftMention": bool(re.search(r"(?:^|[\s=/])nft(?:\s|$)", text)),
            "systemctlMention": bool(re.search(r"(?:^|[\s=/])systemctl(?:\s|$)", text)),
            "networkRecoveryName": {"network", "recovery"} <= set((executable_hints(props) or {}).get("tokens", []))}


def service_summary(unit):
    props = properties(unit, ["ActiveState", "LoadState", "User", "NoNewPrivileges", "CapabilityBoundingSet",
                              "Result", "Type", "ExecMainStartTimestampMonotonic", "ExecStart",
                              "FragmentPath", "DropInPaths", "NeedDaemonReload", "ExecStartPre", "ExecStartPost"])
    if props.get("LoadState") != "loaded":
        return None
    user = props.get("User")
    caps = props.get("CapabilityBoundingSet")
    kind = props.get("Type")
    started = props.get("ExecMainStartTimestampMonotonic", "")
    result = props.get("Result")
    fragment = props.get("FragmentPath", "")
    return {"signals": execution_signals(props), "actionHint": service_action(props), "executableHints": executable_hints(props),
            "unitSource": next((k for k in ("run", "etc", "usr", "lib") if fragment.startswith("/" + k + "/")), None),
            "hasOverrides": bool(props["DropInPaths"]) if "DropInPaths" in props else None,
            "reloadNeeded": {"yes": True, "no": False}.get(props.get("NeedDaemonReload")),
            "type": kind if kind in ("oneshot", "notify", "simple", "exec", "forking", "dbus") else None,
            "startedSinceBoot": int(started) > 0 if re.fullmatch(r"[0-9]{1,20}", started) else None,
            "systemdResult": result if result in ("success", "exit-code", "signal", "timeout", "oom-kill",
                                                 "start-limit-hit", "resources", "protocol", "core-dump") else None,
            "active": props.get("ActiveState") == "active" if "ActiveState" in props else None,
            "root": user in ("", "root", "0") if user is not None else None,
            "noNewPrivileges": {"yes": True, "no": False}.get(props.get("NoNewPrivileges")),
            "netAdminBound": "cap_net_admin" in caps.lower().split() if caps is not None else None}


def privilege_sources():
    # Report explicit simple directives only. Effective values come from
    # systemd and /proc; a unit file can also contain unrelated secrets.
    source = None
    section = ""
    values = {"unit": None, "override": None, "unitRead": False, "overridesRead": 0}
    for line in command("systemctl", "cat", "vpnguard.service", "--no-pager").splitlines():
        if line.startswith("# /"):
            source = ("unit" if line.endswith("/vpnguard.service") else
                      "override" if line.endswith(".conf") else None)
            section = ""
            if source == "unit":
                values["unitRead"] = True
            elif source == "override":
                values["overridesRead"] += 1
        if line.strip().startswith("["):
            section = line.strip()
        key, sep, val = line.partition("=")
        if source and section == "[Service]" and sep and key.strip() == "NoNewPrivileges":
            values[source] = {"on": True, "yes": True, "true": True, "1": True,
                              "off": False, "no": False, "false": False, "0": False}.get(val.strip().lower())
    return values


def role_tokens(name):
    parts = set(re.split("[^a-z0-9]+", name.lower()))
    return sorted(parts.intersection({"meduza", "meduzavpn", "wireguard", "wg", "awg", "vpn", "zapret",
                                      "zapret2", "nfqws", "nfqws2", "nft", "routes", "route", "routing",
                                      "netplan", "dns", "wan", "lan", "network", "egress", "queue", "update",
                                      "boot", "health", "watchdog", "firewall", "backup", "recovery"}))


def executable_hints(props):
    match = re.search(r"(?:^|\{\s*)path=([^\s;]+)", props.get("ExecStart", ""))
    if not match:
        return None
    exe = Path(match[1])
    return {"local": Path("/usr/local") in exe.parents, "tokens": role_tokens(exe.name)}


def timer_summary(unit):
    props = properties(unit, ["Triggers", "Transient", "FragmentPath", "TimersCalendar", "TimersMonotonic"])
    path = props.get("FragmentPath", "")
    service = props.get("Triggers", "")
    linked = re.fullmatch(r"vpnguard-[\w.-]{1,220}\.service", service)
    purpose = next((role for role in (*TIMERS, "timer-probe", "cleanup", "backup", "health", "maintenance")
                    if unit.startswith(("vpnguard-" + role + "-", "vpnguard-" + role + "."))), "unknown")
    if unit == "vpnguard-install-logs.timer":
        purpose = "legacy-install-logs"
    for word in ("watchdog", "monitor", "restart", "refresh", "sync", "rotate", "recovery", "check"):
        if purpose == "unknown" and word in unit[:-6].split("-"):
            purpose = word
    return {"calendar": bool(props["TimersCalendar"]) if "TimersCalendar" in props else None,
            "monotonic": bool(props["TimersMonotonic"]) if "TimersMonotonic" in props else None,
            "roleHint": purpose, "unitHints": role_tokens(unit), "transient": {"yes": True, "no": False}.get(props.get("Transient")),
            "source": next((k for k in ("run", "etc", "usr", "lib") if path.startswith("/" + k + "/")), None),
            "pairedService": service == unit[:-6] + ".service" if service else None,
            "service": probe(lambda: service_summary(service)) if linked else None}


def timers(local=None):
    lines = command("systemctl", "list-units", "--type=timer", "--state=active,activating",
                    "--plain", "--no-pager", "--no-legend", "vpnguard-*.timer")
    counts = dict.fromkeys((*TIMERS, "other"), 0)
    details = []
    for line in lines.splitlines():
        if not line.strip():
            continue
        name = line.split()[0]
        if not name.startswith("vpnguard-") or not name.endswith(".timer"):
            raise ValueError()
        key = next((k for k in TIMERS if name.startswith("vpnguard-" + k + "-")), "other")
        counts[key] += 1
        if (len(details) if local is None else len(local)) < 8 and re.fullmatch(r"vpnguard-[\w.-]{1,220}\.timer", name):
            if local is not None:
                triggers = probe(lambda: properties(name, ["Triggers"])) or {}
                target = triggers.get("Triggers", "")
                suffix = " → " + target if re.fullmatch(r"vpnguard-[a-zA-Z0-9_.-]{1,220}\.service", target) else ""
                local.append("Timer · " + name + suffix)
            else:
                details.append(probe(lambda: timer_summary(name)))
    return counts, details


def journals(directory):
    names = set(os.listdir(directory))
    return {k: k + "-pending.json" in names for k in JOURNALS}


def ip_count(*args):
    rows = json.loads(command("ip", "-j", *args))
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError()
    return len(rows)


def queue_readings():
    # The second field is a netlink port ID. Compare locally, never export it.
    queues = {}
    with (PROC / "net/netfilter/nfnetlink_queue").open() as handle:
        for line in handle:
            fields = line.split()
            if len(fields) < 8 or len(queues) >= 4096:
                raise ValueError()
            num, port, depth, _, _, kernel, user, seq = map(int, fields[:8])
            if num in queues or not 0 <= num <= 65535 or min(port, depth, kernel, user, seq) < 0:
                raise ValueError()
            queues[num] = (port, depth, kernel, user, seq)
    return queues


def netlink_sockets(ports):
    # A port ID is not a PID. Only NETLINK_NETFILTER (12) in our namespace.
    sockets = {}
    with (PROC / "net/netlink").open() as handle:
        for index, line in enumerate(handle):
            if index > 16384:
                raise ValueError()
            fields = line.split()
            if len(fields) >= 10 and fields[1] == "12" and int(fields[2]) in ports:
                inode = int(fields[9])
                if inode > 0:
                    sockets[f"socket:[{inode}]"] = int(fields[2])
    return sockets


def listener_group(text):
    # Prefer the unified hierarchy. Never pass arbitrary cgroup paths to systemctl.
    legacy = None
    for line in (text or "").splitlines():
        if line.startswith("0::"):
            return line[3:]
        if re.match(r"^\d+:name=systemd:", line):
            legacy = line.split(":", 2)[-1]
    return legacy


def nft_table_mentions(props):
    # Compare literal table references locally. Unit arguments can contain secrets.
    refs = set()
    for key in ("ExecStartPre", "ExecStart", "ExecStartPost", "ExecStop", "ExecStopPost"):
        text = props.get(key, "")
        if re.search(r"(?:^|[\s=/])nft(?:\s|$)", text):
            refs.update(re.findall(r"\b(?:table|chain|rule|set|element)\s+inet\s+([a-zA-Z0-9_.-]{1,128})(?=[\s;}]|$)", text))
    return refs


def listener_unit(group, refs=None):
    if not group or not group.startswith("/"):
        return None
    if group.endswith(".scope"):
        return {"kind": "scope"}
    unit = group.rsplit("/", 1)[-1]
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@:-]{0,215}\.service", unit):
        return {"kind": "unknown"}
    result = {"kind": "service", "unitHints": role_tokens(unit), "verified": False}
    props = probe(lambda: properties(unit, ["ControlGroup", "FragmentPath", "TriggeredBy",
                                            "LoadState", "ExecStart", "Transient", "UnitFileState", "DropInPaths", "NoNewPrivileges",
                                            "ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost", "PartOf", "RequiredBy", "WantedBy"]))
    if not props or props.get("ControlGroup") != group or props.get("LoadState") != "loaded":
        return result
    fragment = props.get("FragmentPath", "")
    triggers = props.get("TriggeredBy")
    timers = [t for t in (triggers or "").split() if t.endswith(".timer")]
    if refs is not None:
        refs.update(nft_table_mentions(props))
    state = props.get("UnitFileState")
    result.update(verified=True, signals=execution_signals(props),
                  linkedToAgent=any("vpnguard.service" in props.get(k, "").split() for k in ("PartOf","RequiredBy","WantedBy"))
                      if any(k in props for k in ("PartOf","RequiredBy","WantedBy")) else None,
                  unitState=state if state in ("enabled", "enabled-runtime", "disabled", "static", "masked", "generated", "transient") else None,
                  overrides=bool(props["DropInPaths"]) if "DropInPaths" in props else None,
                  noNewPrivileges={"yes": True, "no": False}.get(props.get("NoNewPrivileges")),
                  vpnguardPrefix=unit.startswith("vpnguard-"),
                  source=next((x for x in ("etc", "run", "usr", "lib") if fragment.startswith("/"+x+"/")), None),
                  transient={"yes": True, "no": False}.get(props.get("Transient")),
                  executableHints=executable_hints(props),
                  timerLinked=bool(timers) if triggers is not None else None,
                  timerHints=[role_tokens(t) for t in timers[:4]])
    return result


def listener_hints(after, local=None, mentions=None):
    # Do not export PIDs, inodes, paths, command lines or arbitrary unit names.
    numbers = sorted(n for n, reading in after.items() if reading[0])
    if not numbers:
        return None
    selected = sorted(numbers, key=lambda n: (n not in (200, 208), n))[:16]
    ports = {after[n][0] for n in selected}
    sockets = netlink_sockets(ports)
    found = {port: set() for port in ports}
    end = min(time.monotonic() + 0.6, DEADLINE or float("inf"))
    partial = len(selected) != len(numbers)
    scanned = 0
    known = {"nfqws", "nfqws2", "meduzavpnd", "vpnguard", "suricata", "snort", "python3"}
    for process in PROC.iterdir():
        if not process.name.isdecimal():
            continue
        if scanned >= 32768 or time.monotonic() >= end:
            partial = True
            break
        try:
            for fd in (process / "fd").iterdir():
                scanned += 1
                if scanned >= 32768 or time.monotonic() >= end:
                    partial = True
                    break
                port = sockets.get(probe(lambda: os.readlink(fd)))
                if port is None:
                    continue
                exe = probe(lambda: Path(os.readlink(process / "exe")).name)
                group = listener_group(value(process / "cgroup"))
                if sockets.get(probe(lambda: os.readlink(fd))) == port:
                    found[port].add((exe if exe in known else "other", group))
                else:
                    partial = True
        except FileNotFoundError:
            continue
        except OSError:
            partial = True
    # Limit systemd lookups to the two queues under investigation.
    units, references = {}, {}
    for n in selected:
        hints = found[after[n][0]]
        if n in (200, 208) and len(hints) == 1:
            _, group = next(iter(hints))
            if group and group not in units:
                units[group] = listener_unit(group, references.setdefault(group, set()))
    # Suppress identities if either mapping changed during the scan.
    if sockets != netlink_sockets(ports):
        return None
    final = queue_readings()
    rows = []
    for n in selected:
        port = after[n][0]
        if n not in final or final[n][0] != port:
            partial = True
            continue
        hints = found[port]
        row = {"number": n, "processHint": None, "managedService": None}
        if len(hints) == 1:
            row["processHint"], group = next(iter(hints))
            if group:
                row["managedService"] = group.endswith("/vpnguard-nfqws2.service")
            if group in units:
                row["service"] = units[group]
                if mentions is not None and n in (200, 208) and (units[group] or {}).get("verified"):
                    mentions[n] = references[group]
                if local is not None and (units[group] or {}).get("verified"):
                    local.append("NFQUEUE " + str(n) + " · " + group.rsplit("/", 1)[-1])
        elif hints:
            row["processHint"] = "multiple"
        rows.append(row)
    return {"partial": partial, "queues": rows}


def queue_status(num, before, after):
    if after is None or num is None:
        return None
    current = after.get(num)
    if not current or not current[0]:
        return {"bound": False}
    port, depth, kernel, user, seq = current
    result = {"bound": True, "depth": depth, "dropsDelta": None, "sequenceDelta": None}
    old = (before or {}).get(num)
    if old and port == old[0] and kernel >= old[2] and user >= old[3] and seq >= old[4]:
        result.update(dropsDelta=kernel - old[2] + user - old[3], sequenceDelta=seq - old[4])
    return result


HOOKS = {"prerouting", "input", "forward", "output", "postrouting", "ingress", "egress"}


def queue_detail(queue, chain, before, after):
    # Ranges or computed selectors cannot be attributed to a single queue.
    queue = queue if isinstance(queue, dict) else {}
    num = queue.get("num")
    if type(num) is not int or not 0 <= num <= 65535:
        num = None
    hook, priority = chain.get("hook"), chain.get("prio")
    return {"number": num, "hook": hook if hook in HOOKS else None,
            "priority": priority if type(priority) is int else None,
            "listener": queue_status(num, before, after)}


def nft_evidence(before=None, after=None, local=None, mentions=None):
    # Terse mode omits set contents. Discard names, expressions, comments and addresses.
    objects = json.loads(command("nft", "-j", "-t", "list", "ruleset"))["nftables"]
    tables, chains = {}, {}
    for obj in objects:
        chain = obj.get("chain")
        if chain and chain.get("family") == "inet":
            chains[chain["table"], chain["name"]] = chain
        table = obj.get("table")
        if not table or table["family"] != "inet":
            continue
        name = table["name"]
        if name in {"vpnguard", "vpnguard_ingress", "vpnguard_zapret_probe"} or name.startswith("vpnguard_boot_"):
            continue
        if len(tables) >= 16:
            return {"truncated": True, "tables": []}
        hint = "unknown"
        for token, label in (("meduza", "meduza"), ("vpnguard", "vpnguard"), ("wg-quick", "wireguard"),
                             ("firewalld", "firewalld"), ("docker", "docker"), ("tailscale", "tailscale"),
                             ("zapret", "zapret"), ("nfqws", "nfqws")):
            if name.lower().startswith(token):
                hint = label
                break
        tables[name] = {"nameHint": hint, "hooks": [], "rules": 0, "packetMarkWrites": 0,
                        "connectionMarkWrites": 0, "queueRules": 0, "queues": [], "queuesTruncated": False}
    for obj in objects:
        item = obj.get("chain") or obj.get("rule")
        if not item or item.get("family") != "inet":
            continue
        row = tables.get(item.get("table"))
        if row is None:
            continue
        hook = item.get("hook")
        if hook in HOOKS:
            if hook not in row["hooks"]:
                row["hooks"].append(hook)
        if "rule" in obj:
            row["rules"] += 1
            for expr in item.get("expr", []):
                if not isinstance(expr, dict):
                    continue
                key = (expr.get("mangle") or {}).get("key")
                if key == {"meta": {"key": "mark"}}:
                    row["packetMarkWrites"] += 1
                elif key == {"ct": {"key": "mark"}}:
                    row["connectionMarkWrites"] += 1
                if "queue" in expr:
                    row["queueRules"] += 1
                    if len(row["queues"]) < 8:
                        chain = chains.get((item["table"], item.get("chain")), {})
                        row["queues"].append(queue_detail(expr["queue"], chain, before, after))
                    else:
                        row["queuesTruncated"] = True
    if local is not None:
        for name, item in tables.items():
            if re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", name):
                numbers = sorted({str(q["number"]) for q in item["queues"] if q["number"] is not None})
                local.append("inet · " + name + (" · NFQUEUE " + ", ".join(numbers) if numbers else ""))
    if mentions:
        for name, row in tables.items():
            row["unitMentions"] = [n for n in (200, 208) if name in mentions.get(n, set())]
    return {"truncated": False, "tables": list(tables.values())}


def nft_tables():
    items = json.loads(command("nft", "-j", "list", "tables"))["nftables"]
    if not isinstance(items, list) or any(not isinstance(i, dict) for i in items):
        raise ValueError()
    tables = [i["table"] for i in items if "table" in i]
    roles = dict.fromkeys(("policy", "ingress", "boot", "probe", "other"), 0)
    other = {}
    for table in tables:
        name = table["name"]
        role = "other"
        if table["family"] == "inet" and isinstance(name, str):
            role = {"vpnguard": "policy", "vpnguard_ingress": "ingress",
                    "vpnguard_zapret_probe": "probe"}.get(name, "other")
            if name.startswith("vpnguard_boot_"):
                role = "boot"
        roles[role] += 1
        if role == "other":
            family = table["family"] if table["family"] in ("ip", "ip6", "inet", "arp", "bridge", "netdev") else "other"
            # Hint only. A table name cannot attest the writer.
            hint = name if name in ("filter", "nat", "raw", "mangle", "security", "firewalld", "docker-bridges") else "unknown"
            if isinstance(name, str) and name.startswith("wg-quick-"):
                hint = "wg-quick"
            key = family + "/" + hint
            other[key] = other.get(key, 0) + 1
    return {"otherHints": other, "total": len(tables), "inetVpnGuard": bool(roles["policy"]), "roleHints": roles}


SYS = Path("/sys")
PROC = Path("/proc")
OFFLOADS = ("rx-checksumming", "tx-checksumming", "tcp-segmentation-offload",
            "generic-segmentation-offload", "generic-receive-offload",
            "large-receive-offload", "rx-hashing", "hw-tc-offload")
CONFIG = ("BPF", "BPF_SYSCALL", "BPF_JIT", "DEBUG_INFO_BTF", "XDP_SOCKETS",
          "NET_CLS_BPF", "NET_ACT_BPF", "NET_SCH_INGRESS", "NF_TABLES",
          "NF_FLOW_TABLE", "NF_CONNTRACK", "NETFILTER_NETLINK_QUEUE")


def value(path):
    return probe(lambda: path.read_text().strip())


def number(path):
    n = probe(lambda: int(path.read_text()))
    return n if n is not None and n >= 0 else None


def activity_counters():
    cpus = {}
    for line in (PROC / "stat").read_text().splitlines():
        fields = line.split()
        if len(fields) < 9 or not re.fullmatch(r"cpu[0-9]{1,5}", fields[0]):
            continue
        # Guest and guest_nice are already counted in user and nice.
        cpus[int(fields[0][3:])] = tuple(map(int, fields[1:9]))
        if len(cpus) == 64:
            break
    return cpus


def cpu_sample():
    before = activity_counters()
    if not before:
        return None
    start = time.monotonic()
    time.sleep(1)
    after = activity_counters()
    duration = time.monotonic() - start
    rows = []
    for cpu, old in before.items():
        if cpu not in after:
            continue
        delta = [b - a for a, b in zip(old, after[cpu])]
        total = sum(delta)
        if min(delta) < 0 or total == 0:
            continue
        rows.append({"cpu": cpu, "busyPct": round(100 * (total - delta[3] - delta[4]) / total, 1),
                     "softirqPct": round(100 * delta[6] / total, 1)})
    return {"durationMs": round(duration * 1000), "cores": rows} if rows else None


def intel_model(model, sku):
    if not model:
        return None
    return bool(re.search(r"\bIntel\b.*\b" + re.escape(sku) + r"\b", model, re.I))


def cpu_info():
    text = value(PROC / "cpuinfo") or ""
    match = re.search(r"^model name\s*:\s*([a-zA-Z0-9 @+_.()/,-]{1,100})$", text, re.M)
    model = " ".join(match[1].split()) if match else None
    flags = re.search(r"^flags\s*:\s*(.*)$", text, re.M)
    freqs = [float(f) for f in re.findall(r"^cpu MHz\s*:\s*(\d{1,6}(?:\.\d+)?)$", text, re.M)]
    result = {"model": model, "hypervisorFlag": "hypervisor" in flags[1].split() if flags else None,
              "sampleMHzMin": min(freqs, default=None), "sampleMHzMax": max(freqs, default=None)}
    policies = list((SYS / "devices/system/cpu/cpufreq").glob("policy[0-9]*"))
    for field, file, agg in (("minMHz", "cpuinfo_min_freq", min), ("maxMHz", "cpuinfo_max_freq", max)):
        result[field] = agg((n / 1000 for p in policies if (n := number(p / file))), default=None)
    current = [n / 1000 for p in policies if (n := number(p / "scaling_cur_freq"))]
    if current:
        result.update(sampleMHzMin=min(current), sampleMHzMax=max(current))
    sensors = [p / "temp" for p in (SYS / "class/thermal").glob("thermal_zone*")
               if value(p / "type") in {"x86_pkg_temp", "cpu-thermal"}]
    for chip in (SYS / "class/hwmon").glob("hwmon*"):
        if value(chip / "name") in {"coretemp", "k10temp", "zenpower"}:
            sensors.extend(chip.glob("temp*_input"))
    result["hottestC"] = max((n / 1000 for p in sensors if (n := number(p)) is not None and n <= 150000),
                             default=None)
    return result


def memory_info():
    readings = dict(re.findall(r"^(\w+):\s+(\d+) kB$", (PROC / "meminfo").read_text(), re.M))
    return {k + "KiB": int(readings[k]) if k in readings else None
            for k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree")}


def kernel_features():
    release = platform.release()
    config = value(Path("/boot") / ("config-" + release)) if re.fullmatch(r"[\w.+-]+", release) else None
    features = {}
    lines = set((config or "").splitlines())
    for name in CONFIG:
        match = re.search(r"^CONFIG_" + name + r"=([ymn])$", config or "", re.M)
        disabled = "# CONFIG_" + name + " is not set" in lines
        features[name] = match[1] if match else ("n" if disabled else None)
    mounts = value(PROC / "mounts")
    return {"config": features, "btfReadable": os.access(SYS / "kernel/btf/vmlinux", os.R_OK),
            "bpffsMounted": any(l.split()[2:3] == ["bpf"] for l in mounts.splitlines()) if mounts else None,
            "jitEnable": number(PROC / "sys/net/core/bpf_jit_enable")}


def offloads(name):
    output = command("ethtool", "-k", name)
    parsed = dict(re.findall(r"^([\w-]+): (on|off)(?: \[fixed\])?$", output, re.M))
    return {key: parsed[key] == "on" if key in parsed else None for key in OFFLOADS}


def channels(name):
    raw = command("ethtool", "-l", name)
    limit, sep, active = raw.partition("Current hardware settings:")
    if not sep:
        return None

    def parse(block):
        return {k.lower(): int(v) for k, v in re.findall(r"^(RX|TX|Combined):\s*(\d+)$", block, re.M)}

    return {"limit": parse(limit), "active": parse(active)}


def interrupts(device):
    entries = probe(lambda: list((device / "msi_irqs").iterdir()))
    if entries is None:
        return {"msiVectors": None, "legacyOrFirstIRQ": number(device / "irq")}
    affinity = set()
    for irq in entries:
        if irq.name.isdecimal():
            cpus = value(PROC / "irq" / irq.name / "effective_affinity_list")
            if cpus and re.fullmatch(r"[0-9,-]{1,128}", cpus):
                affinity.add(cpus)
    return {"msiVectors": len(entries), "effectiveCPULists": sorted(affinity)[:32]}


def pci_info(device):
    def identifier(file):
        code = value(device / file)
        return code if code and re.fullmatch(r"0x[0-9a-f]{4}", code) else None

    def rate(file):
        m = re.fullmatch(r"(\d{1,3}(?:\.\d+)?) GT/s(?: PCIe)?", value(device / file) or "")
        return float(m[1]) if m else None

    return {"vendor": identifier("vendor"), "device": identifier("device"),
            "linkGTs": rate("current_link_speed"), "width": number(device / "current_link_width"),
            "maxLinkGTs": rate("max_link_speed"), "maxWidth": number(device / "max_link_width")}


def xdp_modes():
    rows = json.loads(command("ip", "-j", "-details", "link", "show"))
    modes = {}
    for row in rows:
        xdp = row.get("xdp")
        mode = xdp.get("attached") if isinstance(xdp, dict) else None
        modes[row["ifname"]] = ({"drv": "driver", "generic": "generic", "offload": "offload",
                                 "multi": "multi"}.get(mode, "present") if xdp else "notReported")
    return modes


def nic_inventory():
    # Only numeric controller IDs and known module names can leave the collector.
    rows = []
    modes = probe(xdp_modes) or {}
    for path in (SYS / "class/net").iterdir():
        device = path / "device"
        if not device.exists():
            continue
        driver = probe(lambda: (device / "driver").resolve(strict=True).name)
        valid = re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", path.name)
        rows.append({
            "driver": driver if driver in {"igc", "igb", "e1000", "e1000e", "ixgbe", "i40e", "ice",
                                           "r8169", "r8168", "r8125", "r8126", "r8152", "virtio_net",
                                           "tg3", "bnx2", "atlantic", "mlx5_core", "iwlwifi", "igbvf",
                                           "ax88179_178a", "cdc_ether", "cdc_ncm", "xhci_hcd"} else "other",
            "rxQueues": len(list((path / "queues").glob("rx-*"))),
            "txQueues": len(list((path / "queues").glob("tx-*"))),
            "mtu": number(path / "mtu"), "speedMbps": number(path / "speed"),
            "pci": pci_info(device), "irq": interrupts(device),
            "offloads": probe(lambda: offloads(path.name)) if valid else None,
            "channels": probe(lambda: channels(path.name)) if valid else None,
            "xdp": modes.get(path.name),
        })
        if len(rows) == 32:
            break
    return sorted(rows, key=lambda item: json.dumps(item, sort_keys=True))


def local_names():
    # A separate panel-only request. No free text, executable paths, arguments
    # or unverified control groups. Never call this from snapshot().
    names = []
    probe(lambda: timers(names))
    queues = probe(queue_readings)
    if queues:
        probe(lambda: listener_hints(queues, names))
    probe(lambda: nft_evidence(local=names))
    return {"localNames": names}


def ipv6_context():
    def global_addresses():
        links = json.loads(command("ip", "-6", "-j", "addr", "show", "scope", "global"))
        return sum(1 for link in links for addr in link.get("addr_info", [])
                   if addr.get("family") == "inet6" and addr.get("scope") == "global")

    def defaults():
        routes = json.loads(command("ip", "-6", "-j", "route", "show", "table", "all", "default"))
        return sum(1 for r in routes if r.get("dst") in ("default", "::/0") and r.get("type", "unicast") == "unicast")

    def interface_flags():
        values = [probe(lambda: value(path)) for path in (PROC / "sys/net/ipv6/conf").glob("*/forwarding")
                  if path.parent.name not in ("all", "default")]
        if not values:
            return None
        return {"enabled": values.count("1"), "disabled": values.count("0"),
                "unknown": sum(v not in ("0", "1") for v in values)}

    return {"interfaces": probe(interface_flags), "forwarding": probe(lambda: {"0": False, "1": True}.get(value(PROC / "sys/net/ipv6/conf/all/forwarding"))),
            "globalAddresses": probe(global_addresses), "unicastDefaults": probe(defaults)}


def snapshot(data, sample=False, expected_guard=None):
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
    network["ipv6Context"] = ipv6_context()
    cpu = probe(cpu_info)
    model = (cpu or {}).get("model")
    counts, details = probe(timers) or (None, None)
    matched = options.get("dataMatches")
    pending = probe(lambda: journals(data)) if matched else None
    recovery = recovery_summary(data, counts, pending, expected_guard) if matched else None
    # Share the CPU sampling interval. A missing proc file is not an empty queue list.
    before = probe(queue_readings) if sample else None
    start = time.monotonic()
    activity = probe(cpu_sample) if sample else None
    after = probe(queue_readings)
    # Listener attribution can take another 600 ms after the sample ends.
    elapsed_ms = round((time.monotonic() - start) * 1000)
    mentions = {}
    network["nfqueue"] = {"listeners": probe(lambda: listener_hints(after, mentions=mentions)) if after else None,
                          "queue200": queue_status(200, before, after),
                          "queue208": queue_status(208, before, after),
                          "durationMs": elapsed_ms if before is not None and after is not None else None}
    if (network["nftTables"] or {}).get("roleHints", {}).get("other"):
        network["inetEvidence"] = probe(lambda: nft_evidence(before, after, mentions=mentions))
    return {
        "schema": "vpnguard.inventory.v1",
        "capturedUtc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "arch": arch, "kernel": release[0] if release else None,
        "cpu": cpu, "memory": probe(memory_info), "linux": probe(kernel_features),
        "intelN100": intel_model(model, "N100"), "intelN200": intel_model(model, "N200"),
        "cpuSample": activity,
        "logicalCPUs": os.cpu_count(), "nics": probe(nic_inventory),
        "installedSha256": installed, "service": live,
        "sameBinary": running == installed if running and installed else None,
        "runningMatches1_9_173": running == REFERENCE[arch] if running and arch in REFERENCE else None,
        "activeTimers": counts, "timerDetails": details,
        "daemonPrivileges": probe(lambda: service_summary("vpnguard.service")),
        "privilegeDirectives": probe(privilege_sources),
        "pendingFiles": pending, "recovery": recovery,
        "network": network,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=Path("/var/lib/vpnguard"))
    parser.add_argument("--sample", action="store_true", help="Read one second of CPU counters")
    parser.add_argument("--guard-sha256", help=argparse.SUPPRESS)
    parser.add_argument("--local-names", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    DEADLINE = time.monotonic() + 25
    print(json.dumps(local_names() if args.local_names else snapshot(args.data, args.sample, args.guard_sha256)))
