"""Offline v1.9 adapter for explicit IPv4 client bindings, TCP/UDP and direct/block.
The original client IPs, rule names and profile names stay out of the pilot.
Unsupported semantics stop the whole rehearsal. No live agent is contacted.
"""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tempfile


class Unsupported(ValueError):
    """Fixed status only. Do not copy untrusted configuration into reports."""


def parse_rule(rule):
    if (set(rule) - {"id", "title", "match", "exit", "last", "disabled", "preset"}
            or rule.get("preset") or rule.get("exit") not in ("direct", "block")
            or not isinstance(rule.get("match", ""), str)):
        raise Unsupported()
    net, port = None, None
    for token in rule.get("match", "").lower().replace(",", " ").split():
        m = re.fullmatch(r"(tcp|udp):([0-9]{1,5})(?:-([0-9]{1,5}))?", token)
        if m:
            low, high = int(m[2]), int(m[3] or m[2])
            if port or not 1 <= low <= high <= 65535:
                raise Unsupported()
            port = (m[1], low, high)
        else:
            if net:
                raise Unsupported()
            try:
                net = ipaddress.IPv4Network(token, strict=False)
            except ValueError:
                raise Unsupported() from None
    if bool(rule.get("last")) != (net is None and port is None):
        raise Unsupported()
    return net, port, rule["exit"]


def target(action):
    return dict(Action=action, Exit="", Reserve="")


def build(routes):
    if set(routes) - {"profiles", "clients", "lan", "services", "policy",
                      "global", "overrides", "applications"}:
        raise Unsupported()
    if any(routes.get(k) for k in ("global", "policy", "lan", "overrides", "applications", "services")):
        raise Unsupported()
    profiles = routes.get("profiles") or []
    clients = routes.get("clients") or {}
    if not 1 <= len(profiles) <= 64 or not 1 <= len(clients) <= 4096:
        raise Unsupported()
    owners = {}
    for number, (addr, scope) in enumerate(sorted(clients.items())):
        try:
            ipaddress.IPv4Address(addr)
        except ValueError:
            raise Unsupported() from None
        owners.setdefault(scope, []).append(dict(Client=f"c{number}", Ingress="copy"))
    trial = dict(Profiles=[], Cases=[])
    total = 0
    for index, p in enumerate(profiles):
        if set(p) - {"name", "id", "rules"} or not (members := owners.pop(p["id"], None)):
            raise Unsupported()
        active = [parse_rule(r) for r in p["rules"] if not r.get("disabled")]
        if not active or active[-1][:2] != (None, None) or any(
                n is None and ports is None for n, ports, _ in active[:-1]):
            raise Unsupported()
        total += len(active)
        if total > 1024:
            raise Unsupported()
        policy = dict(Fence=dict(Scope=f"p{index}", Base=0, Generation=1, Epoch=1),
                      Members=members, Rules=[], Default=target(active[-1][2]))
        trial["Profiles"].append(policy)
        addresses = {0, 2**32-1}
        ports = {1, 65535}
        for pos, (net, port, action) in enumerate(active[:-1]):
            if net:
                for boundary in (int(net.network_address), int(net.broadcast_address)):
                    addresses.update(n for n in range(boundary-1, boundary+2) if 0 <= n < 2**32)
            if port:
                ports.update(n for n in (port[1]-1, port[1], port[2], port[2]+1) if 1 <= n <= 65535)
            for proto in ([port[0]] if port else ["tcp", "udp"]):
                policy["Rules"].append(dict(
                    ID=f"r{pos}_{proto}", Source="legacy", Priority=pos+1,
                    Client="", Ingress="", Class="", Direction="out", Protocol=proto,
                    Src="0.0.0.0/0", Dst=str(net) if net else "0.0.0.0/0",
                    FirstPort=port[1] if port else 0, LastPort=port[2] if port else 0,
                    Target=target(action)))
        if len(policy["Rules"]) > 1024 or len(trial["Cases"]) + 2*len(addresses)*len(ports)*len(members) > 8192:
            raise Unsupported()
        # The reference evaluator follows the source order; it never
        # consults the compiled rules to choose the expected outcome.
        for proto in ("tcp", "udp"):
            for dst in sorted(addresses):
                ip = ipaddress.IPv4Address(dst)
                for dport in sorted(ports):
                    for i, (network, spec, action) in enumerate(active):
                        if network and ip not in network:
                            continue
                        if spec and (spec[0] != proto or not spec[1] <= dport <= spec[2]):
                            continue
                        break
                    winner = "" if i == len(active)-1 else f"r{i}_{proto}"
                    for member in members:
                        flow = dict(Member=member, Class="", Direction="out", Protocol=proto,
                                    Src="192.0.2.1", Dst=str(ip), DstPort=dport)
                        trial["Cases"].append(dict(Index=index, Flow=flow, Action=action, RuleID=winner))
    if owners:
        raise Unsupported()
    return trial


def verify(core, trial):
    raw = json.dumps(trial, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    count = len(trial["Cases"])
    if len(raw) > 4 << 20:
        raise Unsupported()
    proof = (f"vpnguard.route-copy.v1 {len(trial['Profiles'])} {count} "
             f"{hashlib.sha256(raw).hexdigest()}\n").encode("ascii")
    with tempfile.TemporaryDirectory() as work:
        result = subprocess.run([core.resolve(strict=True), "--pilot-check-routes"],
                                input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                cwd=work, env={"TMPDIR": work}, check=True, timeout=60)
        if result.stdout != proof or any(Path(work).iterdir()):
            raise ValueError("unverified route trial")
    return count
