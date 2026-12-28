"""Offline v1.9 archive preflight. Use the trusted matching agent on an isolated Linux host.

systemd-ask-password 'Archive password' | python3 -B tools/corecheck/plan_migration.py \
    --agent /trusted/vpnguard --core /trusted/corepilot /private/gateway.vgcopy

The agent authenticates and extracts the copy to a temporary directory.
Report only counts and fixed reason codes. No credentials, identities, paths,
routes or payloads are exported. Optional Core rehearsal sends just the
profile IDs to a disposable pilot. Nothing is selected for activation.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile

import route_trial


def unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("ambiguous JSON")
        result[key] = value
    return result


def read_object(path):
    value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("expected object")
    return value


def collection(source, key, kind):
    value = source.get(key)
    if value is None:
        return kind()
    if not isinstance(value, kind):
        raise ValueError("invalid collection")
    return value


def inventory(data):
    return inspect_copy(data)[0]


def inspect_copy(data):
    config = read_object(data / "config.json")
    path = data / "routes.json"
    routes = read_object(path) if path.exists() else {}
    profiles = collection(routes, "profiles", list)
    clients = collection(routes, "clients", dict)
    apps = collection(routes, "applications", dict)
    overrides = collection(routes, "overrides", dict)
    lan = collection(routes, "lan", dict)
    policies = collection(routes, "policy", dict)
    blockers = set()
    if not profiles:
        blockers.add("no_explicit_profiles")
    if len(profiles) > 64:
        blockers.add("profile_capacity")
    ids = set()
    rules = 0
    for profile in profiles:
        if not isinstance(profile, dict):
            raise ValueError("invalid profile")
        name = profile.get("id")
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name):
            blockers.add("profile_id")
        elif name in ids:
            blockers.add("duplicate_profile")
        else:
            ids.add(name)
        items = collection(profile, "rules", list)
        if not all(isinstance(item, dict) and isinstance(item.get("last", False), bool)
                   and isinstance(item.get("disabled", False), bool) for item in items):
            raise ValueError("invalid rules")
        rules += len(items)
        active = [r for r in items if not r.get("disabled")]
        if not active or not active[-1].get("last") or any(r.get("last") for r in active[:-1]):
            blockers.add("review_fallback")
    if any(not isinstance(value, str) or value not in ids for value in clients.values()):
        blockers.add("unresolved_client")
    for item in lan.values():
        if not isinstance(item, dict):
            raise ValueError("invalid LAN binding")
        profile = item.get("profile", "")
        if not isinstance(profile, str) or (profile and profile not in ids):
            blockers.add("unresolved_lan_profile")
    if any(not isinstance(items, list) or not all(isinstance(rule, dict) for rule in items)
           for items in overrides.values()):
        raise ValueError("invalid override")
    review = ["map_profile_semantics", "confirm_exits_and_fallbacks",
              "provision_credentials_separately", "verify_rollback"]
    if overrides:
        review.append("map_client_overrides")
    if routes.get("global") or policies:
        review.append("map_exit_policies")
    if apps:
        review.append("map_application_rules")
    return {"schema": "vpnguard.migration-plan.v1", "mode": "offline", "activation_allowed": False,
            "settings": len(config), "profiles": len(profiles), "profile_rules": rules,
            "clients": len(clients), "applications": len(apps), "blockers": sorted(blockers),
            "client_overrides": sum(len(items) for items in overrides.values()),
            "lan_objects": len(lan), "exit_policies": len(policies), "manual_review": review}, sorted(ids)


def rehearse(core, names):
    # Avoid exposing IDs in argv, logs, or inherited environment variables.
    raw = json.dumps(names, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    proof = f"vpnguard.profile-copy.v1 {len(names)} {hashlib.sha256(raw).hexdigest()}\n".encode("ascii")
    with tempfile.TemporaryDirectory() as work:
        result = subprocess.run([core.resolve(strict=True), "--pilot-check-profiles"],
                                input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                cwd=work, env={"TMPDIR": work}, check=True, timeout=60)
        if result.stdout != proof or any(Path(work).iterdir()):
            raise ValueError("profile trial was not verified")


def check_network(agent, data, work):
    result = subprocess.run([agent, "--check-network-settings", "--data", data],
                            cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=True, timeout=30)
    if b"NETWORK_POLICY_OK" not in result.stdout.splitlines():
        raise ValueError("missing network validation")


def verify_return(agent, data, work):
    # Reconstruct only the two routing inputs in a second disposable
    # directory. Never overwrite the original decrypted directory.
    restored = Path(work) / "return"
    restored.mkdir(mode=0o700)
    original = {}
    for name in ("config.json", "routes.json"):
        content = (data / name).read_bytes()
        original[name] = hashlib.sha256(content).digest()
        with (restored / name).open("xb") as f:
            f.write(content)
    check_network(agent, restored, work)
    for name, digest in original.items():
        if any(hashlib.sha256((d / name).read_bytes()).digest() != digest
               for d in (data, restored)):
            raise ValueError("legacy inputs changed during rehearsal")


def preflight(agent, archive, password_source, core=None, routes=False):
    if routes and core is None:
        raise ValueError("missing pilot")
    trial = None
    # The agent, not the planner, reads the password and handles the format.
    agent = agent.resolve(strict=True)
    archive = archive.resolve(strict=True)
    with tempfile.TemporaryDirectory() as work:
        target = Path(work) / "copy"
        subprocess.run([agent, "--restore-copy", archive, "--restore-dir", target],
                       cwd=work, stdin=password_source, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True, timeout=60)
        data = target / "data"
        report, names = inspect_copy(data)
        check_network(agent, data, work)
        if routes:
            report["route_rehearsal"] = "skipped_blockers"
            if not report["blockers"]:
                try:
                    trial = route_trial.build(read_object(data / "routes.json"))
                except route_trial.Unsupported:
                    report["blockers"].append("unsupported_route_semantics_or_capacity")
                else:
                    verify_return(agent, data, work)
                    report["legacy_input_recheck"] = "verified_on_second_copy"
    # Remove the decrypted copy before starting a separate Core process.
    if core is not None:
        report["profile_rehearsal"] = "skipped_blockers"
        if not report["blockers"]:
            rehearse(core, names)
            report["profile_rehearsal"] = "verified_twice"
    if trial is not None:
        report["route_cases"] = route_trial.verify(core, trial)
        report["route_rehearsal"] = "matched_supported_subset"
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", type=Path, required=True)
    parser.add_argument("--core", type=Path, help="trusted corepilot for isolated profile inventory rehearsal")
    parser.add_argument("--route-trial", action="store_true",
                        help="also compare supported IPv4 policy decisions on isolated copies")
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    if sys.stdin.isatty():
        sys.exit("Use a password pipe, for example systemd-ask-password.")
    try:
        plan = preflight(args.agent, args.archive, sys.stdin.buffer, args.core, args.route_trial)
    except (OSError, ValueError, RecursionError, RuntimeError, subprocess.SubprocessError):
        sys.exit("Archive, structure, network or Core verification failed. No activation.")
    print(json.dumps(plan, sort_keys=True))
    sys.exit(2 if plan["blockers"] else 0)
