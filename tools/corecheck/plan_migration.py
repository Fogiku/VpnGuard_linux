"""Offline v1.9 archive preflight. Use the trusted matching agent on an isolated Linux host.

systemd-ask-password 'Archive password' | python3 -B tools/corecheck/plan_migration.py \
    --agent /trusted/vpnguard /private/gateway.vgcopy

The agent authenticates and extracts the copy to a temporary directory.
Report only counts and fixed reason codes. No credentials, identities, paths,
routes or payloads are exported. No Core configuration is written.
"""
import argparse
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile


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
    config = read_object(data / "config.json")
    path = data / "routes.json"
    routes = read_object(path) if path.exists() else {}
    profiles = collection(routes, "profiles", list)
    clients = collection(routes, "clients", dict)
    apps = collection(routes, "applications", dict)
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
    return {"schema": "vpnguard.migration-plan.v1", "mode": "offline", "activation_allowed": False,
            "settings": len(config), "profiles": len(profiles), "profile_rules": rules,
            "clients": len(clients), "applications": len(apps), "blockers": sorted(blockers),
            "manual_review": ["map_profile_semantics", "confirm_exits_and_fallbacks",
                              "provision_credentials_separately", "verify_rollback"]}


def preflight(agent, archive, password_source):
    # The agent, not the planner, reads the password and handles the format.
    agent = agent.resolve(strict=True)
    archive = archive.resolve(strict=True)
    with tempfile.TemporaryDirectory() as work:
        target = Path(work) / "copy"
        subprocess.run([agent, "--restore-copy", archive, "--restore-dir", target],
                       cwd=work, stdin=password_source, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True, timeout=60)
        data = target / "data"
        report = inventory(data)
        result = subprocess.run([agent, "--check-network-settings", "--data", data],
                                cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, check=True, timeout=30)
        if b"NETWORK_POLICY_OK" not in result.stdout.splitlines():
            raise ValueError("missing network validation")
        return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", type=Path, required=True)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    if sys.stdin.isatty():
        sys.exit("Use a password pipe, for example systemd-ask-password.")
    try:
        plan = preflight(args.agent, args.archive, sys.stdin.buffer)
    except (OSError, ValueError, RecursionError, RuntimeError, subprocess.SubprocessError):
        sys.exit("Archive, structure or network validation failed. No activation.")
    print(json.dumps(plan, sort_keys=True))
    sys.exit(2 if plan["blockers"] else 0)
