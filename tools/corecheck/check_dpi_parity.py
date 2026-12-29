"""Check 1.9 service hints against independently confirmed Core policies.

The numeric protocol pairs are fixtures. This compares binding and classification
after CSV export, not the accuracy of packet detection or final 1.9 routing.
"""
from itertools import product
from pathlib import Path
import subprocess


# Service name is emitted only if a usable hint (1.9) or class rule (Core)
# was actually obtained. Core also requires an exact mapping and a witness.
REASONS = {
    "confirmed": ("eligible", "confirmed"),
    "unknown": ("ambiguous", "unknown"),
    "lost": ("unbound", "lost"),
    "reuse": ("unbound", "stale"),
    "port": ("unbound", "no_exact_tuple"),
    "unconfirmed": ("eligible", "unconfirmed"),
    "duplicate": ("invalid", "invalid"),
    "unmapped": ("eligible", "unmapped"),
}
CASES = set(product(("tcp", "udp"), ("youtube", "discord"), REASONS))


def parse(output):
    rows = {}
    for line in output.splitlines():
        if line.startswith("VG_DPI "):
            _, proto, name, scenario, service, reason = line.split()
            key = proto, name, scenario
            if key in rows:
                raise ValueError(f"duplicate observation {key}")
            rows[key] = service, reason
    if rows.keys() != CASES:
        raise ValueError("unexpected or incomplete observation set")
    return rows


def observations(package, test):
    result = subprocess.run(["go", "test", "-mod=readonly", "-count=1", "-v",
                             "-run", "^" + test + "$", package], timeout=180,
                            cwd=Path(__file__).resolve().parents[2],
                            stdout=subprocess.PIPE, text=True)
    if result.returncode:
        raise RuntimeError(result.stdout)
    return parse(result.stdout)


def compare(agent, core):
    if agent.keys() != CASES or core.keys() != CASES:
        raise ValueError("incomplete comparison")
    stricter = 0
    for key in sorted(CASES):
        _, name, scenario = key
        old, new = REASONS[scenario]
        hint = name if old == "eligible" else "none"
        rule = name if new == "confirmed" else "none"
        if agent[key] != (hint, old) or core[key] != (rule, new):
            raise ValueError(f"{key} 1.9={agent[key]} Core={core[key]}")
        if hint != rule:
            stricter += 1
    return len(CASES), stricter


if __name__ == "__main__":
    total, different = compare(observations(".", "TestAgentDPIReference"),
                               observations("./cmd/vpnguard-routepilot", "TestCoreDPIReference"))
    print(f"PASS {total} nDPI cases. {total-different} matching results. "
          f"{different} 1.9 hints withheld by Core without a witness or an exact mapping.")
