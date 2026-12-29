"""Compare the two isolated Go implementations using only lab identifiers."""
from itertools import product
from pathlib import Path
import subprocess


CASES = set(product(("home", "office"), ("tcp", "udp"), ("fresh", "expired"), "0123"))


def observations(package, test):
    result = subprocess.run(["go", "test", "-mod=readonly", "-count=1", "-v",
                             "-run", "^"+test+"$", package], check=True,
                            cwd=Path(__file__).resolve().parents[2], timeout=180,
                            stdout=subprocess.PIPE, text=True)
    rows = {}
    for line in result.stdout.splitlines():
        if line.startswith("VG_COMPARE "):
            _, scope, proto, dns, mask, rule, exit_id, reason = line.split()
            key = scope, proto, dns, mask
            if key in rows:
                raise ValueError("duplicate observation")
            rows[key] = rule, exit_id, reason
    if rows.keys() != CASES:
        raise ValueError("incomplete comparison")
    return rows


def compare(agent, core):
    if agent.keys() != CASES or core.keys() != CASES:
        raise ValueError("incomplete comparison")
    differences = []
    for key in sorted(CASES):
        scope, proto, dns, mask = key
        legacy_rule, old, _ = agent[key]
        rule, selected, reason = core[key]
        first, second = ("a", "b") if scope == "home" else ("b", "a")
        up = {name for bit, name in enumerate("ab") if int(mask) & (1 << bit)}
        if dns == "expired":
            expected, why = "block", "pending_dns"
        elif first in up:
            expected, why = first, "rule"
        elif second in up:
            expected, why = second, "reserve"
        else:
            expected, why = "block", "exit_unavailable"
        if (old != expected or selected != expected or rule != "video_"+proto
                or reason != why or legacy_rule != ("fallback" if dns == "expired" else "video")):
            differences.append((key, agent[key], core[key], expected, why))
    if differences:
        raise ValueError(f"unexpected decisions {differences}")
    return len(CASES)


if __name__ == "__main__":
    count = compare(observations(".", "TestAgentExitReference"),
                    observations("./internal/core/routing", "TestCoreExitReference"))
    print(f"PASS {count} matching actions. Expired DNS uses 1.9 fallback block and Core pending_dns.")
