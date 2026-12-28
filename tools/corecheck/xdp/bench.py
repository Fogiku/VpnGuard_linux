"""Generate N200 workload IDs or compare one pair of offline measurement records."""
import argparse
from itertools import product
import json
import re
from statistics import median
import sys


SCHEMA = "vpnguard.n200.pair.v1"
MAX_INPUT = 65536
DIMENSIONS = {
    "ipBytes": ("64", "128", "512", "1500", "imix"),
    "family": ("ipv4", "ipv6"),
    "protocol": ("tcp", "udp"),
    "direction": ("forward", "reverse", "both"),
    "path": ("nat", "vpn"),
    "session": ("new", "established"),
    "sources": ("lan", "lan+wg"),
    "parallel": (1, 64),
}
# Packet shares at the IP layer, not a wire-rate Ethernet traffic claim.
IMIX = {"64": 7, "512": 4, "1500": 1}
IDENTITY = ("case", "iteration", "rig", "policy", "stimulus", "generatorLimitPps",
            "warmupMs", "durationMs", "sent", "latencyMethod")
MEASUREMENTS = ("received", "receivedIPBytes", "latencySamples", "p50us", "p95us", "p99us",
                "coreBusyPermille", "rssKiB", "queuePeak", "eventsLost", "recoveryMs")
PROOFS = ("route", "returnPath", "nat", "conntrack", "vpn", "marks", "queues", "noLeak")


def plan():
    for index, row in enumerate(product(*DIMENSIONS.values()), 1):
        yield {"case": index, **dict(zip(DIMENSIONS, row))}


CASES = {row["case"]: row for row in plan()}


def template():
    def blank(mode):
        return {**dict.fromkeys((*IDENTITY, *MEASUREMENTS, "build", "cpu", "externalGenerator")),
                "pathProof": dict.fromkeys(PROOFS), "mode": mode}
    return {"schema": SCHEMA, "baseline": blank("linux"), "candidate": blank("xdp-pass")}


def unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def exact(doc, fields):
    if not isinstance(doc, dict) or set(doc) != set(fields):
        raise ValueError("unexpected record fields")


def bounded(n, low=0, high=2**63 - 1):
    if type(n) is not int or not low <= n <= high:
        raise ValueError("invalid integer value")
    return n


def validate(record):
    exact(record, (*IDENTITY, *MEASUREMENTS, "build", "pathProof", "cpu", "externalGenerator", "mode"))
    if record["cpu"] != "N200" or record["externalGenerator"] is not True:
        raise ValueError("N200 with external generator required")
    if record["latencyMethod"] not in ("rtt", "oneWay"):
        raise ValueError("invalid latency method")
    for field in ("rig", "policy", "stimulus", "build"):
        if not isinstance(record[field], str) or not re.fullmatch("[0-9a-f]{64}", record[field]):
            raise ValueError("invalid configuration fingerprint")
    spec = CASES[bounded(record["case"], 1, len(CASES))]
    for field in ("iteration", "generatorLimitPps", "durationMs", "sent", "received",
                  "receivedIPBytes", "rssKiB", "latencySamples"):
        bounded(record[field], 1)
    for field in ("p50us", "p95us", "p99us", "queuePeak", "eventsLost", "warmupMs"):
        bounded(record[field])
    if record["recoveryMs"] is not None:
        bounded(record["recoveryMs"])
    cpu = record["coreBusyPermille"]
    if not isinstance(cpu, list) or not 1 <= len(cpu) <= 4:
        raise ValueError("expected per-core utilization")
    for item in cpu:
        bounded(item, 0, 1000)
    if not record["p50us"] <= record["p95us"] <= record["p99us"]:
        raise ValueError("invalid percentiles")
    if not record["latencySamples"] <= record["received"] <= record["sent"]:
        raise ValueError("invalid counts")
    if record["sent"] * 1000 > record["generatorLimitPps"] * record["durationMs"]:
        raise ValueError("offered load exceeds declared generator capacity")
    size = spec["ipBytes"]
    low, high = (64, 1500) if size == "imix" else (int(size), int(size))
    if not low * record["received"] <= record["receivedIPBytes"] <= high * record["received"]:
        raise ValueError("size disagrees with packet count")
    if size == "imix":
        cycles, tail = divmod(record["sent"], sum(IMIX.values()))
        sent_bytes = cycles * sum(int(length) * weight for length, weight in IMIX.items())
        missing_bytes = sent_bytes - record["receivedIPBytes"]
        missing = record["sent"] - record["received"]
        if tail or not low * missing <= missing_bytes <= high * missing:
            raise ValueError("IMIX requires complete cycles and consistent byte totals")
    proofs = record["pathProof"]
    exact(proofs, PROOFS)
    for key in PROOFS:
        if proofs[key] is not True:
            raise ValueError("unconfirmed forwarding or isolation")


def metrics(r):
    return {"mpps": r["received"] / (r["durationMs"] * 1000),
            "ipGbps": r["receivedIPBytes"] * 8 / (r["durationMs"] * 1_000_000),
            "lossPpm": (r["sent"] - r["received"]) * 1_000_000 / r["sent"],
            "busiestCorePermille": max(r["coreBusyPermille"]),
            **{k: r[k] for k in ("p50us", "p95us", "p99us", "rssKiB", "queuePeak",
                                 "eventsLost", "recoveryMs")}}


def parse(raw):
    if len(raw) > MAX_INPUT:
        raise ValueError("oversized benchmark record")
    doc = json.loads(raw, object_pairs_hook=unique)
    exact(doc, ("schema", "baseline", "candidate"))
    if doc["schema"] != SCHEMA:
        raise ValueError("unknown schema")
    a, b = doc["baseline"], doc["candidate"]
    validate(a)
    validate(b)
    if a["mode"] != "linux" or b["mode"] not in ("xdp-pass", "flowtable", "tc"):
        raise ValueError("invalid comparison modes")
    if any(a[k] != b[k] for k in IDENTITY) or len(a["coreBusyPermille"]) != len(b["coreBusyPermille"]):
        raise ValueError("incomparable measurement conditions")
    return a, b


def compare(raw):
    a, b = parse(raw)
    left, right = metrics(a), metrics(b)
    return {"schema": "vpnguard.n200.comparison.v1", "workload": CASES[a["case"]],
            "iteration": a["iteration"], "candidateMode": b["mode"],
            "linux": left, "candidate": right,
            "delta": {k: None if None in (left[k], right[k]) else right[k] - left[k] for k in left},
            "attachAuthorized": False, "sloAssessed": False}


def series(stream):
    """JSON Lines, one complete paired repetition per line, in run order."""
    rows = []
    while raw := stream.readline(MAX_INPUT + 1):
        if len(rows) >= 100:
            raise ValueError("too many repetitions")
        a, b = parse(raw)
        key = (tuple(a[k] for k in IDENTITY if k != "iteration"), b["mode"],
               len(a["coreBusyPermille"]), a["build"], b["build"])
        if not rows:
            expected = key
        if key != expected or a["iteration"] != len(rows) + 1:
            raise ValueError("mixed or missing repetitions")
        rows.append((metrics(a), metrics(b)))
    if len(rows) < 2:
        raise ValueError("at least two repetitions required")

    def spread(values):
        if None in values:
            return None
        return {"min": min(values), "median": median(values), "max": max(values)}

    return {"schema": "vpnguard.n200.series.v1", "workload": CASES[a["case"]],
            "candidateMode": b["mode"], "repetitions": len(rows),
            "delta": {k: spread([None if None in (x[k], y[k]) else y[k] - x[k]
                                 for x, y in rows]) for k in rows[0][0]},
            "attachAuthorized": False, "sloAssessed": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "template", "compare", "series"))
    args = parser.parse_args()
    if args.command == "template":
        print(json.dumps(template(), indent=2))
    elif args.command == "plan":
        print(json.dumps({"schema": "vpnguard.n200.plan.v1", "imixWeights": IMIX,
                          "cases": list(CASES.values()), "attachAuthorized": False}))
    else:
        try:
            result = (series(sys.stdin.buffer) if args.command == "series"
                      else compare(sys.stdin.buffer.read(MAX_INPUT + 1)))
            print(json.dumps(result))
        except (ValueError, RecursionError):
            sys.exit("Invalid or incomparable N200 records")
