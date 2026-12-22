"""Offline D01 inventory review. Does not probe interfaces or authorize attach."""
import json
import sys

MAX_BYTES = 2 * 1024 * 1024


def _object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _positive(value):
    return value if type(value) is int and 0 < value <= 1_000_000 else None


def review(data):
    """Report leads for a lab test, not a feature negotiation with the kernel."""
    if len(data) > MAX_BYTES:
        raise ValueError("oversized report")
    doc = json.loads(data, object_pairs_hook=_object)
    if not isinstance(doc, dict):
        raise ValueError("report expected")
    if doc.get("schema") == "vpnguard.core-report.v1":
        if doc.get("simulation") is not False:
            raise ValueError("physical inventory required")
        doc = doc.get("inventory")
    if not isinstance(doc, dict) or doc.get("schema") != "vpnguard.inventory.v1":
        raise ValueError("unknown inventory")
    linux = doc.get("linux")
    nics = doc.get("nics")
    if not isinstance(linux, dict) or not isinstance(nics, list) or not 1 <= len(nics) <= 32:
        raise ValueError("missing inventory")
    config = linux.get("config")
    if not isinstance(config, dict):
        raise ValueError("missing kernel configuration")

    # A missing /boot/config is common. Do not convert an unknown flag
    # to an assertion that the corresponding capability is unavailable.
    def flag(name):
        value = config.get(name)
        return value if value in ("y", "m", "n") else None

    prereqs = {key: flag(key) for key in ("BPF", "BPF_SYSCALL", "BPF_JIT", "DEBUG_INFO_BTF")}
    missing = [key for key, value in prereqs.items() if value == "n"]
    unknown = [key for key, value in prereqs.items() if value not in ("y", "n")]
    for key in ("btfReadable", "bpffsMounted"):
        if linux.get(key) is False:
            missing.append(key)
        elif linux.get(key) is not True:
            unknown.append(key)
    jit = linux.get("jitEnable")
    if type(jit) is not int or jit not in (0, 1, 2):
        unknown.append("jitEnable")
    elif jit == 0:
        missing.append("jitEnable")

    cards = []
    for index, nic in enumerate(nics, 1):
        if not isinstance(nic, dict):
            raise ValueError("invalid interface entry")
        rx, tx = _positive(nic.get("rxQueues")), _positive(nic.get("txQueues"))
        mode = nic.get("xdp")
        if mode not in ("driver", "generic", "offload", "multi", "present", "notReported"):
            mode = None
        if mode and mode != "notReported":
            step = "checkOwnership"
        elif not mode or not rx or not tx or unknown or missing:
            step = "checkInventory"
        else:
            step = "isolatedProbeRequired"
        cards.append({"index": index, "rxQueues": rx, "txQueues": tx,
                      "speedMbps": _positive(nic.get("speedMbps")),
                      "xdpObserved": mode, "next": step})
    return {"schema": "vpnguard.acceleration-review.v1", "baseline": "linux",
            "attachAuthorized": False, "missing": missing, "unknown": unknown,
            "optional": {key: flag(key) for key in ("XDP_SOCKETS", "NET_CLS_BPF", "NET_ACT_BPF",
                                                    "NET_SCH_INGRESS", "NF_FLOW_TABLE")},
            "nics": cards}


if __name__ == "__main__":
    try:
        result = review(sys.stdin.buffer.read(MAX_BYTES + 1))
    except (ValueError, RecursionError):
        sys.exit("Invalid or incomplete Core inventory")
    print(json.dumps(result, indent=2))
