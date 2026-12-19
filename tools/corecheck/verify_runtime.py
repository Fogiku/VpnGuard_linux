"""Verify the stage 02 CI artifact offline before executing any of its files."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys


MACHINE = {"amd64": 62, "arm64": 183}
BINARY = "vpnguard-core"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_fields(pairs):
    values = {}
    for key, value in pairs:
        require(key not in values, "duplicate JSON field")
        values[key] = value
    return values


def check_report(report, source, arch, digest):
    require(isinstance(report, dict) and report.get("schema") == "vpnguard.core-check.v1"
            and report.get("mode") == "isolated", "unexpected Core report")
    require(report.get("source") == source, "wrong source commit")
    require(report.get("target") == "linux/" + arch, "wrong target")
    require(report.get("sha256") == digest, "report does not match binary")
    require(report.get("identical_builds") is True, "missing build comparison")
    life = report.get("lifecycle")
    require(isinstance(life, dict) and life.get("credentials_checked") is True
            and life.get("inherited_socket_rejected") is True
            and life.get("closed_pipe") == ["ready", "stopped"]
            and life.get("sigterm") == life.get("sigint") == 50, "incomplete CI lifecycle checks")
    soak = report.get("soak")
    require(isinstance(soak, dict) and soak.get("scope") == "idle"
            and soak.get("duration_s") == 20 and soak.get("interval_s") == 5
            and soak.get("warmup_s") == 3 and soak.get("rss_24h_within_10_percent", False) is None,
            "unexpected CI observation or 24-hour claim")
    samples = soak.get("samples")
    require(isinstance(samples, list) and len(samples) == 5, "incomplete observation")
    for index, row in enumerate(samples):
        require(isinstance(row, dict) and type(row.get("elapsed_ms")) is int
                and row["elapsed_ms"] // 5000 == index
                and all(type(row.get(k)) is int and row[k] > 0 for k in ("rss_kib", "threads", "fds")),
                "invalid observation sample")
    rss = [row["rss_kib"] for row in samples]
    require(samples[0]["elapsed_ms"] == 0 and soak.get("rss_peak_kib") == max(rss)
            and soak.get("rss_growth_percent") == round(100 * (rss[-1] - rss[0]) / rss[0], 3),
            "inconsistent RSS summary")


def verify(directory, arch, source, manifest_sha256):
    require(re.fullmatch("[0-9a-f]{40}", source), "expected full Git commit")
    files = {path.name: path for path in directory.iterdir()}
    require(set(files) == {BINARY, "checks.json", "SHA256SUMS"}
            and all(not p.is_symlink() and p.is_file() for p in files.values()),
            "expected exactly three regular files")
    manifest = files["SHA256SUMS"].read_bytes()
    require(hashlib.sha256(manifest).hexdigest() == manifest_sha256, "untrusted checksum manifest")
    # Use fixed filenames only. Never interpret paths supplied in the archive.
    with files[BINARY].open("rb") as stream:
        header = stream.read(64)
        stream.seek(0)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    evidence = files["checks.json"].read_bytes()
    expected = f"{digest}  {BINARY}\n{hashlib.sha256(evidence).hexdigest()}  checks.json\n"
    require(manifest == expected.encode("ascii"), "artifact checksum mismatch")
    require(len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01"
            and struct.unpack_from("<H", header, 18)[0] == MACHINE[arch], "wrong ELF architecture")
    check_report(json.loads(evidence, object_pairs_hook=unique_fields), source, arch, digest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--arch", choices=MACHINE, required=True)
    parser.add_argument("--source", required=True, help="expected CI checkout commit")
    parser.add_argument("--manifest-sha256", required=True, help="trusted SHA256SUMS digest from CI")
    args = parser.parse_args()
    try:
        verify(args.directory, args.arch, args.source, args.manifest_sha256)
    except (OSError, ValueError) as exc:
        sys.exit(f"Core artifact rejected: {exc}")
    print(f"PASS isolated Core CI artifact linux/{args.arch} {args.source}")
