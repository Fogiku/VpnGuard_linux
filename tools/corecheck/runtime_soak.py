"""Measure one idle stage 02 process, without adding telemetry to Core."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import time


DAY = 24 * 60 * 60


@contextmanager
def journal(path, report, timing):
    """Keep live measurements outside the signed-off artifact directory."""
    if path is None:
        yield None
        return

    duration, warmup, interval = timing
    with path.open("x", encoding="ascii") as output:
        def record(event, **fields):
            output.write(json.dumps({"event": event, **fields}) + "\n")
            output.flush()

        record("start", schema="vpnguard.core-observation.v1", source=report["source"],
               target=report["target"], sha256=report["sha256"], duration_s=duration,
               warmup_s=warmup, interval_s=interval)
        try:
            yield lambda sample: record("sample", **sample)
        except BaseException:
            record("interrupted")
            raise
        # run_once has checked the final message and exit code at this point.
        result = report["soak"]
        record("observation_complete", samples=len(result["samples"]),
               rss_24h_within_10_percent=result["rss_24h_within_10_percent"])


def rss_kib(rollup):
    # VmRSS in /proc/PID/status is approximate. Never silently substitute it.
    for line in rollup.splitlines():
        if line.startswith("Rss:"):
            _, value, unit = line.split()
            if unit == "kB" and value.isdecimal() and int(value) > 0:
                return int(value)
            break
    raise RuntimeError("missing or invalid Rss in smaps_rollup")


def snapshot(pid, check_threads):
    root = Path("/proc") / str(pid)
    threads = check_threads(pid)
    rss = rss_kib((root / "smaps_rollup").read_text())
    descriptors = 0
    for fd in (root / "fd").iterdir():
        try:
            target = os.readlink(fd)
        except FileNotFoundError:
            continue  # transient runtime descriptor
        if target.startswith("socket:"):
            raise RuntimeError("unexpected socket in isolated Core")
        descriptors += 1
    return {"rss_kib": rss, "threads": threads, "fds": descriptors}


def validate(duration, warmup, interval):
    if not (1 <= duration <= DAY and 1 <= interval <= min(duration, 60) and warmup >= 1):
        raise ValueError("use 1–86400 seconds, a positive warmup and a sample interval of 1–60 seconds within the run")


def measure(duration, warmup, interval, wait, sample, clock=time.monotonic, *, on_sample=None):
    """wait(seconds) must abort on unexpected output or premature child exit."""
    validate(duration, warmup, interval)
    wait(warmup)
    baseline = sample()
    start = clock()
    samples = [dict(baseline, elapsed_ms=0)]
    if on_sample:
        on_sample(samples[0])
    # Anchor to the first reading, so time spent in /proc does not accumulate.
    offset = 0
    while offset < duration:
        offset = min(offset + interval, duration)
        remaining = start + offset - clock()
        if remaining > 0:
            wait(remaining)
        reading = sample()
        elapsed = clock() - start
        if elapsed < offset or elapsed >= offset + interval:
            raise RuntimeError("missed sampling deadline")
        samples.append(dict(reading, elapsed_ms=int(elapsed * 1000)))
        if on_sample:
            on_sample(samples[-1])

    first, last = baseline["rss_kib"], samples[-1]["rss_kib"]
    # Apply the proposed threshold to the unrounded end-to-start ratio only
    # after a complete day. Report the transient peak separately.
    within_limit = last * 100 <= first * 110 if duration == DAY else None
    return {
        "scope": "idle", "duration_s": duration, "warmup_s": warmup,
        "interval_s": interval, "samples": samples,
        "rss_peak_kib": max(s["rss_kib"] for s in samples),
        "rss_growth_percent": round(100 * (last - first) / first, 3),
        "rss_24h_within_10_percent": within_limit,
    }
