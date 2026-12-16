"""Run a passive YouTube watchtime control on the current Linux network path."""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time
from urllib.parse import parse_qs, urlsplit


def summarize(path, video):
    media = set()
    sessions = {}
    statuses = {}
    kinds = {}
    received = 0
    first_byte = last_byte = None
    buffer_seconds = None
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            line = line.strip().rstrip(",")
            if '"logEventTypes"' in line and not kinds:
                kinds = json.loads(line.split(":", 1)[1])["logEventTypes"]
                continue
            if not line.startswith('{"'):
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "source" not in event:
                continue
            source = event["source"]["id"]
            params = event.get("params", {})
            url = urlsplit(params.get("url", ""))
            host = url.hostname or ""
            if host.endswith(".googlevideo.com") and url.path == "/videoplayback":
                media.add(source)
            if source in media:
                if event["type"] == kinds.get("URL_REQUEST_JOB_FILTERED_BYTES_READ"):
                    received += params.get("byte_count", 0)
                    if str(event.get("time", "")).isdigit():
                        last_byte = int(event["time"])
                        if first_byte is None:
                            first_byte = last_byte
                if event["type"] == kinds.get("HTTP_TRANSACTION_READ_RESPONSE_HEADERS"):
                    headers = params.get("headers", [])
                    if headers and (match := re.search(r"^HTTP/\S+ (\d{3})", headers[0])):
                        code = match[1]
                        statuses[code] = statuses.get(code, 0) + 1
            if host not in ("www.youtube.com", "youtube.com") or url.path != "/api/stats/watchtime":
                continue
            q = parse_qs(url.query)
            if q.get("docid") != [video] or not q.get("cpn"):
                continue
            buf = q.get("buf", [""])[0].split(",")[-1]
            if re.fullmatch(r"\d+(\.\d+)?", buf):
                buffer_seconds = round(float(buf), 2)
            spans = sessions.setdefault(q["cpn"][0], set())
            for start, end in zip(q.get("st", [""])[0].split(","), q.get("et", [""])[0].split(",")):
                if re.fullmatch(r"\d+(\.\d+)?", start) and re.fullmatch(r"\d+(\.\d+)?", end):
                    spans.add((float(start), float(end)))
    coverage = 0.0
    gaps = 0
    for spans in sessions.values():
        end = 0.0
        for start, stop in sorted(spans):
            if start > end + 0.01:
                gaps += 1
                break
            end = max(end, stop)
        coverage = max(coverage, end)
    passed = coverage >= 90 and received > 0 and any(c.startswith("2") for c in statuses)
    return dict(result="watchtime_confirmed" if passed else "unconfirmed",
                watchtime_from_start=coverage, cdn_http=statuses, cdn_bytes=received,
                gaps=gaps, buffer_seconds=buffer_seconds,
                cdn_mbps=(round(received * 8 / (last_byte - first_byte) / 1000, 3)
                          if first_byte is not None and last_byte > first_byte else None))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--video", default="aqz-KE-bpKQ")
    parser.add_argument("--progress-fd", type=int, help=argparse.SUPPRESS)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--netlog", type=Path)
    group.add_argument("--chromium", type=Path)
    group.add_argument("--installed-chromium", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_-]{11}", args.video):
        parser.error("invalid video ID")
    if args.netlog:
        report = summarize(args.netlog, args.video)
    else:
        if os.geteuid() == 0:
            parser.error("run Chromium as an unprivileged user")
        if args.installed_chromium:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as runtime:
                args.chromium = Path(runtime.chromium.executable_path)
        with tempfile.TemporaryDirectory() as directory:
            netlog = Path(directory) / "net.json"
            proc = subprocess.Popen([str(args.chromium), "--user-data-dir=" + directory,
                                     "--no-first-run", "--autoplay-policy=no-user-gesture-required",
                                     "--log-net-log=" + str(netlog),
                                     "https://www.youtube.com/watch?v=" + args.video],
                                    start_new_session=True, stdout=subprocess.DEVNULL)
            try:
                start = time.monotonic()
                while proc.poll() is None:
                    elapsed = int(time.monotonic() - start)
                    if elapsed >= 140:
                        proc.terminate()
                        break
                    if args.progress_fd is not None:
                        data = json.dumps(dict(Label="Chromium · время наблюдения, секунд",
                                               Done=elapsed, Total=140)).encode()
                        try:
                            os.pwrite(args.progress_fd, data, 0)
                            os.ftruncate(args.progress_fd, len(data))
                        except OSError:
                            args.progress_fd = None
                    time.sleep(1)
            finally:
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
            report = summarize(netlog, args.video)
    print(json.dumps(report))
    return 0 if report["result"] == "watchtime_confirmed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
