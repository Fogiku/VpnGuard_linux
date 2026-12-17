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


class Watchtime:
    """Consume only complete NetLog records while Chromium is still writing."""
    def __init__(self, video):
        self.video = video
        self.offset = 0
        self.identity = None
        self.media = set()
        self.successful = set()
        self.sessions = {}
        self.statuses = {}
        self.kinds = {}
        self.received = 0
        self.first_byte = self.last_byte = self.buffer_seconds = None

    def read(self, path, final=False):
        with path.open('rb') as stream:
            stat = os.fstat(stream.fileno())
            identity = (stat.st_dev, stat.st_ino)
            if self.identity != identity or stat.st_size < self.offset:
                self.__init__(self.video)
                self.identity = identity
            stream.seek(self.offset)
            for raw in stream:
                if not final and not raw.endswith(b'\n'):
                    break
                self.offset += len(raw)
                line = raw.strip().rstrip(b',')
                if not line.startswith(b'{"'):
                    continue
                try:
                    if not self.kinds and b'"logEventTypes"' in line:
                        self.kinds = json.loads(line.split(b':', 1)[1])['logEventTypes']
                    elif self.kinds:
                        self.consume(json.loads(line))
                except (ValueError, KeyError, TypeError):
                    continue
        return self.report()

    def consume(self, event):
        source = event['source']['id']
        params = event.get('params', {})
        if params.get('url'):
            url = urlsplit(params['url'])
            host = url.hostname or ''
            if host.endswith('.googlevideo.com') and url.path == '/videoplayback':
                self.media.add(source)
            if host in ('www.youtube.com', 'youtube.com') and url.path == '/api/stats/watchtime':
                self.watch(parse_qs(url.query))
        if source not in self.media:
            return
        if event['type'] == self.kinds.get('HTTP_TRANSACTION_READ_RESPONSE_HEADERS'):
            headers = params.get('headers', [])
            if headers and (match := re.search(r'^HTTP/\S+ (\d{3})', headers[0])):
                code = match[1]
                self.statuses[code] = self.statuses.get(code, 0) + 1
                self.successful.discard(source)
                if code.startswith('2'):
                    self.successful.add(source)
        if source in self.successful and event['type'] == self.kinds.get('URL_REQUEST_JOB_FILTERED_BYTES_READ'):
            count = params.get('byte_count', 0)
            if isinstance(count, int) and count > 0:
                self.received += count
                if str(event.get('time', '')).isdigit():
                    self.last_byte = int(event['time'])
                    if self.first_byte is None:
                        self.first_byte = self.last_byte

    def watch(self, q):
        if q.get('docid') != [self.video] or not q.get('cpn'):
            return
        buf = q.get('buf', [''])[0].split(',')[-1]
        if re.fullmatch(r'\d+(\.\d+)?', buf):
            self.buffer_seconds = round(float(buf), 2)
        spans = self.sessions.setdefault(q['cpn'][0], set())
        for start, end in zip(q.get('st', [''])[0].split(','), q.get('et', [''])[0].split(',')):
            if re.fullmatch(r'\d+(\.\d+)?', start) and re.fullmatch(r'\d+(\.\d+)?', end):
                spans.add((float(start), float(end)))

    def report(self):
        coverage = 0.0
        gaps = 0
        for spans in self.sessions.values():
            end = 0.0
            for start, stop in sorted(spans):
                if start > end + 0.01:
                    gaps += 1
                    break
                end = max(end, stop)
            coverage = max(coverage, end)
        passed = coverage >= 90 and self.received > 0
        rate = None
        if self.first_byte is not None and self.last_byte > self.first_byte:
            rate = round(self.received * 8 / (self.last_byte - self.first_byte) / 1000, 3)
        return dict(result='watchtime_confirmed' if passed else 'unconfirmed',
                    watchtime_from_start=coverage, cdn_http=self.statuses.copy(), cdn_bytes=self.received,
                    gaps=gaps, buffer_seconds=self.buffer_seconds, cdn_mbps=rate)


def summarize(path, video):
    return Watchtime(video).read(path, final=True)


def observe(proc, netlog, video, progress_fd):
    watch = Watchtime(video)
    start = time.monotonic()
    try:
        while proc.poll() is None:
            elapsed = int(time.monotonic() - start)
            if elapsed >= 140:
                break
            if elapsed >= 90:
                try:
                    if watch.read(netlog)['result'] == 'watchtime_confirmed':
                        break
                except FileNotFoundError:
                    pass
            if progress_fd is not None:
                data = json.dumps(dict(Label='Chromium · время наблюдения, секунд',
                                       Done=elapsed, Total=140)).encode()
                try:
                    os.pwrite(progress_fd, data, 0)
                    os.ftruncate(progress_fd, len(data))
                except OSError:
                    progress_fd = None
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
    finally:
        exited = proc.poll()
        if exited is None:
            proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
    if exited not in (None, 0):
        return dict(result='probe_error', issue='CHROMIUM_EXIT')
    report = watch.read(netlog, final=True)
    if not watch.kinds:
        return dict(result='probe_error', issue='NETLOG_FORMAT')
    return report


def browser_report(args):
    # Return only a fixed phase and numeric status. Never expose a temporary
    # profile, NetLog entries, exception strings or system stderr to the panel.
    phase = 'PLAYWRIGHT'
    try:
        if args.installed_chromium:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as runtime:
                args.chromium = Path(runtime.chromium.executable_path)
        phase = 'PROFILE_CREATE'
        with tempfile.TemporaryDirectory() as directory:
            netlog = Path(directory) / "net.json"
            phase = 'CHROMIUM_START'
            proc = subprocess.Popen([str(args.chromium), "--user-data-dir=" + directory,
                                     "--no-first-run", "--autoplay-policy=no-user-gesture-required",
                                     "--log-net-log=" + str(netlog),
                                     "https://www.youtube.com/watch?v=" + args.video],
                                    start_new_session=True, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            phase = 'NETLOG_READ'
            try:
                report = observe(proc, netlog, args.video, args.progress_fd)
            except FileNotFoundError:
                report = dict(result='probe_error', issue='NETLOG_MISSING')
            if report['result'] == 'probe_error' and proc.returncode is not None:
                report['browser_exit'] = proc.returncode
            phase = 'PROFILE_CLEANUP'
        return report
    except Exception as exc:
        # Playwright has its own exception hierarchy.
        return dict(result='probe_error', issue=phase, os_error=getattr(exc, 'errno', None))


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
        report = browser_report(args)
    print(json.dumps(report))
    if report["result"] == "probe_error":
        return 2
    return 0 if report["result"] == "watchtime_confirmed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
