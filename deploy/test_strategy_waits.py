"""No external services. Simulate an append-only Chromium log and worker clock."""
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from probe_native_watchtime import Watchtime, summarize, observe, browser_report
from reserve_pool_probe import endurance_probe, joint_playback

VIDEO = "aqz-KE-bpKQ"
KINDS = {"HTTP_TRANSACTION_READ_RESPONSE_HEADERS": 1, "URL_REQUEST_JOB_FILTERED_BYTES_READ": 2}


def record(kind, source=1, **params):
    return json.dumps(dict(type=kind, source=dict(id=source), params=params, time="123")) + ",\n"


def span(start, end, session='one', video=VIDEO):
    return record(3, 10, url=f"https://www.youtube.com/api/stats/watchtime?docid={video}&cpn={session}&st={start}&et={end}")


def media(source=1, status=206, count=500):
    return (record(0, source, url='https://test.googlevideo.com/videoplayback')
            + record(1, source, headers=[f"HTTP/1.1 {status} OK"]) + record(2, source, byte_count=count))


class StrategyWaits(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = Path(tmp.name) / "net.json"
        self.header = '{"constants":' + json.dumps(dict(logEventTypes=KINDS)) + ',\n"events": [\n'
        self.log.write_text(self.header)

    def test_append_only_checked_once(self):
        watch = Watchtime(VIDEO)
        data = span(0, 60) + media() + span(60, 90)
        with self.log.open('a') as f:
            f.write(data[:-8])
            f.flush()
            self.assertEqual(watch.read(self.log)['watchtime_from_start'], 60)
            self.assertEqual(watch.read(self.log)['cdn_bytes'], 500)
            f.write(data[-8:])
        report = watch.read(self.log)
        self.assertEqual(report, summarize(self.log, VIDEO))
        self.assertEqual(report['result'], "watchtime_confirmed")
        self.assertEqual(report['cdn_bytes'], 500)
        self.log.write_text(self.header + span(0, 90))
        self.assertEqual(watch.read(self.log)['result'], 'unconfirmed')

    def test_unrelated_or_insufficient_evidence(self):
        for body in [media()+span(0, 89.99), media()+span(0, 90, video="wrong"),
                     media()+span(0, 30)+span(30, 90, session="other"),
                     media()+span(0, 20)+span(21, 90), span(0, 90),
                     media(1, 403)+media(2, 200, 0)+span(0, 90)]:
            self.log.write_text(self.header + body)
            self.assertEqual(summarize(self.log, VIDEO)['result'], 'unconfirmed')

    def test_stop_on_proof_or_timeout(self):
        for proof_at, expected in [(90,90),(102,102),(None,140)]:
            self.log.write_text(self.header + media())
            clock = [0]
            stops = []
            def wait(timeout):
                if stops:
                    return 0
                clock[0] += timeout
                if clock[0] == proof_at:
                    with self.log.open("a") as f:
                        f.write(span(0,90))
                raise subprocess.TimeoutExpired("fake",timeout)
            proc = SimpleNamespace(poll=lambda: None, terminate=lambda:stops.append(clock[0]), wait=wait)
            with patch("probe_native_watchtime.time.monotonic",side_effect=lambda:clock[0]):
                result = observe(proc,self.log,VIDEO,None)
            self.assertEqual(stops,[expected])
            self.assertEqual(result['result']=='watchtime_confirmed',proof_at is not None)

    def test_failed_browser_gateway_skips_video(self):
        for status,queued,confirmed in [('timeout',True,True),('closed_before_hello',True,True),
                                         ('observation_interrupted',True,False),('timeout',False,False)]:
            def client(cmd,data,timeout,**kw):
                self.assertEqual(data,"controls")
                sample=dict(control_http=204,discord_gateway=status)
                return SimpleNamespace(returncode=0, stdout=json.dumps(dict(samples=[sample])))
            job=dict(browserProbe='controls',nativeProbe='video')
            proc=SimpleNamespace(pid=1,poll=lambda:None)
            with patch('reserve_pool_probe.queue',return_value=(0,0,int(queued))):
                answer=endurance_probe(job,'python',client,proc,(0,0,0))
                self.assertFalse(answer['Passed'])
                self.assertEqual(answer['Measured'],confirmed)
                result=joint_playback(job,dict(Passed=True,Measured=True),'python',client,proc,(0,0,0))
                self.assertNotIn('yt_playback',result['Stages'])
                self.assertEqual(result['Stages'].get('dc_gateway')=='fail',confirmed)

    def test_browser_reports_are_independent(self):
        job = dict(browserProbe='controls', nativeProbe='native')
        score = dict(Measured=True, Passed=True, Outcomes=[True])
        success = dict(result='watchtime_confirmed', cdn_http={'200':42}, cdn_bytes=14965485,
                       watchtime_from_start=128.358, cdn_mbps=0.938, gaps=0, buffer_seconds=None)
        def trial(native, rc=0, stderr='', queued=True):
            def client(cmd, data, timeout, **kwargs):
                if data == 'controls':
                    sample = dict(control_http=200, discord_gateway='hello')
                    return SimpleNamespace(returncode=0, stdout=json.dumps(dict(samples=[sample])))
                if isinstance(native, Exception):
                    raise native
                out = native if isinstance(native, str) else json.dumps(native)
                return SimpleNamespace(returncode=rc, stdout=out, stderr=stderr)
            with patch('reserve_pool_probe.queue', side_effect=[(0,0,1),(0,0,1+int(queued))]):
                return joint_playback(job, score, 'python', client, SimpleNamespace(pid=1), (0,0,0))
        first = trial(success)
        self.assertEqual((first['PlaybackMS'],first['MediaBytes']), (128358,14965485))
        self.assertNotIn('None',first['BrowserDetail'])
        self.assertIn('200 ×42',first['BrowserDetail'])
        self.assertEqual(trial(success,queued=False)['BrowserIssue'],'QUEUE_MISSING')
        for raw,rc,stderr,issue in [
                ('',1,'','PROBE_EMPTY'), ('',137,'','PROBE_EXIT'),
                ('',1,'xvfb-run: error: Xvfb failed to start','XVFB_START'),
                ('',3,'xvfb-run: error: xauth command not found','XAUTH_MISSING'),
                ('invalid',0,'','PROBE_FORMAT'), (success,1,'','PROBE_FORMAT'),
                (dict(success,watchtime_from_start=89),0,'','PROBE_FORMAT'),
                (dict(success,cdn_bytes=0),0,'','PROBE_FORMAT'),
                (dict(success,cdn_http={'403':1}),0,'','PROBE_FORMAT'),
                (dict(result='probe_error',issue='CHROMIUM_EXIT',browser_exit=-11),2,'','CHROMIUM_EXIT'),
                (dict(result='probe_error',issue='private-token'),2,'','PROBE_FORMAT'),
                (subprocess.TimeoutExpired('private-token',165),0,'','PROBE_TIMEOUT'),
                (FileNotFoundError(2,'private-token','xvfb-run'),0,'','XVFB_MISSING')]:
            with self.subTest(issue=issue):
                second = trial(raw,rc,stderr+' private-token')
                self.assertEqual(second['BrowserIssue'],issue)
                self.assertEqual(second['Outcomes'],[True])
                self.assertEqual(second['PlaybackMS'],0)
                self.assertNotIn('yt_playback',second['Stages'])
                self.assertNotIn('private-token',json.dumps(second))
                self.assertNotIn('128.358',second['BrowserDetail'])

    def test_native_worker_distinguishes_browser_exit_and_netlog(self):
        args = SimpleNamespace(installed_chromium=False,chromium='/not-installed/private-token',
                               progress_fd=None,video=VIDEO)
        missing = browser_report(args)
        self.assertEqual(missing['issue'],'CHROMIUM_START')
        self.assertNotIn('private-token',json.dumps(missing))
        for code,issue in [(-9,'CHROMIUM_EXIT'),(0,'NETLOG_MISSING')]:
            proc = SimpleNamespace(returncode=code,poll=lambda:code,wait=lambda timeout:code)
            with patch('probe_native_watchtime.subprocess.Popen',return_value=proc):
                answer = browser_report(args)
            self.assertEqual(answer['issue'],issue)
            self.assertEqual(answer['browser_exit'],code)
