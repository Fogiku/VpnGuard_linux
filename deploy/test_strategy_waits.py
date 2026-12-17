"""No external services. Simulate an append-only Chromium log and worker clock."""
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from probe_native_watchtime import Watchtime, summarize, observe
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
