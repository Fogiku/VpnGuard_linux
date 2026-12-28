"""Synthetic N200 record validation. Never start a traffic generator."""
import io
import json
import unittest

from xdp import bench


class Benchmark(unittest.TestCase):
    def setUp(self):
        self.base = dict(mode="linux", build="0"*64, cpu="N200", externalGenerator=True, case=1, iteration=1,
                         rig="a"*64, policy="b"*64, stimulus="c"*64, generatorLimitPps=2000000,
                         warmupMs=5000, durationMs=1000, sent=1000000, received=1000000,
                         receivedIPBytes=64000000, latencySamples=600, latencyMethod="rtt",
                         p50us=20, p95us=40, p99us=100, rssKiB=15000, queuePeak=120,
                         eventsLost=0, recoveryMs=None, coreBusyPermille=[300, 450, 815, 20],
                         pathProof=dict.fromkeys(bench.PROOFS, True))
        self.candidate = dict(self.base, mode="xdp-pass", build="1"*64, received=999999, receivedIPBytes=63999936,
                              p99us=150, eventsLost=2, recoveryMs=120)
        self.doc = dict(schema=bench.SCHEMA, baseline=self.base, candidate=self.candidate)

    def test_template_requires_measurement(self):
        blank = bench.template()
        self.assertEqual(set(blank["baseline"]), set(self.base))
        self.assertEqual(set(blank["candidate"]), set(self.candidate))
        with self.assertRaises(ValueError):
            bench.compare(json.dumps(blank))

    def test_complete_plan_and_pair(self):
        self.assertEqual(len(bench.CASES), 960)
        self.assertEqual(len(set(tuple(x[k] for k in bench.DIMENSIONS) for x in bench.plan())), 960)
        result = bench.compare(json.dumps(self.doc))
        self.assertFalse(result["attachAuthorized"] or result["sloAssessed"])
        self.assertEqual(result["linux"]["mpps"], 1)
        self.assertEqual(result["linux"]["ipGbps"], 0.512)
        self.assertEqual(result["delta"]["p99us"], 50)
        self.assertEqual(result["delta"]["eventsLost"], 2)
        self.assertEqual(result["delta"]["lossPpm"], 1)
        self.assertIsNone(result["delta"]["recoveryMs"])
        self.assertNotIn(self.base["rig"], json.dumps(result))

    def test_incomplete_or_unmatched_samples(self):
        for k, v in (("cpu", "N100"), ("externalGenerator", 1), ("mode", "linux"),
                     ("sent", 999999), ("warmupMs", 0), ("policy", "d"*64), ("rig", "f"*64),
                     ("durationMs", 999), ("coreBusyPermille", [9]), ("iteration", True),
                     ("coreBusyPermille", [0, 1, 1001, 50]), ("p99us", 39), ("eventsLost", -1),
                     ("case", 0), ("latencyMethod", "oneWay"), ("receivedIPBytes", 1),
                     ("generatorLimitPps", 50), ("extra", "sensitive"), ("recoveryMs", True)):
            with self.subTest(field=k), self.assertRaises(ValueError):
                bench.compare(json.dumps(dict(self.doc, candidate=dict(self.candidate, **{k: v}))))
        for key in bench.PROOFS:
            for status in (None, False, 1):
                self.candidate["pathProof"] = dict(self.base["pathProof"], **{key: status})
                with self.assertRaises(ValueError):
                    bench.compare(json.dumps(self.doc))

    def test_paired_spread_and_missing_repetition(self):
        def line(iteration, **overrides):
            a = dict(self.base, iteration=iteration, **overrides)
            b = dict(self.candidate, iteration=iteration, p99us=100+iteration, **overrides)
            return json.dumps(dict(self.doc, baseline=a, candidate=b)).encode() + b"\n"

        report = bench.series(io.BytesIO(line(1) + line(2) + line(3)))
        self.assertEqual(report["delta"]["p99us"], {"min": 1, "median": 2, "max": 3})
        self.assertIsNone(report["delta"]["recoveryMs"])
        for raw in (b"", line(1), line(1) + line(3), line(1) * 2, line(1) + line(2, rig="e"*64),
                    line(1) + line(2, build="f"*64)):
            with self.assertRaises(ValueError):
                bench.series(io.BytesIO(raw))

    def test_imix_and_boundaries(self):
        for record in (self.base, self.candidate):
            record.update(case=960, sent=1200000, received=1200000, receivedIPBytes=399600000)
        self.candidate.update(received=1199999, receivedIPBytes=399599936)
        self.assertEqual(bench.compare(json.dumps(self.doc))["workload"]["ipBytes"], "imix")
        self.base.update(receivedIPBytes=350000000)
        with self.assertRaises(ValueError):
            bench.compare(json.dumps(self.doc))
        for raw in (b"[]", b'{"a":1,"a":2}', b' ' * (bench.MAX_INPUT + 1)):
            with self.assertRaises(ValueError):
                bench.compare(raw)
