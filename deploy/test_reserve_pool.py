import unittest
from reserve_pool_probe import qualify, sample_ok


class ReservePlaybackTests(unittest.TestCase):
    def test_requires_control_websocket_and_observed_media(self):
        sample = dict(control_http=204, discord_gateway='hello', playback='playing',
                      continuous_seconds=5, media_network={'peers': [{'protocol': 'h2'}]})
        self.assertTrue(sample_ok(sample))
        for field, value in [('control_http', 403), ('discord_gateway', 'timeout'),
                             ('playback', 'unconfirmed'), ('continuous_seconds', 4.9),
                             ('media_network', {'peers': []})]:
            with self.subTest(field=field):
                self.assertFalse(sample_ok(dict(sample, **{field: value})))

    def test_compare_same_endpoint_and_require_repeated_failure(self):
        job = dict(targets=['ytvideo'], args=['candidate'], baseline=['active'])
        for base, repeat, expected in [(True,False,True),(False,False,False),(True,True,False)]:
            calls = []
            def probe(j):
                calls.append(j)
                ok = [False, base, repeat][len(calls)-1]
                return dict(Outcomes=[ok], Reasons=["HTTP 204" if ok else "HTTP 403"],
                            Passed=ok, CDN="rr1---sn-example.googlevideo.com")
            outcome = qualify(job, probe)
            self.assertEqual(outcome['Measured'], expected)
            self.assertFalse(outcome['Passed'])
            self.assertEqual([j['args'] for j in calls], [['candidate'], ['active'], ['candidate']])
            self.assertEqual(calls[1]['cdn'], calls[2]['cdn'])
