import unittest
from reserve_pool_probe import qualify, sample_ok


class ReservePlaybackTests(unittest.TestCase):
    def test_short_trial_needs_live_control_and_never_promotes(self):
        job = dict(args=['candidate'], baseline=['active'], focus='discord')
        for outcomes, expected, full in [
                ([False, True, False], True, False), ([False, False], False, False),
                ([True, True], True, True), ([False, True, True, True], True, True)]:
            calls = []
            def probe(j):
                passed = outcomes[len(calls)]
                calls.append(j)
                return dict(Passed=passed, Measured=True)
            answer = qualify(job, probe)
            self.assertEqual(answer['Measured'], expected)
            self.assertEqual(answer['Passed'], full)
            self.assertEqual('screen' not in calls[-1], full)
            self.assertEqual(len(calls), len(outcomes))

    def test_tcp_diagnosis_keeps_common_failure_inconclusive(self):
        for direct_passes in (False, True):
            calls = []
            def probe(job):
                calls.append(job["phase"])
                return dict(Passed=direct_passes and job.get("plain", False), Measured=True, Detail="sample")
            job = dict(component="tcp", args=["candidate"], baseline=["reference"], activeArgs=["active"])
            outcome = qualify(job, probe)
            self.assertEqual(calls, ["Кандидат", "Сравнение", "Без обработки", "Действующий профиль"])
            self.assertEqual(outcome["Measured"], direct_passes)
            self.assertFalse(outcome["Passed"])

    def test_endurance_failure_compared_with_exact_active_profile(self):
        for active_passes in (False, True):
            calls = []
            def probe(job):
                calls.append(job["args"])
                if job.get("enduranceOnly"):
                    return dict(Passed=active_passes, Measured=True, Detail="control")
                return dict(Passed=False, Measured=True, CompareEndurance=True, Detail="candidate")
            outcome = qualify(dict(args=["candidate"], baseline=["active"]), probe)
            self.assertEqual(calls, [["candidate"], ["active"]])
            self.assertEqual(outcome["Measured"], active_passes)
            self.assertFalse(outcome["Passed"])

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
