import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from reserve_pool_probe import network_check, endurance_probe, qualify, qualify_application, qualify_matrix, sample_ok



class ApplicationQualificationTests(unittest.TestCase):
    def test_combined_site_and_network_results(self):
        calls = []

        def client(cmd, data, timeout):
            calls.append((cmd, data))
            return SimpleNamespace(returncode=0, stdout=json.dumps({
                'Measured': True, 'Passed': False, 'Screen': {'Plan': int(data), 'Replies': 5},
                'Detail': 'loss'}))

        proc = SimpleNamespace(pid=123, poll=lambda: None)
        sites = dict(Passed=True, Measured=True, Outcomes=[True], Rows=[['example']])
        job = {'exe': 'gateway', 'networkPlan': '2'}
        before = (0, 0, 12)
        with patch('reserve_pool_probe.queue', return_value=before):
            combined = network_check(job, client, proc, before, sites)
            self.assertTrue(combined['Passed'])
            self.assertEqual(combined['Outcomes'], [True])
            self.assertEqual(combined['Screen']['Replies'], 5)
            self.assertEqual(calls, [(['gateway', '--reserve-network-screen'], '2')])
            with self.assertRaises(ValueError):
                network_check(dict(job, networkPlan='1'), client, proc, before)
        with patch('reserve_pool_probe.queue', return_value=(1, 0, 13)):
            with self.assertRaises(ValueError):
                network_check(job, client, proc, before)

    def test_network_screen_is_single_independent_job(self):
        seen = []

        def run(job):
            seen.append(job)
            return {"Passed": True, "Measured": True, "Screen": {"Replies": 12}}

        result = qualify({"networkScreen": True, "compare": True}, run)
        self.assertEqual(len(seen), 1)
        self.assertEqual(result["Screen"]["Replies"], 12)
        self.assertNotIn("baseline", seen[0])

    def test_requires_bracketed_direct_and_three_endurance_samples(self):
        for outcomes, passed in [
                (['tls', 'responding', 'responding', 'responding', 'tls'], True),
                (['tls', 'responding', 'timeout', 'responding', 'tls'], False),
                (['tls', 'responding', 'responding', 'responding', 'responding'], False)]:
            samples = iter(outcomes)
            roles, waits = [], []

            def probe(job):
                roles.append(job['plain'])
                return {'Measured': True, 'AppOutcome': next(samples)}

            result = qualify_application({'application': True}, probe, waits.append)
            self.assertEqual(passed, result['Passed'])
            early = outcomes[2] == 'timeout'
            self.assertEqual(roles, [True, False, False] if early else [True, False, False, False, True])
            self.assertEqual(waits, [15] if early else [15, 15])
            self.assertEqual(result['Candidate'], outcomes[1:3] if early else outcomes[1:4])

    def test_compares_each_observed_failure_class_with_controls(self):
        for failure in ("tcp-reset", "connect-timeout", "tls-timeout", "timeout"):
            cases = [([failure] + ["responding"] * 3 + [failure], True),
                     ([failure, failure], False)]
            for outcomes, passed in cases:
                samples = iter(outcomes)

                def sample(job):
                    return {"Measured": True, "AppOutcome": next(samples)}

                report = qualify_application({"application": True}, sample, lambda seconds: None)
                self.assertEqual(passed, report["Passed"], failure)

    def test_matrix_requires_all_profiles_for_three_rounds(self):
        for fail_at in (0, 4):
            observed, waits = [], []

            def sample(endpoint):
                observed.append(endpoint)
                return dict(Measured=True, Passed=len(observed) != fail_at)

            result = qualify_matrix(['tls', 'quic'], sample, waits.append)
            self.assertEqual(result['Passed'], not fail_at)
            self.assertEqual(observed, ['tls', 'quic'] * (2 if fail_at else 3))
            self.assertEqual(waits, [15] if fail_at else [15, 15])

    def test_direct_recovery_does_not_spend_a_candidate(self):
        observed = []

        def probe(job):
            observed.append(job['plain'])
            return dict(Measured=True, AppOutcome='responding')

        result = qualify_application({'application': True}, probe, self.fail)
        self.assertEqual(observed, [True])
        self.assertFalse(result['Passed'])
        self.assertEqual(result['Candidate'], [])

    def test_missing_queue_evidence_cannot_qualify(self):
        answer = qualify_application({'application': True},
                                     lambda job: {'Measured': False, 'Detail': 'missing queue'},
                                     self.fail)
        self.assertFalse(answer['Measured'])
        self.assertFalse(answer['Passed'])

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

    def test_native_endurance_control_and_repeat(self):
        forbidden = dict(result="unconfirmed", watchtime_from_start=0, cdn_http={"403": 6}, cdn_bytes=96)
        unknown = dict(forbidden, cdn_http={}, cdn_bytes=0)
        short = dict(forbidden, watchtime_from_start=45, cdn_http={"200": 3})
        good = dict(short, result="watchtime_confirmed", watchtime_from_start=103, cdn_http={"403": 1, "200": 5})
        for reports, baseline, measured, passed in [
                ([forbidden, good, forbidden], ["active"], True, False),
                ([forbidden, forbidden], ["active"], False, False),
                ([forbidden, unknown], ["active"], False, False),
                ([forbidden, good, good], ["active"], False, False),
                ([short, good, short], ["active"], False, False),
                ([forbidden], ["candidate"], False, False),
                ([forbidden], [], False, False), ([unknown], ["active"], False, False),
                ([good], ["active"], True, True)]:
            calls = []
            def probe(job):
                record = reports[len(calls)]
                calls.append((job["args"], job.get("enduranceOnly", False)))
                controls = dict(samples=[dict(control_http=204, discord_gateway="hello")])
                def client(command, data, timeout, **kwargs):
                    payload = record if data == "native" else controls
                    return SimpleNamespace(returncode=int(payload is record and payload["result"] == "unconfirmed"),
                                           stdout=json.dumps(payload))
                with patch("reserve_pool_probe.queue", side_effect=[(0, 0, 1), (0, 0, 3)]):
                    return endurance_probe(dict(job, nativeProbe="native", browserProbe="controls"),
                                           "python", client, SimpleNamespace(pid=1), (0, 0, 1))
            with self.subTest(reports=reports, baseline=baseline):
                answer = qualify(dict(args=["candidate"], baseline=baseline), probe)
                self.assertEqual((answer["Measured"], answer["Passed"]), (measured, passed))
                self.assertEqual(bool(answer.get("RetryEndurance")), not measured)
                self.assertEqual(calls, [(["candidate"], False), (baseline, True), (["candidate"], True)][:len(reports)])

    def test_quic_shared_tcp_requires_two_observations(self):
        for reverse in (False, True):
            for both in (False, True):
                calls = []
                def probe(job):
                    calls.append(job["args"])
                    return dict(Passed=False, Measured=False, OnlyTCP=len(calls) == 1 or both, Detail="TCP")
                result = qualify(dict(args=["candidate"], baseline=["active"], component="quic", reverse=reverse), probe)
                self.assertEqual(calls, [["active"], ["candidate"]] if reverse else [["candidate"], ["active"]])
                self.assertEqual(bool(result.get("QUICUnavailable")), both)
                self.assertFalse(result["Measured"])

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

    def test_discord_site_failure_must_repeat_only_on_candidate(self):
        for target in ['https://gateway.discord.gg', 'https://discord.com', 'https://cdn.discordapp.com/image']:
            for base, repeat, dns, expected in [(True, False, False, True), (False, False, False, False),
                                                (True, True, False, False), (True, False, True, False)]:
                calls = []
                def probe(j):
                    ok = [False, base, repeat][len(calls)]
                    calls.append(j)
                    return dict(Outcomes=[ok], Reasons=['DNS' if dns else 'probe'], Passed=ok)
                outcome = qualify(dict(targets=[target], args=['new'], baseline=['active']), probe)
                self.assertEqual(outcome['Measured'], expected)
                self.assertEqual(outcome.get('Focus'), 'discord' if expected else '')
                self.assertEqual([j['args'] for j in calls], [['new'], ['active'], ['new']])
                self.assertTrue(all(j['targets'] == [target] for j in calls))

    def test_unrelated_site_does_not_trigger_discord_recheck(self):
        calls = []
        def probe(j):
            calls.append(j)
            return dict(Outcomes=[False], Reasons=['failure'], Passed=False)
        qualify(dict(targets=['https://discord.com.example.org'], args=['new'], baseline=['active']), probe)
        self.assertEqual(len(calls), 1)

    def test_discord_browser_failure_needs_reference(self):
        for base, repeat, expected in [(False, False, False), (True, False, True), (True, True, False)]:
            def probe(j):
                if not j.get('screen'):
                    return dict(Focus='discord', Measured=True, Passed=False, Detail='Hello')
                self.assertEqual(j['screen'], 'discord')
                return dict(Measured=True, Passed=base if j['args'] == ['active'] else repeat)
            outcome = qualify(dict(args=['new'], baseline=['active']), probe)
            self.assertEqual(outcome['Measured'], expected)
            self.assertFalse(outcome['Passed'])
            self.assertEqual(outcome.get('Focus') == 'discord', expected)

    def test_video_start_repeats_and_preserves_partial_success(self):
        for reference, repeat, expected in [(True, False, True), (True, True, False), (False, False, False)]:
            def probe(j):
                if not j.get("screen"):
                    return dict(Measured=True, Passed=False, Focus="video", Detail="short",
                                Stages={"yt_short": "fail", "dc_gateway": "ok"}, SiteOutcomes=[True])
                self.assertEqual(j["screen"], "video")
                return dict(Measured=True, Passed=reference if j["args"] == ["active"] else repeat)
            outcome = qualify(dict(args=["new"], baseline=["active"]), probe)
            self.assertEqual(outcome["Measured"], expected)
            self.assertEqual(outcome.get("Paired", False), expected)
            self.assertEqual(outcome["Stages"], {"yt_short": "fail", "dc_gateway": "ok"})
            self.assertEqual(outcome["SiteOutcomes"], [True])

    def test_joint_browser_results_do_not_replace_sites(self):
        from reserve_pool_probe import joint_playback
        score = dict(Measured=True, Passed=True, Screen={"Hello": True}, Outcomes=[True])
        with patch("reserve_pool_probe.endurance_probe", return_value=dict(
                Stages={"yt_playback": "fail", "dc_gateway": "ok"}, Detail="0/90")):
            checked = joint_playback({}, score, "python", None, None, ())
        self.assertEqual(checked["Stages"]["yt_playback"], "fail")
        self.assertTrue(checked["Screen"]["Hello"])
        self.assertEqual(checked["Outcomes"], [True])
        with patch("reserve_pool_probe.endurance_probe", side_effect=OSError):
            checked = joint_playback({}, score, "python", None, None, ())
        self.assertNotIn("Stages", checked)
        self.assertEqual(checked["BrowserIssue"], "PROBE_IO")
        self.assertNotIn("Xvfb", checked["BrowserDetail"])


class CandidateDiscordTests(unittest.TestCase):
    def test_paired_network_failure_before_browser(self):
        job = dict(networkPlan='35', args=['new'], baseline=['active'], focus='video')
        for mode in ('paired', 'shared', 'transient'):
            seen = []

            def probe(config):
                seen.append(config['args'][0])
                sample = dict(Plan=35, Hello=False, API=True, CDN=True)
                if len(seen) == 1:
                    return dict(NetworkFailed=True, Screen=sample, Passed=False, Measured=False,
                                Detail='voice failed', Outcomes=[True])
                self.assertTrue(config['networkScreen'])
                passed = (len(seen) == 2 and mode != 'shared') or mode == 'transient'
                return dict(Passed=passed, Measured=True, Screen=dict(sample, Hello=passed))

            result = qualify(job, probe)
            self.assertFalse(result['Passed'])
            self.assertEqual(result['Measured'], mode == 'paired')
            self.assertFalse(result['Screen']['Hello'])
            self.assertEqual(seen, ['new', 'active'] if mode == 'shared' else ['new', 'active', 'new'])
            if mode == 'paired':
                self.assertEqual(result['Focus'], 'discord')
                self.assertTrue(result['Paired'])
            if mode == 'shared':
                self.assertTrue(result['Common'])

class OriginalBlockcheckTests(unittest.TestCase):
    def test_only_known_profiles_from_summary(self):
        from reserve_pool_probe import blockcheck_summary
        spec = '--payload=tls_client_hello --lua-desync=multisplit:pos=midsld'
        report = ('* testing\n* SUMMARY\n'
                  'curl_test_https_tls12 ipv4 discord.com : nfqws2 ' + spec + '\n'
                  'curl_test_https_tls13 ipv4 discord.com : nfqws2 ' + spec + ' extra\n'
                  'curl_test_http3 ipv4 www.youtube.com : working without bypass\n'
                  '* COMMON\n'
                  'curl_test_https_tls12 ipv4 www.youtube.com : nfqws2 ' + spec)
        result = blockcheck_summary(report, {spec:'multisplit'})
        self.assertEqual(result['Suggestions'], {'discord.com https_tls12':['multisplit']})
        self.assertEqual(result['Direct'], ['www.youtube.com http3'])
        self.assertFalse(result['Passed'])
        for bad in ('', '* SUMMARY\nnew format'):
            with self.assertRaises(ValueError):
                blockcheck_summary(bad, {spec:'multisplit'})

    def test_blockcheck_rejects_host_namespace(self):
        from reserve_pool_probe import original_blockcheck
        import os
        if not os.path.exists('/proc/self/ns/net'):
            self.skipTest('requires Linux namespace handles')
        with self.assertRaises(ValueError):
            original_blockcheck({'parent':os.readlink('/proc/self/ns/net')})
