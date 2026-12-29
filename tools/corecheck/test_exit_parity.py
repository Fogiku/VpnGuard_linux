import unittest

from check_exit_parity import CASES, compare


class ExitComparison(unittest.TestCase):
    def test_incomplete_or_matching_unsafe_decisions(self):
        agent, core = {}, {}
        for case in CASES:
            profile, proto, dns, mask = case
            chosen = {"home": ("block", "a", "b", "a"),
                      "office": ("block", "a", "b", "b")}[profile][int(mask)]
            reason = "rule" if chosen == ("a" if profile == "home" else "b") else "reserve"
            if chosen == "block":
                reason = "exit_unavailable"
            if dns == "expired":
                chosen, reason = "block", "pending_dns"
            agent[case] = ("video" if dns == "fresh" else "fallback", chosen, "agent")
            core[case] = ("video_"+proto, chosen, reason)
        self.assertEqual(compare(agent, core), 32)
        case = ("home", "tcp", "expired", "3")
        with self.assertRaises(ValueError):
            compare({}, core)
        core[case] = ("video_tcp", "direct", "pending_dns")
        with self.assertRaises(ValueError):
            compare(agent, core)
        agent[case] = ("fallback", "direct", "agent")
        with self.assertRaises(ValueError):
            compare(agent, core)
