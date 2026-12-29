import unittest

from check_dpi_parity import CASES, REASONS, compare, parse


class DPIReference(unittest.TestCase):
    def test_require_complete_unique_observations(self):
        lines = [f"VG_DPI {p} {n} {s} none invalid" for p, n, s in sorted(CASES)]
        self.assertEqual(len(parse("\n".join(lines))), 32)
        for invalid in [lines[:-1], lines + lines[:1], lines + ["VG_DPI udp extra unknown none unknown"]]:
            with self.assertRaises(ValueError):
                parse("\n".join(invalid))

    def test_matching_mistakes_are_not_parity(self):
        agent, core = {}, {}
        for case in CASES:
            _, name, scenario = case
            old, new = REASONS[scenario]
            agent[case] = (name if old == "eligible" else "none", old)
            core[case] = (name if new == "confirmed" else "none", new)
        self.assertEqual(compare(agent, core), (32, 8))
        for scenario in ("unknown", "lost", "reuse", "unmapped", "unconfirmed"):
            key = "udp", "discord", scenario
            with self.assertRaises(ValueError):
                compare({**agent, key: ("discord", "eligible")},
                        {**core, key: ("discord", "confirmed")})
        with self.assertRaises(ValueError):
            compare(agent, {**core, ("tcp", "youtube", "confirmed"): ("discord", "confirmed")})
