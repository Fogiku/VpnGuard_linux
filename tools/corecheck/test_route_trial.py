"""Regression cases for route-copy rehearsal and unsupported inputs."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import plan_migration
import route_trial


class Trial(unittest.TestCase):
    def setUp(self):
        self.routes = dict(profiles=[dict(id="secret", name="private", rules=[
            dict(id="deny", match="198.51.100.0/24, tcp:8000-8099", exit="block"),
            dict(id="allow", exit="direct", last=True)])],
            clients={"10.0.0.1": "secret"})

    def test_combinations_and_order(self):
        self.routes["profiles"][0]["rules"].insert(1, dict(match="tcp:8050", exit="direct"))
        candidate = route_trial.build(self.routes)
        for text in ("secret", "private", "10.0.0.1", "deny"):
            self.assertNotIn(text, json.dumps(candidate))
        table = {(v["Flow"]["Protocol"], v["Flow"]["Dst"], v["Flow"]["DstPort"]):
                 (v["Action"], v["RuleID"]) for v in candidate["Cases"]}
        self.assertEqual(table["tcp", "198.51.100.0", 8050], ("block", "r0_tcp"))
        self.assertEqual(table["tcp", "198.51.101.0", 8050], ("direct", "r1_tcp"))
        self.assertEqual(table["tcp", "198.51.100.255", 8099], ("block", "r0_tcp"))
        self.assertEqual(table["udp", "198.51.100.0", 8000], ("direct", ""))
        self.assertEqual(table["tcp", "198.51.100.0", 8100], ("direct", ""))

    def test_never_skip_unsupported_semantics(self):
        for attrs in [dict(match="example.com"), dict(match="tcp:0"), dict(exit="wg"),
                      dict(preset="service"), dict(match="udp:53, tcp:53"), dict(unknown=1)]:
            routes = copy.deepcopy(self.routes)
            routes["profiles"][0]["rules"][0].update(attrs)
            with self.assertRaises(route_trial.Unsupported):
                route_trial.build(routes)
        for name in ("global", "overrides", "services", "policy", "applications", "lan", "unknown"):
            with self.assertRaises(route_trial.Unsupported):
                route_trial.build(dict(self.routes, **{name: {"private": True}}))

    def test_no_partial_profile_set(self):
        for clients in ({}, {"::1": "secret"}, {"10.1.1.1": "another"},
                        {f"10.0.0.{i}": "secret" for i in range(120)}):
            with self.assertRaises(route_trial.Unsupported):
                route_trial.build(dict(self.routes, clients=clients))

    def test_recheck_detects_changed_copy(self):
        with tempfile.TemporaryDirectory() as work:
            data = Path(work) / "data"
            data.mkdir()
            for f in ("config.json", "routes.json"):
                (data / f).write_bytes(b"{}")
            def change(agent, restored, work):
                (restored / "routes.json").write_bytes(b"changed")
            with patch.object(plan_migration, "check_network", side_effect=change):
                with self.assertRaises(ValueError):
                    plan_migration.verify_return(None, data, work)
            self.assertEqual((data / "routes.json").read_bytes(), b"{}")
