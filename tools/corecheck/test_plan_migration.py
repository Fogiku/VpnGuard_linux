import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import plan_migration as migration


class PlanMigration(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.data = Path(work.name)
        (self.data / "config.json").write_text('{"token":"private-value"}')
        self.routes = self.data / "routes.json"

    def test_inventory(self):
        self.routes.write_text(json.dumps({"profiles": [{"id": "private-profile", "rules": [{"last": True}]}],
                                           "clients": {"10.0.0.1": "private-profile"}}))
        report = migration.inventory(self.data)
        self.assertEqual(report["blockers"], [])
        self.assertFalse(report["activation_allowed"])
        self.assertEqual(report["profile_rules"], 1)
        for word in ("token", "private", "10.0.0.1"):
            self.assertNotIn(word, json.dumps(report))

    def test_limits_and_references(self):
        self.routes.write_text(json.dumps({"profiles": [{"id": "a"}] * 64 + [{"id": "../test"}],
                                           "clients": {"opaque": "missing"}}))
        self.assertEqual(migration.inventory(self.data)["blockers"],
                         ["duplicate_profile", "profile_capacity", "profile_id", "review_fallback", "unresolved_client"])
        self.routes.write_text('{"profiles":[],"profiles":[]}')
        with self.assertRaises(ValueError):
            migration.inventory(self.data)

    def test_validation_and_cleanup(self):
        paths = []

        def run(args, **kwargs):
            if args[1] == "--restore-copy":
                self.assertIs(kwargs["stdin"], stream)
                paths.append(args[-1])
                data = args[-1] / "data"
                data.mkdir(parents=True)
                (data / "config.json").write_text("{}")
            else:
                self.assertEqual(args[1], "--check-network-settings")
                self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
                return subprocess.CompletedProcess(args, 0, stdout=b"NO_NETWORK_POLICY_OK")

        stream = object()
        with patch.object(subprocess, "run", side_effect=run):
            with self.assertRaises(ValueError):
                migration.preflight(self.data, self.data, stream)
        self.assertFalse(paths[0].exists())

    def test_scoped_bindings_and_review(self):
        self.routes.write_text(json.dumps({
            "profiles": [{"id": "safe", "rules": [{"last": True}]}],
            "lan": {"secret": {"profile": "missing"}},
            "overrides": {"10.1.1.1": [{"id": "secret"}]},
            "policy": {"secret": {"reserve": "tunnel"}}, "applications": {"secret": {}}
        }))
        plan = migration.inventory(self.data)
        self.assertEqual(plan["blockers"], ["unresolved_lan_profile"])
        self.assertEqual(plan["client_overrides"], 1)
        self.assertIn("map_exit_policies", plan["manual_review"])
        self.assertNotIn("secret", json.dumps(plan))

    def test_no_decrypted_data_during_rehearsal(self):
        root = []
        def run(args, **opts):
            if args[1] == "--restore-copy":
                root.append(args[-1])
                data = args[-1] / "data"
                data.mkdir(parents=True)
                (data / "config.json").write_text('{"password":"secret"}')
                (data / "routes.json").write_text('{"profiles":[{"id":"sample","rules":[{"last":true}]}]}')
            elif args[1] == "--check-network-settings":
                return subprocess.CompletedProcess(args, 0, stdout=b"NETWORK_POLICY_OK\n")
            else:
                self.assertEqual(args[1:], ["--pilot-check-profiles"])
                self.assertFalse(root[0].exists())
                self.assertEqual(opts["env"], {"TMPDIR": opts["cwd"]})
                self.assertEqual(opts["input"], b'["sample"]')
                proof = migration.hashlib.sha256(opts["input"]).hexdigest()
                return subprocess.CompletedProcess(args, 0, stdout=f"vpnguard.profile-copy.v1 1 {proof}\n".encode())
        with patch.object(subprocess, "run", side_effect=run):
            report = migration.preflight(self.data, self.data, object(), self.data)
        self.assertEqual(report["profile_rehearsal"], "verified_twice")
        self.assertNotIn("sample", json.dumps(report))
        self.assertFalse(report["activation_allowed"])

    def test_reject_wrong_proof(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=b"ok\n")):
            with self.assertRaises(ValueError):
                migration.rehearse(self.data, ["example"])
