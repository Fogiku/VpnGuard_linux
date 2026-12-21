"""Contract fixtures only. No server or gateway is started."""
import datetime
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator, FormatChecker


CONTRACTS = Path(__file__).resolve().parents[2] / "docs/core-v2/contracts"
FORMATS = FormatChecker()


@FORMATS.checks("date-time", raises=ValueError)
def utc_timestamp(value):
    if isinstance(value, str):
        datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    return True


class PolicyContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        schema = json.loads((CONTRACTS / "policy.schema.json").read_text())
        Draft202012Validator.check_schema(schema)
        cls.validate = Draft202012Validator(schema, format_checker=FORMATS)
        cls.request, cls.result, cls.event = json.loads((CONTRACTS / "example.json").read_text())

    def test_example(self):
        for item in (self.request, self.result, self.event):
            self.validate.validate(item)
        for field in ("commandId", "correlationId"):
            self.assertEqual(self.request[field], self.result[field])
        self.assertEqual(self.event["operationId"], self.result["operationId"])
        self.assertEqual(self.request["profileId"], self.event["profileId"])
        self.assertEqual(self.request["commandId"], self.event["causationId"])
        self.assertEqual(self.request["expectedRevision"] + 1, self.result["revision"])
        self.assertEqual(self.result["revision"], self.event["revision"])
        self.assertEqual(self.request["correlationId"], self.event["correlationId"])

    def test_statuses(self):
        base = {key: self.result[key] for key in ("schemaVersion", "kind", "commandId", "correlationId")}
        plan = self.result["planDigest"]
        self.validate.validate(dict(self.request, action="policy.preview"))
        self.validate.validate(dict(base, status="previewed", revision=16, planDigest=plan))
        self.validate.validate(dict(base, status="accepted", operationId="op1", planDigest=plan))
        self.validate.validate(dict(base, status="rejected", error="denied"))
        for state in ("compensated", "recovery_required"):
            self.validate.validate(dict(base, status=state, operationId="op1", error="verification"))

    def test_invalid_envelopes(self):
        for item, changes in [
            (self.request, {"actor": "admin"}), (self.request, {"scope": "*"}),
            (self.request, {"fencingEpoch": 99}), (self.request, {"action": "shell"}),
            (self.request, {"expectedRevision": -1}), (self.request, {"profileId": "../other"}),
            (self.request, {"deadline": "2026-02-30T12:00:00Z"}),
            (self.request, {"candidateDigest": "bad"}), (self.result, {"error": "conflict"}),
            (self.result, {"status": "accepted"}), (self.result, {"revision": 0}), (self.event, {"sequence": 0}),
            (self.event, {"generation": 0}), (self.event, {"producer": "module"}),
            (self.event, {"classification": "public"}), (self.event, {"payload": "private"}),
        ]:
            with self.subTest(change=changes):
                self.assertFalse(self.validate.is_valid(dict(item, **changes)))
        for item in (self.request, self.result, self.event):
            self.assertFalse(self.validate.is_valid(dict(item, schemaVersion=2)))
            for missing in item:
                with self.subTest(kind=item["kind"], missing=missing):
                    self.assertFalse(self.validate.is_valid({k: v for k, v in item.items() if k != missing}))


class PlatformContract(unittest.TestCase):
    def test_messages(self):
        schema = json.loads((CONTRACTS / "platform.schema.json").read_text())
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema, format_checker=FORMATS)
        messages = json.loads((CONTRACTS / "platform.example.json").read_text())
        for msg in messages:
            validator.validate(msg)
        manifest, observation, command, receipt = messages
        validator.validate(dict(manifest, permissions=["flow.observe", "policy.observe"]))
        for permissions in (["policy.observe"], ["flow.observe", "policy.write"],
                            ["flow.observe", "policy.observe", "policy.observe"]):
            self.assertFalse(validator.is_valid(dict(manifest, permissions=permissions)))
        self.assertEqual(manifest["moduleId"], observation["producer"])
        for k in ("operationId", "correlationId", "phase", "epoch", "planDigest"):
            self.assertEqual(command[k], receipt[k])
        self.assertLess(observation["timestamp"], observation["expiresAt"])
        request, result, event = json.loads((CONTRACTS / "example.json").read_text())
        for key in ("operationId", "correlationId", "planDigest"):
            self.assertEqual(result[key], receipt[key])
        self.assertLessEqual(command["deadline"], request["deadline"])
        self.assertEqual(event["producer"], command["owner"])
        self.assertEqual(event["generation"], command["generation"])
        validator.validate(dict(receipt, status="refused", error="stale_epoch"))
        validator.validate(dict(receipt, status="unknown", error="timeout"))
        for msg, change in [
            (manifest, dict(permissions=["network.write"])), (manifest, dict(apiVersions=[])),
            (manifest, dict(limits={})), (manifest, dict(artifactDigest="invalid")),
            (observation, dict(confidence=101)), (observation, dict(clientId="")),
            (observation, dict(route="direct")), (observation, dict(expiresAt="never")),
            (command, dict(epoch=0)), (command, dict(owner="classifier")),
            (command, dict(shell="untrusted")), (receipt, dict(status="committed")),
            (receipt, dict(error="timeout")), (receipt, dict(status="unknown")),
        ]:
            with self.subTest(change=change):
                self.assertFalse(validator.is_valid(dict(msg, **change)))
