import json
import unittest

from acceleration import review, MAX_BYTES


class AccelerationReview(unittest.TestCase):
    def setUp(self):
        self.kernel = {"btfReadable": True, "bpffsMounted": True, "jitEnable": 1,
                       "config": dict.fromkeys(["BPF", "BPF_SYSCALL", "BPF_JIT", "DEBUG_INFO_BTF"], "y")}
        self.nic = {"xdp": "notReported", "rxQueues": 1, "txQueues": 1,
                    "driver": "r8169", "speedMbps": 1000}
        self.inventory = {"schema": "vpnguard.inventory.v1", "linux": self.kernel, "nics": [self.nic]}
        self.report = {"schema": "vpnguard.core-report.v1", "simulation": False, "inventory": self.inventory}

    def test_inventory_does_not_authorize_xdp(self):
        self.kernel["config"]["XDP_SOCKETS"] = "y"
        result = review(json.dumps(self.report))
        self.assertEqual(result, review(json.dumps(self.inventory)))
        self.assertEqual(result["baseline"], "linux")
        self.assertIs(result["attachAuthorized"], False)
        self.assertEqual(result["nics"][0]["next"], "isolatedProbeRequired")
        self.assertEqual(result["nics"][0]["rxQueues"], 1)
        self.assertEqual(result["missing"] + result["unknown"], [])

    def test_incomplete_or_disabled(self):
        self.kernel["config"] = {"BPF": "n"}
        self.kernel["jitEnable"] = True
        self.nic["rxQueues"] = True
        result = review(json.dumps(self.report))
        self.assertIn("BPF", result["missing"])
        self.assertIn("BPF_SYSCALL", result["unknown"])
        self.assertIn("jitEnable", result["unknown"])
        self.assertIsNone(result["nics"][0]["rxQueues"])
        self.assertEqual(result["nics"][0]["next"], "checkInventory")

    def test_do_not_export_identifiers_or_claim_existing_program(self):
        self.nic.update(driver="private", xdp="multi")
        self.inventory["nics"].append({"xdp": "private", "txQueues": "private"})
        result = review(json.dumps(self.report))
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual([card["next"] for card in result["nics"]], ["checkOwnership", "checkInventory"])

    def test_fail_closed(self):
        self.report["simulation"] = True
        for data in (json.dumps(self.report), b'{"a":1,"a":2}', b'[]', b' ' * (MAX_BYTES + 1),
                     json.dumps(dict(self.inventory, nics=[{}] * 33))):
            with self.assertRaises(ValueError):
                review(data)
