import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import core_snapshot as snap


class FieldSnapshot(unittest.TestCase):
    def test_local_names_separate_and_restricted(self):
        def output(*cmd):
            if "list-units" in cmd:
                return "vpnguard-private.timer loaded active"
            return json.dumps({"nftables":[{"table":{"name":"private","family":"inet"}},
                {"table":{"name":"<unsafe>","family":"inet"}},
                {"rule":{"family":"inet","table":"private","chain":"a","expr":[{"queue":{"num":208}}]}}]})
        with patch.object(snap, "queue_readings", return_value={}), patch.object(snap, "command", output):
            names = snap.local_names()["localNames"]
            self.assertEqual(names, ["Timer · vpnguard-private.timer","inet · private · NFQUEUE 208"])
            self.assertNotIn("private", json.dumps(snap.nft_evidence()))

    def test_effective_rights_and_ipv6_context(self):
        with tempfile.TemporaryDirectory() as d:
            proc = Path(d)
            (proc / "status").write_text("Name: private\nSeccomp: 2\nCapEff: 0000000000003000\n")
            rights = snap.process_sandbox(proc)
            self.assertTrue(rights["effective"]["netAdmin"] and rights["effective"]["netRaw"])
            self.assertFalse(rights["effective"]["sysAdmin"])
            self.assertEqual(rights["seccomp"], 2)
        with patch.object(snap,"value",return_value="1"), patch.object(snap,"command",side_effect=[
                '[{"addr_info":[{"family":"inet6","scope":"global","local":"2001:db8::1"}]}]',
                '[{"dst":"default"},{"dst":"default","type":"unreachable"}]']):
            data = snap.ipv6_context()
            self.assertTrue(data["forwarding"])
            self.assertEqual((data["globalAddresses"], data["unicastDefaults"]), (1, 1))

    def test_no_secrets_or_identifiers(self):
        def output(*cmd):
            if cmd[0] == "ethtool":
                raise FileNotFoundError()
            if cmd[0] == "ip":
                return '[{"address":"192.0.2.1","ifname":"private"}]'
            if cmd[0] == "nft":
                return '{"nftables":[{"table":{"family":"inet","name":"private"}}]}'
            if "list-units" in cmd:
                return "vpnguard-update-private.timer loaded active waiting private"
            if "show" in cmd or "cat" in cmd:
                return "0"
            self.fail(cmd)

        with tempfile.TemporaryDirectory() as d, patch.object(snap, "command", output):
            (Path(d) / "routes-pending.json").write_text("private")
            (Path(d) / "config.json").write_text("192.0.2.1")
            report = snap.snapshot(Path(d))
        self.assertEqual(report["network"]["ipv6"], {"rules": 1, "routes": 1})
        self.assertFalse(report["network"]["nftTables"]["inetVpnGuard"])
        self.assertEqual(report["activeTimers"]["update"], 1)
        self.assertIsNone(report["pendingFiles"])
        self.assertIsNone(report["runningMatches1_9_173"])
        self.assertIsNone(report["sameBinary"])
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn("192.0.2.1", json.dumps(report))

    def test_missing_and_malformed_are_unknown(self):
        for value in ("denied", "{}", "null", '{"nftables":[null]}'):
            with patch.object(snap, "command", return_value=value):
                report = snap.snapshot(Path("/does-not-exist"))
                self.assertIsNone(report["network"]["nftTables"])
                self.assertIsNone(report["network"]["ipv4"]["routes"])
                self.assertIsNone(report["activeTimers"])
                self.assertIsNone(report["pendingFiles"])
                self.assertIsNone(report["service"])

    def test_changed_pid_and_different_artifacts(self):
        with patch.object(snap, "service_pid", side_effect=[os.getpid(), 0]):
            self.assertIsNone(snap.probe(lambda: snap.live_binary(Path("."))))
        with patch.object(snap, "command", side_effect=FileNotFoundError), \
                patch.object(snap.platform, "machine", return_value="x86_64"), \
                patch.object(snap, "digest", return_value="a" * 64), \
                patch.object(snap, "live_binary", return_value={
                    "activePid": True, "sha256": snap.REFERENCE["amd64"]}):
            report = snap.snapshot(Path("/does-not-exist"))
        self.assertFalse(report["sameBinary"])
        self.assertTrue(report["runningMatches1_9_173"])

    def test_service_data_matches_only_the_selected_directory(self):
        self.assertEqual(snap.service_options([]), (False, Path("/var/lib/vpnguard")))
        self.assertEqual(snap.service_options(["-sim"]), (True, Path("data-sim")))
        self.assertEqual(snap.service_options(["--sim=false", "-data=/custom"]), (False, Path("/custom")))
        with self.assertRaises(ValueError):
            snap.service_options(["--unknown"])
        with tempfile.TemporaryDirectory() as d:
            proc = Path(d)
            data = proc / "root" / "private"
            data.mkdir(parents=True)
            (proc / "cmdline").write_bytes(b"svc\0--sim\0--listen=:8766\0--data\0/private\0")
            (data / "routes-pending.json").write_text("private")
            self.assertFalse(snap.check_data(proc, proc)["dataMatches"])
            options = snap.check_data(proc, data)
            self.assertEqual(options, {"dataMatches": True, "simulated": True})
            with patch.object(snap, "command", side_effect=FileNotFoundError), \
                    patch.object(snap, "live_binary", return_value={"sha256": None, "options": options}):
                report = snap.snapshot(data)
            self.assertTrue(report["pendingFiles"]["routes"])
            self.assertNotIn("private", json.dumps(report))

    def test_bounded_and_read_only(self):
        with tempfile.TemporaryDirectory() as d:
            fifo = Path(d) / "pipe"
            os.mkfifo(fifo)
            self.assertIsNone(snap.probe(lambda: snap.digest(fifo)))
        with patch.object(snap, "LIMIT", 8):
            self.assertIsNone(snap.probe(lambda: snap.command("printf", "123456789")))
        self.assertIsNone(snap.probe(lambda: snap.command("false")))

    def test_cpu_memory_and_nic(self):
        with tempfile.TemporaryDirectory() as d, patch.object(snap, "PROC", Path(d)), \
                patch.object(snap, "SYS", Path(d)):
            def put(file, text):
                p = Path(d) / file
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text + "\n")

            put("cpuinfo", "model name\t: Intel(R) N200\ncpu MHz\t: 818.5\nflags\t: fpu")
            put("class/hwmon/hwmon1/name", "coretemp")
            put("class/hwmon/hwmon1/temp1_input", "44100")
            put("meminfo", "MemTotal:    8000000 kB\nSwapTotal: 0 kB")
            put("devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq", "3700000")
            put("class/net/private/device/vendor", "0x10ec")
            put("class/net/private/device/current_link_speed", "5.0 GT/s PCIe")
            put("class/net/private/device/msi_irqs/40", "msi")
            put("irq/40/effective_affinity_list", "0-3")
            put("class/net/private/speed", "-1")
            put("class/net/private/queues/rx-0/test", "")
            with patch.object(snap, "command", side_effect=FileNotFoundError):
                info = snap.snapshot(Path(d))
            self.assertTrue(info["intelN200"])
            self.assertEqual(info["cpu"]["sampleMHzMin"], 818.5)
            self.assertEqual(info["cpu"]["maxMHz"], 3700)
            self.assertEqual(info["cpu"]["hottestC"], 44.1)
            self.assertIsNone(info["memory"]["MemAvailableKiB"])
            self.assertEqual(info["memory"]["SwapTotalKiB"], 0)
            self.assertEqual(info["nics"][0]["irq"]["effectiveCPULists"], ["0-3"])
            self.assertIsNone(info["nics"][0]["speedMbps"])
            self.assertIsNone(info["nics"][0]["offloads"])
            self.assertEqual(info["nics"][0]["pci"]["linkGTs"], 5.0)
            with patch.object(snap, "command", side_effect=[
                    '[{"ifname":"private","xdp":{"attached":"drv"}}]',
                    "rx-hashing: on\ntx-checksumming: off [fixed]\nprivate: on",
                    "Combined: 4\nCurrent hardware settings:\nCombined: 2"]):
                card, = snap.nic_inventory()
            self.assertEqual(card["xdp"], "driver")
            self.assertEqual(card["channels"]["active"]["combined"], 2)
            self.assertTrue(card["offloads"]["rx-hashing"])
            self.assertFalse(card["offloads"]["tx-checksumming"])
            self.assertNotIn("private", json.dumps([card, info]))
            put("cpuinfo", "Hardware: ARM")
            self.assertIsNone(snap.cpu_info()["model"])

    def test_timer_roles_and_permissions(self):
        with patch.object(snap, "command", side_effect=[
                "vpnguard-timer-probe-private.timer loaded active waiting",
                "Triggers=vpnguard-timer-probe-private.service\nTransient=yes\nFragmentPath=/run/private",
                "LoadState=loaded\nUser=private\nNoNewPrivileges=yes\nCapabilityBoundingSet=cap_net_admin"]):
            counts, details = snap.timers()
        self.assertEqual(counts["other"], 1)
        self.assertEqual(details[0]["roleHint"], "timer-probe")
        self.assertTrue(details[0]["pairedService"])
        self.assertFalse(details[0]["service"]["root"])
        self.assertTrue(details[0]["service"]["netAdminBound"])
        self.assertNotIn("private", json.dumps(details))
        with patch.object(snap, "command", side_effect=[
                "vpnguard-private.timer loaded active waiting", "Triggers=private.service"]):
            _, details = snap.timers()
        self.assertEqual(details[0]["roleHint"], "unknown")
        self.assertIsNone(details[0]["service"])

    def test_two_intel_platforms(self):
        for model, expected in [
                ("Intel(R) N100", (True, False)),
                ("Intel(R) Processor N200", (False, True)),
                ("Intel(R) N1000", (False, False)),
                ("Other N200", (False, False)), (None, (None, None))]:
            with self.subTest(model=model):
                self.assertEqual(tuple(snap.intel_model(model, sku) for sku in ("N100", "N200")), expected)

    def test_cpu_activity_is_passive_and_bounded(self):
        first = {i: (0,) * 8 for i in range(4)}
        last = {0: (5, 0, 5, 70, 10, 0, 10, 0), 1: first[1], 2: (-1,) * 8}
        with patch.object(snap, "activity_counters", side_effect=[first, last]), \
                patch.object(snap.time, "sleep") as sleep, \
                patch.object(snap.time, "monotonic", side_effect=[0, 1.001]):
            self.assertEqual(snap.cpu_sample(), {"durationMs": 1001,
                             "cores": [{"cpu": 0, "busyPct": 20.0, "softirqPct": 10.0}]})
            sleep.assert_called_once_with(1)

    def test_table_and_timer_hints_do_not_export_raw_names(self):
        tables = [{"table": {"family": fam, "name": name}} for fam, name in
                  [("ip", "nat"), ("ip6", "wg-quick-private"), ("inet", "private"), ("inet", "vpnguard")]]
        with patch.object(snap, "command", side_effect=[
                json.dumps({"nftables": tables}),
                "Triggers=vpnguard-private.service\nTimersCalendar=private",
                "LoadState=loaded\nUser=private\nResult=exit-code\nType=oneshot\nExecMainStartTimestampMonotonic=1"]):
            nft = snap.nft_tables()
            timer = snap.timer_summary("vpnguard-private-watchdog.timer")
        self.assertEqual(nft["otherHints"], {"ip/nat": 1, "ip6/wg-quick": 1, "inet/unknown": 1})
        self.assertTrue(timer["calendar"])
        self.assertEqual(timer["roleHint"], "watchdog")
        self.assertTrue(timer["service"]["startedSinceBoot"])
        self.assertEqual(timer["service"]["systemdResult"], "exit-code")
        self.assertNotIn("private", json.dumps([nft, timer]))

    def test_guard_status_and_timer_pairs(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            script = folder / "route-guard.py"
            counts = dict(routes=0, netplan=1, update=1)
            pending = dict(routes=True, netplan=False, release=True)
            out = snap.recovery_summary(folder, counts, pending, "a" * 64)
            self.assertEqual(out["pairs"], dict(routes="journalOnly", netplan="timerOnly", update="bothSeen"))
            self.assertEqual(out["routeHelper"], "absent")
            script.write_text("test-only")
            self.assertEqual(snap.recovery_summary(folder, None, None, snap.digest(script))["routeHelper"], "matches")
            self.assertEqual(snap.recovery_summary(folder, None, None, "a" * 64)["routeHelper"], "different")
            script.unlink()
            script.symlink_to(folder / "private")
            self.assertEqual(snap.recovery_summary(folder, None, None, "a" * 64)["routeHelper"], "unexpected")

    def test_service_action_excludes_command_lines(self):
        props = {"ExecStart": "{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I /private/route-guard.py private ; }"}
        self.assertEqual(snap.service_action(props), "routeGuard")
        self.assertEqual(snap.service_action({"ExecStart": "{ path=/private/private ; }"}), "other")
        self.assertIsNone(snap.service_action({}))

    def test_terse_inet_table_evidence(self):
        items = [{"table": {"family":"inet", "name":"private"}},
                 {"chain": {"family":"inet", "table":"private", "hook":"output", "name":"sensitive"}},
                 {"rule": {"family":"inet", "table":"private", "expr":[
                     {"mangle":{"key":{"meta":{"key":"mark"}},"value":123456789}},
                     {"mangle":{"key":{"ct":{"key":"mark"}},"value":123456789}}]}}]
        with patch.object(snap, "command", return_value=json.dumps({"nftables": items})):
            report = snap.nft_evidence()
        row, = report["tables"]
        self.assertEqual((row["hooks"],row["packetMarkWrites"],row["connectionMarkWrites"]), (["output"],1,1))
        for forbidden in ("private", "sensitive", "123456789"):
            self.assertNotIn(forbidden, json.dumps(report))

    def test_queue_evidence_scoped_and_redacted(self):
        first = {200: (76543, 0, 0, 1, 25)}
        second = {200: (76543, 1, 2, 1, 47)}
        items = [{"table": {"family": "inet", "name": "private"}},
                 {"chain": {"family": "inet", "table": "private", "name": "hidden",
                            "hook": "postrouting", "prio": -151}},
                 {"chain": {"family": "inet", "table": "vpnguard", "name": "hidden",
                            "hook": "input", "prio": 25}}]
        for num in [200, 201, {"range": [100, 105]}, "hidden", True] + [200] * 4:
            items.append({"rule": {"family": "inet", "table": "private", "chain": "hidden",
                                   "expr": [{"queue": {"num": num}}]}})
        with patch.object(snap, "command", return_value=json.dumps({"nftables": items})):
            report = snap.nft_evidence(first, second)
        row, = report["tables"]
        self.assertTrue(row["queuesTruncated"])
        self.assertEqual((row["queueRules"], len(row["queues"])), (9, 8))
        queues = row["queues"]
        self.assertEqual(queues[0], {"number": 200, "hook": "postrouting", "priority": -151,
                                     "listener": {"bound": True, "depth": 1, "dropsDelta": 2, "sequenceDelta": 22}})
        self.assertEqual(queues[1]["listener"], {"bound": False})
        for q in queues[2:5]:
            self.assertIsNone(q["number"])
            self.assertIsNone(q["listener"])
        for secret in ("private", "hidden", "76543"):
            self.assertNotIn(secret, json.dumps(report))

    def test_queue_proc_and_process_settings(self):
        with tempfile.TemporaryDirectory() as d, patch.object(snap, "PROC", Path(d)):
            proc = Path(d)
            f = proc / "net/netfilter/nfnetlink_queue"
            f.parent.mkdir(parents=True)
            self.assertIsNone(snap.probe(snap.queue_readings))
            f.write_text("200 76543 0 2 65535 1 4 25 1\n")
            first = snap.queue_readings()
            self.assertEqual(first, {200: (76543, 0, 1, 4, 25)})
            for old in [None, {}, {200: (7, 0, 0, 0, 1)}, {200: (76543, 0, 1, 4, 50)}]:
                status = snap.queue_status(200, old, first)
                self.assertIsNone(status["dropsDelta"])
                self.assertIsNone(status["sequenceDelta"])
            self.assertIsNone(snap.queue_status(200, first, None))
            f.write_text("200 invalid\n")
            self.assertIsNone(snap.probe(snap.queue_readings))
            for val, expected in [("1", True), ("0", False), ("", None), ("10", None)]:
                (proc / "status").write_text("Name:\tprivate\nNoNewPrivs:\t" + val + "\n")
                self.assertIs(snap.process_nnp(proc), expected)

    def test_systemd_override_paths_stay_local(self):
        props = {"LoadState": "loaded", "FragmentPath": "/etc/private",
                 "DropInPaths": "/etc/private.conf", "NeedDaemonReload": "yes"}
        with patch.object(snap, "properties", return_value=props):
            out = snap.service_summary("vpnguard.service")
        self.assertTrue(out["hasOverrides"])
        self.assertTrue(out["reloadNeeded"])
        self.assertEqual(out["unitSource"], "etc")
        self.assertNotIn("private", json.dumps(out))

    def test_queue_interval_excludes_listener_attribution(self):
        readings = {208: (77, 0, 0, 0, 12)}
        with patch.object(snap, "command", side_effect=FileNotFoundError), \
                patch.object(snap, "queue_readings", return_value=readings), \
                patch.object(snap.time, "monotonic", return_value=0) as clock, \
                patch.object(snap, "cpu_sample", side_effect=lambda: setattr(clock, "return_value", 1)), \
                patch.object(snap, "listener_hints", side_effect=lambda _, **kw: setattr(clock, "return_value", 1.5)):
            report = snap.snapshot(Path("/does-not-exist"), sample=True)
        self.assertEqual(report["network"]["nfqueue"]["durationMs"], 1000)

    def test_listener_identity_uses_netfilter_inode_and_ignores_pid(self):
        with tempfile.TemporaryDirectory() as d, patch.object(snap, "PROC", Path(d)):
            root = Path(d)
            (root / "net").mkdir()
            (root / "net/netlink").write_text("sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n"
                                             "0 0 77112 0 0 0 0 0 0 123\n0 12 77112 0 0 0 0 0 0 456\n")
            for pid, inode, exe in [("77112", 123, "meduzavpnd"), ("99135", 456, "nfqws2")]:
                proc = root / pid
                (proc / "fd").mkdir(parents=True)
                (proc / "fd/8").symlink_to(f"socket:[{inode}]")
                (proc / "exe").symlink_to("/private/" + exe)
                (proc / "cgroup").write_text("0::/private/vpnguard-nfqws2.service\n")
            readings = {208: (77112, 0, 0, 0, 1)}
            with patch.object(snap, "queue_readings", return_value=readings), patch.object(snap, "properties", return_value={}):
                result = snap.listener_hints(readings)
            self.assertEqual(result["queues"], [{"number": 208, "processHint": "nfqws2", "managedService": True,
                                                  "service": {"kind":"service", "unitHints":["nfqws2"], "verified":False}}])
            with patch.object(snap, "queue_readings", return_value={}), patch.object(snap, "properties", return_value={}):
                self.assertEqual(snap.listener_hints(readings), {"partial": True, "queues": []})

    def test_literal_tables_of_verified_queue_units_stay_private(self):
        group = "/system.slice/private.service"
        refs = set()
        props = {"ControlGroup":group, "LoadState":"loaded",
                 "ExecStartPre":"nft add rule inet secret chain queue num 208",
                 "ExecStop":"nft delete table inet secret2"}
        with patch.object(snap, "properties", return_value=props):
            snap.listener_unit("/other.service", refs)
            self.assertFalse(refs)
            unit = snap.listener_unit(group, refs)
        self.assertEqual(refs, {"secret","secret2"})
        data = {"nftables":[{"table":{"family":"inet","name":name}} for name in ("secret","secret2","secret3")]}
        with patch.object(snap,"command",return_value=json.dumps(data)):
            report = snap.nft_evidence(mentions={208:refs})
        self.assertEqual([r["unitMentions"] for r in report["tables"]], [[208],[208],[]])
        self.assertNotIn("secret",json.dumps([report,unit]))

    def test_execution_signals_reveal_only_bounded_hints(self):
        info = snap.execution_signals({"ExecStart": "{ path=/private/network-recovery ; argv[]=private --qnum=208 --qnum=2001 }",
                                       "ExecStartPre": "path=/usr/bin/nft -f secret"})
        self.assertTrue(info["networkRecoveryName"] and info["nftMention"])
        self.assertEqual(info["queueArguments"], [208])
        self.assertNotIn("secret", json.dumps(info))

    def test_listener_unit_requires_same_control_group(self):
        group = "/system.slice/private-network-recovery.service"
        self.assertEqual(snap.listener_group("1:name=systemd:/other\n0::"+group), group)
        props = {"ControlGroup":group, "LoadState":"loaded", "FragmentPath":"/etc/private",
                 "ExecStart":"{ path=/usr/local/bin/private-nfqws2 ; argv[]=secret }",
                 "TriggeredBy":"private-recovery.timer private.socket"}
        with patch.object(snap, "properties", return_value=props) as show:
            self.assertEqual(snap.listener_unit("/--bad.service"), {"kind":"unknown"})
            self.assertEqual(snap.listener_unit("/user.slice/private.scope"), {"kind":"scope"})
            show.assert_not_called()
            info = snap.listener_unit(group)
            self.assertTrue(info["verified"] and info["timerLinked"])
            self.assertEqual(info["timerHints"], [["recovery"]])
            self.assertEqual(info["executableHints"]["tokens"], ["nfqws2"])
            self.assertFalse(any(s in json.dumps(info) for s in ("private", "secret", "/etc")))
            props["ControlGroup"] = "/another"
            self.assertFalse(snap.listener_unit(group)["verified"])
            self.assertNotIn("timerLinked", snap.listener_unit(group))

    def test_systemd_directives_and_timer_categories(self):
        raw = ("# /etc/systemd/system/vpnguard.service\n[Service]\nNoNewPrivileges=yes\n"
               "# /private/private.conf\n[Service]\nNoNewPrivileges = false\nEnvironment=SECRET=private")
        with patch.object(snap, "command", return_value=raw):
            self.assertEqual(snap.privilege_sources(), {"unit": True, "override": False, "unitRead": True, "overridesRead": 1})
        self.assertEqual(snap.executable_hints({"ExecStart": "{ path=/usr/local/sbin/private-wg-recovery ; argv[]=private ; }"}),
                         {"local": True, "tokens": ["recovery", "wg"]})
