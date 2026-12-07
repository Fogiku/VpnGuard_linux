"""Correlate TCP tuples including ambiguity and an opt-in isolated kernel test."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import ssl
import threading
from unittest import mock
import unittest

from flow_snapshot import correlate, match_tcp, table_identity


class PathObservationTests(unittest.TestCase):
    def test_discord_hello(self):
        from probe_client_path import discord_hello
        self.assertTrue(discord_hello('{"op":10,"d":{"heartbeat_interval":45000}}'))
        for message in (b'', '[]', '{}', 'invalid', '{"op":10,"d":null}',
                        '{"op":10,"d":{"heartbeat_interval":true}}',
                        '{"op":0,"d":{"heartbeat_interval":45000}}',
                        '{"op":10,"d":{"heartbeat_interval":1e999}}'):
            self.assertFalse(discord_hello(message))

    def test_full_tuple_and_ambiguous_zones(self):
        row = dict(protocol="tcp", source="192.0.2.2", sourcePort=30000,
                   destination="192.0.2.3", destinationPort=443,
                   mark=0x80110008, zone=2, conntrackId=0)
        args = (row["source"], 30000, row["destination"], 443)
        def lookup(rows, truncated=False):
            return match_tcp(dict(rows=rows, truncated=truncated), *args)
        self.assertEqual(lookup([row])["pinByte"], 0x11)
        self.assertEqual(lookup([row, dict(row, zone=3)])["status"], "ambiguous")
        self.assertEqual(lookup([row], True)["status"], "incomplete")
        for change in [dict(sourcePort=30001), dict(destinationPort=80), dict(protocol="udp"),
                       dict(source=row["destination"]), dict(destination=row["source"])]:
            self.assertEqual(lookup([dict(row, **change)])["status"], "missing")

    def test_policy_correlation(self):
        marker = b'    chain vg_policy_' + b'a' * 64 + b' {\n    }\n'
        table = table_identity(marker)
        self.assertEqual(table[1], 'a' * 64)
        self.assertIsNone(table_identity(marker * 2)[1])
        old = table_identity(b'table inet vpnguard {}')
        for before, after, pin, status in [
                (table, table, 20, 'pin_and_observed_policy'),
                (table, table, 0, 'unpinned'), (table, table, 37, 'unknown_pin'),
                (old, old, 20, 'unversioned_table'), (old, table, 20, 'table_changed'),
                (None, table, 20, 'table_unavailable')]:
            with self.subTest(status=status):
                result = correlate({'status': 'matched', 'pinByte': pin}, before, after)
                self.assertEqual(result['correlation'], status)
                self.assertEqual(result['policyRevision'], 'a' * 64 if before == after == table else None)
        for status in ('incomplete', 'missing', 'ambiguous'):
            self.assertEqual(correlate({'status': status}, table, table)['correlation'], status)

    @unittest.skipUnless(os.getenv("VPNGUARD_PATH_NETNS") == "1", "requires disposable Linux netns")
    def test_selected_session_rules(self):
        import session_path
        self.assertNotEqual(os.readlink("/proc/self/ns/net"), os.readlink("/proc/1/ns/net"))
        flow = dict(source="192.0.2.2", destination="198.51.100.1", zone=0,
                    sourcePort=50004, destinationPort=50005, conntrackId=10)
        before = session_path.nft("list", "tables")
        with mock.patch.object(session_path, "time"):
            for protocol in ("udp", "tcp"):
                report = session_path.run(dict(flow, protocol=protocol))
                self.assertEqual(len(report["samples"]), 6)
                self.assertTrue(all(not s["paths"] for s in report["samples"]))
        self.assertEqual(before, session_path.nft("list", "tables"))

    @unittest.skipUnless(os.getenv("VPNGUARD_PATH_NETNS") == "1", "requires disposable Linux netns")
    def test_forwarded_session_interfaces(self):
        import session_path
        from flow_snapshot import snapshot
        self.assertNotEqual(os.readlink("/proc/self/ns/net"), os.readlink("/proc/1/ns/net"))
        def run(*cmd):
            subprocess.run(cmd, check=True, capture_output=True, timeout=5)
        namespaces = []
        server = None
        try:
            for n, dev in enumerate(("vgclient", "vguplink"), start=1):
                proc = subprocess.Popen(["unshare", "--net", "sleep", "60"])
                namespaces.append(proc)
                for _ in range(100):
                    if os.readlink(f"/proc/{proc.pid}/ns/net") != os.readlink("/proc/self/ns/net"):
                        break
                    threading.Event().wait(.01)
                else:
                    self.fail("child namespace unavailable")
                peer = dev + "p"
                run("ip", "link", "add", dev, "type", "veth", "peer", "name", peer)
                run("ip", "link", "set", peer, "netns", str(proc.pid))
                run("ip", "addr", "add", f"10.78.{n}.1/24", "dev", dev)
                run("ip", "link", "set", dev, "up")
                ns = ["nsenter", "-t", str(proc.pid), "-n"]
                run(*ns, "ip", "addr", "add", f"10.78.{n}.2/24", "dev", peer)
                run(*ns, "ip", "link", "set", peer, "up")
                run(*ns, "ip", "route", "add", "default", "via", f"10.78.{n}.1")
            Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
            session_path.nft("-f", "-", script="add table inet vg_ct_test\nadd chain inet vg_ct_test fw { type filter hook forward priority 0; }\nadd rule inet vg_ct_test fw ct state established counter\n")
            echo = ("import socket; s=socket.socket(2,2); s.bind(('10.78.2.2',45000)); "
                    "print('ready',flush=True)\nwhile True:\n data,addr=s.recvfrom(64);s.sendto(data,addr)")
            server = subprocess.Popen(["nsenter","-t",str(namespaces[1].pid),"-n",sys.executable,"-c",echo], stdout=subprocess.PIPE)
            self.assertEqual(server.stdout.readline(), b"ready\n")
            def exchange(_):
                run("nsenter","-t",str(namespaces[0].pid),"-n",sys.executable,"-c",
                    "import socket;s=socket.socket(2,2);s.settimeout(2);s.bind(('10.78.1.2',44000));"
                    "s.sendto(b'x',('10.78.2.2',45000));assert s.recv(16)==b'x'")
            exchange(None)
            flow = next(r for r in snapshot()["rows"] if r["source"]=="10.78.1.2" and r["sourcePort"]==44000)
            # Patch this observer's clock without replacing the process-wide sleep.
            with mock.patch.object(session_path, "time") as clock:
                clock.sleep.side_effect = exchange
                report = session_path.run(flow)
            self.assertEqual(clock.sleep.call_count, 6)
            for interval in report["samples"]:
                self.assertEqual({(p["direction"],p["interface"],p["packets"]) for p in interval["paths"]},
                                 {("original","vguplink",1),("reply","vguplink",1)})
        finally:
            if server:
                server.terminate()
                server.wait(timeout=5)
                server.stdout.close()
            for proc in namespaces:
                proc.terminate()
                proc.wait(timeout=5)

    @unittest.skipUnless(os.getenv("VPNGUARD_PATH_NETNS") == "1", "requires disposable Linux netns")
    def test_live_socket(self):
        if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
            self.fail("run in a separate network namespace")
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        subprocess.run(["nft", "-f", "-"], input=b"""
table inet vpnguard {
 chain mark_test { type filter hook output priority mangle; policy accept;
    ip daddr 127.0.0.1 tcp flags syn ct mark set 0x80110008
 }
}
""", check=True)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            with socket.create_connection(listener.getsockname()) as client:
                accepted, _ = listener.accept()
                with accepted:
                    source, sport = client.getsockname()
                    destination, dport = client.getpeername()
                    raw = subprocess.check_output([
                        sys.executable, str(Path(__file__).with_name("flow_snapshot.py")),
                        "--match-tcp", source, str(sport), destination, str(dport)])
                    result = json.loads(raw)
                    self.assertEqual((result["status"], result["pinByte"]), ("matched", 17))
                    self.assertEqual(result["nftObservation"], "equal_at_both_reads")
                    self.assertRegex(result["nftTableSHA256"], "^[0-9a-f]{64}$")

        # Exercise the client through the same stdin helper protocol in this netns.
        from probe_client_path import measure
        with tempfile.TemporaryDirectory() as tmp:
            cert = Path(tmp, "cert.pem")
            key = Path(tmp, "key.pem")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-days", "1", "-subj", "/CN=localhost", "-addext",
                            "subjectAltName=IP:127.0.0.1", "-out", cert, "-keyout", key],
                           check=True, capture_output=True)
            ssh = Path(tmp, "ssh")
            ssh.write_text("#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do\n"
                           "  if [ \"$1\" = python3 ]; then exec \"$@\"; fi\n"
                           "  shift\ndone\nexit 1\n")
            ssh.chmod(0o700)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            with socket.socket() as server:
                server.bind(("127.0.0.1", 443))
                server.listen()
                server.settimeout(10)
                def reply():
                    raw, _ = server.accept()
                    with ctx.wrap_socket(raw, server_side=True) as tls:
                        tls.settimeout(10)
                        if tls.recv(4096).startswith(b"HEAD / "):
                            tls.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
                thread = threading.Thread(target=reply, daemon=True)
                thread.start()
                with mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(cert),
                                                  "PATH": tmp + os.pathsep + os.environ["PATH"]}):
                    report = measure("127.0.0.1", "test-gateway", False)
                thread.join(12)
            self.assertEqual(report["http"], 204)
            self.assertTrue(report["tls"])
            self.assertEqual(report["flow"]["status"], "matched")
            self.assertEqual(report["flow"]["pinByte"], 17)
