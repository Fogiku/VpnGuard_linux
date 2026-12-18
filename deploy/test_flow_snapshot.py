import socket
import struct
import unittest
from unittest.mock import patch

from flow_snapshot import InstalledClassifier, attributes, flow, snapshot


def attr(kind, data):
    value = struct.pack('=HH', len(data) + 4, kind) + data
    return value + b'\0' * (-len(value) % 4)


class FlowSnapshotTests(unittest.TestCase):
    def test_shared_lan_direction_in_numeric_and_text_nft_output(self):
        for direction in (0, 'original', 1, 'reply'):
            with self.subTest(direction=direction):
                rules = [
                    {'rule': {'chain': 'classify', 'expr': [
                        {'match': {'left': {'meta': {'key': 'iifname'}}, 'op': '==', 'right': 'lan0'}},
                        {'match': {'left': {'ct': {'key': 'direction'}}, 'op': '==', 'right': direction}},
                        {'mangle': {'key': {'meta': {'key': 'mark'}}, 'value': 0}},
                        {'goto': {'target': 'client_policy'}}]}},
                    {'rule': {'chain': 'client_policy', 'comment': 'fixture', 'expr': [
                        {'mangle': {'key': {'meta': {'key': 'mark'}}, 'value': 17}},
                        {'return': None}]}}]
                classifier = InstalledClassifier(rules)
                expected = (17, 'fixture') if direction in (0, 'original') else None
                self.assertEqual(classifier.decide({}, 'lan0'), expected)
                self.assertIsNone(classifier.decide({}, 'another'))

    def test_original_tuple_not_nat_reply(self):
        ip = attr(1, socket.inet_aton('192.168.15.2')) + attr(2, socket.inet_aton('1.1.1.1'))
        proto = attr(1, b'\x11') + attr(2, struct.pack('!H', 12345)) + attr(3, struct.pack('!H', 443))
        data = bytes([socket.AF_INET, 0, 0, 0]) + attr(1, attr(1, ip) + attr(2, proto))
        data += attr(2, b'ignored reply tuple') + attr(8, struct.pack('!I', 0x1020000))
        row = flow(data)
        self.assertEqual((row['source'], row['destinationPort'], row['mark']), ('192.168.15.2', 443, 0x1020000))
        self.assertEqual(row['application'], 'Unknown')  # UDP/443 does not prove QUIC.
        self.assertIsNone(row['conntrackId'])
        self.assertEqual(row['zone'], 0)
        tagged = flow(data + attr(12, struct.pack('!I', 123)) + attr(18, struct.pack('!H', 42)))
        self.assertEqual((tagged['conntrackId'], tagged['zone']), (123, 42))
        for broken in (attr(12, b'x'), attr(18, b'x')):
            with self.assertRaises(ValueError):
                flow(data + broken)

    def test_malformed_and_duplicate_attributes(self):
        for data in (b'\0', struct.pack('=HH', 3, 1), struct.pack('=HH', 20, 1), attr(1, b'a') * 2):
            with self.subTest(data=data), self.assertRaises(ValueError):
                attributes(data)

    def test_tcp_udp_budget_and_lookahead(self):
        ip = attr(1, socket.inet_aton('192.0.2.1')) + attr(2, socket.inet_aton('198.51.100.1'))
        proto = attr(1, bytes([17])) + attr(2, struct.pack('!H', 12345)) + attr(3, struct.pack('!H', 443))
        header = bytes([socket.AF_INET, 0, 0, 0])
        udp = header + attr(1, attr(1, ip) + attr(2, proto))
        icmp = header + attr(1, attr(1, ip) + attr(2, attr(1, bytes([1]))))
        for count in (512, 513, 1023, 1024, 1025):
            with self.subTest(count=count), patch("flow_snapshot.socket.socket"), patch(
                    "flow_snapshot.conntrack_dump", return_value=[icmp] + [udp]*count + [icmp]):
                view = snapshot()
                self.assertEqual(len(view["rows"]), min(count, 1024))
                self.assertEqual(view["truncated"], count > 1024)
        with patch("flow_snapshot.socket.socket"), patch("flow_snapshot.conntrack_dump", return_value=[icmp]*4097):
            view = snapshot()
            self.assertTrue(view["scanLimited"] and view["truncated"])
            self.assertEqual(view["seen"], 4096)

    def test_budget_validation(self):
        for limit, seconds in ((0, 2), (4097, 2), (512, 0), (512, 11)):
            with self.subTest(limit=limit, seconds=seconds), self.assertRaises(ValueError):
                snapshot(limit, seconds)

    def test_other_family_excluded(self):
        self.assertIsNone(flow(bytes([socket.AF_INET6, 0, 0, 0])))


if __name__ == '__main__':
    unittest.main()
