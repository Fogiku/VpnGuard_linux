import unittest

from trace_video_path import PacketPaths


class PacketPathTests(unittest.TestCase):
    def test_interleaved_packets_and_queue_verdict(self):
        paths = PacketPaths('vg_test')
        for trace, dst, protocol, port in [('a', '1', 'udp', '1111'), ('b', '2', 'tcp', '2222')]:
            paths.line(f'trace id {trace} inet vg_test client packet: iif "lan" ip saddr 192.0.2.4 '
                       f'ip daddr 203.0.113.{dst} {protocol} sport {port} {protocol} dport 443')
        paths.line('trace id b inet vg_test egress packet: iif "lan" oif "meduza-lab"')
        paths.line('trace id a inet vg_test egress packet: iif "lan" oif "wan"')
        paths.line('trace id b inet vpnguard zapret policy accept')
        paths.line('trace id c inet vpnguard zapret rule queue num 200 bypass (verdict queue)')
        paths.line('trace id a inet vpnguard zapret rule queue flags bypass to 200 (verdict queue)')
        self.assertEqual(paths.counts[('192.0.2.4', '203.0.113.1', 'udp', '1111')],
                         {'observed': 1, 'oif/wan': 1, 'queue200': 1})
        self.assertEqual(paths.counts[('192.0.2.4', '203.0.113.2', 'tcp', '2222')],
                         {'observed': 1, 'oif/meduza-lab': 1})
