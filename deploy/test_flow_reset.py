import ipaddress
import socket
import unittest

from flow_snapshot import attribute, attributes, managed_delete_payload


def entry(source, destination, translated_destination=None, zone=0):
    def addr(value):
        return ipaddress.IPv4Address(value).packed
    def tuple_for(first, last):
        return attribute(1, attribute(1, addr(first)) + attribute(2, addr(last)))
    original = tuple_for(source, destination)
    reply = tuple_for(translated_destination or destination, '192.168.1.1')
    return (bytes([socket.AF_INET, 0, 0, 0]) + attribute(1, original) + attribute(2, reply)
            + attribute(12, bytes.fromhex('00112233')) + attribute(18, zone.to_bytes(2, 'big')))


class FlowResetTest(unittest.TestCase):
    def test_selects_managed_transit_and_keeps_management(self):
        scope = [ipaddress.IPv4Network('192.168.100.0/24')]
        local = {ipaddress.IPv4Address('192.168.1.1')}
        payload = managed_delete_payload(entry('192.168.100.199', '203.0.113.1'), scope, local)
        self.assertEqual(set(attributes(payload[4:])), {1, 12})
        self.assertEqual(attributes(payload[4:])[12], bytes.fromhex('00112233'))
        for row in [
            entry('192.168.100.199', '192.168.1.1'),
            entry('192.168.1.1', '203.0.113.1'),
            entry('192.168.100.199', '203.0.113.1', translated_destination='192.168.1.1'),
            entry('192.168.101.199', '203.0.113.1'),
            entry('192.168.100.199', '203.0.113.1', zone=12),
        ]:
            with self.subTest(row=row):
                self.assertIsNone(managed_delete_payload(row, scope, local))
