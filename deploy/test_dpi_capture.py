import io
import struct
from ndpi_offline_probe import packet
import unittest
from unittest.mock import patch
import passive_dpi
from dpi_loopback_capture import validate_pcap


class CaptureValidationTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(passive_dpi.os, "memfd_create"), "Linux capture")
    def test_lan_capture_does_not_invoke_wireguard(self):
        with patch.object(passive_dpi.shutil, "which", return_value="/usr/bin/ndpiReader"), \
             patch.object(passive_dpi.subprocess, "run") as run, \
             patch.object(passive_dpi, "routes", side_effect=[[{"dev": "lan0"}], []]), \
             patch.object(passive_dpi.Path, "read_text", return_value="1"), \
             patch.object(passive_dpi, "capture", return_value=(1, 2, 0, 0)) as capture:
            run.return_value.stdout = b"extcap {version=4.2.0}"
            result = passive_dpi.sample("", "192.168.10.3")
        self.assertEqual(result["interface"], "lan0")
        self.assertEqual(capture.call_args.args[0], "lan0")
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0], ["/usr/bin/ndpiReader", "--extcap-version"])

    def test_trace_is_directional_and_has_no_payload(self):
        stream = io.BytesIO(bytes(24))
        stream.seek(24)
        for i in range(10):
            data = packet(6, 41004, 443, b'not-for-export' + bytes(i))[14:]
            if i % 2:
                data = data[:12] + data[16:20] + data[12:16] + data[22:24] + data[20:22] + data[24:]
            stream.write(struct.pack('<IIII', 42, i * 1200, len(data), len(data)) + data)
        traces = passive_dpi.packet_traces(stream)
        row = dict(protocol='6', src_ip='192.0.2.10', dst_ip='198.51.100.20',
                   src_port='41004', dst_port='443')
        projected = passive_dpi.row_trace(traces, row)
        self.assertEqual(projected, {'sizes': [54, -55, 56, -57, 58, -59, 60, -61, 62, -63],
                                     'gaps': [1200] * 9})
        row['src_port'] = '41005'
        self.assertIsNone(passive_dpi.row_trace(traces, row))

    def test_single_record_and_quic_metadata(self):
        import ssl
        outgoing = ssl.MemoryBIO()
        conn = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname='cdn.discord.com')
        with self.assertRaises(ssl.SSLWantReadError):
            conn.do_handshake()
        data = outgoing.read()
        self.assertEqual(passive_dpi.tls_hostname(data), 'cdn.discord.com')
        self.assertFalse(passive_dpi.tls_hostname(data[:90]))
        for gap in (0, 1):
            stream = io.BytesIO()
            stream.write(bytes(24))
            for seq, payload in ((1, data[:100]), (101+gap, data[100:])):
                raw = bytearray(packet(6, 43000, 443, payload)[14:])
                struct.pack_into('!I', raw, 24, seq)
                stream.write(struct.pack('<IIII', 42, seq, len(raw), len(raw)) + raw)
            hellos = {}
            passive_dpi.packet_traces(stream, hellos)
            self.assertEqual(list(hellos.values()), [] if gap else ['cdn.discord.com'])
        row = dict(protocol='6', ndpi_proto='Unknown')
        names = {('6', None, None, None, None): 'cdn.discord.com'}
        self.assertEqual(passive_dpi.handshake(row, names), dict(name='cdn.discord.com', h3=False))
        row.update(server_name_sni='bad.invalid')
        self.assertIsNone(passive_dpi.handshake(row, names))
        row.update(protocol='17', ndpi_proto='QUIC.YouTube', server_name_sni='CDN.YTIMG.COM', tls_alpn='h3-29')
        self.assertEqual(passive_dpi.handshake(row), dict(name='cdn.ytimg.com', h3=True))
        row.update(server_name_sni='https://invalid.name/path')
        self.assertIsNone(passive_dpi.handshake(row))

    def test_trace_limit(self):
        data = packet(17, 44000, 443, b'hello')[14:]
        record = struct.pack('<IIII', 42, 0, len(data), len(data)) + data
        traces = passive_dpi.packet_traces(io.BytesIO(bytes(24) + record * 100))
        self.assertEqual(len(next(iter(traces.values()))), 32)

    def test_packet_limits_and_truncation(self):
        header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 1024, 1)
        record = struct.pack('<IIII', 1, 0, 4, 4) + b'test'
        self.assertEqual(validate_pcap(header + record), 1)
        self.assertEqual(validate_pcap(header + record * 128), 128)
        for bad in (header, header + record[:-1], header + record * 129,
                    header + struct.pack('<IIII', 1, 0, 1025, 1025) + b'x' * 1025,
                    header + struct.pack('<IIII', 1, 0, 4, 3) + b'test',
                    b'bad!' + header[4:] + record, header[:20] + struct.pack('<I', 113) + record):
            with self.subTest(size=len(bad)), self.assertRaises(ValueError):
                validate_pcap(bad)


if __name__ == '__main__':
    unittest.main()
