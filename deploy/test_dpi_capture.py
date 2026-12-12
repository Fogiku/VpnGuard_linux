import struct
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
