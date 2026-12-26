"""Feed Ethernet bytes into the observer with in-memory map and ring doubles."""

import ctypes as c
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from xdp import build


U8, U16, U32, U64 = c.c_uint8, c.c_uint16, c.c_uint32, c.c_uint64
REASONS = ("no_slot stale abi device config short non_ip vlan_limit bad_ip options "
           "fragment hop checksum mtu other_l4 bad_l4 tcp4 udp4 tcp6 udp6").split()
STAMP = (7 << 32) | 1


class Slot(c.Structure):
    _fields_ = [("stamp", U64), ("ifindex", U32), ("abi", U16), ("size", U16),
                ("mtu", U16), ("rate", U16), ("reserved", U32)]


class Stats(c.Structure):
    _fields_ = [(name, U64) for name in ("stamp", "frames", "bytes", "emitted", "lost")]
    _fields_.append(("reasons", U64 * len(REASONS)))


class Event(c.Structure):
    _fields_ = [("stamp", U64), ("ifindex", U32), ("length", U32), ("reason", U32),
                ("abi", U16), ("tags", U8), ("reserved", U8)]


def checksum(data):
    data += bytes(len(data) % 2)
    total = sum(v for v, in struct.iter_unpack("!H", data))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return 65535 - total


def frame(v=4, proto=17, tags=(), hop=64, frag=0, options=b"", segment=None, body=b"abc"):
    eth = bytes.fromhex("020000000001020000000002")
    eth += b"".join(struct.pack("!HH", tag, 42) for tag in tags)
    eth += struct.pack("!H", 0x0800 if v == 4 else 0x86dd)
    addresses = bytes.fromhex("c0000201c0000202") if v == 4 else (
        bytes.fromhex("20010db8") + bytes(11) + b"\x01" +
        bytes.fromhex("20010db8") + bytes(11) + b"\x02")
    if segment is None:
        if proto == 6:
            segment = struct.pack("!HHIIHHHH", 3000, 443, 1, 0, 0x5002, 4096, 0, 0) + body
            offset = 16
        else:
            segment = struct.pack("!HHHH", 3000, 443, 8 + len(body), 0) + body
            offset = 6
        pseudo = struct.pack("!BBH", 0, proto, len(segment)) if v == 4 else (
            struct.pack("!I3xB", len(segment), proto))
        value = checksum(addresses + pseudo + segment) or 65535
        segment = segment[:offset] + struct.pack("!H", value) + segment[offset + 2:]
    if v == 4:
        size = 20 + len(options)
        ip = struct.pack("!BBHHHBBH", 0x40 + size // 4, 0, size + len(segment),
                         1, frag, hop, proto, 0) + addresses + options
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    else:
        ip = struct.pack("!IHBB", 6 << 28, len(segment), proto, hop) + addresses
    return eth + ip + segment


class Observer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        lib = Path(temp.name) / "observer.so"
        source = Path(__file__).parent / "xdp" / "host_test.c"
        subprocess.run(["cc", "-std=c11", "-O2", "-shared", "-fPIC", "-Wall", "-Wextra",
                        "-Werror", "-o", lib, source], check=True)
        cls.lib = c.CDLL(str(lib))
        cls.lib.packet.argtypes = [c.c_void_p, U32, U32]
        cls.lib.reset_observer.restype = None
        cls.active = U64.in_dll(cls.lib, "vg_active")
        cls.slots = (Slot * 2).in_dll(cls.lib, "vg_slots")
        cls.counts = (Stats * 3).in_dll(cls.lib, "vg_counts")
        cls.last = Event.in_dll(cls.lib, "last_event")

    def setUp(self):
        self.lib.reset_observer()
        self.stage(STAMP)
        self.active.value = STAMP

    def stage(self, stamp):
        self.slots[stamp & 1] = Slot(stamp, 3, 1, c.sizeof(Slot), 1500, 1, 0)
        self.counts[stamp & 1] = Stats(stamp)

    def send(self, data, reason, key=1, device=3):
        stats = self.counts[key]
        index = REASONS.index(reason)
        before = stats.frames, stats.bytes, stats.reasons[index]
        buf = c.create_string_buffer(data, len(data))
        self.assertEqual(self.lib.packet(buf, len(data), device), 2)  # XDP_PASS
        self.assertEqual(buf.raw, data)
        self.assertEqual((stats.frames, stats.bytes, stats.reasons[index]),
                         (before[0] + 1, before[1] + len(data), before[2] + 1), reason)
        self.assertEqual(sum(stats.reasons), stats.frames)

    def test_vlan_families_and_every_truncated_prefix(self):
        for v in (4, 6):
            for proto, name in ((6, "tcp"), (17, "udp")):
                for tags in ((), (0x8100,), (0x88a8, 0x8100)):
                    data = frame(v, proto, tags)
                    for i in range(len(data)):
                        self.send(data[:i], "short")
                    self.send(data, name + str(v))
                    self.assertEqual(bytes(self.last), bytes(Event(
                        STAMP, 3, len(data), REASONS.index(name + str(v)), 1, len(tags), 0)))
        self.send(frame(tags=(0x8100,) * 3), "vlan_limit")
        self.send(bytes(12) + b"\x08\x06", "non_ip")

    def test_ip_boundaries(self):
        for v in (4, 6):
            for hop in (0, 1):
                self.send(frame(v, hop=hop), "hop")
            self.send(frame(v, proto=1), "other_l4")
            self.send(frame(v, body=bytes(1472 if v == 4 else 1452)), f"udp{v}")
            self.send(frame(v, body=bytes(1473 if v == 4 else 1453)), "mtu")
            data = frame(v)
            self.send(data[:14] + b"\x35" + data[15:], "bad_ip")
        self.send(frame(frag=0x4000), "udp4")
        self.send(frame(frag=0x8000), "bad_ip")
        for frag in (1, 0x2000, 0x3fff):
            self.send(frame(frag=frag), "fragment")
        self.send(frame(options=bytes(4)), "options")
        data = frame()
        self.send(data[:22] + b"\x33" + data[23:], "checksum")
        self.send(data[:16] + b"\x00\x13" + data[18:], "bad_ip")
        self.send(frame(6, proto=44), "fragment")
        for ext in (0, 43, 60, 50, 51):
            self.send(frame(6, proto=ext), "options")
        self.send(frame(6, segment=b""), "options")

    def test_l4_declarations_do_not_consume_padding(self):
        for v in (4, 6):
            for n in (7, 9):
                self.send(frame(v, segment=struct.pack("!HHHH", 1, 2, n, 3)), "bad_l4")
            for proto, length in ((17, 7), (6, 19)):
                self.send(frame(v, proto, segment=bytes(length)) + bytes(80), "bad_l4")
            for offset in (0x40, 0x60):
                self.send(frame(v, 6, segment=bytes(12) + bytes([offset]) + bytes(7)), "bad_l4")
            self.send(frame(v, segment=struct.pack("!HHHH", 1, 2, 8, 0)),
                      "udp4" if v == 4 else "checksum")

    def test_incomplete_or_stale_configuration(self):
        for stamp in (0, 1, 5 << 32):
            self.active.value = stamp
            self.send(frame(), "no_slot", 2)
        self.active.value = STAMP
        self.send(frame(), "device", 2, device=4)
        for field, value, reason in (("abi", 2, "abi"), ("size", 23, "abi"),
                                     ("reserved", 1, "abi"), ("mtu", 67, "config"),
                                     ("rate", 3, "config"), ("rate", 2048, "config"),
                                     ("stamp", STAMP + 2, "stale")):
            setattr(self.slots[1], field, value)
            self.send(frame(), reason, 2)
            self.stage(STAMP)
        self.counts[1].stamp = 0
        self.send(frame(), "stale", 2)
        self.stage(STAMP)
        c.c_int.in_dll(self.lib, "switch_during_lookup").value = 1
        self.send(frame(), "stale", 2)
        self.assertEqual((self.counts[1].frames, self.last.stamp), (0, 0))

    def test_switch_and_rollback_preserve_counters(self):
        self.send(frame(), "udp4")
        self.active.value = STAMP + 1
        self.send(frame(), "stale", 2)
        self.stage(STAMP + 1)
        self.send(frame(6), "udp6", 0)
        self.assertEqual(self.last.stamp, STAMP + 1)
        self.active.value = STAMP
        self.send(frame(4, 6), "tcp4")
        self.assertEqual(self.last.stamp, STAMP)
        self.assertEqual([s.frames for s in self.counts], [1, 2, 1])

    def test_ring_loss_and_sampling(self):
        self.slots[1].rate = 2
        self.send(frame(), "udp4")
        self.assertEqual(self.last.stamp, 0)
        self.send(frame(6), "udp6")
        event = bytes(self.last)
        c.c_int.in_dll(self.lib, "full").value = 1
        for _ in range(4):
            self.send(frame(), "udp4")
        self.slots[1].rate = 0
        for _ in range(2):
            self.send(frame(), "udp4")
        self.assertEqual(bytes(self.last), event)
        s = self.counts[1]
        self.assertEqual((s.frames, s.emitted, s.lost), (8, 1, 2))


class Build(unittest.TestCase):
    def test_offline_object(self):
        clang = build.compiler()
        if not os.environ.get("CLANG") and (not shutil.which(clang) or "bpfel" not in
                subprocess.check_output([clang, "-print-targets"], text=True)):
            self.skipTest("clang with bpfel target required for ELF test")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "observer.o"
            result = build.build(path, clang)
            self.assertIs(result["attachAuthorized"], False)
            self.assertIs(result["verifierTested"], False)
            data = path.read_bytes()
            with self.assertRaises(FileExistsError):
                build.build(path, clang)
            self.assertEqual(path.read_bytes(), data)
            for op in (0xb7, 0xb4):
                passing = struct.pack("<BBhiBBhi", op, 0, 0, 2, 0x95, 0, 0, 0)
                data = data.replace(passing, passing[:4] + bytes(4) + passing[8:])
            with self.assertRaisesRegex(ValueError, "XDP_PASS"):
                build.inspect_object(data)
            with self.assertRaisesRegex(ValueError, "missing section"):
                build.inspect_object(data.replace(b".maps\0", b".xxxx\0"))
