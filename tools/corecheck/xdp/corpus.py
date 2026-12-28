"""Deterministic, synthetic Ethernet fixtures. No capture, addresses or files from a host."""
import struct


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


def cases():
    """Expected L2/L3/L4 observations at MTU 1500 and 1280, before any policy."""
    for v in (4, 6):
        for proto, name in ((17, "UDP"), (6, "TCP")):
            for tags in ((), (0x8100,), (0x88a8, 0x8100)):
                yield frame(v, proto, tags), len(tags), name + str(v), name + str(v)
        payload = 1472 if v == 4 else 1452
        yield frame(v, body=bytes(payload)), 0, "UDP" + str(v), "MTU"
        yield frame(v, body=bytes(payload+1)), 0, "MTU", "MTU"
        yield frame(v, hop=1), 0, "HOP", "HOP"
        yield frame(v, segment=bytes(7)), 0, "BAD_L4", "BAD_L4"
        yield frame(v)[:-1], 0, "SHORT", "SHORT"
    bad = frame()
    yield bad[:22] + b"\x33" + bad[23:], 0, "CHECKSUM", "CHECKSUM"
    yield bad[:14] + b"\x35" + bad[15:], 0, "BAD_IP", "BAD_IP"
    yield bytes(12) + b"\x08\x06" + bytes(50), 0, "NON_IP", "NON_IP"
    yield frame(tags=(0x8100,)*3), 2, "VLAN_LIMIT", "VLAN_LIMIT"
    yield frame(frag=0x2000), 0, "FRAGMENT", "FRAGMENT"
    yield frame(6, proto=44), 0, "FRAGMENT", "FRAGMENT"
    yield frame(options=bytes(4)), 0, "OPTIONS", "OPTIONS"
    yield frame(6, proto=60), 0, "OPTIONS", "OPTIONS"
    yield frame(proto=1), 0, "OTHER_L4", "OTHER_L4"


def header(destination):
    with destination.open("x", encoding="ascii") as out:
        out.write("static const struct fixture corpus[] = {\n")
        for data, tags, first, second in cases():
            assert 14 <= len(data) <= 1600
            values = ",".join(str(n) for n in data)
            out.write(f"  {{{len(data)}, {tags}, {{VG_{first}, VG_{second}}}, {{{values}}}}},\n")
        out.write("};\n")
