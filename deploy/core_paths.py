"""One bounded read-only sample. Only tuple metadata survives header parsing.
The embedded entrypoint supplies the existing flow_snapshot reader and classifier.
"""
from collections import defaultdict
import socket
import struct
import time

MAX_HEADERS = 32768
MAX_PAIRS = 64


def header(data, ethertype):
    # SOCK_DGRAM strips L2. Ignore fragments and IPv6 extension chains rather
    # than guessing ports. Neither packet contents nor timestamps leave here.
    if ethertype == 0x0800 and len(data) >= 28 and data[0] >> 4 == 4:
        pos = (data[0] & 15) * 4
        if pos < 20 or int.from_bytes(data[6:8], 'big') & 0x3fff:
            return None
        src, dst, proto, ttl = data[12:16], data[16:20], data[9], data[8]
        stamp = data[2:6]  # length + IPv4 ID
    elif ethertype == 0x86dd and len(data) >= 48 and data[0] >> 4 == 6:
        pos = 40
        src, dst, proto, ttl = data[8:24], data[24:40], data[6], data[7]
        stamp = data[4:6]
    else:
        return None
    if proto not in (6, 17) or len(data) < pos + 8:
        return None
    # TCP sequence, or UDP length (checksum changes under NAT).
    stamp += data[pos+4:pos+(8 if proto == 6 else 6)]
    return (src, dst, proto, data[pos:pos+2], data[pos+2:pos+4]), ttl, stamp


def headers():
    records = defaultdict(list)
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)) as sock:
        start = time.monotonic()
        for index in range(MAX_HEADERS):
            left = 5 - (time.monotonic() - start)
            if left <= 0:
                break
            sock.settimeout(left)
            try:
                raw, (iface, eth, kind, *_) = sock.recvfrom(68)
            except TimeoutError:
                break
            if kind not in (0, 4) or iface == 'lo':
                continue
            parsed = header(raw, eth)
            if parsed:
                key, hop, stamp = parsed
                records[key].append((time.monotonic(), kind == 4, iface, hop, stamp))
        duration = round((time.monotonic() - start) * 1000)
        # SOL_PACKET / PACKET_STATISTICS. Count truncation separately from drops.
        drops = struct.unpack('=II', sock.getsockopt(263, 6, 8))[1]
    return records, duration, drops, index == MAX_HEADERS - 1


def reverse(key):
    src, dst, proto, sport, dport = key
    return dst, src, proto, dport, sport


def pairs(records, before, after):
    # A tuple on one side of the router is insufficient. Require matching
    # pre/post NAT observations in order and one hop of TTL decrement.
    incoming = defaultdict(list)
    for t, outgoing, iface, hop, stamp in records.get(before, ()):
        if not outgoing:
            incoming[hop-1, stamp].append((t, iface))
    paths = defaultdict(int)
    for t, outgoing, iface, hop, stamp in reversed(records.get(after, ())):
        if not outgoing:
            continue
        candidates = incoming.get((hop, stamp))
        while candidates and candidates[-1][0] > t:
            candidates.pop()
        if candidates and t - candidates[-1][0] <= .25:
            paths[candidates.pop()[1], iface] += 1
    return paths


def ct_key(raw, family, attrs):
    fields = attrs(raw)
    ip, proto = attrs(fields[1]), attrs(fields[2])
    if proto.get(1) not in (b'\x06', b'\x11'):
        return None
    idx = 1 if family == socket.AF_INET else 3
    return ip[idx], ip[idx+1], proto[1][0], proto[2], proto[3]


def connections(family, records, attrs, dump):
    found = []
    deadline = time.monotonic() + 1.5
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as sock:
        sock.bind((0, 0))
        for index, data in enumerate(dump(sock, deadline, family)):
            if index >= 4096:
                return found, True
            if data[0] != family:
                continue
            entry = attrs(data[4:])
            key = ct_key(entry[1], family, attrs)
            if key not in records:
                continue
            reply = ct_key(entry[2], family, attrs)
            if reply and reverse(reply) in records:
                found.append((key, reply, int.from_bytes(entry.get(8, b''), 'big'), int.from_bytes(entry.get(18, b''), 'big')))
    return found, False


def measure(interfaces, attrs, dump, classifier):
    records, duration, drops, capped = headers()
    rows, unavailable = [], []
    truncated = False
    try:
        policy = classifier()
    except Exception:
        policy = None
    for family, version in ((socket.AF_INET, 4), (socket.AF_INET6, 6)):
        try:
            entries, limited = connections(family, records, attrs, dump)
        except (OSError, KeyError, ValueError, IndexError, struct.error):
            unavailable.append(version)
            continue
        if limited:
            unavailable.append(version)
            continue
        # Avoid attributing packets to ambiguous tuples in multiple zones.
        occurrences = defaultdict(int)
        for key, reply, _, _ in entries:
            occurrences[key] += 1
            occurrences[reply] += 1
        for key, reply, mark, zone in entries:
            if zone or occurrences[key] != 1 or occurrences[reply] != 1:
                continue
            forward = pairs(records, key, reverse(reply))
            if not forward:
                continue
            if len(forward) != 1:
                truncated = True
                continue
            (ingress, exit_if), tx = next(iter(forward.items()))
            if ingress not in interfaces:
                continue
            back = pairs(records, reply, reverse(key))
            if len(rows) >= MAX_PAIRS:
                truncated = True
                break
            src, dst, proto, _, port = key
            row = dict(source=socket.inet_ntop(family, src), protocol='tcp' if proto == 6 else 'udp',
                       ingress=ingress, exit=exit_if, tx=tx, rx=back.get((exit_if, ingress), 0),
                       asymmetric=sum(n for path, n in back.items() if path != (exit_if, ingress)),
                       pin=(mark >> 16) & 255)
            if version == 4 and policy:
                try:
                    choice = policy.decide(dict(row, destination=socket.inet_ntop(family, dst),
                                                destinationPort=int.from_bytes(port, 'big'), verifiedIngress=True), ingress)
                    if choice:
                        row.update(expected=choice[0], tag=choice[1])
                except (KeyError, ValueError, TypeError, IndexError):
                    pass
            rows.append(row)
    return dict(durationMs=duration, drops=drops, capped=capped, truncated=truncated,
                unavailable=unavailable, rows=rows)
