"""One bounded read-only sample. Only tuple metadata survives header parsing.
The embedded entrypoint supplies the existing flow_snapshot reader and classifier.
"""
from collections import defaultdict
import array
import select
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


TEST_TARGETS = (socket.inet_aton('1.1.1.1'), socket.inet_aton('1.0.0.1'))


def header_filter(sock, paired, targets=TEST_TARGETS):
    # Classic socket BPF applies only to this reader. Truncate in the kernel
    # before queueing. In paired mode retain both directions across NAT.
    accept, reject = (0x06, 0, 0, 68), (0x06, 0, 0, 0)
    # SOCK_DGRAM starts at L3. Ignore non-IP and protocols header() skips.
    program = [(0x30, 0, 0, 0), (0x54, 0, 0, 0xf0),  # version
               (0x15, 2, 0, 0x40), (0x15, 3, 0, 0x60), reject,
               (0x30, 0, 0, 9), (0x05, 0, 0, 1),
               (0x30, 0, 0, 6), (0x15, 2, 0, 6), (0x15, 1, 0, 17), reject, accept]
    if paired:
        program = [(0x30, 0, 0, 0), (0x54, 0, 0, 0xf0), (0x15, 1, 0, 0x40), reject]
        for offset in (12, 16):
            program.append((0x20, 0, 0, offset))
            for addr in targets:
                program.extend([(0x15, 0, 1, int.from_bytes(addr, 'big')), accept])
        program.append(reject)
    code = array.array('B', b''.join(struct.pack('=HBBI', *op) for op in program))
    # sock_fprog contains a native pointer. The kernel copies the instructions
    # during setsockopt. On restricted hosts userspace filtering still applies.
    try:
        sock.setsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_ATTACH_FILTER', 26),
                        struct.pack('@HP', len(program), code.buffer_info()[0]))
        return True
    except OSError:
        return False


def headers(paired=False, targets=TEST_TARGETS, queues=None):
    records = defaultdict(list)
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)) as sock:
        # Request a larger private queue within the kernel limit. Drain bursts
        # without an extra poll syscall per packet. Do not change host sysctls.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        capacity = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        # Bursts can exceed rmem_max even when average CPU use is low.
        # Limit the override to this short-lived Linux socket. No sysctl writes.
        if not paired and capacity < 4 << 20:
            try:
                sock.setsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_RCVBUFFORCE', 33), 2 << 20)
                capacity = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            except OSError:
                pass
        filtered = header_filter(sock, paired, targets)
        if queues:
            read, status = queues
            before = read()
        sock.setblocking(False)
        start = time.monotonic()
        count = 0
        while count < MAX_HEADERS:
            left = start + 5 - time.monotonic()
            if left <= 0:
                break
            try:
                raw, (iface, eth, kind, *_) = sock.recvfrom(68)
            except BlockingIOError:
                if not select.select([sock], [], [], left)[0]:
                    break
                continue
            count += 1
            if kind not in (0, 4) or iface == 'lo':
                continue
            if paired and (eth != 0x0800 or (raw[12:16] not in targets and raw[16:20] not in targets)):
                continue
            parsed = header(raw, eth)
            if parsed:
                key, hop, stamp = parsed
                records[key].append((time.monotonic(), kind == 4, iface, hop, stamp))
        duration = round((time.monotonic() - start) * 1000)
        # SOL_PACKET / PACKET_STATISTICS includes drops on this socket only.
        packets, drops = struct.unpack('=II', sock.getsockopt(263, 6, 8))
    counters = {}
    if queues:
        after = read()
        counters = {f'queue{n}': status(n, before, after) for n in (200, 208)}
    return records, dict(**counters, durationMs=duration, drops=drops, capped=count == MAX_HEADERS,
                         receiveBufferBytes=capacity, socketPackets=packets, headersRead=count, socketFilter=filtered)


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


def measure(interfaces, attrs, dump, classifier, selected=None, stun=None, queues=None):
    sources = {socket.inet_aton(ip) for ip in selected or ()}
    udp_targets = tuple(socket.inet_aton(ip) for ip in stun or ())
    records, stats = headers(bool(sources), TEST_TARGETS + udp_targets, queues)
    rows, unavailable = [], []
    truncated = False
    try:
        policy = classifier()
    except Exception:
        policy = None
    for family, version in ((socket.AF_INET, 4), (socket.AF_INET6, 6)):
        if sources and version == 6:
            break
        first = len(rows)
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
            if sources:
                https = key[1] in TEST_TARGETS and key[4] == b'\x01\xbb'
                stun_probe = key[1] in udp_targets and key[2] == 17 and key[4] == b'\x0d\x96'
                if key[0] not in sources or not (https or stun_probe):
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
            if len(rows) - first >= MAX_PAIRS:
                truncated = True
                break
            src, dst, proto, _, port = key
            row = dict(source=socket.inet_ntop(family, src), protocol='tcp' if proto == 6 else 'udp',
                       ingress=ingress, exit=exit_if, tx=tx, rx=back.get((exit_if, ingress), 0),
                       asymmetric=sum(n for path, n in back.items() if path != (exit_if, ingress)),
                       pin=(mark >> 16) & 255)
            if version == 4:
                row.update(destination=socket.inet_ntop(family, dst), destinationPort=int.from_bytes(port, 'big'))
            if version == 4 and policy:
                try:
                    choice = policy.decide(dict(row, verifiedIngress=True), ingress)
                    if choice:
                        row.update(expected=choice[0], tag=choice[1])
                except (KeyError, ValueError, TypeError, IndexError):
                    pass
            rows.append(row)
    if len(rows) > MAX_PAIRS:
        # Keep a sample from both families even on busy IPv4 gateways.
        split = max(MAX_PAIRS // 2, MAX_PAIRS - (len(rows) - first))
        keep = min(first, split)
        rows = rows[:keep] + rows[first:first + MAX_PAIRS - keep]
        truncated = True
    return dict(stats, truncated=truncated,
                unavailable=unavailable, rows=rows)
