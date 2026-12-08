#!/usr/bin/env python3
"""Bounded IPv4 conntrack snapshots and explicitly requested resets."""
import argparse
import hashlib
import ipaddress
import json
import re
import subprocess
import socket
import struct
import sys
import time


def attributes(data):
    result = {}
    pos = 0
    while pos < len(data):
        if len(data) - pos < 4:
            raise ValueError('truncated attribute')
        size, kind = struct.unpack_from('=HH', data, pos)
        if size < 4 or pos + size > len(data):
            raise ValueError('invalid attribute length')
        key = kind & 0x3fff
        if key in result:
            raise ValueError('duplicate attribute')
        result[key] = data[pos + 4:pos + size]
        pos += (size + 3) & ~3
    return result


def flow(data):
    if len(data) < 4 or data[0] != socket.AF_INET:
        return None
    attrs = attributes(data[4:])
    original = attributes(attrs.get(1, b''))
    ip = attributes(original.get(1, b''))
    proto = attributes(original.get(2, b''))
    number = proto.get(1, b'')
    if number not in (b'\x06', b'\x11'):
        return None
    if any(len(ip.get(k, b'')) != 4 for k in (1, 2)):
        raise ValueError('invalid IPv4 tuple')
    if any(len(proto.get(k, b'')) != 2 for k in (2, 3)):
        raise ValueError('invalid ports')
    mark = attrs.get(8, b'\0' * 4)
    if len(mark) != 4:
        raise ValueError('invalid mark')
    identity = attrs.get(12)
    zone = attrs.get(18, b'\0\0')
    if (identity is not None and len(identity) != 4) or len(zone) != 2:
        raise ValueError('invalid conntrack identity')
    status = attrs.get(3)
    if status is not None and len(status) != 4:
        raise ValueError('invalid conntrack status')
    seen_reply = None if status is None else bool(struct.unpack('!I', status)[0] & 2)
    return {'seenReply': seen_reply, 'protocol': 'tcp' if number == b'\x06' else 'udp',
            'source': socket.inet_ntop(socket.AF_INET, ip[1]),
            'destination': socket.inet_ntop(socket.AF_INET, ip[2]),
            'sourcePort': struct.unpack('!H', proto[2])[0],
            'destinationPort': struct.unpack('!H', proto[3])[0],
            'mark': struct.unpack('!I', mark)[0],
            'conntrackId': struct.unpack('!I', identity)[0] if identity is not None else None,
            'zone': struct.unpack('!H', zone)[0],
            'application': 'Unknown', 'classificationSource': 'none'}


def conntrack_dump(sock, deadline):
    sequence = 1
    sock.sendto(struct.pack('=IHHII', 20, 0x101, 0x301, sequence, 0)
                + struct.pack('=BBH', socket.AF_INET, 0, 0), (0, 0))
    for kind, body in netlink_replies(sock, deadline, sequence):
        if kind == 3:
            netlink_error(body)
            return
        if kind == 2 and netlink_error(body) == 0:
            continue
        if kind != 0x100:
            raise ValueError('unexpected conntrack dump message')
        yield body


def netlink_error(body):
    if len(body) < 4:
        raise ValueError('missing netlink status')
    error = struct.unpack_from('=i', body)[0]
    if error:
        raise OSError(abs(error), 'conntrack request failed')
    return error


def netlink_replies(sock, deadline, sequence):
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('conntrack deadline exceeded')
        sock.settimeout(remaining)
        data, _, recv_flags, sender = sock.recvmsg(1024 * 1024)
        if recv_flags & socket.MSG_TRUNC or sender[0] != 0:
            raise ValueError('invalid netlink datagram')
        pos = 0
        while pos < len(data):
            if pos + 16 > len(data):
                raise ValueError('truncated netlink header')
            size, kind, flags, seq, _ = struct.unpack_from('=IHHII', data, pos)
            if size < 16 or pos + size > len(data) or seq != sequence or flags & 0x10:
                raise ValueError('invalid or interrupted netlink response')
            yield kind, data[pos + 16:pos + size]
            pos += (size + 3) & ~3


def snapshot(limit=512, seconds=2):
    if not 1 <= limit <= 4096 or not 0 < seconds <= 10:
        raise ValueError('invalid snapshot budget')
    rows = []
    seen = 0
    deadline = time.monotonic() + seconds
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as sock:
        sock.bind((0, 0))
        for body in conntrack_dump(sock, deadline):
            seen += 1
            row = flow(body)
            if row is not None:
                rows.append(row)
            if seen >= limit:
                return {'rows': rows, 'seen': seen, 'truncated': True}
    return {'rows': rows, 'seen': seen, 'truncated': False}


def attribute(kind, payload):
    size = 4 + len(payload)
    return struct.pack('=HH', size, kind) + payload + bytes((-size) % 4)


def managed_delete_payload(body, networks, local):
    if len(body) < 4 or body[0] != socket.AF_INET:
        raise ValueError('unexpected conntrack family')
    attrs = attributes(body[4:])
    zone = attrs.get(18, b'\x00\x00')
    if zone != bytes(2):
        return None
    original = attrs[1]
    source, destination = ipv4_tuple(original)
    reply_source, _ = ipv4_tuple(attrs[2])
    if (source in local or destination in local or reply_source in local
            or not any(source in network for network in networks)):
        return None
    identity = attrs.get(12)
    if identity is None or len(identity) != 4:
        raise ValueError('missing conntrack identity')
    return body[:4] + attribute(1 | 0x8000, original) + attribute(12, identity)


def ipv4_tuple(tuple_data):
    ips = attributes(attributes(tuple_data)[1])
    return ipaddress.IPv4Address(ips[1]), ipaddress.IPv4Address(ips[2])


def reset_managed(request):
    networks = [ipaddress.IPv4Network(prefix) for prefix in request['networks']]
    local = {ipaddress.IPv4Address(address) for address in request['local']}
    targets = []
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as sock:
        sock.bind((0, 0))
        for body in conntrack_dump(sock, time.monotonic() + 5):
            item = managed_delete_payload(body, networks, local)
            if item is not None:
                targets.append(item)
                if len(targets) > 65536:
                    raise ValueError('conntrack reset exceeds 65536 entries')
        removed, missing = 0, 0
        deadline = time.monotonic() + 12
        for seq, payload in enumerate(targets, 2):
            try:
                sock.sendto(struct.pack('=IHHII', 16 + len(payload), 0x102, 5, seq, 0)
                            + payload, (0, 0))
                kind, response = next(netlink_replies(sock, deadline, seq))
                if kind != 2:
                    raise ValueError('unexpected conntrack delete message')
                netlink_error(response)
                removed += 1
            except FileNotFoundError:
                missing += 1
            except (OSError, ValueError):
                return {'removed': removed, 'missing': missing, 'incomplete': True}
    return {'removed': removed, 'missing': missing, 'incomplete': False}


def label_gateway_sockets(rows, listing):
    owners = {}
    for line in listing.splitlines():
        fields = line.split(None, 6)
        if len(fields) != 7:
            continue
        proto, state, _, _, local, peer, users = fields
        names = set(re.findall(r'\("([^"]{1,64})",pid=', users))
        local = re.sub(r'%[^:]+:', ':', local)
        if not names or proto not in ('tcp', 'udp'):
            continue
        if state == 'UNCONN' and proto == 'udp' and peer == '0.0.0.0:*':
            peer = '*'
        elif state != 'ESTAB':
            continue
        owners.setdefault((proto, local, peer), set()).update(names)
    for row in rows:
        src = f"{row['source']}:{row['sourcePort']}"
        dst = f"{row['destination']}:{row['destinationPort']}"
        proto = row['protocol']
        for key, role in [((proto, src, dst), 'source'), ((proto, dst, src), 'destination'),
                          ((proto, dst, '*'), 'listener')]:
            names = owners.get(key)
            if names:
                if len(names) == 1:
                    row.update(gatewayProcess=next(iter(names)), gatewayRole=role)
                break


def match_tcp(view, source, sport, destination, dport):
    if view['truncated']:
        return {'status': 'incomplete'}
    matches = [row for row in view['rows']
               if (row['protocol'], row['source'], row['sourcePort'], row['destination'],
                   row['destinationPort']) == ('tcp', source, sport, destination, dport)]
    if not matches:
        return {'status': 'missing'}
    if len(matches) != 1:
        return {'status': 'ambiguous'}
    row = matches[0]
    return {'status': 'matched', 'mark': row['mark'], 'pinByte': (row['mark'] >> 16) & 255,
            'zone': row['zone'], 'conntrackId': row['conntrackId']}


def table_identity(raw):
    markers = re.findall(rb'^\s*chain vg_policy_([a-f0-9]{64}) \{', raw, re.MULTILINE)
    revision = markers[0].decode('ascii') if len(markers) == 1 else None
    return hashlib.sha256(raw).hexdigest(), revision


def rules_fingerprint():
    try:
        result = subprocess.run(['nft', '-s', '-n', 'list', 'table', 'inet', 'vpnguard'],
                                capture_output=True, timeout=2, check=True)
    except (OSError, subprocess.SubprocessError):
        return None
    return table_identity(result.stdout)


def correlate(result, before, after):
    stable = before is not None and before == after
    result['nftTableSHA256'] = before[0] if stable else None
    result['nftObservation'] = ('unavailable' if not before or not after else
                                'equal_at_both_reads' if stable else 'changed')
    result['policyRevision'] = before[1] if stable else None
    pin = result.get('pinByte')
    result['pinnedExit'] = {17: 'meduza', 18: 'awg', 19: 'zapret', 20: 'direct',
                            31: 'block'}.get(pin)
    if result['status'] != 'matched':
        evidence = result['status']
    elif not stable:
        evidence = 'table_' + result['nftObservation']
    elif not result['policyRevision']:
        evidence = 'unversioned_table'
    elif not pin:
        evidence = 'unpinned'
    elif not result['pinnedExit']:
        evidence = 'unknown_pin'
    else:
        evidence = 'pin_and_observed_policy'
    result['correlation'] = evidence
    return result


def profile_revision():
    try:
        with open('/etc/vpnguard/nfqws2.args', 'rb') as profile:
            raw = profile.read(65537)
        if 0 < len(raw) <= 65536:
            return hashlib.sha256(raw).hexdigest()
    except OSError:
        pass
    return None


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--match-tcp', nargs=4, metavar=('SRC', 'SPORT', 'DST', 'DPORT'))
    parser.add_argument('--reset-managed', action='store_true')
    args = parser.parse_args()
    if args.reset_managed:
        print(json.dumps(reset_managed(json.load(sys.stdin))))
    elif args.match_tcp:
        src, sport, dst, dport = args.match_tcp
        src, dst = str(ipaddress.IPv4Address(src)), str(ipaddress.IPv4Address(dst))
        sport, dport = int(sport), int(dport)
        if not (1 <= sport <= 65535 and 1 <= dport <= 65535):
            parser.error('invalid port')
        profile = profile_revision()
        before = rules_fingerprint()
        result = match_tcp(snapshot(), src, sport, dst, dport)
        after = rules_fingerprint()
        result = correlate(result, before, after)
        if result.get("pinnedExit") == "zapret" and profile and profile == profile_revision():
            result["profileSHA256"] = profile
        print(json.dumps(result))
    else:
        view = snapshot()
        try:
            sockets = subprocess.run(['ss', '-H', '-4', '-n', '-a', '-t', '-u', '-p'],
                                     capture_output=True, timeout=1, check=True)
            label_gateway_sockets(view['rows'], sockets.stdout.decode(errors='replace'))
        except (OSError, subprocess.SubprocessError):
            pass
        print(json.dumps(view))
