#!/usr/bin/env python3
"""Bounded IPv4 conntrack snapshots and explicitly requested resets."""
import argparse
from bisect import bisect_right
from datetime import datetime
from functools import lru_cache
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


def conntrack_dump(sock, deadline, family=socket.AF_INET):
    sequence = 1
    sock.sendto(struct.pack('=IHHII', 20, 0x101, 0x301, sequence, 0)
                + struct.pack('=BBH', family, 0, 0), (0, 0))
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


FLOW_LIMIT = 1024
MAX_SCANNED = 4096


def snapshot(limit=FLOW_LIMIT, seconds=2):
    if not 1 <= limit <= MAX_SCANNED or not 0 < seconds <= 10:
        raise ValueError('invalid snapshot budget')
    rows = []
    seen = 0
    deadline = time.monotonic() + seconds
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as sock:
        sock.bind((0, 0))
        for body in conntrack_dump(sock, deadline):
            # Count only eligible flows. Look ahead to distinguish an exact
            # fit from overflow, but bound work on tables dominated by ICMP.
            if seen >= MAX_SCANNED:
                return {'rows': rows, 'seen': seen, 'truncated': True, 'scanLimited': True}
            seen += 1
            row = flow(body)
            if row is None:
                continue
            if len(rows) == limit:
                return {'rows': rows, 'seen': seen, 'truncated': True}
            rows.append(row)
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





@lru_cache(maxsize=16384)
def network_contains(prefix, address):
    return ipaddress.IPv4Address(address) in ipaddress.IPv4Network(prefix, strict=False)


class AddressIntervals:
    def __init__(self, members):
        ranges = []
        for member in members:
            if isinstance(member, str):
                first = last = ipaddress.IPv4Address(member)
            elif 'prefix' in member:
                p = member['prefix']
                network = ipaddress.IPv4Network((p['addr'], p['len']), strict=False)
                first, last = network.network_address, network.broadcast_address
            else:
                first, last = map(ipaddress.IPv4Address, member['range'])
            ranges.append((int(first), int(last)))
        merged = []
        for first, last in sorted(ranges):
            if merged and first <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], last))
            else:
                merged.append((first, last))
        self.starts = [r[0] for r in merged]
        self.ends = [r[1] for r in merged]

    def contains(self, value):
        address = int(ipaddress.IPv4Address(value))
        i = bisect_right(self.starts, address) - 1
        return i >= 0 and address <= self.ends[i]


class InstalledClassifier:
    fallthrough = object()
    def __init__(self, objects):
        self.sets = {}
        self.intervals = {}
        self.observed = time.time()
        self.chains = {}
        self.hooks = {}
        relevant = {'classify', 'client_policy', 'lan_verify', 'lan_access'}
        for obj in objects:
            if 'chain' in obj and obj['chain']['name'] in relevant:
                chain = obj['chain']
                self.hooks[chain['name']] = {k: v for k, v in chain.items() if k != 'handle'}
            if 'set' in obj:
                item = obj['set']
                if 'dynamic' not in item.get('flags', []):
                    self.sets[item['name']] = item.get('elem', [])
            if 'rule' in obj and obj['rule']['chain'] in relevant:
                rule = obj['rule']
                data = {k: v for k, v in rule.items() if k != 'handle'}
                self.chains.setdefault(rule['chain'], []).append(data)

    def signature(self):
        # Hash sets are unordered across namespaces, rules are ordered.
        sets = {k: sorted(v, key=str) for k, v in self.sets.items()}
        raw = json.dumps([self.hooks, self.chains, sets], sort_keys=True)
        return hashlib.sha256(raw.encode()).hexdigest()

    def contains(self, rhs, value):
        if isinstance(rhs, str) and rhs.startswith('@'):
            name = rhs[1:]
            if name not in self.intervals:
                self.intervals[name] = AddressIntervals(self.sets[name])
            return self.intervals[name].contains(value)
        if isinstance(rhs, dict):
            if 'prefix' in rhs:
                p = rhs['prefix']
                return network_contains(f"{p['addr']}/{p['len']}", value)
            if 'range' in rhs:
                low, high = rhs['range']
                if isinstance(low, str):
                    low, value, high = map(ipaddress.IPv4Address, (low, value, high))
                return low <= value <= high
            rhs = rhs['set']
        if isinstance(rhs, list):
            return any(self.contains(v, value) for v in rhs)
        if not isinstance(rhs, (str, int)):
            raise ValueError('unsupported nft value')
        return rhs == value

    def matches(self, condition, row, iface):
        left = condition['left']
        if left == {'meta': {'key': 'time'}} and condition['op'] == '<':
            return self.observed < datetime.fromisoformat(condition['right']).timestamp()
        if left == {'meta': {'key': 'iifname'}}:
            value = iface
        elif left == {'ct': {'key': 'state'}}:
            # nft -n may render the IP_CT_NEW state bit as 8.
            if isinstance(condition['right'], int) and condition['op'] == 'in':
                return bool(condition['right'] & 8)
            value = 8 if isinstance(condition['right'], int) else 'new'
        elif left == {'ct': {'key': 'direction'}}:
            # nft -n may render IP_CT_DIR_ORIGINAL as the integer 0.
            value = 0 if type(condition['right']) is int else 'original'
        elif left == {'&': [{'ct': {'key': 'mark'}}, 0xff0000]}:
            value = 0  # Lookup for a fresh connection, before any pin exists.
        elif 'payload' in left:
            header = left['payload']
            if header['protocol'] == 'ip':
                value = row[{'saddr': 'source', 'daddr': 'destination'}[header['field']]]
            elif header == {'protocol': 'ether', 'field': 'saddr'}:
                # Available only for an individually verified LAN candidate.
                value = row['dpiMAC']
            elif header['protocol'] in ('tcp', 'udp') and header['field'] == 'dport':
                if header['protocol'] != row['protocol']:
                    return False
                value = row['destinationPort']
            else:
                raise ValueError('unsupported payload')
        else:
            raise ValueError('unsupported condition')
        hit = self.contains(condition['right'], value)
        return {'==': hit, 'in': hit, '!=': not hit}[condition['op']]

    def decide(self, row, iface):
        decision = self.evaluate(row, iface, 'classify', 0)
        return None if decision is self.fallthrough else decision

    def evaluate(self, row, iface, chain, depth):
        if depth > 3:
            return None
        try:
            for rule in self.chains.get(chain, []):
                mark = None
                for expr in rule['expr']:
                    if 'match' in expr:
                        condition = expr['match']
                        # The kernel already admitted this flow through unchanged
                        # reverse-path and MAC guards. Still evaluate lan_access.
                        if (chain == 'lan_verify' and row.get('verifiedIngress')
                                and 'drop' in rule['expr'][-1]
                                and ('fib' in condition['left'] or
                                     condition['left'] == {'payload': {'protocol': 'ether', 'field': 'saddr'}})):
                            break
                        if not self.matches(condition, row, iface):
                            break
                    elif 'goto' in expr:
                        return self.evaluate(row, iface, expr['goto']['target'], depth + 1)
                    elif 'jump' in expr:
                        verdict = self.evaluate(row, iface, expr['jump']['target'], depth + 1)
                        if verdict is not self.fallthrough:
                            return verdict
                    elif 'drop' in expr:
                        return (31, rule.get('comment', ''))
                    elif 'mangle' in expr:
                        key = expr['mangle']['key']
                        if key == {'meta': {'key': 'mark'}}:
                            mark = expr['mangle']['value']
                        elif key != {'ct': {'key': 'mark'}}:
                            return None
                    elif 'return' in expr:
                        return (mark, rule.get('comment', '')) if type(mark) is int and mark else self.fallthrough
                    elif 'counter' not in expr:
                        return None
        except (KeyError, ValueError, TypeError):
            return None
        return self.fallthrough


def installed_classifier():
    raw = subprocess.check_output(['nft', '-s', '-n', '-j', 'list', 'table', 'inet', 'vpnguard'], timeout=3)
    return InstalledClassifier(json.loads(raw)['nftables'])


def staged_classifier(script):
    # Evaluate nft syntax with the host's own nft and kernel, without attaching
    # prospective chains to the live network namespace.
    worker = """import subprocess,sys
subprocess.run(['nft','-f','-'],input=sys.stdin.buffer.read(),check=True,timeout=5)
subprocess.run(['nft','-s','-j','-n','list','table','inet','vpnguard'],check=True,timeout=5)
"""
    raw = subprocess.check_output(['unshare', '--net', sys.executable, '-I', '-c', worker],
                                  input=script.encode(), timeout=12)
    return InstalledClassifier(json.loads(raw)['nftables'])


class FlowRouteProbe:
    """Ask the IPv4 FIB for this forwarded tuple, including ingress, ports and fwmark."""
    def __init__(self, sock):
        self.sock = sock
        self.seq = 0

    def path(self, row, iface, mark):
        self.seq += 1
        try:
            index = socket.if_nametoindex(iface)
            hdr = struct.pack('=BBBBBBBBI', socket.AF_INET, 32, 32, 0, 0, 0, 0, 0, 0)
            attrs = (attribute(1, socket.inet_aton(row['destination']))
                     + attribute(2, socket.inet_aton(row['source']))
                     + attribute(3, struct.pack('=I', index))
                     + attribute(16, struct.pack('=I', mark))
                     + attribute(27, bytes([6 if row['protocol'] == 'tcp' else 17]))
                     + attribute(28, struct.pack('!H', row['sourcePort']))
                     + attribute(29, struct.pack('!H', row['destinationPort'])))
            body = hdr + attrs
            self.sock.sendto(struct.pack('=IHHII', len(body)+16, 26, 1, self.seq, 0) + body, (0, 0))
            kind, reply = next(netlink_replies(self.sock, time.monotonic()+1, self.seq))
            if kind == 2:
                netlink_error(reply)
            if kind != 24 or len(reply) < 12:
                return None
            result = attributes(reply[12:])
            return [struct.unpack('=I', result[4])[0], result.get(5, b'').hex()]
        except (OSError, KeyError, ValueError, struct.error):
            return None


def flow_identity(row):
    return '/'.join(str(row[k]) for k in ('protocol', 'source', 'sourcePort', 'destination',
                                          'destinationPort', 'zone', 'conntrackId'))


LOCAL_DESTINATIONS = tuple(map(ipaddress.IPv4Network, (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16')))


def nat_interfaces():
    # A translated address shared by multiple devices is insufficient proof.
    result = {}
    raw = subprocess.check_output(['ip', '-j', '-4', 'addr', 'show'], timeout=3)
    for dev in json.loads(raw):
        for addr in dev.get('addr_info', []):
            result.setdefault(addr['local'], set()).add(dev['ifindex'])
    return result


def uncertain_dns(request, policy, source, old, new):
    if old == new or old not in (request.get('unresolved') or {}):
        return False
    order = request.get('order') or {}
    if order and (new not in order or order[new] < order[old]):
        return False  # A higher-priority match or explicit admission verdict wins.
    members = request.get('dnsMembers', {}).get(old)
    return not members or policy.contains('@' + members, source)


def retain_pin(permitted, pin, decision):
    # Packet-time admission, GEO and unavailable-exit guards still run in forward.
    return bool(pin and pin in permitted and decision and decision[0] != 31
                and decision[1] != 'local management bypass')


def correct_fallback(request, key, pin, old, desired, row):
    """Only override preservation for a verified fallback -> service transition."""
    candidate = request.get('dpiFlows', {}).get(key)
    if (not candidate or candidate['until'] <= time.time() or not row.get('seenReply')
            or not old or not desired or not pin or old[0] != pin or desired[0] == pin
            or not request['fallbackRules'].get(old[1])):
        return False
    service = request['correctionRules'].get(desired[1])
    return bool(service and candidate['services'].get(service))


def reconcile_policy(request, baseline=None):
    permitted = set(request.get('preservePins') or ())
    classifier = installed_classifier()
    previous = None
    if baseline is not None:
        if baseline.get('expectedPolicy') and classifier.signature() != baseline['expectedPolicy']:
            raise ValueError('установленный классификатор nft отличается от проверенного плана')
        previous = InstalledClassifier([])
        previous.observed = baseline['observed']
        previous.chains = baseline['chains']
        previous.sets = baseline['sets']
    scopes = [(ipaddress.IPv4Network(p), iface) for p, iface in request['sources'].items()]
    local = set(map(ipaddress.IPv4Address, request['local']))
    staged = staged_classifier(request["prospective"]) if request.get("prospective") and baseline is None else None
    other = previous or staged
    same_guard = other is None or classifier.chains.get('lan_verify') == other.chains.get('lan_verify')
    addresses = None
    records, targets, fence = {}, [], []
    corrections = {}
    seen = set()
    report = {'removed': 0, 'expired': 0, 'unknown': 0, 'rules': {}}

    def count(field, rule):
        report[field] += 1
        if rule:
            counts = report.setdefault(field + 'Rules', {})
            counts[rule] = counts.get(rule, 0) + 1

    with (socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as sock,
          socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as fib_sock):
        fib_sock.bind((0, 0))
        fib = FlowRouteProbe(fib_sock)
        sock.bind((0, 0))
        for body in conntrack_dump(sock, time.monotonic() + 5):
            row = flow(body)
            if row is None or row['zone'] or row['conntrackId'] is None:
                continue
            src, dst = map(ipaddress.IPv4Address, (row['source'], row['destination']))
            interfaces = {dev for net, dev in scopes if src in net}
            if len(interfaces) != 1 or src in local or dst in local:
                continue
            attrs = attributes(body[4:])
            original_reply, translated = ipv4_tuple(attrs[2])
            snat = src != translated and bool(int.from_bytes(attrs.get(3, b''), 'big') & 16)
            row['verifiedIngress'] = same_guard and (row['seenReply'] or snat)
            if original_reply != dst:  # DNAT includes redirects to local services.
                continue
            key = flow_identity(row)
            if baseline is not None and key in baseline["flows"]:
                seen.add(key)
            iface = interfaces.pop()
            candidate = request.get('dpiFlows', {}).get(key)
            if candidate and candidate.get('mac') and candidate['until'] > time.time():
                row['dpiMAC'] = candidate['mac']
            decision = classifier.decide(row, iface)
            pin = row['mark'] >> 16 & 255
            if baseline is None:
                old_path = fib.path(row, iface, pin or decision[0]) if decision else None
                records[key] = [decision[0] if decision else None, pin, attrs[2].hex(), old_path,
                                decision[1] if decision else None, bool(row['verifiedIngress'])]
                if staged and decision:
                    desired = staged.decide(row, iface)
                    correct = correct_fallback(request, key, pin, decision, desired, row)
                    if (desired and desired[0] != decision[0] and pin != desired[0]
                            and (correct or not retain_pin(permitted, pin, desired))
                            and not uncertain_dns(request, staged, row['source'], decision[1], desired[1])):
                        if correct:
                            corrections[key] = list(desired)
                        # All components below are decoded from typed kernel attributes.
                        fence.append([str(row[k]) for k in
                                     ('source', 'destination', 'protocol', 'sourcePort', 'destinationPort', 'conntrackId')])
                if len(records) > 65536:
                    raise ValueError('too many tracked flows')
            else:
                known = baseline['flows'].get(key)
                if retain_pin(permitted, pin, decision):
                    # A new or reused tuple never inherits this exception.
                    if (not known or baseline.get('corrections', {}).get(key) != list(decision)
                            or not correct_fallback(request, key, pin, (known[0], known[4]), decision, row)):
                        continue
                if known is None:
                    # An old pin proves which classifier this concurrent flow used.
                    if decision and pin == decision[0]:
                        continue
                    prior = previous.decide(row, iface)
                    if prior and decision and prior[0] == decision[0]:
                        continue
                    if not prior or not decision or (pin and pin != prior[0] and decision[0] != 31):
                        count('unknown', decision[1] if decision else '')
                        continue
                    if not pin:
                        old_path = fib.path(row, iface, prior[0])
                        new_path = fib.path(row, iface, decision[0])
                        if snat and addresses is None:
                            addresses = nat_interfaces()
                        owners = addresses.get(str(translated)) if snat else None
                        if not old_path or not new_path or old_path[0] == new_path[0]:
                            count('unknown', decision[1])
                            continue
                        if owners == {new_path[0]}:
                            continue  # First packet already used the new route.
                        if owners != {old_path[0]}:
                            count('unknown', decision[1])
                            continue
                    known = (prior[0], pin, attrs[2].hex(), None, prior[1], row['verifiedIngress'])
                old, previous_pin, previous_reply, old_path, old_rule, _ = known
                if previous_reply != attrs[2].hex():
                    continue  # NAT already changed or a socket reused this tuple.
                if not decision or old is None:
                    count('unknown', decision[1] if decision else old_rule)
                    continue
                new, rule = decision
                if uncertain_dns(request, classifier, row['source'], old_rule, rule):
                    count('unknown', old_rule)
                    continue
                new_path = fib.path(row, iface, new)
                if new == old:
                    if old_path and not new_path:
                        count('unknown', rule)
                    if old_path is None or new_path is None or old_path[0] == new_path[0]:
                        continue
                elif pin == new:
                    continue
                if pin != previous_pin or (pin and pin != old and new == old and new != 31):
                    count('unknown', rule)
                    continue
                # On rollback the failed policy may never have served this
                # connection. Preserve a binding already on the restored exit.
                if (not baseline.get('expectedPolicy') and not pin and snat
                        and old_path and new_path and old_path[0] != new_path[0]):
                    if addresses is None:
                        addresses = nat_interfaces()
                    if addresses.get(str(translated)) == {new_path[0]}:
                        continue
                expected = request.get('expected', {}).get(str(new))
                # Main-table exits allow local inter-client routes, as in forward.
                local_route = new in (19, 20) and any(dst in net for net in LOCAL_DESTINATIONS)
                if expected and not local_route and rule != 'local management bypass':
                    dev = socket.if_indextoname(new_path[0]) if new_path else None
                    if dev != expected:
                        raise ValueError(f'{rule}: FIB: ожидался {expected}, получен {dev}')
                    devices = report.setdefault('interfaces', {}).setdefault(rule, [])
                    if dev not in devices:
                        devices.append(dev)
                targets.append((rule, body[:4] + attribute(0x8001, attrs[1]) + attribute(12, attrs[12])))
        if baseline is None:
            return {'flows': records, 'chains': classifier.chains, 'sets': classifier.sets,
                    'fence': fence, 'corrections': corrections, 'observed': classifier.observed,
                    'expectedPolicy': staged.signature() if staged else None}
        # A conntrack entry can disappear while nft commits. Count it only when
        # its previously recorded tuple would have chosen a different exit.
        for key in baseline['flows'].keys() - seen:
            proto, src, sport, dst, dport, zone, identity = key.split('/')
            interfaces = {dev for net, dev in scopes if ipaddress.IPv4Address(src) in net}
            if len(interfaces) != 1:
                continue
            row = dict(protocol=proto, source=src, destination=dst, destinationPort=int(dport),
                       verifiedIngress=same_guard and baseline['flows'][key][5])
            decision = classifier.decide(row, interfaces.pop())
            old, pin = baseline['flows'][key][:2]
            if retain_pin(permitted, pin, decision):
                continue
            if decision and old and decision[0] != old:
                count('expired', decision[1])
        if targets and baseline.get('expectedPolicy') and installed_classifier().signature() != baseline['expectedPolicy']:
            raise ValueError('классификатор nft изменился во время сверки соединений')
        deadline = time.monotonic() + 12
        for seq, (rule, payload) in enumerate(targets, 2):
            sock.sendto(struct.pack('=IHHII', 16 + len(payload), 0x102, 5, seq, 0) + payload, (0, 0))
            kind, response = next(netlink_replies(sock, deadline, seq))
            if kind != 2:
                raise ValueError('unexpected conntrack acknowledgement')
            try:
                netlink_error(response)
            except FileNotFoundError:
                count('expired', rule)
                continue
            report['removed'] += 1
            report['rules'][rule] = report['rules'].get(rule, 0) + 1
    return report



if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--match-tcp', nargs=4, metavar=('SRC', 'SPORT', 'DST', 'DPORT'))
    parser.add_argument('--explain', action='store_true')
    parser.add_argument('--reset-managed', action='store_true')
    parser.add_argument('--reconcile-policy', action='store_true')
    args = parser.parse_args()
    if args.explain:
        data = json.load(sys.stdin)
        row = data['row']
        if data.get('mac'):
            row['dpiMAC'] = data['mac']
        decision = installed_classifier().decide(row, data['iface'])
        print(json.dumps(dict(mark=decision[0], tag=decision[1]) if decision else {}))
    elif args.reconcile_policy:
        data = json.load(sys.stdin)
        print(json.dumps(reconcile_policy(data, data.get('baseline'))))
    elif args.reset_managed:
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
        print(json.dumps(view, separators=(',', ':')))
