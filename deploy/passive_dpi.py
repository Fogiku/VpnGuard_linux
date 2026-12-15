"""Sample IPv4 TCP/UDP on a LAN or WireGuard interface. PCAP and nDPI CSV are anonymous RAM files."""
import csv
import ctypes
import io
import ipaddress
from pathlib import Path
import json
import os
import re
import resource
import shutil
import socket
import struct
import subprocess
import sys
import time


def limits():
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (3, 3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if ctypes.CDLL(None).prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise OSError('cannot restrict classifier')
    if os.getuid() == 0:
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)


def capture(iface, stream, accept=None):
    # SOCK_DGRAM removes the link header, including on L3 WireGuard interfaces.
    stream.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 1024, 101))
    count = 0
    buf = bytearray(1024)
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0) as sock:
        sock.bind((iface, 0x0800))
        start = time.time_ns() // 1000000
        deadline = time.monotonic() + 2
        while count < 128:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                size, _ = sock.recvfrom_into(buf, len(buf), socket.MSG_TRUNC)
            except socket.timeout:
                break
            if size < 20 or buf[0] >> 4 != 4 or buf[9] not in (6, 17):
                continue
            if accept is not None and not accept(buf):
                continue
            stamp = time.time_ns() // 1000
            used = min(size, len(buf))
            stream.write(struct.pack('<IIII', stamp // 1000000, stamp % 1000000, used, size))
            stream.write(buf[:used])
            count += 1
        end = (time.time_ns() + 999999) // 1000000
        # PACKET_STATISTICS contains packet and kernel-drop counts.
        _, drops = struct.unpack('=II', sock.getsockopt(263, 6, 8))
    stream.flush()
    return start, end, count, drops


def routes(*args):
    out = subprocess.run(['ip', '-j', '-4', 'route', *args], capture_output=True, timeout=2, check=True)
    return json.loads(out.stdout)


def lan_filter(client, local_nets):
    def external(raw):
        addr = ipaddress.IPv4Address(raw)
        return addr.is_global and not addr.is_multicast and not any(addr in net for net in local_nets)
    def accept(buf):
        src, dst = bytes(buf[12:16]), bytes(buf[16:20])
        return (src == client.packed and external(dst)) or (dst == client.packed and external(src))
    return accept


def packet_traces(stream):
    """Project our bounded raw-IP PCAP into ordered lengths and gaps only."""
    stream.seek(24)
    traces = {}
    for _ in range(128):
        header = stream.read(16)
        if len(header) != 16:
            break
        sec, usec, used, size = struct.unpack('<IIII', header)
        if used > 1024:
            break
        buf = stream.read(used)
        if len(buf) != used or used < 24 or buf[0] >> 4 != 4:
            continue
        offset = (buf[0] & 15) * 4
        if (offset < 20 or offset + 4 > used or buf[9] not in (6, 17)
                or int.from_bytes(buf[6:8], 'big') & 0x3fff or size > 65535):
            continue
        sp, dp = struct.unpack_from('!HH', buf, offset)
        src, dst = socket.inet_ntoa(buf[12:16]), socket.inet_ntoa(buf[16:20])
        key = (str(buf[9]), src, str(sp), dst, str(dp))
        reverse = (key[0], dst, str(dp), src, str(sp))
        if reverse in traces:
            key, size = reverse, -size
        trace = traces.setdefault(key, [])
        if len(trace) < 8:
            trace.append((size, sec * 1000000 + usec))
    return traces


def row_trace(traces, row):
    key = tuple(row[k] for k in ('protocol', 'src_ip', 'src_port', 'dst_ip', 'dst_port'))
    trace = traces.get(key, [])
    if len(trace) != 8:
        return None
    return {'sizes': [size for size, _ in trace],
            'gaps': [b[1] - a[1] for a, b in zip(trace, trace[1:])]}


def sample(iface, lan=None, exclusions=(), behavior=False):
    reader = shutil.which('ndpiReader')
    if not reader:
        return {'error': 'missing'}
    revision = subprocess.run([reader, '--extcap-version'], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, preexec_fn=limits, timeout=3)
    if b'extcap {version=4.2.0}' not in revision.stdout.splitlines():
        return {'error': 'version'}
    if (lan is None or iface) and not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', iface):
        return {'error': 'interface'}
    accept = None
    if lan is None:
        interfaces = subprocess.run(['wg', 'show', 'interfaces'], capture_output=True, timeout=2, check=True)
        if iface.encode() not in interfaces.stdout.split():
            return {'error': 'interface'}
    else:
        client = ipaddress.IPv4Address(lan)
        path = routes('get', str(client))
        if len(path) != 1 or path[0].get('type', 'unicast') != 'unicast' or path[0].get('gateway'):
            return {'error': 'interface'}
        device = path[0].get('dev', '')
        if device in (iface, 'lo') or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', device):
            return {'error': 'interface'}
        if Path('/sys/class/net', device, 'type').read_text().strip() != '1':
            return {'error': 'interface'}
        connected = [r['dst'] for r in routes('show', 'table', 'all') if 'dst' in r and
                     r['dst'] != 'default' and (r.get('scope') in ('link', 'host') or r.get('type') == 'local')]
        accept = lan_filter(client, [ipaddress.ip_network(n, strict=False) for n in [*connected, *exclusions]])
        iface = device
    with os.fdopen(os.memfd_create('vg-sample'), 'w+b') as pcap, os.fdopen(os.memfd_create('vg-labels'), 'w+b') as output:
        start, end, count, drops = capture(iface, pcap, accept)
        result = dict(interface=iface, start=start, end=end, packets=count, csv='')
        if drops:
            return {'error': 'drops'}
        if not count:
            return result
        if behavior:
            traces = packet_traces(pcap)
            result['traces'] = []
            pcap.seek(0)
        fds = (pcap.fileno(), output.fileno())
        for fd in fds:
            os.fchmod(fd, 0o600)
            if os.getuid() == 0:
                os.fchown(fd, 65534, 65534)
        subprocess.run([reader, '-i', '/proc/self/fd/%d' % fds[0], '-d', '-v', '2',
                        '-C', '/proc/self/fd/%d' % fds[1]], pass_fds=fds, timeout=4,
                       check=True, cwd='/', preexec_fn=limits, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        output.seek(0)
        # Project the export before it crosses the worker boundary (no SNI, URLs or payload).
        cols = '#flow_id protocol first_seen last_seen src_ip src_port dst_ip dst_port ndpi_proto_num ndpi_proto'.split()
        rows = csv.DictReader(io.StringIO(output.read().decode('utf-8', errors='replace')))
        if not rows.fieldnames or not set(cols).issubset(rows.fieldnames):
            return {'error': 'format'}
        safe = io.StringIO()
        writer = csv.writer(safe)
        writer.writerow(cols)
        for i, row in enumerate(rows):
            if i >= count:
                return {'error': 'format'}
            writer.writerow([row[k] for k in cols])
            if behavior:
                result['traces'].append(row_trace(traces, row))
        result['csv'] = safe.getvalue()
        return result


if __name__ == '__main__':
    try:
        args = sys.argv[1:]
        behavior = args[0] == '--behavior'
        if behavior:
            args.pop(0)
        print(json.dumps(sample(args[0], args[1] if len(args) > 1 else None, args[2:], behavior)))
    except PermissionError:
        print('{"error":"permission"}')
    except OSError:
        print('{"error":"interface"}')
    except (ValueError, subprocess.SubprocessError, csv.Error):
        print('{"error":"reader"}')
