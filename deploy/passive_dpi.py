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


def capture(iface, stream, accept=None, limit=128, snaplen=1024):
    # SOCK_DGRAM removes the link header, including on L3 WireGuard interfaces.
    stream.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, snaplen, 101))
    count = 0
    buf = bytearray(snaplen)
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0) as sock:
        sock.bind((iface, 0x0800))
        start = time.time_ns() // 1000000
        deadline = time.monotonic() + 2
        while count < limit:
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


def tls_hostname(data):
    """Read only a complete ClientHello within one TLS record."""
    def vector(source, width):
        n = int.from_bytes(source[:width], 'big')
        if len(source) < width + n:
            raise ValueError('incomplete TLS vector')
        return source[width:width+n], source[width+n:]

    if not data.startswith(b'\x16\x03'):
        return ''
    try:
        record, _ = vector(data[3:], 2)
        if record[:1] != b'\x01':
            return ''
        hello, _ = vector(record[1:], 3)
        _, rest = vector(hello[34:], 1)  # legacy session ID
        _, rest = vector(rest, 2)         # cipher suites
        _, rest = vector(rest, 1)         # compression
        extensions, extra = vector(rest, 2)
        if extra:
            return ''
        name = ''
        while extensions:
            kind = extensions[:2]
            payload, extensions = vector(extensions[2:], 2)
            if kind == b'\x00\x00':
                names, extra = vector(payload, 2)
                if extra or name or names[:1] != b'\x00':
                    return ''
                host, extra = vector(names[1:], 2)
                if extra or not host:
                    return ''
                name = host.decode('ascii').lower()
        return name
    except ValueError:
        return ''


def packet_traces(stream, hellos=None):
    """Project our bounded raw-IP PCAP into ordered lengths and gaps only."""
    stream.seek(24)
    traces = {}
    pending = {}  # One ClientHello per tuple in this window only, up to 4 KiB.
    for _ in range(512):
        header = stream.read(16)
        if len(header) != 16:
            break
        sec, usec, used, size = struct.unpack('<IIII', header)
        if used > 1536:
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
        if hellos is not None and buf[9] == 6 and offset + 20 <= used and reverse not in traces:
            tcp = (buf[offset+12] >> 4) * 4
            if tcp >= 20 and offset + tcp < used:
                end = int.from_bytes(buf[2:4], 'big')
                payload = buf[offset+tcp:min(used, end)]
                seq = int.from_bytes(buf[offset+4:offset+8], 'big')
                expected, prefix = pending.pop(key, (None, b''))
                # A gap, overlap or truncated packet cannot complete a prior record.
                chunk = prefix + payload if seq == expected else payload
                if chunk.startswith(b'\x16\x03') and len(chunk) >= 5:
                    length = 5 + int.from_bytes(chunk[3:5], 'big')
                    if len(chunk) < length <= 4096 and end <= used:
                        pending[key] = ((seq + len(payload)) & 0xffffffff, chunk)
                    elif length <= 4096:
                        name = tls_hostname(chunk)
                        if name and hellos.setdefault(key, name) != name:
                            hellos[key] = ''
        if reverse in traces:
            key, size = reverse, -size
        trace = traces.setdefault(key, [])
        if len(trace) < 32:
            trace.append((size, sec * 1000000 + usec))
    return traces


def row_trace(traces, row):
    key = tuple(row[k] for k in ('protocol', 'src_ip', 'src_port', 'dst_ip', 'dst_port'))
    trace = traces.get(key, [])
    if len(trace) < 8:
        return None
    return {'sizes': [size for size, _ in trace],
            'gaps': [b[1] - a[1] for a, b in zip(trace, trace[1:])]}


def handshake(row, hellos=None):
    # Only a well-formed DNS name from a TLS/QUIC record can be correlated.
    # Do not export arbitrary ALPN strings, client fingerprints or URLs.
    family = (row.get('ndpi_proto') or '').lower().split('.')[0]
    key = tuple(row.get(k) for k in ('protocol', 'src_ip', 'src_port', 'dst_ip', 'dst_port'))
    parsed = (hellos or {}).get(key)
    if family == 'unknown' and parsed:
        family = 'tls'
    if (row.get('protocol'), family) not in (('6', 'tls'), ('6', 'https'), ('17', 'quic')):
        return None
    name = (row.get('server_name_sni') or '').lower().rstrip('.')
    if parsed is not None:
        if not parsed or (name and name != parsed):
            return None
        name = parsed
    if not (0 < len(name) <= 253 and '.' in name and all(
            re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
            for part in name.split('.'))):
        return None
    alpn = (row.get('tls_alpn') or '').lower()
    return {'name': name, 'h3': family == 'quic' and bool(re.search(r'(?<![a-z0-9])h3(?:-\d+)?(?![a-z0-9])', alpn))}


def sample(iface, lan=None, exclusions=(), behavior=False, continuous=False):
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
        start, end, count, drops = capture(iface, pcap, accept, 512 if continuous else 128, 1536 if behavior else 1024)
        result = dict(interface=iface, start=start, end=end, packets=count, csv='')
        if drops:
            return {'error': 'drops'}
        if not count:
            return result
        if behavior:
            hellos = {}
            traces = packet_traces(pcap, hellos)
            result['traces'] = []
            result['handshakes'] = []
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
        # Project the export before it crosses the worker boundary (no URLs or payload; optional hostname metadata stays local).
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
                result['handshakes'].append(handshake(row, hellos))
        result['csv'] = safe.getvalue()
        return result


if __name__ == '__main__':
    try:
        args = sys.argv[1:]
        continuous = args[0] == '--continuous'
        if continuous:
            args.pop(0)
        behavior = args[0] == '--behavior'
        if behavior:
            args.pop(0)
        print(json.dumps(sample(args[0], args[1] if len(args) > 1 else None, args[2:], behavior, continuous)))
    except PermissionError:
        print('{"error":"permission"}')
    except OSError:
        print('{"error":"interface"}')
    except (ValueError, subprocess.SubprocessError, csv.Error):
        print('{"error":"reader"}')
