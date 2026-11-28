#!/usr/bin/env python3
"""Trace forwarded IPv4 HTTPS packets from one client during a playback incident."""
import argparse
import datetime
import ipaddress
import json
import os
import pty
import re
import secrets
import select
import signal
import subprocess
import sys
import time


class PacketPaths:
    def __init__(self, table):
        self.table = table
        self.packets = {}
        self.counts = {}

    def line(self, text):
        fields = text.split(None, 7)
        if len(fields) != 8 or fields[:2] != ['trace', 'id'] or fields[3] != 'inet':
            return
        _, _, packet, _, table, chain, event, detail = fields
        if table == self.table and chain == 'client' and event == 'packet:':
            self.packets.pop(packet, None)
            addresses = re.search(r'\bip saddr ([0-9.]+) ip daddr ([0-9.]+)', detail)
            ports = re.search(r'\b(tcp|udp) sport (\d+) (?:\1 )?dport 443\b', detail)
            if addresses and ports:
                flow = (*addresses.groups(), *ports.groups())
                self.packets[packet] = flow
                self.count(flow, 'observed')
            return
        flow = self.packets.get(packet)
        if flow is None:
            return
        if table == self.table and chain == 'egress' and event == 'packet:':
            out = re.search(r'\boif "([^"]+)"', detail)
            if out:
                self.count(flow, 'oif/' + out[1])
        if table == 'vpnguard' and chain == 'zapret' and event == 'rule':
            if '(verdict queue)' in detail and re.search(r'\bqueue (?:num |(?:flags bypass )?to )200\b', detail):
                self.count(flow, 'queue200')

    def count(self, flow, metric):
        metrics = self.counts.setdefault(flow, {})
        metrics[metric] = metrics.get(metric, 0) + 1

    def flush(self):
        at = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds')
        for (src, dst, proto, sport), counts in self.counts.items():
            print(json.dumps(dict(at=at, src=src, dst=dst, protocol=proto,
                                  sport=int(sport), dport=443, counts=counts)), flush=True)
        self.counts.clear()


def marker(event):
    interfaces = []
    try:
        routes = subprocess.run(['ip', '-j', '-4', 'route', 'show', 'table', '101'],
                                capture_output=True, check=True, timeout=2)
        interfaces = sorted({r['dev'] for r in json.loads(routes.stdout)
                             if r.get('dst') == 'default' and r.get('dev')})
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    listener = None
    try:
        with open('/proc/net/netfilter/nfnetlink_queue') as queues:
            listener = any(line.split()[:1] == ['200'] for line in queues)
    except OSError:
        pass
    print(json.dumps(dict(event=event, queue200Listener=listener, gatewayUTC=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                          meduzaTable101DefaultDevices=interfaces)), flush=True)


def observe(client, seconds, destination):
    table = 'vg_video_' + secrets.token_hex(5)
    dst = 'ip daddr ' + str(destination) if destination else ''
    # The timed element stops tracing even if this process is killed before cleanup.
    rules = f'''create table inet {table}
add set inet {table} clients {{ type ipv4_addr; flags timeout; }}
add element inet {table} clients {{ {client} timeout {seconds}s }}
add chain inet {table} client {{ type filter hook prerouting priority -301; policy accept; }}
add rule inet {table} client ip saddr @clients {dst} meta l4proto {{ tcp, udp }} th dport 443 limit rate 100/second burst 100 packets meta nftrace set 1
add chain inet {table} egress {{ type filter hook postrouting priority -151; policy accept; }}
add rule inet {table} egress ip saddr @clients counter
'''
    paths = PacketPaths(table)
    master, slave = pty.openpty()
    try:
        with subprocess.Popen(['nft', '-nn', 'monitor', 'trace'], stdout=slave) as monitor:
            created = False
            try:
                time.sleep(.2)
                if monitor.poll() is not None:
                    raise RuntimeError('nft monitor trace failed')
                subprocess.run(['nft', '-f', '-'], input=rules, text=True, check=True)
                created = True
                marker('start')
                print('Сбор начат. Запустите ролик и отметьте время остановки.', file=sys.stderr)
                end = time.monotonic() + seconds
                tick = time.monotonic() + 1
                buffer = b''
                while time.monotonic() < end:
                    if monitor.poll() is not None:
                        raise RuntimeError('nft monitor trace stopped')
                    if select.select([master], [], [], max(0, min(end, tick)-time.monotonic()))[0]:
                        lines = (buffer + os.read(master, 65536)).split(b'\n')
                        buffer = lines.pop()
                        for line in lines:
                            paths.line(line.decode(errors='replace').strip())
                    if time.monotonic() >= tick:
                        paths.flush()
                        # Bound trace-ID lifetime even during quiet intervals.
                        if len(paths.packets) > 500:
                            paths.packets = dict(list(paths.packets.items())[-200:])
                        tick = time.monotonic() + 1
            finally:
                monitor.terminate()
                paths.flush()
                if created:
                    subprocess.run(['nft', 'delete', 'table', 'inet', table], check=True)
                    marker('end')
    finally:
        os.close(slave)
        os.close(master)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('client', type=ipaddress.IPv4Address)
    parser.add_argument('--destination', type=ipaddress.IPv4Address)
    parser.add_argument('--seconds', type=int, default=90, choices=range(5, 301), metavar='5..300')
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        observe(args.client, args.seconds, args.destination)
    except KeyboardInterrupt:
        pass
