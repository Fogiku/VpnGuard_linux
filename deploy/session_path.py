"""Measure one selected forwarded IPv4 conntrack tuple in both directions."""
import datetime
import ipaddress
import json
import secrets
import signal
import socket
import subprocess
import sys
import time


def nft(*args, script=None):
    result = subprocess.run(['nft', *args], input=script, text=True, capture_output=True, timeout=5)
    if result.returncode:
        raise RuntimeError(result.stderr.strip())
    return result.stdout


def run(flow):
    proto = flow['protocol']
    assert proto in ('tcp', 'udp')
    match = (f"meta l4proto {proto} ct zone {int(flow['zone'])} ct id {int(flow['conntrackId'])} "
             f"ct original ip saddr {ipaddress.IPv4Address(flow['source'])} "
             f"ct original ip daddr {ipaddress.IPv4Address(flow['destination'])} "
             f"ct original proto-src {int(flow['sourcePort'])} ct original proto-dst {int(flow['destinationPort'])}")
    table = 'vg_session_' + secrets.token_hex(8)
    rules = [f'add table inet {table}',
             f'add chain inet {table} observe {{ type filter hook forward priority 100; policy accept; }}']
    names = {}
    if flow.get("zapretMark"):
        rules.append(f'add rule inet {table} observe {match} ct direction original meta mark {int(flow["zapretMark"])} counter comment "zapret-route"')
    for direction, selector, chain in [('original', 'oif', 'path_tx'), ('reply', 'iif', 'path_rx')]:
        rules.append(f'add chain inet {table} {chain}')
        rules.append(f'add rule inet {table} observe {match} ct direction {direction} jump {chain}')
        for index, name in socket.if_nameindex():
            tag = f'{direction}-{index}'
            names[tag] = (direction, name)
            rules.append(f'add rule inet {table} {chain} meta {selector} {index} counter return comment "{tag}"')
    samples = []
    previous = {}
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    nft('-f', '-', script='\n'.join(rules)+'\n')
    try:
        for _ in range(6):
            time.sleep(5)
            data = json.loads(nft('-j', 'list', 'table', 'inet', table))
            interval = []
            zapret_packets = 0
            for item in data['nftables']:
                rule = item.get('rule', {})
                tag = rule.get('comment')
                if tag not in names and tag != "zapret-route":
                    continue
                count = next(e['counter'] for e in rule['expr'] if 'counter' in e)
                before = previous.get(tag, {"packets": 0, "bytes": 0})
                delta = count["packets"] - before["packets"]
                previous[tag] = count
                if tag == "zapret-route":
                    zapret_packets = delta
                elif delta:
                    direction, iface = names[tag]
                    interval.append(dict(direction=direction, interface=iface, packets=delta,
                                         bytes=count["bytes"] - before["bytes"]))
            samples.append(dict(at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                paths=interval, zapretPackets=zapret_packets))
    finally:
        nft('delete', 'table', 'inet', table)
    return dict(started=started, samples=samples)


if __name__ == '__main__':
    def stop(*_):
        raise SystemExit(1)
    signal.signal(signal.SIGTERM, stop)
    print(json.dumps(run(json.load(sys.stdin))))
