"""One disposable namespace with real LAN/WireGuard clients and two return paths."""
import base64
import contextlib
import json
import socket
import struct
import os
from pathlib import Path
import subprocess
import sys


def run(*args, data=None):
    return subprocess.run(args, input=data, capture_output=False, stdout=subprocess.PIPE,
                          check=True, timeout=8).stdout


def ns(pid, *args):
    return run("nsenter", "-t", str(pid), "-n", *args)


@contextlib.contextmanager
def peer():
    with subprocess.Popen(["unshare", "--net", "/usr/bin/python3", "-I", "-u", "-c",
                           "import sys; print('ready'); sys.stdin.readline()"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            if proc.stdout.readline() != b"ready\n":
                raise RuntimeError("child namespace unavailable")
            ns(proc.pid, "ip", "link", "set", "lo", "up")
            yield proc.pid
        finally:
            proc.kill()


def link(pid, name, subnet):
    run("ip", "link", "add", name, "type", "veth", "peer", "name", "guest")
    run("ip", "link", "set", "guest", "netns", str(pid))
    configure(pid, name, subnet)


def configure(pid, name, subnet):
    run("ip", "addr", "add", f"10.{subnet}.0.1/24", "dev", name)
    run("ip", "-6", "addr", "add", f"fd00:{subnet}::1/64", "dev", name, "nodad")
    run("ip", "link", "set", name, "up")
    ns(pid, "ip", "addr", "add", f"10.{subnet}.0.2/24", "dev", "guest")
    ns(pid, "ip", "-6", "addr", "add", f"fd00:{subnet}::2/64", "dev", "guest", "nodad")
    ns(pid, "ip", "link", "set", "guest", "up")
    ns(pid, "ip", "-6", "route", "add", "default", "via", f"fd00:{subnet}::1")
    ns(pid, "ip", "route", "add", "default", "via", f"10.{subnet}.0.1")


def wireguard(pid):
    # Both sockets stay in the isolated gateway namespace, only the cleartext
    # guest interface moves. The encrypted transport uses its private loopback.
    for name in ("vgwg", "guest"):
        run("ip", "link", "add", name, "type", "wireguard")
    for name, port in (("vgwg", "45001"), ("guest", "45002")):
        run("wg", "set", name, "listen-port", port, "private-key", "/dev/stdin",
            data=run("wg", "genkey"))
    pub = {name: run("wg", "show", name, "public-key").decode().strip()
           for name in ("vgwg", "guest")}
    run("wg", "set", "vgwg", "peer", pub["guest"], "allowed-ips", "10.2.0.2/32,fd00:2::2/128")
    run("wg", "set", "guest", "peer", pub["vgwg"], "allowed-ips", "198.51.100.10/32,2001:db8:100::10/128",
        "endpoint", "127.0.0.1:45001")
    run("ip", "link", "set", "guest", "netns", str(pid))
    configure(pid, "vgwg", 2)


SERVER = """
import selectors, socket, sys
poll = selectors.DefaultSelector()
for family, dst in ((socket.AF_INET,"198.51.100.10"),(socket.AF_INET6,"2001:db8:100::10")):
    for proto in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        s = socket.socket(family, proto)
        s.bind((dst, 18080))
        if proto == socket.SOCK_STREAM:
            s.listen()
        poll.register(s, selectors.EVENT_READ, proto)
print("ready", flush=True)
while True:
    for key, _ in poll.select():
        sock = key.fileobj
        if key.data == socket.SOCK_STREAM:
            conn, peer = sock.accept()
            poll.register(conn, selectors.EVENT_READ, peer[0])
        elif isinstance(key.data, str):
            try:
                body = sock.recv(32)
                if body:
                    sock.sendall(sys.argv[1].encode() + body + b"@" + key.data.encode())
                    continue
            except ConnectionError:
                pass
            poll.unregister(sock)
            sock.close()
        else:
            body, peer = sock.recvfrom(2048)
            if body.startswith(b"size"):
                body = str(len(body)).encode()
            sock.sendto(sys.argv[1].encode() + body + b"@" + peer[0].encode(), peer)
"""


@contextlib.contextmanager
def server(pid, label):
    ns(pid, "ip", "-6", "addr", "add", "2001:db8:100::10/128", "dev", "lo", "nodad")
    ns(pid, "ip", "addr", "add", "198.51.100.10/32", "dev", "lo")
    with subprocess.Popen(["nsenter", "-t", str(pid), "-n", "/usr/bin/python3", "-I",
                           "-c", SERVER, label], stdout=subprocess.PIPE) as proc:
        try:
            if proc.stdout.readline() != b"ready\n":
                raise RuntimeError("exit service unavailable")
            yield
        finally:
            proc.kill()


def counters(lan, wg, a, b):
    # Only the disposable clients and exits get counters. The gateway must
    # continue to reject unknown nft tables in its own namespace.
    for pid, hook in ((lan, "output"), (wg, "output"), (a, "input"), (b, "input")):
        rules = ["add table inet vg_counts",
                 "add chain inet vg_counts probe { type filter hook " + hook + " priority 0; policy accept; }"]
        for port in (18080, 18081):
            for family, addr in (("ip", "198.51.100.10"), ("ip6", "2001:db8:100::10")):
                for proto in ("tcp", "udp"):
                    # Count only initial SYNs, excluding old sessions and replies.
                    flags = "tcp flags & (syn | ack) == syn " if proto == "tcp" else ""
                    rules.append(f"add rule inet vg_counts probe {family} daddr {addr} {proto} dport {port} {flags}counter")
        run("nsenter", "-t", str(pid), "-n", "nft", "-f", "-", data=("\n".join(rules) + "\n").encode())


def continuity(binary, lan, wg, a, b):
    counters(lan, wg, a, b)
    subprocess.run([binary, "-test.run=^TestGuardedContinuity$", "-test.v", "-test.timeout=45s"],
                   check=True, timeout=50, env=dict(os.environ, VG_LAB_CONTINUITY="1",
                   VG_LAB_EXECUTOR=str(Path(binary).resolve().with_name("vpnguard-net")),
                   VG_LAB_LAN=str(lan), VG_LAB_WG=str(wg), VG_LAB_A=str(a), VG_LAB_B=str(b)))


FEED_CLIENT = """
import socket, sys, time
sockets = []
for family, addr in ((socket.AF_INET,"10.1.0.1"), (socket.AF_INET6,"fd00:1::1")):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        s = socket.socket(family,kind)
        s.settimeout(4)
        s.connect((addr,18090))
        s.sendall(b'x')
        sockets.append(s)
# The UDP stream must survive the initial kernel window before ASSURED.
time.sleep(2.2)
for s in sockets:
    if s.recv(1) != b'x':
        raise RuntimeError("echo failed")
    if s.type == socket.SOCK_DGRAM:
        s.sendall(b'y')
print('ready',flush=True)
sys.stdin.readline()
"""


def event_ids(events, kind):
    ids = set()
    for event in events:
        raw = base64.b64decode(event["Message"], validate=True)
        if struct.unpack_from("=H", raw, 4)[0] != kind:
            raise RuntimeError("unexpected event type")
        pos = 20
        while pos < len(raw):
            size, key = struct.unpack_from("=HH", raw, pos)
            if size < 4 or size > len(raw) - pos:
                raise RuntimeError("bad attribute")
            if key == 12:
                ids.add(struct.unpack_from(">I", raw, pos + 4)[0])
            pos += (size + 3) & ~3
    return ids


def verify_feed(binary, lan):
    # Fresh nonzero zone for locally terminated echo sessions. The sensor
    # itself is read-only. Only the disposable lab creates and removes flows.
    run("nft", "-f", "-", data=b"""
add table inet vg_feed
add chain inet vg_feed pre {type filter hook prerouting priority raw; policy accept;}
add chain inet vg_feed out {type filter hook output priority raw; policy accept;}
add chain inet vg_feed marks {type filter hook prerouting priority mangle; policy accept;}
add rule inet vg_feed pre iifname "vglan" th dport 18090 ct zone set 23
add rule inet vg_feed out oifname "vglan" th sport 18090 ct zone set 23
add rule inet vg_feed marks iifname "vglan" ct zone 23 ct mark set 101
""")
    config = dict(NetNS=os.stat('/proc/self/ns/net').st_ino, Stream=1, Scope="home",
                  Ingress="lan", Interface="vglan", Zone=23,
                  Clients=["10.1.0.2", "fd00:1::2"], Tunnels={})
    with contextlib.ExitStack() as stack:
        def spawn(*args):
            p = stack.enter_context(subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE))
            stack.callback(lambda: p.kill() if p.poll() is None else None)
            return p

        feed = spawn(str(Path(binary).resolve().with_name("vpnguard-flowfeed")), "--lab")
        feed.stdin.write(json.dumps(config, separators=(',', ':')).encode() + b'\n')

        def sample(seq, through):
            feed.stdin.write(b"sample\n")
            feed.stdin.flush()
            size = int.from_bytes(feed.stdout.read(4), "big")
            if not 0 < size <= 4 << 20:
                raise RuntimeError("missing feed")
            data = json.loads(feed.stdout.read(size))
            j = data["Journal"]
            if (data["Sequence"] != seq or j["Through"] != through or j["Overflow"]
                    or j["Stream"] != config["Stream"] or data["Config"] != config):
                raise RuntimeError("inconsistent feed")
            return data["Conntrack"].splitlines(), j["Events"] or []

        if sample(1, 0) != ([], []):
            raise RuntimeError("nonempty zone")
        servers = []
        for family, addr in ((socket.AF_INET,"10.1.0.1"), (socket.AF_INET6,"fd00:1::1")):
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                s = stack.enter_context(socket.socket(family, kind))
                s.settimeout(5)
                s.bind((addr,18090))
                if kind == socket.SOCK_STREAM:
                    s.listen()
                servers.append(s)
        client = spawn("nsenter", "-t", str(lan), "-n", "/usr/bin/python3", "-I", "-c", FEED_CLIENT)
        for s in servers:
            if s.type == socket.SOCK_STREAM:
                conn = stack.enter_context(s.accept()[0])
                conn.settimeout(4)
                conn.sendall(conn.recv(1))
            else:
                data, peer_addr = s.recvfrom(1)
                s.sendto(data, peer_addr)
        if client.stdout.readline() != b"ready\n":
            raise RuntimeError("client unavailable")
        rows, born = sample(2, 4)
        if (len(rows) != 4 or len(born) != 4 or
                {(r.split()[0], r.split()[2]) for r in rows} !=
                {(family, proto) for family in ("ipv4", "ipv6") for proto in ("tcp", "udp")}):
            raise RuntimeError("incomplete ASSURED snapshot")
        ids = {int(field[3:]) for row in rows for field in row.split() if field.startswith("id=")}
        if len(ids) != 4 or ids != event_ids(born, 0x100):
            raise RuntimeError("NEW and snapshot disagree")
        # Freeze the echo fixture before explicit destruction. A delayed
        # TCP ACK must not create another instance during the final dump.
        run("nft", "-f", "-", data=b"""
insert rule inet vg_feed pre iifname "vglan" th dport 18090 drop
insert rule inet vg_feed out oifname "vglan" th sport 18090 drop
""")
        run("conntrack", "-D", "--zone", "23")
        rows, removed = sample(3, 8)
        if rows or len(removed) != 4 or event_ids(removed, 0x102) != ids:
            raise RuntimeError("unconfirmed destroy")
        feed.stdin.close()
        if feed.wait(timeout=3):
            raise RuntimeError("feed failed")
        print("PASS flowfeed NEW=4 ASSURED=4 DESTROY=4", flush=True)


def wireguard_exit(pid, name, subnet):
    # The two UDP endpoints share the gateway's private loopback. Only
    # the peer interface moves. Restrict allowed IPs in both directions.
    port = 45100 + 2 * subnet
    for interface, listen in ((name, port), ("guest", port+1)):
        run("ip", "link", "add", interface, "type", "wireguard")
        run("wg", "set", interface, "listen-port", str(listen), "private-key", "/dev/stdin",
            data=run("wg", "genkey"))
        run("ip", "link", "set", interface, "mtu", "1380")
    keys = [run("wg", "show", interface, "public-key").decode().strip() for interface in (name, "guest")]
    run("wg", "set", name, "peer", keys[1], "endpoint", f"127.0.0.1:{port+1}",
        "allowed-ips", f"10.{subnet}.0.2/32,fd00:{subnet}::2/128,198.51.100.10/32,2001:db8:100::10/128")
    run("wg", "set", "guest", "peer", keys[0], "endpoint", f"127.0.0.1:{port}",
        "allowed-ips", f"10.{subnet}.0.1/32,fd00:{subnet}::1/128,10.1.0.2/32,fd00:1::2/128")
    run("ip", "link", "set", "guest", "netns", str(pid))
    configure(pid, name, subnet)
    return keys[1]


ECHO = """
import socket, sys
with socket.socket() as listener:
    listener.bind((sys.argv[1],19001))
    listener.listen()
    print('ready',flush=True)
    while True:
        with listener.accept()[0] as c:
            c.settimeout(2)
            try:
                data = c.makefile('rb').read(24)
                if len(data) == 24:
                    c.sendall(data)
            except OSError:
                pass
"""


@contextlib.contextmanager
def echo(address, pid=None):
    cmd = ["nsenter", "-t", str(pid), "-n"] if pid else []
    with subprocess.Popen(cmd+["/usr/bin/python3", "-I", "-c", ECHO, address],
                          stdout=subprocess.PIPE) as proc:
        try:
            if proc.stdout.readline() != b"ready\n":
                raise RuntimeError("echo service unavailable")
            yield
        finally:
            proc.kill()


def dual_check(binary, lan, admin, a, b, keys):
    counters(lan, admin, a, b)
    base = Path(binary).resolve()
    env = dict(os.environ, VG_LAB_EXECUTOR=str(base.with_name("vpnguard-net")),
               VG_LAB_SENSOR=str(base.with_name("vpnguard-flowfeed")),
               VG_LAB_LAN=str(lan), VG_LAB_ADMIN=str(admin), VG_LAB_A=str(a), VG_LAB_B=str(b),
               VG_LAB_DUAL="1", VG_LAB_KEY_A=keys[0], VG_LAB_KEY_B=keys[1])
    with echo("10.3.0.2", a), echo("10.4.0.2", b), echo("10.2.0.1"):
        run_test = subprocess.run([binary, "-test.run=^TestDualTunnelFailover$", "-test.v",
                                   "-test.timeout=55s"], check=False, timeout=60, env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        sys.stdout.buffer.write(run_test.stdout)
        run_test.check_returncode()
        if b"--- PASS: TestDualTunnelFailover " not in run_test.stdout:
            raise RuntimeError("dual tunnel test was not executed")


def main(binary, recovery, *, veth_only=False, dual=False):
    if (os.geteuid() != 0 or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net")
            or run("ip", "-o", "link", "show").count(b"\n") != 1
            or run("nft", "list", "tables").strip()):
        raise RuntimeError("requires a fresh empty network namespace")
    run("ip", "link", "set", "lo", "up")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
    Path("/proc/sys/net/ipv6/conf/all/forwarding").write_text("1")
    for name in ("all", "default"):
        Path(f"/proc/sys/net/ipv4/conf/{name}/rp_filter").write_text("0")
    with peer() as lan, peer() as wg, peer() as a, peer() as b:
        link(lan, "vglan", 1)
        if dual:
            link(wg, "vgwg", 2)
            keys = [wireguard_exit(a, "vgouta", 3), wireguard_exit(b, "vgoutb", 4)]
        elif veth_only:
            print("LAB: two veth clients, WireGuard transport NOT tested", flush=True)
            link(wg, "vgwg", 2)
        else:
            wireguard(wg)
        if not dual:
            link(a, "vgouta", 3)
            link(b, "vgoutb", 4)
        # Explicit control path. Removing route 102 would otherwise leak to A.
        run("ip", "route", "add", "198.51.100.10/32", "via", "10.3.0.2")
        run("ip", "-6", "route", "add", "2001:db8:100::10/128", "via", "fd00:3::2")
        with server(a, "A"), server(b, "B"):
            if dual:
                return dual_check(binary, lan, wg, a, b, keys)
            try:
                subprocess.run([recovery, "-test.run=^TestLabInterrupted$", "-test.v",
                                "-test.timeout=30s"], check=True, timeout=35,
                               env=dict(os.environ, VG_LAB_LAN=str(lan)))
                subprocess.run([binary, "-test.run=^TestIsolatedPolicyPackets$", "-test.v",
                                "-test.timeout=55s"], check=True, timeout=65,
                               env=dict(os.environ, VG_LAB_LAN=str(lan), VG_LAB_WG=str(wg)))
                continuity(binary, lan, wg, a, b)
                verify_feed(binary, lan)
            except subprocess.CalledProcessError:
                for family in ("-4", "-6"):
                    print(run("ip", family, "-o", "rule", "show").decode())
                    for row in run("ip", family, "-o", "route", "show", "table", "all").decode().splitlines():
                        if "table 10" in row:
                            print(row)
                print(run("nft", "-nn", "-s", "-y", "list", "ruleset").decode(), flush=True)
                raise


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] not in ("--veth-only", "--dual-wireguard")):
        raise SystemExit("usage: check_network_executor.py INTEGRATION RECOVERY [--veth-only|--dual-wireguard]")
    main(sys.argv[1], sys.argv[2], veth_only=sys.argv[3:] == ["--veth-only"],
         dual=sys.argv[3:] == ["--dual-wireguard"])
