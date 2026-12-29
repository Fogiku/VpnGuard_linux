"""One disposable namespace with real LAN/WireGuard clients and two return paths."""
import contextlib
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
            body, peer = sock.recvfrom(32)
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


def continuity(binary, lan, wg, a, b):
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
    subprocess.run([binary, "-test.run=^TestGuardedContinuity$", "-test.v", "-test.timeout=45s"],
                   check=True, timeout=50, env=dict(os.environ, VG_LAB_CONTINUITY="1",
                   VG_LAB_EXECUTOR=str(Path(binary).resolve().with_name("vpnguard-net")),
                   VG_LAB_LAN=str(lan), VG_LAB_WG=str(wg), VG_LAB_A=str(a), VG_LAB_B=str(b)))


def main(binary, recovery, *, veth_only=False):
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
        if veth_only:
            print("LAB: two veth clients, WireGuard transport NOT tested", flush=True)
            link(wg, "vgwg", 2)
        else:
            wireguard(wg)
        link(a, "vgouta", 3)
        link(b, "vgoutb", 4)
        # Explicit control path. Removing route 102 would otherwise leak to A.
        run("ip", "route", "add", "198.51.100.10/32", "via", "10.3.0.2")
        run("ip", "-6", "route", "add", "2001:db8:100::10/128", "via", "fd00:3::2")
        with server(a, "A"), server(b, "B"):
            try:
                subprocess.run([recovery, "-test.run=^TestLabInterrupted$", "-test.v",
                                "-test.timeout=30s"], check=True, timeout=35,
                               env=dict(os.environ, VG_LAB_LAN=str(lan)))
                subprocess.run([binary, "-test.run=^TestIsolatedPolicyPackets$", "-test.v",
                                "-test.timeout=55s"], check=True, timeout=65,
                               env=dict(os.environ, VG_LAB_LAN=str(lan), VG_LAB_WG=str(wg)))
                continuity(binary, lan, wg, a, b)
            except subprocess.CalledProcessError:
                for family in ("-4", "-6"):
                    print(run("ip", family, "-o", "rule", "show").decode())
                    for row in run("ip", family, "-o", "route", "show", "table", "all").decode().splitlines():
                        if "table 10" in row:
                            print(row)
                print(run("nft", "-nn", "-s", "-y", "list", "ruleset").decode(), flush=True)
                raise


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "--veth-only"):
        raise SystemExit("usage: check_network_executor.py INTEGRATION RECOVERY [--veth-only]")
    main(sys.argv[1], sys.argv[2], veth_only=len(sys.argv) == 4)
