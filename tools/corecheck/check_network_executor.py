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
    run("ip", "link", "set", name, "up")
    ns(pid, "ip", "addr", "add", f"10.{subnet}.0.2/24", "dev", "guest")
    ns(pid, "ip", "link", "set", "guest", "up")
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
    run("wg", "set", "vgwg", "peer", pub["guest"], "allowed-ips", "10.2.0.2/32")
    run("wg", "set", "guest", "peer", pub["vgwg"], "allowed-ips", "198.51.100.10/32",
        "endpoint", "127.0.0.1:45001")
    run("ip", "link", "set", "guest", "netns", str(pid))
    configure(pid, "vgwg", 2)


SERVER = """
import selectors, socket, sys
poll = selectors.DefaultSelector()
for proto in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    s = socket.socket(type=proto)
    s.bind(("198.51.100.10", 18080))
    if proto == socket.SOCK_STREAM:
        s.listen()
    poll.register(s, selectors.EVENT_READ, proto)
print("ready", flush=True)
while True:
    for key, _ in poll.select():
        sock = key.fileobj
        if key.data == socket.SOCK_STREAM:
            conn, peer = sock.accept()
            with conn:
                conn.settimeout(3)
                conn.sendall(sys.argv[1].encode() + conn.recv(32))
        else:
            body, peer = sock.recvfrom(32)
            sock.sendto(sys.argv[1].encode() + body, peer)
"""


@contextlib.contextmanager
def server(pid, label):
    ns(pid, "ip", "addr", "add", "198.51.100.10/32", "dev", "lo")
    with subprocess.Popen(["nsenter", "-t", str(pid), "-n", "/usr/bin/python3", "-I",
                           "-c", SERVER, label], stdout=subprocess.PIPE) as proc:
        try:
            if proc.stdout.readline() != b"ready\n":
                raise RuntimeError("exit service unavailable")
            yield
        finally:
            proc.kill()


def main(binary):
    if (os.geteuid() != 0 or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net")
            or run("ip", "-o", "link", "show").count(b"\n") != 1
            or run("nft", "list", "tables").strip()):
        raise RuntimeError("requires a fresh empty network namespace")
    run("ip", "link", "set", "lo", "up")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
    for name in ("all", "default"):
        Path(f"/proc/sys/net/ipv4/conf/{name}/rp_filter").write_text("0")
    with peer() as lan, peer() as wg, peer() as a, peer() as b:
        link(lan, "vglan", 1)
        wireguard(wg)
        link(a, "vgouta", 3)
        link(b, "vgoutb", 4)
        for network, table in ((3, "101"), (4, "102")):
            run("ip", "route", "add", "table", table, "198.51.100.10/32",
                "via", f"10.{network}.0.2")
            run("ip", "rule", "add", "pref", table, "fwmark", table, "lookup", table)
        # Explicit control path. Removing route 102 would otherwise leak to A.
        run("ip", "route", "add", "198.51.100.10/32", "via", "10.3.0.2")
        with server(a, "A"), server(b, "B"):
            try:
                subprocess.run([binary, "-test.run=^TestIsolatedPolicyPackets$", "-test.v",
                                "-test.timeout=55s"], check=True, timeout=65,
                               env=dict(os.environ, VG_LAB_LAN=str(lan), VG_LAB_WG=str(wg)))
            except subprocess.CalledProcessError:
                print(run("nft", "-nn", "-s", "-y", "list", "ruleset").decode(), flush=True)
                raise


if __name__ == "__main__":
    main(sys.argv[1])
