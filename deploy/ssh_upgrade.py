"""OpenSSH fdpass helper for VpnGuard's authenticated HTTP/1.1 login."""
import array
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import socket
import sys
from urllib.parse import urlsplit
from urllib.request import getproxies, proxy_bypass

PATH = "/v1/terminal/ssh"
PROTOCOL = "SSH/2.0"


def upgrade(conn, host, signature, absolute):
    target = ("http://" + host if absolute else "") + PATH
    request = (f"GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\n"
               f"Upgrade: {PROTOCOL}\r\nAuthorization: {signature}\r\nCache-Control: no-store\r\n\r\n")
    conn.sendall(request.encode("ascii"))
    # Leave the first SSH packet in the kernel buffer, including when sshd
    # sends its banner in the same TCP segment as the switching response.
    data = bytearray()
    while not data.endswith(b"\r\n\r\n"):
        part = conn.recv(1)
        if not part or len(data) >= 8192:
            raise ValueError("incomplete response")
        data.extend(part)
    stream = io.BytesIO(data)
    status = stream.readline().split()
    if status[:2] != [b"HTTP/1.1", b"101"]:
        code = int(status[1]) if len(status) > 1 and status[1].isdigit() and len(status[1]) == 3 else 0
        raise ValueError(f"HTTP {code}, expected 101 Switching Protocols")
    headers = http.client.parse_headers(stream)
    if (headers.get_all("Upgrade") != [PROTOCOL] or
            [v.lower() for v in headers.get_all("Connection", [])] != ["upgrade"] or
            "Content-Length" in headers or "Transfer-Encoding" in headers):
        raise ValueError("unexpected protocol")


def main():
    request = Path(os.environ["VG_UPGRADE_REQUEST"])
    address, signature = json.loads(request.read_bytes())
    request.unlink()
    address = str(ipaddress.IPv4Address(address))
    host = address + ":38473"
    proxy = getproxies().get("http")
    use_proxy = bool(proxy and not proxy_bypass(host))
    destination = address, 38473
    if use_proxy:
        url = urlsplit(proxy)
        if url.scheme != "http" or not url.hostname or url.username is not None:
            raise ValueError("unsupported HTTP proxy configuration")
        destination = url.hostname, url.port or 80
    with socket.create_connection(destination, timeout=10) as conn:
        upgrade(conn, host, signature, use_proxy)
        conn.settimeout(None)
        with socket.socket(fileno=sys.stdout.fileno()) as output:
            output.sendmsg([b" "], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [conn.fileno()]))])


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        sys.exit(f"SSH over HTTP unavailable: {exc}")
    except OSError as exc:
        sys.exit(f"SSH over HTTP unavailable: {type(exc).__name__}")
