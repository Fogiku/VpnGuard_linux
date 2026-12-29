"""Provision a NEW private directory. Never starts a listener or edits a service."""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import tempfile


def endpoint(value, private=False):
    host, _, port = value.rpartition(":")
    ip = ipaddress.ip_address(host.strip("[]"))
    networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
    if (not port.isdecimal() or not 1 <= int(port) <= 65535 or "%" in host
            or ip.is_unspecified or ip.is_multicast or ip.is_link_local
            or getattr(ip, "ipv4_mapped", None) or (private and not ip.is_loopback
            and not any(ip in ipaddress.ip_network(n) for n in networks))):
        raise ValueError("Invalid address or port")
    return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"


def addresses(args):
    if args.https or args.ssh:
        if args.tailscale or args.bind or args.https_port is not None or args.ssh_port is not None:
            raise ValueError("Do not mix explicit endpoints with bind or port options")
        if bool(args.ssh) != bool(args.operator):
            raise ValueError("Provide both --ssh and --operator or neither")
        return (endpoint(args.https or "127.0.0.1:38473"),
                endpoint(args.ssh, private=True) if args.ssh else None)
    if args.ssh_port is not None and not args.operator:
        raise ValueError("--ssh-port requires --operator")
    https = args.https_port if args.https_port is not None else 38473
    ssh = args.ssh_port if args.ssh_port is not None else 38474
    if not 1 <= https <= 65535 or not 1 <= ssh <= 65535 or (args.operator and https == ssh):
        raise ValueError("Use separate TCP ports in 1..65535")
    if args.tailscale:
        return f"tailscale:{https}", f"tailscale:{ssh}" if args.operator else None
    host = args.bind or "127.0.0.1"
    return endpoint(f"{host}:{https}"), endpoint(f"{host}:{ssh}", private=True) if args.operator else None


def tail_ip():
    result = subprocess.run(["ip", "-j", "-4", "addr", "show", "dev", "tailscale0"],
                            check=True, stdout=subprocess.PIPE, timeout=5)
    ips = [ipaddress.ip_address(a["local"]) for dev in json.loads(result.stdout)
           if "UP" in dev.get("flags", []) for a in dev.get("addr_info", [])
           if a.get("family") == "inet"]
    ips = [ip for ip in ips if ip in ipaddress.ip_network("100.64.0.0/10")]
    if len(ips) != 1:
        raise ValueError("Connect tailscale0 first")
    return str(ips[0])


def tls_files(args):
    with tempfile.TemporaryDirectory() as work:
        cert, key = args.cert, args.key
        if args.tailscale and not cert and not key:
            ip = tail_ip()
            cert, key = Path(work)/"server.crt", Path(work)/"server.key"
            subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec",
                            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "90",
                            "-subj", "/CN=VpnGuard", "-addext", "subjectAltName=IP:" + ip,
                            "-keyout", key, "-out", cert], check=True, timeout=15)
        if not cert or not key:
            raise ValueError("Supply both --cert and --key, or use --tailscale")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key, password=lambda: b"")
        return {"server.key": key.read_bytes(), "server.crt": cert.read_bytes()}


def provision(args):
    files = {}
    if args.role == "client":
        token = secrets.token_hex(32).encode("ascii")
        files["token"] = token
        files["token.sha256"] = hashlib.sha256(token).hexdigest().encode("ascii")
    else:
        addr, ssh = addresses(args)
        digest = args.digest.read_bytes().strip()
        if not re.fullmatch(b"[a-f0-9]{64}", digest):
            raise ValueError("Expected SHA-256 digest")
        files.update(tls_files(args))
        files.update({"token.sha256": digest, "https.addr": addr.encode()})
        if ssh:
            operator = args.operator.read_bytes().strip()
            if ssh == addr or not operator.startswith(b"ssh-ed25519 ") or b"\n" in operator:
                raise ValueError("Use a separate address and one Ed25519 public key")
            files["operator.pub"] = operator
            files["ssh.addr"] = ssh.encode()
    if any(not data or len(data) > 65536 for data in files.values()):
        raise ValueError("Unexpected input size")
    root = args.directory.absolute()
    root.mkdir(mode=0o700)
    for name, data in files.items():
        (root / name).touch(mode=0o600, exist_ok=False)
        (root / name).write_bytes(data)
    if args.role == "server":
        if "ssh.addr" in files:
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "vpnguard",
                            "-f", str(root / "ssh_host_key")], check=True)
        # Write the local permit only after all files have been created.
        (root / "allow").touch(mode=0o600)
    print("Prepared", root)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    roles = parser.add_subparsers(dest="role", required=True)
    client = roles.add_parser("client")
    client.add_argument("directory", type=Path)
    server = roles.add_parser("server")
    server.add_argument("directory", type=Path)
    server.add_argument("--cert", type=Path)
    server.add_argument("--key", type=Path)
    server.add_argument("--digest", required=True, type=Path)
    mode = server.add_mutually_exclusive_group()
    mode.add_argument("--tailscale", action="store_true", help="Bind only to tailscale0")
    mode.add_argument("--bind", help="Management IP (default 127.0.0.1)")
    server.add_argument("--https-port", type=int, help="HTTPS port (default 38473)")
    server.add_argument("--ssh-port", type=int, help="SSH port with --operator (default 38474)")
    server.add_argument("--https")
    server.add_argument("--ssh")
    server.add_argument("--operator", type=Path)
    try:
        provision(parser.parse_args())
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.error(str(error))
