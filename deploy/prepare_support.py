"""Provision a NEW private directory. Never starts a listener or edits a service."""

import argparse
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess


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


def provision(args):
    files = {}
    if args.role == "client":
        token = secrets.token_hex(32).encode("ascii")
        files["token"] = token
        files["token.sha256"] = hashlib.sha256(token).hexdigest().encode("ascii")
    else:
        if bool(args.ssh) != bool(args.operator):
            raise ValueError("Provide both --ssh and --operator or neither")
        addr = endpoint(args.https)
        digest = args.digest.read_bytes().strip()
        if not re.fullmatch(b"[a-f0-9]{64}", digest):
            raise ValueError("Expected SHA-256 digest")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert, args.key, password=lambda: b"")
        files.update({"server.key": args.key.read_bytes(), "server.crt": args.cert.read_bytes(),
                      "token.sha256": digest, "https.addr": addr.encode()})
        if args.ssh:
            ssh = endpoint(args.ssh, private=True)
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
        (root / name).write_bytes(data)
    if args.role == "server":
        if args.ssh:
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
    server.add_argument("--cert", required=True, type=Path)
    server.add_argument("--key", required=True, type=Path)
    server.add_argument("--digest", required=True, type=Path)
    server.add_argument("--https", default="127.0.0.1:9443")
    server.add_argument("--ssh")
    server.add_argument("--operator", type=Path)
    try:
        provision(parser.parse_args())
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
