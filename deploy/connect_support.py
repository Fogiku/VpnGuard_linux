"""Operator client for vpnguard-session.json. Requires Python 3.11+ and cryptography >=42."""
import argparse
import base64
import datetime
import getpass
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from read_http_report import COMMANDS, PATH, fetch, write_private


def load_session(record, token):
    if not re.fullmatch(r"VG2-[A-Za-z0-9+/]{43}=", token):
        raise ValueError("invalid token")
    secret = base64.b64decode(token[4:], validate=True)

    def derive(label):
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                    info=("vpnguard-combined-v1/" + label).encode()).derive(secret)

    mac = hmac.new(derive("file"), record["payload"].encode(), hashlib.sha256).digest()
    if record["format"] != "vpnguard-combined-v1" or not hmac.compare_digest(
            mac, base64.b64decode(record["mac"], validate=True)):
        raise ValueError("invalid session")
    info = json.loads(record["payload"])
    host = str(ipaddress.IPv4Address(info["https"].split(":")[0]))
    if (info["network"] != "direct" or info["https"] != host + ":38473"
            or info["sealed"] != info["https"] or info["ssh"] != host + ":38474"
            or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]{0,31}", info["login"])
            or info["login"] == "root"
            or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", info["hostKey"])
            or datetime.datetime.fromisoformat(info["expiresAt"]) <= datetime.datetime.now(datetime.timezone.utc)):
        raise ValueError("invalid or expired session")
    return info, host, derive


def https_report(info, host, address, credential):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=info["certificate"])
    with socket.create_connection((address, 38473), timeout=15) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as conn:
            if conn.getpeercert(True) != ssl.PEM_cert_to_DER_cert(info["certificate"]):
                raise ValueError("unexpected certificate")
            conn.sendall((f"GET {PATH} HTTP/1.1\r\nHost: {host}:38473\r\n"
                          f"Authorization: Bearer {credential}\r\nConnection: close\r\n\r\n").encode())
            with http.client.HTTPResponse(conn) as response:
                response.begin()
                if response.status != 200 or response.headers.get_content_type() != "application/json":
                    raise ValueError("report rejected")
                return response.read(2**20 + 1)


def terminal(mode, info, address, seed, upgrade=None):
    # Use only this session's identity. Do not consult an agent or user SSH config.
    with tempfile.TemporaryDirectory(prefix="vpnguard-session-") as d:
        known, key = Path(d, "hosts"), Path(d, "id")
        port = 38473 if upgrade else 38474
        options = []
        env = os.environ.copy()
        if upgrade:
            if not hasattr(socket, "SCM_RIGHTS"):
                raise ValueError("OpenSSH fdpass unavailable")
            request = Path(d, "upgrade")
            write_private(request, json.dumps([address, upgrade]).encode())
            env["VG_UPGRADE_REQUEST"] = str(request.resolve())
            env["VG_UPGRADE_HELPER"] = str(Path(__file__).with_name("ssh_upgrade.py").resolve())
            options = ["-o", "ProxyUseFdpass=yes", "-o", 'ProxyCommand=python3 -I "$VG_UPGRADE_HELPER"']
        write_private(known, f"[{address}]:{port} {info['hostKey']}\n".encode())
        write_private(key, Ed25519PrivateKey.from_private_bytes(seed).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
        return subprocess.call([mode, "-F", "/dev/null", *options, "-o", f"Port={port}", "-o", "StrictHostKeyChecking=yes",
                                "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=" + str(known),
                                "-o", "BatchMode=yes", "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes",
                                "-o", "ConnectTimeout=12", "-i", str(key), info["login"] + "@" + address], env=env)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("file", type=Path)
    p.add_argument("mode", choices=["ssh", "ssh-http", "sftp", "https", "http"])
    p.add_argument("--address", type=ipaddress.IPv4Address)
    p.add_argument("--command", choices=COMMANDS)
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    if bool(args.output) != (args.mode in ("http", "https")) or (args.command and args.mode != "http"):
        p.error("--output is required only for reports, --command only for HTTP")
    info, host, derive = load_session(json.loads(args.file.read_text("utf-8-sig")), getpass.getpass("Session token: "))
    address = str(args.address or host)
    if args.mode == "ssh-http":
        if info.get("sshUpgrade") is not True:
            p.error("Enable SSH over HTTP in the combined session and use the new file")
        from ssh_upgrade import PATH as UPGRADE_PATH
        from read_http_report import sign_request
        key = X25519PrivateKey.from_private_bytes(derive("http"))
        auth, _, _ = sign_request(key, base64.b64decode(info["serverKey"], validate=True), "GET", UPGRADE_PATH)
        return terminal("ssh", info, address, derive("ssh"), auth)
    if args.mode in ("ssh", "sftp"):
        return terminal(args.mode, info, address, derive("ssh"))
    if args.mode == "https":
        data = https_report(info, host, address, derive("https").hex())
    else:
        if args.command and args.command not in info.get("diagnosticCommands", []):
            raise ValueError("unauthorized command")
        key = X25519PrivateKey.from_private_bytes(derive("http"))
        data = fetch(key, base64.b64decode(info["serverKey"], validate=True),
                     f"http://{address}:38473{PATH}", args.command)
    if len(data) > 2**20 or not isinstance(json.loads(data), dict):
        raise ValueError("unexpected report")
    write_private(args.output, data)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        sys.exit(f"Check session, token, permissions and network ({type(exc).__name__})")
