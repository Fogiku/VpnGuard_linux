"""VpnGuard encrypted report or explicitly permitted diagnostic test. Python 3.11+ and cryptography >= 42."""
import argparse
import base64
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import secrets
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, HTTPRedirectHandler, Request

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PATH = "/v1/diagnostics/report"
COMMANDS = ("commands", "status", "network", "resources", "events", "egress", "flows", "core", "checks",
            "issues", "services", "telemetry", "dns-check", "egress-check", "core-debug", "refresh")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def write_private(path, data):
    with open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
        f.write(data)


def generate(path):
    key = X25519PrivateKey.generate()
    write_private(path, key.private_bytes_raw())
    print(base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii"))


def fetch(key, server, url, command=None):
    method, path = "GET", PATH
    if command is not None:
        if command not in COMMANDS or not url.endswith(PATH):
            raise ValueError("invalid command")
        method, path = "POST", "/v1/diagnostics/commands/" + command
        url = url[:-len(PATH)] + path
    authorization, aad, encryption = sign_request(key, server, method, path)
    request = Request(url, method=method, headers={"Authorization": authorization,
                                    "Cache-Control": "no-store"})
    with build_opener(NoRedirect()).open(request, timeout=15) as response:
        if response.status != 200 or response.headers.get_content_type() != "application/octet-stream":
            raise ValueError("unexpected HTTP response")
        raw = response.read(2**20 + 29)
    if not 28 <= len(raw) <= 2**20 + 28:
        raise ValueError("unexpected size")
    return AESGCM(encryption).decrypt(raw[:12], raw[12:], aad)


def sign_request(key, server, method, path):
    shared = key.exchange(X25519PublicKey.from_public_bytes(server))
    info = b"vpnguard-http-v1\x00" + server + key.public_key().public_bytes_raw()
    material = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=info).derive(shared)
    stamp, nonce = str(int(time.time())), secrets.token_hex(16)
    aad = f"{method}\n{path}\n{stamp}\n{nonce}".encode("ascii")
    sig = hmac.new(material[:32], aad, hashlib.sha256).hexdigest()
    return f"VG1 {stamp}.{nonce}.{sig}", aad, material[32:]


def read(args):
    record = json.loads(args.connection.read_text(encoding="utf-8-sig"))
    ip = ipaddress.IPv4Address(args.address)
    url = f"http://{ip}:38473{PATH}"
    sealed = record["sealed"]
    # Addressless sessions require a separately supplied public destination.
    # A URL in an existing file must still match exactly.
    if "url" in sealed:
        if sealed["url"] != url or "path" in sealed or "port" in sealed:
            raise ValueError("wrong address")
    elif sealed["path"] != PATH or sealed["port"] != 38473:
        raise ValueError("wrong endpoint")
    if (not ip.is_global or ip.is_multicast or record["format"] != "vpnguard-support-v1"
            or record["network"] != "direct" or sealed["protocol"] != "VG1"):
        raise ValueError("wrong address or file")
    expiry = datetime.datetime.fromisoformat(record["expiresAt"])
    if expiry <= datetime.datetime.now(datetime.timezone.utc):
        raise ValueError("session expired")
    key = X25519PrivateKey.from_private_bytes(args.private.read_bytes())
    server = base64.b64decode(record["sealed"]["serverKey"], validate=True)
    command = getattr(args, "command", None)
    if command is not None:
        if command not in COMMANDS or command not in record.get("commands", []):
            raise ValueError("command not permitted in this session")
        data = fetch(key, server, url, command)
    else:
        data = fetch(key, server, url)
    reply = json.loads(data)
    if not isinstance(reply, dict) or command is not None and reply.get("command") != command:
        raise ValueError("bad report")
    write_private(args.output, data)
    print("Verified report saved")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    gen = sub.add_parser("keygen")
    gen.add_argument("private", type=Path)
    request = sub.add_parser("read")
    request.add_argument("private", type=Path)
    request.add_argument("connection", type=Path)
    request.add_argument("address")
    request.add_argument("output", type=Path)
    request.add_argument("--command", choices=COMMANDS, help="Omit for the full read-only report")
    args = parser.parse_args()
    try:
        if args.action == "keygen":
            generate(args.private)
        else:
            read(args)
    except HTTPError as exc:
        sys.exit(f"HTTP {exc.code}. Check the session, key and system clocks.")
    except InvalidTag:
        sys.exit("Report authentication failed")
    except (URLError, ValueError, OSError, TypeError, KeyError) as exc:
        sys.exit(f"Check file, address, expiry and connectivity ({type(exc).__name__})")


if __name__ == "__main__":
    main()
