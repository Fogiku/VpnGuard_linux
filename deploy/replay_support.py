"""Test the simulator with a temporary operator, OpenSSH and verified TLS on loopback."""

import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, HTTPSHandler, ProxyHandler, Request


def run(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, timeout=15).stdout


def address():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{sock.getsockname()[1]}"


def verify(binary, root):
    web, https, ssh = address(), address(), address()
    prepare = Path(__file__).with_name("prepare_support.py")
    run("openssl", "req", "-x509", "-nodes", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", root/"key", "-out", root/"cert")
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", root/"user")
    run(sys.executable, prepare, "client", root/"client")
    opts = [sys.executable, prepare, "server", root/"support", "--cert", root/"cert",
            "--key", root/"key", "--digest", root/"client/token.sha256", "--https", https,
            "--ssh", ssh, "--operator", root/"user.pub"]
    run(*opts)
    support = root/"support"
    assert not (support/"token").exists()
    assert not any(p.stat().st_mode & 0o077 for p in support.iterdir())
    token = secrets.token_hex(24)
    data = root/"data"
    data.mkdir()
    (data/"config.json").write_text(json.dumps({"web.token": token}))
    env = dict(os.environ, VPNGUARD_SUPPORT_DIR=str(support), VPNGUARD_INSECURE_LOOPBACK_NO_AUTH="1",
               VPNGUARD_LOCAL_AUTH="", VPNGUARD_OBSERVATION_DIR="", VPNGUARD_DIAGNOSTIC_DB="")
    context = ssl.create_default_context(cafile=str(root/"cert"))
    client = build_opener(ProxyHandler({}), HTTPSHandler(context=context))

    def control(action, authorized=True):
        headers = {"Content-Type": "application/json", "X-VG": "1"}
        if authorized:
            headers["X-VG-Token"] = token
        req = Request(f"http://{web}/api/do", json.dumps({"module": "remote", "action": action}).encode(), headers)
        with client.open(req, timeout=4) as response:
            assert json.load(response)["ok"]

    proc = subprocess.Popen([binary, "--sim", "--data", data, "--listen", web], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(80):
            assert proc.poll() is None
            try:
                control("support", False)
            except HTTPError as error:
                assert error.code == 401
                break
            except URLError:
                time.sleep(.15)
            else:
                raise AssertionError("Anonymous operator enabled support")
        else:
            raise TimeoutError("simulator unavailable")
        control("support")
        bearer = (root/"client/token").read_text()
        req = Request(f"https://{https}/v1/diagnostics/report", headers={"Authorization": "Bearer " + bearer})
        with client.open(req, timeout=5) as response:
            body = response.read().decode()
            assert bearer not in body and token not in body
            assert json.loads(body)["agent"]["simulation"]
        time.sleep(1.05)
        ssh_port = ssh.split(":")[1]
        known = root/"known_hosts"
        known.write_text(f"[127.0.0.1]:{ssh_port} " + (support/"ssh_host_key.pub").read_text())
        result = run("ssh", "-F", "/dev/null", "-T", "-p", ssh_port, "-o", "BatchMode=yes",
                     "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                     "-o", f"UserKnownHostsFile={known}", "-i", root/"user", "diagnostics@127.0.0.1", "report")
        assert json.loads(result)["agent"]["simulation"]
        control("disable")
        for addr in [https, ssh]:
            with socket.socket() as sock:
                sock.settimeout(1)
                assert sock.connect_ex(("127.0.0.1", int(addr.split(":")[1]))) != 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    print("PASS authenticated panel, HTTPS, OpenSSH report and shutdown on both ports")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        verify(Path(sys.argv[1]).resolve(), Path(work))
