"Verify the administrative boundary and export on a loopback simulator."

import argparse
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, ProxyHandler, Request

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("binary", type=Path)
args = parser.parse_args()
binary = str(args.binary.resolve())
version = subprocess.check_output([binary, "--version"], text=True).strip()
tmp = tempfile.TemporaryDirectory(prefix="vpnguard-boundary-")
root = Path(tmp.name)
token = "synthetic-panel-test-token"
(root / "config.json").write_text(json.dumps({"web.token": token}))
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    _, port = sock.getsockname()
base = f"http://127.0.0.1:{port}"
env = {**os.environ, "VPNGUARD_INSECURE_LOOPBACK_NO_AUTH": ""}
opener = build_opener(ProxyHandler({}))

def request(path, data=None, authorized=False):
    headers = {"Content-Type": "application/json", "X-VG": "1"}
    if authorized:
        headers["X-VG-Token"] = token
    try:
        with opener.open(Request(base + path, json.dumps(data).encode() if data is not None else None, headers), timeout=3) as r:
            return r.status, json.load(r)
    except HTTPError as e:
        return e.code, {}

with (root / "sim.log").open("w") as log:
    proc = subprocess.Popen([binary, "--sim", "--listen", f"127.0.0.1:{port}", "--data", str(root)], stdout=log, stderr=subprocess.STDOUT, env=env)
    try:
        for _ in range(60):
            assert proc.poll() is None, (proc.returncode, log.name)
            try:
                code, payload = request("/api/state", authorized=True)
                if code == 200 and payload["result"]["routingReady"]:
                    break
            except URLError:
                pass
            time.sleep(.2)
        else:
            raise TimeoutError(log.name)
        assert payload["result"]["version"] == version
        client = payload["result"]["routes"]["clients"][0]["ip"]
        for path, data in [
            ("/api/state", None),
            ("/api/do", {"module": "wg", "action": "showconf"}),
            ("/api/set", {"module": "wg", "key": "wg.keepalive", "value": "26"}),
        ]:
            assert request(path, data)[0] == 401, path
            code, result = request(path, data, authorized=True)
            assert code == 200 and result.get("ok"), path
        code, result = request("/api/wg-client-config", {"row": client}, authorized=True)
        assert code == 200 and result.get("ok")
        assert "::/0" in json.dumps(result) and "fd76:706e:6775::" in json.dumps(result)
        # A second simulator has its own data lease but the same listener.
        # Startup failure must drain its workers and report the bind error.
        other = subprocess.run(
            [binary, "--sim", "--listen", f"127.0.0.1:{port}", "--data", str(root / "other")],
            env=env, capture_output=True, timeout=15,
        )
        assert other.returncode == 1 and b"bind" in other.stderr, (other.returncode, other.stderr)
        assert request("/api/state", authorized=True)[0] == 200
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=35) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
print("Local state, do and set reject anonymous requests and accept the token; the exported client profile captures IPv6")
