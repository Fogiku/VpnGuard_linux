"""Privileged CI only. Simulate a tailnet peer over veth in disposable namespaces."""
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
from urllib.request import build_opener, HTTPSHandler, ProxyHandler, Request

from replay_support import address, run

SERVER = "100.85.0.1"


def peer_check(root):
    support = root/"support"
    ctx = ssl.create_default_context(cafile=str(support/"server.crt"))
    client = build_opener(ProxyHandler({}), HTTPSHandler(context=ctx))
    token = (root/"operator/token").read_text()
    req = Request(f"https://{SERVER}:38473/v1/diagnostics/report",
                  headers={"Authorization": "Bearer " + token})
    with client.open(req, timeout=6) as response:
        assert json.load(response)["agent"]["simulation"]
    time.sleep(1.1)
    known = root/"known_hosts"
    known.write_text(f"[{SERVER}]:38474 " + (support/"ssh_host_key.pub").read_text())
    body = run("ssh", "-F", "/dev/null", "-T", "-p", "38474", "-o", "BatchMode=yes",
               "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
               "-o", f"UserKnownHostsFile={known}", "-i", root/"key", f"diagnostics@{SERVER}", "report")
    assert json.loads(body)["agent"]["simulation"]


def verify(binary, root, peer):
    assert peer.stdout.readline().strip() == b"ready"
    enter = ["nsenter", "-t", str(peer.pid), "-n"]
    run("ip", "link", "set", "lo", "up")
    run("ip", "link", "add", "tailscale0", "type", "veth", "peer", "name", "peer0")
    run("ip", "link", "set", "peer0", "netns", str(peer.pid))
    run("ip", "addr", "add", SERVER + "/30", "dev", "tailscale0")
    run("ip", "link", "set", "tailscale0", "up")
    run(*enter, "ip", "addr", "add", "100.85.0.2/30", "dev", "peer0")
    run(*enter, "ip", "link", "set", "peer0", "up")
    prepare = Path(__file__).with_name("prepare_support.py")
    run(sys.executable, prepare, "client", root/"operator")
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", root/"key")
    run(sys.executable, prepare, "server", root/"support", "--tailscale",
        "--digest", root/"operator/token.sha256", "--operator", root/"key.pub")
    web = address()
    data = root/"data"
    data.mkdir()
    token = secrets.token_hex(24)
    (data/"config.json").write_text(json.dumps({"web.token": token}))
    env = dict(os.environ, VPNGUARD_SUPPORT_DIR=str(root/"support"), VPNGUARD_LOCAL_AUTH="")
    client = build_opener(ProxyHandler({}))

    def call(path, **body):
        req = Request(f"http://{web}/api/{path}", json.dumps(body).encode(),
                      {"Content-Type": "application/json", "X-VG": "1", "X-VG-Token": token})
        with client.open(req, timeout=6) as response:
            result = json.load(response)
            assert result["ok"], result.get("error")

    def closed():
        listeners = run("ss", "-Hln4t").decode()
        for port in ("38473", "38474"):
            assert ":" + port not in listeners, listeners

    proc = subprocess.Popen([binary, "--sim", "--data", data, "--listen", web], env=env)
    try:
        for _ in range(80):
            assert proc.poll() is None
            try:
                with socket.create_connection(("127.0.0.1", int(web.split(":")[1])), timeout=1):
                    break
            except OSError:
                time.sleep(.15)
        else:
            raise TimeoutError("simulator unavailable")
        for attempt in range(2):
            call("modules/lifecycle", id="tailscale", enabled=True)
            closed()
            call("do", module="remote", action="support")
            if not attempt:
                run(*enter, sys.executable, __file__, "--peer", root)
                call("modules/lifecycle", id="tailscale", enabled=False)
            else:
                run("ip", "link", "set", "tailscale0", "down")
                time.sleep(2)
            closed()
    finally:
        proc.terminate()
        proc.wait(timeout=15)
    print("PASS tailnet device, verified HTTPS/SSH, module shutdown and link loss")


if __name__ == "__main__":
    if sys.argv[1] == "--peer":
        peer_check(Path(sys.argv[2]))
    else:
        assert os.environ.get("VPNGUARD_NETNS_TEST") == "1"
        assert {name for _, name in socket.if_nameindex()} == {"lo"}
        with tempfile.TemporaryDirectory() as work:
            peer = subprocess.Popen(["unshare", "--net", "sh", "-c", "echo ready; exec sleep 120"],
                                    stdout=subprocess.PIPE)
            try:
                verify(Path(sys.argv[1]).resolve(), Path(work), peer)
            finally:
                peer.terminate()
                peer.wait(timeout=5)
