"""Fresh Ubuntu CI VM only. Serve the release candidate from a local fixture."""
import hashlib
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
import threading
import time
from urllib.request import build_opener, HTTPSHandler, ProxyHandler, Request

import build_release
import install_ubuntu
import setup_web


def replay(binary):
    if os.environ.get("VPNGUARD_DISPOSABLE_WEB_INSTALL") != "1" or os.geteuid() != 0:
        raise RuntimeError("Requires a disposable Ubuntu VM")
    repo = Path(__file__).resolve().parents[1]
    info = setup_web.system_info()
    info.update(address="127.0.0.1", disabled=sorted(setup_web.LOCAL))
    version = install_ubuntu.source_version()
    source = "a" * 40
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        feed = root / "feed"
        (feed / "releases").mkdir(parents=True)
        checksums = build_release.installer_checksums(repo)
        for file in checksums:
            path = feed / source / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(repo / file)
        (feed / ("bin-v" + version)).mkdir()
        (feed / ("bin-v" + version) / ("vpnguard-linux-" + info["arch"])).symlink_to(binary)
        manifest = {"version": version, "source": source, "installer": checksums,
                    "sha256": {info["arch"]: hashlib.sha256(binary.read_bytes()).hexdigest()}}
        (feed / "releases/manifest.json").write_text(json.dumps(manifest))
        setup_web.BASE = feed.as_uri() + "/"
        with setup_web.Wizard(root, info, 0, {}) as s:
            # The listener is loopback-only. Do not write login codes to CI logs.
            thread = threading.Thread(target=s.serve, kwargs={"announce": False})
            thread.start()
            peer = ssl.create_default_context(cafile=str(root / "cert"))
            client = build_opener(ProxyHandler({}), HTTPSHandler(context=peer))

            def post(path, body):
                request = Request(s.origin + path, data=json.dumps(body).encode(),
                                  headers={"Origin": s.origin, "X-Setup-Code": s.code, "Content-Type": "application/json"})
                with client.open(request, timeout=10) as response:
                    return json.load(response)

            try:
                assert post("/state", {})["phase"] == "ready"
                assert not Path("/usr/local/bin/vpnguard").exists()
                post("/install", dict(modules=["dns", "flows", "wg", "wg-client"], pin=True, wan="",
                                      endpoint="gateway.example.org", port=51821, https=True))
                deadline = time.monotonic() + 900
                while time.monotonic() < deadline:
                    result = post("/state", {})
                    if result["phase"] != "running":
                        break
                    time.sleep(2)
                assert result["phase"] == "done", result
                assert result["panel"] == "https://127.0.0.1:8767/#setup"
                config = json.loads(Path("/var/lib/vpnguard/config.json").read_text())
                for key in ["modules.wg", "modules.wg-client", "flows.enabled", "dns.enabled", "net.pinFlows"]:
                    assert config[key] == "true", key
                assert config["wg.port"] == "51821" and config["wg.endpoint"] == "gateway.example.org"
                assert config["flows.dpiEnabled"] == "false" and config["meduza.enabled"] == "false"
                assert config["web.token"] not in json.dumps(result)
                print("Verified HTTPS setup, WireGuard server and client, settings and panel access")
            finally:
                s.expires = 0
                thread.join(4)


if __name__ == "__main__":
    replay(Path(sys.argv[1]).resolve())
