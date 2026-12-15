import hashlib
from http.client import HTTPSConnection
from contextlib import closing
import io
import json
from pathlib import Path
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch

from build_release import installer_checksums
import install_ubuntu
import setup_web as web

INFO = dict(ubuntu="24.04", arch="amd64", addresses={"192.168.6.1": "lan0", "203.0.113.1": "wan0"},
            wan="wan0", address="127.0.0.1", disabled=["zapret2", "telemost", "tun2socks"])
PLAN = dict(modules=["wg", "wg-client", "ndpi", "flows", "ml"], pin=True, wan="wan0",
            endpoint="vpn.example.org", port=51821, https=False)


class SetupTests(unittest.TestCase):
    def test_select_and_apply(self):
        self.assertEqual(web.management_ip(INFO, None), "192.168.6.1")
        self.assertEqual(web.management_ip(dict(INFO, addresses={"203.0.113.1": "wan0"}), None), "127.0.0.1")
        with self.assertRaises(ValueError):
            web.management_ip(INFO, "0.0.0.0")
        settings, packages = web.plan(PLAN, INFO)
        self.assertEqual(packages, {"ndpi": ["dpi"], "wireguard": ["wg", "wg-client"]})
        self.assertEqual(settings["wg.port"], "51821")
        self.assertEqual(settings["dns.enabled"], "false")
        self.assertEqual(settings["flows.behaviorEnabled"], "true")
        settings, packages = web.plan(dict(PLAN, modules=[]), INFO)
        self.assertEqual(packages, {})
        self.assertEqual(settings["flows.enabled"], "false")
        self.assertEqual(settings["strategies.enabled"], "false")
        with self.assertRaises(ValueError):
            web.plan(dict(PLAN, modules=["strategies"]), INFO)
        settings, packages = web.plan(dict(PLAN, modules=["strategies", "zapret2"]), dict(INFO, disabled=[]))
        self.assertEqual(settings["strategies.enabled"], "true")
        self.assertEqual(packages, {"zapret2": ["zapret"]})
        self.assertNotIn("wg.endpoint", settings)
        for change in (dict(wan="other"), dict(modules=["ndpi"]), dict(modules=["ml"]),
                       dict(modules=["zapret2"]), dict(port=True), dict(modules=["invalid"]),
                       dict(port=65536), dict(https="true"), dict(endpoint="not/a/host"), dict(url="bad")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                web.plan(dict(PLAN, **change), INFO)

    def test_download_plan_pins_sources_and_checks_digest(self):
        repo = Path(__file__).resolve().parents[1]
        manifest = {"version": install_ubuntu.source_version(), "source": "a"*40,
                    "installer": installer_checksums(repo), "sha256": {"amd64": hashlib.sha256(b"stub").hexdigest()}}
        requested = []

        def response(url, timeout):
            requested.append(url)
            if url == web.BASE + "releases/manifest.json":
                return io.BytesIO(json.dumps(manifest).encode())
            if url == web.BASE + "bin-v" + manifest["version"] + "/vpnguard-linux-amd64":
                return io.BytesIO(b"stub")
            prefix = web.BASE + manifest["source"] + "/"
            self.assertTrue(url.startswith(prefix))
            return io.BytesIO((repo / url[len(prefix):]).read_bytes())

        with patch.object(web, "urlopen", side_effect=response):
            with tempfile.TemporaryDirectory() as root:
                installer = web.stage(Path(root), "amd64", {}, lambda m: None)
                self.assertEqual(installer.source_version(), manifest["version"])
                self.assertTrue(all((Path(root) / "deploy" / unit).exists() for unit in installer.SYSTEMD))
                self.assertFalse(any("olcrtc.sh" in u for u in requested))
            with tempfile.TemporaryDirectory() as root:
                web.stage(Path(root), "amd64", web.EXTRA, lambda m: None)
                self.assertTrue((Path(root) / "deploy/vpnguard-whitelist-bypass.service").exists())
            for key, name in (("sha256", "amd64"), ("installer", "deploy/install_ubuntu.py")):
                with tempfile.TemporaryDirectory() as root, patch.dict(manifest[key], {name: "0"*64}):
                    with self.assertRaisesRegex(ValueError, "SHA-256"):
                        web.stage(Path(root), "amd64", {}, lambda m: None)

    def test_startup_wait_preserves_pending_changes(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(install_ubuntu.time, "sleep") as pause:
            folder = Path(directory)
            path = folder / "routes-pending.json"
            path.touch()
            with self.assertRaises(RuntimeError):
                install_ubuntu.wait_pending(folder, attempts=2)
            self.assertTrue(path.exists())
            pause.side_effect = lambda _: path.unlink()
            install_ubuntu.wait_pending(folder, attempts=2)

    def test_https_preview_then_one_install(self):
        with tempfile.TemporaryDirectory() as directory, web.Wizard(Path(directory), INFO, 0, {}) as s, \
                patch.object(web, "install", return_value={"phase": "done"}) as start:
            thread = threading.Thread(target=s.serve, kwargs={"announce": False})
            thread.start()
            context = ssl.create_default_context(cafile=str(Path(directory) / "cert"))

            def call(path, data=None, code=s.code, origin=s.origin):
                with closing(HTTPSConnection(*s.server_address, context=context, timeout=5)) as conn:
                    conn.request("GET" if data is None else "POST", path,
                                 None if data is None else json.dumps(data),
                                 {"Origin": origin, "X-Setup-Code": code, "Content-Type": "application/json"})
                    r = conn.getresponse()
                    return r.status, r.read()

            try:
                status, page = call("/")
                self.assertEqual(status, 200)
                self.assertNotIn(s.code.encode(), page)
                self.assertEqual(call("/state", {}, code="wrong")[0], 403)
                self.assertEqual(call("/install", PLAN, origin="https://invalid.test")[0], 403)
                self.assertEqual(call("/install", dict(PLAN, wan="lo"))[0], 400)
                self.assertEqual(call("/state", {})[0], 200)
                start.assert_not_called()
                self.assertEqual(call("/install", PLAN)[0], 202)
                s.worker.join(5)
                self.assertEqual(call("/install", PLAN)[0], 409)
                self.assertEqual(json.loads(call("/state", {})[1])["phase"], "done")
                start.assert_called_once()
            finally:
                s.expires = 0
                thread.join(3)
