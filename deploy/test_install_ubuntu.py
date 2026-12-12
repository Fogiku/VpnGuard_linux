import hashlib
import io
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import install_ubuntu as installer


class UbuntuInstallerTests(unittest.TestCase):
    def test_only_supported_ubuntu_uses_the_installer(self):
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory) / "os-release"
            release.write_text('ID=ubuntu\nVERSION_ID="26.04"\n')
            self.assertEqual(installer.ubuntu_version(release), "26.04")
            release.write_text('ID=debian\nVERSION_ID="26.04"\n')
            with self.assertRaisesRegex(ValueError, "Ubuntu Server"):
                installer.ubuntu_version(release)

    def test_verified_copy_rejects_mismatch_and_size(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            data = b"fixture"
            digest = hashlib.sha256(data).hexdigest()
            self.assertEqual(installer.verified_copy(io.BytesIO(data), target / "good", digest, 8), digest)
            self.assertEqual((target / "good").read_bytes(), data)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                installer.verified_copy(io.BytesIO(data), target / "bad", "0" * 64, 8)
            with self.assertRaisesRegex(ValueError, "Размер"):
                installer.verified_copy(io.BytesIO(data), target / "large", digest, 4)

    def test_zapret_archive_installs_only_expected_plain_files(self):
        def bundle(path, invalid=None):
            machine = {"x86_64": 62, "aarch64": 183}[platform.machine()]
            elf = b"\x7fELF\x02\x01" + bytes(12) + machine.to_bytes(2, "little")
            with tarfile.open(path, "w") as archive:
                if invalid:
                    archive.addfile(invalid)
                    return
                for name, data in [("nfq2/nfqws2", elf), ("lua/zapret-lib.lua", b"-- library"),
                                   ("lua/zapret-antidpi.lua", b"-- profiles")]:
                    item = tarfile.TarInfo(name)
                    item.size = len(data)
                    archive.addfile(item, io.BytesIO(data))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, destination = root / "zapret.tar", root / "installed"
            link = tarfile.TarInfo("lua/link")
            link.type, link.linkname = tarfile.SYMTYPE, "/etc"
            for invalid in [tarfile.TarInfo("lua/../../bad"), link]:
                bundle(source, invalid)
                with self.assertRaises(ValueError):
                    installer.install_zapret(source, destination)
                self.assertFalse(destination.exists())
                self.assertFalse((root / "bad").exists())
            bundle(source)
            installer.install_zapret(source, destination)
            self.assertEqual((destination / "nfq2/nfqws2").stat().st_mode & 0o777, 0o755)
            installer.install_zapret(None, destination)

    def test_lan_gateway_is_ready_without_wireguard(self):
        self.assertNotIn("wireguard-tools", installer.CORE)
        self.assertIn("wireguard", installer.MODULES)
        state = b'{"result":{"version":"1.9.146","panelFeatures":{"wg":{"enabled":false}},"routingReady":true,"modules":[]}}'
        no_auth = HTTPError("http://127.0.0.1:8765", 401, "unauthorized", None, None)
        with patch.object(installer, "command", return_value=subprocess.CompletedProcess(["nft"], 0)) as command, \
             patch.object(installer.OPEN, "open", side_effect=[io.BytesIO(state), no_auth]):
            installer.check_panel("test-password", "1.9.146", wait=2)
            self.assertEqual(command.call_args.args[0], "nft")

    def test_ready_panel_requires_the_local_password(self):
        good = b'{"result":{"version":"1.9.137","routingReady":true,"modules":[{"id":"wg","status":{"up":true}}]}}'
        no_auth = HTTPError("http://127.0.0.1:8765", 401, "unauthorized", None, None)
        applied = subprocess.CompletedProcess(args=["nft"], returncode=0)
        with patch.object(installer, "command", return_value=applied), \
             patch.object(installer.OPEN, "open", side_effect=[io.BytesIO(good), no_auth]) as opened:
            installer.check_panel("test-password", "1.9.137", wait=2)
            authorized, anonymous = [entry.args[0] for entry in opened.call_args_list]
            self.assertEqual(authorized.get_header("X-vg-token"), "test-password")
            self.assertIsNone(anonymous.get_header("X-vg-token"))
        with patch.object(installer, "command", return_value=applied), \
             patch.object(installer.OPEN, "open", side_effect=[io.BytesIO(good), io.BytesIO(good)]):
            with self.assertRaisesRegex(RuntimeError, "без пароля"):
                installer.check_panel("test-password", "1.9.137", wait=2)


if __name__ == "__main__":
    unittest.main()
