"""Static checks for deployment helpers. No script is executed as root."""
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class EmbeddedAssets(unittest.TestCase):
    def test_helpers(self):
        names = {path for src in ROOT.glob("*.go") if not src.name.endswith("_test.go")
                 for path in re.findall(r"^//go:embed (deploy/\S+)$", src.read_text(), re.M)}
        self.assertTrue({"deploy/repository_install.py", "deploy/guarded_update.py",
                         "deploy/route_guard.py"}.issubset(names))
        for name in sorted(names | {"deploy/install.sh", "deploy/install_ubuntu.py"}):
            with self.subTest(path=name):
                path = ROOT / name
                source = path.read_text(encoding="utf-8")
                if path.suffix == ".py":
                    compile(source, name, "exec")
                elif path.suffix == ".sh":
                    subprocess.run(["sh", "-n", str(path)], check=True)
                elif path.suffix == ".service":
                    self.assertIn("[Service]", source)
                    self.assertIn("ExecStart=", source)
                else:
                    self.fail(f"unhandled helper format {path}")

    def test_windows_transition(self):
        source = (ROOT / "web/Update-VpnGuard.ps1").read_text(encoding="ascii")
        self.assertIn("StrictHostKeyChecking=yes", source)
        self.assertNotIn("deploy/output/", source)
        self.assertNotIn("SSH-PRIVATE-KEY", source)
        self.assertIn("Get-FileHash", source)
        self.assertIn("bin-v$number/", source)
