"""Regression cases for independent 1.9 builds."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_agent_build as agent


class AgentBuild(unittest.TestCase):
    def test_isolated_tree_keeps_legacy_field_inventory(self):
        keep = ("main.go", "go.mod", "go.sum", "core_report.go", "internal/routing/routes.go",
                "tools/corecheck/core_snapshot.py", "internal/coremodel/file.go", "deploy/a b.sh")
        drop = ("cmd/vpnguard-controller/main_linux.go", "internal/controller/server_linux.go", "internal/linkstate/disk_linux.go", "cmd/vpnguard-routepilot/main.go", "cmd/vpnguard-gateway/main_linux.go", "internal/gateway/client_linux.go", "cmd/vpnguard-updater/main_linux.go", "cmd/vpnguard-core/main_linux.go", "internal/core/kernel/run.go",
                "tools/corecheck/build_runtime.py", "docs/core-v2/contracts/example.json",
                "modules/demo/data", "contracts/schema.json", "sdk/client.go")
        tracked = "\0".join(keep + drop).encode() + b"\0"
        with tempfile.TemporaryDirectory() as tmp, patch.object(agent.subprocess, "check_output",
                                                               return_value=tracked):
            root, dest = Path(tmp) / "src", Path(tmp) / "dst"
            for name in keep + drop:
                source = root / name
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_text(name)
            agent.copy_agent(root, dest)
            self.assertEqual({p.read_text() for p in dest.rglob("*") if p.is_file()}, set(keep))

    def test_mismatch_rejected(self):
        with patch.object(agent, "copy_agent"), patch.object(agent, "build_agent", side_effect=["a", "b"]):
            with self.assertRaisesRegex(RuntimeError, "agent changed"):
                agent.verify(Path("."))
