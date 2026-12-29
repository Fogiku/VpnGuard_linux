import argparse
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import prepare_support as support


class SupportPorts(unittest.TestCase):
    def addresses(self, **kw):
        opts = dict(https=None, ssh=None, https_port=None, ssh_port=None, operator=None, bind=None, tailscale=False)
        opts.update(kw)
        return support.addresses(argparse.Namespace(**opts))

    def test_defaults_and_overrides(self):
        self.assertEqual(self.addresses(), ("127.0.0.1:38473", None))
        self.assertEqual(self.addresses(tailscale=True, operator=True), ("tailscale:38473", "tailscale:38474"))
        self.assertEqual(self.addresses(tailscale=True, https_port=39800), ("tailscale:39800", None))
        self.assertEqual(self.addresses(bind="10.0.0.1", operator=True, ssh_port=39801),
                         ("10.0.0.1:38473", "10.0.0.1:39801"))
        self.assertEqual(self.addresses(https="10.0.0.1:9443", ssh="10.0.0.1:2222", operator=True),
                         ("10.0.0.1:9443", "10.0.0.1:2222"))

    def test_reject_unsafe(self):
        for opts in (dict(https_port=0), dict(ssh_port=38300), dict(bind="0.0.0.0"),
                     dict(tailscale=True, https="10.0.0.1:9443"), dict(operator=True, ssh_port=38473),
                     dict(tailscale=True, https_port=65536), dict(bind="100.64.0.1", operator=True)):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                self.addresses(**opts)

    @patch("prepare_support.subprocess.run")
    def test_tail_ip(self, call):
        call.return_value.stdout = b'[{"flags":["UP"],"addr_info":[{"family":"inet","local":"100.80.1.2"}]}]'
        self.assertEqual(support.tail_ip(), "100.80.1.2")
        for value in (b'[]', b'[{"flags":["UP"],"addr_info":[{"family":"inet","local":"10.0.0.1"}]}]'):
            call.return_value.stdout = value
            with self.assertRaises(ValueError):
                support.tail_ip()

    @patch("prepare_support.tail_ip", return_value="100.85.0.1")
    def test_provision_both_keys(self, _ip):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", root/"op"], check=True)
            (root/"digest").write_text("ab"*32)
            args = argparse.Namespace(role="server", directory=root/"support", tailscale=True, bind=None,
                                      https=None, ssh=None, https_port=None, ssh_port=None, cert=None, key=None,
                                      digest=root/"digest", operator=root/"op.pub")
            support.provision(args)
            self.assertTrue((args.directory/"ssh_host_key").is_file())
            self.assertTrue((args.directory/"allow").exists())
            self.assertEqual((args.directory/"ssh.addr").read_text(), "tailscale:38474")
            self.assertEqual((args.directory/"https.addr").read_text(), "tailscale:38473")
            self.assertFalse((args.directory/"token").exists())
