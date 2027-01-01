import socket
import unittest

from ssh_upgrade import upgrade


class UpgradeTests(unittest.TestCase):
    def test_first_ssh_bytes_and_proxy_target(self):
        for proxy in (True, False):
            a, b = socket.socketpair()
            with a, b:
                a.settimeout(1)
                b.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                          b"Upgrade: SSH/2.0\r\n\r\nSSH-2.0-test\r\n")
                upgrade(a, "192.0.2.1:38473", "fixture", proxy)
                self.assertEqual(a.recv(128), b"SSH-2.0-test\r\n")
                req = b.recv(1024)
                target = b"http://192.0.2.1:38473" if proxy else b""
                self.assertIn(b"GET " + target + b"/v1/terminal/ssh HTTP/1.1\r\n", req)
                self.assertIn(b"Authorization: fixture\r\n", req)

    def test_reject_switch(self):
        for reply in [b"HTTP/1.1 200 OK", b"HTTP/1.1 302 Redirect", b"HTTP/1.1 401 Unauthorized",
                      b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: other",
                      b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: SSH/2.0", b"a"*8193]:
            a, b = socket.socketpair()
            with a, b, self.assertRaises(ValueError):
                a.settimeout(1)
                b.sendall(reply + b"\r\n\r\n")
                upgrade(a, "192.0.2.1:38473", "fixture", False)
