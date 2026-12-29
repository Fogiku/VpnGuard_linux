import unittest

from check_wal_guest import verify


class GuestEvidence(unittest.TestCase):
    def test_require_complete_recovery(self):
        lines = ["kernel ENOSPC on 16777216-byte private tmpfs",
                 "--- PASS: TestGuestWAL (1.2s)", "VG_WAL_COMPLETE"]
        verify("\n".join(lines))
        for item in lines:
            with self.assertRaises(RuntimeError):
                verify("\n".join(x for x in lines if x != item))
            with self.assertRaises(RuntimeError):
                verify("\n".join(lines + [item]))
        for marker in ("Kernel panic", "VG_WAL_FAILED", "--- FAIL: recovery"):
            with self.assertRaises(RuntimeError):
                verify("\n".join(lines + [marker]))
