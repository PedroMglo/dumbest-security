import subprocess
import sys
import unittest
from dumbest_security.offline import MountPolicy, OfflineUnavailable


class MountPolicyTests(unittest.TestCase):
    def test_denies_remote_unknown_and_ancestors(self):
        policy = MountPolicy.parse(
            "1 0 0:1 / / rw - ext4 /dev/mock rw\n"
            "2 1 0:2 / /mnt/remote rw - nfs4 mock:/ rw\n"
            "3 2 0:3 / /mnt/remote/local rw - tmpfs tmpfs rw\n"
            "4 1 0:4 / /mnt/cloud\\040folder rw - fuse.mock mock rw\n"
            "5 1 0:5 / /mnt/unknown rw - newfs mock rw\n"
            "6 1 0:6 / /mnt/usb rw - exfat mock rw\n")
        self.assertTrue(policy.permits("/mnt/usb/test.env"))
        self.assertFalse(policy.permits("/mnt/remote/file"))
        self.assertFalse(policy.permits("/mnt/remote/local/file"))
        self.assertFalse(policy.permits("/mnt/cloud folder/file"))
        self.assertFalse(policy.permits("/mnt/unknown/file"))
        self.assertFalse(policy.permits("relative"))
        self.assertTrue(policy.permits("//mnt/usb/test.env"))

    def test_invalid_mount_table(self):
        with self.assertRaises(OfflineUnavailable):
            MountPolicy.parse("malformed")


@unittest.skipUnless(sys.platform == "linux", "Linux kernel filter required")
class OfflineTests(unittest.TestCase):
    def run_child(self, code, **kwargs):
        result = subprocess.run([sys.executable, "-E", "-S", "-c", code], capture_output=True,
                                text=True, timeout=20, **kwargs)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_kernel_blocks_socket_families_and_socketpair(self):
        self.run_child('''
import errno, socket, subprocess, sys
from dumbest_security.offline import enable_offline

enable_offline()
for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
    try:
        socket.socket(family, socket.SOCK_STREAM)
    except OSError as exc:
        assert exc.errno == errno.EPERM, exc
    else:
        raise AssertionError("socket unexpectedly allowed")
try:
    socket.socketpair()
except OSError as exc:
    assert exc.errno == errno.EPERM, exc
else:
    raise AssertionError("socketpair unexpectedly allowed")
# A child cannot regain networking by exec.
code = "import socket, errno\\ntry: socket.socket()\\nexcept OSError as e: assert e.errno == errno.EPERM\\nelse: raise AssertionError('socket allowed')"
subprocess.run([sys.executable, "-E", "-S", "-c", code], check=True)
''')

    def test_refuses_inherited_socket(self):
        self.run_child('''
import socket
from dumbest_security.offline import enable_offline, OfflineUnavailable
with socket.socket(socket.AF_UNIX) as sock:
    try:
        enable_offline()
    except OfflineUnavailable:
        pass
    else:
        raise AssertionError("inherited socket not rejected")
''')

    def test_missing_library_fails_closed(self):
        self.run_child('''
from unittest.mock import patch
from dumbest_security.offline import enable_offline, OfflineUnavailable
with patch("dumbest_security.offline.ctypes.CDLL", side_effect=OSError):
    try:
        enable_offline()
    except OfflineUnavailable:
        pass
    else:
        raise AssertionError("missing enforcement accepted")
''')


if __name__ == "__main__":
    unittest.main()
