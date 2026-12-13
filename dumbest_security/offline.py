"""Fail-closed Linux process guard and conservative local-mount policy.

This is a defense-in-depth boundary, not a sandbox for malicious code.
"""
from __future__ import annotations

import ctypes
import errno
import os
import re
import stat
import sys
from dataclasses import dataclass


class OfflineUnavailable(RuntimeError):
    """The process cannot establish its mandatory offline boundary."""


# Deliberately exclude NFS, CIFS, 9p, virtiofs, FUSE, autofs and unknown types.
LOCAL_TYPES = frozenset({"ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs",
                         "tmpfs", "ramfs", "vfat", "exfat", "ntfs3", "zfs",
                         "overlay", "squashfs", "erofs", "iso9660", "udf"})


def _unescape_mount(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


@dataclass(frozen=True)
class MountPolicy:
    # Multiple overmounted filesystems at a path are handled conservatively.
    allowed_mounts: dict[str, bool]

    @classmethod
    def parse(cls, raw: str) -> MountPolicy:
        mounts: dict[str, bool] = {}
        try:
            for line in raw.splitlines():
                before, after = line.split(" - ", 1)
                mountpoint = _unescape_mount(before.split()[4])
                fs_type = after.split()[0]
                if not mountpoint.startswith("/"):
                    raise ValueError
                mounts[mountpoint] = mounts.get(mountpoint, True) and fs_type in LOCAL_TYPES
            if "/" not in mounts:
                raise ValueError
        except (IndexError, ValueError):
            raise OfflineUnavailable("cannot establish local mount policy") from None
        return cls(mounts)

    @classmethod
    def current(cls) -> MountPolicy:
        try:
            with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as f:
                return cls.parse(f.read())
        except OSError:
            raise OfflineUnavailable("cannot inspect mount namespace") from None

    def permits(self, path: str) -> bool:
        if not path.startswith("/"):
            return False
        path = "/" + os.path.normpath(path).lstrip("/")
        while True:
            if self.allowed_mounts.get(path) is False:
                return False
            if path == "/":
                return self.allowed_mounts.get("/", False)
            path = os.path.dirname(path)


# Deny socket creation and operations (including local-domain sockets), async
# kernel I/O that could bypass socket syscall filtering, and alternate FD access.
# Unsupported syscall names are skipped only when absent on the native ABI.
_REQUIRED = ("socket", "connect", "bind", "listen", "accept", "sendto", "recvfrom",
             "sendmsg", "recvmsg", "socketpair", "io_uring_setup",
             "io_uring_enter", "io_uring_register", "pidfd_getfd", "bpf")
_OPTIONAL = ("socketcall", "accept4", "send", "recv", "sendmmsg", "recvmmsg",
             "shutdown", "getsockname", "getpeername", "getsockopt", "setsockopt",
             "ptrace", "process_vm_readv", "process_vm_writev", "setns",
             "unshare", "mount", "umount2", "open_tree", "move_mount", "fsopen",
             "fsconfig", "fsmount", "fspick", "mount_setattr")
_ACTIVE = False


def _inspect_descriptors(policy: MountPolicy) -> None:
    try:
        if not policy.permits(os.getcwd()):
            raise OfflineUnavailable("working directory is not on an allowed local mount")
        if len(os.listdir("/proc/self/task")) != 1:
            raise OfflineUnavailable("offline guard must start before threads")
        for name in os.listdir("/proc/self/fd"):
            fd = int(name)
            try:
                mode = os.fstat(fd).st_mode
            except OSError as exc:
                if exc.errno == errno.EBADF:
                    continue  # descriptor used to enumerate /proc/self/fd
                raise
            if stat.S_ISSOCK(mode):
                raise OfflineUnavailable("inherited socket descriptor")
            if stat.S_ISREG(mode) or stat.S_ISDIR(mode):
                target = os.readlink(f"/proc/self/fd/{fd}")
                if not policy.permits(target):
                    raise OfflineUnavailable("inherited non-local file descriptor")
    except (OSError, ValueError):
        raise OfflineUnavailable("cannot inspect inherited descriptors") from None


def enable_offline() -> None:
    """Install an irreversible, inherited kernel filter before any scan.

    The caller must be a dedicated process; the guard also affects its children.
    There is no bypass/online mode. Unsupported hosts fail closed.
    """
    global _ACTIVE
    if _ACTIVE:
        return
    if sys.platform != "linux":
        raise OfflineUnavailable("offline enforcement is available only on Linux")
    if not (sys.flags.no_site and sys.flags.ignore_environment):
        raise OfflineUnavailable("start Python with -E -S to avoid site hooks")
    _inspect_descriptors(MountPolicy.current())
    try:
        lib = ctypes.CDLL("libseccomp.so.2")
        lib.seccomp_init.argtypes = [ctypes.c_uint32]
        lib.seccomp_init.restype = ctypes.c_void_p
        lib.seccomp_release.argtypes = [ctypes.c_void_p]
        lib.seccomp_release.restype = None
        lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
        lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
        lib.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                              ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
        lib.seccomp_rule_add_array.restype = ctypes.c_int
        lib.seccomp_attr_set.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32]
        lib.seccomp_attr_set.restype = ctypes.c_int
        lib.seccomp_load.argtypes = [ctypes.c_void_p]
        lib.seccomp_load.restype = ctypes.c_int
        ctx = lib.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW
        if not ctx:
            raise OfflineUnavailable("cannot initialize kernel filter")
        try:
            for name in _REQUIRED + _OPTIONAL:
                number = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
                if number == -1:  # __NR_SCMP_ERROR (negative pseudo-numbers can be valid)
                    if name in _REQUIRED:
                        raise OfflineUnavailable("required offline syscall unavailable")
                    continue
                if lib.seccomp_rule_add_array(ctx, 0x00050000 | errno.EPERM, number, 0, None) != 0:
                    raise OfflineUnavailable("cannot configure kernel filter")
            # CTL_NNP=3, CTL_TSYNC=4. Never load a thread-local-only filter.
            if lib.seccomp_attr_set(ctx, 3, 1) != 0 or lib.seccomp_attr_set(ctx, 4, 1) != 0:
                raise OfflineUnavailable("cannot configure kernel filter attributes")
            if lib.seccomp_load(ctx) != 0:
                raise OfflineUnavailable("cannot activate kernel filter")
        finally:
            lib.seccomp_release(ctx)
    except (OSError, AttributeError):
        raise OfflineUnavailable("local libseccomp is unavailable") from None
    _ACTIVE = True
