"""Metadata-only candidate inventory; does not open regular files."""
from __future__ import annotations

import argparse
import json
import os
import stat
import time
from dataclasses import dataclass, field

from .offline import MountPolicy, OfflineUnavailable, enable_offline

DENIED = ("/proc", "/sys", "/dev")
RULES = {
    ".kdbx": "password_vault_candidate",
    ".pem": "crypto_material_candidate",
    ".crt": "certificate_candidate",
    ".cer": "certificate_candidate",
    ".der": "crypto_material_candidate",
    ".key": "private_key_candidate",
    ".p12": "crypto_container_candidate",
    ".pfx": "crypto_container_candidate",
    ".pub": "public_key_candidate",
    ".gpg": "encrypted_or_key_candidate",
    ".asc": "crypto_material_candidate",
    ".env": "configuration_candidate",
}
CONFIG_NAMES = {"credentials", "credentials.json", "secrets.yaml",
                "secrets.yml", "authorized_keys", "known_hosts",
                "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}


def classify(name: str) -> str | None:
    name = name.lower()
    if name == ".env" or name.startswith(".env."):
        return "configuration_candidate"
    if name in CONFIG_NAMES:
        return "security_file_candidate"
    return RULES.get(os.path.splitext(name)[1])


def denied(path: str) -> bool:
    return path == "/" or any(path == p or path.startswith(p + "/") for p in DENIED)


@dataclass
class Report:
    entries: list[dict] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)
    visited: int = 0
    complete: bool = True

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1
        self.complete = False

    def as_dict(self) -> dict:
        return {
            "schema_version": 1,
            "mode": "metadata-only",
            "visited": self.visited,
            "complete_within_requested_scope": self.complete,
            "skipped": self.skipped,
            "candidates": sorted(self.entries, key=lambda x: x["path"]),
        }


@dataclass(frozen=True)
class Limits:
    entries: int = 10_000
    depth: int = 32
    seconds: float = 30.0

    def __post_init__(self):
        if not (1 <= self.entries <= 1_000_000 and 0 <= self.depth <= 64
                and 0 < self.seconds <= 3600):
            raise ValueError("invalid scan limits")


class Budget:
    def __init__(self, report: Report, limits: Limits):
        self.report = report
        self.limits = limits
        self.deadline = time.monotonic() + limits.seconds
        self.exhausted = False

    def take(self) -> bool:
        if self.exhausted:
            return False
        if self.report.visited >= self.limits.entries or time.monotonic() >= self.deadline:
            self.report.skip("budget_exhausted")
            self.exhausted = True
            return False
        self.report.visited += 1
        return True


def _flags() -> int:
    if (os.name != "posix" or not hasattr(os, "O_NOFOLLOW")
            or not hasattr(os, "O_DIRECTORY")
            or os.open not in os.supports_dir_fd
            or os.stat not in os.supports_dir_fd
            or os.stat not in os.supports_follow_symlinks
            or os.scandir not in os.supports_fd):
        raise RuntimeError("secure descriptor-relative traversal unavailable")
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _parent(path: str, flags: int) -> tuple[int, str]:
    parts = path.split("/")[1:]
    fd = os.open("/", flags)
    try:
        for part in parts[:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd, parts[-1]
    except BaseException:
        os.close(fd)
        raise


def _visit(parent: int, name: str, path: str, root_dev: int | None,
           depth: int, recursive: bool, limits: Limits, budget: Budget,
           report: Report, flags: int, mounts: MountPolicy) -> None:
    if not budget.take():
        return
    if denied(path):
        report.skip("denied_path")
        return
    if not mounts.permits(path):
        report.skip("nonlocal_or_unknown_mount")
        return
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if stat.S_ISLNK(info.st_mode):
            report.skip("symlink")
            return
        if root_dev is not None and info.st_dev != root_dev:
            report.skip("device_boundary")
            return
        if stat.S_ISREG(info.st_mode):
            kind = classify(name)
            if kind:
                report.entries.append({"path": path, "kind": kind,
                                       "size_bytes": info.st_size,
                                       "evidence": "filename_only"})
            return
        if not stat.S_ISDIR(info.st_mode):
            report.skip("special_file")
            return
        if depth > 0 and not recursive:
            report.skip("nonrecursive_directory")
            return
        if depth >= limits.depth:
            report.skip("depth_limit")
            return
        fd = os.open(name, flags, dir_fd=parent)
        try:
            actual = os.fstat(fd)
            if (actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino):
                report.skip("changed_directory")
                return
            with os.scandir(fd) as children:
                for child in children:
                    if budget.exhausted:
                        break
                    _visit(fd, child.name, os.path.join(path, child.name),
                           actual.st_dev if root_dev is None else root_dev,
                           depth + 1, recursive, limits, budget, report, flags, mounts)
        finally:
            os.close(fd)
    except OSError:
        # Never include exception text: filenames and OS errors may be sensitive.
        report.skip("inaccessible_or_changed")


def scan(targets: list[str], *, recursive: bool = True, limits: Limits = Limits()) -> Report:
    if not targets:
        raise ValueError("explicit targets required")
    enable_offline()
    mounts = MountPolicy.current()
    flags = _flags()
    report = Report()
    budget = Budget(report, limits)
    paths = sorted(set(os.path.abspath(os.path.expanduser(p)) for p in targets))
    try:
        for path in paths:
            if budget.exhausted:
                break
            if denied(path):
                report.skip("denied_path")
                continue
            if not mounts.permits(path):
                report.skip("nonlocal_or_unknown_mount")
                continue
            try:
                fd, name = _parent(path, flags)
            except OSError:
                report.skip("inaccessible_or_symlink_ancestor")
                continue
            try:
                _visit(fd, name, path, None, 0, recursive, limits, budget, report, flags, mounts)
            finally:
                os.close(fd)
    except KeyboardInterrupt:
        report.skip("cancelled")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dumbest-security")
    subs = parser.add_subparsers(dest="command", required=True)
    cmd = subs.add_parser("scan", help="inventory filename-based candidates")
    cmd.add_argument("targets", nargs="+")
    cmd.add_argument("--plan", action="store_true", help="print scope without filesystem traversal")
    cmd.add_argument("--no-recursive", action="store_true")
    cmd.add_argument("--max-entries", type=int, default=10_000)
    cmd.add_argument("--max-depth", type=int, default=32)
    cmd.add_argument("--max-seconds", type=float, default=30)
    args = parser.parse_args(argv)
    try:
        enable_offline()
        mounts = MountPolicy.current()
        limits = Limits(args.max_entries, args.max_depth, args.max_seconds)
        if args.plan:
            paths = sorted(set(os.path.abspath(os.path.expanduser(p)) for p in args.targets))
            print(json.dumps({"mode": "plan", "targets": [
                {"path": p, "allowed_by_path_policy": not denied(p) and mounts.permits(p)} for p in paths],
                "recursive": not args.no_recursive, "limits": vars(limits)}, indent=2))
            return 0
        report = scan(args.targets, recursive=not args.no_recursive, limits=limits)
        print(json.dumps(report.as_dict(), indent=2))
        return 0 if report.complete else 2
    except OfflineUnavailable:
        print(json.dumps({"error": "offline_guard_unavailable"}))
        return 1
    except (ValueError, RuntimeError):
        print(json.dumps({"error": "invalid_limits_or_unsupported_platform"}))
        return 1
