import json
import os
import sys
from pathlib import Path
import tempfile
import unittest

from dumbest_security.scanner import Limits, classify, scan


@unittest.skipUnless(sys.platform == "linux", "Linux offline enforcement required")
class ScanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_classification_is_metadata_only(self):
        sentinel = "SYNTHETIC-CANARY-NOT-A-SECRET"
        (self.root / ".env").write_text(sentinel)
        (self.root / "sample.kdbx").write_bytes(b"synthetic")
        (self.root / "regular.txt").write_text("nothing")
        report = scan([str(self.root)])
        self.assertTrue(report.complete)
        self.assertEqual(len(report.entries), 2)
        self.assertNotIn(sentinel, json.dumps(report.as_dict()))
        self.assertTrue(all(x["evidence"] == "filename_only" for x in report.entries))

    def test_explicit_file_and_duplicates(self):
        f = self.root / "sample.crt"
        f.touch()
        report = scan([str(f), str(f)])
        self.assertEqual(len(report.entries), 1)
        self.assertEqual(report.entries[0]["kind"], "certificate_candidate")

    def test_symlink_and_fifo(self):
        (self.root / "loop").symlink_to(self.root, target_is_directory=True)
        os.mkfifo(self.root / "pipe.env")
        report = scan([str(self.root)])
        self.assertFalse(report.complete)
        self.assertEqual(report.skipped["symlink"], 1)
        self.assertEqual(report.skipped["special_file"], 1)
        self.assertEqual(report.entries, [])

    def test_symlink_ancestor(self):
        real = self.root / "real"
        real.mkdir()
        (real / ".env").touch()
        (self.root / "link").symlink_to(real, target_is_directory=True)
        report = scan([str(self.root / "link" / ".env")])
        self.assertFalse(report.complete)
        self.assertEqual(report.entries, [])

    def test_limits_and_nonrecursive(self):
        sub = self.root / "sub"
        sub.mkdir()
        (sub / ".env").touch()
        self.assertFalse(scan([str(self.root)], recursive=False).complete)
        result = scan([str(self.root)], limits=Limits(entries=1))
        self.assertFalse(result.complete)
        self.assertIn("budget_exhausted", result.skipped)
        self.assertEqual(result.visited, 1)

    def test_missing_and_denied(self):
        report = scan([str(self.root / "missing"), "/proc", "/"])
        self.assertFalse(report.complete)
        self.assertEqual(report.skipped["denied_path"], 2)
        self.assertEqual(report.entries, [])

    def test_hardlinks_are_separate_occurrences(self):
        f = self.root / "a.env"
        f.touch()
        os.link(f, self.root / "b.env")
        report = scan([str(self.root)])
        self.assertEqual(len(report.entries), 2)

    def test_classifier(self):
        self.assertEqual(classify(".env.local"), "configuration_candidate")
        self.assertIsNone(classify("ordinary.txt"))

    def test_invalid_budget(self):
        with self.assertRaises(ValueError):
            Limits(entries=0)


if __name__ == "__main__":
    unittest.main()
