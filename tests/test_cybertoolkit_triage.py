import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import cybertoolkit_triage as triage


class HashTests(unittest.TestCase):
    def test_hash_file_matches_hashlib(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample.bin"
            path.write_bytes(b"CyberToolkit")
            result = triage.hash_file(path, ("sha256", "sha1"))
        self.assertEqual(result["hashes"]["sha256"], hashlib.sha256(b"CyberToolkit").hexdigest())
        self.assertIn("sha1", result["hashes"])

    def test_reject_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "target.txt"
            target.write_text("safe", encoding="utf-8")
            link = root / "link.txt"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks unavailable")
            with self.assertRaises(ValueError):
                triage.hash_file(link)


class ManifestTests(unittest.TestCase):
    def test_manifest_detects_added_modified_removed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "project"
            root.mkdir()
            (root / "keep.txt").write_text("same", encoding="utf-8")
            (root / "change.txt").write_text("before", encoding="utf-8")
            (root / "remove.txt").write_text("gone", encoding="utf-8")
            baseline = triage.build_manifest(root)
            (root / "change.txt").write_text("after", encoding="utf-8")
            (root / "remove.txt").unlink()
            (root / "new.txt").write_text("new", encoding="utf-8")
            result = triage.verify_manifest(root, baseline)
        self.assertEqual(result["added"], ["new.txt"])
        self.assertEqual(result["removed"], ["remove.txt"])
        self.assertEqual(result["modified"], ["change.txt"])
        self.assertFalse(result["clean"])

    def test_reject_unsafe_manifest_path(self):
        manifest = {"format": "cybertoolkit-manifest", "version": 1,
                    "files": [{"path": "../escape", "size_bytes": 1, "sha256": "x"}]}
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(ValueError):
                triage.verify_manifest(temp, manifest)


class LogTests(unittest.TestCase):
    def test_detect_repeated_auth_events(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "auth.log"
            path.write_text("\n".join([
                "Failed password for invalid user admin from 198.51.100.7 port 22",
                "Failed password for root from 198.51.100.7 port 22",
                "Accepted publickey for alice from 203.0.113.8 port 22",
            ]), encoding="utf-8")
            result = triage.analyze_auth_log(path, threshold=2)
        self.assertEqual(result["event_counts"]["failed_login"], 2)
        self.assertEqual(result["event_counts"]["accepted_login"], 1)
        self.assertEqual(result["alerts"][0]["source"], "198.51.100.7")

    def test_threshold_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "auth.log"
            path.write_text("", encoding="utf-8")
            with self.assertRaises(ValueError):
                triage.analyze_auth_log(path, threshold=1)


if __name__ == "__main__":
    unittest.main()
