import json
import tempfile
import unittest
from pathlib import Path

from cybertoolkit import (
    create_manifest, file_info, generate_password, inspect_ip, inspect_url,
    password_feedback, scan_secrets, sha256_file, verify_manifest,
)


class PasswordTests(unittest.TestCase):
    def test_short_and_empty_passwords_are_weak(self):
        self.assertEqual(password_feedback("abc")[0], "Weak")
        self.assertEqual(password_feedback("")[0], "Weak")

    def test_long_password_with_character_groups_is_good(self):
        self.assertEqual(password_feedback("Correct-Horse-42!"), ("Good", []))

    def test_missing_character_groups_get_tips(self):
        self.assertTrue(password_feedback("longpasswordonly")[1])

    def test_generator_length_and_character_groups(self):
        password = generate_password(24)
        self.assertEqual(len(password), 24)
        self.assertTrue(any(c.islower() for c in password))
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))
        self.assertTrue(any(c in "!@#$%^&*()-_=+" for c in password))

    def test_generator_rejects_short_length(self):
        with self.assertRaises(ValueError):
            generate_password(8)


class HashAndFileTests(unittest.TestCase):
    def test_known_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hello.txt"
            path.write_text("hello", encoding="utf-8")
            self.assertEqual(sha256_file(path), "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")

    def test_file_info(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "note.TXT"
            path.write_text("hello", encoding="utf-8")
            info = file_info(path)
            self.assertEqual(info["extension"], ".txt")
            self.assertEqual(info["size_bytes"], 5)

    def test_file_info_rejects_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                file_info(Path(tmp))


class NetworkParsingTests(unittest.TestCase):
    def test_ip_private_and_invalid(self):
        self.assertTrue(inspect_ip("192.168.1.1")["private"])
        with self.assertRaises(ValueError):
            inspect_ip("not-an-ip")

    def test_ip_loopback_and_ipv6(self):
        self.assertTrue(inspect_ip("127.0.0.1")["loopback"])
        self.assertEqual(inspect_ip("2001:4860:4860::8888")["version"], "IPv6")

    def test_url_http_local_credentials(self):
        self.assertTrue(any("HTTP" in x for x in inspect_url("http://example.com")))
        self.assertTrue(any("local" in x for x in inspect_url("http://localhost")))
        self.assertTrue(any("credentials" in x for x in inspect_url("https://u:p@example.com")))

    def test_url_rejects_bad_inputs(self):
        for value in ("", "ftp://example.com"):
            with self.assertRaises(ValueError):
                inspect_url(value)


class DirectoryIntegrityTests(unittest.TestCase):
    def test_manifest_detects_added_modified_and_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "target"
            root.mkdir()
            (root / "keep.txt").write_text("before", encoding="utf-8")
            (root / "gone.txt").write_text("gone", encoding="utf-8")
            manifest_path = Path(tmp) / "manifest.json"
            manifest = create_manifest(root, manifest_path)
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            (root / "keep.txt").write_text("after", encoding="utf-8")
            (root / "gone.txt").unlink()
            (root / "new.txt").write_text("new", encoding="utf-8")
            result = verify_manifest(root, manifest_path)
            self.assertEqual(result["added"], ["new.txt"])
            self.assertEqual(result["missing"], ["gone.txt"])
            self.assertEqual(result["modified"], ["keep.txt"])

    def test_manifest_clean_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "target"
            root.mkdir()
            (root / "a.txt").write_text("same", encoding="utf-8")
            manifest_path = Path(tmp) / "manifest.json"
            manifest_path.write_text(json.dumps(create_manifest(root, manifest_path)), encoding="utf-8")
            result = verify_manifest(root, manifest_path)
            self.assertFalse(any(result.values()))

    def test_manifest_rejects_invalid_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "target"
            root.mkdir()
            manifest = Path(tmp) / "bad.json"
            manifest.write_text('{"format":"other","version":1,"files":{}}', encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_manifest(root, manifest)


class SecretScanTests(unittest.TestCase):
    def test_detects_token_without_printing_secret_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sample.env").write_text("API_KEY = 'abcdefghijklmnop1234'\n", encoding="utf-8")
            findings = scan_secrets(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["type"], "Generic API token")


if __name__ == "__main__":
    unittest.main()
