import tempfile
import unittest
from pathlib import Path

from cybertoolkit import (
    generate_password, inspect_ip, inspect_url, password_feedback, sha256_file,
)


class PasswordFeedbackTests(unittest.TestCase):
    def test_short_password_is_weak(self):
        rating, tips = password_feedback("abc")
        self.assertEqual(rating, "Weak")
        self.assertTrue(tips)

    def test_empty_password_is_weak(self):
        rating, tips = password_feedback("")
        self.assertEqual(rating, "Weak")
        self.assertTrue(tips)

    def test_long_password_with_all_character_groups_is_good(self):
        rating, tips = password_feedback("Correct-Horse-42!")
        self.assertEqual(rating, "Good")
        self.assertEqual(tips, [])

    def test_long_password_missing_character_groups_gets_tips(self):
        rating, tips = password_feedback("longpasswordonly")
        self.assertNotEqual(rating, "Good")
        self.assertTrue(tips)


class PasswordGeneratorTests(unittest.TestCase):
    def test_requested_length(self):
        self.assertEqual(len(generate_password(24)), 24)

    def test_contains_each_character_group(self):
        password = generate_password(20)
        self.assertTrue(any(c.islower() for c in password))
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))
        self.assertTrue(any(c in "!@#$%^&*()-_=+" for c in password))

    def test_rejects_too_short_length(self):
        with self.assertRaises(ValueError):
            generate_password(8)

    def test_rejects_zero_length(self):
        with self.assertRaises(ValueError):
            generate_password(0)


class FileHashTests(unittest.TestCase):
    def test_known_sha256(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.txt"
            path.write_text("hello", encoding="utf-8")
            self.assertEqual(
                sha256_file(path),
                "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            )

    def test_empty_file_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.bin"
            path.write_bytes(b"")
            self.assertEqual(
                sha256_file(path),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            )


class IPInspectionTests(unittest.TestCase):
    def test_private_ipv4(self):
        result = inspect_ip("192.168.1.1")
        self.assertEqual(result["version"], "IPv4")
        self.assertTrue(result["private"])
        self.assertFalse(result["global"])

    def test_loopback_ipv4(self):
        self.assertTrue(inspect_ip("127.0.0.1")["loopback"])

    def test_ipv6(self):
        self.assertEqual(inspect_ip("2001:4860:4860::8888")["version"], "IPv6")

    def test_invalid_ip(self):
        with self.assertRaises(ValueError):
            inspect_ip("not-an-ip")


class URLInspectionTests(unittest.TestCase):
    def test_http_warning(self):
        warnings = inspect_url("http://example.com")
        self.assertTrue(any("HTTP" in warning for warning in warnings))

    def test_localhost_warning(self):
        warnings = inspect_url("http://localhost:8000")
        self.assertTrue(any("local" in warning for warning in warnings))

    def test_credentials_warning(self):
        warnings = inspect_url("https://user:pass@example.com")
        self.assertTrue(any("credentials" in warning for warning in warnings))

    def test_scheme_is_added_for_bare_host(self):
        self.assertTrue(inspect_url("example.com"))

    def test_rejects_invalid_scheme(self):
        with self.assertRaises(ValueError):
            inspect_url("ftp://example.com")

    def test_rejects_empty_url(self):
        with self.assertRaises(ValueError):
            inspect_url("  ")


if __name__ == "__main__":
    unittest.main()
