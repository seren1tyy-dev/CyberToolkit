import tempfile
import unittest
from pathlib import Path

from cybertoolkit import generate_password, password_feedback, sha256_file


class PasswordFeedbackTests(unittest.TestCase):
    def test_short_password_is_weak(self):
        rating, tips = password_feedback("abc")
        self.assertEqual(rating, "Weak")
        self.assertTrue(tips)

    def test_empty_password_is_weak(self):
        rating, tips = password_feedback("")
        self.assertEqual(rating, "Weak")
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


class FileHashTests(unittest.TestCase):
    def test_known_sha256(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.txt"
            path.write_text("hello", encoding="utf-8")
            self.assertEqual(
                sha256_file(path),
                "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            )


if __name__ == "__main__":
    unittest.main()
