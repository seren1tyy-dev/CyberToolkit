import unittest
from unittest.mock import patch

import cybertoolkit_web_audit as web_audit


class DomainValidationTests(unittest.TestCase):
    def test_normalizes_case_and_idna(self):
        self.assertEqual(web_audit.normalize_domain("ExAmPlE.COM."), "example.com")
        self.assertEqual(web_audit.normalize_domain("münich.example"), "xn--mnich-kva.example")

    def test_rejects_urls_ports_ip_literals_and_invalid_labels(self):
        for value in ("https://example.com", "example.com:443", "127.0.0.1",
                      "localhost", "-bad.example", "bad..example"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                web_audit.normalize_domain(value)

    def test_timeout_is_bounded(self):
        with self.assertRaises(ValueError):
            web_audit.audit_domain("example.com", timeout=30)


class SecurityHeaderTests(unittest.TestCase):
    def test_reports_missing_headers(self):
        findings = web_audit.analyze_security_headers({})
        headers = {item["header"] for item in findings}
        self.assertIn("content-security-policy", headers)
        self.assertIn("strict-transport-security", headers)
        self.assertIn("x-frame-options", headers)

    def test_accepts_frame_ancestors_as_frame_protection(self):
        findings = web_audit.analyze_security_headers({
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "strict-transport-security": "max-age=31536000",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=()",
        })
        self.assertFalse(any(item["header"] == "x-frame-options" for item in findings))

    def test_cookie_flags_are_checked(self):
        findings = web_audit.analyze_security_headers({
            "set-cookie": "session=redacted; Path=/"
        })
        self.assertEqual(
            sum(item["header"] == "set-cookie" for item in findings), 3
        )

    def test_cookie_values_are_not_returned(self):
        findings = web_audit.analyze_security_headers({
            "set-cookie": "session=top-secret; Secure; HttpOnly; SameSite=Lax"
        })
        self.assertNotIn("top-secret", repr(findings))


class NetworkSafetyTests(unittest.TestCase):
    @patch("cybertoolkit_web_audit.socket.getaddrinfo")
    def test_refuses_private_resolutions_before_connecting(self, resolver):
        resolver.return_value = [(None, None, None, None, ("192.168.1.10", 443))]
        with patch("cybertoolkit_web_audit.socket.create_connection") as connect:
            with self.assertRaisesRegex(ValueError, "Private"):
                web_audit.audit_domain("example.com")
            connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
