import json
import socket
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cybertoolkit_plus as plus


class PasswordLabTests(unittest.TestCase):
    def test_empty_password_is_weak(self):
        self.assertEqual(plus.analyze_password("")["score"], 0)

    def test_long_varied_password_scores_higher(self):
        weak = plus.analyze_password("abc")
        strong = plus.analyze_password("Violet!Harbor_Cloud93-Window")
        self.assertGreater(strong["score"], weak["score"])

    def test_common_pattern_is_flagged(self):
        result = plus.analyze_password("Password123456!")
        self.assertTrue(any("common" in tip.lower() for tip in result["suggestions"]))


class DomainTests(unittest.TestCase):
    def test_normalize_domain(self):
        self.assertEqual(plus.normalize_domain("ExAmPlE.org."), "example.org")

    def test_reject_url_path(self):
        with self.assertRaises(ValueError):
            plus.normalize_domain("https://example.org/path")

    @patch("cybertoolkit_plus.socket.getaddrinfo", return_value=[
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.8", 0))
    ])
    def test_domain_profile_uses_resolver(self, resolver):
        result = plus.osint_domain_profile("example.org")
        resolver.assert_called_once()
        self.assertEqual(result["domain"], "example.org")


class PcapTests(unittest.TestCase):
    def test_empty_valid_ethernet_pcap(self):
        header = b"\\xd4\\xc3\\xb2\\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "empty.pcap"
            path.write_bytes(header)
            result = plus._read_pcap(path)
        self.assertEqual(result["packets"], 0)

    def test_reject_non_pcap(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad.pcap"
            path.write_bytes(b"not a capture")
            with self.assertRaises(ValueError):
                plus._read_pcap(path)

    def test_reject_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            target = base / "real.pcap"
            target.write_bytes(b"x" * 24)
            link = base / "link.pcap"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks unavailable")
            with self.assertRaises(ValueError):
                plus._read_pcap(link)


class IntelTests(unittest.TestCase):
    def test_ioc_normalization(self):
        self.assertEqual(plus._normalize_ioc("ip", "203.0.113.10"), "203.0.113.10")
        self.assertEqual(plus._normalize_ioc("domain", "EXAMPLE.org"), "example.org")

    def test_invalid_hash(self):
        with self.assertRaises(ValueError):
            plus._normalize_ioc("hash", "not-a-hash")

    def test_add_and_correlate(self):
        with tempfile.TemporaryDirectory() as temp:
            store = Path(temp) / "intel.json"
            with patch.object(plus, "IOC_FILE", store):
                plus.intel_add("domain", "example.org", "unit-test")
                matches = plus.intel_correlate("connection to EXAMPLE.ORG detected")
        self.assertEqual(len(matches), 1)


class PluginTests(unittest.TestCase):
    def test_registry_rejects_duplicate_and_runs(self):
        registry = plus.PluginRegistry()
        registry.register("sample-plugin", "sample", lambda args: args)
        self.assertEqual(registry.run("sample-plugin", ["ok"]), ["ok"])
        with self.assertRaises(ValueError):
            registry.register("sample-plugin", "duplicate", lambda args: None)

    def test_plugin_directory_load(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample.py"
            path.write_text(
                "def register(registry):\\n"
                "    registry.register('sample-plugin', 'sample', lambda args: args)\\n",
                encoding="utf-8",
            )
            registry = plus.load_plugins(Path(temp))
        self.assertEqual(registry.run("sample-plugin", ["hello"]), ["hello"])


if __name__ == "__main__":
    unittest.main()
