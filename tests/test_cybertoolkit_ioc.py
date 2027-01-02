import unittest

from cybertoolkit_ioc import extract_iocs


class TestIOCExtraction(unittest.TestCase):
    def test_extracts_unique_ipv4_domains_and_hashes(self):
        md5 = "d41d8cd98f00b204e9800998ecf8427e"
        sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        result = extract_iocs(
            f"Host EXAMPLE.com contacted 203.0.113.8 twice; bad 999.1.1.1 "
            f"hashes {md5} {sha1} {sha256} and example.com"
        )
        self.assertEqual(result["ipv4"], ["203.0.113.8"])
        self.assertEqual(result["ipv6"], [])
        self.assertEqual(result["domains"], ["example.com"])
        self.assertEqual(
            result["hashes"], {"md5": [md5], "sha1": [sha1], "sha256": [sha256]}
        )

    def test_normalizes_common_defanged_domain_separators(self):
        result = extract_iocs("Indicators: example[.]com and update(.)example[.]org")
        self.assertEqual(result["domains"], ["example.com", "update.example.org"])

    def test_does_not_extract_email_domain_as_host(self):
        self.assertEqual(extract_iocs("contact analyst@example.com")["domains"], [])

    def test_cli_rejects_file_over_read_limit(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from cybertoolkit_ioc import MAX_INPUT_BYTES, main

        with TemporaryDirectory() as directory:
            source = Path(directory) / "oversized.txt"
            with source.open("wb") as stream:
                stream.truncate(MAX_INPUT_BYTES + 1)
            with self.assertRaises(SystemExit):
                main([str(source)])

    def test_extracts_unique_ipv6_addresses_and_ignores_invalid_tokens(self):
        result = extract_iocs(
            "router [2001:0db8:0:0:0:0:0:1], repeat 2001:db8::1 and invalid 2001:db8::zz"
        )
        self.assertEqual(result["ipv6"], ["2001:db8::1"])


if __name__ == "__main__":
    unittest.main()
