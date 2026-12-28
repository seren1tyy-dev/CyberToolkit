import json
import os
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

from cybertoolkit import (
    audit_auth_log, audit_archive, audit_directory, audit_permissions, audit_config_file, audit_requirements_file, compare_files, create_manifest, create_trace_snapshot, file_entropy, file_info, find_duplicates, generate_password, encode_base64, decode_base64, convert_timestamp, test_regex, redact_text_file, inspect_file_signature, inspect_ip, inspect_url,
    password_feedback, review_trace, scan_secrets, sha256_file, text_stats, validate_json, verify_manifest,
    hash_text, encode_hex, decode_hex, defang_ioc, refang_ioc, extract_iocs, inventory_directory,
    subnet_info, diff_text_files, audit_csv_file, diff_json_files, export_html_report, verify_file_hash, build_parser,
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


class NewUtilityTests(unittest.TestCase):
    def test_file_compare_identical_and_different(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "a.txt", Path(tmp) / "b.txt"
            first.write_text("same", encoding="utf-8")
            second.write_text("same", encoding="utf-8")
            self.assertTrue(compare_files(first, second)["identical"])
            second.write_text("different", encoding="utf-8")
            self.assertFalse(compare_files(first, second)["identical"])

    def test_file_compare_rejects_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "file.txt"
            path.write_text("x", encoding="utf-8")
            with self.assertRaises(ValueError):
                compare_files(path, Path(tmp))

    def test_permission_audit_reports_world_writable_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "shared.txt"
            path.write_text("test", encoding="utf-8")
            if os.name == "posix":
                path.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IWOTH)
                report = audit_permissions(Path(tmp))
                self.assertTrue(report["supported"])
                self.assertTrue(any("World-writable" in item["issue"]
                                    for item in report["findings"]))

    def test_permission_audit_reports_exposed_sensitive_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".env"
            path.write_text("APP_MODE=test", encoding="utf-8")
            if os.name == "posix":
                path.chmod(0o644)
                report = audit_permissions(Path(tmp))
                self.assertTrue(any(item["severity"] == "high"
                                    for item in report["findings"]))


class AddedUtilityTests(unittest.TestCase):
    def test_base64_round_trip(self):
        value = "CyberToolkit sécurité"
        self.assertEqual(decode_base64(encode_base64(value)), value)

    def test_base64_rejects_invalid_input(self):
        with self.assertRaises(ValueError):
            decode_base64("%%%")

    def test_regex_tester_returns_match_positions(self):
        result = test_regex(r"\d+", "abc123def")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["matches"][0]["start"], 3)

    def test_regex_tester_rejects_invalid_pattern(self):
        with self.assertRaises(ValueError):
            test_regex("(", "sample")

    def test_timestamp_conversion(self):
        self.assertEqual(convert_timestamp(0)["utc"], "1970-01-01T00:00:00+00:00")

    def test_entropy_is_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "repeat.bin"
            path.write_bytes(b"A" * 100)
            result = file_entropy(path)
            self.assertEqual(result["entropy_bits_per_byte"], 0.0)

    def test_auth_log_counts_common_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "auth.log"
            path.write_text(
                "Failed password for user from 192.0.2.1\n"
                "Accepted publickey for user from 192.0.2.2\n",
                encoding="utf-8",
            )
            result = audit_auth_log(path)
            self.assertEqual(result["failed_authentication_events"], 1)
            self.assertEqual(result["successful_authentication_events"], 1)

    def test_redaction_preview_does_not_change_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.txt"
            original = 'API_KEY = "abcdefghijklmnop1234"'
            path.write_text(original, encoding="utf-8")
            result = redact_text_file(path)
            self.assertEqual(result["redactions"], 1)
            self.assertIn("[REDACTED]", result["preview"])
            self.assertEqual(path.read_text(encoding="utf-8"), original)


class IOCAndInventoryTests(unittest.TestCase):
    def test_hash_text_known_sha256(self):
        self.assertEqual(
            hash_text("hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        )

    def test_hex_round_trip_and_invalid_input(self):
        self.assertEqual(decode_hex(encode_hex("sécurité")), "sécurité")
        with self.assertRaises(ValueError):
            decode_hex("zz")

    def test_defang_and_refang_round_trip(self):
        original = "https://example.com/path"
        self.assertEqual(refang_ioc(defang_ioc(original)), original)

    def test_extract_iocs_finds_and_validates_indicators(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.txt"
            path.write_text(
                "Visit https://example.com/login and contact analyst@example.org\n"
                "IPs: 192.0.2.10 and 999.999.999.999\n"
                + "SHA256: " + "a" * 64,
                encoding="utf-8",
            )
            result = extract_iocs(path)
            self.assertIn("192.0.2.10", result["indicators"]["ipv4"])
            self.assertNotIn("999.999.999.999", result["indicators"]["ipv4"])
            self.assertIn("https://example.com/login", result["indicators"]["url"])
            self.assertIn("analyst@example.org", result["indicators"]["email"])
            self.assertIn("a" * 64, result["indicators"]["sha256"])

    def test_inventory_directory_writes_no_target_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "project"
            root.mkdir()
            (root / "note.txt").write_text("hello", encoding="utf-8")
            output = Path(tmp) / "inventory.json"
            result = inventory_directory(root, output)
            self.assertEqual(result["total_files"], 1)
            self.assertEqual(result["files"][0]["path"], "note.txt")
            self.assertFalse(output.exists())


class MoreUtilityTests(unittest.TestCase):
    def test_subnet_info_ipv4(self):
        result = subnet_info("192.168.1.23/24")
        self.assertEqual(result["network"], "192.168.1.0/24")
        self.assertEqual(result["usable_hosts"], 254)

    def test_subnet_info_rejects_invalid_network(self):
        with self.assertRaises(ValueError):
            subnet_info("not-a-network")

    def test_text_diff_finds_added_and_removed_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "a.txt", Path(tmp) / "b.txt"
            first.write_text("one\ntwo\n", encoding="utf-8")
            second.write_text("one\nthree\n", encoding="utf-8")
            result = diff_text_files(first, second)
            self.assertFalse(result["identical"])
            self.assertEqual(result["added_lines"], 1)
            self.assertEqual(result["removed_lines"], 1)

    def test_csv_audit_finds_inconsistent_rows_and_duplicate_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data.csv"
            path.write_text("name,name,age\nAlice,Smith,17\nBob,18\n", encoding="utf-8")
            result = audit_csv_file(path)
            self.assertEqual(result["columns"], 3)
            self.assertTrue(result["inconsistent_rows"])
            self.assertTrue(any("Duplicate" in item for item in result["findings"]))


class ConfigAuditTests(unittest.TestCase):
    def test_json_config_flags_debug_default_secret_and_tls(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text(json.dumps({
                "debug": True, "api_key": "changeme",
                "tls_verify": False, "host": "127.0.0.1"
            }), encoding="utf-8")
            report = audit_config_file(path)
            self.assertEqual(report["format"], "JSON")
            self.assertEqual(len(report["findings"]), 3)
            self.assertEqual({item["severity"] for item in report["findings"]},
                             {"medium", "high"})

    def test_ini_config_flags_wildcard_listener(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "service.ini"
            path.write_text("[server]\nhost = 0.0.0.0\n", encoding="utf-8")
            report = audit_config_file(path)
            self.assertEqual(report["format"], "INI")
            self.assertEqual(report["findings"][0]["severity"], "medium")

    def test_config_audit_rejects_unsupported_and_invalid_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.yaml"
            path.write_text("debug: true", encoding="utf-8")
            with self.assertRaises(ValueError):
                audit_config_file(path)
            path = Path(tmp) / "broken.json"
            path.write_text("{bad", encoding="utf-8")
            with self.assertRaises(ValueError):
                audit_config_file(path)

class RequirementsAuditTests(unittest.TestCase):
    def test_requirements_audit_flags_unpinned_direct_and_editable_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "requirements.txt"
            path.write_text(
                "requests==2.32.3\\nflask\\nexample==1.*\\n"
                "demo @ https://example.invalid/demo.whl\\n-e ./local-package\\n",
                encoding="utf-8",
            )
            report = audit_requirements_file(path)
            self.assertEqual(report["packages_checked"], 3)
            self.assertEqual(len(report["findings"]), 4)
            self.assertTrue(any("no version constraint" in item["issue"]
                                for item in report["findings"]))
            self.assertTrue(any("Wildcard" in item["issue"]
                                for item in report["findings"]))
            self.assertEqual(sum(item["severity"] == "high"
                                 for item in report["findings"]), 2)

    def test_requirements_audit_notes_nested_files_and_http_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "requirements.txt"
            path.write_text(
                "-r base.txt\\n--index-url http://packages.example.invalid/simple\\n",
                encoding="utf-8",
            )
            report = audit_requirements_file(path)
            self.assertEqual(len(report["findings"]), 2)
            self.assertTrue(any(item["severity"] == "high"
                                for item in report["findings"]))

    def test_requirements_audit_rejects_symlink_and_invalid_encoding(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target, link = base / "real.txt", base / "link.txt"
            target.write_text("requests==2.32.3", encoding="utf-8")
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks unavailable")
            with self.assertRaises(ValueError):
                audit_requirements_file(link)
            invalid = base / "invalid.txt"
            invalid.write_bytes(bytes([255]))
            with self.assertRaises(ValueError):
                audit_requirements_file(invalid)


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


class ExtraUtilityTests(unittest.TestCase):
    def test_duplicate_finder_groups_identical_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "one.txt").write_text("same", encoding="utf-8")
            (root / "two.txt").write_text("same", encoding="utf-8")
            (root / "three.txt").write_text("different", encoding="utf-8")
            self.assertEqual(find_duplicates(root), [["one.txt", "two.txt"]])

    def test_duplicate_finder_empty_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(find_duplicates(Path(tmp)), [])

    def test_json_validator_valid_and_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data.json"
            path.write_text('{"ok": true}', encoding="utf-8")
            self.assertEqual(validate_json(path)["type"], "object")
            path.write_text('{"broken":', encoding="utf-8")
            result = validate_json(path)
            self.assertFalse(result["valid"])
            self.assertEqual(result["line"], 1)

    def test_text_stats_counts_utf8_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "text.txt"
            path.write_text("Bonjour monde\nété", encoding="utf-8")
            result = text_stats(path)
            self.assertEqual(result["words"], 3)
            self.assertEqual(result["lines"], 2)
            self.assertGreater(result["bytes"], result["characters"])

    def test_folder_audit_summarizes_files_and_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "one.txt").write_text("same", encoding="utf-8")
            (root / "two.txt").write_text("same", encoding="utf-8")
            report = audit_directory(root)
            self.assertEqual(report["summary"]["files"], 2)
            self.assertEqual(report["summary"]["total_bytes"], 8)
            self.assertEqual(report["duplicate_groups"], [["one.txt", "two.txt"]])

    def test_manifest_rejects_parent_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "target"
            root.mkdir()
            manifest = Path(tmp) / "bad.json"
            manifest.write_text(json.dumps({
                "format": "cybertoolkit-manifest", "version": 1,
                "files": {"../outside.txt": "0" * 64}
            }), encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_manifest(root, manifest)




class FileArtifactTests(unittest.TestCase):
    def test_signature_detects_pdf_and_extension_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "unexpected.bin"
            path.write_bytes(b"%PDF-1.7 sample")
            result = inspect_file_signature(path)
            self.assertEqual(result["detected_type"], "PDF document")
            self.assertTrue(result["extension_mismatch"])

    def test_signature_unknown_is_not_marked_as_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mystery.dat"
            path.write_bytes(b"not a known signature")
            result = inspect_file_signature(path)
            self.assertEqual(result["detected_type"], "Unknown / unsupported signature")
            self.assertIn("not safe", result["note"])

    def test_archive_audit_does_not_extract_and_detects_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = Path(tmp) / "sample.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("../outside.txt", "payload")
                archive.writestr("docs/readme.txt", "hello")
            result = audit_archive(archive_path)
            self.assertFalse(result["safe_to_extract"])
            self.assertTrue(any(item["issue"] == "Unsafe archive path"
                                for item in result["findings"]))
            self.assertFalse((Path(tmp).parent / "outside.txt").exists())

    def test_archive_audit_respects_entry_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = Path(tmp) / "many.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("a.txt", "a")
                archive.writestr("b.txt", "b")
            result = audit_archive(archive_path, max_entries=1)
            self.assertFalse(result["safe_to_extract"])
            self.assertTrue(any(item["issue"] == "Entry-count limit exceeded"
                                for item in result["findings"]))

    def test_archive_audit_accepts_simple_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = Path(tmp) / "simple.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("readme.txt", "hello")
            result = audit_archive(archive_path)
            self.assertTrue(result["safe_to_extract"])
            self.assertEqual(result["entries"], 1)

    def test_archive_audit_flags_duplicate_member_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = Path(tmp) / "duplicate.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("config.txt", "first")
                archive.writestr("config.txt", "second")
            result = audit_archive(archive_path)
            self.assertTrue(any(item["issue"] == "Duplicate archive member name"
                                for item in result["findings"]))

    def test_archive_audit_flags_symbolic_link_entries(self):
        import stat
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = Path(tmp) / "symlink.zip"
            info = zipfile.ZipInfo("shortcut")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr(info, "../outside.txt")
            result = audit_archive(archive_path)
            self.assertFalse(result["safe_to_extract"])
            self.assertTrue(any(item["issue"] == "Symbolic link entry"
                                for item in result["findings"]))

    def test_archive_audit_rejects_non_positive_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = Path(tmp) / "simple.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("readme.txt", "hello")
            with self.assertRaises(ValueError):
                audit_archive(archive_path, max_entries=0)


class CyberTraceTests(unittest.TestCase):
    def test_trace_detects_added_modified_and_removed_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "workspace"
            root.mkdir()
            (root / "keep.txt").write_text("before", encoding="utf-8")
            (root / "gone.txt").write_text("remove me", encoding="utf-8")
            snapshot_path = base / "trace.json"
            snapshot = create_trace_snapshot(root, snapshot_path)
            snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")
            (root / "keep.txt").write_text("after", encoding="utf-8")
            (root / "gone.txt").unlink()
            (root / "new.py").write_text("print('hello')", encoding="utf-8")
            report = review_trace(root, snapshot_path)
            self.assertEqual(report["summary"]["added"], 1)
            self.assertEqual(report["summary"]["modified"], 1)
            self.assertEqual(report["summary"]["removed"], 1)
            self.assertGreater(report["risk_score"], 0)
            self.assertEqual(report["risk_level"], "medium")

    def test_trace_rejects_snapshot_for_another_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            first, second = base / "first", base / "second"
            first.mkdir()
            second.mkdir()
            snapshot = base / "trace.json"
            snapshot.write_text(json.dumps(create_trace_snapshot(first, snapshot)), encoding="utf-8")
            with self.assertRaises(ValueError):
                review_trace(second, snapshot)

    def test_trace_flags_sensitive_script_path_with_explanation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "workspace"
            root.mkdir()
            snapshot_path = base / "trace.json"
            snapshot_path.write_text(json.dumps(create_trace_snapshot(root, snapshot_path)), encoding="utf-8")
            (root / ".env").write_text("APP_MODE=dev", encoding="utf-8")
            report = review_trace(root, snapshot_path)
            self.assertGreaterEqual(report["risk_score"], 25)
            event = report["events"][0]
            self.assertIn("sensitive", " ".join(event["reasons"]).lower())

    def test_trace_rejects_windows_parent_path_in_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "workspace"
            root.mkdir()
            snapshot = base / "trace.json"
            data = create_trace_snapshot(root, snapshot)
            data["files"] = {"..\\outside.txt": {"sha256": "0" * 64}}
            snapshot.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ValueError):
                review_trace(root, snapshot)

    def test_trace_clean_folder_has_zero_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "workspace"
            root.mkdir()
            (root / "readme.txt").write_text("hello", encoding="utf-8")
            snapshot_path = base / "trace.json"
            snapshot_path.write_text(json.dumps(create_trace_snapshot(root, snapshot_path)), encoding="utf-8")
            report = review_trace(root, snapshot_path)
            self.assertEqual(report["risk_score"], 0)
            self.assertEqual(report["risk_level"], "none")


class SecretScanTests(unittest.TestCase):
    def test_detects_token_without_printing_secret_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sample.env").write_text("API_KEY = 'abcdefghijklmnop1234'\n", encoding="utf-8")
            findings = scan_secrets(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["type"], "Generic API token")

    
    def test_json_diff_reports_nested_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "a.json", Path(tmp) / "b.json"
            first.write_text('{"user":{"name":"A","age":15},"items":[1]}', encoding="utf-8")
            second.write_text('{"user":{"name":"B"},"items":[1,2]}', encoding="utf-8")
            result = diff_json_files(first, second)
            self.assertEqual(result["added"], 1)
            self.assertEqual(result["removed"], 1)
            self.assertEqual(result["modified"], 1)

    def test_json_diff_rejects_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "a.json", Path(tmp) / "b.json"
            first.write_text("{bad", encoding="utf-8")
            second.write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                diff_json_files(first, second)

    def test_html_report_escapes_untrusted_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, output = Path(tmp) / "report.json", Path(tmp) / "report.html"
            source.write_text('{"message":"<script>alert(1)</script>"}', encoding="utf-8")
            export_html_report(source, output)
            html = output.read_text(encoding="utf-8")
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertIn("&lt;script&gt;", html)

    def test_json_diff_escapes_pointer_path_segments(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "a.json", Path(tmp) / "b.json"
            first.write_text('{"a.b":1,"a":{"b":2},"x/y":3,"x~y":4}', encoding="utf-8")
            second.write_text('{"a.b":1,"a":{"b":2},"x/y":3,"x~y":5}', encoding="utf-8")
            result = diff_json_files(first, second)
            self.assertEqual(result["modified"], 1)
            self.assertEqual(result["changes"][0]["path"], "$/x~0y")

    def test_hash_verification_matches_and_rejects_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.txt"
            path.write_text("hello", encoding="utf-8")
            expected = sha256_file(path)
            self.assertTrue(verify_file_hash(path, expected)["matches"])
            self.assertFalse(verify_file_hash(path, "0" * 64)["matches"])

    def test_hash_verification_rejects_bad_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.txt"
            path.write_text("hello", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_file_hash(path, "not-a-digest")

    def test_hash_verification_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target, link = base / "target.txt", base / "link.txt"
            target.write_text("hello", encoding="utf-8")
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks unavailable")
            with self.assertRaises(ValueError):
                verify_file_hash(link, sha256_file(target))

    def test_cli_parser_exposes_new_commands(self):
        help_text = build_parser().format_help()
        for command in ("hash-verify", "json-diff", "report-html", "trace-review", "config-audit", "requirements-audit"):
            with self.subTest(command=command):
                self.assertIn(command, help_text)

if __name__ == "__main__":
    unittest.main()
