# Changelog

## 0.14.0

- Added `cybertoolkit-triage` for chunked multi-algorithm local file hashing.
- Added deterministic SHA-256 directory manifests and read-only added/removed/modified verification.
- Added offline authentication-log triage for common authentication events and repeated source-address review alerts.
- Added JSON/CSV report export, bounded inputs, symlink rejection, regression tests, and beginner documentation.


## 0.13.0

- Added optional `cybertoolkit-plus` companion CLI.
- Added a dark Tkinter dashboard with local statistics and recent activity.
- Added passive domain OSINT using the system DNS resolver only.
- Added bounded offline classic Ethernet PCAP analysis.
- Added local password-strength feedback with hidden terminal input and no password retention.
- Added a local threat-indicator store and text correlation for IPs, domains, URLs and hashes.
- Added a minimal local Python plugin registry and beginner documentation.
- Added unit tests for input validation, PCAP boundaries, indicators and plugins.
- Preserved the original `cybertoolkit` command.


## 0.12.0

- Added `requirements-audit` for Python dependency pinning, direct references, editable installs, and insecure package indexes.
- Added regression coverage for common requirements-file hygiene issues and unsafe file inputs.
- Fixed HTML report source-name escaping to use the standard imported HTML module.
- Corrected command documentation and CI smoke-check formatting.

## 0.11.0

- Added read-only JSON/INI configuration review for debug mode, placeholder credentials, TLS verification, and wildcard listeners.
- Integrated configuration review into CLI, terminal dashboard, and desktop interface.
- Added tests for valid and invalid configuration inputs.

## 0.9.0

- Added nested JSON document comparison with path-based added/removed/modified findings.
- Added a self-contained HTML report exporter with HTML escaping and bounded local input.
- Integrated both tools into the CLI, terminal dashboard, and desktop interface.
- Added regression tests for JSON changes, invalid input, and HTML injection resistance.


## 0.8.0

- Added an offline IPv4/IPv6 CIDR calculator with network and host details.
- Added a unified text diff tool for bounded UTF-8 files.
- Added a CSV structure auditor for duplicate headers, blank rows, and inconsistent column counts.
- Integrated the tools into CLI, terminal dashboard, and desktop GUI, with unit tests.


## 0.7.0

- Added local IOC-like string extraction for IPv4 addresses, URLs, domains, email addresses, and SHA-256 strings.
- Added IOC defanging/refanging helpers for safer indicator sharing.
- Added UTF-8 text hashing, hexadecimal encoding/decoding, and detailed directory inventory export.
- Integrated the new tools into CLI, terminal dashboard, and desktop GUI, with regression tests.


## 0.6.0

- Added local file entropy estimation for triage (not a malware verdict).
- Added Base64 UTF-8 encode/decode helpers, a regex tester, and Unix timestamp conversion.
- Added offline authentication-log event summaries and a non-destructive secret redaction preview.
- Added CLI, terminal dashboard, desktop GUI entries, and unit tests for the new utilities.


## 0.5.0

- Added read-only file comparison using size and SHA-256.
- Added a POSIX permission auditor for world-writable files and exposed sensitive-looking files.
- Added CLI, terminal dashboard, and desktop GUI entries for the new tools.
- Added regression tests for identical/different files and risky permission bits.

## 0.4.0

- Introduced CyberTrace baseline capture and explainable folder-change review.
- Added file-signature inspection for a curated set of common formats.
- Added metadata-only ZIP archive auditing for suspicious paths and compression anomalies.
- Added tests for trace changes, signature mismatches, and archive path traversal.
- Improved package build metadata and installation configuration.
- Reworked project documentation around defensive use and tool limitations.

## 0.3.0

- Added local IP and URL inspection, directory integrity manifests, duplicate discovery, JSON validation, text statistics, folder reports, and a Tkinter desktop interface.


### Archive audit hardening

- Detect symbolic-link entries and duplicate member names in ZIP archives.
- Reject non-positive inspection limits.
- Treat UNC-style absolute paths as unsafe archive paths.
- Add regression tests for these cases.
