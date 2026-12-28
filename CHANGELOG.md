# Changelog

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
