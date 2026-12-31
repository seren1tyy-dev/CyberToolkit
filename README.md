# CyberToolkit

<p align="center">
  <strong>CYBERTOOLKIT</strong><br>
  <em>Local-first defensive security workbench</em>
</p>

<p align="center">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="No runtime dependencies" src="https://img.shields.io/badge/runtime%20dependencies-none-2ea44f">
  <img alt="Local-first" src="https://img.shields.io/badge/privacy-local--first-6f42c1">
  <img alt="Version 0.14.0" src="https://img.shields.io/badge/version-0.14.0-555">
  <a href="https://github.com/seren1tyy-dev/CyberToolkit/actions"><img alt="GitHub Actions" src="https://github.com/seren1tyy-dev/CyberToolkit/actions/workflows/tests.yml/badge.svg"></a>
</p>

CyberToolkit is a Python workbench for learning defensive security, file integrity, and practical developer hygiene. Its tools are designed to work locally: they do not contact remote hosts, upload files, or send telemetry.

## At a glance

| Area | Commands | Purpose |
|---|---|---|
| Passwords | `password-check`, `password-generate` | Local feedback and secure random generation |
| File integrity | `hash-file`, `hash-verify`, `hash-dir`, `verify-manifest` | SHA-256 fingerprints, multi-algorithm verification, and change detection |
| CyberTrace | `trace-init`, `trace-review` | Explainable local change timeline and prioritization |
| File inspection | `file-info`, `file-signature`, `file-compare`, `duplicates`, `inventory` | Metadata, signatures, file comparison, duplicate discovery, and SHA-256 inventory |
| Archive safety | `archive-audit`, `entropy-check` | ZIP metadata and file entropy review |
| Project hygiene | `secret-scan`, `folder-audit`, `permission-audit`, `redact-preview` | Secret detection, safe redaction preview, permission review, and reports |
| Configuration review | `config-audit` | Local JSON/INI checks for risky deployment settings |
| Dependency hygiene | `requirements-audit` | Reviews requirements pins, direct references, and editable installs |
| Developer utilities | `json-check`, `text-stats`, `text-diff`, `csv-audit`, `base64-encode`, `base64-decode`, `hex-encode`, `hex-decode`, `hash-text`, `regex-test`, `timestamp` | File comparison, CSV validation, encoding, hashing, pattern testing, and time conversion |
| Network concepts | `ip-info`, `subnet-info`, `url-check`, `log-audit`, `ioc-extract`, `ioc-defang`, `ioc-refang` | Offline IP/CIDR calculations, URL parsing, local log summaries, and safe IOC handling |\n| Passive web review | `cybertoolkit-web-audit` | DNS resolution, verified TLS handshake, HTTP HEAD security-header review for one authorized public hostname |
| Interfaces | `dashboard`, `gui`, `system-info` | Terminal menu, optional desktop UI, runtime details |

## Quick start

For detailed Windows, macOS, and Linux setup instructions and practical workflows, see the [beginner user guide](docs/USER_GUIDE.md). The [complete command reference](docs/TOOL_REFERENCE.md) explains every tool.

Requirements: Python 3.10 or newer.

```bash
git clone https://github.com/seren1tyy-dev/CyberToolkit.git
cd CyberToolkit
python -m pip install .
cybertoolkit --help
cybertoolkit dashboard
cybertoolkit gui
```

If you prefer not to install it, run commands with `python cybertoolkit.py`.

## Offline IOC extraction\n\nExtract indicators from a local text report without contacting external services. IPv4 and IPv6 addresses are validated, domains are normalized to lowercase, and MD5/SHA-1/SHA-256 hashes are deduplicated. Input is limited to 16 MiB.\n\n```bash\ncybertoolkit-ioc ./incident-notes.txt\n```\n\n## Passive HTTPS posture review\n\nReview DNS resolution, the verified TLS certificate, and common browser security headers for one public hostname you own or are explicitly authorized to assess:\n\n```bash\ncybertoolkit-web-audit example.org\n```\n\nThis performs DNS resolution, one TLS connection to TCP/443, and a single `HEAD /` request. It does not crawl, follow redirects, scan ports, or send exploit payloads. Private, loopback, link-local, and reserved IP destinations are rejected. Only the first resolved public address is checked. Findings are heuristic configuration observations, not proof of vulnerability or security. No credentials or response bodies are collected.\n\nThe output is JSON. Extraction is heuristic: review context before treating a match as an indicator.\n\n## Offline IOC extraction

Extract indicators from a local text report without contacting external services. IPv4 and IPv6 addresses are validated, IPv6 values are normalized, domains are lowercased, and MD5/SHA-1/SHA-256 hashes are deduplicated. Input is limited to 16 MiB.

```bash
cybertoolkit-ioc ./incident-notes.txt
```

The output is JSON. Extraction is heuristic: review context before treating a match as an indicator.

## The original feature: CyberTrace

CyberTrace compares a known local folder baseline with its current state, then creates an ordered, explainable change report. It is built around the question: **what changed, and what should I review first?**

```bash
# Capture a baseline while the folder is in a known-good state
cybertoolkit trace-init ./my-project --output ./baseline.json

# Review changes later; optionally export the full JSON report
cybertoolkit trace-review ./my-project ./baseline.json --output ./review.json
```

CyberTrace reports added, modified, and removed files. It adds context when a change involves a script/executable extension or a sensitive-looking path, and notes possible secret-pattern matches. Each event includes reasons, a file path, and available modification time.

Its 0–100 score is a transparent prioritization heuristic, **not** a probability, malware verdict, or proof of compromise. A legitimate software update may score highly. Store the baseline separately and protect it: anyone able to rewrite the baseline can undermine the comparison. Full methodology and limitations: [docs/CYBERTRACE.md](docs/CYBERTRACE.md).

## Tools and examples

### Password utilities

```bash
cybertoolkit password-check
cybertoolkit password-generate --length 24
```

The password check is educational feedback, not a crack-time estimator or breach-database lookup. The generator uses Python's `secrets` module.

### Integrity and file inspection

```bash
cybertoolkit hash-file ./archive.zip
cybertoolkit hash-verify ./archive.zip EXPECTED_SHA256
cybertoolkit file-info ./archive.zip
cybertoolkit hash-dir ./important-folder --output baseline.json
cybertoolkit verify-manifest ./important-folder baseline.json
cybertoolkit duplicates ./downloads
cybertoolkit file-signature ./download.bin
cybertoolkit file-compare ./original.bin ./copy.bin
```

Manifests use SHA-256 to identify added, removed, and changed files. Duplicate detection never deletes or changes anything. The signature inspector checks a small list of file magic bytes; an unknown signature does not mean a file is safe.

### Archive inspection

```bash
cybertoolkit archive-audit ./download.zip --max-entries 5000 --max-uncompressed-mb 250
```

The ZIP auditor checks metadata for path traversal and absolute paths, symbolic-link entries, duplicate member names, unusually high compression ratios, encrypted members, and size/count thresholds. It never extracts files. Non-positive size/count limits are rejected. It is not a malware scanner, and a clean report is not a guarantee that an archive is safe.

### Local project hygiene

```bash
cybertoolkit secret-scan ./my-project
cybertoolkit folder-audit ./my-project --output audit.json
cybertoolkit json-check ./config.json
cybertoolkit text-stats ./notes.txt
cybertoolkit base64-encode "hello world"
cybertoolkit base64-decode aGVsbG8=
cybertoolkit regex-test "[0-9]+" "order 123"
cybertoolkit timestamp 1700000000
cybertoolkit system-info
cybertoolkit permission-audit ./my-project --output permissions.json
cybertoolkit redact-preview ./config.txt
cybertoolkit log-audit ./auth.log
cybertoolkit entropy-check ./download.bin
cybertoolkit ioc-extract ./sample-report.txt
cybertoolkit ioc-defang https://example.com/path
cybertoolkit ioc-refang hxxps://example[.]com/path
cybertoolkit hash-text "hello world" --algorithm sha256
cybertoolkit hex-encode "hello world"
cybertoolkit hex-decode "68656c6c6f20776f726c64"
cybertoolkit inventory ./my-project --output inventory.json
cybertoolkit subnet-info 192.168.1.0/24
cybertoolkit text-diff ./before.txt ./after.txt
cybertoolkit csv-audit ./dataset.csv
cybertoolkit json-diff ./config-before.json ./config-after.json
cybertoolkit report-html ./audit.json --output ./audit.html
cybertoolkit config-audit ./settings.json
cybertoolkit requirements-audit ./requirements.txt
```

The permission auditor checks POSIX file mode bits for world-writable files and group/world-readable sensitive-looking files; it is read-only and reports that detailed checks are unavailable on non-POSIX platforms. `file-compare` compares two regular files using size and SHA-256 without changing either file. `hash-verify` checks a file against a supplied SHA-256, SHA-384, SHA-512, or SHA3-256 digest and never changes the file.

`entropy-check` reports Shannon byte entropy as a triage hint, not a malware verdict. `log-audit` counts common SSH/PAM-style authentication messages offline; log formats vary. `redact-preview` prints a heuristic redacted preview and never changes the original file. Base64 is encoding, not encryption. `regex-test` runs a pattern against supplied sample text; avoid untrusted pathological expressions.

`subnet-info` calculates network address, broadcast address, prefix, and host counts locally without scanning a network. `text-diff` creates a unified diff for two bounded UTF-8 files. `csv-audit` checks duplicate headers, blank rows, and inconsistent column counts. `json-diff` compares nested JSON values by path and reports added, removed, and modified values. `report-html` converts a local JSON report into a self-contained HTML page; all values are HTML-escaped before rendering. `config-audit` reviews JSON and INI-style files for a small set of risky settings such as enabled debug mode, placeholder credentials, disabled TLS verification, and wildcard network listeners. It is heuristic and does not print credential values. `requirements-audit` checks a Python requirements file for unpinned packages, wildcard pins, direct references, editable installs, and insecure HTTP package indexes. It does not check CVEs or contact package registries.

`ioc-extract` searches a local text file for IP addresses, URLs, domains, email addresses, and SHA-256-like strings; results are pattern matches, not verified threat intelligence, and are not contacted. `ioc-defang` and `ioc-refang` help safely share indicators in reports. `hash-text` hashes UTF-8 input; `hex-encode` and `hex-decode` convert UTF-8 text. `inventory` writes a JSON file listing relative paths, sizes, modification times, and SHA-256 digests.

The secret scanner reports only file, line, and pattern category—not the matched secret value. It is heuristic, can miss credentials, and can produce false positives. If a real credential may have been exposed, rotate it. Inspect only files you own or are authorized to assess.

### Offline IP and URL inspection

```bash
cybertoolkit ip-info 192.168.1.10
cybertoolkit url-check https://example.com
```

These commands parse input locally. They do not perform DNS lookups, open URLs, contact IP addresses, follow redirects, or determine whether a destination is malicious.

## Interfaces

- `cybertoolkit dashboard` opens the numbered terminal menu.
- `cybertoolkit gui` opens the optional dark desktop interface built with Tkinter. It provides tool selection, an argument field, and an output panel. Password-check input is masked.
- `cybertoolkit --help` and `cybertoolkit COMMAND --help` show available options.

Tkinter may need to be installed separately on some Linux distributions. The CLI remains available without it.

## Tests and development

```bash
python -m unittest discover -s tests -v
python -m compileall -q cybertoolkit.py tests
```

GitHub Actions runs compilation, unit tests, and CLI smoke checks on Python 3.10–3.14 for pushes and pull requests. The status badge reflects the automated workflow. The project has no third-party runtime dependencies.

## Project structure

```text
CyberToolkit/
├── .github/workflows/tests.yml
├── .github/workflows/codeql.yml
├── docs/CYBERTRACE.md
├── docs/USER_GUIDE.md
├── docs/TOOL_REFERENCE.md
├── tests/test_cybertoolkit.py
├── cybertoolkit.py
├── README.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
└── pyproject.toml
```

## Principles and limitations

- Local-first: no telemetry or network requests from the tools.
- Read-only inspection: scanners and archive checks do not modify target content.
- Explainable heuristics: findings include their reason and limitations.
- Defensive scope: use only on files and systems you own or are authorized to inspect.
- Not a replacement for endpoint protection, forensic tooling, or a professional security audit.

## Roadmap

- [x] Password utilities, hashing, manifests, IP and URL parsing
- [x] Secret-pattern scanner, duplicate finder, JSON and text utilities
- [x] Desktop and terminal interfaces
- [x] CyberTrace explainable change review
- [x] File signature and ZIP metadata inspection
- [x] File-to-file SHA-256 comparison and POSIX permission audit
- [x] Entropy triage, Base64 utilities, regex tester, timestamp conversion
- [x] Authentication log summary and secret redaction preview
- [x] IOC extraction/defanging, text hashing, hex conversion, and directory inventory
- [x] Offline subnet calculator, text diff, and CSV structure auditor
- [x] Nested JSON diff and standalone, HTML-escaped report export
- [x] JSON/INI configuration risk review
- [x] Python requirements dependency-hygiene review
- [x] Unit tests and multi-version CI
- [ ] Signed baselines and configurable ignore rules
- [ ] Desktop timeline filtering and export profiles
- [ ] Optional scheduled local snapshots

## Contributing, security, and license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). No license has been added; standard copyright applies and reuse is not automatically granted.


## CyberToolkit Plus · v0.13.0

The optional `cybertoolkit-plus` command adds a desktop dashboard, passive domain OSINT, classic Ethernet PCAP summaries, local password feedback, a local IOC store, a small plugin API, and an interactive beginner guide.

```bash
cybertoolkit-plus dashboard
cybertoolkit-plus osint-domain example.org
cybertoolkit-plus pcap-analyze capture.pcap --output report.json
cybertoolkit-plus password-lab
cybertoolkit-plus intel-add domain example.org --source training
cybertoolkit-plus intel-list
cybertoolkit-plus intel-correlate sample.log
cybertoolkit-plus plugins-list
cybertoolkit-plus docs
```

See [the CyberToolkit Plus beginner guide](docs/PLUS_GUIDE.md) for examples, format limits, plugin development, and safety notes. The original `cybertoolkit` CLI remains available.

**Scope:** domain lookup uses the system resolver only; PCAP analysis is offline and supports classic Ethernet PCAP; password feedback is heuristic and not a breach check; IOC correlation is local literal matching. Plugins are executable Python and must be trusted.
