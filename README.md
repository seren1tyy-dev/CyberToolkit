# CyberToolkit

<p align="center">
  <strong>CYBERTOOLKIT</strong><br>
  <em>A local-first defensive security and developer utility workbench.</em>
</p>

<p align="center">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Runtime dependencies" src="https://img.shields.io/badge/runtime%20dependencies-none-2ea44f">
  <img alt="Privacy" src="https://img.shields.io/badge/privacy-local--only-6f42c1">
  <img alt="Version" src="https://img.shields.io/badge/version-0.4.0-555">
  <a href="https://github.com/seren1tyy-dev/CyberToolkit/actions"><img alt="Tests" src="https://github.com/seren1tyy-dev/CyberToolkit/actions/workflows/tests.yml/badge.svg"></a>
</p>

CyberToolkit is a beginner-friendly command-line workbench for learning defensive security and useful file-inspection workflows. It is intentionally **local-first**: its tools do not contact remote hosts, upload files, or send telemetry.

## At a glance

| Area | Commands | Purpose |
|---|---|---|
| Passwords | `password-check`, `password-generate` | Local feedback and secure random generation |
| File integrity | `hash-file`, `hash-dir`, `verify-manifest` | SHA-256 fingerprints and change detection |
| File inspection | `file-info`, `duplicates` | Metadata and identical-file discovery |
| Network concepts | `ip-info`, `url-check` | Offline IP and URL parsing |
| Project hygiene | `secret-scan` | Find common secret-like patterns in local text |
| Developer utilities | `json-check`, `text-stats` | Validate JSON and inspect text files |
| Auditing | `folder-audit`, `trace-init`, `trace-review` | Hygiene report and explainable change timeline |\n| File safety | `file-signature`, `archive-audit` | Signature mismatch and ZIP metadata inspection |
| Environment | `system-info`, `dashboard`, `gui` | Runtime summary, terminal menu and desktop interface |

## Quick start

Requirements: Python 3.10 or newer. No third-party runtime dependencies.

```bash
git clone https://github.com/seren1tyy-dev/CyberToolkit.git
cd CyberToolkit
python cybertoolkit.py --help
python cybertoolkit.py dashboard
python cybertoolkit.py gui
```

Optional installation:

```bash
python -m pip install .
cybertoolkit --help
```

## Tools and examples

### Password utilities

```bash
python cybertoolkit.py password-check
python cybertoolkit.py password-generate --length 24
```

The password check is educational feedback, not a crack-time estimator or breach-database lookup. The generator uses Python's `secrets` module. Store generated passwords in a reputable password manager.

### Integrity and file inspection

```bash
python cybertoolkit.py hash-file ./archive.zip
python cybertoolkit.py file-info ./archive.zip
python cybertoolkit.py hash-dir ./important-folder --output baseline.json
python cybertoolkit.py verify-manifest ./important-folder baseline.json
python cybertoolkit.py duplicates ./downloads
```

Directory manifests record SHA-256 digests and can later identify added, removed, or changed files. Duplicate detection groups byte-identical files; it never deletes or changes anything. `folder-audit` combines a file summary, duplicate groups, and possible secret-pattern matches into a JSON report. Symlinks and common generated folders are skipped. Keep integrity manifests somewhere separate from the directory being monitored: a manifest is not a digital signature.

### Offline IP and URL inspection

```bash
python cybertoolkit.py ip-info 192.168.1.10
python cybertoolkit.py url-check https://example.com
python cybertoolkit.py url-check http://localhost:8080
```

These commands parse input locally. They do not perform DNS lookups, open URLs, contact IP addresses, follow redirects, locate people, or determine whether a destination is malicious.

### Local project hygiene

```bash
python cybertoolkit.py secret-scan ./my-project
python cybertoolkit.py json-check ./config.json
python cybertoolkit.py text-stats ./notes.txt
python cybertoolkit.py system-info
python cybertoolkit.py folder-audit ./my-project --output audit.json
```

The secret scanner reports only file, line, and pattern category—not the matched value. It is heuristic, can miss credentials, and can produce false positives. If a real credential may have been exposed, rotate it. Avoid scanning folders you are not authorized to inspect. The signature inspector checks a small list of magic bytes and never declares unknown files safe. The ZIP auditor reads archive metadata only; it never extracts content.

## Interfaces

- `python cybertoolkit.py dashboard` opens the interactive terminal menu. Select a tool, enter its arguments, and type `back` to return to the menu.
- `python cybertoolkit.py gui` opens the optional dark desktop interface built with Tkinter. It lets you select tools, enter arguments, and view output in one window. The password-check input is masked.

Tkinter is part of many standard Python distributions, but may need to be installed separately on some Linux systems. If it is unavailable, the command-line tools remain usable.

## Tests

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs the unit test suite on Python 3.10, 3.11, 3.12, and 3.13 for pushes and pull requests.

## Project structure

```text
CyberToolkit/
├── .github/workflows/tests.yml
├── tests/test_cybertoolkit.py
├── cybertoolkit.py
├── README.md
├── CONTRIBUTING.md
├── SECURITY.md
├── pyproject.toml
└── .gitignore
```

## Principles and limitations

- **Local-only by design:** no telemetry and no network requests from the tools.
- **Small footprint:** Python standard library only at runtime.
- **Defensive scope:** inspect files and input you own or are authorized to assess.
- **Honest output:** heuristics are clues, not security verdicts.
- **No destructive actions:** duplicate detection and scans do not modify target files.

CyberToolkit is a learning project, not a replacement for professional security products, endpoint protection, or a full audit.

## Roadmap

- [x] Password generation and basic feedback
- [x] SHA-256 file and directory integrity tools
- [x] IP and URL offline inspection
- [x] Local secret-pattern scan
- [x] Duplicate-file discovery
- [x] JSON validation and text statistics
- [x] Read-only folder hygiene report export\n- [x] CyberTrace explainable change review\n- [x] File signature inspector and ZIP metadata auditor
- [x] Interactive terminal dashboard
- [x] Optional desktop GUI (Tkinter)
- [x] Unit tests and multi-version CI
- [ ] Optional exportable audit reports
- [ ] Configuration profiles and richer terminal output

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes. For responsible vulnerability reporting, see [SECURITY.md](SECURITY.md).

## License

No license has been added. Standard copyright applies; reuse is not automatically granted.
