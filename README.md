# CyberToolkit

<p align="center">
  <strong>CYBERTOOLKIT</strong><br>
  <em>A local-first defensive security workbench for curious beginners.</em>
</p>

<p align="center">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Dependencies" src="https://img.shields.io/badge/runtime%20dependencies-none-2ea44f">
  <img alt="Security approach" src="https://img.shields.io/badge/design-offline--first-6f42c1">
  <img alt="Version" src="https://img.shields.io/badge/version-0.2.0-555">
</p>

CyberToolkit is a small Python workbench for learning practical defensive-security concepts. It combines password utilities, file integrity checks, basic network-address parsing, and local text-file hygiene checks. It is designed to be understandable, testable, and safe to run on your own machine.

## ✦ Feature overview

| Tool | What it does |
|---|---|
| `dashboard` | Opens a guided terminal menu. |
| `password-check` | Gives basic password-length and character-group feedback; input stays hidden. |
| `password-generate` | Generates a random password using Python's secure `secrets` module. |
| `hash-file` | Calculates a file's SHA-256 digest. |
| `file-info` | Displays size, extension, modification time, and SHA-256. |
| `hash-dir` | Creates a JSON SHA-256 manifest for a directory. |
| `verify-manifest` | Detects added, missing, and modified files against a manifest. |
| `ip-info` | Describes an IPv4/IPv6 address using the local standard library. |
| `url-check` | Flags a few URL hygiene issues without opening the URL. |
| `secret-scan` | Looks for common secret-like patterns in local text files. |

## ✦ Quick start

**Requirements:** Python 3.10+, no third-party runtime dependencies.

```bash
git clone https://github.com/seren1tyy-dev/CyberToolkit.git
cd CyberToolkit
python cybertoolkit.py --help
python cybertoolkit.py dashboard
```

You can also install the command with pip:

```bash
python -m pip install .
cybertoolkit --help
```

## ✦ Examples

### Password tools

```bash
python cybertoolkit.py password-check
python cybertoolkit.py password-generate --length 24
```

The strength check is educational only: it does not query breach databases or estimate real-world cracking time. Use a password manager and unique passwords.

### File integrity

Create a baseline manifest:

```bash
python cybertoolkit.py hash-dir ./important-folder --output baseline.json
```

Verify it later:

```bash
python cybertoolkit.py verify-manifest ./important-folder baseline.json
```

The report separates added, missing, and modified files. The manifest is a baseline, not a signature: store it somewhere an attacker cannot silently replace alongside the monitored directory. Symlinks and common generated directories are skipped.

### File information

```bash
python cybertoolkit.py file-info ./download.zip
python cybertoolkit.py hash-file ./download.zip
```

A matching hash is useful only when compared with a trusted reference. Hashing does not prove that a file is harmless.

### IP and URL inspection

```bash
python cybertoolkit.py ip-info 192.168.1.10
python cybertoolkit.py url-check https://example.com
python cybertoolkit.py url-check http://localhost:8080
```

These checks are offline parsing helpers. They do not perform DNS lookups, contact hosts, locate people, follow redirects, or decide whether a website is malicious.

### Local secret-pattern scan

```bash
python cybertoolkit.py secret-scan ./my-project
```

The scanner reports file, line, and pattern type—not the matched value. It is a lightweight heuristic, may miss secrets, and can produce false positives. Review findings locally and rotate any credential that may have been exposed.

## ✦ Tests

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs the unit tests across Python 3.10–3.13 on pushes and pull requests.

## ✦ Project layout

```text
CyberToolkit/
├── .github/workflows/tests.yml
├── tests/
│   └── test_cybertoolkit.py
├── cybertoolkit.py
├── README.md
├── CONTRIBUTING.md
├── SECURITY.md
├── pyproject.toml
└── .gitignore
```

## ✦ Design principles

- **Local-first:** no telemetry and no network calls in the tools.
- **Small dependencies footprint:** Python standard library only at runtime.
- **Transparent limitations:** heuristic results are never presented as security guarantees.
- **Defensive scope:** intended for systems and files you own or are authorized to assess.

## ✦ Roadmap

- [x] Password generation and basic feedback
- [x] SHA-256 file hashing
- [x] IP and URL parsing helpers
- [x] Directory integrity manifests
- [x] Local secret-pattern scanning
- [x] Unit tests and CI workflow
- [ ] Optional richer terminal styling
- [ ] Exportable human-readable audit reports
- [ ] More robust configuration and dependency checks

## Contributing

Suggestions and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) before contributing.

## Security

For responsible vulnerability reporting, see [SECURITY.md](SECURITY.md).

## License

No license has been added. Standard copyright applies; reuse is not automatically granted.
