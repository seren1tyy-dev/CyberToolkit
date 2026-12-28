# CyberToolkit

A beginner-friendly, local-first collection of cybersecurity learning utilities written in Python. The project is designed to make basic defensive concepts understandable through small, testable command-line tools.

## Features

| Command | Purpose |
| --- | --- |
| `password-check` | Gives basic length and character-variety feedback. Input is hidden and never transmitted. |
| `password-generate` | Generates random passwords using Python's cryptographically secure `secrets` module. |
| `hash-file` | Calculates a local file's SHA-256 digest for integrity comparison. |
| `ip-info` | Describes an IPv4 or IPv6 address using Python's offline IP address parser. |
| `url-check` | Flags a few URL hygiene issues without opening or contacting the URL. |

## Requirements

- Python 3.10 or newer
- No third-party runtime dependencies

## Getting started

```bash
git clone https://github.com/seren1tyy-dev/CyberToolkit.git
cd CyberToolkit
python cybertoolkit.py --help
```

## Usage

### Check a password

```bash
python cybertoolkit.py password-check
```

This is a basic educational check. It does not check breach databases, estimate real-world crack time, or replace a password manager.

### Generate a password

```bash
python cybertoolkit.py password-generate --length 24
```

Store generated passwords safely in a password manager and never reuse passwords across services.

### Hash a file

```bash
python cybertoolkit.py hash-file ./example.txt
```

Compare the digest with a value from a trusted source. A hash alone does not prove that a file is safe.

### Inspect an IP address

```bash
python cybertoolkit.py ip-info 192.168.1.1
python cybertoolkit.py ip-info 2001:4860:4860::8888
```

The result is based on Python's local `ipaddress` module. It does not identify a person, device owner, or physical location.

### Check a URL without visiting it

```bash
python cybertoolkit.py url-check https://example.com
python cybertoolkit.py url-check http://localhost:8080
```

This only parses the text of the URL and reports a few hygiene warnings. It does not resolve DNS, follow redirects, download content, or determine whether a website is malicious.

## Run tests

```bash
python -m unittest discover -s tests -v
```

GitHub Actions also runs the test suite on Python 3.10, 3.11, 3.12, and 3.13 for pushes and pull requests.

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

## Responsible use

These utilities are intended for learning and defensive use. Only assess systems and data you own or are explicitly authorized to test. CyberToolkit does not perform network scanning, exploitation, remote access, or security verdicts.

## Roadmap

- Add a local file-integrity manifest with verification.
- Improve test coverage and error handling.
- Add short explanations of the security concepts behind each command.
- Publish a first release after the project has been tested and reviewed.

## Contributing

Issues, suggestions, and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

To report a suspected vulnerability, follow [SECURITY.md](SECURITY.md).

## License

No license has been added yet. Until a license is chosen, standard copyright applies and reuse is not automatically granted.
