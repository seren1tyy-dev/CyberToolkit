# CyberToolkit

A beginner-friendly, local-first collection of cybersecurity learning utilities written in Python.

CyberToolkit helps learners explore practical security concepts through small tools that are easy to read, run, and test.

## Features

- **Password checker** — gives basic length and character-variety feedback. Input is hidden and is not saved or transmitted.
- **Password generator** — creates random passwords with Python's cryptographically secure `secrets` module.
- **File integrity checker** — calculates a local file's SHA-256 digest for comparison with a trusted reference.

## Requirements

- Python 3.10 or newer
- No third-party dependencies

## Getting started

```bash
git clone https://github.com/seren1tyy-dev/CyberToolkit.git
cd CyberToolkit
python cybertoolkit.py --help
```

### Check a password

```bash
python cybertoolkit.py password-check
```

This is a basic educational check. It does not check breach databases or replace a password manager or a complete security assessment.

### Generate a password

```bash
python cybertoolkit.py password-generate --length 24
```

Store generated passwords safely in a password manager and never reuse passwords across services.

### Hash a file

```bash
python cybertoolkit.py hash-file ./example.txt
```

Compare the SHA-256 digest with a value from a trusted source. A hash alone does not prove that a file is safe.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Project structure

```text
CyberToolkit/
├── cybertoolkit.py
├── tests/
│   └── test_cybertoolkit.py
├── .github/
│   └── workflows/
│       └── tests.yml
├── README.md
├── CONTRIBUTING.md
├── SECURITY.md
├── pyproject.toml
└── .gitignore
```

## Responsible use

These utilities are intended for learning and for use on files and systems you own or are authorized to assess. The project does not perform network scanning, exploitation, or remote access.

## Roadmap

- Add more defensive, local-first learning utilities.
- Keep automated tests passing across supported Python versions.
- Expand defensive, local-first learning utilities.
- Improve beginner-friendly examples and documentation.

## Contributing

Issues, suggestions, and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## Security

To report a suspected vulnerability, follow [SECURITY.md](SECURITY.md).

## License

No license has been added yet. Until a license is chosen, standard copyright applies and reuse is not automatically granted.
