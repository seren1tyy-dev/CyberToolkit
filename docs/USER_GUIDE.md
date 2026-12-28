# CyberToolkit user guide

CyberToolkit is a local-first collection of defensive utilities. It is designed for learning, file hygiene, and reviewing data you own or are authorized to inspect.

## 1. Install

### Windows (PowerShell)

```powershell
git clone https://github.com/seren1tyy-dev/CyberToolkit.git
cd CyberToolkit
py -m pip install .
cybertoolkit --help
```

If the command is not found immediately, close and reopen the terminal. You can always run the source directly:

```powershell
py .\cybertoolkit.py --help
```

### macOS / Linux

```bash
git clone https://github.com/seren1tyy-dev/CyberToolkit.git
cd CyberToolkit
python3 -m pip install .
cybertoolkit --help
```

Python 3.10 or newer is required. The core package has no third-party runtime dependencies. The optional desktop interface uses Tkinter, which may need to be installed separately on Linux.

## 2. Choose an interface

- `cybertoolkit --help`: list commands and options.
- `cybertoolkit dashboard`: open the numbered terminal menu.
- `cybertoolkit gui`: open the optional desktop interface.
- `cybertoolkit COMMAND --help`: read help for one command.

## 3. Useful beginner workflows

### Verify a downloaded file

If the publisher provides a SHA-256 digest, compare it with the local file:

```bash
cybertoolkit hash-file ./download.zip
cybertoolkit hash-verify ./download.zip PASTE_THE_PUBLISHER_SHA256_HERE
```

A match confirms the file bytes match that digest. It does not prove the file is trustworthy or harmless. Obtain the expected digest from an authentic publisher channel.

### Review a project folder

```bash
cybertoolkit folder-audit ./my-project --output audit.json
cybertoolkit secret-scan ./my-project
cybertoolkit permission-audit ./my-project --output permissions.json
cybertoolkit report-html audit.json --output audit.html
```

The tools are heuristic and read-only with respect to the inspected files. Review each finding manually. A clean report is not a guarantee of security.

### Track changes over time

```bash
cybertoolkit trace-init ./my-project --output baseline.json
# Later:
cybertoolkit trace-review ./my-project baseline.json --output review.json
cybertoolkit report-html review.json --output review.html
```

Keep the baseline somewhere protected and separate from the folder being monitored. If someone can replace both the folder and baseline, they can undermine the comparison.

### Review Python dependencies

```bash
cybertoolkit requirements-audit ./requirements.txt
```

This is a static hygiene check, not a vulnerability database or package reputation scan. It does not install or download packages.

### Compare configuration files

```bash
cybertoolkit json-check ./config.json
cybertoolkit json-diff ./config-before.json ./config-after.json
cybertoolkit text-diff ./before.txt ./after.txt
```

## 4. Understand exit codes

| Exit code | Meaning |
|---:|---|
| `0` | Command completed; for comparison commands, no difference or finding was detected. |
| `1` | A difference or finding was detected, or an operational error occurred. |
| `2` | Invalid arguments or input. |

Some commands intentionally return a non-zero status when they find something to review. This is useful in scripts and CI pipelines; read the command output before treating it as a crash.

## 5. Privacy and safety

- Tools inspect local inputs and do not send them to a remote service.
- No target file is intentionally modified by audit or inspection commands.
- Reports may contain paths, metadata, or indicator strings. Store and share them carefully.
- Do not scan files, devices, accounts, or networks unless you own them or have explicit permission.
- Pattern matches and risk scores are triage hints, not proof of compromise or malware verdicts.

## 6. Run tests

From the repository root:

```bash
python -m compileall -q cybertoolkit.py tests
python -m unittest discover -s tests -v
```

GitHub Actions repeats these checks across the supported Python versions. See the [Actions page](https://github.com/seren1tyy-dev/CyberToolkit/actions) for the latest automated result.
