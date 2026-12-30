# Tool reference

All commands are local utilities. Run `cybertoolkit COMMAND --help` for exact arguments.

## Passwords and integrity

| Command | What it does |
|---|---|
| `password-check` | Gives basic educational feedback; does not query breach databases. |
| `password-generate` | Generates a random password using Python's secure `secrets` module. |
| `hash-file` | Calculates a SHA-256 file digest. |
| `hash-verify` | Compares a file against a supplied SHA-256, SHA-384, SHA-512, or SHA3-256 digest. |
| `hash-text` | Hashes UTF-8 text. |
| `hash-dir` | Creates a SHA-256 manifest for a directory. |
| `verify-manifest` | Reports added, missing, and modified files against a manifest. |
| `file-compare` | Compares two files by size and SHA-256. |
| `trace-init` / `trace-review` | Captures and reviews a CyberTrace folder baseline. |

## File and project review

| Command | What it does |
|---|---|
| `file-info` | Shows local metadata and SHA-256. |
| `file-signature` | Checks a curated set of file signatures and extension mismatches. |
| `duplicates` | Finds identical files without deleting anything. |
| `inventory` | Exports paths, sizes, timestamps, and SHA-256 values. |
| `folder-audit` | Creates a local directory hygiene report. |
| `permission-audit` | Reviews selected POSIX permission risks. |
| `secret-scan` | Searches local text files for common secret patterns. |
| `redact-preview` | Shows a heuristic redacted preview without changing the source. |
| `archive-audit` | Reviews ZIP metadata without extracting archive contents. |
| `entropy-check` | Estimates byte entropy as a triage hint, not a malware verdict. |
| `report-html` | Renders a JSON report into a standalone HTML document with escaped values. |

## Configuration review

| Command | What it does |
|---|---|
| `config-audit` | Reviews JSON and INI configuration for selected risky settings; findings are heuristic. |
| `requirements-audit` | Reviews Python requirements for weak pins, direct references, editable installs, and insecure HTTP indexes; it does not check CVEs. |

## Data and developer utilities

| Command | What it does |
|---|---|
| `json-check` | Validates a JSON document. |
| `json-diff` | Compares nested JSON values and reports path-based changes. |
| `text-diff` | Produces a unified diff for two UTF-8 text files. |
| `text-stats` | Counts words, lines, characters, and UTF-8 bytes. |
| `csv-audit` | Checks duplicate headers, blank rows, and inconsistent row widths. |
| `base64-encode` / `base64-decode` | Encodes or decodes UTF-8 text; Base64 is not encryption. |
| `hex-encode` / `hex-decode` | Converts UTF-8 text to and from hexadecimal. |
| `regex-test` | Tests a regular expression against supplied sample text. |
| `timestamp` | Converts a Unix timestamp to UTC. |

## Network and log learning utilities

| Command | What it does |
|---|---|
| `ip-info` | Parses and classifies an IP address offline. |
| `subnet-info` | Calculates IPv4/IPv6 CIDR details without scanning. |
| `url-check` | Checks basic URL hygiene without visiting the URL. |
| `log-audit` | Counts common authentication log events locally. |
| `ioc-extract` | Extracts indicator-like strings from a local text file. |
| `ioc-defang` / `ioc-refang` | Makes indicators safer to share or restores them for analysis. |

## Interfaces and system

| Command | What it does |
|---|---|
| `dashboard` | Opens the interactive terminal menu. |
| `gui` | Opens the optional Tkinter desktop interface. |
| `system-info` | Displays basic local runtime information. |

## Important interpretation notes

- A digest match confirms byte-for-byte equality with the supplied digest, not that a file is safe.
- A clean scan does not prove a folder or archive is harmless.
- Heuristic matches can be false positives and may miss real issues.
- Commands do not contact remote IP addresses, resolve DNS, open URLs, or send telemetry.
- Use the tools only with files and systems you own or are authorized to inspect.


## CyberToolkit Plus commands

Run `cybertoolkit-plus COMMAND --help` for the exact syntax.

| Command | What it does |
|---|---|
| `dashboard` | Opens the dark desktop dashboard with local statistics and recent actions. |
| `osint-domain` | Performs a passive system-resolver lookup for a domain; no port scanning or HTTP requests. |
| `pcap-analyze` | Summarizes classic Ethernet PCAP metadata offline (PCAPNG is not supported). |
| `password-lab` | Gives local heuristic password feedback; hidden input is not retained or transmitted. |
| `intel-add` / `intel-list` | Maintains a local IP, domain, URL and hash indicator store. |
| `intel-correlate` | Finds literal matches from the local indicator store in a text file. |
| `plugins-list` / `plugin-run` | Lists and runs trusted local Python plugins. Plugins are not sandboxed. |
| `docs` | Opens the interactive beginner guide. |

See [PLUS_GUIDE.md](PLUS_GUIDE.md) for examples, limitations and the plugin API.
