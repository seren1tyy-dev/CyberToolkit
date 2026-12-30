# CyberToolkit Triage · v0.14.0

CyberToolkit Triage is an optional offline companion for file-integrity checks and authentication-log triage. It uses only Python's standard library.

## Hash one file

```bash
cybertoolkit-triage hash ./download.zip
cybertoolkit-triage hash ./download.zip --algorithms sha256 sha512
```

Files are read in chunks and limited to 64 MiB. Hashes identify content; they do not prove that a file is trustworthy.

## Create and verify a directory manifest

```bash
cybertoolkit-triage manifest ./my-project --output baseline.json
cybertoolkit-triage verify ./my-project baseline.json
```

The manifest records relative paths, sizes and SHA-256 digests. Verification reports added, removed and modified files without changing the directory. Symlinks are rejected to avoid ambiguous paths. A manifest is only useful if stored securely; protect it from unauthorized modification.

## Authentication log triage

```bash
cybertoolkit-triage log-audit ./auth.log
cybertoolkit-triage log-audit ./auth.log --threshold 8 --output findings.csv --format csv
```

The analyzer recognizes common failed-login, invalid-user, accepted-login and account-lock messages. It counts source IPv4 strings and raises a review alert when the configured threshold is reached. This is a simple pattern-based summary, not an intrusion verdict; log formats vary, and source addresses can be spoofed or shared. The tool does not contact any address or perform blocking.

## Safety and privacy

- Everything is processed locally; there are no network requests or telemetry.
- Inputs are read-only and bounded (64 MiB for one file, 16 MiB for logs, 512 MiB total for a directory manifest).
- Reports may contain filenames and IP addresses; store and share them carefully.
- Analyze only files and logs you own or are authorized to review.
