"""Offline indicator-of-compromise extraction for defensive triage.

The extractor only parses text supplied by the user. It performs no network lookups.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
from pathlib import Path

MAX_INPUT_BYTES = 16 * 1024 * 1024
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])")
DOMAIN = re.compile(r"(?i)(?<![@\w-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.|\[\.\]|\(\.\)))+[a-z]{2,63}(?![\w-])")
HASHES = {
    "md5": re.compile(r"(?i)(?<![a-f0-9])[a-f0-9]{32}(?![a-f0-9])"),
    "sha1": re.compile(r"(?i)(?<![a-f0-9])[a-f0-9]{40}(?![a-f0-9])"),
    "sha256": re.compile(r"(?i)(?<![a-f0-9])[a-f0-9]{64}(?![a-f0-9])"),
}


def extract_iocs(text: str) -> dict[str, list[str]]:
    """Extract unique IPv4/IPv6 addresses, domains and file hashes in stable order."""
    ips: list[str] = []
    for candidate in IPV4.findall(text):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.version == 4 and candidate not in ips:
            ips.append(candidate)

    ipv6: list[str] = []
    for candidate in IPV6.findall(text):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        normalized = address.compressed.lower()
        if address.version == 6 and normalized not in ipv6:
            ipv6.append(normalized)

    domains = list(dict.fromkeys(match.lower().replace("[.]", ".").replace("(.)", ".") for match in DOMAIN.findall(text)))
    hashes = {
        kind: list(dict.fromkeys(match.lower() for match in pattern.findall(text)))
        for kind, pattern in HASHES.items()
    }
    return {"ipv4": ips, "ipv6": ipv6, "domains": domains, "hashes": hashes}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Extract IOCs from a local text file (offline).")
    parser.add_argument("file", type=Path)
    args = parser.parse_args(argv)
    if args.file.is_symlink() or not args.file.is_file():
        parser.error("input must be a regular, non-symlink file")
    if args.file.stat().st_size > MAX_INPUT_BYTES:
        parser.error("input exceeds the 16 MiB safety limit")
    try:
        # Bound the actual read too: the file can grow after stat() returns.
        with args.file.open("rb") as stream:
            raw = stream.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            parser.error("input exceeds the 16 MiB safety limit")
        content = raw.decode("utf-8", errors="replace")
    except OSError as exc:
        parser.error(str(exc))
    print(json.dumps(extract_iocs(content), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
