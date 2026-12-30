#!/usr/bin/env python3
"""CyberToolkit Triage: offline file integrity and authentication-log review."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_LOG_BYTES = 16 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024
AUTH_PATTERNS = {
    "failed_login": re.compile(r"(?i)(failed password|authentication failure|login failed|invalid password)"),
    "invalid_user": re.compile(r"(?i)(invalid user|unknown user|user not found)"),
    "accepted_login": re.compile(r"(?i)(accepted password|accepted publickey|login successful|authentication succeeded)"),
    "account_locked": re.compile(r"(?i)(account locked|user locked|too many authentication failures)"),
}

def _regular_file(path: Path, limit: int) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Input must be a regular, non-symlink file.")
    if path.stat().st_size > limit:
        raise ValueError(f"Input exceeds the {limit // (1024 * 1024)} MiB safety limit.")

def hash_file(path: str | Path, algorithms: tuple[str, ...] = ("sha256",)) -> dict[str, Any]:
    """Hash a bounded local file without changing it."""
    target = Path(path)
    _regular_file(target, MAX_FILE_BYTES)
    names = tuple(dict.fromkeys(name.lower() for name in algorithms))
    if not names or any(name not in hashlib.algorithms_available for name in names):
        raise ValueError("Choose supported hash algorithms such as sha256, sha1, or sha512.")
    digests = {name: hashlib.new(name) for name in names}
    with target.open("rb") as stream:
        while True:
            chunk = stream.read(CHUNK_SIZE)
            if not chunk:
                break
            for digest in digests.values():
                digest.update(chunk)
    return {"file": target.name, "size_bytes": target.stat().st_size,
            "hashes": {name: digest.hexdigest() for name, digest in digests.items()}}

def build_manifest(root: str | Path) -> dict[str, Any]:
    """Create a deterministic SHA-256 manifest for regular files under a directory."""
    base = Path(root)
    if base.is_symlink() or not base.is_dir():
        raise ValueError("Manifest root must be a real directory, not a symlink.")
    entries = []
    total = 0
    for item in sorted(base.rglob("*")):
        if item.is_symlink():
            raise ValueError(f"Symlink encountered; refusing ambiguous manifest entry: {item}")
        if not item.is_file():
            continue
        result = hash_file(item)
        total += result["size_bytes"]
        if total > 512 * 1024 * 1024:
            raise ValueError("Manifest scan exceeds the 512 MiB total safety limit.")
        entries.append({"path": item.relative_to(base).as_posix(),
                        "size_bytes": result["size_bytes"], "sha256": result["hashes"]["sha256"]})
    return {"format": "cybertoolkit-manifest", "version": 1, "algorithm": "sha256",
            "root_name": base.name, "files": entries}

def verify_manifest(root: str | Path, manifest: dict[str, Any]) -> dict[str, Any]:
    """Compare a manifest to the current directory without modifying either."""
    if not isinstance(manifest, dict) or manifest.get("format") != "cybertoolkit-manifest" or manifest.get("version") != 1:
        raise ValueError("Unsupported manifest format.")
    expected = manifest.get("files")
    if not isinstance(expected, list):
        raise ValueError("Manifest files must be a list.")
    expected_map: dict[str, dict[str, Any]] = {}
    for entry in expected:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise ValueError("Invalid manifest entry.")
        rel = Path(entry["path"])
        if rel.is_absolute() or ".." in rel.parts or entry["path"] in expected_map:
            raise ValueError("Manifest contains an unsafe or duplicate path.")
        expected_map[entry["path"]] = entry
    actual = build_manifest(root)
    actual_map = {entry["path"]: entry for entry in actual["files"]}
    added = sorted(actual_map.keys() - expected_map.keys())
    removed = sorted(expected_map.keys() - actual_map.keys())
    modified = sorted(path for path in actual_map.keys() & expected_map.keys()
                      if actual_map[path].get("sha256") != expected_map[path].get("sha256")
                      or actual_map[path].get("size_bytes") != expected_map[path].get("size_bytes"))
    return {"added": added, "removed": removed, "modified": modified,
            "unchanged": len(actual_map.keys() & expected_map.keys()) - len(modified),
            "clean": not (added or removed or modified)}

def analyze_auth_log(path: str | Path, threshold: int = 5) -> dict[str, Any]:
    """Summarize common authentication events from a local text log."""
    target = Path(path)
    _regular_file(target, MAX_LOG_BYTES)
    if threshold < 2 or threshold > 10000:
        raise ValueError("Threshold must be between 2 and 10000.")
    counts: Counter[str] = Counter()
    sources: Counter[str] = Counter()
    users: Counter[str] = Counter()
    findings = []
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    for number, line in enumerate(lines, 1):
        matched = [name for name, pattern in AUTH_PATTERNS.items() if pattern.search(line)]
        for name in matched:
            counts[name] += 1
        if matched:
            ip_match = re.search(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", line)
            if ip_match:
                sources[ip_match.group()] += 1
            user_match = re.search(r"(?i)\b(?:for|user)\s+(?:invalid user\s+)?([a-z0-9_.-]{1,64})", line)
            if user_match:
                users[user_match.group(1)] += 1
            if len(findings) < 100:
                findings.append({"line": number, "events": matched})
    alerts = []
    for address, count in sources.most_common():
        if count >= threshold:
            alerts.append({"type": "repeated_authentication_events", "source": address,
                           "count": count, "threshold": threshold})
    return {"file": target.name, "lines": len(lines), "event_counts": dict(counts),
            "top_source_addresses": sources.most_common(20), "top_user_tokens": users.most_common(20),
            "alerts": alerts, "sample_findings": findings,
            "note": "Pattern-based offline triage only; log formats vary and findings require human review."}

def write_report(data: dict[str, Any], output: str | Path, fmt: str = "json") -> None:
    target = Path(output)
    if target.exists() and target.is_symlink():
        raise ValueError("Refusing to overwrite a symlink.")
    if fmt == "json":
        target.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    elif fmt == "csv":
        rows = data.get("files", data.get("sample_findings", []))
        if not isinstance(rows, list):
            rows = []
        with target.open("w", newline="", encoding="utf-8") as stream:
            if rows:
                fields = sorted({key for row in rows if isinstance(row, dict) for key in row})
                writer = csv.DictWriter(stream, fieldnames=fields)
                writer.writeheader()
                for row in rows:
                    if isinstance(row, dict):
                        writer.writerow({key: json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else value
                                         for key, value in row.items()})
            else:
                stream.write("no_rows\n")
    else:
        raise ValueError("Report format must be json or csv.")

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cybertoolkit-triage",
        description="Offline file integrity and authentication-log triage tools")
    sub = parser.add_subparsers(dest="command", required=True)
    hashing = sub.add_parser("hash", help="hash one local file")
    hashing.add_argument("file", type=Path)
    hashing.add_argument("--algorithms", nargs="+", default=["sha256"])
    manifest = sub.add_parser("manifest", help="create a directory integrity manifest")
    manifest.add_argument("directory", type=Path)
    manifest.add_argument("--output", type=Path, required=True)
    verify = sub.add_parser("verify", help="compare a directory with a manifest")
    verify.add_argument("directory", type=Path)
    verify.add_argument("manifest", type=Path)
    log = sub.add_parser("log-audit", help="summarize authentication events offline")
    log.add_argument("file", type=Path)
    log.add_argument("--threshold", type=int, default=5)
    log.add_argument("--output", type=Path)
    log.add_argument("--format", choices=("json", "csv"), default="json")
    return parser

def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "hash":
            result = hash_file(args.file, tuple(args.algorithms))
        elif args.command == "manifest":
            result = build_manifest(args.directory)
            write_report(result, args.output)
        elif args.command == "verify":
            _regular_file(args.manifest, MAX_FILE_BYTES)
            manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
            result = verify_manifest(args.directory, manifest)
        else:
            result = analyze_auth_log(args.file, args.threshold)
            if args.output:
                write_report(result, args.output, args.format)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
