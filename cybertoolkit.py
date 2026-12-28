#!/usr/bin/env python3
"""CyberToolkit: local-first defensive security learning workbench."""
from __future__ import annotations

import argparse
import base64
import binascii
import getpass
import html
import csv
import configparser
import difflib
import hashlib
import hmac
import ipaddress
import os
import json
import math
import platform
import re
import secrets
import shlex
import stat
import string
import sys
import zipfile
from pathlib import PurePosixPath
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

VERSION = "0.12.0"
CHUNK_SIZE = 1024 * 1024
MAX_TEXT_SCAN = 2_000_000
SKIP_DIRS = {".git", ".venv", "__pycache__", "node_modules", ".mypy_cache", ".pytest_cache"}
SECRET_PATTERNS = [
    ("Generic API token", re.compile(r"(?i)(api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{16,}")),
    ("Private key header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Generic password assignment", re.compile(r"(?i)\b(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
]


def password_feedback(password: str) -> tuple[str, list[str]]:
    if not password:
        return "Weak", ["Enter a password to evaluate."]
    tips = []
    if len(password) < 12:
        tips.append("Use at least 12 characters; a longer passphrase is better.")
    if not any(c.islower() for c in password):
        tips.append("Add lowercase letters.")
    if not any(c.isupper() for c in password):
        tips.append("Add uppercase letters.")
    if not any(c.isdigit() for c in password):
        tips.append("Add numbers.")
    if not any(c in string.punctuation for c in password):
        tips.append("Consider adding symbols.")
    rating = "Weak" if len(password) < 8 else (
        "Needs improvement" if len(password) < 12 or len(tips) >= 3 else
        "Fair" if tips else "Good"
    )
    return rating, tips


def generate_password(length: int = 20) -> str:
    if length < 12:
        raise ValueError("Password length must be at least 12 characters.")
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*()-_=+"]
    chars = [secrets.choice(group) for group in groups]
    alphabet = "".join(groups)
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()



def verify_file_hash(path: Path, expected: str, algorithm: str = "sha256") -> dict[str, object]:
    """Verify a local file against a supplied digest without modifying it."""
    allowed = {"sha256", "sha384", "sha512", "sha3_256"}
    if algorithm not in allowed or algorithm not in hashlib.algorithms_available:
        raise ValueError(f"Unsupported digest algorithm: {algorithm}")
    if not re.fullmatch(r"[0-9a-fA-F]+", expected):
        raise ValueError("Expected digest must contain hexadecimal characters only.")
    digest = hashlib.new(algorithm)
    expected = expected.lower()
    if len(expected) != digest.digest_size * 2:
        raise ValueError(f"{algorithm} digests must contain {digest.digest_size * 2} hexadecimal characters.")
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Not a regular, non-symlink file: {path}")
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    actual = digest.hexdigest()
    return {"file": str(path), "algorithm": algorithm, "expected": expected,
            "actual": actual, "matches": hmac.compare_digest(actual, expected)}

def inspect_ip(address: str) -> dict[str, str | bool]:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as error:
        raise ValueError(f"Invalid IP address: {address}") from error
    return {"version": f"IPv{ip.version}", "address": str(ip), "private": ip.is_private,
            "global": ip.is_global, "loopback": ip.is_loopback,
            "link_local": ip.is_link_local, "multicast": ip.is_multicast,
            "reserved": ip.is_reserved}


def inspect_url(value: str) -> list[str]:
    candidate = value.strip()
    if not candidate:
        raise ValueError("URL cannot be empty.")
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError as error:
        raise ValueError(f"Invalid URL: {error}") from error
    if parsed.scheme not in ("http", "https") or not hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL with a hostname.")
    warnings = []
    if parsed.scheme == "http":
        warnings.append("The URL uses HTTP; transport is not encrypted.")
    if parsed.username is not None or parsed.password is not None:
        warnings.append("The URL contains embedded credentials; avoid sharing it.")
    try:
        host_ip = ipaddress.ip_address(hostname)
    except ValueError:
        host_ip = None
    if hostname.lower() == "localhost" or (host_ip and (
        host_ip.is_private or host_ip.is_loopback or host_ip.is_link_local
    )):
        warnings.append("The hostname points to a local or non-public address.")
    if not warnings:
        warnings.append("No basic URL hygiene issue detected; this is not a safety verdict.")
    return warnings


def file_info(path: Path) -> dict[str, str | int]:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Not a regular, non-symlink file: {path}")
    stat = path.stat()
    return {"name": path.name, "extension": path.suffix.lower() or "(none)",
            "size_bytes": stat.st_size, "modified_utc": datetime.fromtimestamp(
                stat.st_mtime, timezone.utc).isoformat(timespec="seconds"),
            "sha256": sha256_file(path)}


def compare_files(first: Path, second: Path) -> dict[str, object]:
    """Compare two regular files using size and SHA-256 without changing either."""
    for path in (first, second):
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"Not a regular, non-symlink file: {path}")
    first_hash, second_hash = sha256_file(first), sha256_file(second)
    return {
        "first": str(first), "second": str(second),
        "first_size": first.stat().st_size, "second_size": second.stat().st_size,
        "first_sha256": first_hash, "second_sha256": second_hash,
        "identical": first_hash == second_hash,
    }


def audit_permissions(directory: Path) -> dict[str, object]:
    """Report potentially risky POSIX permission bits without changing files."""
    root = directory.resolve()
    if not root.is_dir():
        raise ValueError(f"Not a directory: {directory}")
    if os.name != "posix":
        return {"directory": str(root), "supported": False, "files_checked": 0,
                "findings": [],
                "note": "Detailed POSIX permission auditing is unavailable on this platform."}
    findings: list[dict[str, str]] = []
    sensitive_names = {".env", ".htpasswd", "id_rsa", "id_ed25519", "authorized_keys"}
    files = list(iter_files(root))
    for path in files:
        try:
            mode = path.stat(follow_symlinks=False).st_mode
        except OSError:
            continue
        name = path.relative_to(root).as_posix()
        if mode & stat.S_IWOTH:
            findings.append({"severity": "medium", "path": name,
                             "issue": "World-writable file permissions"})
        if path.name.lower() in sensitive_names and mode & (stat.S_IRGRP | stat.S_IROTH):
            findings.append({"severity": "high", "path": name,
                             "issue": "Sensitive-looking file is readable by group or others"})
    return {"directory": str(root), "supported": True, "files_checked": len(files),
            "findings": findings,
            "note": "Read-only permission review; findings need manual context and remediation."}


def iter_files(root: Path):
    root = root.resolve()
    for path in sorted(root.rglob("*")):
        try:
            relative = path.relative_to(root)
            if any(part in SKIP_DIRS for part in relative.parts):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            yield path
        except (OSError, ValueError):
            continue


def create_manifest(directory: Path, output: Path) -> dict:
    root = directory.resolve()
    if not root.is_dir():
        raise ValueError(f"Not a directory: {directory}")
    output_resolved = output.resolve()
    entries, errors = {}, []
    for path in iter_files(root):
        if path.resolve() == output_resolved:
            continue
        try:
            entries[path.relative_to(root).as_posix()] = sha256_file(path)
        except OSError as error:
            errors.append(f"{path.relative_to(root).as_posix()}: {error}")
    return {"format": "cybertoolkit-manifest", "version": 1,
            "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "algorithm": "sha256", "files": entries, "errors": errors}


def verify_manifest(directory: Path, manifest_path: Path) -> dict[str, list[str]]:
    root = directory.resolve()
    if not root.is_dir():
        raise ValueError(f"Not a directory: {directory}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Cannot read manifest: {error}") from error
    if not isinstance(manifest, dict) or manifest.get("format") != "cybertoolkit-manifest" or manifest.get("version") != 1:
        raise ValueError("Unsupported or invalid CyberToolkit manifest.")
    expected = manifest.get("files")
    if not isinstance(expected, dict) or any(
        not isinstance(k, str) or not k or Path(k).is_absolute() or ".." in Path(k).parts
        or not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v)
        for k, v in expected.items()
    ):
        raise ValueError("Manifest file list is invalid.")
    actual, errors = {}, []
    for path in iter_files(root):
        if path.resolve() == manifest_path.resolve():
            continue
        try:
            actual[path.relative_to(root).as_posix()] = sha256_file(path)
        except OSError as error:
            errors.append(f"{path}: {error}")
    return {"added": sorted(actual.keys() - expected.keys()),
            "missing": sorted(expected.keys() - actual.keys()),
            "modified": sorted(k for k in actual.keys() & expected.keys() if actual[k] != expected[k]),
            "errors": errors}


def scan_secrets(directory: Path) -> list[dict[str, str | int]]:
    root = directory.resolve()
    if not root.is_dir():
        raise ValueError(f"Not a directory: {directory}")
    findings = []
    for path in iter_files(root):
        try:
            if path.stat().st_size > MAX_TEXT_SCAN:
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
            for line_number, line in enumerate(content.splitlines(), 1):
                for label, pattern in SECRET_PATTERNS:
                    if pattern.search(line):
                        findings.append({"file": path.relative_to(root).as_posix(),
                                         "line": line_number, "type": label})
        except OSError:
            continue
    return findings


def find_duplicates(directory: Path) -> list[list[str]]:
    root = directory.resolve()
    if not root.is_dir():
        raise ValueError(f"Not a directory: {directory}")
    by_size: dict[int, list[Path]] = defaultdict(list)
    for path in iter_files(root):
        try:
            by_size[path.stat().st_size].append(path)
        except OSError:
            continue
    groups = []
    for candidates in by_size.values():
        if len(candidates) < 2:
            continue
        by_hash: dict[str, list[str]] = defaultdict(list)
        for path in candidates:
            try:
                by_hash[sha256_file(path)].append(path.relative_to(root).as_posix())
            except OSError:
                continue
        groups.extend(sorted(names) for names in by_hash.values() if len(names) > 1)
    return sorted(groups)


def audit_directory(directory: Path) -> dict[str, object]:
    root = directory.resolve()
    if not root.is_dir():
        raise ValueError(f"Not a directory: {directory}")
    files = list(iter_files(root))
    extensions: dict[str, int] = defaultdict(int)
    total_bytes = 0
    for path in files:
        try:
            total_bytes += path.stat().st_size
            extensions[path.suffix.lower() or "(no extension)"] += 1
        except OSError:
            continue
    return {
        "format": "cybertoolkit-audit",
        "version": 1,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "directory": str(root),
        "summary": {"files": len(files), "total_bytes": total_bytes,
                    "extensions": dict(sorted(extensions.items()))},
        "duplicate_groups": find_duplicates(root),
        "possible_secrets": scan_secrets(root),
        "limitations": [
            "Local heuristic report; not a professional security audit.",
            "Secret-pattern matches may be false positives or incomplete.",
            "Files are inspected locally; no network requests are made.",
        ],
    }




TRACE_EXECUTABLES = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".sh", ".py", ".js", ".vbs", ".jar", ".msi"}
TRACE_SENSITIVE_NAMES = {".env", ".htaccess", "authorized_keys", "id_rsa", "id_ed25519"}
TRACE_SENSITIVE_PARTS = {"secrets", "credentials", "private", "keys", "ssh"}


def create_trace_snapshot(directory: Path, output: Path) -> dict[str, object]:
    """Capture a local metadata + SHA-256 baseline for explainable drift review."""
    root = directory.resolve()
    if not root.is_dir():
        raise ValueError(f"Not a directory: {directory}")
    excluded = output.resolve()
    files: dict[str, dict[str, object]] = {}
    errors: list[str] = []
    for path in iter_files(root):
        if path.resolve() == excluded:
            continue
        try:
            stat = path.stat()
            files[path.relative_to(root).as_posix()] = {
                "sha256": sha256_file(path),
                "size_bytes": stat.st_size,
                "modified_utc": datetime.fromtimestamp(
                    stat.st_mtime, timezone.utc
                ).isoformat(timespec="seconds"),
            }
        except OSError as error:
            errors.append(f"{path.relative_to(root).as_posix()}: {error}")
    return {
        "format": "cybertoolkit-trace",
        "version": 1,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": str(root),
        "algorithm": "sha256",
        "files": files,
        "errors": errors,
    }


def review_trace(directory: Path, snapshot_path: Path) -> dict[str, object]:
    """Compare a folder to a trace baseline and explain a bounded heuristic score."""
    root = directory.resolve()
    if not root.is_dir():
        raise ValueError(f"Not a directory: {directory}")
    try:
        baseline = json.loads(snapshot_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Cannot read CyberTrace snapshot: {error}") from error
    if (not isinstance(baseline, dict)
            or baseline.get("format") != "cybertoolkit-trace"
            or baseline.get("version") != 1
            or baseline.get("root") != str(root)):
        raise ValueError("Invalid snapshot or snapshot belongs to a different directory.")
    expected = baseline.get("files")
    if not isinstance(expected, dict):
        raise ValueError("Snapshot file inventory is invalid.")
    for name, record in expected.items():
        if (not isinstance(name, str) or not name or PurePosixPath(name.replace("\\", "/")).is_absolute()
                or ".." in PurePosixPath(name.replace("\\", "/")).parts
                or re.match(r"^[A-Za-z]:", name.replace("\\", "/"))
                or not isinstance(record, dict)
                or not isinstance(record.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", record["sha256"])):
            raise ValueError("Snapshot contains an invalid file record.")

    actual: dict[str, dict[str, object]] = {}
    errors: list[str] = []
    for path in iter_files(root):
        if path.resolve() == snapshot_path.resolve():
            continue
        try:
            stat = path.stat()
            actual[path.relative_to(root).as_posix()] = {
                "sha256": sha256_file(path),
                "size_bytes": stat.st_size,
                "modified_utc": datetime.fromtimestamp(
                    stat.st_mtime, timezone.utc
                ).isoformat(timespec="seconds"),
            }
        except OSError as error:
            errors.append(f"{path.relative_to(root).as_posix()}: {error}")

    added = sorted(actual.keys() - expected.keys())
    removed = sorted(expected.keys() - actual.keys())
    modified = sorted(
        name for name in actual.keys() & expected.keys()
        if actual[name]["sha256"] != expected[name]["sha256"]
    )
    events: list[dict[str, object]] = []
    score = 0

    def add_event(kind: str, name: str, points: int, reasons: list[str]) -> None:
        nonlocal score
        score += points
        events.append({
            "event": kind,
            "path": name,
            "risk_points": points,
            "reasons": reasons,
            "modified_utc": actual.get(name, {}).get("modified_utc")
                or expected.get(name, {}).get("modified_utc"),
        })

    for kind, names in (("added", added), ("modified", modified), ("removed", removed)):
        for name in names:
            suffix = Path(name).suffix.lower()
            lower_parts = {part.lower() for part in Path(name).parts}
            reasons = []
            points = 5 if kind == "removed" else 8
            if suffix in TRACE_EXECUTABLES:
                points += 22 if kind == "added" else 17
                reasons.append("Executable or script-like file extension.")
            if Path(name).name.lower() in TRACE_SENSITIVE_NAMES or lower_parts & TRACE_SENSITIVE_PARTS:
                points += 18
                reasons.append("Path resembles a sensitive configuration or credential location.")
            if kind == "added":
                reasons.insert(0, "File was not present in the baseline.")
            elif kind == "modified":
                reasons.insert(0, "SHA-256 content fingerprint differs from baseline.")
            else:
                reasons.insert(0, "File present in baseline is now missing.")
            add_event(kind, name, points, reasons)

    secret_findings = scan_secrets(root)
    if secret_findings:
        score += min(30, len(secret_findings) * 10)
        for finding in secret_findings:
            events.append({
                "event": "secret-pattern",
                "path": finding["file"],
                "risk_points": 0,
                "reasons": [f"Possible {finding['type']} pattern at line {finding['line']}; review manually."],
                "modified_utc": actual.get(str(finding["file"]), {}).get("modified_utc"),
            })

    change_count = len(added) + len(modified) + len(removed)
    if change_count >= 10:
        score += 10
    score = min(100, score)
    level = "high" if score >= 60 else "medium" if score >= 25 else "low" if score else "none"
    events.sort(key=lambda item: (
        str(item.get("modified_utc") or ""),
        str(item["path"]),
        str(item["event"]),
    ))
    return {
        "format": "cybertoolkit-trace-review",
        "version": 1,
        "reviewed_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": str(root),
        "risk_score": score,
        "risk_level": level,
        "summary": {"added": len(added), "modified": len(modified),
                    "removed": len(removed), "secret_pattern_matches": len(secret_findings),
                    "events": len(events)},
        "events": events,
        "errors": errors,
        "interpretation": (
            "Heuristic prioritization only. A high score is not proof of compromise; "
            "legitimate updates can trigger findings. Review the event explanations."
        ),
    }




FILE_SIGNATURES = [
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "Windows PE or DOS executable"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x1f\x8b", "GZIP archive"),
    (b"%PDF-", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF87a", "GIF image"),
    (b"GIF89a", "GIF image"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"\x00asm", "WebAssembly module"),
]


def inspect_file_signature(path: Path) -> dict[str, str | bool]:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Not a regular, non-symlink file: {path}")
    with path.open("rb") as stream:
        header = stream.read(32)
    detected = next((label for signature, label in FILE_SIGNATURES
                     if header.startswith(signature)), "Unknown / unsupported signature")
    extension = path.suffix.lower()
    mismatch = (
        detected == "Windows PE or DOS executable" and extension not in {".exe", ".dll", ".sys", ".scr"}
    ) or (
        detected == "PDF document" and extension != ".pdf"
    ) or (
        detected == "ZIP archive" and extension not in {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"}
    ) or (
        detected == "PNG image" and extension != ".png"
    ) or (
        detected == "JPEG image" and extension not in {".jpg", ".jpeg"}
    )
    return {"file": path.name, "extension": extension or "(none)",
            "detected_type": detected, "extension_mismatch": mismatch,
            "note": "Signature checks are partial; unknown signatures are not safe to treat as clean."}


def audit_archive(path: Path, max_entries: int = 10000,
                  max_uncompressed: int = 500 * 1024 * 1024) -> dict[str, object]:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Not a regular, non-symlink file: {path}")
    try:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
    except (OSError, zipfile.BadZipFile) as error:
        raise ValueError(f"Cannot inspect ZIP archive: {error}") from error

    if max_entries < 1 or max_uncompressed < 1:
        raise ValueError("Archive limits must be positive integers.")

    findings: list[dict[str, str]] = []
    total_size = sum(member.file_size for member in members)
    name_counts: dict[str, int] = defaultdict(int)
    for member in members:
        name_counts[member.filename] += 1
    for name, count in sorted(name_counts.items()):
        if count > 1:
            findings.append({
                "severity": "medium",
                "issue": "Duplicate archive member name",
                "detail": f"{name[:200]} appears {count} times.",
            })
    if len(members) > max_entries:
        findings.append({"severity": "high", "issue": "Entry-count limit exceeded",
                         "detail": f"{len(members)} entries; limit is {max_entries}."})
    if total_size > max_uncompressed:
        findings.append({"severity": "high", "issue": "Uncompressed-size limit exceeded",
                         "detail": f"{total_size} bytes; limit is {max_uncompressed}."})
    for member in members:
        normalized = member.filename.replace("\\", "/")
        pure = PurePosixPath(normalized)
        if (pure.is_absolute() or ".." in pure.parts
                or re.match(r"^[A-Za-z]:", normalized)
                or normalized.startswith("//")):
            findings.append({"severity": "high", "issue": "Unsafe archive path",
                             "detail": member.filename[:240]})
        unix_mode = member.external_attr >> 16
        if stat.S_ISLNK(unix_mode):
            findings.append({"severity": "high", "issue": "Symbolic link entry",
                             "detail": member.filename[:240]})
        if member.flag_bits & 0x1:
            findings.append({"severity": "info", "issue": "Encrypted member",
                             "detail": member.filename[:240]})
        ratio = member.file_size / max(member.compress_size, 1)
        if member.file_size > 1024 * 1024 and ratio > 100:
            findings.append({"severity": "medium", "issue": "Unusual compression ratio",
                             "detail": f"{member.filename[:180]} ({ratio:.1f}:1)"})
    return {
        "archive": path.name,
        "entries": len(members),
        "uncompressed_bytes": total_size,
        "findings": findings,
        "safe_to_extract": not any(item["severity"] == "high" for item in findings),
        "note": "Metadata-only inspection. Nothing was extracted; this is not a malware scan.",
    }


def validate_json(path: Path) -> dict[str, object]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        return {"valid": False, "error": error.msg, "line": error.lineno, "column": error.colno}
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"Cannot read JSON file: {error}") from error
    if isinstance(data, dict):
        kind, count = "object", len(data)
    elif isinstance(data, list):
        kind, count = "array", len(data)
    elif data is None:
        kind, count = "null", 0
    else:
        kind, count = type(data).__name__, 1
    return {"valid": True, "type": kind, "top_level_items": count}


def text_stats(path: Path) -> dict[str, int]:
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"Cannot read UTF-8 text file: {error}") from error
    return {"characters": len(content), "words": len(content.split()),
            "lines": len(content.splitlines()), "bytes": len(content.encode("utf-8"))}


def file_entropy(path: Path) -> dict[str, float | int | str]:
    """Estimate Shannon entropy of file bytes; not a malware verdict."""
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Not a regular, non-symlink file: {path}")
    counts = [0] * 256
    size = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
            size += len(chunk)
            for value in chunk:
                counts[value] += 1
    entropy = -sum((count / size) * math.log2(count / size)
                   for count in counts if count) if size else 0.0
    return {"file": path.name, "size_bytes": size,
            "entropy_bits_per_byte": round(entropy, 4),
            "interpretation": "High entropy can occur in compressed or encrypted data; it does not prove malware."}


def encode_base64(value: str) -> str:
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def decode_base64(value: str) -> str:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True).decode("utf-8")
    except (UnicodeEncodeError, binascii.Error, UnicodeDecodeError) as error:
        raise ValueError("Input is not valid Base64-encoded UTF-8 text.") from error


def test_regex(pattern: str, sample: str) -> dict[str, object]:
    try:
        compiled = re.compile(pattern)
    except re.error as error:
        raise ValueError(f"Invalid regular expression: {error}") from error
    matches = [{"match": item.group(0), "start": item.start(), "end": item.end()}
               for item in compiled.finditer(sample)]
    return {"valid_pattern": True, "matches": matches, "count": len(matches)}


def convert_timestamp(value: float) -> dict[str, str | float]:
    try:
        converted = datetime.fromtimestamp(value, timezone.utc)
    except (OverflowError, OSError, ValueError) as error:
        raise ValueError("Timestamp is outside the supported range.") from error
    return {"unix_timestamp": value, "utc": converted.isoformat(timespec="seconds")}


def redact_text_file(path: Path) -> dict[str, object]:
    """Return a redacted preview; never overwrite the source file."""
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Not a regular, non-symlink file: {path}")
    if path.stat().st_size > MAX_TEXT_SCAN:
        raise ValueError(f"Text file exceeds the {MAX_TEXT_SCAN}-byte preview limit.")
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"Cannot read UTF-8 text file: {error}") from error
    count = 0
    for _, pattern in SECRET_PATTERNS:
        content, replacements = pattern.subn("[REDACTED]", content)
        count += replacements
    return {"file": path.name, "redactions": count, "preview": content,
            "note": "Preview only; original file was not modified. Pattern matching is heuristic."}


def audit_auth_log(path: Path) -> dict[str, object]:
    """Count common failed/successful SSH/PAM-style log messages offline."""
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Not a regular, non-symlink file: {path}")
    if path.stat().st_size > 20 * 1024 * 1024:
        raise ValueError("Log file exceeds the 20 MiB analysis limit.")
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as error:
        raise ValueError(f"Cannot read log file: {error}") from error
    failed = sum(bool(re.search(r"(?i)(failed password|authentication failure|invalid user)", line))
                 for line in lines)
    accepted = sum(bool(re.search(r"(?i)(accepted password|accepted publickey|session opened for user)", line))
                   for line in lines)
    return {"file": path.name, "lines": len(lines), "failed_authentication_events": failed,
            "successful_authentication_events": accepted,
            "note": "Offline pattern counts only; formats vary and counts are not proof of an incident."}


def hash_text(value: str, algorithm: str = "sha256") -> str:
    """Hash UTF-8 text with a supported standard digest."""
    if algorithm not in hashlib.algorithms_guaranteed:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    return hashlib.new(algorithm, value.encode("utf-8")).hexdigest()


def encode_hex(value: str) -> str:
    return value.encode("utf-8").hex()


def decode_hex(value: str) -> str:
    try:
        return bytes.fromhex(value).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError("Input is not valid hexadecimal UTF-8 text.") from error


def defang_ioc(value: str) -> str:
    """Make common indicators less clickable when sharing in reports."""
    result = value.replace("https://", "hxxps://").replace("http://", "hxxp://")
    result = result.replace(".", "[.]").replace("@", "[@]")
    return result


def refang_ioc(value: str) -> str:
    """Reverse common IOC defanging conventions."""
    result = value.replace("hxxps://", "https://").replace("hxxp://", "http://")
    return result.replace("[.]", ".").replace("[@]", "@")


def extract_iocs(path: Path) -> dict[str, object]:
    """Extract common IOC-like strings from a bounded local text file."""
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Not a regular, non-symlink file: {path}")
    if path.stat().st_size > MAX_TEXT_SCAN:
        raise ValueError(f"Text file exceeds the {MAX_TEXT_SCAN}-byte analysis limit.")
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        raise ValueError(f"Cannot read file: {error}") from error
    patterns = {
        "ipv4": r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])",
        "url": r"https?://[^\s<>\"']+",
        "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "sha256": r"\b[a-fA-F0-9]{64}\b",
        "domain": r"(?<![@\w-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}(?![\w-])",
    }
    found: dict[str, list[str]] = {}
    for kind, pattern in patterns.items():
        values = list(dict.fromkeys(match.rstrip(".,;:!?)\"]}") for match in re.findall(pattern, content)))
        if kind == "ipv4":
            values = [value for value in values if _valid_ipv4(value)]
        found[kind] = values
    return {"file": path.name, "indicators": found,
            "total": sum(len(values) for values in found.values()),
            "note": "Pattern-based extraction only. Indicators are unverified and were not contacted."}


def _valid_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def inventory_directory(directory: Path, output: Path | None = None) -> dict[str, object]:
    """Create a read-only detailed inventory with sizes, timestamps and SHA-256."""
    root = directory.resolve()
    if not root.is_dir():
        raise ValueError(f"Not a directory: {directory}")
    excluded = output.resolve() if output else None
    entries: list[dict[str, object]] = []
    errors: list[str] = []
    for path in iter_files(root):
        if excluded and path.resolve() == excluded:
            continue
        try:
            info = path.stat()
            entries.append({
                "path": path.relative_to(root).as_posix(),
                "size_bytes": info.st_size,
                "modified_utc": datetime.fromtimestamp(info.st_mtime, timezone.utc).isoformat(timespec="seconds"),
                "sha256": sha256_file(path),
            })
        except OSError as error:
            errors.append(f"{path.relative_to(root).as_posix()}: {error}")
    return {"format": "cybertoolkit-inventory", "version": 1,
            "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "directory": str(root), "files": entries, "errors": errors,
            "total_files": len(entries), "total_bytes": sum(item["size_bytes"] for item in entries)}


def subnet_info(value: str) -> dict[str, object]:
    """Explain an IPv4/IPv6 network range without sending traffic."""
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as error:
        raise ValueError(f"Invalid network or CIDR: {value}") from error
    return {
        "network": str(network),
        "version": f"IPv{network.version}",
        "network_address": str(network.network_address),
        "broadcast_address": str(network.broadcast_address) if network.version == 4 else "N/A",
        "netmask": str(network.netmask),
        "prefix_length": network.prefixlen,
        "total_addresses": network.num_addresses,
        "usable_hosts": max(0, network.num_addresses - 2) if network.version == 4 and network.prefixlen < 31 else network.num_addresses,
        "is_private": network.is_private,
    }


def diff_text_files(first: Path, second: Path) -> dict[str, object]:
    """Produce a unified text diff for two bounded UTF-8 files."""
    for path in (first, second):
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"Not a regular, non-symlink file: {path}")
        if path.stat().st_size > MAX_TEXT_SCAN:
            raise ValueError(f"File exceeds the {MAX_TEXT_SCAN}-byte diff limit: {path}")
    try:
        left = first.read_text(encoding="utf-8").splitlines()
        right = second.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"Cannot read both files as UTF-8 text: {error}") from error
    diff = list(difflib.unified_diff(left, right, fromfile=str(first), tofile=str(second), lineterm=""))
    return {"identical": left == right, "added_lines": sum(line.startswith("+") and not line.startswith("+++") for line in diff),
            "removed_lines": sum(line.startswith("-") and not line.startswith("---") for line in diff),
            "diff": diff}


def audit_csv_file(path: Path) -> dict[str, object]:
    """Check CSV consistency, blank rows and duplicate header names."""
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Not a regular, non-symlink file: {path}")
    if path.stat().st_size > MAX_TEXT_SCAN:
        raise ValueError(f"CSV exceeds the {MAX_TEXT_SCAN}-byte audit limit.")
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            rows = list(csv.reader(stream))
    except (OSError, UnicodeDecodeError, csv.Error) as error:
        raise ValueError(f"Cannot parse CSV: {error}") from error
    if not rows:
        return {"file": path.name, "rows": 0, "columns": 0, "findings": ["CSV is empty."]}
    header = rows[0]
    findings = []
    if len(set(header)) != len(header):
        findings.append("Duplicate column names in header.")
    blank_rows = [index + 1 for index, row in enumerate(rows[1:], 1) if not row or all(not cell.strip() for cell in row)]
    if blank_rows:
        findings.append(f"Blank data rows at line(s): {', '.join(map(str, blank_rows[:20]))}.")
    inconsistent = [index + 1 for index, row in enumerate(rows[1:], 1) if row and len(row) != len(header)]
    if inconsistent:
        findings.append(f"Rows with a different number of columns: {', '.join(map(str, inconsistent[:20]))}.")
    return {"file": path.name, "rows": max(0, len(rows) - 1), "columns": len(header),
            "header": header, "blank_rows": blank_rows, "inconsistent_rows": inconsistent,
            "findings": findings}




def audit_config_file(path: Path) -> dict[str, object]:
    """Review a local JSON or INI configuration for a few risky settings."""
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Not a regular, non-symlink file: {path}")
    if path.stat().st_size > MAX_TEXT_SCAN:
        raise ValueError(f"Configuration exceeds the {MAX_TEXT_SCAN}-byte limit.")
    suffix = path.suffix.lower()
    try:
        raw = path.read_text(encoding="utf-8-sig")
        if suffix == ".json":
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("JSON configuration must have an object at the top level.")
            settings: list[tuple[str, object]] = []

            def collect(value: object, prefix: str = "") -> None:
                if isinstance(value, dict):
                    for key, child in value.items():
                        collect(child, f"{prefix}.{key}" if prefix else str(key))
                elif isinstance(value, list):
                    for index, child in enumerate(value):
                        collect(child, f"{prefix}[{index}]")
                else:
                    settings.append((prefix, value))
            collect(data)
            config_type = "JSON"
        elif suffix in (".ini", ".cfg", ".conf"):
            parser = configparser.ConfigParser(interpolation=None, strict=True)
            parser.read_string(raw)
            settings = [(f"{section}.{key}", value)
                        for section in parser.sections()
                        for key, value in parser.items(section)]
            config_type = "INI"
        else:
            raise ValueError("Supported formats: .json, .ini, .cfg, and .conf.")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError,
            configparser.Error) as error:
        raise ValueError(f"Cannot parse configuration: {error}") from error

    findings: list[dict[str, str]] = []
    placeholder_values = {"password", "changeme", "change-me", "admin",
                          "secret", "your-api-key", "example", "test"}
    for key, value in settings:
        normalized = key.lower().replace("-", "_")
        text_value = str(value).strip().lower() if value is not None else ""
        if normalized.endswith("debug") and (
            value is True or text_value in {"true", "yes", "1", "on"}
        ):
            findings.append({"severity": "medium", "setting": key,
                             "issue": "Debug mode appears enabled."})
        if any(part in normalized for part in ("password", "token", "api_key", "secret")):
            if text_value in placeholder_values:
                findings.append({"severity": "high", "setting": key,
                                 "issue": "Credential setting contains a common placeholder/default value."})
        if ("verify" in normalized and any(part in normalized for part in ("ssl", "tls", "cert"))
                and (value is False or text_value in {"false", "no", "0", "off"})):
            findings.append({"severity": "high", "setting": key,
                             "issue": "TLS/SSL certificate verification appears disabled."})
        if normalized.endswith(("host", "bind", "listen_address")) and text_value in {"0.0.0.0", "::"}:
            findings.append({"severity": "medium", "setting": key,
                             "issue": "Service is configured to listen on every network interface."})
    return {"file": path.name, "format": config_type, "settings_checked": len(settings),
            "findings": findings,
            "note": "Read-only heuristic review. Confirm each setting against the intended deployment."}

def audit_requirements_file(path: Path) -> dict[str, object]:
    """Review a requirements file for reproducibility and supply-chain hygiene."""
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Not a regular, non-symlink file: {path}")
    if path.stat().st_size > MAX_TEXT_SCAN:
        raise ValueError(f"Requirements file exceeds the {MAX_TEXT_SCAN}-byte limit.")
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f"Cannot read requirements file: {error}") from error

    findings: list[dict[str, object]] = []
    packages_checked = 0
    for line_number, raw_line in enumerate(lines, 1):
        entry = raw_line.strip()
        if not entry or entry.startswith("#"):
            continue
        if entry.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
            findings.append({"severity": "info", "line": line_number,
                             "package": "(include)",
                             "issue": "Referenced requirements/constraints files are not followed automatically."})
            continue
        if entry.startswith(("-e ", "--editable ")):
            findings.append({"severity": "high", "line": line_number,
                             "package": entry.split(maxsplit=1)[-1],
                             "issue": "Editable installs can execute code from a mutable local checkout."})
            continue
        if entry.startswith("--"):
            if entry.lower().startswith(("--index-url", "--extra-index-url")) and "http://" in entry.lower():
                findings.append({"severity": "high", "line": line_number,
                                 "package": "(package index)",
                                 "issue": "Package index uses unencrypted HTTP."})
            continue
        if entry.startswith(("git+", "hg+", "svn+", "bzr+")) or " @ " in entry:
            findings.append({"severity": "high", "line": line_number,
                             "package": entry.split(" @ ", 1)[0],
                             "issue": "Direct VCS/URL dependency is not a registry-pinned release."})
            continue
        if entry.lower().startswith(("http://", "https://", "file:")):
            findings.append({"severity": "high" if entry.lower().startswith("http://") else "medium",
                             "line": line_number, "package": "(direct reference)",
                             "issue": "Direct archive/path dependency bypasses normal package-name pinning."})
            continue

        package_match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9_,.-]+\])?)(.*)$", entry)
        if not package_match:
            findings.append({"severity": "medium", "line": line_number,
                             "package": "(unparsed)",
                             "issue": "Requirement syntax could not be classified; review it manually."})
            continue
        package, remainder = package_match.groups()
        packages_checked += 1
        specifier = remainder.split(";", 1)[0].strip()
        if not specifier:
            findings.append({"severity": "medium", "line": line_number,
                             "package": package, "issue": "Dependency has no version constraint."})
        elif re.search(r"==\s*[^,;\s]+\*", specifier):
            findings.append({"severity": "medium", "line": line_number,
                             "package": package,
                             "issue": "Wildcard version pin can resolve to different releases over time."})
        elif not re.match(r"^(?:===|==)\s*[^,;\s]+$", specifier):
            findings.append({"severity": "low", "line": line_number,
                             "package": package, "issue": "Dependency is not pinned to one exact version."})
    return {"file": path.name, "packages_checked": packages_checked,
            "findings": findings,
            "note": "Static requirements review only; it does not query vulnerability databases or verify package publishers."}


def _flatten_json(value: object, prefix: str = "$") -> dict[str, object]:
    """Flatten JSON containers into stable paths for a readable structural diff."""
    flattened: dict[str, object] = {}
    if isinstance(value, dict):
        if not value:
            flattened[prefix] = {}
        for key in sorted(value):
            escaped_key = str(key).replace("~", "~0").replace("/", "~1")
            flattened.update(_flatten_json(value[key], f"{prefix}/{escaped_key}"))
    elif isinstance(value, list):
        if not value:
            flattened[prefix] = []
        for index, item in enumerate(value):
            flattened.update(_flatten_json(item, f"{prefix}/{index}"))
    else:
        flattened[prefix] = value
    return flattened


def diff_json_files(first: Path, second: Path) -> dict[str, object]:
    """Compare two bounded JSON documents by path and value."""
    documents = []
    for path in (first, second):
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"Not a regular, non-symlink file: {path}")
        if path.stat().st_size > MAX_TEXT_SCAN:
            raise ValueError(f"JSON file exceeds the {MAX_TEXT_SCAN}-byte limit: {path}")
        try:
            documents.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError(f"Cannot parse JSON file {path}: {error}") from error
    left, right = (_flatten_json(item) for item in documents)
    changes = []
    for key in sorted(left.keys() | right.keys()):
        if key not in left:
            changes.append({"path": key, "change": "added", "after": right[key]})
        elif key not in right:
            changes.append({"path": key, "change": "removed", "before": left[key]})
        elif left[key] != right[key]:
            changes.append({"path": key, "change": "modified",
                            "before": left[key], "after": right[key]})
    return {"identical": not changes, "changes": changes,
            "added": sum(item["change"] == "added" for item in changes),
            "removed": sum(item["change"] == "removed" for item in changes),
            "modified": sum(item["change"] == "modified" for item in changes)}


def export_html_report(source: Path, output: Path) -> dict[str, object]:
    """Render a local JSON report as a self-contained, escaped HTML document."""
    if not source.is_file() or source.is_symlink():
        raise ValueError(f"Not a regular, non-symlink report file: {source}")
    if source.resolve() == output.resolve():
        raise ValueError("Input and output report paths must be different.")
    if output.is_symlink():
        raise ValueError("Refusing to overwrite a symbolic-link output path.")
    if source.stat().st_size > MAX_TEXT_SCAN:
        raise ValueError(f"Report exceeds the {MAX_TEXT_SCAN}-byte limit.")
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Cannot read a valid JSON report: {error}") from error

    def render(value: object) -> str:
        if isinstance(value, dict):
            if not value:
                return "<em>Empty object</em>"
            rows = "".join(
                "<tr><th>" + html.escape(str(key)) + "</th><td>" +
                render(item) + "</td></tr>" for key, item in value.items()
            )
            return "<table>" + rows + "</table>"
        if isinstance(value, list):
            if not value:
                return "<em>Empty list</em>"
            return "<ol>" + "".join("<li>" + render(item) + "</li>" for item in value) + "</ol>"
        return "<code>" + html.escape(
            json.dumps(value, ensure_ascii=False)
        ) + "</code>"

    body = render(data)
    document = ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>CyberToolkit report</title><style>"
        "body{margin:0;background:#0b1020;color:#e5edf8;font:15px system-ui,sans-serif}"
        "main{max-width:1100px;margin:40px auto;padding:24px}h1{color:#7dd3fc}"
        "table{border-collapse:collapse;width:100%;margin:8px 0 16px}"
        "th,td{border:1px solid #334155;padding:10px;text-align:left;vertical-align:top}"
        "th{width:24%;color:#7dd3fc;background:#141c2f}code{white-space:pre-wrap;"
        "overflow-wrap:anywhere;color:#dbeafe}li{margin:8px 0}footer{color:#94a3b8;"
        "margin-top:24px;font-size:12px}</style></head><body><main>"
        "<h1>CyberToolkit · Local report</h1><p>Generated locally from "
        + html.escape(source.name) + ".</p>" + body +
        "<footer>Generated by CyberToolkit. Review findings in their original context.</footer>"
        "</main></body></html>")
    try:
        output.write_text(document, encoding="utf-8")
    except OSError as error:
        raise ValueError(f"Cannot write HTML report: {error}") from error
    return {"source": str(source), "output": str(output), "bytes": output.stat().st_size}


def system_info() -> dict[str, str]:
    return {"operating_system": platform.system(), "release": platform.release(),
            "architecture": platform.machine(), "python": platform.python_version(),
            "working_directory": str(Path.cwd())}


def banner() -> None:
    cyan, white, muted, reset = "\033[96m", "\033[97m", "\033[90m", "\033[0m"
    print(f"{cyan}╭────────────────────────────────────────────────────────────────────╮")
    print(f"│ {white}CYBERTOOLKIT{cyan}   /   DEFENSIVE SECURITY WORKBENCH                      │")
    print(f"│ {muted}Local-first  •  Privacy-minded  •  Python {VERSION}{cyan}                         │")
    print(f"╰────────────────────────────────────────────────────────────────────╯{reset}")


def gui() -> int:
    """Launch an optional dark-themed desktop interface using Tkinter."""
    try:
        import io
        import tkinter as tk
        from contextlib import redirect_stderr, redirect_stdout
        from tkinter import ttk
    except ImportError:
        print("Tkinter is unavailable. Use the terminal dashboard instead.", file=sys.stderr)
        return 2

    root = tk.Tk()
    root.title(f"CyberToolkit • {VERSION}")
    root.geometry("980x680")
    root.minsize(760, 540)
    bg, panel, accent = "#0b1020", "#141c2f", "#38bdf8"
    root.configure(bg=bg)
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("TFrame", background=bg)
    style.configure("Panel.TFrame", background=panel)
    style.configure("TLabel", background=bg, foreground="#e5edf8", font=("Segoe UI", 10))
    style.configure("Title.TLabel", font=("Segoe UI", 23, "bold"), foreground="#f8fafc")
    style.configure("Muted.TLabel", foreground="#94a3b8", font=("Segoe UI", 9))
    style.configure("TButton", font=("Segoe UI", 10), padding=(12, 8))
    style.configure("Accent.TButton", background=accent, foreground="#07111f", font=("Segoe UI", 10, "bold"))
    style.map("Accent.TButton", background=[("active", "#7dd3fc")])
    style.configure("TEntry", fieldbackground="#0f172a", foreground="#f8fafc", insertcolor="#f8fafc")
    style.configure("TCombobox", fieldbackground="#0f172a", foreground="#f8fafc")

    outer = ttk.Frame(root, padding=24)
    outer.pack(fill="both", expand=True)
    header = ttk.Frame(outer)
    header.pack(fill="x", pady=(0, 20))
    ttk.Label(header, text="CYBERTOOLKIT", style="Title.TLabel").pack(anchor="w")
    ttk.Label(header, text="DEFENSIVE SECURITY WORKBENCH   /   LOCAL-FIRST", style="Muted.TLabel").pack(anchor="w", pady=(3, 0))

    body = ttk.Frame(outer)
    body.pack(fill="both", expand=True)
    sidebar = ttk.Frame(body, style="Panel.TFrame", padding=16)
    sidebar.pack(side="left", fill="y", padx=(0, 16))
    ttk.Label(sidebar, text="TOOLS", background=panel, foreground=accent,
              font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(0, 10))
    tools = [
        ("CyberTrace baseline", "trace-init"), ("CyberTrace review", "trace-review"),
        ("File signature inspector", "file-signature"), ("ZIP archive audit", "archive-audit"),
        ("Compare two files", "file-compare"), ("Permission audit", "permission-audit"),
        ("File entropy", "entropy-check"), ("Base64 encode", "base64-encode"),
        ("Base64 decode", "base64-decode"), ("Regex tester", "regex-test"),
        ("Timestamp converter", "timestamp"), ("Auth log audit", "log-audit"),
        ("Secret redaction preview", "redact-preview"),
        ("IOC extractor", "ioc-extract"), ("IOC defang", "ioc-defang"),
        ("IOC refang", "ioc-refang"), ("Text hasher", "hash-text"),
        ("Hex encode", "hex-encode"), ("Hex decode", "hex-decode"),
        ("Directory inventory", "inventory"),
        ("Subnet calculator", "subnet-info"), ("Text file diff", "text-diff"),
        ("CSV auditor", "csv-audit"), ("JSON document diff", "json-diff"),
        ("HTML report exporter", "report-html"),
        ("Configuration security audit", "config-audit"),
        ("Python dependency review", "requirements-audit"),
        ("Password check", "password-check"), ("Password generator", "password-generate"),
        ("File hash verification", "hash-verify"), ("File SHA-256", "hash-file"), ("File information", "file-info"),
        ("Directory manifest", "hash-dir"), ("Verify manifest", "verify-manifest"),
        ("IP inspector", "ip-info"), ("URL hygiene", "url-check"),
        ("Secret pattern scan", "secret-scan"), ("Duplicate finder", "duplicates"),
        ("JSON validator", "json-check"), ("Text statistics", "text-stats"),
        ("System information", "system-info"), ("Folder audit report", "folder-audit"),
    ]
    command_var = tk.StringVar(value="system-info")
    for label, command in tools:
        button = ttk.Button(sidebar, text=label, command=lambda value=command: command_var.set(value))
        button.pack(fill="x", pady=3)

    content = ttk.Frame(body, style="Panel.TFrame", padding=20)
    content.pack(side="left", fill="both", expand=True)
    ttk.Label(content, text="WORKSPACE", background=panel, foreground=accent,
              font=("Segoe UI", 10, "bold")).pack(anchor="w")
    ttk.Label(content, text="Selected tool", background=panel).pack(anchor="w", pady=(18, 5))
    command_box = ttk.Combobox(content, textvariable=command_var,
                               values=[item[1] for item in tools], state="readonly")
    command_box.pack(fill="x")
    ttk.Label(content, text="Arguments", background=panel).pack(anchor="w", pady=(14, 5))
    args_var = tk.StringVar()
    args_entry = ttk.Entry(content, textvariable=args_var)
    args_entry.pack(fill="x")
    command_var.trace_add("write", lambda *_: args_entry.configure(
        show="•" if command_var.get() == "password-check" else ""))
    ttk.Label(content, text="Password input is masked for password-check. Example: ./my-folder or ./file.txt",
              style="Muted.TLabel", background=panel).pack(anchor="w", pady=(5, 14))
    output = tk.Text(content, height=18, bg="#070c18", fg="#dbeafe",
                     insertbackground="#ffffff", relief="flat", wrap="word",
                     font=("Cascadia Mono", 9), padx=14, pady=14)
    output.pack(fill="both", expand=True)

    def run_selected() -> None:
        command = command_var.get()
        raw_args = args_var.get().strip()
        output.delete("1.0", "end")
        if command == "password-check":
            secret = args_var.get()
            rating, tips = password_feedback(secret)
            output.insert("end", f"Rating: {rating}\n")
            output.insert("end", "\n".join("• " + tip for tip in tips) or "No basic warning detected.")
            output.insert("end", "\n\nInput is kept in this window only; this is educational feedback.")
            args_var.set("")
            return
        try:
            buffer_out, buffer_err = io.StringIO(), io.StringIO()
            argv = [command, *shlex.split(raw_args)]
            with redirect_stdout(buffer_out), redirect_stderr(buffer_err):
                result = main(argv)
            output.insert("end", buffer_out.getvalue())
            if buffer_err.getvalue():
                output.insert("end", "\n" + buffer_err.getvalue())
            output.insert("end", f"\n[exit code: {result}]")
        except (ValueError, SystemExit) as error:
            output.insert("end", f"Input error: {error}")
        except Exception as error:
            output.insert("end", f"Tool error: {type(error).__name__}: {error}")

    actions = ttk.Frame(content, style="Panel.TFrame")
    actions.pack(fill="x", pady=(14, 0))
    ttk.Button(actions, text="Run tool", style="Accent.TButton", command=run_selected).pack(side="left")
    ttk.Button(actions, text="Clear output", command=lambda: output.delete("1.0", "end")).pack(side="left", padx=8)
    ttk.Label(outer, text="Offline-first • No telemetry • Use only on files and systems you are allowed to inspect",
              style="Muted.TLabel").pack(anchor="w", pady=(14, 0))
    root.mainloop()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cybertoolkit", description="A local-first defensive security workbench.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("dashboard", help="open the interactive terminal dashboard")
    commands.add_parser("gui", help="open the optional desktop interface (Tkinter)")
    commands.add_parser("password-check", help="evaluate a password locally (hidden input)")
    gen = commands.add_parser("password-generate", help="generate a secure random password")
    gen.add_argument("--length", type=int, default=20)
    hasher = commands.add_parser("hash-file", help="calculate a file SHA-256 digest")
    hasher.add_argument("file", type=Path)
    hash_verify = commands.add_parser("hash-verify", help="verify a file against an expected digest")
    hash_verify.add_argument("file", type=Path)
    hash_verify.add_argument("expected")
    hash_verify.add_argument("--algorithm", choices=("sha256", "sha384", "sha512", "sha3_256"), default="sha256")
    ip = commands.add_parser("ip-info", help="inspect an IP address offline")
    ip.add_argument("address")
    url = commands.add_parser("url-check", help="check URL hygiene without visiting it")
    url.add_argument("url")
    info = commands.add_parser("file-info", help="show local file metadata and SHA-256")
    info.add_argument("file", type=Path)
    manifest = commands.add_parser("hash-dir", help="create a SHA-256 integrity manifest for a directory")
    manifest.add_argument("directory", type=Path)
    manifest.add_argument("-o", "--output", type=Path, default=Path("cybertoolkit-manifest.json"))
    verify = commands.add_parser("verify-manifest", help="compare a directory with an integrity manifest")
    verify.add_argument("directory", type=Path)
    verify.add_argument("manifest", type=Path)
    scan = commands.add_parser("secret-scan", help="look for common secret patterns in local text files")
    scan.add_argument("directory", type=Path)
    duplicates = commands.add_parser("duplicates", help="find identical files by size and SHA-256")
    duplicates.add_argument("directory", type=Path)
    json_cmd = commands.add_parser("json-check", help="validate a JSON file and show its top-level type")
    json_cmd.add_argument("file", type=Path)
    stats = commands.add_parser("text-stats", help="count words, lines, characters and UTF-8 bytes")
    stats.add_argument("file", type=Path)
    trace_init = commands.add_parser("trace-init", help="create a CyberTrace folder baseline")
    trace_init.add_argument("directory", type=Path)
    trace_init.add_argument("-o", "--output", type=Path, default=Path("cybertrace-baseline.json"))
    trace_review = commands.add_parser("trace-review", help="review folder changes against a CyberTrace baseline")
    trace_review.add_argument("directory", type=Path)
    trace_review.add_argument("snapshot", type=Path)
    trace_review.add_argument("-o", "--output", type=Path)
    signature = commands.add_parser("file-signature", help="identify common file signatures and extension mismatches")
    signature.add_argument("file", type=Path)
    archive = commands.add_parser("archive-audit", help="inspect ZIP metadata without extracting files")
    archive.add_argument("file", type=Path)
    archive.add_argument("--max-entries", type=int, default=10000)
    archive.add_argument("--max-uncompressed-mb", type=int, default=500)
    compare = commands.add_parser("file-compare", help="compare two files by size and SHA-256")
    compare.add_argument("first", type=Path)
    compare.add_argument("second", type=Path)
    permissions = commands.add_parser("permission-audit", help="review risky local POSIX file permissions")
    permissions.add_argument("directory", type=Path)
    permissions.add_argument("-o", "--output", type=Path)
    entropy = commands.add_parser("entropy-check", help="estimate byte entropy of a local file")
    entropy.add_argument("file", type=Path)
    enc = commands.add_parser("base64-encode", help="encode UTF-8 text as Base64")
    enc.add_argument("text")
    dec = commands.add_parser("base64-decode", help="decode Base64 UTF-8 text")
    dec.add_argument("text")
    regex = commands.add_parser("regex-test", help="test a regular expression against sample text")
    regex.add_argument("pattern")
    regex.add_argument("sample")
    timestamp = commands.add_parser("timestamp", help="convert a Unix timestamp to UTC")
    timestamp.add_argument("value", type=float)
    log = commands.add_parser("log-audit", help="count common authentication events in a local log")
    log.add_argument("file", type=Path)
    redact = commands.add_parser("redact-preview", help="preview heuristic secret redaction without changing a file")
    redact.add_argument("file", type=Path)
    htext = commands.add_parser("hash-text", help="calculate a digest of UTF-8 text")
    htext.add_argument("text")
    htext.add_argument("--algorithm", choices=("sha256", "sha384", "sha512", "sha3_256"), default="sha256")
    henc = commands.add_parser("hex-encode", help="encode UTF-8 text as hexadecimal")
    henc.add_argument("text")
    hdec = commands.add_parser("hex-decode", help="decode hexadecimal UTF-8 text")
    hdec.add_argument("text")
    defang = commands.add_parser("ioc-defang", help="defang an indicator before sharing it")
    defang.add_argument("indicator")
    refang = commands.add_parser("ioc-refang", help="refang a previously defanged indicator")
    refang.add_argument("indicator")
    iocs = commands.add_parser("ioc-extract", help="extract IOC-like strings from a local text file")
    iocs.add_argument("file", type=Path)
    inventory = commands.add_parser("inventory", help="create a detailed local file inventory")
    inventory.add_argument("directory", type=Path)
    inventory.add_argument("-o", "--output", type=Path, default=Path("cybertoolkit-inventory.json"))
    subnet = commands.add_parser("subnet-info", help="calculate network and host details from CIDR")
    subnet.add_argument("network")
    diff = commands.add_parser("text-diff", help="compare two UTF-8 text files")
    diff.add_argument("first", type=Path)
    diff.add_argument("second", type=Path)
    csv_audit = commands.add_parser("csv-audit", help="check CSV structure and row consistency")
    csv_audit.add_argument("file", type=Path)
    config_audit = commands.add_parser("config-audit", help="review JSON or INI configuration for risky settings")
    config_audit.add_argument("file", type=Path)
    requirements_audit = commands.add_parser("requirements-audit", help="review Python requirements for dependency hygiene")
    requirements_audit.add_argument("file", type=Path)
    json_diff = commands.add_parser("json-diff", help="compare two JSON documents by path")
    json_diff.add_argument("first", type=Path)
    json_diff.add_argument("second", type=Path)
    html_report = commands.add_parser("report-html", help="render a local JSON report as standalone HTML")
    html_report.add_argument("file", type=Path)
    html_report.add_argument("-o", "--output", type=Path, default=Path("cybertoolkit-report.html"))
    commands.add_parser("system-info", help="show basic local runtime information")
    audit = commands.add_parser("folder-audit", help="create a read-only JSON hygiene report for a directory")
    audit.add_argument("directory", type=Path)
    audit.add_argument("-o", "--output", type=Path, default=Path("cybertoolkit-audit.json"))
    return parser


def dashboard() -> int:
    banner()
    options = [
        ("1", "Password strength check", "password-check"),
        ("2", "Secure password generator", "password-generate"),
        ("3", "File SHA-256", "hash-file"),
        ("40", "File hash verification", "hash-verify"),
        ("4", "Directory integrity manifest", "hash-dir"),
        ("5", "Verify directory integrity", "verify-manifest"),
        ("6", "IP address inspector", "ip-info"),
        ("7", "URL hygiene check", "url-check"),
        ("8", "File metadata", "file-info"),
        ("9", "Local secret-pattern scan", "secret-scan"),
        ("10", "Duplicate file finder", "duplicates"),
        ("11", "JSON validator", "json-check"),
        ("12", "Text statistics", "text-stats"),
        ("13", "System information", "system-info"),
        ("14", "Folder hygiene report", "folder-audit"),
        ("15", "CyberTrace baseline", "trace-init"),
        ("16", "CyberTrace review", "trace-review"),
        ("17", "File signature inspector", "file-signature"),
        ("18", "ZIP archive audit", "archive-audit"),
        ("19", "Compare two files", "file-compare"),
        ("20", "Permission audit", "permission-audit"),
        ("21", "File entropy", "entropy-check"),
        ("22", "Base64 encode", "base64-encode"),
        ("23", "Base64 decode", "base64-decode"),
        ("24", "Regex tester", "regex-test"),
        ("25", "Timestamp converter", "timestamp"),
        ("26", "Authentication log audit", "log-audit"),
        ("27", "Secret redaction preview", "redact-preview"),
        ("28", "IOC extractor", "ioc-extract"),
        ("29", "IOC defang", "ioc-defang"),
        ("30", "IOC refang", "ioc-refang"),
        ("31", "Text hasher", "hash-text"),
        ("32", "Hex encode", "hex-encode"),
        ("33", "Hex decode", "hex-decode"),
        ("34", "Directory inventory", "inventory"),
        ("35", "Subnet calculator", "subnet-info"),
        ("36", "Text file diff", "text-diff"),
        ("37", "CSV auditor", "csv-audit"),
        ("38", "JSON document diff", "json-diff"),
        ("39", "HTML report exporter", "report-html"),
        ("41", "Configuration security audit", "config-audit"),
        ("42", "Python dependency review", "requirements-audit"),
        ("0", "Quit", "quit"),
    ]
    while True:
        print("\n  TOOLS")
        cyan, reset = "\033[96m", "\033[0m"
        for key, label, _ in options:
            print(f"  {cyan}[{key:>2}]{reset}  {label}")
        try:
            choice = input("\n  cybertoolkit › ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\n  Session closed.")
            return 0
        if choice in ("0", "q", "quit", "exit"):
            print("  Session closed.")
            return 0
        selected = next((item for item in options if item[0] == choice), None)
        if not selected:
            print("  Unknown choice. Try again.")
            continue
        command = selected[2]
        try:
            arguments = input(f"  Arguments for {command} (or 'back'): ").strip()
            if arguments.lower() in ("back", "b"):
                continue
            if command == "password-check" and not arguments:
                result = main([command])
            elif command == "password-generate" and not arguments:
                result = main([command])
            elif command == "system-info" and not arguments:
                result = main([command])
            elif not arguments:
                print(f"  Usage: cybertoolkit {command} --help")
                continue
            else:
                result = main([command, *shlex.split(arguments)])
            print(f"\n  Completed (exit {result}).")
        except (EOFError, KeyboardInterrupt):
            print("\n  Returned to menu.")
        except ValueError as error:
            print(f"  Invalid input: {error}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "dashboard":
        return dashboard()
    if args.command == "gui":
        return gui()
    if args.command == "password-check":
        rating, tips = password_feedback(getpass.getpass("Password (input hidden): "))
        print(f"\nRating: {rating}")
        for tip in tips:
            print(f"  • {tip}")
        print("Educational check only; no breach database is queried.")
        return 0
    if args.command == "password-generate":
        try:
            print(generate_password(args.length))
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        return 0
    if args.command in ("hash-file", "file-info"):
        try:
            if args.command == "hash-file":
                print(f"SHA-256  {sha256_file(args.file)}  {args.file}")
            else:
                for key, value in file_info(args.file).items():
                    print(f"{key.replace('_', ' ').title():16} {value}")
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        return 0
    if args.command == "hash-verify":
        try:
            result = verify_file_hash(args.file, args.expected, args.algorithm)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        print(f"{result['algorithm'].upper()} verification: {'MATCH' if result['matches'] else 'MISMATCH'}")
        print(f"File:     {result['file']}")
        print(f"Expected: {result['expected']}")
        print(f"Actual:   {result['actual']}")
        return 0 if result["matches"] else 1
    if args.command == "ip-info":
        try:
            for key, value in inspect_ip(args.address).items():
                print(f"{key:12}: {value}")
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        return 0
    if args.command == "url-check":
        try:
            for warning in inspect_url(args.url):
                print(f"  • {warning}")
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        print("Offline heuristic only: the URL was not opened or contacted.")
        return 0
    if args.command == "hash-dir":
        try:
            result = create_manifest(args.directory, args.output)
            args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            print(f"Manifest saved: {args.output} ({len(result['files'])} files)")
            if result["errors"]:
                print(f"Warnings: {len(result['errors'])} file(s) could not be read.")
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        return 0
    if args.command == "verify-manifest":
        try:
            result = verify_manifest(args.directory, args.manifest)
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        for key in ("added", "modified", "missing", "errors"):
            print(f"{key.title():10}: {len(result[key])}")
            for item in result[key]:
                print(f"  • {item}")
        clean = not any(result.values())
        print("\n✓ Directory matches manifest." if clean else "\n! Differences detected.")
        return 0 if clean else 1
    if args.command == "secret-scan":
        try:
            findings = scan_secrets(args.directory)
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        for item in findings:
            print(f"{item['file']}:{item['line']}  {item['type']}")
        print(f"\n{len(findings)} possible finding(s). Review manually; false positives are possible.")
        return 1 if findings else 0
    if args.command == "duplicates":
        try:
            groups = find_duplicates(args.directory)
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        if not groups:
            print("No identical files found.")
        for number, group in enumerate(groups, 1):
            print(f"\nGroup {number}")
            for name in group:
                print(f"  • {name}")
        print(f"\n{len(groups)} duplicate group(s). No files were changed or deleted.")
        return 0
    if args.command == "json-check":
        try:
            result = validate_json(args.file)
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        if result["valid"]:
            print(f"Valid JSON • type: {result['type']} • top-level items: {result['top_level_items']}")
            return 0
        print(f"Invalid JSON at line {result['line']}, column {result['column']}: {result['error']}")
        return 1
    if args.command == "text-stats":
        try:
            for key, value in text_stats(args.file).items():
                print(f"{key.replace('_', ' ').title():16} {value}")
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        return 0
    if args.command == "entropy-check":
        try:
            result = file_entropy(args.file)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        for key, value in result.items():
            print(f"{key.replace('_', ' ').title():28} {value}")
        return 0
    if args.command == "base64-encode":
        print(encode_base64(args.text))
        return 0
    if args.command == "base64-decode":
        try:
            print(decode_base64(args.text))
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        return 0
    if args.command == "regex-test":
        try:
            result = test_regex(args.pattern, args.sample)
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        print(f"Matches: {result['count']}")
        for item in result["matches"]:
            print(f"  {item['start']}:{item['end']}  {item['match']}")
        return 0
    if args.command == "timestamp":
        try:
            for key, value in convert_timestamp(args.value).items():
                print(f"{key}: {value}")
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        return 0
    if args.command == "log-audit":
        try:
            result = audit_auth_log(args.file)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        for key, value in result.items():
            print(f"{key.replace('_', ' ').title():32} {value}")
        return 0
    if args.command == "redact-preview":
        try:
            result = redact_text_file(args.file)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        print(f"Redactions: {result['redactions']} • Original unchanged")
        print(result["preview"])
        print(result["note"])
        return 0
    if args.command == "hash-text":
        print(f"{args.algorithm.upper()}  {hash_text(args.text, args.algorithm)}")
        return 0
    if args.command == "hex-encode":
        print(encode_hex(args.text))
        return 0
    if args.command == "hex-decode":
        try:
            print(decode_hex(args.text))
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        return 0
    if args.command == "ioc-defang":
        print(defang_ioc(args.indicator))
        return 0
    if args.command == "ioc-refang":
        print(refang_ioc(args.indicator))
        return 0
    if args.command == "ioc-extract":
        try:
            result = extract_iocs(args.file)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        print(f"Indicators found: {result['total']}")
        for kind, values in result["indicators"].items():
            print(f"\n{kind.upper()} ({len(values)})")
            for value in values:
                print(f"  {defang_ioc(value)}")
        print(result["note"])
        return 0
    if args.command == "inventory":
        try:
            result = inventory_directory(args.directory, args.output)
            args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        print(f"Inventory saved: {args.output}")
        print(f"Files: {result['total_files']} • Total bytes: {result['total_bytes']}")
        print(f"Read errors: {len(result['errors'])}")
        return 0
    if args.command == "subnet-info":
        try:
            result = subnet_info(args.network)
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        for key, value in result.items():
            print(f"{key.replace('_', ' ').title():24} {value}")
        return 0
    if args.command == "text-diff":
        try:
            result = diff_text_files(args.first, args.second)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        print(f"Identical: {result['identical']} • +{result['added_lines']} / -{result['removed_lines']}")
        print("\n".join(result["diff"]) if result["diff"] else "No differences.")
        return 0 if result["identical"] else 1
    if args.command == "csv-audit":
        try:
            result = audit_csv_file(args.file)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        print(f"Rows: {result['rows']} • Columns: {result['columns']}")
        for finding in result["findings"]:
            print(f"[REVIEW] {finding}")
        if not result["findings"]:
            print("No basic CSV structure issues found.")
        return 1 if result["findings"] else 0
    if args.command == "config-audit":
        try:
            result = audit_config_file(args.file)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        print(f"Configuration: {result['file']} • Format: {result['format']}")
        print(f"Settings checked: {result['settings_checked']} • Findings: {len(result['findings'])}")
        for finding in result["findings"]:
            print(f"[{finding['severity'].upper()}] {finding['setting']}: {finding['issue']}")
        if not result["findings"]:
            print("No configured risk patterns detected.")
        print(result["note"])
        return 1 if any(item["severity"] == "high" for item in result["findings"]) else 0
    if args.command == "requirements-audit":
        try:
            result = audit_requirements_file(args.file)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        print(f"Requirements: {result['file']} • Packages checked: {result['packages_checked']}")
        for finding in result["findings"]:
            print(f"[{finding['severity'].upper()}] line {finding['line']} • {finding['package']}: {finding['issue']}")
        if not result["findings"]:
            print("No basic dependency hygiene issues detected.")
        print(result["note"])
        return 1 if any(item["severity"] in {"high", "medium"} for item in result["findings"]) else 0
    if args.command == "json-diff":
        try:
            result = diff_json_files(args.first, args.second)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        print(f"JSON documents: {'IDENTICAL' if result['identical'] else 'DIFFERENT'}")
        print(f"Added: {result['added']} • Removed: {result['removed']} • Modified: {result['modified']}")
        for item in result["changes"]:
            print(f"[{item['change'].upper()}] {item['path']}")
            if "before" in item:
                print(f"  before: {json.dumps(item['before'], ensure_ascii=False)}")
            if "after" in item:
                print(f"  after:  {json.dumps(item['after'], ensure_ascii=False)}")
        return 0 if result["identical"] else 1
    if args.command == "report-html":
        try:
            result = export_html_report(args.file, args.output)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        print(f"HTML report saved: {result['output']} ({result['bytes']} bytes)")
        print("Local standalone report; JSON values are HTML-escaped.")
        return 0
    if args.command == "system-info":
        for key, value in system_info().items():
            print(f"{key.replace('_', ' ').title():20} {value}")
        return 0
    if args.command == "file-signature":
        try:
            result = inspect_file_signature(args.file)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        for key, value in result.items():
            print(f"{key.replace('_', ' ').title():20} {value}")
        return 0
    if args.command == "archive-audit":
        try:
            if args.max_entries < 1 or args.max_uncompressed_mb < 1:
                raise ValueError("Archive limits must be positive integers.")
            result = audit_archive(args.file, max_entries=args.max_entries,
                                   max_uncompressed=args.max_uncompressed_mb * 1024 * 1024)
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        print(f"Archive: {result['archive']} • Entries: {result['entries']} • Uncompressed: {result['uncompressed_bytes']} bytes")
        for finding in result["findings"]:
            print(f"[{finding['severity'].upper()}] {finding['issue']}: {finding['detail']}")
        print(result["note"])
        return 1 if not result["safe_to_extract"] else 0
    if args.command == "file-compare":
        try:
            result = compare_files(args.first, args.second)
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        print("IDENTICAL" if result["identical"] else "DIFFERENT")
        print(f"First SHA-256:  {result['first_sha256']}")
        print(f"Second SHA-256: {result['second_sha256']}")
        print(f"Sizes: {result['first_size']} / {result['second_size']} bytes")
        return 0 if result["identical"] else 1
    if args.command == "permission-audit":
        try:
            report = audit_permissions(args.directory)
            if args.output:
                args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        print(f"Permission audit: {args.directory}")
        if not report["supported"]:
            print(report["note"])
            return 0
        print(f"Files checked: {report['files_checked']} • Findings: {len(report['findings'])}")
        for finding in report["findings"]:
            print(f"[{finding['severity'].upper()}] {finding['path']}: {finding['issue']}")
        if args.output:
            print(f"Report saved: {args.output}")
        print(report["note"])
        return 1 if any(item["severity"] == "high" for item in report["findings"]) else 0
    if args.command == "folder-audit":
        try:
            report = audit_directory(args.directory)
            args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        summary = report["summary"]
        print(f"Audit report saved: {args.output}")
        print(f"Files: {summary['files']} • Bytes: {summary['total_bytes']}")
        print(f"Duplicate groups: {len(report['duplicate_groups'])} • Possible secret matches: {len(report['possible_secrets'])}")
        return 0
    if args.command == "trace-init":
        try:
            snapshot = create_trace_snapshot(args.directory, args.output)
            args.output.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        print(f"CyberTrace baseline saved: {args.output}")
        print(f"Tracked files: {len(snapshot['files'])} • Read errors: {len(snapshot['errors'])}")
        return 0
    if args.command == "trace-review":
        try:
            report = review_trace(args.directory, args.snapshot)
            rendered = json.dumps(report, indent=2)
            if args.output:
                args.output.write_text(rendered + "\n", encoding="utf-8")
                print(f"Review report saved: {args.output}")
            print(f"CyberTrace risk: {report['risk_level'].upper()} ({report['risk_score']}/100)")
            for event in report["events"]:
                print(f"  [{event['event']}] {event['path']}: {' '.join(event['reasons'])}")
            print(report["interpretation"])
        except (OSError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
