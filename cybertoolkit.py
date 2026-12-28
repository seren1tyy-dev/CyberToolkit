#!/usr/bin/env python3
"""CyberToolkit: local-first defensive security learning utilities."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import ipaddress
import json
import re
import secrets
import shlex
import string
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

VERSION = "0.2.0"
CHUNK_SIZE = 1024 * 1024
SKIP_DIRS = {".git", ".venv", "__pycache__", "node_modules", ".mypy_cache", ".pytest_cache"}
SECRET_PATTERNS = [
    ("Generic API token", re.compile(r"(?i)(api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{16,}")),
    ("Private key header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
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


def inspect_ip(address: str) -> dict[str, str | bool]:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as error:
        raise ValueError(f"Invalid IP address: {address}") from error
    return {"version": f"IPv{ip.version}", "address": str(ip), "private": ip.is_private,
            "global": ip.is_global, "loopback": ip.is_loopback,
            "multicast": ip.is_multicast, "reserved": ip.is_reserved}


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
    if not path.is_file():
        raise ValueError(f"Not a regular file: {path}")
    stat = path.stat()
    return {"name": path.name, "extension": path.suffix.lower() or "(none)",
            "size_bytes": stat.st_size, "modified_utc": datetime.fromtimestamp(
                stat.st_mtime, timezone.utc).isoformat(timespec="seconds"),
            "sha256": sha256_file(path)}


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
    entries = {}
    errors = []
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
    if manifest.get("format") != "cybertoolkit-manifest" or manifest.get("version") != 1:
        raise ValueError("Unsupported or invalid CyberToolkit manifest.")
    expected = manifest.get("files")
    if not isinstance(expected, dict) or any(
        not isinstance(k, str) or not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v)
        for k, v in expected.items()
    ):
        raise ValueError("Manifest file list is invalid.")
    actual = {}
    errors = []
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
            if path.stat().st_size > 2_000_000:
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


def banner() -> None:
    print("\033[96m╭──────────────────────────────────────────────────────────╮")
    print("│  CYBERTOOLKIT  \033[97m◆\033[96m  LOCAL SECURITY WORKBENCH                  │")
    print("│  \033[90mDefensive utilities • Offline-first • Python " + VERSION + "\033[96m             │")
    print("╰──────────────────────────────────────────────────────────╯\033[0m")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cybertoolkit", description="A local-first defensive security workbench.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("dashboard", help="open the interactive terminal dashboard")
    commands.add_parser("password-check", help="evaluate a password locally (hidden input)")
    gen = commands.add_parser("password-generate", help="generate a secure random password")
    gen.add_argument("--length", type=int, default=20)
    hasher = commands.add_parser("hash-file", help="calculate a file SHA-256 digest")
    hasher.add_argument("file", type=Path)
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
    return parser


def dashboard() -> int:
    banner()
    options = [
        ("1", "Password strength check", "password-check"),
        ("2", "Secure password generator", "password-generate"),
        ("3", "File SHA-256", "hash-file"),
        ("4", "Directory integrity manifest", "hash-dir"),
        ("5", "Verify directory integrity", "verify-manifest"),
        ("6", "IP address inspector", "ip-info"),
        ("7", "URL hygiene check", "url-check"),
        ("8", "File information", "file-info"),
        ("9", "Local secret pattern scan", "secret-scan"),
        ("0", "Quit", "quit"),
    ]
    for key, label, _ in options:
        print(f"  \033[96m[{key}]\033[0m  {label}")
    print("\n  Choose a tool, then use its command with --help for arguments.")
    while True:
        try:
            choice = input("\n  \033[96mcybertoolkit › \033[0m").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n  Bye.")
            return 0
        if choice in ("0", "q", "quit"):
            print("  Bye.")
            return 0
        selected = next((item for item in options if item[0] == choice), None)
        if selected:
            command = selected[2]
            try:
                arguments = input(f"  Arguments for {command} (leave empty for defaults): ").strip()
                return_code = main([command, *shlex.split(arguments)])
                print(f"\n  Finished with exit code {return_code}.")
            except (EOFError, KeyboardInterrupt):
                print("\n  Returned to dashboard.")
            except ValueError as error:
                print(f"  Invalid arguments: {error}")
        else:
            print("  Unknown choice. Select a number from 0 to 9.")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "dashboard":
        return dashboard()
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
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
