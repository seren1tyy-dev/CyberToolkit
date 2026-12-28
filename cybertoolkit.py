#!/usr/bin/env python3
"""CyberToolkit: small, local-first cybersecurity learning utilities."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import ipaddress
import secrets
import string
import sys
from pathlib import Path
from urllib.parse import urlsplit


def password_feedback(password: str) -> tuple[str, list[str]]:
    """Return a simple educational password rating and improvement tips."""
    if not password:
        return "Weak", ["Enter a password to evaluate."]

    tips: list[str] = []
    if len(password) < 12:
        tips.append("Use at least 12 characters; longer passphrases are better.")
    if not any(ch.islower() for ch in password):
        tips.append("Add lowercase letters.")
    if not any(ch.isupper() for ch in password):
        tips.append("Add uppercase letters.")
    if not any(ch.isdigit() for ch in password):
        tips.append("Add numbers.")
    if not any(ch in string.punctuation for ch in password):
        tips.append("Consider adding symbols.")

    if len(password) < 8:
        rating = "Weak"
    elif len(password) < 12 or len(tips) >= 3:
        rating = "Needs improvement"
    elif tips:
        rating = "Fair"
    else:
        rating = "Good"
    return rating, tips


def generate_password(length: int = 20) -> str:
    """Generate a password using Python's cryptographically secure RNG."""
    if length < 12:
        raise ValueError("Password length must be at least 12 characters.")
    groups = [string.ascii_lowercase, string.ascii_uppercase,
              string.digits, "!@#$%^&*()-_=+"]
    chars = [secrets.choice(group) for group in groups]
    alphabet = "".join(groups)
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def sha256_file(path: Path) -> str:
    """Calculate a file's SHA-256 digest in memory-efficient chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inspect_ip(address: str) -> dict[str, str | bool]:
    """Describe an IP address using Python's offline ipaddress database."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as error:
        raise ValueError(f"Invalid IP address: {address}") from error
    return {
        "version": f"IPv{ip.version}",
        "address": str(ip),
        "private": ip.is_private,
        "global": ip.is_global,
        "loopback": ip.is_loopback,
        "multicast": ip.is_multicast,
        "reserved": ip.is_reserved,
    }


def inspect_url(value: str) -> list[str]:
    """Return offline URL hygiene warnings; never visits or resolves the URL."""
    candidate = value.strip()
    if not candidate:
        raise ValueError("URL cannot be empty.")
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        # Accessing .port also validates malformed port numbers.
        _ = parsed.port
    except ValueError as error:
        raise ValueError(f"Invalid URL: {error}") from error
    if parsed.scheme not in ("http", "https") or not hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL with a hostname.")

    warnings: list[str] = []
    if parsed.scheme == "http":
        warnings.append("The URL uses HTTP, so transport is not encrypted.")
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
        warnings.append("No basic URL hygiene issue was detected; this is not a safety verdict.")
    return warnings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cybertoolkit",
        description="Local-first cybersecurity learning utilities.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("password-check",
                        help="evaluate a password locally (hidden input)")
    generator = commands.add_parser("password-generate",
                                    help="generate a secure random password")
    generator.add_argument("--length", type=int, default=20,
                            help="length (minimum 12; default 20)")
    hasher = commands.add_parser("hash-file",
                                 help="calculate a local file's SHA-256 hash")
    hasher.add_argument("file", type=Path, help="path to the file")
    ip_parser = commands.add_parser("ip-info",
                                    help="inspect an IP address offline")
    ip_parser.add_argument("address", help="IPv4 or IPv6 address")
    url_parser = commands.add_parser("url-check",
                                     help="check basic URL hygiene offline")
    url_parser.add_argument("url", help="HTTP or HTTPS URL")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "password-check":
        password = getpass.getpass("Password (input hidden): ")
        rating, tips = password_feedback(password)
        print(f"Rating: {rating}")
        for tip in tips:
            print(f"- {tip}")
        print("Educational check only; this does not check breach databases.")
        return 0
    if args.command == "password-generate":
        try:
            print(generate_password(args.length))
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        return 0
    if args.command == "hash-file":
        try:
            print(f"SHA-256  {sha256_file(args.file)}  {args.file}")
        except OSError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
        return 0
    if args.command == "ip-info":
        try:
            details = inspect_ip(args.address)
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        for key, value in details.items():
            print(f"{key}: {value}")
        return 0
    if args.command == "url-check":
        try:
            warnings = inspect_url(args.url)
        except ValueError as error:
            print(f"Error: {error}", file=sys.stderr)
            return 2
        for warning in warnings:
            print(f"- {warning}")
        print("Offline heuristic only: the URL was not opened or contacted.")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
