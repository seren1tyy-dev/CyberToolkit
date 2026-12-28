#!/usr/bin/env python3
"""CyberToolkit: small, local-first cybersecurity learning utilities."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import secrets
import string
import sys
from pathlib import Path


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
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
