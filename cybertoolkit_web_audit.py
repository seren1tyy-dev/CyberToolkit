#!/usr/bin/env python3
"""Passive HTTPS posture checks for explicitly authorized public domains.

The audit performs DNS resolution and one TLS handshake followed by an HTTP HEAD
request. It does not crawl, scan ports, follow redirects, or test exploit payloads.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from typing import Mapping

MAX_HEADER_BYTES = 64 * 1024
USER_AGENT = "CyberToolkit-WebAudit/0.1"


def normalize_domain(value: str) -> str:
    """Return a normalized DNS hostname; reject URLs, IP literals and bad labels."""
    if not isinstance(value, str):
        raise ValueError("A domain name is required.")
    candidate = value.strip().rstrip(".")
    if not candidate or any(token in candidate for token in ("://", "/", "\\", "@", " ")):
        raise ValueError("Enter a hostname only, without a scheme, path, port or credentials.")
    try:
        ipaddress.ip_address(candidate.strip("[]"))
    except ValueError:
        pass
    else:
        raise ValueError("This audit accepts DNS hostnames, not IP address literals.")
    try:
        hostname = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("The hostname is not valid IDNA.") from exc
    if len(hostname) > 253:
        raise ValueError("The hostname is too long.")
    labels = hostname.split(".")
    if len(labels) < 2 or any(
        not label or len(label) > 63
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("Enter a valid fully-qualified domain name.")
    return hostname


def analyze_security_headers(headers: Mapping[str, str]) -> list[dict[str, str]]:
    """Assess common browser security headers without making a vulnerability claim."""
    normalized = {str(key).lower(): str(value).strip() for key, value in headers.items()}
    checks = (
        ("content-security-policy", "medium", "Content Security Policy is missing",
         "Define a restrictive Content-Security-Policy suited to the application."),
        ("strict-transport-security", "medium", "HTTP Strict Transport Security is missing",
         "Enable HSTS after confirming HTTPS works for every intended hostname."),
        ("x-content-type-options", "low", "MIME-sniffing protection is missing",
         "Set X-Content-Type-Options: nosniff."),
        ("referrer-policy", "low", "Referrer-Policy is missing",
         "Choose a policy such as strict-origin-when-cross-origin."),
        ("permissions-policy", "info", "Permissions-Policy is missing",
         "Explicitly restrict browser features the application does not need."),
    )
    findings: list[dict[str, str]] = []
    for header, severity, title, recommendation in checks:
        if not normalized.get(header):
            findings.append({
                "severity": severity, "title": title,
                "header": header, "recommendation": recommendation,
            })
    if not normalized.get("x-frame-options") and "frame-ancestors" not in normalized.get(
        "content-security-policy", ""
    ).lower():
        findings.append({
            "severity": "medium",
            "title": "Clickjacking protection is not apparent",
            "header": "x-frame-options",
            "recommendation": "Set X-Frame-Options or a frame-ancestors CSP directive.",
        })
    cookie = normalized.get("set-cookie", "")
    if cookie:
        flags = {part.strip().split("=", 1)[0].lower() for part in cookie.split(";")}
        for flag, title in (
            ("secure", "A Set-Cookie header is missing the Secure attribute"),
            ("httponly", "A Set-Cookie header is missing the HttpOnly attribute"),
            ("samesite", "A Set-Cookie header is missing the SameSite attribute"),
        ):
            if flag not in flags:
                findings.append({
                    "severity": "medium", "title": title, "header": "set-cookie",
                    "recommendation": f"Review cookie scope and add the {flag.title()} attribute where appropriate.",
                })
    return findings


def _read_response_headers(connection: ssl.SSLSocket, hostname: str) -> tuple[str, dict[str, str]]:
    request = (
        f"HEAD / HTTP/1.1\r\nHost: {hostname}\r\n"
        f"User-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    connection.sendall(request)
    data = bytearray()
    while b"\r\n\r\n" not in data and len(data) < MAX_HEADER_BYTES:
        chunk = connection.recv(min(4096, MAX_HEADER_BYTES - len(data)))
        if not chunk:
            break
        data.extend(chunk)
    if len(data) >= MAX_HEADER_BYTES and b"\r\n\r\n" not in data:
        raise ValueError("The server response headers exceed the 64 KiB safety limit.")
    header_block = bytes(data).split(b"\r\n\r\n", 1)[0]
    lines = header_block.decode("iso-8859-1").split("\r\n")
    if not lines or not re.match(r"^HTTP/\d(?:\.\d)? \d{3}(?: |$)", lines[0]):
        raise ValueError("The server did not return a valid HTTP status line.")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key in headers:
            headers[key] += "; " + value
        else:
            headers[key] = value
    return lines[0], headers


def audit_domain(domain: str, timeout: float = 5.0) -> dict[str, object]:
    """Inspect HTTPS on TCP/443 for one explicitly supplied public DNS hostname."""
    hostname = normalize_domain(domain)
    if not 1.0 <= float(timeout) <= 10.0:
        raise ValueError("Timeout must be between 1 and 10 seconds.")
    try:
        records = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed: {exc}") from exc
    addresses = sorted({record[4][0] for record in records})
    if not addresses:
        raise ValueError("The hostname did not resolve to an address.")
    parsed = [ipaddress.ip_address(address) for address in addresses]
    if any(not address.is_global for address in parsed):
        raise ValueError("Private, loopback, link-local and reserved destinations are not audited.")
    context = ssl.create_default_context()
    raw = None
    try:
        raw = socket.create_connection((addresses[0], 443), timeout=float(timeout))
        with context.wrap_socket(raw, server_hostname=hostname) as connection:
            raw = None
            certificate = connection.getpeercert()
            status, headers = _read_response_headers(connection, hostname)
            expiry_text = certificate.get("notAfter")
            expiry = (
                datetime.fromtimestamp(ssl.cert_time_to_seconds(expiry_text), timezone.utc)
                if expiry_text else None
            )
            days_remaining = (
                (expiry - datetime.now(timezone.utc)).days if expiry else None
            )
            return {
                "target": hostname,
                "resolved_addresses": addresses,
                "http_status_line": status,
                "tls": {
                    "version": connection.version(),
                    "cipher": connection.cipher()[0] if connection.cipher() else None,
                    "certificate_verified": True,
                    "certificate_expires_utc": expiry.isoformat() if expiry else None,
                    "certificate_days_remaining": days_remaining,
                },
                "security_headers": headers,
                "findings": analyze_security_headers(headers),
                "limitations": [
                    "One HTTPS HEAD request to / only; redirects are not followed.",
                    "Header checks are heuristic and do not prove the application is secure.",
                    "Only the first resolved public address is checked.",
                ],
            }
    except (OSError, ssl.SSLError) as exc:
        raise ValueError(f"HTTPS inspection failed: {exc}") from exc
    finally:
        if raw is not None:
            raw.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cybertoolkit-web-audit",
        description="Passive HTTPS posture review for an authorized public domain.",
    )
    parser.add_argument("domain", help="DNS hostname you own or are authorized to assess")
    parser.add_argument("--timeout", type=float, default=5.0, help="connection timeout (1–10 seconds)")
    parser.add_argument("--json", action="store_true", help="emit JSON (default)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = audit_domain(args.domain, args.timeout)
    except (ValueError, OSError) as exc:
        print(f"Web audit error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
