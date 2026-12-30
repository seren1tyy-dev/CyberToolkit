#!/usr/bin/env python3
"""CyberToolkit Plus: optional local-first analysis suite for CyberToolkit."""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import importlib.util
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import string
import struct
import sys
from pathlib import Path
from typing import Any, Callable

VERSION = "0.14.0"
MAX_PCAP_BYTES = 128 * 1024 * 1024
MAX_PACKET_BYTES = 4 * 1024 * 1024
DEFAULT_HOME = Path.home() / ".cybertoolkit"
IOC_FILE = DEFAULT_HOME / "intel.json"
HISTORY_FILE = DEFAULT_HOME / "history.json"
PLUGIN_DIR = DEFAULT_HOME / "plugins"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

def _safe_json_read(path: Path, default: Any) -> Any:
    if path.is_symlink():
        raise ValueError(f"Refusing to read symlink: {path}")
    if not path.exists():
        return default
    if path.stat().st_size > 4_000_000:
        raise ValueError("Local data file exceeds the 4 MB safety limit.")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read local data: {exc}") from exc

def _safe_json_write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {path}")
    temporary = path.with_suffix(path.suffix + ".tmp")
    if temporary.is_symlink():
        raise ValueError(f"Refusing to write symlink: {temporary}")
    temporary.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temporary, path)

def normalize_domain(value: str) -> str:
    raw = value.strip().rstrip(".")
    if "://" in raw or "/" in raw or "@" in raw:
        raise ValueError("Enter a hostname only, without URL paths or credentials.")
    try:
        host = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid internationalized domain name.") from exc
    if not DOMAIN_RE.fullmatch(host) or len(host) > 253:
        raise ValueError("Invalid hostname.")
    if all(part.isdigit() for part in host.split(".")):
        raise ValueError("A numeric address is not a domain name; use an IP indicator.")
    return host

def osint_domain_profile(domain: str) -> dict[str, Any]:
    """Passive domain context: local parsing and system resolver only; no port scan or HTTP request."""
    host = normalize_domain(domain)
    labels = host.split(".")
    result: dict[str, Any] = {
        "domain": host,
        "registrable_hint": ".".join(labels[-2:]) if len(labels) >= 2 else host,
        "subdomain_labels": labels[:-2],
        "fqdn": host,
        "checked_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "method": "system DNS resolver (passive lookup)",
        "addresses": [],
        "warnings": [],
    }
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        result["addresses"] = sorted({item[4][0] for item in records})
    except socket.gaierror as exc:
        result["warnings"].append(f"System resolver returned no address: {exc}")
    for address in result["addresses"]:
        ip = ipaddress.ip_address(address)
        if not ip.is_global:
            result["warnings"].append(f"{address} is not globally routable.")
    if not result["warnings"]:
        result["warnings"].append("DNS resolution is not a trust or reputation verdict.")
    return result

def analyze_password(password: str) -> dict[str, Any]:
    """Estimate password strength without storing, printing, or transmitting the input."""
    if not isinstance(password, str):
        raise ValueError("Password must be text.")
    if not password:
        return {"score": 0, "label": "Very weak", "length": 0, "entropy_bits_estimate": 0.0,
                "suggestions": ["Use a long, unique passphrase."]}
    pool = 0
    pool += 26 if any(c.islower() for c in password) else 0
    pool += 26 if any(c.isupper() for c in password) else 0
    pool += 10 if any(c.isdigit() for c in password) else 0
    pool += 32 if any(c in string.punctuation for c in password) else 0
    pool += 1 if any(c.isspace() for c in password) else 0
    entropy = len(password) * math.log2(max(pool, 1))
    suggestions: list[str] = []
    if len(password) < 14:
        suggestions.append("Prefer 14+ characters; a longer passphrase is usually better.")
    if len(password) < 20:
        suggestions.append("Consider a longer, unique passphrase.")
    if not any(c.islower() for c in password): suggestions.append("Add lowercase letters.")
    if not any(c.isupper() for c in password): suggestions.append("Add uppercase letters.")
    if not any(c.isdigit() for c in password): suggestions.append("Add numbers.")
    if not any(c in string.punctuation for c in password): suggestions.append("Symbols can add variety.")
    if re.search(r"(.)\1{3,}", password): suggestions.append("Avoid long runs of repeated characters.")
    if re.search(r"(?i)(password|qwerty|letmein|admin|welcome|123456)", password):
        suggestions.append("Avoid common words and keyboard patterns.")
        entropy *= 0.55
    score = min(100, max(0, round(entropy / 1.2)))
    if len(password) < 8: score = min(score, 20)
    label = "Very weak" if score < 25 else "Weak" if score < 40 else "Fair" if score < 60 else "Strong" if score < 80 else "Very strong"
    return {"score": score, "label": label, "length": len(password),
            "entropy_bits_estimate": round(entropy, 1), "suggestions": suggestions,
            "note": "Heuristic estimate only; not a breach check. Input is not retained."}

def _read_pcap(path: Path) -> dict[str, Any]:
    """Read classic PCAP Ethernet captures, bounded to 128 MiB; never transmits packets."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("PCAP input must be a regular, non-symlink file.")
    if path.stat().st_size > MAX_PCAP_BYTES:
        raise ValueError("PCAP exceeds the 128 MiB safety limit.")
    raw = path.read_bytes()
    if len(raw) < 24:
        raise ValueError("File is too short to be a classic PCAP.")
    magics = {
        b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
        b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
        b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
        b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
    }
    if raw[:4] not in magics:
        raise ValueError("Unsupported capture format. Expected classic PCAP (not PCAPNG).")
    endian, precision = magics[raw[:4]]
    major, minor, _zone, _sigfigs, snaplen, linktype = struct.unpack(endian + "HHIIII", raw[4:24])
    if (major, minor) != (2, 4):
        raise ValueError(f"Unsupported PCAP version {major}.{minor}.")
    if linktype != 1:
        raise ValueError(f"Only Ethernet link type is supported (found {linktype}).")
    packets = 0
    captured_bytes = 0
    protocols: collections.Counter[str] = collections.Counter()
    sources: collections.Counter[str] = collections.Counter()
    destinations: collections.Counter[str] = collections.Counter()
    ports: collections.Counter[str] = collections.Counter()
    truncated = 0
    offset = 24
    while offset < len(raw):
        if len(raw) - offset < 16:
            raise ValueError("Truncated PCAP packet header.")
        _sec, _fraction, included, original = struct.unpack(endian + "IIII", raw[offset:offset + 16])
        offset += 16
        if included > MAX_PACKET_BYTES or included > snaplen:
            raise ValueError("Packet record exceeds the configured safety limit or snap length.")
        if included > len(raw) - offset:
            raise ValueError("Truncated PCAP packet data.")
        frame = raw[offset:offset + included]
        offset += included
        packets += 1
        captured_bytes += included
        if original > included:
            truncated += 1
        if len(frame) < 14:
            protocols["short-ethernet"] += 1
            continue
        ethertype = struct.unpack("!H", frame[12:14])[0]
        if ethertype == 0x0800 and len(frame) >= 34:
            ihl = (frame[14] & 15) * 4
            if ihl < 20 or len(frame) < 14 + ihl:
                protocols["malformed-ipv4"] += 1
                continue
            proto = frame[23]
            src = str(ipaddress.ip_address(frame[26:30]))
            dst = str(ipaddress.ip_address(frame[30:34]))
            name = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(proto, f"IPv4-{proto}")
            sources[src] += 1; destinations[dst] += 1
            transport = 14 + ihl
            if proto in (6, 17) and len(frame) >= transport + 4:
                sport, dport = struct.unpack("!HH", frame[transport:transport + 4])
                ports[f"{sport} → {dport}/{name}"] += 1
            protocols[name] += 1
        elif ethertype == 0x86DD and len(frame) >= 54:
            src = str(ipaddress.ip_address(frame[22:38]))
            dst = str(ipaddress.ip_address(frame[38:54]))
            proto = frame[20]
            name = {6: "TCPv6", 17: "UDPv6", 58: "ICMPv6"}.get(proto, f"IPv6-{proto}")
            sources[src] += 1; destinations[dst] += 1
            if proto in (6, 17) and len(frame) >= 58:
                sport, dport = struct.unpack("!HH", frame[54:58])
                ports[f"{sport} → {dport}/{name}"] += 1
            protocols[name] += 1
        else:
            protocols["other"] += 1
    return {"file": path.name, "packets": packets, "captured_bytes": captured_bytes,
            "protocols": dict(protocols.most_common()), "top_sources": sources.most_common(10),
            "top_destinations": destinations.most_common(10), "top_ports": ports.most_common(10),
            "truncated_packets": truncated,
            "note": "Offline metadata summary only; no payload reconstruction, decryption, or network activity."}

def _normalize_ioc(kind: str, value: str) -> str:
    kind = kind.lower()
    raw = value.strip()
    if kind == "ip":
        return str(ipaddress.ip_address(raw))
    if kind == "domain":
        return normalize_domain(raw)
    if kind == "hash":
        if not re.fullmatch(r"(?i)(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})", raw):
            raise ValueError("Hash must be a 32, 40, 64, or 128 character hexadecimal digest.")
        return raw.lower()
    if kind == "url":
        if not re.match(r"(?i)^https?://[^/\s]+", raw):
            raise ValueError("URL IOC must start with http:// or https://.")
        if len(raw) > 2048:
            raise ValueError("URL IOC is too long.")
        return raw
    raise ValueError("IOC type must be ip, domain, hash, or url.")

def intel_add(kind: str, value: str, source: str = "manual", note: str = "") -> dict[str, Any]:
    normalized = _normalize_ioc(kind, value)
    data = _safe_json_read(IOC_FILE, {"format": "cybertoolkit-intel", "version": 1, "indicators": []})
    if not isinstance(data, dict) or data.get("format") != "cybertoolkit-intel" or not isinstance(data.get("indicators"), list):
        raise ValueError("Threat-intelligence store has an unsupported format.")
    if any(item.get("type") == kind and item.get("value") == normalized for item in data["indicators"] if isinstance(item, dict)):
        return {"added": False, "type": kind, "value": normalized, "reason": "already exists"}
    data["indicators"].append({"type": kind, "value": normalized, "source": source[:120],
                               "note": note[:500], "added_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")})
    _safe_json_write(IOC_FILE, data)
    return {"added": True, "type": kind, "value": normalized}

def intel_list() -> list[dict[str, Any]]:
    data = _safe_json_read(IOC_FILE, {"format": "cybertoolkit-intel", "version": 1, "indicators": []})
    if not isinstance(data, dict) or not isinstance(data.get("indicators"), list):
        raise ValueError("Threat-intelligence store is invalid.")
    return [item for item in data["indicators"] if isinstance(item, dict)]

def intel_correlate(text: str) -> list[dict[str, Any]]:
    if len(text) > 5_000_000:
        raise ValueError("Correlation input exceeds the 5 MB text limit.")
    matches = []
    for item in intel_list():
        value = str(item.get("value", ""))
        if value and value.casefold() in text.casefold():
            matches.append({"type": item.get("type"), "value": value, "source": item.get("source", "unknown")})
    return matches

class PluginRegistry:
    """Small explicit registry; local plugins must expose register(registry)."""
    def __init__(self) -> None:
        self._commands: dict[str, tuple[str, Callable[[list[str]], Any]]] = {}
    def register(self, name: str, description: str, handler: Callable[[list[str]], Any]) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_-]{1,39}", name) or name in self._commands:
            raise ValueError(f"Invalid or duplicate plugin command: {name}")
        if not callable(handler):
            raise ValueError("Plugin handler must be callable.")
        self._commands[name] = (description[:200], handler)
    def list(self) -> list[dict[str, str]]:
        return [{"name": name, "description": meta[0]} for name, meta in sorted(self._commands.items())]
    def run(self, name: str, args: list[str]) -> Any:
        if name not in self._commands:
            raise ValueError(f"Unknown plugin command: {name}")
        return self._commands[name][1](args)

def load_plugins(directory: Path = PLUGIN_DIR) -> PluginRegistry:
    registry = PluginRegistry()
    if not directory.exists():
        return registry
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Plugin directory must be a real directory, not a symlink.")
    for path in sorted(directory.glob("*.py")):
        if path.is_symlink() or not path.is_file() or path.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(f"cybertoolkit_user_plugin_{path.stem}", path)
        if spec is None or spec.loader is None:
            continue
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        register = getattr(module, "register", None)
        if not callable(register):
            raise ValueError(f"Plugin {path.name} must define register(registry).")
        register(registry)
    return registry

def append_history(action: str, summary: str) -> None:
    history = _safe_json_read(HISTORY_FILE, [])
    if not isinstance(history, list):
        history = []
    history.append({"time": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                    "action": action[:80], "summary": summary[:240]})
    _safe_json_write(HISTORY_FILE, history[-100:])

def launch_dashboard() -> int:
    """Launch a compact dark desktop dashboard; Tkinter is optional."""
    try:
        import tkinter as tk
        from tkinter import filedialog, simpledialog, ttk
    except ImportError as exc:
        print(f"Tkinter is unavailable: {exc}. Use CLI commands instead.", file=sys.stderr)
        return 2
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"Dashboard unavailable: {exc}. Use CLI commands instead.", file=sys.stderr)
        return 2
    root.title(f"CyberToolkit Dashboard · {VERSION}")
    root.geometry("1040x700")
    root.minsize(820, 560)
    bg, panel, card, accent, fg, muted = "#080d19", "#101a2b", "#142238", "#7c9cff", "#edf3ff", "#91a4c1"
    root.configure(bg=bg)
    style = ttk.Style(root); style.theme_use("clam")
    style.configure(".", background=bg, foreground=fg, font=("Segoe UI", 10))
    style.configure("TFrame", background=bg)
    style.configure("Panel.TFrame", background=panel)
    style.configure("Card.TFrame", background=card)
    style.configure("TLabel", background=bg, foreground=fg)
    style.configure("Muted.TLabel", foreground=muted)
    style.configure("Title.TLabel", font=("Segoe UI", 24, "bold"), foreground=fg)
    style.configure("CardTitle.TLabel", background=card, foreground=muted)
    style.configure("CardValue.TLabel", background=card, foreground=fg, font=("Segoe UI", 22, "bold"))
    outer = ttk.Frame(root, padding=24); outer.pack(fill="both", expand=True)
    ttk.Label(outer, text="CYBERTOOLKIT", style="Title.TLabel").pack(anchor="w")
    ttk.Label(outer, text="DEFENSIVE SECURITY WORKSPACE  /  LOCAL-FIRST", style="Muted.TLabel").pack(anchor="w", pady=(2, 18))
    cards = ttk.Frame(outer); cards.pack(fill="x")
    try:
        indicators = len(intel_list())
        history = _safe_json_read(HISTORY_FILE, [])
        events = len(history) if isinstance(history, list) else 0
    except ValueError:
        indicators, events = 0, 0
    for label, value in (("Threat indicators", indicators), ("Recent actions", events), ("Plugin directory", "Ready" if PLUGIN_DIR.exists() else "Empty")):
        box = ttk.Frame(cards, style="Card.TFrame", padding=18); box.pack(side="left", fill="x", expand=True, padx=(0, 12))
        ttk.Label(box, text=label, style="CardTitle.TLabel").pack(anchor="w")
        ttk.Label(box, text=str(value), style="CardValue.TLabel").pack(anchor="w", pady=(8, 0))
    mid = ttk.Frame(outer); mid.pack(fill="both", expand=True, pady=18)
    left = ttk.Frame(mid, style="Panel.TFrame", padding=18); left.pack(side="left", fill="both", expand=True, padx=(0, 12))
    ttk.Label(left, text="QUICK TOOLS", background=panel, foreground=accent).pack(anchor="w", pady=(0, 12))
    actions = [("Domain OSINT", "osint-domain"), ("PCAP Analyzer", "pcap-analyze"), ("Password Lab", "password-lab"),
               ("Threat Intelligence", "intel-list"), ("Plugin Manager", "plugins-list"), ("Beginner guide", "docs")]
    for label, command in actions:
        ttk.Button(left, text=label, command=lambda c=command: show_command(c)).pack(fill="x", pady=4)
    right = ttk.Frame(mid, style="Panel.TFrame", padding=18); right.pack(side="left", fill="both", expand=True)
    ttk.Label(right, text="RECENT ACTIVITY", background=panel, foreground=accent).pack(anchor="w")
    view = tk.Text(right, bg="#080d19", fg=fg, insertbackground=fg, relief="flat", wrap="word", padx=12, pady=12)
    view.pack(fill="both", expand=True, pady=(12, 0))
    def refresh() -> None:
        view.delete("1.0", "end")
        try: rows = _safe_json_read(HISTORY_FILE, [])
        except ValueError as exc: rows = [{"action": "History error", "summary": str(exc), "time": ""}]
        for row in rows[-20:] if isinstance(rows, list) else []:
            view.insert("end", f"{row.get('time','')}  ·  {row.get('action','')}\n{row.get('summary','')}\n\n")
        if not view.get("1.0", "end").strip(): view.insert("end", "No actions recorded yet.\n")
    def show_command(command: str) -> None:
        try:
            if command == "osint-domain":
                value = simpledialog.askstring("Domain OSINT", "Hostname to inspect:", parent=root)
                if not value: return
                result = osint_domain_profile(value)
                append_history("osint-domain", value)
            elif command == "pcap-analyze":
                selected = filedialog.askopenfilename(parent=root, title="Select a classic PCAP capture",
                    filetypes=[("PCAP captures", "*.pcap *.cap"), ("All files", "*.*")])
                if not selected: return
                result = _read_pcap(Path(selected))
                append_history("pcap-analyze", f"{Path(selected).name}: {result['packets']} packets")
            elif command == "password-lab":
                value = simpledialog.askstring("Password Lab", "Password to evaluate (not stored):",
                                               show="*", parent=root)
                if value is None: return
                result = analyze_password(value)
                append_history("password-lab", f"Evaluated password length {len(value)} (no password retained)")
                value = ""
            elif command == "intel-list":
                result = intel_list()
            elif command == "plugins-list":
                result = load_plugins().list()
            else:
                result = {"guide": "Run cybertoolkit-plus docs in a terminal for the chapter selector.",
                          "chapters": ["Getting started", "Domain OSINT", "PCAP Analyzer",
                                       "Password Lab", "Threat Intelligence", "Plugins"]}
            refresh()
            view.insert("end", f"\n{command.upper()}\n{'-' * 32}\n")
            view.insert("end", json.dumps(result, indent=2, ensure_ascii=False, default=str) + "\n")
        except (OSError, UnicodeError, ValueError, socket.error) as exc:
            view.insert("end", f"\n{command}: {exc}\n")
        refresh()
    refresh()
    ttk.Label(outer, text="Offline-first • No telemetry • Inspect only data you are authorized to analyze", style="Muted.TLabel").pack(anchor="w")
    root.mainloop()
    return 0

def interactive_docs() -> int:
    pages = {
        "1": ("Getting started", "CyberToolkit Plus adds optional modules without changing the original CLI.\nInstall: python -m pip install -e .\nLaunch: cybertoolkit-plus dashboard"),
        "2": ("Domain OSINT", "Run: cybertoolkit-plus osint-domain example.org\nUses the system DNS resolver only. No port scan, HTTP request, or reputation claim."),
        "3": ("PCAP Analyzer", "Run: cybertoolkit-plus pcap-analyze capture.pcap\nSupports classic Ethernet PCAP. PCAPNG and non-Ethernet link types are not supported."),
        "4": ("Password Lab", "Run: cybertoolkit-plus password-lab\nInput is hidden in the terminal and never saved. Estimates are educational, not breach checks."),
        "5": ("Threat Intelligence", "Add: cybertoolkit-plus intel-add domain example.org --source training\nList: cybertoolkit-plus intel-list\nCorrelate: cybertoolkit-plus intel-correlate sample.txt"),
        "6": ("Plugins", "Place a Python file in ~/.cybertoolkit/plugins/. It must define register(registry) and call registry.register(name, description, handler). Plugins execute with your user permissions; only install code you trust."),
    }
    print("\nCYBERTOOLKIT PLUS · BEGINNER GUIDE")
    for key, (title, _) in pages.items(): print(f"  [{key}] {title}")
    choice = input("Choose a chapter (or q): ").strip().lower()
    if choice in ("q", "quit", "0"): return 0
    if choice not in pages: print("Unknown chapter."); return 2
    title, body = pages[choice]
    print(f"\n{title}\n{'-' * len(title)}\n{body}")
    return 0

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cybertoolkit-plus", description="CyberToolkit optional defensive analysis suite")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("dashboard", help="open the desktop dashboard")
    domain = sub.add_parser("osint-domain", help="passive DNS context for a domain")
    domain.add_argument("domain")
    pcap = sub.add_parser("pcap-analyze", help="summarize a classic Ethernet PCAP offline")
    pcap.add_argument("file", type=Path)
    pcap.add_argument("--output", type=Path)
    sub.add_parser("password-lab", help="evaluate a password locally with hidden input")
    add = sub.add_parser("intel-add", help="add a local threat indicator")
    add.add_argument("type", choices=("ip", "domain", "hash", "url")); add.add_argument("value")
    add.add_argument("--source", default="manual"); add.add_argument("--note", default="")
    sub.add_parser("intel-list", help="list locally stored threat indicators")
    corr = sub.add_parser("intel-correlate", help="correlate a text file with local indicators")
    corr.add_argument("file", type=Path)
    sub.add_parser("plugins-list", help="list locally installed plugins")
    run = sub.add_parser("plugin-run", help="run a trusted local plugin command")
    run.add_argument("name"); run.add_argument("args", nargs=argparse.REMAINDER)
    sub.add_parser("docs", help="open the interactive beginner guide")
    return parser

def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "dashboard":
            return launch_dashboard()
        if args.command == "osint-domain":
            result = osint_domain_profile(args.domain)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            append_history("osint-domain", args.domain)
        elif args.command == "pcap-analyze":
            result = _read_pcap(args.file)
            rendered = json.dumps(result, indent=2, ensure_ascii=False)
            if args.output:
                _safe_json_write(args.output, result)
                print(f"Report saved: {args.output}")
            else: print(rendered)
            append_history("pcap-analyze", f"{args.file.name}: {result['packets']} packets")
        elif args.command == "password-lab":
            import getpass
            password = getpass.getpass("Password (hidden; not stored): ")
            result = analyze_password(password)
            print(json.dumps(result, indent=2))
            append_history("password-lab", f"Evaluated password length {result['length']} (no password retained)")
        elif args.command == "intel-add":
            result = intel_add(args.type, args.value, args.source, args.note)
            print(json.dumps(result, indent=2))
            append_history("intel-add", f"{args.type}: {args.value}")
        elif args.command == "intel-list":
            result = intel_list()
            print(json.dumps(result, indent=2, ensure_ascii=False))
        elif args.command == "intel-correlate":
            if args.file.is_symlink() or not args.file.is_file(): raise ValueError("Input must be a regular, non-symlink file.")
            if args.file.stat().st_size > 5_000_000: raise ValueError("Input exceeds the 5 MB limit.")
            matches = intel_correlate(args.file.read_text(encoding="utf-8", errors="replace"))
            print(json.dumps({"matches": matches, "count": len(matches)}, indent=2))
            append_history("intel-correlate", f"{len(matches)} match(es) in {args.file.name}")
        elif args.command == "plugins-list":
            print(json.dumps(load_plugins().list(), indent=2))
        elif args.command == "plugin-run":
            result = load_plugins().run(args.name, args.args)
            print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
            append_history("plugin-run", args.name)
        elif args.command == "docs":
            return interactive_docs()
        return 0
    except (OSError, UnicodeError, ValueError, socket.error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
