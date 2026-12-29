# CyberToolkit Plus · Beginner guide

CyberToolkit Plus is an optional companion CLI for the original CyberToolkit. It uses Python's standard library and keeps reports and indicator data on the local machine.

## Install

From a clone of this repository:

\`\`\`bash
python -m pip install -e .
cybertoolkit-plus --help
\`\`\`

The original \`cybertoolkit\` command remains available. The new \`cybertoolkit-plus\` command exposes the modules below.

## Dashboard

\`\`\`bash
cybertoolkit-plus dashboard
\`\`\`

Opens an optional Tkinter desktop dashboard with local indicator counts, recent activity and shortcuts. If Tkinter is unavailable, use the CLI commands.

## Domain OSINT

\`\`\`bash
cybertoolkit-plus osint-domain example.org
\`\`\`

Performs a passive lookup through the operating system resolver and reports returned IP addresses and basic hostname context. It does not scan ports, fetch pages, query reputation services, or prove that a domain is safe.

## PCAP Analyzer

\`\`\`bash
cybertoolkit-plus pcap-analyze capture.pcap
cybertoolkit-plus pcap-analyze capture.pcap --output report.json
\`\`\`

Reads classic PCAP with Ethernet link-layer headers. Summarizes packet counts, IPv4/IPv6 protocol families, source/destination addresses and transport ports. It does not support PCAPNG, decrypt traffic, reconstruct application payloads or transmit packets. Files are limited to 128 MiB and individual records to 4 MiB.

## Password Lab

\`\`\`bash
cybertoolkit-plus password-lab
\`\`\`

The terminal prompt hides input. The estimator gives educational feedback and does not retain or transmit the password. It does not query breach databases and cannot guarantee real-world resistance. Use unique passwords and a password manager.

## Threat Intelligence

\`\`\`bash
cybertoolkit-plus intel-add domain example.org --source training --note "Example indicator"
cybertoolkit-plus intel-add ip 203.0.113.10
cybertoolkit-plus intel-list
cybertoolkit-plus intel-correlate sample-log.txt
\`\`\`

Indicators are stored locally in \`~/.cybertoolkit/intel.json\`. Supported types are IP, domain, URL and MD5/SHA-1/SHA-256/SHA-512-shaped hashes. Correlation is a literal, case-insensitive text match, not a full threat-intelligence verdict. Treat indicators as untrusted data.

## Plugin system

Put a trusted Python file in \`~/.cybertoolkit/plugins/\`. Each plugin must define \`register(registry)\`:

\`\`\`python
def register(registry):
    def hello(args):
        return {"message": "Hello from my plugin", "arguments": args}

    registry.register(
        "hello-plugin",
        "A tiny example plugin",
        hello,
    )
\`\`\`

Then run:

\`\`\`bash
cybertoolkit-plus plugins-list
cybertoolkit-plus plugin-run hello-plugin world
\`\`\`

**Security warning:** plugins are executable Python and run with your account's permissions. Only install code you wrote or reviewed. The plugin API is intentionally small; it is not a sandbox.

## History and privacy

Recent actions are kept in \`~/.cybertoolkit/history.json\` (up to 100 entries). Password contents are never written to history. The tool has no telemetry and makes no external reputation or threat-feed requests. Domain OSINT uses the system DNS resolver, which may contact configured DNS infrastructure.

## Safety and authorization

Analyze only captures, logs, domains and systems you own or are authorized to inspect. This project is a learning and defensive workbench, not a substitute for incident response, forensic tooling or a professional security assessment.
