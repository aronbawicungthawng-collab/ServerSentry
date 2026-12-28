#!/usr/bin/env python3
"""ServerSentry - Roblox Luau security analyzer."""

import argparse
import json
import re
import sys
from pathlib import Path

VERSION = "1.0.0"

RULES = [
    {
        "id": "SS001",
        "severity": "HIGH",
        "title": "Potential client-controlled currency manipulation",
        "pattern": r"(?:Coins|Cash|Money|Currency|leaderstats)\s*(?:\.Value)?\s*=",
        "description": "Currency or reward values are being assigned. Review whether the server controls the transaction.",
        "recommendation": "Validate purchases and rewards on the server."
    },
    {
        "id": "SS002",
        "severity": "MEDIUM",
        "title": "RemoteEvent handler requires review",
        "pattern": r"OnServerEvent",
        "description": "A RemoteEvent handler was found. This is not automatically unsafe.",
        "recommendation": "Validate argument types, permissions, ownership and request frequency."
    },
    {
        "id": "SS003",
        "severity": "HIGH",
        "title": "Dynamic code execution",
        "pattern": r"\bloadstring\s*\(",
        "description": "Dynamic code execution can introduce security risks.",
        "recommendation": "Avoid executing dynamically supplied code."
    },
    {
        "id": "SS004",
        "severity": "MEDIUM",
        "title": "HTTP request detected",
        "pattern": r"HttpService\s*:\s*(?:GetAsync|PostAsync|RequestAsync)\s*\(",
        "description": "An HTTP request was detected.",
        "recommendation": "Validate destinations and never expose sensitive information."
    },
    {
        "id": "SS005",
        "severity": "MEDIUM",
        "title": "DataStore operation detected",
        "pattern": r":(?:SetAsync|UpdateAsync|IncrementAsync|RemoveAsync)\s*\(",
        "description": "A DataStore modification was detected.",
        "recommendation": "Validate data, handle failures and protect against abuse."
    },
    {
        "id": "SS006",
        "severity": "HIGH",
        "title": "Potential client-side permission check",
        "pattern": r"LocalPlayer[^\n]*(?:IsAdmin|isAdmin|IsModerator|isModerator)",
        "description": "An administrative permission check appears to involve LocalPlayer.",
        "recommendation": "Enforce permissions on the server."
    },
    {
        "id": "SS007",
        "severity": "MEDIUM",
        "title": "Potentially unsafe player movement input",
        "pattern": r"OnServerEvent[^\n]*(?:CFrame|Position|Teleport)",
        "description": "A RemoteEvent handler appears to involve player movement.",
        "recommendation": "Validate movement requests and enforce server-side limits."
    },
    {
        "id": "SS008",
        "severity": "CRITICAL",
        "title": "Potential exposed credential",
        "pattern": r"""(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|password)\s*=\s*["'][^"']{6,}["']""",
        "description": "A potentially hardcoded credential was detected.",
        "recommendation": "Remove exposed credentials and rotate compromised secrets."
    }
]


def strip_comments(line):
    """Remove simple Luau single-line comments."""
    return re.sub(r"--.*$", "", line)


def analyze_text(content, file_path="<memory>"):
    """Analyze Luau source and return security findings."""
    findings = []

    for line_number, original_line in enumerate(content.splitlines(), 1):
        line = strip_comments(original_line)

        for rule in RULES:
            if re.search(rule["pattern"], line):
                findings.append({
                    "rule_id": rule["id"],
                    "severity": rule["severity"],
                    "file": str(file_path),
                    "line": line_number,
                    "title": rule["title"],
                    "description": rule["description"],
                    "recommendation": rule["recommendation"]
                })

    return findings


def analyze_file(file_path):
    """Analyze one Luau file."""
    path = Path(file_path)

    if path.suffix.lower() not in (".lua", ".luau"):
        return []

    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise RuntimeError(f"Cannot read {path}: {error}") from error

    return analyze_text(content, path)


def scan_directory(directory):
    """Recursively scan a directory for Luau files."""
    root = Path(directory)

    if not root.is_dir():
        raise ValueError(f"Directory does not exist: {root}")

    findings = []
    files_scanned = 0

    for path in sorted(root.rglob("*")):
        if path.is_file() and path.suffix.lower() in (".lua", ".luau"):
            files_scanned += 1

            try:
                content = path.read_text(encoding="utf-8")
                relative_path = path.relative_to(root)

                findings.extend(
                    analyze_text(content, relative_path)
                )
            except (OSError, UnicodeError) as error:
                print(f"Warning: {error}", file=sys.stderr)

    return files_scanned, findings


def print_results(files_scanned, findings):
    """Print findings in a readable terminal format."""
    print("\nServerSentry Security Report")
    print("=" * 45)
    print(f"Files scanned: {files_scanned}")
    print(f"Findings: {len(findings)}")
    print()

    for finding in findings:
        print(
            f"[{finding['severity']}] "
            f"{finding['rule_id']} - {finding['title']}"
        )
        print(f"  File: {finding['file']}")
        print(f"  Line: {finding['line']}")
        print(f"  Details: {finding['description']}")
        print(f"  Fix: {finding['recommendation']}")
        print()

    print("Scan complete.")
    print("Note: Findings require manual review.")


def main():
    parser = argparse.ArgumentParser(
        description="ServerSentry Luau Security Analyzer"
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"ServerSentry {VERSION}"
    )

    subparsers = parser.add_subparsers(dest="command")

    scan_parser = subparsers.add_parser("scan")
    scan_parser.add_argument("directory")
    scan_parser.add_argument("--json", dest="json_file")

    subparsers.add_parser("rules")

    args = parser.parse_args()

    if args.command == "rules":
        for rule in RULES:
            print(
                f"{rule['id']} [{rule['severity']}] "
                f"{rule['title']}"
            )
        return 0

    if args.command == "scan":
        try:
            count, findings = scan_directory(args.directory)
            print_results(count, findings)

            if args.json_file:
                report = {
                    "version": VERSION,
                    "files_scanned": count,
                    "total_findings": len(findings),
                    "findings": findings
                }

                Path(args.json_file).write_text(
                    json.dumps(report, indent=4),
                    encoding="utf-8"
                )

                print(f"JSON report saved to {args.json_file}")

            return 0

        except (ValueError, RuntimeError, OSError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
