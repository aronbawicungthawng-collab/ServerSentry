
#!/usr/bin/env python3
"""
ServerSentry
Roblox Luau security and code-quality analyzer.
"""

import argparse
import json
import re
import sys
from pathlib import Path

VERSION = "1.1.0"

RULES = [
    {
        "id": "SS001",
        "severity": "HIGH",
        "title": "Possible client-controlled currency change",
        "pattern": r"(?i)(leaderstats|Coins|Cash|Money)\s*\.\s*Value\s*=",
        "description": "A currency value assignment was detected.",
        "recommendation": "Ensure currency changes are validated and performed by the server."
    },
    {
        "id": "SS002",
        "severity": "HIGH",
        "title": "RemoteEvent handler requires review",
        "pattern": r"OnServerEvent\s*:\s*Connect\s*\(",
        "description": "A RemoteEvent server handler was detected. This is not automatically unsafe.",
        "recommendation": "Validate argument types, permissions, ownership, distance, and request frequency."
    },
    {
        "id": "SS003",
        "severity": "MEDIUM",
        "title": "Dynamic code execution",
        "pattern": r"\bloadstring\s*\(",
        "description": "Dynamic code execution can introduce security risks.",
        "recommendation": "Avoid executing dynamically supplied code."
    },
    {
        "id": "SS004",
        "severity": "MEDIUM",
        "title": "Potential hardcoded secret",
        "pattern": r"(?i)(api[_-]?key|secret|token|password)\s*=\s*['\"][^'\"]{8,}['\"]",
        "description": "A possible hardcoded credential was detected.",
        "recommendation": "Remove credentials from source code and use a secure secret-management system."
    },
    {
        "id": "SS005",
        "severity": "MEDIUM",
        "title": "Client-side remote invocation",
        "pattern": r":FireServer\s*\(",
        "description": "A client-to-server remote invocation was detected.",
        "recommendation": "Never trust client-provided values. Validate every request on the server."
    },
    {
        "id": "SS006",
        "severity": "LOW",
        "title": "Potential infinite loop",
        "pattern": r"\bwhile\s+true\s+do\b",
        "description": "An infinite loop was detected.",
        "recommendation": "Ensure the loop yields appropriately and has a safe termination condition."
    }
]


def analyze_file(file_path):
    """Analyze a single Luau or Lua file."""

    path = Path(file_path)
    findings = []

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    if path.suffix.lower() not in (".lua", ".luau"):
        return findings

    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise OSError(f"Could not read {path}: {error}") from error

    for line_number, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()

        if not stripped or stripped.startswith("--"):
            continue

        for rule in RULES:
            if re.search(rule["pattern"], line):
                findings.append({
                    "rule": rule["id"],
                    "severity": rule["severity"],
                    "title": rule["title"],
                    "file": str(path),
                    "line": line_number,
                    "description": rule["description"],
                    "recommendation": rule["recommendation"]
                })

    return findings


def scan_directory(directory):
    """Recursively scan a directory for Lua and Luau files."""

    root = Path(directory)

    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")

    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")

    findings = []
    scanned_files = 0

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue

        if path.suffix.lower() not in (".lua", ".luau"):
            continue

        scanned_files += 1

        try:
            findings.extend(analyze_file(path))
        except OSError as error:
            print(f"Warning: {error}", file=sys.stderr)

    return scanned_files, findings


def print_results(scanned_files, findings):
    """Display scan results in the terminal."""

    print("\n" + "=" * 55)
    print("                 SERVERSENTRY")
    print("          Roblox Luau Security Scanner")
    print("=" * 55)

    print(f"\nFiles scanned: {scanned_files}")
    print(f"Findings: {len(findings)}")

    if not findings:
        print("\nNo findings detected.")
    else:
        print("\nSCAN RESULTS")
        print("-" * 55)

        for finding in findings:
            print(f"\n[{finding['severity']}] {finding['rule']}")
            print(f"Title: {finding['title']}")
            print(f"Location: {finding['file']}:{finding['line']}")
            print(f"Description: {finding['description']}")
            print(f"Recommendation: {finding['recommendation']}")

    print("\n" + "=" * 55)


def main():
    """Command-line entry point."""

    parser = argparse.ArgumentParser(
        description="ServerSentry Roblox Luau security analyzer."
    )

    parser.add_argument(
        "path",
        help="Lua/Luau file or directory to scan."
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Output findings as JSON."
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"ServerSentry {VERSION}"
    )

    args = parser.parse_args()
    target = Path(args.path)

    try:
        if target.is_file():
            findings = analyze_file(target)
            scanned_files = 1
        elif target.is_dir():
            scanned_files, findings = scan_directory(target)
        else:
            raise FileNotFoundError(f"Path not found: {target}")

        if args.json:
            print(json.dumps({
                "version": VERSION,
                "files_scanned": scanned_files,
                "total_findings": len(findings),
                "findings": findings
            }, indent=2))
        else:
            print_results(scanned_files, findings)

        return 1 if findings else 0

    except (OSError, ValueError) as error:
        print(f"ServerSentry error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
