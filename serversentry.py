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

VERSION = "0.1.0"

RULES = [
{
"id": "SS001",
"severity": "HIGH",
"title": "Possible client-controlled currency change",
"pattern": r"(?:leaderstats|Coins|Cash|Money)\s*\.\s*Value\s*=\s*[^=\n]+",
"description": "Review currency changes and ensure the server controls all transactions.",
"recommendation": "Validate purchases and rewards on the server. Never trust client-provided amounts."
},
{
"id": "SS002",
"severity": "HIGH",
"title": "Remote event without visible validation",
"pattern": r"OnServerEvent\s*:\s*Connect\s*\(",
"description": "A RemoteEvent handler was found. This is not automatically unsafe, but requires review.",
"recommendation": "Validate argument types, permissions, ownership, distance, and request frequency."
},
{
"id": "SS003",
"severity": "MEDIUM",
"title": "Dynamic code execution",
"pattern": r"\bloadstring\s*\(",
"description": "Dynamic code execution can introduce security risks.",
"recommendation": "Avoid executing dynamically supplied source code."
},
{
"id": "SS004",
"severity": "MEDIUM",
"title": "Potentially unsafe asset loading",
"pattern": r"\b(?:require|LoadAsset)\s*\(\s*\d+",
"description": "An asset or module is loaded using a numeric identifier.",
"recommendation": "Review the asset source and ensure it is trusted."
},
{
"id": "SS005",
"severity": "LOW",
"title": "Debug output left in code",
"pattern": r"\bprint\s*\(",
"description": "Debug output may clutter production logs.",
"recommendation": "Remove unnecessary debug statements before release."
},
]

SEVERITY_ORDER = {
"HIGH": 1,
"MEDIUM": 2,
"LOW": 3
}


def analyze_file(file_path):
findings = []

try:
source = file_path.read_text(encoding="utf-8")
except (OSError, UnicodeError) as error:
print(f"[ERROR] Could not read {file_path}: {error}")
return findings

for rule in RULES:
for match in re.finditer(rule["pattern"], source):
line = source.count("\n", 0, match.start()) + 1

findings.append({
"rule": rule["id"],
"severity": rule["severity"],
"title": rule["title"],
"file": str(file_path),
"line": line,
"description": rule["description"],
"recommendation": rule["recommendation"]
})

return findings


def scan_directory(root):
findings = []
files_scanned = 0

for file_path in root.rglob("*"):
if not file_path.is_file():
continue

if file_path.suffix.lower() not in (".lua", ".luau"):
continue

if any(part.startswith(".") for part in file_path.parts):
continue

files_scanned += 1
findings.extend(analyze_file(file_path))

findings.sort(
key=lambda item: SEVERITY_ORDER[item["severity"]]
)

return files_scanned, findings


def print_report(files_scanned, findings):
print("\n" + "=" * 55)
print(" SERVERSENTRY SECURITY REPORT")
print("=" * 55)
print(f"Version: {VERSION}")
print(f"Files scanned: {files_scanned}")
print(f"Findings: {len(findings)}")

for severity in ("HIGH", "MEDIUM", "LOW"):
count = sum(
1 for item in findings
if item["severity"] == severity
)
print(f"{severity}: {count}")

print("-" * 55)

for finding in findings:
print(
f"\n[{finding['severity']}] "
f"{finding['rule']} - {finding['title']}"
)
print(f"File: {finding['file']}")
print(f"Line: {finding['line']}")
print(f"Details: {finding['description']}")
print(f"Fix: {finding['recommendation']}")

if not findings:
print("\nNo matching patterns detected.")

print("\nNote: Findings are suggestions for manual review.")
print("A clean scan does not guarantee that a game is secure.")
print("=" * 55)


def main():
parser = argparse.ArgumentParser(
description="Scan Roblox Luau projects for potential issues."
)

parser.add_argument(
"path",
nargs="?",
default=".",
help="Project directory to scan."
)

parser.add_argument(
"--json",
dest="json_file",
help="Save findings to a JSON file."
)

args = parser.parse_args()
root = Path(args.path)

if not root.exists() or not root.is_dir():
print(f"[ERROR] Invalid directory: {root}")
return 2

print(f"ServerSentry v{VERSION}")
print(f"Scanning: {root.resolve()}")

files_scanned, findings = scan_directory(root)

print_report(files_scanned, findings)

if args.json_file:
output = {
"version": VERSION,
"files_scanned": files_scanned,
"findings": findings
}

Path(args.json_file).write_text(
json.dumps(output, indent=2),
encoding="utf-8"
)

print(f"\nJSON report saved to {args.json_file}")

return 1 if any(
item["severity"] == "HIGH" for item in findings
) else 0


if __name__ == "__main__":
sys.exit(main())
