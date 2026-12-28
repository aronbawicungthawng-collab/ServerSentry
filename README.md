# ServerSentry

Open-source security and code-quality analyzer for Roblox Luau developers.

[![Python](https://img.shields.io/badge/Python-3.12-blue)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)
[![CI](https://github.com/aronbawicungthawng-collab/ServerSentry/actions/workflows/tests.yml/badge.svg)](https://github.com/aronbawicungthawng-collab/ServerSentry/actions)

## Overview

ServerSentry is a lightweight static analyzer designed to help Roblox developers identify potentially unsafe code patterns.

It scans Luau source files without executing or modifying them.

## Features

- Recursive Luau project scanning.
- Eight security detection rules.
- Severity classifications.
- Line-specific findings.
- JSON report generation.
- Command-line interface.
- Automated Python tests.
- GitHub Actions integration.

## Security Rules

| Rule | Description | Severity |
|---|---|---|
| SS001 | Currency manipulation patterns | HIGH |
| SS002 | RemoteEvent handlers | MEDIUM |
| SS003 | Dynamic code execution | HIGH |
| SS004 | HTTP requests | MEDIUM |
| SS005 | DataStore operations | MEDIUM |
| SS006 | Client-side permission patterns | HIGH |
| SS007 | Player movement input | MEDIUM |
| SS008 | Potential exposed credentials | CRITICAL |

## Requirements

- Python 3.12 or newer.
- No external dependencies.

## Usage

Scan a project:

```bash
python serversentry.py scan ./my-roblox-project
