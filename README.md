# http-header-auditor
![Tests](https://github.com/achintya-pentest/http-header-auditor/actions/workflows/ci.yml/badge.svg)

Zero-dependency Python CLI tool for passive HTTP security header auditing, cookie/TLS inspection, SSRF-safe batch scanning, and report generation. Built entirely with the Python standard library.

## Features

* **Security Header & Recon Checks:** Audits core HTTP security headers, parses CSP/HSTS/CORS directives, checks `Set-Cookie` flags, inspects TLS metadata and redirect behavior, flags info-disclosure headers, and performs read-only `OPTIONS`/`Allow` method checks.
* **Multiple Output Formats:** Exports reports in Markdown (`md`), JSON (`json`), self-contained HTML (`html` with strict CSP `<meta>` and escaped output), and SARIF 2.1.0 (`sarif`).
* **Batch Scanning & Rate Limiting:** Scans URL lists from a file with configurable concurrency (`--workers`) and per-request delay (`--delay`).
* **Baseline Diffing:** Compares a fresh scan against a previous JSON report (`--diff`) to highlight new, resolved, and unchanged findings.
* **Safety & CI Guardrails:** Blocks loopback/private IP targets with `--no-private-ips` (SSRF guard) and supports threshold-based CI exit codes via `--fail-on {high,medium,low}`.

## Requirements

* Python 3.x (standard library only — no third-party packages required)

## Quick Start

```powershell
$env:PYTHONPATH = "src"
python -m http_header_auditor --url [http://127.0.0.1:8000](http://127.0.0.1:8000) --format html --output report.html
```

## Common Usage

```bash
# Single target — Markdown output (default)
python -m http_header_auditor --url [https://example.com](https://example.com)

# Export JSON baseline and SARIF 2.1.0 report
python -m http_header_auditor --url [https://example.com](https://example.com) --format json --output baseline.json
python -m http_header_auditor --url [https://example.com](https://example.com) --format sarif --output results.sarif

# Batch scan with concurrency, delay, and baseline diff
python -m http_header_auditor --file targets.txt --workers 2 --delay 0.5 --diff baseline.json --format md

# Block private/loopback IP ranges (SSRF guard)
python -m http_header_auditor --url [http://127.0.0.1:8000](http://127.0.0.1:8000) --no-private-ips

# Fail with non-zero exit code on medium or high findings (CI)
python -m http_header_auditor --url [https://example.com](https://example.com) --fail-on medium
```

## Running Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -t . -v
```

## Documentation

Project design, requirements, test evidence, and security review reports are available in [`docs/adf/`](docs/adf/).

## Legal Notice

Only audit targets you own or have explicit permission to test.
