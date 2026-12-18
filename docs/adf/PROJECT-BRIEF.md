# Project Brief

- Product name: HTTP Security Header & Recon Auditor (`http-header-auditor`)
- Owner: User / Product Owner
- Date / version: 2026-12-18 / v1.0
- Status: approved

## Problem and desired outcome

Developers and security-conscious engineers need a lightweight, local-first CLI tool to quickly audit HTTP/HTTPS security headers, basic TLS/redirect posture, and a small allowlist of passive recon paths on authorized targets (such as local dev servers or staging endpoints) without relying on heavy scanners, web dashboards, or external APIs. The desired outcome is a deterministic, machine- and human-readable security report (`json` or `md`) with clear severity ratings and concise remediation notes.

## Target users

- Developers verifying security headers and cookie flags on local or staging web applications.
- Security engineers performing quick, passive, read-only baseline checks against authorized HTTP/HTTPS targets.

## Primary user journeys

1. **Single-URL audit (Markdown):** User runs the CLI with a single target URL and `--format md` (default or explicit), receives a structured Markdown report with findings, severities (`High`, `Medium`, `Low`, `Info`), and concise remediation guidance.
2. **Batch URL-list audit (JSON):** User provides a file path containing one URL per line and `--format json`, receives structured JSON output suitable for automation or downstream review.
3. **Invalid or unreachable target handling:** User supplies an invalid URL, non-HTTP(S) scheme, or unreachable host; the CLI exits cleanly with a clear error message (or per-target error record in batch mode) without crashing or hanging.

## Must Have (MVP)

- **Single URL or URL-list file input:** Accept a single target URL or a file containing a list of URLs.
- **Security header & cookie inspection:** Inspect HTTP response headers:
  - `Content-Security-Policy`
  - `Strict-Transport-Security`
  - `X-Content-Type-Options`
  - `X-Frame-Options`
  - `Referrer-Policy`
  - `Permissions-Policy`
  - `Access-Control-Allow-Origin`
  - `Set-Cookie` flags (`HttpOnly`, `Secure`, `SameSite`)
- **TLS & redirect observations:** Report basic TLS/redirect behavior (e.g., HTTP -> HTTPS redirect, certificate/TLS errors handled cleanly without crashing).
- **Safe passive path checks:** Check a small, fixed allowlist of passive paths (`robots.txt`, `.well-known/security.txt`, `.env`, `.git/HEAD`) using read-only `GET`/`HEAD` requests.
- **Structured reporting:** Output findings with severity (`High`, `Medium`, `Low`, `Info`) and concise remediation notes in `--format md` or `--format json`.
- **Safe-target & network guardrails:** Enforce strict timeout, max-redirect limit, and safe-target validation (clear CLI error on invalid URLs, unreachable hosts, or non-HTTP/HTTPS schemes).
- **Automated `unittest` suite:** Local mock HTTP server (`http.server`) tests with zero external internet calls.

## Should Have

- Optional `--output <path>` flag (or stdout by default) and configurable `--timeout` / `--max-redirects` CLI flags with safe defaults.
- Non-zero exit code option or clear summary counts per severity level.

## Could Have / later

- Additional passive header checks (e.g., `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, `Cache-Control` on sensitive endpoints).
- Custom allowlist configuration or SARIF output format.

## Explicit MVP exclusions

- No web UI or dashboard.
- No database or persistent scan history store.
- No brute-forcing, directory fuzzing, or active exploitation.
- No credentialed scanning or authentication flows.
- No third-party external APIs or telemetry.
- Only test against `localhost` / authorized targets.

## Non-functional requirements

- **Security / Privacy:** Read-only passive requests only; no secret storage, no telemetry, safe handling of untrusted HTTP responses and malformed headers, and strict scheme validation (`http`/`https` only).
- **Reliability / Performance:** Strict per-request timeout and bounded redirect following so unreachable or looping targets never hang the CLI.
- **Maintainability:** Python standard-library-first implementation (no unnecessary third-party runtime dependencies), clean modular structure, and offline `unittest` coverage.

## Integrations and external dependencies

- None. Local-first Python CLI using standard library modules (`urllib`, `http.client`, `ssl`, `argparse`, `json`, `unittest`, `http.server`, etc.).

## Data sensitivity and privacy considerations

- No credentials, tokens, or PII are collected or transmitted.
- Reports may contain target URLs and observed response header values (or detected exposed `.env`/`.git/HEAD` status); all output stays local.

## Constraints (budget, platform, timeline, skills, hosting)

- **Platform:** Windows (PowerShell), Python `3.14.10` (`C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe`).
- **Dependencies:** Zero external APIs; prefer Python standard library to keep installation and offline testing trivial.
- **Scope:** Local-first CLI v1.0 MVP; authorized/local targets only.

## Assumptions and open questions

- **Assumption (low-risk):** Standard library `urllib` / `http.client` / `ssl` is sufficient for MVP HTTP/HTTPS inspection, custom redirect tracking, and TLS error capture without requiring `requests` or `httpx`.
- **Assumption (low-risk):** In batch file mode, blank lines and `#` comment lines in the URL list file should be ignored, and per-target errors should be reported clearly without aborting remaining valid targets.
- **Assumption (low-risk):** Checking `.env` and `.git/HEAD` uses read-only `GET`/`HEAD` requests and evaluates HTTP status/content indicators without downloading or printing full sensitive file contents in reports.
- **Open question:** Should the CLI default to `--format md` on stdout when `--format` is omitted, and should finding any `High` severity issue keep exit code `0` (report-only) or return a specific non-zero exit code? (Defaulting to exit `0` on successful audit completion and `2` on CLI usage/input errors unless user prefers otherwise.)

## Acceptance criteria

| ID | Requirement | Observable acceptance criterion | Verification method | Status |
|---|---|---|---|---|
| AC-01 | Single URL & file input | CLI accepts a single URL or a file of URLs (ignoring blank/`#` lines) and audits each target. | Automated `unittest` + CLI run | not_started |
| AC-02 | Header & `Set-Cookie` inspection | CLI inspects all 7 required headers and `Set-Cookie` flags (`HttpOnly`, `Secure`, `SameSite`) and reports missing/weak values with severity and remediation. | Automated `unittest` against local `http.server` | not_started |
| AC-03 | TLS & redirect observations | CLI detects HTTP->HTTPS redirects (and redirect chains) and handles TLS/certificate errors cleanly without unhandled exceptions. | Automated `unittest` (mock redirect + TLS error simulation) | not_started |
| AC-04 | Passive path checks | CLI checks `robots.txt`, `.well-known/security.txt`, `.env`, and `.git/HEAD` via read-only `GET`/`HEAD` and reports findings appropriately. | Automated `unittest` against local `http.server` | not_started |
| AC-05 | Markdown & JSON output | `--format md` produces valid structured Markdown and `--format json` produces valid parseable JSON containing severities (`High`, `Medium`, `Low`, `Info`) and remediation notes. | Automated `unittest` + CLI inspection | not_started |
| AC-06 | Timeouts, max redirects & safe targets | Invalid URLs, non-HTTP(S) schemes (e.g., `file://`, `ftp://`), unreachable hosts, timeouts, and excessive redirects produce clear CLI errors without crashing. | Automated `unittest` | not_started |
| AC-07 | Offline test suite | `python -m unittest` passes 100% locally using `http.server` with zero external internet calls. | `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest` | not_started |
