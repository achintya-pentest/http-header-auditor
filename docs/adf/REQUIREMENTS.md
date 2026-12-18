# Requirements

- Project: HTTP Security Header & Recon Auditor (`http-header-auditor` v1.0)
- Date: 2026-12-18
- Status: approved

## 1. Functional Requirements

### Must Have (MVP)
- `REQ-01`: **Target Input** — Accept either a single target URL or a path to a file containing a list of URLs (one per line, ignoring empty lines and `#` comments).
- `REQ-02`: **Security Header Inspection** — Inspect HTTP response headers: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Access-Control-Allow-Origin` (evaluating presence and common weak/permissive configurations such as wildcard `*` ACAO).
- `REQ-03`: **Cookie Flag Inspection** — Inspect `Set-Cookie` headers (including multiple `Set-Cookie` headers) for `HttpOnly`, `Secure`, and `SameSite` attributes.
- `REQ-04`: **TLS & Redirect Observations** — Track redirects up to a strict max-redirect limit, observe HTTP -> HTTPS upgrade behavior, and catch/report TLS or certificate verification errors cleanly without crashing.
- `REQ-05`: **Safe Passive Path Checks** — Probe a fixed allowlist of passive paths (`robots.txt`, `.well-known/security.txt`, `.env`, `.git/HEAD`) using read-only `GET`/`HEAD` requests and report findings (e.g., exposed `.env` or `.git/HEAD` as High/Medium; presence/absence of `security.txt` / `robots.txt` as Info/Low).
- `REQ-06`: **Structured Report Output** — Output findings with severity (`High`, `Medium`, `Low`, `Info`) and concise remediation notes in `--format md` or `--format json`.
- `REQ-07`: **Safety & Error Handling Guardrails** — Enforce strict request timeout, max-redirect cap, and URL/scheme validation (`http` and `https` only), returning clear CLI error messages for invalid URLs, unsupported schemes, missing input files, or unreachable hosts.
- `REQ-08`: **Local Automated Test Suite** — Provide a `unittest` suite backed by a local `http.server` mock server with no external network calls.

### Should Have
- `REQ-09`: **CLI Ergonomics** — Support `--timeout`, `--max-redirects`, and `--output <file>` flags with sensible defaults, while defaulting to stdout.

### Could Have
- `REQ-10`: **Additional Passive Headers** — Inspect `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, or `Server`/`X-Powered-By` banner disclosure in future versions.

## 2. Non-Functional Requirements
- **Security / Privacy:** Read-only passive checks only; no active exploitation, brute-forcing, or credentialed scanning; never leak or dump raw `.env` contents in reports; validate URL schemes strictly (`http`/`https`).
- **Performance / Availability:** Bounded per-request timeouts and bounded redirect hops to prevent hangs.
- **Accessibility / Maintainability:** Clear, readable CLI help (`--help`), deterministic JSON schema and Markdown structure, Python standard-library-first design compatible with Python 3.14.10.

## 3. MVP Exclusions (Out of Scope)
- Web UI or dashboard.
- Database or persistent scan storage.
- Brute-forcing, directory fuzzing, or active exploitation.
- Credentialed/authenticated scanning.
- Third-party external APIs or telemetry.
- Scanning unauthorized external targets.

## 4. Assumptions & Dependencies
- Target runtime is Python `3.14.10` (`C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe`).
- Standard library only (`urllib`, `http.client`, `ssl`, `argparse`, `json`, `unittest`, `http.server`, `threading`) avoids external dependency compatibility risks on Python 3.14.
- Batch URL files use UTF-8 text with one URL per line; `#` lines and blank lines are skipped.

## 5. Acceptance Criteria

| AC ID | Requirement | Observable / Testable Criterion | Verification Method |
|---|---|---|---|
| `AC-01` | `REQ-01` | CLI accepts a single URL or a URL-list file and processes all valid entries while skipping blank/`#` lines. | `unittest` + CLI run |
| `AC-02` | `REQ-02`, `REQ-03` | All 7 specified headers and `Set-Cookie` flags (`HttpOnly`, `Secure`, `SameSite`) are evaluated and reported with severity + remediation notes. | `unittest` with mock `http.server` |
| `AC-03` | `REQ-04` | Redirects (including HTTP->HTTPS observation) and TLS/certificate errors are recorded in findings/status without unhandled tracebacks. | `unittest` (mock redirect & TLS error) |
| `AC-04` | `REQ-05` | Only the 4 allowlisted paths (`robots.txt`, `.well-known/security.txt`, `.env`, `.git/HEAD`) are probed with read-only `GET`/`HEAD` requests and reported accurately. | `unittest` with mock `http.server` |
| `AC-05` | `REQ-06` | `--format md` outputs structured Markdown and `--format json` outputs valid JSON with `High`/`Medium`/`Low`/`Info` severities and remediation notes. | `unittest` + JSON parse check |
| `AC-06` | `REQ-07` | Invalid URLs, non-HTTP(S) schemes, unreachable hosts, timeouts, and >max-redirects fail gracefully with clear error output. | `unittest` |
| `AC-07` | `REQ-08` | Full `unittest` suite runs offline against local `http.server` and passes all tests. | `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest` |
