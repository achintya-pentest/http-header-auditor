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

---

## v1.1.0 Feature Cycle (Status: approved)

- Date / version: 2026-12-18 / v1.1.0
- Baseline: `v1.0.0` (`e831755`)
- Status: approved

### v1.1.0 Scope (Python standard-library-only)

- **Deeper header parsing:**
  - `Content-Security-Policy`: parse directives for `unsafe-inline`, `unsafe-eval`, wildcard `*`, and missing `default-src` / `object-src`.
  - `Strict-Transport-Security`: check for short `max-age` values (`< 31536000`) and missing `includeSubDomains` / `preload`.
  - CORS: flag `Access-Control-Allow-Origin: *` paired with `Access-Control-Allow-Credentials: true`.
- **Rich TLS certificate observations:** Record TLS protocol version, negotiated cipher, certificate expiration date (warn if expiring soon, e.g., `<= 30` days), issuer, and SANs when HTTPS connects cleanly.
- **Info-disclosure header checks:** Flag leaky headers (`Server` with version numbers, `X-Powered-By`, `X-AspNet-Version`, detailed `Via`) as `Info`/`Low`.
- **CLI safety & CI flags:**
  - `--fail-on {high,medium,low}`: returns non-zero exit code (`1`) when findings meet or exceed the threshold; default behavior remains exit `0` on completed audits and `2` on invalid CLI args.
  - `--no-private-ips`: opt-in SSRF guard blocking loopback, private, and link-local IPs (including on redirect hops); default remains allowed for authorized local/lab use per `SEC-02`.

### Explicit Exclusions for v1.1.0

- No HTML or SARIF reports.
- No baseline `--diff`.
- No concurrency / `--workers`.
- No active exploitation or external APIs.

### v1.1.0 Acceptance Criteria

| ID | Requirement | Observable acceptance criterion | Verification method | Status |
|---|---|---|---|---|
| AC-08 | Deeper CSP, HSTS, and CORS parsing | CSP weak directives (`unsafe-inline`, `unsafe-eval`, `*`, missing `default-src`/`object-src`), HSTS short `max-age` / missing `includeSubDomains`/`preload`, and `ACAO: *` + `ACAC: true` are detected with accurate severities. | Automated `unittest` | not_started |
| AC-09 | Rich TLS observations | Clean HTTPS connections record protocol, cipher, expiry, issuer, and SANs in `tls_info` and Markdown/JSON output, and warn when a cert is expiring soon. | Automated `unittest` (mock `SSLSocket` cert/cipher metadata) | not_started |
| AC-10 | Info-disclosure headers | `Server` with version numbers, `X-Powered-By`, `X-AspNet-Version`, and detailed `Via` are flagged as `Info`/`Low` without false-triggering on bare `Server` names without versions. | Automated `unittest` + local `http.server` | not_started |
| AC-11 | `--fail-on` CI exit code | `--fail-on high\|medium\|low` returns `1` when any finding meets/exceeds the threshold and `0` otherwise; omitted `--fail-on` keeps `0`; invalid args keep `2`. | Automated `unittest` | not_started |
| AC-12 | `--no-private-ips` SSRF guard | `--no-private-ips` blocks loopback/private/link-local targets on both initial URL and redirect hops; default mode continues to allow local targets. | Automated `unittest` + local `http.server` | not_started |

---

## v1.2.0 Feature Cycle (Status: approved)

- Date / version: 2026-12-18 / v1.2.0
- Baseline: `v1.1.0` (`ebf0869`)
- Status: approved

### v1.2.0 Scope (Python standard-library-only)

- **Batch concurrency (`--workers N`):** Use `concurrent.futures.ThreadPoolExecutor` for batch `--file` runs while preserving deterministic target ordering in reports. Validate `N >= 1` (exit `2` on invalid values). Default stays `1` (sequential, matching v1.1.0).
- **Rate limiting (`--delay SECONDS`):** Add an optional delay between target request starts (validate finite and `>= 0`, exit `2` on invalid values including `nan`/`inf` and negative values). Default stays `0`.
- **Baseline diffing (`--diff BASELINE_JSON`):** Compare a completed audit against a previous `--format json` report to highlight `new`, `resolved`, and `unchanged` findings per target in both `--format md` and `--format json`. Validate missing/invalid/malformed baseline JSON cleanly with exit `2`.

### Explicit Exclusions for v1.2.0

- No HTML or SARIF exports.
- No `OPTIONS` / `TRACE` method checks.
- No active exploitation.
- No external APIs or third-party dependencies.

### v1.2.0 Acceptance Criteria

| ID | Requirement | Observable acceptance criterion | Verification method | Status |
|---|---|---|---|---|
| AC-13 | Batch concurrency (`--workers`) | `--workers N` (`N >= 1`) audits batch targets concurrently via `ThreadPoolExecutor`, preserves exact input target order in `md` and `json` output, and exits `2` for `N < 1`. | Automated `unittest` + local `http.server` | not_started |
| AC-14 | Rate limiting (`--delay`) | `--delay SECONDS` spaces target starts by at least `SECONDS` in both sequential and concurrent runs (thread-safe), and exits `2` on `< 0`, `nan`, or `inf`. | Automated `unittest` | not_started |
| AC-15 | Baseline diffing (`--diff`) | `--diff BASELINE_JSON` computes `new`, `resolved`, and `unchanged` findings per target (plus summary counts) in both `--format md` and `--format json`, and exits `2` on missing or malformed baseline JSON. | Automated `unittest` | not_started |

---

## v1.3.0 Feature Cycle (Status: approved)

- Date / version: 2026-12-18 / v1.3.0
- Baseline: `v1.2.0` (`2143043`)
- Status: approved

### v1.3.0 Scope (Python standard-library-only)

- **Single-file HTML export (`--format html`):**
  - Self-contained single-file HTML report with inline CSS (no external CDN, JS, fonts, or images) and a strict CSP `<meta>` header.
  - Strictly HTML-escape all dynamic values (`target_url`, headers, findings, TLS metadata, passive paths, and `--diff` entries) using `html.escape(..., quote=True)`.
  - Include summary table, per-target findings, TLS/redirect observations, passive paths, and baseline `--diff` results (when `--diff` is used).
- **SARIF v2.1.0 export (`--format sarif`):**
  - Valid SARIF 2.1.0 JSON suitable for GitHub Code Scanning / CI tools.
  - Map findings to `rules` and `results` with consistent `ruleId` (`check_id`), severity mapping (`High` -> `error`, `Medium` -> `warning`, `Low`/`Info` -> `note`), target URI locations, and concise remediation messages.
  - Keep `--format md` (default) and `--format json` behavior unchanged.
- **Passive HTTP method checks (`OPTIONS` / `Allow`):**
  - Read-only `OPTIONS` probe on the final target URL using existing client guardrails (`timeout`, `--no-private-ips` IP pinning, no credentials/userinfo).
  - Inspect the `Allow` response header and flag risky advertised methods (`TRACE` as `Medium`, `PUT`/`DELETE` as `Low`) without performing destructive requests or active exploitation.

### Explicit Exclusions for v1.3.0

- No active `PUT`, `DELETE`, or `TRACE` execution payloads.
- No brute-forcing or fuzzing.
- No external APIs or third-party dependencies.
- No web server or UI dashboard.

### v1.3.0 Acceptance Criteria

| ID | Requirement | Observable acceptance criterion | Verification method | Status |
|---|---|---|---|---|
| AC-16 | Single-file HTML export (`--format html`) | `--format html` emits self-contained HTML with inline CSS, CSP `<meta>` header, no external assets/scripts, and strict `html.escape(..., quote=True)` escaping across all target, finding, TLS, passive-path, and diff fields. | Automated `unittest` | not_started |
| AC-17 | SARIF 2.1.0 export (`--format sarif`) | `--format sarif` emits valid SARIF 2.1.0 JSON with `rules`, `results`, `ruleId` (`check_id`), level mapping (`High`->`error`, `Medium`->`warning`, `Low`/`Info`->`note`), locations, and remediation text; `md` (default) and `json` remain unchanged. | Automated `unittest` | not_started |
| AC-18 | Passive `OPTIONS` / `Allow` check | Read-only `OPTIONS` probe respects `timeout` and `--no-private-ips` IP pinning, flags `TRACE` (`Medium`) and `PUT`/`DELETE` (`Low`) from `Allow`, and never sends `PUT`/`DELETE`/`TRACE` requests. | Automated `unittest` + local `http.server` | not_started |
