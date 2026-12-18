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

---

## 6. v1.1.0 Feature Requirements (Status: approved)

- `REQ-11`: **Deeper Header Parsing** — Parse `Content-Security-Policy` directives (`unsafe-inline`, `unsafe-eval`, wildcard `*`, missing `default-src`/`object-src`), `Strict-Transport-Security` (`max-age < 31536000`, missing `includeSubDomains`/`preload`), and `Access-Control-Allow-Origin: *` paired with `Access-Control-Allow-Credentials: true`.
- `REQ-12`: **Rich TLS Certificate Observations** — On clean HTTPS connections, capture TLS protocol version, negotiated cipher, certificate expiration date (with warning if expiring within 30 days or expired), issuer, and SANs in `tls_info` and reports.
- `REQ-13`: **Info-Disclosure Header Checks** — Flag `Server` (when containing version numbers), `X-Powered-By`, `X-AspNet-Version`, and detailed `Via` headers as `Info`/`Low`.
- `REQ-14`: **CI Threshold Exit Flag (`--fail-on`)** — Support `--fail-on high|medium|low` returning exit code `1` when findings meet or exceed the threshold, while preserving default exit `0` on completed audits and `2` on invalid CLI args.
- `REQ-15`: **Opt-In SSRF Guard (`--no-private-ips`)** — Support `--no-private-ips` to block loopback, private, link-local, reserved, multicast, and unspecified IP addresses on both initial targets and redirect hops (default remains allowed for local/lab auditing).

### v1.1.0 Exclusions (Out of Scope)
- HTML or SARIF output formats.
- Baseline `--diff` comparison.
- Concurrency / `--workers`.
- Active exploitation or external APIs.

### v1.1.0 Acceptance Criteria

| AC ID | Requirement | Observable / Testable Criterion | Verification Method |
|---|---|---|---|
| `AC-08` | `REQ-11` | CSP weak directives/missing `default-src` or `object-src`, HSTS short `max-age` / missing `includeSubDomains` or `preload`, and `ACAO: *` + `ACAC: true` are reported with expected severities. | `unittest` |
| `AC-09` | `REQ-12` | Clean HTTPS connections populate `protocol`, `cipher`, `not_after`, `issuer`, and `sans` in `tls_info` and warn on soon-to-expire certificates. | `unittest` |
| `AC-10` | `REQ-13` | `Server` with version, `X-Powered-By`, `X-AspNet-Version`, and detailed `Via` are flagged as `Info`/`Low`. | `unittest` + local `http.server` |
| `AC-11` | `REQ-14` | `--fail-on high\|medium\|low` exits `1` when threshold is met/exceeded and `0` otherwise; omitted flag keeps `0`. | `unittest` |
| `AC-12` | `REQ-15` | `--no-private-ips` blocks `127.0.0.1`/`localhost`/private/link-local IPs on initial URL and redirect hops; default allows them. | `unittest` + local `http.server` |

---

## 7. v1.2.0 Feature Requirements (Status: approved)

- `REQ-16`: **Batch Concurrency (`--workers N`)** — Support `--workers N` using `concurrent.futures.ThreadPoolExecutor` for batch `--file` runs, preserving deterministic input target ordering in reports. Validate `N >= 1` (exit `2` on invalid values); default `1`.
- `REQ-17`: **Rate Limiting (`--delay SECONDS`)** — Support `--delay SECONDS` between target request starts, thread-safe when combined with `--workers > 1`. Validate `math.isfinite(delay)` and `delay >= 0` (exit `2` on `< 0`, `nan`, `inf`); default `0.0`.
- `REQ-18`: **Baseline Diffing (`--diff BASELINE_JSON`)** — Compare the completed audit against a prior `--format json` report and output `new`, `resolved`, and `unchanged` findings per target (and summary totals) in both `--format md` and `--format json`. Validate missing, unreadable, or malformed baseline JSON with exit `2`.

### v1.2.0 Exclusions (Out of Scope)
- HTML or SARIF exports.
- `OPTIONS` / `TRACE` method checks.
- Active exploitation.
- External APIs or third-party dependencies.

### v1.2.0 Acceptance Criteria

| AC ID | Requirement | Observable / Testable Criterion | Verification Method |
|---|---|---|---|
| `AC-13` | `REQ-16` | `--workers 3` processes a batch file concurrently while preserving exact input URL ordering; `--workers 0` or `-1` exits `2`. | `unittest` + local `http.server` |
| `AC-14` | `REQ-17` | `--delay 0.1` spaces target start times across workers; `--delay -1`, `nan`, or `inf` exits `2`. | `unittest` |
| `AC-15` | `REQ-18` | `--diff baseline.json` accurately classifies `new`, `resolved`, and `unchanged` findings per target in `md` and `json`; missing/malformed JSON exits `2`. | `unittest` |

---

## 8. v1.3.0 Feature Requirements (Status: approved)

- `REQ-19`: **Single-File HTML Export (`--format html`)** — Support `--format html` producing a self-contained HTML5 report with inline CSS, strict CSP `<meta>`, no external assets/JS, and `html.escape(..., quote=True)` escaping on all untrusted/dynamic fields, including `--diff` when present.
- `REQ-20`: **SARIF v2.1.0 Export (`--format sarif`)** — Support `--format sarif` producing valid SARIF 2.1.0 JSON with `rules` and `results`, mapping `High` -> `error`, `Medium` -> `warning`, and `Low`/`Info` -> `note`, while preserving `--format md` (default) and `--format json`.
- `REQ-21`: **Passive `OPTIONS` Method Check** — Perform a read-only `OPTIONS` request on the target URL using existing client guardrails (`timeout`, `--no-private-ips` IP pinning) to inspect the `Allow` header, flagging `TRACE` as `Medium` and `PUT`/`DELETE` as `Low`.

### v1.3.0 Exclusions (Out of Scope)
- Active `PUT`, `DELETE`, or `TRACE` execution payloads.
- Brute-forcing or fuzzing.
- External APIs or third-party dependencies.
- Web server or UI dashboard.

### v1.3.0 Acceptance Criteria

| AC ID | Requirement | Observable / Testable Criterion | Verification Method |
|---|---|---|---|
| `AC-16` | `REQ-19` | `--format html` outputs self-contained HTML with CSP `<meta>`, inline CSS, and escaped `<script>`/`"`/`'` payloads across headers, findings, TLS SANs, and diff tables. | `unittest` |
| `AC-17` | `REQ-20` | `--format sarif` outputs valid SARIF 2.1.0 JSON with `rules`, `results`, accurate `level` mappings, and target URI locations. | `unittest` |
| `AC-18` | `REQ-21` | Read-only `OPTIONS` probe flags `TRACE` (`Medium`) and `PUT`/`DELETE` (`Low`) from `Allow`, respects `--no-private-ips`, and never sends `PUT`/`DELETE`/`TRACE`. | `unittest` + local `http.server` |
