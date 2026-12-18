# Architecture

- Project: HTTP Security Header & Recon Auditor (`http-header-auditor` v1.0)
- Date: 2026-12-18
- Status: approved

## 1. Selected Stack & Rationale
- **Stack:** Python `3.14.10` (`C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe`) using the Python standard library only (`argparse`, `http.client`, `urllib.parse`, `ssl`, `socket`, `json`, `dataclasses`, `pathlib`, `unittest`, `http.server`, `threading`).
- **Alternatives considered:**
  - `requests` / `httpx` + `pytest`: Adds third-party supply-chain surface and installation steps without providing capabilities needed beyond the standard library for passive header/redirect/TLS inspection.
  - Node.js (`v26.13.0`): Also available, but user brief specifies a Python CLI tool with `unittest` and `http.server`.
- **Runtime compatibility verified:** Python `3.14.10` verified directly via `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe --version`.

## 2. Components & Boundaries

Minimal, modular package layout under `src/http_header_auditor/` with tests under `tests/`:

```text
http-header-auditor/
├── src/
│   └── http_header_auditor/
│       ├── __init__.py       # Package metadata / version
│       ├── models.py         # Dataclasses: Finding, PassivePathResult, RedirectHop, TargetReport, AuditReport
│       ├── client.py         # URL/scheme validation, manual redirect loop, TLS/socket error capture, bounded body read
│       ├── analyzers.py      # Header checks (7 headers), Set-Cookie flag parser, passive allowlist checks
│       ├── reporter.py       # Deterministic JSON and Markdown formatters
│       └── cli.py            # argparse entrypoint, input target loading, exit codes (0 / 2)
├── tests/
│   ├── __init__.py
│   ├── server_fixture.py     # Reusable local http.server fixture (headers, cookies, redirects, passive paths, large body)
│   ├── test_client.py        # URL validation, redirect hop scheme validation, max-redirects, timeout, TLS error handling
│   ├── test_analyzers.py     # All 7 headers, Set-Cookie flags, passive allowlist checks, redaction
│   └── test_cli.py           # End-to-end CLI tests (--url, --file, --format md|json, --output, exit codes)
└── pyproject.toml            # Minimal package metadata / src layout discovery (no external dependencies)
```

### Component Responsibilities
- `cli.py`: Parses CLI args (`--url` or `--file` mutually exclusive/required, `--format {md,json}` default `md`, `--timeout` default `5.0`, `--max-redirects` default `5`, `--output` optional), validates CLI inputs (exit `2` on invalid usage/missing file/empty valid targets or invalid single URL), invokes `client` + `analyzers` per target, and writes `reporter` output to stdout or `--output` file (exit `0` on completed audit).
- `client.py`: Implements `http.client.HTTPConnection` / `HTTPSConnection` directly (rather than `urllib.request.urlopen` auto-redirect) so every redirect hop is inspected *before* connecting.
- `analyzers.py`: Pure functions operating on normalized headers, multi-value `Set-Cookie` lists, redirect/TLS metadata, and passive path probe results to produce `Finding` objects.
- `reporter.py`: Pure serialization functions converting `AuditReport` into deterministic JSON or structured Markdown.

## 3. Data Model & Storage

No database or persistent storage is used. All data resides in memory during execution and is emitted to stdout or `--output`.

### Data Contract (`models.py`)
- `Severity`: `"High" | "Medium" | "Low" | "Info"`
- `Finding`:
  - `check_id: str` (e.g., `"HDR-CSP"`, `"COOKIE-HTTPONLY"`, `"PATH-ENV"`, `"TLS-CERT"`)
  - `title: str`
  - `severity: str` (`High` / `Medium` / `Low` / `Info`)
  - `evidence: str` (concise, redacted — never raw `.env` secrets)
  - `remediation: str`
- `RedirectHop`:
  - `status_code: int`
  - `from_url: str`
  - `to_url: str`
- `PassivePathResult`:
  - `path: str` (`robots.txt`, `.well-known/security.txt`, `.env`, `.git/HEAD`)
  - `method: str` (`GET` or `HEAD`)
  - `status_code: int | None`
  - `truncated: bool`
  - `error: str | None`
- `TargetReport`:
  - `target_url: str`
  - `final_url: str | None`
  - `status: str` (`"ok"` | `"error"`)
  - `error: str | None`
  - `http_status: int | None`
  - `tls_info: dict` (`{"is_https": bool, "http_to_https_redirect": bool, "tls_error": str | None}`)
  - `redirects: list[RedirectHop]`
  - `findings: list[Finding]`
  - `passive_paths: list[PassivePathResult]`
- `AuditReport`:
  - `tool: str` (`"http-header-auditor"`)
  - `version: str` (`"1.0.0"`)
  - `generated_at: str` (ISO-8601 UTC timestamp)
  - `summary: dict` (`{"targets_total": int, "targets_ok": int, "targets_error": int, "by_severity": {"High": int, "Medium": int, "Low": int, "Info": int}}`)
  - `targets: list[TargetReport]`

### Output Formats
- `--format json`: Serializes `AuditReport` via `json.dumps(..., indent=2)`.
- `--format md`: Emits top-level summary table (target counts + severity counts) followed by a section per target with status/TLS/redirect summary, findings table (`Severity | Check | Evidence | Remediation`), and passive path table.

## 4. API & Integration Contracts

No external APIs or network integrations. External interaction is limited to read-only HTTP/HTTPS `GET`/`HEAD` requests to user-specified authorized targets.

### CLI Contract
```text
python -m http_header_auditor (--url URL | --file PATH) [--format {md,json}] [--timeout SECONDS] [--max-redirects N] [--output PATH]
```
- `--url`: Single target URL (`http://` or `https://`).
- `--file`: UTF-8 file with one URL per line; blank lines and `#` comments are ignored.
- `--format`: `md` (default) or `json`.
- `--timeout`: Per-request socket timeout in seconds (`float > 0`, default `5.0`).
- `--max-redirects`: Maximum redirect hops (`int >= 0`, default `5`).
- `--output`: Optional file path to write report instead of stdout.

### Exit Codes
- `0`: Audit completed (including when `High` findings or per-target network errors in batch mode are recorded).
- `2`: Invalid CLI arguments, unreadable `--file`, invalid `--timeout`/`--max-redirects`, or invalid single `--url` / no valid URLs in `--file`.

## 5. Security & Trust Boundaries

- **Authentication / Authorization:** None (local CLI, unauthenticated passive checks only).
- **Secrets & Configuration:** No secrets stored or transmitted. Passive path probes (`.env`, `.git/HEAD`) never include raw `.env` file contents in `evidence` or reports — only HTTP status, content-length/byte-read indicator, and a safe non-secret summary (e.g., `"HTTP 200 returned for /.env (content redacted)"`).
- **Input Validation & Output Encoding:**
  - **URL & Redirect-Hop Scheme Validation:** Initial URLs and every `Location` redirect target are parsed with `urllib.parse.urljoin` + `urllib.parse.urlsplit`. Only `http` and `https` schemes with a non-empty `netloc` are permitted. Redirects to `file://`, `ftp://`, `javascript:`, `gopher://`, or malformed URLs are immediately aborted with a clear error finding/status before any connection is made.
  - **Response-Body Size Cap:** All response reads use a strict bounded read (`MAX_BODY_BYTES = 65536` / 64 KiB) so a broken or malicious server cannot stall memory or CPU with a multi-megabyte payload. For the main target inspection, only headers are needed (body is drained/discarded up to cap or connection closed). For passive paths (`robots.txt`, `.well-known/security.txt`, `.env`, `.git/HEAD`), at most 64 KiB is read using `HEAD` or bounded `GET` (`GET` used for `.git/HEAD` to check `ref:` indicator safely within cap, or `HEAD`/`GET` as needed).
  - **Header & Markdown Safety:** Control characters/newlines in untrusted header values are sanitized/escaped before rendering Markdown table cells so untrusted headers cannot break table formatting.
- **Error, Timeout & TLS Handling:**
  - `socket.timeout` / `TimeoutError`, `OSError` (DNS/connection refused), `http.client.HTTPException`, and `ssl.SSLError` / `ssl.CertificateError` are caught explicitly in `client.py`.
  - **Single-target (`--url`) vs Batch (`--file`):** Invalid URL syntax or unsupported scheme fails fast at validation (exit `2` for `--url`; recorded as target `error` in `--file` mode so one bad line does not abort valid targets, unless the entire file has zero valid/processible lines). Unreachable hosts, timeouts, max-redirect exceeded, and TLS errors are recorded cleanly on `TargetReport` (`status="error"` or `tls_error` finding) without unhandled tracebacks.
  - When an HTTPS target fails TLS verification (`ssl.SSLCertVerificationError` / `ssl.SSLError`), `client.py` captures the error cleanly and reports a `High` finding (`TLS-CERT`) without silently disabling certificate verification.
- **Threat Model Summary:**
  - *Malicious/broken target server:* Mitigated by scheme allowlist on initial URL and every redirect hop, `max_redirects` cap, strict socket `timeout`, and `64 KiB` response-body read cap.
  - *Sensitive data leakage in reports:* Mitigated by redacting `.env` / `.git/HEAD` bodies and never logging credentials.
  - *Accidental active/destructive scanning:* Mitigated by fixed 4-path allowlist and read-only `GET`/`HEAD` methods only.

## 6. Environment & Deployment Topology

- **Development / Test:** Local Windows workspace using Python `3.14.10`.
- **Offline `unittest` Strategy:**
  - `tests/server_fixture.py` starts a local `http.server.ThreadingHTTPServer` bound to `127.0.0.1` on an ephemeral port (`port=0`) in a daemon thread.
  - Route handlers simulate: secure headers, missing/weak headers, multiple `Set-Cookie` headers with varying flags, `301`/`302` redirects (including HTTP -> HTTPS observation, redirect loop exceeding `max_redirects`, and disallowed `file://` redirect hop), passive path responses (`200`/`404` for `robots.txt`, `.well-known/security.txt`, `.env`, `.git/HEAD`), slow/timeout endpoint, and oversized response body (`> 64 KiB`) to verify the body cap.
  - TLS certificate errors are tested deterministically using a local `ssl` socket/mock or `HTTPSConnection` error injection in unit tests so zero external network calls or external certs are required.
- **Distribution / Usage:** Local CLI execution via `PYTHONPATH=src python -m http_header_auditor ...` (or editable/local install if desired, no external PyPI publish).

---

## 7. v1.1.0 Architecture Additions (Status: approved)

### CLI Contract Additions (`cli.py`)
```text
python -m http_header_auditor (--url URL | --file PATH) [--format {md,json}] [--timeout SECONDS] [--max-redirects N] [--output PATH] [--fail-on {high,medium,low}] [--no-private-ips]
```
- `--fail-on {high,medium,low}`: Optional CI threshold. When set, `main()` returns exit code `1` if any finding across audited targets has severity `>= threshold` (`High` > `Medium` > `Low`). Default (omitted) preserves `0`. Invalid CLI args/inputs still return `2`.
- `--no-private-ips`: Opt-in SSRF guard (`block_private_ips=True`). Default is `False` so local/lab auditing (`SEC-02`) continues to work out of the box.

### Client Additions (`client.py`)
- **Opt-In Private-IP / SSRF Guard:** When `block_private_ips=True`, `_ensure_public_host(hostname, port)` resolves the hostname via `socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)` before opening a socket (on both the initial target and every redirect hop, as well as passive path probes). Every resolved IP is checked with `ipaddress.ip_address(...)`; if `is_loopback`, `is_private`, `is_link_local`, `is_multicast`, `is_reserved`, or `is_unspecified` is true, the connection is aborted with a clear error message.
- **Rich TLS Observation Capture:** On a clean `HTTPSConnection` request (after `conn.request` / `conn.getresponse`), `conn.sock` (when an `ssl.SSLSocket`) is inspected for:
  - `protocol`: `sock.version()`
  - `cipher`: `sock.cipher()[0]` (cipher suite name)
  - `cert = sock.getpeercert()`: extracts `notAfter` (parsed to ISO-8601 UTC + days remaining via `ssl.cert_time_to_seconds`), `issuer` (formatted commonName / organizationName), and `subjectAltName` DNS/IP entries (`sans`).
  - Stored in `FetchResult.tls_details` and `TargetReport.tls_info` (preserving existing `is_https`, `http_to_https_redirect`, `tls_error` keys for backward compatibility).

### Analyzer Additions (`analyzers.py`)
- **Deeper CSP (`HDR-CSP`):** Parse `;`-separated directives into `{directive: [tokens...]}`. Flag `unsafe-inline` / `unsafe-eval` (`Low` or `Medium`), wildcard `*` in source directives (`Medium`), and missing `default-src` or `object-src` (`Low`).
- **Deeper HSTS (`HDR-HSTS`):** Parse `max-age=<int>` and directive tokens (`includeSubDomains`, `preload`). Flag `max-age < 31536000` (`Low`), missing `includeSubDomains` (`Info`/`Low`), and missing `preload` (`Info`).
- **Credentialed Wildcard CORS (`HDR-CORS`):** If `Access-Control-Allow-Origin` is `*` and `Access-Control-Allow-Credentials` is `true` (case-insensitive), emit `High` severity finding.
- **Info-Disclosure Headers (`HDR-INFO-*`):**
  - `Server` containing a version pattern (e.g., `nginx/1.24.0`, `Apache/2.4.58`) -> `Low` (`HDR-INFO-SERVER`).
  - `X-Powered-By` -> `Low` (`HDR-INFO-POWERED-BY`).
  - `X-AspNet-Version` -> `Low` (`HDR-INFO-ASPNET`).
  - `Via` with detailed proxy/version tokens -> `Info` (`HDR-INFO-VIA`).
- **TLS Certificate Expiry (`TLS-CERT-EXPIRY` / `TLS-INFO`):** When `tls_info` has `not_after`, warn if expired (`High`) or expiring within 30 days (`Medium`), and record clean TLS metadata as `Info` (`TLS-INFO`).

### Offline `unittest` Strategy for v1.1.0
- Extend `tests/server_fixture.py` with routes returning weak CSP, short HSTS, credentialed wildcard CORS, and info-disclosure headers (`Server: nginx/1.25.3`, `X-Powered-By: PHP/8.2`, `X-AspNet-Version: 4.0.30319`, `Via: 1.1 proxy.local`).
- Test `--no-private-ips` directly against the local `127.0.0.1` `ThreadingHTTPServer` (both direct target and redirect-to-localhost hop).
- Test rich TLS observations and certificate expiry warnings deterministically using a mock `ssl.SSLSocket` (`version()`, `cipher()`, `getpeercert()`).
- Test `--fail-on high|medium|low` exit codes (`1` vs `0` vs `2`).

---

## 8. v1.2.0 Architecture Additions (Status: approved)

### CLI Contract Additions (`cli.py`)
```text
python -m http_header_auditor (--url URL | --file PATH) [--format {md,json}] [--timeout SECONDS] [--max-redirects N] [--output PATH] [--fail-on {high,medium,low}] [--no-private-ips] [--workers N] [--delay SECONDS] [--diff BASELINE_JSON]
```
- `--workers N` (`int`, default `1`): Must be `>= 1` (exit `2` otherwise). When `workers > 1` and `len(urls) > 1`, targets are audited via `concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, len(urls)))`.
- `--delay SECONDS` (`float`, default `0.0`): Must be `math.isfinite(delay)` and `>= 0.0` (exit `2` otherwise).
- `--diff BASELINE_JSON` (`str`, optional): Loaded and validated *before* running the audit so missing/unreadable/malformed baseline files fail fast with exit `2`.

### Thread-Safety for `--delay` + `--workers` (`cli.py`)
- A lightweight `_RateLimiter(delay: float)` class using `threading.Lock` and `time.monotonic()` coordinates target start times across worker threads:
  - Under `self._lock`, `acquire()` computes `wait_until = max(now, self._next_allowed)` and advances `self._next_allowed = wait_until + self._delay`.
  - The lock is released *before* calling `time.sleep(wait_until - now)` so worker threads do not block each other while waiting for their scheduled slot, while still guaranteeing at least `delay` seconds between consecutive target starts.
  - When `delay == 0.0`, `acquire()` is a no-op.

### Deterministic Output Ordering (`cli.py`)
- Even when `--workers > 1` causes targets to complete out of order, `run_audit()` uses `executor.map(...)` (or index-keyed future collection) so `AuditReport.targets` and `summary` counts are always in the exact input URL order.

### Baseline Diffing & Finding-Identity Key (`diff.py` / `models.py` / `reporter.py`)
- **Baseline validation:** `_load_baseline_report(path)` reads UTF-8 JSON, verifies it is a JSON object (`dict`) containing `"targets"` (`list`), and validates each target entry has `"target_url"` (`str`) and `"findings"` (`list` of dicts with `"check_id"`, `"title"`, `"severity"`). Malformed structures raise `ValueError` -> exit `2`.
- **Finding-identity key:** Within each `target_url`, findings are identified by the tuple `(check_id, title, severity)`.
  - `check_id` identifies the rule (e.g., `HDR-CSP`, `COOKIE-HTTPONLY`, `PATH-ENV`, `TLS-CERT`).
  - `title` disambiguates per-cookie findings (e.g., `Cookie 'session' missing HttpOnly flag`) and specific sub-checks.
  - `severity` ensures a severity change (e.g., `Medium` -> `High`) surfaces as resolved at old severity and new at new severity.
  - Set arithmetic (or `collections.Counter` if duplicate identical keys ever appear) computes `new`, `resolved`, and `unchanged` lists deterministically, plus `removed_targets` if a baseline target was not in the current run.
- **Report representation:**
  - `AuditReport.diff` (optional `dict` on `AuditReport`, omitted or `None` when `--diff` is not used so existing v1.0/v1.1 JSON output remains clean).
  - `--format json`: includes `"diff": {"baseline_path": ..., "summary": {"new": int, "resolved": int, "unchanged": int}, "targets": [...]}`.
  - `--format md`: appends a `## Baseline Diff` section with summary counts and per-target `New`, `Resolved`, and `Unchanged` findings (all cells escaped via `_escape_md_cell` / `_escape_md_code`).

### Offline `unittest` Strategy for v1.2.0
- Test `--workers 3` against local `ThreadingHTTPServer` with multiple targets (including an intentionally slow route `/slow-ok` or mixed routes) to verify concurrent execution completes and output `targets` preserve exact input order.
- Test `--delay 0.05` with `--workers 2` to verify elapsed time respects spacing, and test `--workers 0`, `--delay -1`, `--delay nan`, `--delay inf` return exit `2`.
- Test `--diff` end-to-end (new, resolved, unchanged findings in both `json` and `md`) and invalid/missing/malformed baseline JSON returning exit `2`.
