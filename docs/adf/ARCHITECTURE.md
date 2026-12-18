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
