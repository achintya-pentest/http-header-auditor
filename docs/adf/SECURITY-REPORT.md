# Security Review Report

- Project/build version: `http-header-auditor` v1.0.0
- Date: 2026-12-18
- Review scope: Full independent security review of `src/http_header_auditor/` (`__init__.py`, `__main__.py`, `models.py`, `client.py`, `analyzers.py`, `reporter.py`, `cli.py`) and `pyproject.toml`, cross-checked against `docs/adf/REQUIREMENTS.md`, `docs/adf/ARCHITECTURE.md`, and `docs/adf/RISK-REGISTER.md`.
- Reviewer/pass: Independent Security Auditor (`adf-security-review`)
- Execution mode: `execution_mode: subagent (4c9dd2ca-1990-42a8-9f8e-86ceb37613b0)`

## Summary

The `http-header-auditor` v1.0.0 codebase adheres well to its local-first, passive-only security design:
- **No external runtime dependencies** (`pyproject.toml` `dependencies = []`; Python standard library only).
- **Strict URL and redirect-hop scheme validation** (`http` and `https` only) enforced before every connection in `client.py`.
- **Bounded response reads** (`MAX_BODY_BYTES = 65536` / 64 KiB) and explicit socket timeouts + `max_redirects` cap prevent memory/hang DoS from oversized or looping responses.
- **TLS verification enabled by default** via `ssl.create_default_context()` with no `CERT_NONE` bypass; `SSLError`/`CertificateError` are caught cleanly and reported as `High` (`TLS-CERT`).
- **Sensitive path redaction** is enforced for `.env` and `.git/HEAD` (raw body contents are never included in `PassivePathResult`, `Finding.evidence`, JSON, or Markdown output).

No `High` or `Medium` vulnerabilities were identified in the auditor itself. Two `Low` and two `Info` hardening opportunities were identified and documented below.

## Findings

| ID | Severity | Component | Evidence | Impact | Recommended remediation | Verification status |
|---|---|---|---|---|---|---|
| `SEC-01` | Low | `src/http_header_auditor/reporter.py` (`_escape_md_cell`, `_escape_md_code`, `format_markdown`) | `_escape_md_cell` normalizes newlines and escapes `\|`, but previously did not escape backticks or `<`/`>`. | A malicious target returning backticks or HTML/Markdown payloads in headers or URLs could break Markdown code spans/tables. | Escape backticks (`` ` ``) and `<`/`>` in `_escape_md_cell`, and sanitize backticks via `_escape_md_code` in inline code spans. | Verified / Mitigated (`execution_mode: sequential`, `test_markdown_escapes_backticks_and_angle_brackets`) |
| `SEC-02` | Low | `src/http_header_auditor/client.py` (`validate_http_url`, `fetch_target` lines 47–69, 176–204) | `validate_http_url` allows loopback (`127.0.0.1`, `localhost`), private RFC1918, and link-local (`169.254.169.254`) addresses, and `fetch_target` follows `301`/`302`/`303`/`307`/`308` redirects to those addresses. | Acceptable for local-first single-user CLI auditing (and required for local `http.server` testing), but if used against an untrusted external target, a malicious server can redirect the CLI to issue passive `GET` requests to internal services or cloud metadata endpoints (SSRF-by-redirect). | Document the local-trust assumption; optionally add a `--no-private-redirects` / `--block-private-ips` flag if the tool is ever used on untrusted external targets or in a shared environment. | Accepted (v1.0 authorized local/lab CLI scope; documented in `SECURITY-REPORT.md` and `README.md`) |
| `SEC-03` | Info | `src/http_header_auditor/cli.py` (`main`) | `args.timeout <= 0` previously evaluated to `False` for `float("nan")` and `float("inf")`. | Passing `--timeout inf` disables socket timeouts; passing `--timeout nan` causes an unhandled `ValueError` in `socket.settimeout()`. | Validate `if not math.isfinite(args.timeout) or args.timeout <= 0:` in `cli.py`. | Verified / Mitigated (`execution_mode: sequential`, `test_non_finite_timeout_and_userinfo_url_return_exit_code_2`) |
| `SEC-04` | Info | `src/http_header_auditor/client.py` (`validate_http_url`) | `validate_http_url` previously did not reject URL userinfo (`user:pass@host`). | Embedded credentials in a target or redirect URL would be echoed into report output. | Reject URLs containing `parsed.username` or `parsed.password` in `validate_http_url`. | Verified / Mitigated (`execution_mode: sequential`, `test_non_finite_timeout_and_userinfo_url_return_exit_code_2`) |

## Checks performed

- **Static code inspection (all source files in `src/http_header_auditor/` and `pyproject.toml`):**
  - Verified `DEC-03` URL & redirect-hop scheme allowlist (`http`/`https` only, non-empty `netloc`/`hostname`, valid port, whitespace rejection) in `client.py` prior to every connection.
  - Verified `DEC-04` bounded body read (`MAX_BODY_BYTES = 65536`) in `_read_bounded()`, used by both `fetch_target()` and `fetch_passive_path()`.
  - Verified `max_redirects` loop bound (`range(max_redirects + 1)` and `len(redirects) >= max_redirects`) and socket timeout propagation.
  - Verified TLS handling uses `ssl.create_default_context()` with no `CERT_NONE` or `check_hostname = False`, and catches `ssl.SSLError` / `ssl.CertificateError` cleanly.
  - Verified `PASSIVE_ALLOWLIST` is fixed to 4 read-only `GET` paths (`robots.txt`, `.well-known/security.txt`, `.env`, `.git/HEAD`) and raw `.env` / `.git/HEAD` response bodies are never emitted in `PassivePathResult`, `Finding`, JSON, or Markdown.
  - Verified `pyproject.toml` has `dependencies = []` and all package imports use the Python standard library only.
  - Verified `--file` and `--output` error handling in `cli.py` catches `ValueError` (including `UnicodeDecodeError`) and `OSError`, returning exit code `2` without raw tracebacks.
- **Automated test execution (read-only verification):**
  - Ran `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest discover -s tests -v` with `PYTHONPATH=src`: **16 tests ran in 3.685s, all 16 passed (`OK`)**.

## Checks not performed / limitations

- No external network scanning or live-target testing was performed (per MVP scope and offline safety rules).
- No third-party static analysis tools (e.g., `bandit`, `pip-audit`) were installed or run; dependency review was performed manually against `pyproject.toml` and source imports.
- No dynamic fuzzing of `reporter.py` Markdown rendering or `analyzers.py` cookie/header parsers was executed beyond the existing `unittest` suite.

## Residual risks

- **Local-trust SSRF-by-redirect (`SEC-02`):** Users auditing untrusted external URLs should be aware that redirects to private/loopback IPs are followed up to `--max-redirects`.
- **Markdown viewer rendering (`SEC-01`):** Untrusted server headers/URLs could affect Markdown formatting if rendered in an HTML-permissive Markdown viewer.
- **Scope boundary:** This review covers `http-header-auditor` v1.0.0 as a local-first CLI tool; if repurposed as a web service or multi-tenant runner, additional controls (SSRF IP-range blocking, output HTML escaping, file-size limits on `--file`) would be required.

This report is not a guarantee that the application is vulnerability-free.
