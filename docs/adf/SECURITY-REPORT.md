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

---

## v1.1.0 Security Review

- Project/build version: `http-header-auditor` v1.1.0
- Date: 2026-12-18
- Review scope: Independent security review of v1.1.0 additions across `src/http_header_auditor/` (`__init__.py`, `__main__.py`, `models.py`, `client.py`, `analyzers.py`, `reporter.py`, `cli.py`) and `pyproject.toml`, cross-checked against `docs/adf/REQUIREMENTS.md` (Section 6) and `docs/adf/ARCHITECTURE.md` (Section 7).
- Reviewer/pass: Independent Security Auditor (`adf-security-review`)
- Execution mode: `execution_mode: subagent (bd33d7b3-a075-40cb-801d-cc732e544bdf)`

### Summary

The v1.1.0 additions preserve the project's stdlib-only supply chain (`pyproject.toml` `dependencies = []`), bounded response reads (`MAX_BODY_BYTES = 65536`), strict `http`/`https` scheme allowlist, and `.env`/`.git/HEAD` body redaction:
- **`--no-private-ips` SSRF guard (`client.py`):** `_is_disallowed_ip()` covers loopback, private, link-local, multicast, reserved, unspecified, and IPv4-mapped IPv6 (`ip_obj.ipv4_mapped`) addresses, and `_ensure_public_host()` is invoked on initial targets, redirect hops, and passive path probes. However, a DNS rebinding / TOCTOU gap exists because `_open_connection()` re-resolves the hostname (`SEC-05`, Medium).
- **Deeper CSP / HSTS / CORS parsing (`analyzers.py`):** Regexes (`_SERVER_VERSION_RE`, `_HSTS_MAX_AGE_RE`) are linear-time with no nested quantifiers (no ReDoS risk). CORS `ACAO: *` + `ACAC: true` is case-insensitive and flagged as `High`. CSP parsing overwrites duplicate directives rather than keeping the first-seen directive per W3C CSP rules (`SEC-06`, Low).
- **Rich TLS metadata (`client.py`, `analyzers.py`, `reporter.py`):** `_extract_tls_details()` safely parses `notAfter` via `ssl.cert_time_to_seconds()` with accurate floor-division `days_remaining` boundary handling. In `format_markdown()`, `sans_preview` uses `_escape_md_code()` without backtick wrapping or `<`/`>` escaping (`SEC-07`, Low).
- **`--fail-on` & supply chain (`cli.py`, `pyproject.toml`):** `--fail-on {high,medium,low}` maps cleanly to exit code `1` vs `0` (and `2` on invalid CLI input); target connection errors with zero findings exit `0` (`SEC-08`, Info). All imports remain 100% Python standard library.

### v1.1.0 Findings

| ID | Severity | Component | Evidence | Impact | Recommended remediation | Verification status |
|---|---|---|---|---|---|---|
| `SEC-05` | Medium | `src/http_header_auditor/client.py` (`_ensure_public_host`, `_PinnedHTTPSConnection`, `_open_connection`, `fetch_target`, `fetch_passive_path`) | `_ensure_public_host()` previously checked IPs and `_open_connection()` re-resolved `hostname`. | DNS rebinding / TOCTOU bypass of `--no-private-ips`. | Connect directly to the validated IP returned by `_ensure_public_host()` while preserving `Host` header and TLS `server_hostname` (SNI). | Verified / Mitigated (`execution_mode: sequential`, `test_no_private_ips_pins_validated_ip_and_preserves_host_header`) |
| `SEC-06` | Low | `src/http_header_auditor/analyzers.py` (`_parse_csp`) | `_parse_csp()` previously overwrote duplicate directives. | Duplicate CSP directives could mask earlier permissive directives. | Keep the first occurrence only (`if name not in directives:`) per W3C CSP Level 3. | Verified / Mitigated (`execution_mode: sequential`, `test_duplicate_csp_directives_use_first_directive_wins`) |
| `SEC-07` | Low | `src/http_header_auditor/reporter.py` (`format_markdown`, line 70) | `sans_preview` previously rendered unquoted without backticks. | Untrusted SANs containing `<`/`>` or Markdown syntax could affect rendering. | Wrap each SAN in backticks with `_escape_md_code()` (`` `{_escape_md_code(str(s))}` ``). | Verified / Mitigated (`execution_mode: sequential`, `test_markdown_escapes_backticks_and_angle_brackets`) |
| `SEC-08` | Info | `src/http_header_auditor/cli.py` (`_exceeds_fail_threshold`, `main`) | `_exceeds_fail_threshold()` only inspects `target.findings`; targets with `status="error"` from non-TLS network/timeout errors have no findings and exit `0` even with `--fail-on`. | CI pipelines relying solely on `--fail-on` exit codes should also check `summary.targets_error` if unreachable targets should fail builds. | Document this behavior for CI usage (`SECURITY-REPORT.md`, `README.md`). | Accepted / Documented for v1.1.0 |

### v1.1.0 Checks Performed

- **Static code inspection:** Reviewed all files in `src/http_header_auditor/` (`__init__.py`, `__main__.py`, `models.py`, `client.py`, `analyzers.py`, `reporter.py`, `cli.py`) and `pyproject.toml`. Verified zero third-party runtime dependencies (`dependencies = []`) and stdlib-only imports.
- **Regex & parser review:** Verified `_SERVER_VERSION_RE` and `_HSTS_MAX_AGE_RE` have no nested quantifiers or ReDoS exposure; reviewed `_parse_csp`, HSTS token parsing, CORS `ACAO`/`ACAC` case-insensitivity, and `_extract_tls_details` expiry math.
- **Offline test suite execution (read-only):** Ran `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest discover -s tests -v` with `PYTHONPATH=src`: **25 tests ran in 5.341s, all 25 passed (`OK`)**.

### Limitations

- No live external network targets or real DNS rebinding servers were tested (offline local-only scope).
- No third-party static analysis or dependency scanners (e.g., `bandit`, `pip-audit`) were installed or executed.
- Dynamic fuzzing of CSP/HSTS/certificate/Markdown inputs was not performed beyond the 25 `unittest` cases.

This report is not a guarantee that the application is vulnerability-free.

---

## v1.2.0 Security Review

- Project/build version: `http-header-auditor` v1.2.0
- Date: 2026-12-18
- Review scope: Independent security review of v1.2.0 additions across `src/http_header_auditor/` (`__init__.py`, `__main__.py`, `models.py`, `client.py`, `analyzers.py`, `diff.py`, `reporter.py`, `cli.py`) and `pyproject.toml`, cross-checked against `docs/adf/REQUIREMENTS.md` (Section 7) and `docs/adf/ARCHITECTURE.md` (Section 8).
- Reviewer/pass: Independent Security Auditor (`adf-security-review`)
- Execution mode: `execution_mode: subagent (9c1b33b8-31b1-4331-904b-7204cf1e18d7)`

### Summary

The v1.2.0 additions (`--workers`, `--delay`, `--diff`) maintain the project's stdlib-only supply chain (`pyproject.toml` `dependencies = []`), deterministic target ordering, and existing SSRF/TLS/redaction controls:
- **Batch concurrency & thread-safety (`cli.py`, `client.py`, `analyzers.py`):** `run_audit()` uses `concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, len(urls)))` with `executor.map()` to preserve input URL order. `audit_single_target()`, `fetch_target()`, `fetch_passive_path()`, and `analyzers.py` functions use no shared mutable global state. However, `--workers` has no upper bound beyond `len(urls)` (`SEC-09`, Low).
- **Rate limiting (`cli.py`):** `_RateLimiter` uses `threading.Lock` and `time.monotonic()` to reserve non-overlapping start slots and releases the lock before `time.sleep()`. `main()` validates `math.isfinite(args.delay)` and `args.delay >= 0`, returning exit `2` on negative, `nan`, or `inf` values. Rate limiting applies per target start rather than per individual HTTP request (`SEC-12`, Info).
- **Baseline diffing & output escaping (`diff.py`, `reporter.py`):** `load_baseline_report()` validates JSON structure and required string keys (`target_url`, `check_id`, `title`, `severity`) before running the audit (exit `2` on missing/malformed files), and `compute_diff()` uses `collections.Counter` multiset arithmetic. Two minor hardening gaps were found: `| ` in `check_id` is not escaped in the Markdown diff table (`SEC-10`, Low), and `load_baseline_report()` has no file-size cap and does not catch `RecursionError` on deeply nested JSON (`SEC-11`, Info).
- **Supply chain (`pyproject.toml`):** `dependencies = []`; all imports across `src/http_header_auditor/` remain 100% Python standard library.

### v1.2.0 Findings

| ID | Severity | Component | Evidence | Impact | Recommended remediation | Verification status |
|---|---|---|---|---|---|---|
| `SEC-09` | Low | `src/http_header_auditor/cli.py` (`MAX_WORKERS`, `main`, `run_audit`) | `main()` previously only rejected `args.workers < 1`. | Very large `--workers` could spawn excessive OS threads. | Enforce `MAX_WORKERS = 64` in `cli.py` and return exit `2` if exceeded. | Verified / Mitigated (`execution_mode: sequential`, `test_invalid_workers_delay_and_diff_return_exit_code_2`) |
| `SEC-10` | Low | `src/http_header_auditor/reporter.py` (`format_markdown`, line 155) | Diff table `check_id` cell previously did not escape `\|`. | Crafted baseline JSON with `\|` in `check_id` could corrupt Markdown table columns. | Escape `\|` alongside `_escape_md_code()` in the diff table `check_id` cell. | Verified / Mitigated (`execution_mode: sequential`, `test_diff_markdown_escapes_pipe_in_check_id`) |
| `SEC-11` | Info | `src/http_header_auditor/diff.py` (`MAX_BASELINE_BYTES`, `load_baseline_report`) | `load_baseline_report()` previously had no file-size cap and did not catch `RecursionError`. | Oversized or deeply nested baseline JSON could cause high memory usage or unhandled `RecursionError`. | Enforce 10 MiB (`MAX_BASELINE_BYTES`) size cap and catch `RecursionError` -> `ValueError` (exit `2`). | Verified / Mitigated (`execution_mode: sequential`, `test_baseline_rejects_oversized_and_deeply_nested_json`) |
| `SEC-12` | Info | `src/http_header_auditor/cli.py` (`_RateLimiter`, `run_audit`) | `limiter.acquire()` is called once per target start, not per intra-target redirect hop or passive probe. | Matches `REQ-17`; documented for user clarity. | Document per-target-start rate-limit semantics in `SECURITY-REPORT.md` and `README.md`. | Accepted / Documented (`REQ-17`) |

### v1.2.0 Checks Performed

- **Static code inspection:** Reviewed all files in `src/http_header_auditor/` (`__init__.py`, `__main__.py`, `models.py`, `client.py`, `analyzers.py`, `diff.py`, `reporter.py`, `cli.py`) and `pyproject.toml`. Verified `dependencies = []` and 100% Python standard-library imports.
- **Concurrency & validation review:** Inspected `_RateLimiter`, `run_audit()`, and `main()` in `cli.py` for lock ordering, monotonic clock usage, `math.isfinite(args.delay)` / `args.delay < 0`, `args.workers < 1`, and thread-safety of `client.py` / `analyzers.py`.
- **Diff & output review:** Inspected `load_baseline_report()` and `compute_diff()` in `diff.py`, plus `format_json()` and `format_markdown()` in `reporter.py`.
- **Offline test suite execution (read-only):** Ran `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest discover -s tests -v` with `PYTHONPATH=src`: **32 tests ran in 7.197s, all 32 passed (`OK`)**.

### Limitations

- No live external network targets were scanned (offline local-only scope).
- No third-party static analysis or dependency scanners (e.g., `bandit`, `pip-audit`) were installed or executed.
- Dynamic fuzzing of `--diff` JSON inputs, high-concurrency stress tests (`--workers` > 100), and Markdown rendering across external viewers were not performed beyond the 32 `unittest` cases.

This report is not a guarantee that the application is vulnerability-free.

---

## v1.3.0 Security Review

- Project/build version: `http-header-auditor` v1.3.0
- Date: 2026-12-18
- Review scope: Independent security review of v1.3.0 additions across `src/http_header_auditor/` (`__init__.py`, `__main__.py`, `models.py`, `client.py`, `analyzers.py`, `diff.py`, `reporter.py`, `cli.py`) and `pyproject.toml`, cross-checked against `docs/adf/REQUIREMENTS.md` (Section 8) and `docs/adf/ARCHITECTURE.md` (Section 9).
- Reviewer/pass: Independent Security Auditor (`adf-security-review`)
- Execution mode: `execution_mode: subagent (6668069b-e7bf-4b0e-85da-6f7152b6cdb8)`

### Summary

The v1.3.0 additions (`--format html`, `--format sarif`, and passive `OPTIONS` method auditing) maintain the project's stdlib-only supply chain (`pyproject.toml` `dependencies = []`), SSRF IP-pinning guardrails (`--no-private-ips`), bounded reads (`MAX_BODY_BYTES = 65536`), and `.env`/`.git/HEAD` redaction:
- **HTML export & XSS/CSP (`reporter.py`):** `format_html()` escapes every interpolated dynamic value—including `target_url`, `final_url`, `error`, `tls_info` (`protocol`, `cipher`, `issuer`, `not_after`, `sans`), `redirects`, `findings` (`check_id`, `title`, `severity`, `evidence`, `remediation`), `passive_paths`, and `diff` entries—using `_escape_html()` (`html.escape(str(text), quote=True)`). Attribute contexts such as `class="sev-{_escape_html(...)}"` are quote-escaped, preventing attribute breakout. The document uses inline `<style>` only with zero `<script>` tags or external assets, and includes `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';">`.
- **SARIF 2.1.0 export (`reporter.py`):** `format_sarif()` emits valid SARIF v2.1.0 JSON via `json.dumps()`, mapping `High` -> `error`, `Medium` -> `warning`, and `Low`/`Info` -> `note`. Empty/error targets with zero findings produce valid empty `rules`/`results` arrays without crashing. One `Info` note (`SEC-13`) is documented regarding `rules` deduplication by `check_id`.
- **Passive `OPTIONS` probe (`client.py`, `analyzers.py`, `cli.py`):** `fetch_http_options()` hardcodes the `"OPTIONS"` method (never sending `PUT`, `DELETE`, or `TRACE`), enforces `validate_http_url()`, `--no-private-ips` IP pinning (`_ensure_public_host` + `_PinnedHTTPSConnection` / `Host` header), socket `timeout`, `MAX_BODY_BYTES` bounded drain, and clean error capture (`SSLError`, `TimeoutError`, `HTTPException`, `OSError`, `ValueError`). `analyze_http_options()` handles `405`/`501`/missing `Allow` headers cleanly as `Info` (`HDR-METHODS`), flags `TRACE` as `Medium` (`HDR-METHODS-TRACE`), and flags `PUT`/`DELETE` as `Low` (`HDR-METHODS-RISKY`).
- **Supply chain (`pyproject.toml`):** `dependencies = []`; all imports across `src/http_header_auditor/*.py` are 100% Python standard library.

No `High`, `Medium`, or `Low` vulnerabilities were identified in the v1.3.0 additions. Two `Info` observations are recorded below.

### v1.3.0 Findings

| ID | Severity | Component | Evidence | Impact | Recommended remediation | Verification status |
|---|---|---|---|---|---|---|
| `SEC-13` | Info | `src/http_header_auditor/reporter.py` (`format_sarif`, lines 326–332) | `rules_by_id` deduplicates `tool.driver.rules` by `f.check_id`. Shared check IDs (e.g., `HDR-CSP`, `HDR-HSTS`, `HDR-CORS`) can be emitted with different severities/titles across targets, so the first-seen finding sets `shortDescription.text` and `defaultConfiguration.level`. | Minimal: each `result` object still carries its own accurate `level`, `message.text`, and `properties.severity`, though SARIF viewers inspecting `rule.defaultConfiguration.level` rather than `result.level` see the first-seen severity. | Keep per-result `level` authoritative (current behavior), or optionally split rule IDs by variant/severity in a future release if strict rule-level granularity is desired. | Accepted / Documented for v1.3.0 |
| `SEC-14` | Info | `src/http_header_auditor/client.py` (`fetch_http_options`, lines 463–507) | `fetch_http_options()` probes `fetch.final_url` once without following redirects and runs under the target's `_RateLimiter` slot (consistent with `SEC-12`). Calling `fetch_http_options()` directly as a library function with an unvalidated URL raises `ValueError` from `validate_http_url()` before the `try` block. | None for CLI execution (`audit_single_target` passes validated `fetch.final_url`); library callers should validate URLs or handle `ValueError`. | Documented for library callers; no code change required. | Accepted / Documented for v1.3.0 |

### v1.3.0 Checks Performed

- **Static code inspection:** Reviewed all files in `src/http_header_auditor/` (`__init__.py`, `__main__.py`, `models.py`, `client.py`, `analyzers.py`, `diff.py`, `reporter.py`, `cli.py`) and `pyproject.toml`. Verified `dependencies = []` and 100% Python standard-library imports.
- **HTML & SARIF output review:** Inspected every interpolated field and attribute context in `format_html()`, CSP `<meta>` directives, inline `<style>` / zero `<script>` guarantee, and `format_sarif()` schema/mapping/error-target handling.
- **`OPTIONS` probe review:** Inspected `fetch_http_options()`, `analyze_http_options()`, and `audit_single_target()` for `--no-private-ips` IP pinning, `timeout`, `MAX_BODY_BYTES`, `405`/`501`/missing `Allow` handling, and method safety.
- **Offline test suite execution (read-only):** Ran `python -m unittest discover -s tests -v` with `PYTHONPATH=src`: **39 tests ran in 8.832s, all 39 passed (`OK`)**.

### Limitations

- No live external network targets were scanned (offline local-only scope).
- No third-party static analysis or dependency scanners (e.g., `bandit`, `pip-audit`) were installed or executed.
- No automated SARIF JSON Schema validator (e.g., `jsonschema`) or browser-based HTML/CSP rendering test was executed beyond the 39 `unittest` cases.

This report is not a guarantee that the application is vulnerability-free.
