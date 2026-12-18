# Release Readiness Report

- Product/build version: `http-header-auditor` v1.0.0
- Date: 2026-12-18
- Recommendation: `ready`

## Delivered scope

- Local-first Python `3.14.10` standard-library-only CLI (`src/http_header_auditor/`) with zero third-party runtime dependencies (`pyproject.toml` `dependencies = []`).
- Single `--url` and batch `--file` input modes (skipping blank lines and `#` comments).
- Inspection of 7 security headers (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Access-Control-Allow-Origin`) and `Set-Cookie` flags (`HttpOnly`, `Secure`, `SameSite`).
- Manual `http.client` redirect loop (`DEC-03`) with per-hop `http`/`https` scheme validation, HTTP -> HTTPS redirect observation, and clean `SSLError`/`CertificateError` capture.
- Read-only passive path allowlist (`robots.txt`, `.well-known/security.txt`, `.env`, `.git/HEAD`) with 64 KiB response-body cap (`DEC-04`) and body redaction for `.env`/`.git/HEAD`.
- Deterministic `--format md` (default) and `--format json` reports with severities (`High`, `Medium`, `Low`, `Info`) and concise remediation notes; exit code `0` on completed audits and `2` on invalid CLI args/inputs.
- Offline `unittest` suite (`tests/`) backed by local `ThreadingHTTPServer` (`127.0.0.1:0`) with zero external internet calls.

## Requirements-to-evidence matrix

| Requirement | Status | Evidence |
|---|---|---|
| `REQ-01` (`AC-01`: Single URL & file input) | Met | `cli.py` (`--url`, `--file`, `_load_targets_from_file`); verified by `test_single_url_json_output_and_redaction`, `test_batch_file_markdown_output_ignores_comments_and_handles_unreachable`, `test_invalid_single_url_and_missing_file_return_exit_code_2`. |
| `REQ-02`, `REQ-03` (`AC-02`: 7 headers + `Set-Cookie` flags) | Met | `analyzers.py` (`analyze_headers`, `analyze_cookies`); verified by `test_secure_headers_produce_info_findings_only`, `test_missing_headers_and_wildcard_cors_flagged`, `test_cookie_flags_inspected_across_multiple_headers`. |
| `REQ-04` (`AC-03`: TLS & redirect observations) | Met | `client.py` (`fetch_target`), `analyzers.py` (`analyze_tls_and_redirects`); verified by `test_redirect_to_valid_path_is_followed`, `test_http_to_https_redirect_and_tls_error_observations`, `test_tls_certificate_error_captured_without_crashing`. |
| `REQ-05` (`AC-04`: 4-path passive allowlist) | Met | `analyzers.py` (`PASSIVE_ALLOWLIST`, `analyze_passive_paths`), `client.py` (`fetch_passive_path`); verified by `test_passive_paths_redact_env_and_git_secrets`, `test_single_url_json_output_and_redaction`. |
| `REQ-06` (`AC-05`: Markdown & JSON output) | Met | `reporter.py` (`format_markdown`, `format_json`); verified by `test_single_url_json_output_and_redaction`, `test_batch_file_markdown_output_ignores_comments_and_handles_unreachable`, `test_markdown_escapes_backticks_and_angle_brackets`. |
| `REQ-07` (`AC-06`: Timeouts, max-redirects, safe targets) | Met | `client.py` (`validate_http_url`, `MAX_BODY_BYTES = 65536`), `cli.py` (`math.isfinite`); verified by `test_validate_http_url_rejects_non_http_schemes`, `test_redirect_to_file_scheme_is_blocked`, `test_redirect_loop_stops_at_max_redirects`, `test_timeout_handled_cleanly`, `test_passive_path_body_cap_truncates_large_payload`, `test_non_finite_timeout_and_userinfo_url_return_exit_code_2`. |
| `REQ-08` (`AC-07`: Offline `unittest` suite) | Met | `18/18` offline `unittest` cases pass via `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest discover -s tests -t . -v` (`Ran 18 tests in 3.670s — OK`). |

## Build and test results

- **Initial QA subagent pass (`execution_mode: subagent (b353a918-22bb-43df-80d3-a4ccbda10a4b)`):** `16/16` tests passed (`3.737s`), CLI `--help` exited `0`.
- **Post-hardening regression pass (`execution_mode: sequential`):** `18/18` tests passed (`3.670s`, `OK`) after fixing `SEC-01`, `SEC-03`, and `SEC-04`.
- **Skipped/flaky tests:** None (0 failed, 0 skipped).

## Security review summary

- **Independent Security subagent pass (`execution_mode: subagent (4c9dd2ca-1990-42a8-9f8e-86ceb37613b0)`):** 0 High, 0 Medium, 2 Low (`SEC-01`, `SEC-02`), 2 Info (`SEC-03`, `SEC-04`).
- **Post-hardening status (`execution_mode: sequential`):**
  - `SEC-01` (Markdown backtick/angle-bracket escaping): **Verified / Mitigated**.
  - `SEC-03` (Non-finite `--timeout` `nan`/`inf` guard): **Verified / Mitigated**.
  - `SEC-04` (Reject embedded URL userinfo `user:pass@host`): **Verified / Mitigated**.
  - `SEC-02` (Loopback/private IP targets & redirects): **Accepted** for v1.0 authorized local/lab CLI scope; documented in `SECURITY-REPORT.md` and `README.md`.

## Known issues and limitations

- Live HTTPS/TLS server testing was not run externally; TLS error handling is verified via `unittest.mock.patch` on `_open_connection`, and HTTP->HTTPS redirect detection is verified at the analyzer unit level.
- `SEC-02` (SSRF-by-redirect to private/loopback IPs) is accepted for authorized local/lab CLI usage; do not run against untrusted external targets without adding private-IP blocking.

## Configuration and deployment instructions

- No environment variables, `.env` files, secrets, or external services are required.
- Run locally with Python `3.14.10` (`C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe`) and `PYTHONPATH=src` (see `README.md`).

## Migration, backup and rollback considerations

- Stateless CLI with no database or persistent storage; rollback is a simple `git` revert or removing `src/http_header_auditor/`, `tests/`, and `pyproject.toml`.

## Manual steps / approvals required

- **User sign-off required** before creating the local v1.0 Git checkpoint commit (no auto-commit/push performed).

---

## v1.1.0 Release Readiness (2026-12-18)

- **Product/build version:** `http-header-auditor` v1.1.0
- **Recommendation:** `ready`

### v1.1.0 Delivered Scope

- Deeper CSP directive parsing (`unsafe-inline`, `unsafe-eval`, `*`, missing `default-src`/`object-src`, first-directive-wins per `SEC-06`), deeper HSTS checks (`max-age < 31536000`, `includeSubDomains`, `preload`), and credentialed wildcard CORS (`ACAO: *` + `ACAC: true` -> `High`).
- Rich TLS connection metadata (`protocol`, `cipher`, `not_after`, `days_remaining`, `issuer`, `sans`) and certificate expiry warnings (`<= 30` days `Medium`, expired `High`).
- Info-disclosure header checks (`Server` with version, `X-Powered-By`, `X-AspNet-Version`, `Via`).
- Opt-in `--fail-on {high,medium,low}` CI exit threshold (`1` when met/exceeded, `0` default, `2` invalid CLI args).
- Opt-in `--no-private-ips` SSRF guard blocking loopback, private, link-local, multicast, reserved, unspecified, and IPv4-mapped IPv6 addresses on initial targets, redirect hops, and passive probes, with validated-IP socket pinning (`SEC-05`).

### v1.1.0 Requirements-to-Evidence Matrix

| Requirement | Status | Evidence |
|---|---|---|
| `REQ-11` (`AC-08`: Deeper CSP, HSTS, CORS) | Met | `analyzers.py` (`_parse_csp`, `analyze_headers`); verified by `test_deeper_csp_hsts_and_credentialed_cors` and `test_duplicate_csp_directives_use_first_directive_wins`. |
| `REQ-12` (`AC-09`: Rich TLS observations & expiry) | Met | `client.py` (`_extract_tls_details`), `analyzers.py` (`TLS-INFO`, `TLS-CERT-EXPIRY`), `reporter.py`; verified by `test_rich_tls_details_extracted_from_ssl_socket` and `test_tls_metadata_and_expiring_cert_warnings`. |
| `REQ-13` (`AC-10`: Info-disclosure headers) | Met | `analyzers.py` (`analyze_info_disclosure`); verified by `test_info_disclosure_headers_and_bare_server_ignored`. |
| `REQ-14` (`AC-11`: `--fail-on` CI exit code) | Met | `cli.py` (`_exceeds_fail_threshold`); verified by `test_fail_on_threshold_exit_codes`. |
| `REQ-15` (`AC-12`: `--no-private-ips` SSRF guard) | Met | `client.py` (`_is_disallowed_ip`, `_ensure_public_host`, `_PinnedHTTPSConnection`); verified by `test_no_private_ips_blocks_loopback_mapped_ipv6_and_redirect_hops`, `test_no_private_ips_pins_validated_ip_and_preserves_host_header`, `test_no_private_ips_cli_blocks_local_server`. |

### v1.1.0 Build, Test & Security Summary

- **QA subagent pass (`execution_mode: subagent (b74328a6-185b-42cd-9806-ff79cd141d11)`):** `25/25` passed (`5.382s`).
- **Security subagent pass (`execution_mode: subagent (bd33d7b3-a075-40cb-801d-cc732e544bdf)`):** 0 High, 1 Medium (`SEC-05`), 2 Low (`SEC-06`, `SEC-07`), 1 Info (`SEC-08`).
- **Post-hardening regression (`execution_mode: sequential`):** `Ran 27 tests in 5.392s — OK` (`27/27` passed, 0 failed, 0 skipped). `SEC-05`, `SEC-06`, and `SEC-07` are **Verified / Mitigated**; `SEC-08` is **Accepted / Documented** in `SECURITY-REPORT.md` and `README.md`.

### Manual Steps / Approvals Required

- **User sign-off required** before creating the local v1.1.0 Git commit and tag (no auto-commit/push performed).

---

## v1.2.0 Release Readiness (2026-12-18)

- **Product/build version:** `http-header-auditor` v1.2.0
- **Recommendation:** `ready`

### v1.2.0 Delivered Scope

- **Batch concurrency (`--workers N`):** `concurrent.futures.ThreadPoolExecutor` (`1 <= N <= 64`, default `1`) using `executor.map()` for deterministic input target ordering.
- **Rate limiting (`--delay SECONDS`):** Thread-safe `_RateLimiter` (`threading.Lock` + `time.monotonic()`, sleeping outside the lock) spacing target starts (`>= 0`, finite, default `0.0`).
- **Baseline diffing (`--diff BASELINE_JSON`):** `diff.py` (`load_baseline_report` with 10 MiB size cap + `RecursionError` guard, `compute_diff` using `collections.Counter` multiset matching on `(check_id, title, severity)` per `target_url`), rendered in both `--format md` and `--format json`.

### v1.2.0 Requirements-to-Evidence Matrix

| Requirement | Status | Evidence |
|---|---|---|
| `REQ-16` (`AC-13`: Batch concurrency `--workers`) | Met | `cli.py` (`MAX_WORKERS = 64`, `ThreadPoolExecutor`, `executor.map`); verified by `test_workers_preserve_deterministic_order_and_delay_rate_limits` and `test_invalid_workers_delay_and_diff_return_exit_code_2`. |
| `REQ-17` (`AC-14`: Rate limiting `--delay`) | Met | `cli.py` (`_RateLimiter`, `math.isfinite`); verified by `test_workers_preserve_deterministic_order_and_delay_rate_limits` and `test_invalid_workers_delay_and_diff_return_exit_code_2`. |
| `REQ-18` (`AC-15`: Baseline diffing `--diff`) | Met | `diff.py` (`load_baseline_report`, `compute_diff`), `reporter.py`, `models.py`; verified by `test_diff_end_to_end_md_and_json_with_fail_on`, `test_compute_diff_preserves_duplicate_identical_findings_via_multiset`, `test_load_baseline_rejects_missing_and_malformed_json`, `test_baseline_rejects_oversized_and_deeply_nested_json`, `test_diff_markdown_escapes_pipe_in_check_id`. |

### v1.2.0 Build, Test & Security Summary

- **QA subagent pass (`execution_mode: subagent (fa5eb898-1f89-4ba2-8ecd-141c72fd7e4e)`):** `32/32` passed (`7.221s`).
- **Security subagent pass (`execution_mode: subagent (9c1b33b8-31b1-4331-904b-7204cf1e18d7)`):** 0 High, 0 Medium, 2 Low (`SEC-09`, `SEC-10`), 2 Info (`SEC-11`, `SEC-12`).
- **Post-hardening regression (`execution_mode: sequential`):** `Ran 34 tests in 7.194s — OK` (`34/34` passed, 0 failed, 0 skipped). `SEC-09`, `SEC-10`, and `SEC-11` are **Verified / Mitigated**; `SEC-12` is **Accepted / Documented** in `SECURITY-REPORT.md` and `README.md`.

### Manual Steps / Approvals Required

- **User sign-off required** before creating the local v1.2.0 Git commit and tag (no auto-commit/push performed).

---

## v1.3.0 Release Readiness (2026-12-18)

- **Product/build version:** `http-header-auditor` v1.3.0
- **Recommendation:** `ready`

### v1.3.0 Delivered Scope

- **Single-file HTML export (`--format html`):** Self-contained HTML5 report (`format_html` in `reporter.py`) with inline `<style>`, zero `<script>` or external assets, strict CSP `<meta>` (`default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';`), and `html.escape(..., quote=True)` on all dynamic fields including `--diff`.
- **SARIF v2.1.0 export (`--format sarif`):** Valid SARIF 2.1.0 JSON (`format_sarif` in `reporter.py`) mapping `High` → `error`, `Medium` → `warning`, `Low`/`Info` → `note`, with deduplicated `rules` and clean empty/error target handling; `--format md` (default) and `--format json` preserved.
- **Passive `OPTIONS` / `Allow` check:** Read-only `OPTIONS` probe (`fetch_http_options` in `client.py`, `analyze_http_options` in `analyzers.py`) reusing `validate_http_url`, `--no-private-ips` IP pinning, `timeout`, and `MAX_BODY_BYTES`, handling `405`/`501` cleanly and flagging `TRACE` (`Medium`) and `PUT`/`DELETE` (`Low`).

### v1.3.0 Requirements-to-Evidence Matrix

| Requirement | Status | Evidence |
|---|---|---|
| `REQ-19` (`AC-16`: `--format html`) | Met | `reporter.py` (`format_html`, `_escape_html`); verified by `test_html_format_self_contained_csp_and_xss_escaping`. |
| `REQ-20` (`AC-17`: `--format sarif`) | Met | `reporter.py` (`format_sarif`); verified by `test_sarif_format_schema_severity_mapping_and_empty_findings`. |
| `REQ-21` (`AC-18`: Passive `OPTIONS` / `Allow` check) | Met | `client.py` (`fetch_http_options`), `analyzers.py` (`analyze_http_options`), `cli.py`; verified by `test_http_options_flags_trace_and_risky_methods_and_handles_405`, `test_fetch_http_options_respects_no_private_ips_and_handles_405`, `test_options_probe_handles_405_cleanly_in_cli`. |

### v1.3.0 Build, Test & Security Summary

- **QA subagent pass (`execution_mode: subagent (4bc3d542-20e0-420e-849e-93782a6fa21e)`):** `Ran 39 tests in 8.850s — OK` (`39/39` passed, 0 failed, 0 skipped).
- **Security subagent pass (`execution_mode: subagent (6668069b-e7bf-4b0e-85da-6f7152b6cdb8)`):** **0 High, 0 Medium, 0 Low, 2 Info** (`SEC-13`, `SEC-14` documented in `SECURITY-REPORT.md` and `README.md`).

### Manual Steps / Approvals Required

- **User sign-off required** before creating the local v1.3.0 Git commit and tag (no auto-commit/push performed).
