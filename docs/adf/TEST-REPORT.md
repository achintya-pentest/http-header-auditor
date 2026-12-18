# Test Report

- Project/build version: `http-header-auditor` v1.0.0
- Date: 2026-12-18
- Environment: Windows, Python `3.14.10` (`C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe`)
- Tester/pass: Independent QA Engineer (`adf-qa-debugging` skill)
- Execution mode: `execution_mode: subagent (b353a918-22bb-43df-80d3-a4ccbda10a4b)`

## Summary

- Passed: 16 (plus 1 CLI `--help` smoke check)
- Failed: 0
- Skipped: 0
- Blocked: 0

## Commands and results

| Check | Command/method | Result | Evidence/notes |
|---|---|---|---|
| Offline `unittest` suite | `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest discover -s tests -t . -v` | Passed (exit code `0`) | `Ran 16 tests in 3.737s` — `OK` |
| CLI `--help` check | `$env:PYTHONPATH = "src"; C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m http_header_auditor --help` | Passed (exit code `0`) | Displayed usage and all flags (`--url`, `--file`, `--format`, `--timeout`, `--max-redirects`, `--output`) |

### Verbatim `unittest` output

```text
test_cookie_flags_inspected_across_multiple_headers (tests.test_analyzers.AnalyzerTests.test_cookie_flags_inspected_across_multiple_headers) ... ok
test_http_to_https_redirect_and_tls_error_observations (tests.test_analyzers.AnalyzerTests.test_http_to_https_redirect_and_tls_error_observations) ... ok
test_missing_headers_and_wildcard_cors_flagged (tests.test_analyzers.AnalyzerTests.test_missing_headers_and_wildcard_cors_flagged) ... ok
test_passive_paths_redact_env_and_git_secrets (tests.test_analyzers.AnalyzerTests.test_passive_paths_redact_env_and_git_secrets) ... ok
test_secure_headers_produce_info_findings_only (tests.test_analyzers.AnalyzerTests.test_secure_headers_produce_info_findings_only) ... ok
test_batch_file_markdown_output_ignores_comments_and_handles_unreachable (tests.test_cli.CliTests.test_batch_file_markdown_output_ignores_comments_and_handles_unreachable) ... ok
test_invalid_single_url_and_missing_file_return_exit_code_2 (tests.test_cli.CliTests.test_invalid_single_url_and_missing_file_return_exit_code_2) ... ok
test_single_url_json_output_and_redaction (tests.test_cli.CliTests.test_single_url_json_output_and_redaction) ... ok
test_passive_path_body_cap_truncates_large_payload (tests.test_client.ClientTests.test_passive_path_body_cap_truncates_large_payload) ... ok
test_redirect_loop_stops_at_max_redirects (tests.test_client.ClientTests.test_redirect_loop_stops_at_max_redirects) ... ok
test_redirect_to_file_scheme_is_blocked (tests.test_client.ClientTests.test_redirect_to_file_scheme_is_blocked) ... ok
test_redirect_to_valid_path_is_followed (tests.test_client.ClientTests.test_redirect_to_valid_path_is_followed) ... ok
test_timeout_handled_cleanly (tests.test_client.ClientTests.test_timeout_handled_cleanly) ... ----------------------------------------
Exception occurred during processing of request from ('127.0.0.1', 63242)
Traceback (most recent call last):
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\socketserver.py", line 697, in process_request_thread
    self.finish_request(request, client_address)
    ~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\socketserver.py", line 362, in finish_request
    self.RequestHandlerClass(request, client_address, self)
    ~~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\socketserver.py", line 766, in __init__
    self.handle()
    ~~~~~~~~~~~^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\http\server.py", line 500, in handle
    self.handle_one_request()
    ~~~~~~~~~~~~~~~~~~~~~~~^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\http\server.py", line 488, in handle_one_request
    method()
    ~~~~~~^^
  File "C:\Users\hpo\Downloads\ADF_v0.2_Starter_Pack\http-header-auditor\tests\server_fixture.py", line 42, in do_GET
    self._route()
    ~~~~~~~~~~~^^
  File "C:\Users\hpo\Downloads\ADF_v0.2_Starter_Pack\http-header-auditor\tests\server_fixture.py", line 81, in _route
    self._send(200, b"slow")
    ~~~~~~~~~~^^^^^^^^^^^^^^
  File "C:\Users\hpo\Downloads\ADF_v0.2_Starter_Pack\http-header-auditor\tests\server_fixture.py", line 36, in _send
    self.wfile.write(body)
    ~~~~~~~~~~~~~~~~^^^^^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\socketserver.py", line 845, in write
    self._sock.sendall(b)
    ~~~~~~~~~~~~~~~~~~^^^
ConnectionAbortedError: [WinError 10053] An established connection was aborted by the software in your host machine
----------------------------------------
ok
test_tls_certificate_error_captured_without_crashing (tests.test_client.ClientTests.test_tls_certificate_error_captured_without_crashing) ... ok
test_validate_http_url_accepts_http_and_https (tests.test_client.ClientTests.test_validate_http_url_accepts_http_and_https) ... ok
test_validate_http_url_rejects_non_http_schemes (tests.test_client.ClientTests.test_validate_http_url_rejects_non_http_schemes) ... ok

----------------------------------------------------------------------
Ran 16 tests in 3.737s

OK
```

## Acceptance criteria coverage

| Criterion | Result | Evidence |
|---|---|---|
| `AC-01` (`REQ-01`) | Pass | `test_single_url_json_output_and_redaction` (`--url`), `test_batch_file_markdown_output_ignores_comments_and_handles_unreachable` (`--file` skipping `#` and blank lines), and CLI `--help` check. |
| `AC-02` (`REQ-02`, `REQ-03`) | Pass | `test_secure_headers_produce_info_findings_only`, `test_missing_headers_and_wildcard_cors_flagged` (all 7 headers), and `test_cookie_flags_inspected_across_multiple_headers` (`HttpOnly`, `Secure`, `SameSite`). |
| `AC-03` (`REQ-04`) | Pass | `test_redirect_to_valid_path_is_followed`, `test_http_to_https_redirect_and_tls_error_observations`, and `test_tls_certificate_error_captured_without_crashing` (no unhandled tracebacks). |
| `AC-04` (`REQ-05`) | Pass | `test_passive_paths_redact_env_and_git_secrets` and `test_single_url_json_output_and_redaction` confirm only the 4 allowlisted paths (`robots.txt`, `.well-known/security.txt`, `.env`, `.git/HEAD`) are probed via `GET` and `.env`/`.git/HEAD` secrets are redacted. |
| `AC-05` (`REQ-06`) | Pass | `test_single_url_json_output_and_redaction` (`--format json` parsed via `json.loads`) and `test_batch_file_markdown_output_ignores_comments_and_handles_unreachable` (`--format md` structured report with severities and remediation notes). |
| `AC-06` (`REQ-07`) | Pass | `test_validate_http_url_rejects_non_http_schemes`, `test_redirect_to_file_scheme_is_blocked`, `test_redirect_loop_stops_at_max_redirects`, `test_timeout_handled_cleanly`, `test_invalid_single_url_and_missing_file_return_exit_code_2`, and `test_batch_file_markdown_output_ignores_comments_and_handles_unreachable`. |
| `AC-07` (`REQ-08`) | Pass | Full `unittest` suite executed offline against local `ThreadingHTTPServer` (`tests/server_fixture.py`): 16 passed, 0 failed, 0 skipped. |

## Defects and reproduction steps

No defects found.

## Limitations / untested areas

- **Mocked TLS / HTTP->HTTPS integration:** `test_tls_certificate_error_captured_without_crashing` simulates `ssl.SSLCertVerificationError` via `unittest.mock.patch` on `http_header_auditor.client._open_connection`, and HTTP->HTTPS redirect detection is verified at the analyzer unit level (`test_http_to_https_redirect_and_tls_error_observations`) rather than against a live local TLS server.
- **Test fixture stderr noise on timeout:** During `test_timeout_handled_cleanly`, the local `ThreadingHTTPServer` thread logs a `ConnectionAbortedError: [WinError 10053]` traceback to stderr when the client closes the timed-out socket before the `/slow` handler finishes sleeping; the client handles the timeout cleanly and the test passes.
- **Minor CLI boundary flags:** `--timeout <= 0`, `--max-redirects < 0`, and empty/comment-only `--file` inputs are validated in `src/http_header_auditor/cli.py` (returning exit code `2`), though they do not have dedicated unit test cases in `tests/test_cli.py`.

---

## Post-Hardening Regression Verification (2026-12-18)

- **Execution mode:** `execution_mode: sequential` (coordinator regression pass after `SEC-01`, `SEC-03`, `SEC-04` hardening)
- **Command:** `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest discover -s tests -t . -v`
- **Result:** `Ran 18 tests in 3.670s` — `OK` (Passed: 18, Failed: 0, Skipped: 0, exit code `0`).
- **New tests added & verified:**
  - `test_validate_http_url_rejects_non_http_schemes` updated to reject embedded userinfo (`http://user:secret@127.0.0.1:8080/`).
  - `test_non_finite_timeout_and_userinfo_url_return_exit_code_2` (`SEC-03` & `SEC-04`).
  - `test_markdown_escapes_backticks_and_angle_brackets` (`SEC-01`).

---

## v1.1.0 QA Verification (2026-12-18)

- **Project/build version:** `http-header-auditor` v1.1.0
- **Date:** 2026-12-18
- **Environment:** Windows, Python `3.14.10` (`C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe`)
- **Tester/pass:** Independent QA Engineer (`adf-qa-debugging` skill)
- **Execution mode:** `execution_mode: subagent (b74328a6-185b-42cd-9806-ff79cd141d11)`

### Summary

- **Passed:** 25 (plus 1 CLI `--help` smoke check)
- **Failed:** 0
- **Skipped:** 0
- **Blocked:** 0

### Commands and results

| Check | Command/method | Result | Evidence/notes |
|---|---|---|---|
| Offline `unittest` suite | `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest discover -s tests -t . -v` | Passed (exit code `0`) | `Ran 25 tests in 5.382s` — `OK` |
| CLI `--help` check | `$env:PYTHONPATH = "src"; C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m http_header_auditor --help` | Passed (exit code `0`) | Displayed usage and all v1.0.0 + v1.1.0 flags (`--url`, `--file`, `--format`, `--timeout`, `--max-redirects`, `--output`, `--fail-on {high,medium,low}`, `--no-private-ips`) |

### Verbatim `unittest` output

```text
test_cookie_flags_inspected_across_multiple_headers (tests.test_analyzers.AnalyzerTests.test_cookie_flags_inspected_across_multiple_headers) ... ok
test_deeper_csp_hsts_and_credentialed_cors (tests.test_analyzers.AnalyzerTests.test_deeper_csp_hsts_and_credentialed_cors) ... ok
test_http_to_https_redirect_and_tls_error_observations (tests.test_analyzers.AnalyzerTests.test_http_to_https_redirect_and_tls_error_observations) ... ok
test_info_disclosure_headers_and_bare_server_ignored (tests.test_analyzers.AnalyzerTests.test_info_disclosure_headers_and_bare_server_ignored) ... ok
test_missing_headers_and_wildcard_cors_flagged (tests.test_analyzers.AnalyzerTests.test_missing_headers_and_wildcard_cors_flagged) ... ok
test_passive_paths_redact_env_and_git_secrets (tests.test_analyzers.AnalyzerTests.test_passive_paths_redact_env_and_git_secrets) ... ok
test_secure_headers_produce_info_findings_only (tests.test_analyzers.AnalyzerTests.test_secure_headers_produce_info_findings_only) ... ok
test_tls_metadata_and_expiring_cert_warnings (tests.test_analyzers.AnalyzerTests.test_tls_metadata_and_expiring_cert_warnings) ... ok
test_batch_file_markdown_output_ignores_comments_and_handles_unreachable (tests.test_cli.CliTests.test_batch_file_markdown_output_ignores_comments_and_handles_unreachable) ... ok
test_fail_on_threshold_exit_codes (tests.test_cli.CliTests.test_fail_on_threshold_exit_codes) ... ok
test_invalid_single_url_and_missing_file_return_exit_code_2 (tests.test_cli.CliTests.test_invalid_single_url_and_missing_file_return_exit_code_2) ... ok
test_markdown_escapes_backticks_and_angle_brackets (tests.test_cli.CliTests.test_markdown_escapes_backticks_and_angle_brackets) ... ok
test_no_private_ips_cli_blocks_local_server (tests.test_cli.CliTests.test_no_private_ips_cli_blocks_local_server) ... ok
test_non_finite_timeout_and_userinfo_url_return_exit_code_2 (tests.test_cli.CliTests.test_non_finite_timeout_and_userinfo_url_return_exit_code_2) ... ok
test_single_url_json_output_and_redaction (tests.test_cli.CliTests.test_single_url_json_output_and_redaction) ... ok
test_no_private_ips_blocks_loopback_mapped_ipv6_and_redirect_hops (tests.test_client.ClientTests.test_no_private_ips_blocks_loopback_mapped_ipv6_and_redirect_hops) ... ok
test_passive_path_body_cap_truncates_large_payload (tests.test_client.ClientTests.test_passive_path_body_cap_truncates_large_payload) ... ok
test_redirect_loop_stops_at_max_redirects (tests.test_client.ClientTests.test_redirect_loop_stops_at_max_redirects) ... ok
test_redirect_to_file_scheme_is_blocked (tests.test_client.ClientTests.test_redirect_to_file_scheme_is_blocked) ... ok
test_redirect_to_valid_path_is_followed (tests.test_client.ClientTests.test_redirect_to_valid_path_is_followed) ... ok
test_rich_tls_details_extracted_from_ssl_socket (tests.test_client.ClientTests.test_rich_tls_details_extracted_from_ssl_socket) ... ok
test_timeout_handled_cleanly (tests.test_client.ClientTests.test_timeout_handled_cleanly) ... ok
test_tls_certificate_error_captured_without_crashing (tests.test_client.ClientTests.test_tls_certificate_error_captured_without_crashing) ... ok
test_validate_http_url_accepts_http_and_https (tests.test_client.ClientTests.test_validate_http_url_accepts_http_and_https) ... ok
test_validate_http_url_rejects_non_http_schemes (tests.test_client.ClientTests.test_validate_http_url_rejects_non_http_schemes) ... ok

----------------------------------------------------------------------
Ran 25 tests in 5.382s

OK
```

### v1.1.0 Acceptance criteria coverage (`AC-08`..`AC-12`)

| Criterion | Result | Evidence |
|---|---|---|
| `AC-08` (`REQ-11`) | Pass | `test_deeper_csp_hsts_and_credentialed_cors` verifies weak CSP (`unsafe-inline`, `*`, missing `default-src`/`object-src` -> `Medium`), short HSTS (`max-age=86400` -> `Low`), and `ACAO: *` + `ACAC: true` (`High`). |
| `AC-09` (`REQ-12`) | Pass | `test_rich_tls_details_extracted_from_ssl_socket` verifies `protocol`, `cipher`, `issuer`, `sans`, and `days_remaining` extraction from `ssl.SSLSocket`; `test_tls_metadata_and_expiring_cert_warnings` verifies `TLS-INFO` (`Info`) and `TLS-CERT-EXPIRY` (`Medium` when `days_remaining <= 30`). |
| `AC-10` (`REQ-13`) | Pass | `test_info_disclosure_headers_and_bare_server_ignored` verifies `Server` with version (`Low`), `X-Powered-By` (`Low`), `X-AspNet-Version` (`Low`), `Via` (`Info`), and confirms bare `Server: cloudflare` is ignored. |
| `AC-11` (`REQ-14`) | Pass | `test_fail_on_threshold_exit_codes` verifies `--fail-on high` exits `1` when High findings are present and omitted `--fail-on` exits `0`; CLI `--help` confirms `--fail-on {high,medium,low}` option. |
| `AC-12` (`REQ-15`) | Pass | `test_no_private_ips_cli_blocks_local_server` and `test_no_private_ips_blocks_loopback_mapped_ipv6_and_redirect_hops` verify `--no-private-ips` blocks `127.0.0.1` (`LocalTestServer`), IPv4-mapped IPv6 `::ffff:127.0.0.1`, link-local `169.254.169.254`, unspecified `0.0.0.0`, and multicast `224.0.0.1`, while default allows local server auditing. |

### Defects and limitations observed

- **Defects found:** None.
- **Limitations / untested areas:**
  - `test_rich_tls_details_extracted_from_ssl_socket` uses a mocked `ssl.SSLSocket` / `_open_connection` rather than a live local TLS server.
  - `test_fail_on_threshold_exit_codes` exercises `--fail-on high` (exit `1`) and omitted `--fail-on` (exit `0`); `--fail-on medium` and `--fail-on low` threshold branches and the exit-`0` path when `--fail-on` is set above all finding severities are verified by code inspection in `cli.py` rather than dedicated test assertions.
  - `test_no_private_ips_blocks_loopback_mapped_ipv6_and_redirect_hops` verifies direct `127.0.0.1` blocking and `_ensure_public_host` IP checks; redirect-hop blocking is verified by inspection of `fetch_target` in `client.py` (which calls `_ensure_public_host` on every hop) rather than a multi-hop mock DNS redirect test.

---

## v1.1.0 Post-Hardening Regression Verification (2026-12-18)

- **Execution mode:** `execution_mode: sequential` (coordinator regression pass after `SEC-05`, `SEC-06`, `SEC-07` hardening)
- **Command:** `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest discover -s tests -t . -v`
- **Result:** `Ran 27 tests in 5.392s` — `OK` (Passed: 27, Failed: 0, Skipped: 0, exit code `0`).
- **New tests added & verified:**
  - `test_no_private_ips_pins_validated_ip_and_preserves_host_header` (`SEC-05`)
  - `test_duplicate_csp_directives_use_first_directive_wins` (`SEC-06`)
  - `test_markdown_escapes_backticks_and_angle_brackets` extended with SANs backtick/HTML escaping (`SEC-07`)

---

## v1.2.0 QA Verification (2026-12-18)

- **Project/build version:** `http-header-auditor` v1.2.0
- **Date:** 2026-12-18
- **Environment:** Windows, Python `3.14.10` (`C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe`)
- **Tester/pass:** Independent QA Engineer (`adf-qa-debugging` skill)
- **Execution mode:** `execution_mode: subagent (fa5eb898-1f89-4ba2-8ecd-141c72fd7e4e)`

### Summary

- **Passed:** 32 (plus 1 CLI `--help` smoke check)
- **Failed:** 0
- **Skipped:** 0
- **Blocked:** 0

### Commands and results

| Check | Command/method | Result | Evidence/notes |
|---|---|---|---|
| Offline `unittest` suite | `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest discover -s tests -t . -v` | Passed (exit code `0`) | `Ran 32 tests in 7.221s` — `OK` |
| CLI `--help` check | `$env:PYTHONPATH = "src"; C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m http_header_auditor --help` | Passed (exit code `0`) | Displayed usage and all v1.0.0 + v1.1.0 + v1.2.0 flags (`--workers`, `--delay`, `--diff` included) |

### Verbatim `unittest` output

```text
test_cookie_flags_inspected_across_multiple_headers (tests.test_analyzers.AnalyzerTests.test_cookie_flags_inspected_across_multiple_headers) ... ok
test_deeper_csp_hsts_and_credentialed_cors (tests.test_analyzers.AnalyzerTests.test_deeper_csp_hsts_and_credentialed_cors) ... ok
test_duplicate_csp_directives_use_first_directive_wins (tests.test_analyzers.AnalyzerTests.test_duplicate_csp_directives_use_first_directive_wins) ... ok
test_http_to_https_redirect_and_tls_error_observations (tests.test_analyzers.AnalyzerTests.test_http_to_https_redirect_and_tls_error_observations) ... ok
test_info_disclosure_headers_and_bare_server_ignored (tests.test_analyzers.AnalyzerTests.test_info_disclosure_headers_and_bare_server_ignored) ... ok
test_missing_headers_and_wildcard_cors_flagged (tests.test_analyzers.AnalyzerTests.test_missing_headers_and_wildcard_cors_flagged) ... ok
test_passive_paths_redact_env_and_git_secrets (tests.test_analyzers.AnalyzerTests.test_passive_paths_redact_env_and_git_secrets) ... ok
test_secure_headers_produce_info_findings_only (tests.test_analyzers.AnalyzerTests.test_secure_headers_produce_info_findings_only) ... ok
test_tls_metadata_and_expiring_cert_warnings (tests.test_analyzers.AnalyzerTests.test_tls_metadata_and_expiring_cert_warnings) ... ok
test_batch_file_markdown_output_ignores_comments_and_handles_unreachable (tests.test_cli.CliTests.test_batch_file_markdown_output_ignores_comments_and_handles_unreachable) ... ok
test_diff_end_to_end_md_and_json_with_fail_on (tests.test_cli.CliTests.test_diff_end_to_end_md_and_json_with_fail_on) ... ok
test_fail_on_threshold_exit_codes (tests.test_cli.CliTests.test_fail_on_threshold_exit_codes) ... ok
test_invalid_single_url_and_missing_file_return_exit_code_2 (tests.test_cli.CliTests.test_invalid_single_url_and_missing_file_return_exit_code_2) ... ok
test_invalid_workers_delay_and_diff_return_exit_code_2 (tests.test_cli.CliTests.test_invalid_workers_delay_and_diff_return_exit_code_2) ... ok
test_markdown_escapes_backticks_and_angle_brackets (tests.test_cli.CliTests.test_markdown_escapes_backticks_and_angle_brackets) ... ok
test_no_private_ips_cli_blocks_local_server (tests.test_cli.CliTests.test_no_private_ips_cli_blocks_local_server) ... ok
test_non_finite_timeout_and_userinfo_url_return_exit_code_2 (tests.test_cli.CliTests.test_non_finite_timeout_and_userinfo_url_return_exit_code_2) ... ok
test_single_url_json_output_and_redaction (tests.test_cli.CliTests.test_single_url_json_output_and_redaction) ... ok
test_workers_preserve_deterministic_order_and_delay_rate_limits (tests.test_cli.CliTests.test_workers_preserve_deterministic_order_and_delay_rate_limits) ... ok
test_no_private_ips_blocks_loopback_mapped_ipv6_and_redirect_hops (tests.test_client.ClientTests.test_no_private_ips_blocks_loopback_mapped_ipv6_and_redirect_hops) ... ok
test_no_private_ips_pins_validated_ip_and_preserves_host_header (tests.test_client.ClientTests.test_no_private_ips_pins_validated_ip_and_preserves_host_header) ... ok
test_passive_path_body_cap_truncates_large_payload (tests.test_client.ClientTests.test_passive_path_body_cap_truncates_large_payload) ... ok
test_redirect_loop_stops_at_max_redirects (tests.test_client.ClientTests.test_redirect_loop_stops_at_max_redirects) ... ok
test_redirect_to_file_scheme_is_blocked (tests.test_client.ClientTests.test_redirect_to_file_scheme_is_blocked) ... ok
test_redirect_to_valid_path_is_followed (tests.test_client.ClientTests.test_redirect_to_valid_path_is_followed) ... ok
test_rich_tls_details_extracted_from_ssl_socket (tests.test_client.ClientTests.test_rich_tls_details_extracted_from_ssl_socket) ... ok
test_timeout_handled_cleanly (tests.test_client.ClientTests.test_timeout_handled_cleanly) ... ----------------------------------------
Exception occurred during processing of request from ('127.0.0.1', 55526)
ok
test_tls_certificate_error_captured_without_crashing (tests.test_client.ClientTests.test_tls_certificate_error_captured_without_crashing) ... ok
test_validate_http_url_accepts_http_and_https (tests.test_client.ClientTests.test_validate_http_url_accepts_http_and_https) ... ok
test_validate_http_url_rejects_non_http_schemes (tests.test_client.ClientTests.test_validate_http_url_rejects_non_http_schemes) ... ok
test_compute_diff_preserves_duplicate_identical_findings_via_multiset (tests.test_diff.DiffTests.test_compute_diff_preserves_duplicate_identical_findings_via_multiset) ... ok
test_load_baseline_rejects_missing_and_malformed_json (tests.test_diff.DiffTests.test_load_baseline_rejects_missing_and_malformed_json) ... Traceback (most recent call last):
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\socketserver.py", line 697, in process_request_thread
    self.finish_request(request, client_address)
    ~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\socketserver.py", line 362, in finish_request
    self.RequestHandlerClass(request, client_address, self)
    ~~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\socketserver.py", line 766, in __init__
    self.handle()
    ~~~~~~~~~~~^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\http\server.py", line 500, in handle
    self.handle_one_request()
    ~~~~~~~~~~~~~~~~~~~~~~~^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\http\server.py", line 488, in handle_one_request
    method()
    ~~~~~~^^
  File "C:\Users\hpo\Downloads\ADF_v0.2_Starter_Pack\http-header-auditor\tests\server_fixture.py", line 42, in do_GET
    self._route()
    ~~~~~~~~~~~^^
  File "C:\Users\hpo\Downloads\ADF_v0.2_Starter_Pack\http-header-auditor\tests\server_fixture.py", line 94, in _route
    self._send(200, b"slow")
    ~~~~~~~~~~^^^^^^^^^^^^^^
  File "C:\Users\hpo\Downloads\ADF_v0.2_Starter_Pack\http-header-auditor\tests\server_fixture.py", line 36, in _send
    self.wfile.write(body)
    ~~~~~~~~~~~~~~~~^^^^^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\socketserver.py", line 845, in write
    self._sock.sendall(b)
    ~~~~~~~~~~~~~~~~~~^^^
ConnectionAbortedError: [WinError 10053] An established connection was aborted by the software in your host machine
----------------------------------------
ok

----------------------------------------------------------------------
Ran 32 tests in 7.221s

OK
```

### v1.2.0 Acceptance criteria coverage (`AC-13`..`AC-15`)

| Criterion | Result | Evidence |
|---|---|---|
| `AC-13` (`REQ-16`) | Pass | `test_workers_preserve_deterministic_order_and_delay_rate_limits` verifies `--workers 3` audits 4 batch URLs concurrently (including `/slow`) while preserving exact input URL order; `test_invalid_workers_delay_and_diff_return_exit_code_2` verifies `--workers 0` returns exit `2` (`cli.py` enforces `args.workers < 1`). |
| `AC-14` (`REQ-17`) | Pass | `test_workers_preserve_deterministic_order_and_delay_rate_limits` verifies `--workers 3 --delay 0.05` spaces target starts across 4 URLs (`elapsed >= 0.14s`); `test_invalid_workers_delay_and_diff_return_exit_code_2` verifies `--delay -0.5`, `nan`, and `inf` return exit `2`. |
| `AC-15` (`REQ-18`) | Pass | `test_diff_end_to_end_md_and_json_with_fail_on` verifies `--diff` in both `json` and `md` formats (plus `--fail-on high` exit `1`); `test_compute_diff_preserves_duplicate_identical_findings_via_multiset` verifies `new`, `resolved`, and `unchanged` multiset classification and removed targets; `test_load_baseline_rejects_missing_and_malformed_json` and `test_invalid_workers_delay_and_diff_return_exit_code_2` verify missing/malformed baseline JSON returns `ValueError` / exit `2`. |

### Defects and limitations observed

- **Defects found:** None.
- **Limitations / untested areas:**
  - `--workers -1` is validated by the same `if args.workers < 1:` branch tested with `--workers 0` rather than a separate `-1` test case.
  - During `test_timeout_handled_cleanly`, the local `ThreadingHTTPServer` thread logs a `ConnectionAbortedError: [WinError 10053]` traceback to stderr when the client closes the timed-out socket before `/slow` finishes sleeping; the client handles the timeout cleanly and all 32 tests pass.

---

## v1.2.0 Post-Hardening Regression Verification (2026-12-18)

- **Execution mode:** `execution_mode: sequential` (coordinator regression pass after `SEC-09`, `SEC-10`, `SEC-11` hardening)
- **Command:** `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest discover -s tests -t . -v`
- **Result:** `Ran 34 tests in 7.194s` — `OK` (Passed: 34, Failed: 0, Skipped: 0, exit code `0`).
- **New tests added & verified:**
  - `test_invalid_workers_delay_and_diff_return_exit_code_2` extended with `--workers 65` (`SEC-09`)
  - `test_diff_markdown_escapes_pipe_in_check_id` (`SEC-10`)
  - `test_baseline_rejects_oversized_and_deeply_nested_json` (`SEC-11`)

---

## v1.3.0 QA Verification (2026-12-18)

- **Project/build version:** `http-header-auditor` v1.3.0
- **Date:** 2026-12-18
- **Environment:** Windows, Python `3.14.10` (`C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe`)
- **Tester/pass:** Independent QA Engineer (`adf-qa-debugging` skill)
- **Execution mode:** `execution_mode: subagent (4bc3d542-20e0-420e-849e-93782a6fa21e)`

### Summary

- **Passed:** 39 (plus 1 CLI `--help` smoke check)
- **Failed:** 0
- **Skipped:** 0
- **Blocked:** 0

### Commands and results

| Check | Command/method | Result | Evidence/notes |
|---|---|---|---|
| Offline `unittest` suite | `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest discover -s tests -t . -v` | Passed (exit code `0`) | `Ran 39 tests in 8.850s` — `OK` |
| CLI `--help` check | `$env:PYTHONPATH = "src"; C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m http_header_auditor --help` | Passed (exit code `0`) | Displayed usage and all flags including `--format {md,json,html,sarif}` |

### Verbatim `unittest` output

```text
test_cookie_flags_inspected_across_multiple_headers (tests.test_analyzers.AnalyzerTests.test_cookie_flags_inspected_across_multiple_headers) ... ok
test_deeper_csp_hsts_and_credentialed_cors (tests.test_analyzers.AnalyzerTests.test_deeper_csp_hsts_and_credentialed_cors) ... ok
test_duplicate_csp_directives_use_first_directive_wins (tests.test_analyzers.AnalyzerTests.test_duplicate_csp_directives_use_first_directive_wins) ... ok
test_http_options_flags_trace_and_risky_methods_and_handles_405 (tests.test_analyzers.AnalyzerTests.test_http_options_flags_trace_and_risky_methods_and_handles_405) ... ok
test_http_to_https_redirect_and_tls_error_observations (tests.test_analyzers.AnalyzerTests.test_http_to_https_redirect_and_tls_error_observations) ... ok
test_info_disclosure_headers_and_bare_server_ignored (tests.test_analyzers.AnalyzerTests.test_info_disclosure_headers_and_bare_server_ignored) ... ok
test_missing_headers_and_wildcard_cors_flagged (tests.test_analyzers.AnalyzerTests.test_missing_headers_and_wildcard_cors_flagged) ... ok
test_passive_paths_redact_env_and_git_secrets (tests.test_analyzers.AnalyzerTests.test_passive_paths_redact_env_and_git_secrets) ... ok
test_secure_headers_produce_info_findings_only (tests.test_analyzers.AnalyzerTests.test_secure_headers_produce_info_findings_only) ... ok
test_tls_metadata_and_expiring_cert_warnings (tests.test_analyzers.AnalyzerTests.test_tls_metadata_and_expiring_cert_warnings) ... ok
test_batch_file_markdown_output_ignores_comments_and_handles_unreachable (tests.test_cli.CliTests.test_batch_file_markdown_output_ignores_comments_and_handles_unreachable) ... ok
test_diff_end_to_end_md_and_json_with_fail_on (tests.test_cli.CliTests.test_diff_end_to_end_md_and_json_with_fail_on) ... ok
test_fail_on_threshold_exit_codes (tests.test_cli.CliTests.test_fail_on_threshold_exit_codes) ... ok
test_html_format_self_contained_csp_and_xss_escaping (tests.test_cli.CliTests.test_html_format_self_contained_csp_and_xss_escaping) ... ok
test_invalid_single_url_and_missing_file_return_exit_code_2 (tests.test_cli.CliTests.test_invalid_single_url_and_missing_file_return_exit_code_2) ... ok
test_invalid_workers_delay_and_diff_return_exit_code_2 (tests.test_cli.CliTests.test_invalid_workers_delay_and_diff_return_exit_code_2) ... ok
test_markdown_escapes_backticks_and_angle_brackets (tests.test_cli.CliTests.test_markdown_escapes_backticks_and_angle_brackets) ... ok
test_no_private_ips_cli_blocks_local_server (tests.test_cli.CliTests.test_no_private_ips_cli_blocks_local_server) ... ok
test_non_finite_timeout_and_userinfo_url_return_exit_code_2 (tests.test_cli.CliTests.test_non_finite_timeout_and_userinfo_url_return_exit_code_2) ... ok
test_options_probe_handles_405_cleanly_in_cli (tests.test_cli.CliTests.test_options_probe_handles_405_cleanly_in_cli) ... ok
test_sarif_format_schema_severity_mapping_and_empty_findings (tests.test_cli.CliTests.test_sarif_format_schema_severity_mapping_and_empty_findings) ... ok
test_single_url_json_output_and_redaction (tests.test_cli.CliTests.test_single_url_json_output_and_redaction) ... ok
test_workers_preserve_deterministic_order_and_delay_rate_limits (tests.test_cli.CliTests.test_workers_preserve_deterministic_order_and_delay_rate_limits) ... ok
test_fetch_http_options_respects_no_private_ips_and_handles_405 (tests.test_client.ClientTests.test_fetch_http_options_respects_no_private_ips_and_handles_405) ... ok
test_no_private_ips_blocks_loopback_mapped_ipv6_and_redirect_hops (tests.test_client.ClientTests.test_no_private_ips_blocks_loopback_mapped_ipv6_and_redirect_hops) ... ok
test_no_private_ips_pins_validated_ip_and_preserves_host_header (tests.test_client.ClientTests.test_no_private_ips_pins_validated_ip_and_preserves_host_header) ... ok
test_passive_path_body_cap_truncates_large_payload (tests.test_client.ClientTests.test_passive_path_body_cap_truncates_large_payload) ... ok
test_redirect_loop_stops_at_max_redirects (tests.test_client.ClientTests.test_redirect_loop_stops_at_max_redirects) ... ok
test_redirect_to_file_scheme_is_blocked (tests.test_client.ClientTests.test_redirect_to_file_scheme_is_blocked) ... ok
test_redirect_to_valid_path_is_followed (tests.test_client.ClientTests.test_redirect_to_valid_path_is_followed) ... ok
test_rich_tls_details_extracted_from_ssl_socket (tests.test_client.ClientTests.test_rich_tls_details_extracted_from_ssl_socket) ... ok
test_timeout_handled_cleanly (tests.test_client.ClientTests.test_timeout_handled_cleanly) ... ----------------------------------------
Exception occurred during processing of request from ('127.0.0.1', 62492)
ok
test_tls_certificate_error_captured_without_crashing (tests.test_client.ClientTests.test_tls_certificate_error_captured_without_crashing) ... ok
test_validate_http_url_accepts_http_and_https (tests.test_client.ClientTests.test_validate_http_url_accepts_http_and_https) ... ok
test_validate_http_url_rejects_non_http_schemes (tests.test_client.ClientTests.test_validate_http_url_rejects_non_http_schemes) ... ok
test_baseline_rejects_oversized_and_deeply_nested_json (tests.test_diff.DiffTests.test_baseline_rejects_oversized_and_deeply_nested_json) ... Traceback (most recent call last):
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\socketserver.py", line 697, in process_request_thread
    self.finish_request(request, client_address)
    ~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\socketserver.py", line 362, in finish_request
    self.RequestHandlerClass(request, client_address, self)
    ~~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\socketserver.py", line 766, in __init__
    self.handle()
    ~~~~~~~~~~~^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\http\server.py", line 500, in handle
    self.handle_one_request()
    ~~~~~~~~~~~~~~~~~~~~~~~^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\http\server.py", line 488, in handle_one_request
    method()
    ~~~~~~^^
  File "C:\Users\hpo\Downloads\ADF_v0.2_Starter_Pack\http-header-auditor\tests\server_fixture.py", line 42, in do_GET
    self._route()
    ~~~~~~~~~~~^^
  File "C:\Users\hpo\Downloads\ADF_v0.2_Starter_Pack\http-header-auditor\tests\server_fixture.py", line 103, in _route
    self._send(200, b"slow")
    ~~~~~~~~~~^^^^^^^^^^^^^^
  File "C:\Users\hpo\Downloads\ADF_v0.2_Starter_Pack\http-header-auditor\tests\server_fixture.py", line 36, in _send
    self.wfile.write(body)
    ~~~~~~~~~~~~~~~~^^^^^^
  File "C:\Users\hpo\AppData\Local\Programs\Python\Python314\Lib\socketserver.py", line 845, in write
    self._sock.sendall(b)
    ~~~~~~~~~~~~~~~~~~^^^
ConnectionAbortedError: [WinError 10053] An established connection was aborted by the software in your host machine
----------------------------------------
ok
test_compute_diff_preserves_duplicate_identical_findings_via_multiset (tests.test_diff.DiffTests.test_compute_diff_preserves_duplicate_identical_findings_via_multiset) ... ok
test_diff_markdown_escapes_pipe_in_check_id (tests.test_diff.DiffTests.test_diff_markdown_escapes_pipe_in_check_id) ... ok
test_load_baseline_rejects_missing_and_malformed_json (tests.test_diff.DiffTests.test_load_baseline_rejects_missing_and_malformed_json) ... ok

----------------------------------------------------------------------
Ran 39 tests in 8.850s

OK
```

### v1.3.0 Acceptance criteria coverage (`AC-16`..`AC-18`)

| Criterion | Result | Evidence |
|---|---|---|
| `AC-16` (`REQ-19`) | Pass | `test_html_format_self_contained_csp_and_xss_escaping` and `format_html` inspection confirm self-contained HTML5 output with inline `<style>`, strict CSP `<meta>` (`default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';`), zero `<script>`/external assets, and `html.escape(..., quote=True)` escaping across target URLs, TLS SANs, findings, and diff tables. |
| `AC-17` (`REQ-20`) | Pass | `test_sarif_format_schema_severity_mapping_and_empty_findings` verifies valid SARIF `2.1.0` JSON (`rules` deduplication, `results`, `High`->`error`, `Medium`->`warning`, `Low`/`Info`->`note`, and `locations` URI) both for empty error reports and live `/leaky` CLI runs. |
| `AC-18` (`REQ-21`) | Pass | `test_http_options_flags_trace_and_risky_methods_and_handles_405`, `test_fetch_http_options_respects_no_private_ips_and_handles_405`, and `test_options_probe_handles_405_cleanly_in_cli` verify read-only `OPTIONS` probing flags `TRACE` (`Medium`, `HDR-METHODS-TRACE`) and `PUT`/`DELETE` (`Low`, `HDR-METHODS-RISKY`), handles `405` cleanly (`HDR-METHODS`), enforces `--no-private-ips`, and never sends `PUT`/`DELETE`/`TRACE`. |

### Defects and limitations observed

- **Defects found:** None.
- **Limitations / untested areas:**
  - `test_html_format_self_contained_csp_and_xss_escaping` invokes `format_html(report)` directly rather than running `main(["--url", ..., "--format", "html"])` end-to-end; CLI `--format html` wiring is verified via `cli.py` inspection (`_FORMATTERS["html"] = format_html`) and `--help` output (`--format {md,json,html,sarif}`).
  - During `test_timeout_handled_cleanly`, the local `ThreadingHTTPServer` thread logs a `ConnectionAbortedError: [WinError 10053]` traceback to stderr when the client closes the timed-out socket before `/slow` finishes sleeping; the client handles the timeout cleanly and all 39 tests pass.
