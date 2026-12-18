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
