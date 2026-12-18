# Risk Register

| ID | Risk | Likelihood | Impact | Mitigation | Owner/role | Status |
|---|---|---|---|---|---|---|
| RISK-01 | Malicious or misconfigured target redirects to a non-HTTP(S) scheme (e.g., `file://`) or loops infinitely | Medium | High | Re-validate `http`/`https` scheme and non-empty `netloc` on every redirect hop before connecting; enforce `--max-redirects` (default 5) | Implementation / Security | Mitigated by design |
| RISK-02 | Large or slow response body stalls the CLI during passive path checks | Medium | Medium | Enforce strict socket `--timeout` (default 5.0s) and cap response body reads at 64 KiB (`65536` bytes) | Implementation | Mitigated by design |
| RISK-03 | Accidental exposure of secrets if `.env` is reachable on a target | Low | High | Never include raw `.env` body content in `Finding.evidence` or reports; report status/exposure only | Implementation / Security | Mitigated by design |
| RISK-04 | Multiple `Set-Cookie` headers collapsed or misparsed in Python HTTP libraries | Medium | Medium | Use `http.client.HTTPResponse.headers.get_all("Set-Cookie")` so every cookie header is inspected individually | Implementation / QA | Mitigated by design |
| RISK-05 | Untrusted header values containing newlines or pipes (`|`) break Markdown report tables | Medium | Low | Sanitize control characters/newlines and escape `|` in Markdown table cells in `reporter.py` | Implementation / Security | Mitigated by design |
| RISK-06 | `py.exe` or WindowsApps `python.exe` alias invoked instead of Python 3.14.10 | Medium | Low | Always invoke `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe` in commands and document in `README.md` / `ENVIRONMENT.md` | Coordinator | Active / Monitored |
