"""Tests for security header, Set-Cookie, TLS/redirect, and passive path analyzers."""

from __future__ import annotations

import unittest

from http_header_auditor.analyzers import (
    analyze_cookies,
    analyze_headers,
    analyze_passive_paths,
    analyze_tls_and_redirects,
)
from http_header_auditor.client import FetchResult, PassiveFetchResult
from http_header_auditor.models import RedirectHop


class AnalyzerTests(unittest.TestCase):
    def test_secure_headers_produce_info_findings_only(self) -> None:
        headers = {
            "content-security-policy": "default-src 'self'",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "geolocation=()",
            "access-control-allow-origin": "https://app.example.local",
        }
        findings = analyze_headers(headers, is_https=True)
        self.assertEqual(len(findings), 7)
        self.assertTrue(all(f.severity == "Info" for f in findings))

    def test_missing_headers_and_wildcard_cors_flagged(self) -> None:
        findings = analyze_headers({"access-control-allow-origin": "*"}, is_https=True)
        by_id = {f.check_id: f for f in findings}
        self.assertEqual(by_id["HDR-CSP"].severity, "Medium")
        self.assertEqual(by_id["HDR-HSTS"].severity, "Medium")
        self.assertEqual(by_id["HDR-XFO"].severity, "Medium")
        self.assertEqual(by_id["HDR-XCTO"].severity, "Low")
        self.assertEqual(by_id["HDR-REFERRER"].severity, "Low")
        self.assertEqual(by_id["HDR-PERMISSIONS"].severity, "Low")
        self.assertEqual(by_id["HDR-CORS"].severity, "Medium")

    def test_cookie_flags_inspected_across_multiple_headers(self) -> None:
        cookies = [
            "session=abc; HttpOnly; Secure; SameSite=Strict",
            "weak=123",
            "cross=xyz; HttpOnly; SameSite=None",
        ]
        findings = analyze_cookies(cookies, is_https=True)
        titles = [f.title for f in findings]
        self.assertFalse(any("'session'" in t for t in titles))
        self.assertTrue(any("'weak' missing HttpOnly" in t for t in titles))
        self.assertTrue(any("'weak' missing Secure" in t for t in titles))
        self.assertTrue(any("'weak' missing SameSite" in t for t in titles))
        self.assertTrue(any("'cross' uses SameSite=None without Secure" in t for t in titles))

    def test_http_to_https_redirect_and_tls_error_observations(self) -> None:
        redirect_fetch = FetchResult(
            target_url="http://localhost",
            final_url="https://localhost/",
            status_code=200,
            redirects=[RedirectHop(301, "http://localhost", "https://localhost/")],
            http_to_https_redirect=True,
            is_https=True,
        )
        findings = analyze_tls_and_redirects(redirect_fetch)
        self.assertEqual(findings[0].check_id, "REDIRECT-HTTPS")
        self.assertEqual(findings[0].severity, "Info")

        tls_err_fetch = FetchResult(
            target_url="https://localhost",
            final_url="https://localhost",
            is_https=True,
            tls_error="certificate verify failed",
            error="TLS/certificate error: certificate verify failed",
        )
        tls_findings = analyze_tls_and_redirects(tls_err_fetch)
        self.assertEqual(tls_findings[0].check_id, "TLS-CERT")
        self.assertEqual(tls_findings[0].severity, "High")

    def test_passive_paths_redact_env_and_git_secrets(self) -> None:
        raw = [
            PassiveFetchResult("robots.txt", "GET", 200, b"User-agent: *\n"),
            PassiveFetchResult(".well-known/security.txt", "GET", 404, b"not found"),
            PassiveFetchResult(".env", "GET", 200, b"SECRET_API_KEY=super_secret_token_do_not_leak"),
            PassiveFetchResult(".git/HEAD", "GET", 200, b"ref: refs/heads/main\n"),
        ]
        records, findings = analyze_passive_paths(raw)
        self.assertEqual(len(records), 4)
        by_id = {f.check_id: f for f in findings}
        self.assertEqual(by_id["PATH-ENV"].severity, "High")
        self.assertNotIn("super_secret_token_do_not_leak", by_id["PATH-ENV"].evidence)
        self.assertEqual(by_id["PATH-GIT"].severity, "High")
        self.assertNotIn("refs/heads/main", by_id["PATH-GIT"].evidence)
        self.assertEqual(by_id["PATH-SECURITY-TXT"].severity, "Low")


if __name__ == "__main__":
    unittest.main()
