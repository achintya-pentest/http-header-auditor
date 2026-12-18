"""Offline unit tests for v1.4.0 modern browser-hardening headers and SRI checks."""

from __future__ import annotations

import unittest

from http_header_auditor.analyzers import analyze_headers, analyze_sri


class ModernHeadersTests(unittest.TestCase):
    def test_missing_modern_headers_flagged_low(self) -> None:
        findings = {f.check_id: f for f in analyze_headers({}, is_https=True)}
        for cid in ("HDR-PP", "HDR-COOP", "HDR-COEP", "HDR-CORP"):
            self.assertIn(cid, findings)
            self.assertEqual(findings[cid].severity, "Low")

    def test_configured_modern_headers_info(self) -> None:
        headers = {
            "permissions-policy": "camera=(), microphone=(), geolocation=()",
            "cross-origin-opener-policy": "same-origin",
            "cross-origin-embedder-policy": "require-corp",
            "cross-origin-resource-policy": "same-origin",
        }
        findings = {f.check_id: f for f in analyze_headers(headers, is_https=True)}
        for cid in ("HDR-PP", "HDR-COOP", "HDR-COEP", "HDR-CORP"):
            self.assertIn(cid, findings)
            self.assertEqual(findings[cid].severity, "Info")

    def test_wildcard_permissions_policy_flagged_low(self) -> None:
        headers = {"permissions-policy": "camera=*"}
        findings = {f.check_id: f for f in analyze_headers(headers, is_https=True)}
        self.assertEqual(findings["HDR-PP"].severity, "Low")
        self.assertIn("wildcard", findings["HDR-PP"].title.lower())


class SRITests(unittest.TestCase):
    def test_flags_cross_origin_missing_integrity_only(self) -> None:
        html = """
        <!doctype html>
        <html>
          <head>
            <link rel="stylesheet" href="https://cdn.example.net/app.css">
            <link rel="stylesheet" href="https://cdn.example.net/ok.css" integrity="sha384-abc">
            <link rel="stylesheet" href="/static/local.css">
            <script src="https://cdn.example.net/lib.js"></script>
            <script src="https://cdn.example.net/ok.js" integrity="sha384-xyz"></script>
            <script src="https://app.example.com/same-origin.js"></script>
          </head>
        </html>
        """.encode("utf-8")
        findings = {
            f.check_id: f
            for f in analyze_sri(
                {"content-type": "text/html; charset=utf-8"},
                html,
                "https://app.example.com/",
            )
        }
        self.assertIn("SRI-SCRIPT", findings)
        self.assertEqual(findings["SRI-SCRIPT"].severity, "Medium")
        self.assertIn("1 cross-origin", findings["SRI-SCRIPT"].evidence)
        self.assertIn("SRI-STYLE", findings)
        self.assertEqual(findings["SRI-STYLE"].severity, "Low")
        self.assertIn("1 cross-origin", findings["SRI-STYLE"].evidence)

    def test_ignores_non_html_responses(self) -> None:
        body = b'<script src="https://cdn.example.net/lib.js"></script>'
        findings = analyze_sri({"content-type": "application/json"}, body, "https://app.example.com/")
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
