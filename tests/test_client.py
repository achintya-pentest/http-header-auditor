"""Tests for URL validation, redirect guardrails, timeouts, body cap, and TLS errors."""

from __future__ import annotations

import ssl
import unittest
from unittest.mock import patch

from http_header_auditor.client import (
    MAX_BODY_BYTES,
    fetch_passive_path,
    fetch_target,
    validate_http_url,
)
from tests.server_fixture import LocalTestServer


class ClientTests(unittest.TestCase):
    def test_validate_http_url_rejects_non_http_schemes(self) -> None:
        for bad in (
            "file:///etc/passwd",
            "ftp://example.com",
            "javascript:alert(1)",
            "http://user:secret@127.0.0.1:8080/",
            "not-a-url",
            "",
        ):
            with self.assertRaises(ValueError):
                validate_http_url(bad)

    def test_validate_http_url_accepts_http_and_https(self) -> None:
        self.assertEqual(validate_http_url("http://127.0.0.1:8080/test"), "http://127.0.0.1:8080/test")
        self.assertEqual(validate_http_url("https://localhost/"), "https://localhost/")

    def test_redirect_to_valid_path_is_followed(self) -> None:
        with LocalTestServer() as srv:
            res = fetch_target(f"{srv.base_url}/redirect-ok", timeout=2.0, max_redirects=5)
            self.assertIsNone(res.error)
            self.assertEqual(res.status_code, 200)
            self.assertEqual(len(res.redirects), 1)
            self.assertTrue(res.final_url.endswith("/secure"))

    def test_redirect_to_file_scheme_is_blocked(self) -> None:
        with LocalTestServer() as srv:
            res = fetch_target(f"{srv.base_url}/redirect-file", timeout=2.0, max_redirects=5)
            self.assertIsNotNone(res.error)
            self.assertIn("Blocked unsafe or invalid redirect target", res.error or "")

    def test_redirect_loop_stops_at_max_redirects(self) -> None:
        with LocalTestServer() as srv:
            res = fetch_target(f"{srv.base_url}/redirect-loop", timeout=2.0, max_redirects=2)
            self.assertIsNotNone(res.error)
            self.assertIn("Exceeded maximum redirects (2)", res.error or "")
            self.assertEqual(len(res.redirects), 2)

    def test_timeout_handled_cleanly(self) -> None:
        with LocalTestServer() as srv:
            res = fetch_target(f"{srv.base_url}/slow", timeout=0.1, max_redirects=2)
            self.assertIsNotNone(res.error)
            self.assertIn("timed out", (res.error or "").lower())

    def test_passive_path_body_cap_truncates_large_payload(self) -> None:
        with LocalTestServer() as srv:
            res = fetch_passive_path(srv.base_url, "/large", timeout=2.0, method="GET")
            self.assertIsNone(res.error)
            self.assertEqual(res.status_code, 200)
            self.assertTrue(res.truncated)
            self.assertEqual(len(res.body_bytes), MAX_BODY_BYTES)

    def test_tls_certificate_error_captured_without_crashing(self) -> None:
        with patch(
            "http_header_auditor.client._open_connection",
            side_effect=ssl.SSLCertVerificationError(1, "certificate verify failed"),
        ):
            res = fetch_target("https://localhost:8443/", timeout=2.0, max_redirects=2)
            self.assertIsNotNone(res.tls_error)
            self.assertIsNotNone(res.error)
            self.assertIn("TLS/certificate error", res.error or "")


if __name__ == "__main__":
    unittest.main()
