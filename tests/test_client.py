"""Tests for URL validation, redirect guardrails, timeouts, body cap, and TLS errors."""

from __future__ import annotations

import socket
import ssl
import unittest
from unittest.mock import MagicMock, patch

from http_header_auditor.client import (
    MAX_BODY_BYTES,
    _ensure_public_host,
    fetch_http_options,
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

    def test_no_private_ips_blocks_loopback_mapped_ipv6_and_redirect_hops(self) -> None:
        with LocalTestServer() as srv:
            res = fetch_target(
                f"{srv.base_url}/secure",
                timeout=2.0,
                max_redirects=2,
                block_private_ips=True,
            )
            self.assertIsNotNone(res.error)
            self.assertIn("Blocked non-public IP address", res.error or "")

        for bad_ip in ("::ffff:127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1"):
            fake_gai = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (bad_ip, 443, 0, 0))]
            with patch("http_header_auditor.client.socket.getaddrinfo", return_value=fake_gai):
                with self.assertRaises(ValueError):
                    _ensure_public_host("example.local", 443)

    def test_no_private_ips_pins_validated_ip_and_preserves_host_header(self) -> None:
        fake_gai = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = b"ok"
        mock_resp.getheaders.return_value = [("Content-Type", "text/plain")]
        mock_resp.headers.get_all.return_value = []
        mock_conn = MagicMock()
        mock_conn.getresponse.return_value = mock_resp

        with patch("http_header_auditor.client.socket.getaddrinfo", return_value=fake_gai):
            with patch(
                "http_header_auditor.client._open_connection", return_value=mock_conn
            ) as open_mock:
                res = fetch_target(
                    "http://example.org:8080/path",
                    timeout=2.0,
                    max_redirects=2,
                    block_private_ips=True,
                )
                self.assertIsNone(res.error)
                self.assertEqual(open_mock.call_args.kwargs["connect_host"], "93.184.216.34")
                req_headers = mock_conn.request.call_args.kwargs["headers"]
                self.assertEqual(req_headers["Host"], "example.org:8080")

    def test_rich_tls_details_extracted_from_ssl_socket(self) -> None:
        mock_sock = MagicMock()
        mock_sock.version.return_value = "TLSv1.3"
        mock_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_sock.getpeercert.return_value = {
            "notAfter": "Dec 31 23:59:59 2030 GMT",
            "issuer": ((("commonName", "Test CA"),), (("organizationName", "Example Org"),)),
            "subjectAltName": (("DNS", "example.local"), ("DNS", "*.example.local")),
        }
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = b"ok"
        mock_resp.getheaders.return_value = [("Content-Type", "text/plain")]
        mock_resp.headers.get_all.return_value = []

        mock_conn = MagicMock()
        mock_conn.sock = mock_sock
        mock_conn.getresponse.return_value = mock_resp

        with patch("http_header_auditor.client._open_connection", return_value=mock_conn):
            res = fetch_target("https://example.local/", timeout=2.0, max_redirects=2)
            self.assertIsNone(res.error)
            self.assertEqual(res.tls_details["protocol"], "TLSv1.3")
            self.assertEqual(res.tls_details["cipher"], "TLS_AES_256_GCM_SHA384")
            self.assertIn("Test CA", res.tls_details["issuer"])
            self.assertEqual(res.tls_details["sans"], ["example.local", "*.example.local"])
            self.assertGreater(res.tls_details["days_remaining"], 30)

    def test_fetch_http_options_respects_no_private_ips_and_handles_405(self) -> None:
        with LocalTestServer() as srv:
            res_405 = fetch_http_options(f"{srv.base_url}/method-405", timeout=2.0)
            self.assertIsNone(res_405.error)
            self.assertEqual(res_405.status_code, 405)

            res_blocked = fetch_http_options(
                f"{srv.base_url}/leaky", timeout=2.0, block_private_ips=True
            )
            self.assertIsNotNone(res_blocked.error)
            self.assertIn("Blocked non-public IP address", res_blocked.error or "")


if __name__ == "__main__":
    unittest.main()
