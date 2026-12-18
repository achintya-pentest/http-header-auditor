"""End-to-end CLI tests against local ThreadingHTTPServer."""

from __future__ import annotations

import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from http_header_auditor.cli import main
from tests.server_fixture import LocalTestServer


class CliTests(unittest.TestCase):
    def test_single_url_json_output_and_redaction(self) -> None:
        with LocalTestServer() as srv:
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["--url", f"{srv.base_url}/insecure", "--format", "json"])
            self.assertEqual(code, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["tool"], "http-header-auditor")
            self.assertEqual(payload["summary"]["targets_total"], 1)
            self.assertEqual(payload["summary"]["targets_ok"], 1)
            raw_json = out.getvalue()
            self.assertNotIn("super_secret_token_do_not_leak", raw_json)
            passive_paths = [p["path"] for p in payload["targets"][0]["passive_paths"]]
            self.assertEqual(
                passive_paths,
                ["robots.txt", ".well-known/security.txt", ".env", ".git/HEAD"],
            )

    def test_batch_file_markdown_output_ignores_comments_and_handles_unreachable(self) -> None:
        with LocalTestServer() as srv:
            with tempfile.TemporaryDirectory() as tmp:
                url_file = Path(tmp) / "targets.txt"
                out_file = Path(tmp) / "report.md"
                url_file.write_text(
                    "\n".join(
                        [
                            "# Comment line should be ignored",
                            "",
                            f"{srv.base_url}/secure",
                            "ftp://invalid-scheme.local",
                        ]
                    ),
                    encoding="utf-8",
                )
                code = main(
                    [
                        "--file",
                        str(url_file),
                        "--format",
                        "md",
                        "--output",
                        str(out_file),
                    ]
                )
                self.assertEqual(code, 0)
                md = out_file.read_text(encoding="utf-8")
                self.assertIn("# HTTP Security Header & Recon Audit Report", md)
                self.assertIn("2 total (1 ok, 1 error)", md)
                self.assertIn("Severity", md)

    def test_invalid_single_url_and_missing_file_return_exit_code_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            code = main(["--url", "file:///etc/passwd"])
        self.assertEqual(code, 2)
        self.assertIn("Unsupported URL scheme", err.getvalue())

        err2 = io.StringIO()
        with redirect_stderr(err2):
            code2 = main(["--file", "nonexistent_targets_file_12345.txt"])
        self.assertEqual(code2, 2)

    def test_non_finite_timeout_and_userinfo_url_return_exit_code_2(self) -> None:
        for bad_timeout in ("nan", "inf", "-1"):
            err = io.StringIO()
            with redirect_stderr(err):
                code = main(["--url", "http://127.0.0.1:8080/", "--timeout", bad_timeout])
            self.assertEqual(code, 2)

        err_userinfo = io.StringIO()
        with redirect_stderr(err_userinfo):
            code_userinfo = main(["--url", "https://user:pass@localhost/"])
        self.assertEqual(code_userinfo, 2)
        self.assertIn("embedded credentials", err_userinfo.getvalue())

    def test_markdown_escapes_backticks_and_angle_brackets(self) -> None:
        from http_header_auditor.models import AuditReport, Finding, TargetReport
        from http_header_auditor.reporter import format_markdown

        report = AuditReport(
            tool="http-header-auditor",
            version="1.0.0",
            generated_at="2026-12-18T00:00:00+00:00",
            summary={
                "targets_total": 1,
                "targets_ok": 1,
                "targets_error": 0,
                "by_severity": {"High": 0, "Medium": 0, "Low": 1, "Info": 0},
            },
            targets=[
                TargetReport(
                    target_url="http://127.0.0.1/?q=`bad`",
                    final_url="http://127.0.0.1/?q=`bad`",
                    status="ok",
                    http_status=200,
                    tls_info={
                        "is_https": True,
                        "http_to_https_redirect": False,
                        "tls_error": None,
                        "protocol": "TLSv1.3",
                        "cipher": "TLS_AES_256_GCM_SHA384",
                        "sans": ["<img src=x>", "a`b.example.local"],
                    },
                    findings=[
                        Finding(
                            check_id="HDR-CSP",
                            title="Test <script> `tick`",
                            severity="Low",
                            evidence="CSP: `unsafe` | <img src=x>",
                            remediation="Fix <tag> & `tick`",
                        )
                    ],
                )
            ],
        )
        md = format_markdown(report)
        self.assertIn("&lt;script&gt;", md)
        self.assertIn("\\`tick\\`", md)
        self.assertIn("\\|", md)
        self.assertNotIn("`http://127.0.0.1/?q=`bad``", md)
        self.assertIn("`<img src=x>`", md)
        self.assertIn("`a'b.example.local`", md)

    def test_fail_on_threshold_exit_codes(self) -> None:
        with LocalTestServer() as srv:
            out = io.StringIO()
            with redirect_stdout(out):
                code_high = main(["--url", f"{srv.base_url}/leaky", "--fail-on", "high", "--format", "json"])
            self.assertEqual(code_high, 1)

            out2 = io.StringIO()
            with redirect_stdout(out2):
                code_default = main(["--url", f"{srv.base_url}/leaky", "--format", "json"])
            self.assertEqual(code_default, 0)

    def test_no_private_ips_cli_blocks_local_server(self) -> None:
        with LocalTestServer() as srv:
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(
                    [
                        "--url",
                        f"{srv.base_url}/secure",
                        "--no-private-ips",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(code, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["targets"][0]["status"], "error")
            self.assertIn("Blocked non-public IP address", payload["targets"][0]["error"])

    def test_workers_preserve_deterministic_order_and_delay_rate_limits(self) -> None:
        with LocalTestServer() as srv:
            with tempfile.TemporaryDirectory() as tmp:
                url_file = Path(tmp) / "targets.txt"
                urls = [
                    f"{srv.base_url}/slow",
                    f"{srv.base_url}/secure",
                    f"{srv.base_url}/insecure",
                    f"{srv.base_url}/leaky",
                ]
                url_file.write_text("\n".join(urls), encoding="utf-8")

                out = io.StringIO()
                start = time.monotonic()
                with redirect_stdout(out):
                    code = main(
                        [
                            "--file",
                            str(url_file),
                            "--workers",
                            "3",
                            "--delay",
                            "0.05",
                            "--format",
                            "json",
                        ]
                    )
                elapsed = time.monotonic() - start
                self.assertEqual(code, 0)
                self.assertGreaterEqual(elapsed, 0.14)
                payload = json.loads(out.getvalue())
                self.assertEqual([t["target_url"] for t in payload["targets"]], urls)

    def test_invalid_workers_delay_and_diff_return_exit_code_2(self) -> None:
        for bad_args in (
            ["--url", "http://127.0.0.1:8080/", "--workers", "0"],
            ["--url", "http://127.0.0.1:8080/", "--workers", "65"],
            ["--url", "http://127.0.0.1:8080/", "--delay", "-0.5"],
            ["--url", "http://127.0.0.1:8080/", "--delay", "nan"],
            ["--url", "http://127.0.0.1:8080/", "--delay", "inf"],
            ["--url", "http://127.0.0.1:8080/", "--diff", "missing_baseline_999.json"],
        ):
            err = io.StringIO()
            with redirect_stderr(err):
                code = main(bad_args)
            self.assertEqual(code, 2)

    def test_diff_end_to_end_md_and_json_with_fail_on(self) -> None:
        with LocalTestServer() as srv:
            with tempfile.TemporaryDirectory() as tmp:
                baseline_file = Path(tmp) / "baseline.json"
                out_base = io.StringIO()
                with redirect_stdout(out_base):
                    code_base = main(["--url", f"{srv.base_url}/secure", "--format", "json"])
                self.assertEqual(code_base, 0)
                baseline_file.write_text(out_base.getvalue(), encoding="utf-8")

                out_diff_json = io.StringIO()
                with redirect_stdout(out_diff_json):
                    code_diff = main(
                        [
                            "--url",
                            f"{srv.base_url}/secure",
                            "--diff",
                            str(baseline_file),
                            "--format",
                            "json",
                        ]
                    )
                self.assertEqual(code_diff, 0)
                payload = json.loads(out_diff_json.getvalue())
                self.assertEqual(payload["diff"]["summary"]["new"], 0)
                self.assertEqual(payload["diff"]["summary"]["resolved"], 0)
                self.assertGreater(payload["diff"]["summary"]["unchanged"], 0)

                out_diff_md = io.StringIO()
                with redirect_stdout(out_diff_md):
                    code_md = main(
                        [
                            "--url",
                            f"{srv.base_url}/leaky",
                            "--diff",
                            str(baseline_file),
                            "--fail-on",
                            "high",
                            "--format",
                            "md",
                        ]
                    )
                self.assertEqual(code_md, 1)
                self.assertIn("## Baseline Diff", out_diff_md.getvalue())


if __name__ == "__main__":
    unittest.main()
