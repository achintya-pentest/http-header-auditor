"""Tests for baseline JSON loading and multiset finding diffing."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from http_header_auditor.diff import MAX_BASELINE_BYTES, compute_diff, load_baseline_report
from http_header_auditor.models import AuditReport, Finding, TargetReport
from http_header_auditor.reporter import format_markdown


class DiffTests(unittest.TestCase):
    def test_load_baseline_rejects_missing_and_malformed_json(self) -> None:
        with self.assertRaises(ValueError):
            load_baseline_report("does_not_exist_99999.json")

        with tempfile.TemporaryDirectory() as tmp:
            bad_json = Path(tmp) / "bad.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_baseline_report(str(bad_json))

            bad_schema = Path(tmp) / "schema.json"
            bad_schema.write_text(json.dumps({"targets": [{"findings": []}]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_baseline_report(str(bad_schema))

    def test_compute_diff_preserves_duplicate_identical_findings_via_multiset(self) -> None:
        baseline = {
            "targets": [
                {
                    "target_url": "http://127.0.0.1:8000/a",
                    "findings": [
                        {"check_id": "COOKIE-HTTPONLY", "title": "Cookie 's' missing HttpOnly flag", "severity": "Medium"},
                        {"check_id": "COOKIE-HTTPONLY", "title": "Cookie 's' missing HttpOnly flag", "severity": "Medium"},
                        {"check_id": "HDR-CSP", "title": "Missing Content-Security-Policy header", "severity": "Medium"},
                    ],
                },
                {
                    "target_url": "http://127.0.0.1:8000/old",
                    "findings": [
                        {"check_id": "HDR-XFO", "title": "Missing X-Frame-Options header", "severity": "Medium"},
                    ],
                },
            ]
        }
        current = AuditReport(
            tool="http-header-auditor",
            version="1.2.0",
            generated_at="2026-12-18T00:00:00+00:00",
            summary={"targets_total": 1, "targets_ok": 1, "targets_error": 0, "by_severity": {}},
            targets=[
                TargetReport(
                    target_url="http://127.0.0.1:8000/a",
                    final_url="http://127.0.0.1:8000/a",
                    status="ok",
                    findings=[
                        Finding("COOKIE-HTTPONLY", "Cookie 's' missing HttpOnly flag", "Medium", "e", "r"),
                        Finding("HDR-CORS", "Wildcard Access-Control-Allow-Origin", "Medium", "e", "r"),
                    ],
                )
            ],
        )
        diff = compute_diff(baseline, current, "baseline.json")
        self.assertEqual(diff["summary"], {"new": 1, "resolved": 3, "unchanged": 1})
        by_url = {t["target_url"]: t for t in diff["targets"]}
        self.assertEqual(len(by_url["http://127.0.0.1:8000/a"]["unchanged"]), 1)
        self.assertEqual(len(by_url["http://127.0.0.1:8000/a"]["resolved"]), 2)
        self.assertEqual(len(by_url["http://127.0.0.1:8000/a"]["new"]), 1)
        self.assertFalse(by_url["http://127.0.0.1:8000/old"]["in_current"])
        self.assertEqual(len(by_url["http://127.0.0.1:8000/old"]["resolved"]), 1)

    def test_baseline_rejects_oversized_and_deeply_nested_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            deep_json = Path(tmp) / "deep.json"
            deep_json.write_text("[" * 1200 + "1" + "]" * 1200, encoding="utf-8")
            with self.assertRaises(ValueError):
                load_baseline_report(str(deep_json))

            from unittest.mock import patch

            dummy = Path(tmp) / "big.json"
            dummy.write_text("{}", encoding="utf-8")
            real_stat = dummy.stat()
            with patch.object(Path, "stat") as stat_mock:
                stat_mock.return_value = type(
                    "S", (), {"st_size": MAX_BASELINE_BYTES + 1, "st_mode": real_stat.st_mode}
                )()
                with self.assertRaises(ValueError):
                    load_baseline_report(str(dummy))

    def test_diff_markdown_escapes_pipe_in_check_id(self) -> None:
        report = AuditReport(
            tool="http-header-auditor",
            version="1.2.0",
            generated_at="2026-12-18T00:00:00+00:00",
            summary={
                "targets_total": 1,
                "targets_ok": 1,
                "targets_error": 0,
                "by_severity": {"High": 0, "Medium": 0, "Low": 0, "Info": 0},
            },
            targets=[
                TargetReport(
                    target_url="http://127.0.0.1:8000/",
                    final_url="http://127.0.0.1:8000/",
                    status="ok",
                )
            ],
            diff={
                "baseline_path": "base.json",
                "summary": {"new": 1, "resolved": 0, "unchanged": 0},
                "targets": [
                    {
                        "target_url": "http://127.0.0.1:8000/",
                        "in_baseline": True,
                        "in_current": True,
                        "new": [{"check_id": "HDR|PIPE`X", "title": "Title", "severity": "Low"}],
                        "resolved": [],
                        "unchanged": [],
                    }
                ],
            },
        )
        md = format_markdown(report)
        self.assertIn("`HDR\\|PIPE'X`", md)


if __name__ == "__main__":
    unittest.main()
