"""CLI entrypoint and audit orchestration for http-header-auditor."""

from __future__ import annotations

import argparse
import math
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from http_header_auditor import __version__
from http_header_auditor.analyzers import (
    PASSIVE_ALLOWLIST,
    analyze_cookies,
    analyze_headers,
    analyze_info_disclosure,
    analyze_passive_paths,
    analyze_tls_and_redirects,
)
from http_header_auditor.client import fetch_passive_path, fetch_target, validate_http_url
from http_header_auditor.models import AuditReport, SEVERITY_ORDER, TargetReport
from http_header_auditor.reporter import format_json, format_markdown

_THRESHOLD_SEVERITIES: dict[str, set[str]] = {
    "high": {"High"},
    "medium": {"High", "Medium"},
    "low": {"High", "Medium", "Low"},
}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="http-header-auditor",
        description="Local-first passive HTTP security header, TLS/redirect, and allowlist auditor.",
    )
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument("--url", help="Single target URL (http:// or https://).")
    target_group.add_argument(
        "--file", help="Path to UTF-8 file containing one target URL per line."
    )
    parser.add_argument(
        "--format",
        choices=("md", "json"),
        default="md",
        help="Output report format (default: md).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Per-request socket timeout in seconds (default: 5.0).",
    )
    parser.add_argument(
        "--max-redirects",
        type=int,
        default=5,
        help="Maximum HTTP redirects to follow per target (default: 5).",
    )
    parser.add_argument(
        "--output",
        help="Optional output file path (defaults to stdout).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("high", "medium", "low"),
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this severity threshold.",
    )
    parser.add_argument(
        "--no-private-ips",
        action="store_true",
        help="Block loopback, private, link-local, multicast, reserved, and unspecified IPs.",
    )
    return parser


def _load_targets_from_file(file_path: str) -> list[str]:
    path = Path(file_path)
    if not path.is_file():
        raise ValueError(f"Target file not found: {file_path}")
    try:
        raw_lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ValueError(f"Unable to read target file {file_path}: {exc}") from exc

    urls = [
        line.strip()
        for line in raw_lines
        if line.strip() and not line.strip().startswith("#")
    ]
    if not urls:
        raise ValueError(f"Target file contains no URLs: {file_path}")
    return urls


def audit_single_target(
    raw_url: str,
    timeout: float,
    max_redirects: int,
    block_private_ips: bool = False,
) -> TargetReport:
    """Audit one target URL and return a TargetReport without raising on network errors."""
    try:
        validated = validate_http_url(raw_url)
    except ValueError as exc:
        return TargetReport(
            target_url=raw_url,
            final_url=None,
            status="error",
            error=str(exc),
        )

    fetch = fetch_target(
        validated,
        timeout=timeout,
        max_redirects=max_redirects,
        block_private_ips=block_private_ips,
    )
    tls_info = {
        "is_https": fetch.is_https,
        "http_to_https_redirect": fetch.http_to_https_redirect,
        "tls_error": fetch.tls_error,
        **fetch.tls_details,
    }
    findings = analyze_tls_and_redirects(fetch)

    if fetch.error is not None:
        return TargetReport(
            target_url=validated,
            final_url=fetch.final_url,
            status="error",
            error=fetch.error,
            http_status=fetch.status_code,
            tls_info=tls_info,
            redirects=fetch.redirects,
            findings=findings,
        )

    findings.extend(analyze_headers(fetch.headers, is_https=fetch.is_https))
    findings.extend(analyze_info_disclosure(fetch.headers))
    findings.extend(analyze_cookies(fetch.set_cookies, is_https=fetch.is_https))

    passive_raw = [
        fetch_passive_path(
            fetch.final_url,
            path,
            timeout=timeout,
            method=method,
            block_private_ips=block_private_ips,
        )
        for path, method in PASSIVE_ALLOWLIST
    ]
    passive_records, passive_findings = analyze_passive_paths(passive_raw)
    findings.extend(passive_findings)

    return TargetReport(
        target_url=validated,
        final_url=fetch.final_url,
        status="ok",
        http_status=fetch.status_code,
        tls_info=tls_info,
        redirects=fetch.redirects,
        findings=findings,
        passive_paths=passive_records,
    )


def run_audit(
    urls: list[str],
    timeout: float = 5.0,
    max_redirects: int = 5,
    block_private_ips: bool = False,
) -> AuditReport:
    """Run audit across all target URLs and build summary counts."""
    targets = [
        audit_single_target(
            u,
            timeout=timeout,
            max_redirects=max_redirects,
            block_private_ips=block_private_ips,
        )
        for u in urls
    ]
    by_severity = {sev: 0 for sev in SEVERITY_ORDER}
    for t in targets:
        for f in t.findings:
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1

    ok_count = sum(1 for t in targets if t.status == "ok")
    err_count = len(targets) - ok_count

    return AuditReport(
        tool="http-header-auditor",
        version=__version__,
        generated_at=datetime.now(timezone.utc).isoformat(),
        summary={
            "targets_total": len(targets),
            "targets_ok": ok_count,
            "targets_error": err_count,
            "by_severity": by_severity,
        },
        targets=targets,
    )


def _exceeds_fail_threshold(report: AuditReport, fail_on: str | None) -> bool:
    if fail_on is None:
        return False
    trigger_severities = _THRESHOLD_SEVERITIES[fail_on]
    return any(
        f.severity in trigger_severities
        for target in report.targets
        for f in target.findings
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning 0 on pass, 1 on --fail-on threshold, or 2 on invalid input."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        print("Error: --timeout must be a finite number greater than 0.", file=sys.stderr)
        return 2
    if args.max_redirects < 0:
        print("Error: --max-redirects must be 0 or greater.", file=sys.stderr)
        return 2

    try:
        if args.url is not None:
            urls = [validate_http_url(args.url)]
        else:
            urls = _load_targets_from_file(args.file)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    report = run_audit(
        urls,
        timeout=args.timeout,
        max_redirects=args.max_redirects,
        block_private_ips=args.no_private_ips,
    )
    rendered = (
        format_json(report) if args.format == "json" else format_markdown(report)
    )

    if args.output:
        try:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"Error writing output file: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    return 1 if _exceeds_fail_threshold(report, args.fail_on) else 0
