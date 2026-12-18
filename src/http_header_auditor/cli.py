"""CLI entrypoint and audit orchestration for http-header-auditor."""

from __future__ import annotations

import argparse
import concurrent.futures
import math
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from http_header_auditor import __version__
from http_header_auditor.analyzers import (
    PASSIVE_ALLOWLIST,
    analyze_cookies,
    analyze_headers,
    analyze_http_options,
    analyze_info_disclosure,
    analyze_passive_paths,
    analyze_sri,
    analyze_tls_and_redirects,
)
from http_header_auditor.client import (
    fetch_http_options,
    fetch_passive_path,
    fetch_target,
    validate_http_url,
)
from http_header_auditor.diff import compute_diff, load_baseline_report
from http_header_auditor.models import AuditReport, SEVERITY_ORDER, TargetReport
from http_header_auditor.reporter import (
    format_html,
    format_json,
    format_markdown,
    format_sarif,
)

_THRESHOLD_SEVERITIES: dict[str, set[str]] = {
    "high": {"High"},
    "medium": {"High", "Medium"},
    "low": {"High", "Medium", "Low"},
}
MAX_WORKERS = 64


class _RateLimiter:
    """Thread-safe start-slot rate limiter using monotonic clock."""

    def __init__(self, delay: float) -> None:
        self._delay = delay
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    def acquire(self) -> None:
        if self._delay <= 0.0:
            return
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next_allowed)
            self._next_allowed = slot + self._delay
        sleep_for = slot - now
        if sleep_for > 0.0:
            time.sleep(sleep_for)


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
        choices=("md", "json", "html", "sarif"),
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
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="Number of concurrent worker threads for batch audits (default: 1).",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Optional delay in seconds between target request starts (default: 0.0).",
    )
    parser.add_argument(
        "--diff",
        default=None,
        help="Path to a baseline --format json report to diff against.",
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
    findings.extend(analyze_sri(fetch.headers, fetch.body_bytes, fetch.final_url))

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

    options_res = fetch_http_options(
        fetch.final_url,
        timeout=timeout,
        block_private_ips=block_private_ips,
    )
    findings.extend(analyze_http_options(options_res))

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
    workers: int = 1,
    delay: float = 0.0,
) -> AuditReport:
    """Run audit across all target URLs with optional concurrency and rate limiting."""
    limiter = _RateLimiter(delay)

    def _run_one(url: str) -> TargetReport:
        limiter.acquire()
        return audit_single_target(
            url,
            timeout=timeout,
            max_redirects=max_redirects,
            block_private_ips=block_private_ips,
        )

    if workers > 1 and len(urls) > 1:
        max_workers = min(workers, len(urls))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            targets = list(executor.map(_run_one, urls))
    else:
        targets = [_run_one(u) for u in urls]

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
    if args.workers < 1 or args.workers > MAX_WORKERS:
        print(
            f"Error: --workers must be between 1 and {MAX_WORKERS}.",
            file=sys.stderr,
        )
        return 2
    if not math.isfinite(args.delay) or args.delay < 0:
        print("Error: --delay must be a finite number 0 or greater.", file=sys.stderr)
        return 2

    baseline_data = None
    if args.diff is not None:
        try:
            baseline_data = load_baseline_report(args.diff)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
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
        workers=args.workers,
        delay=args.delay,
    )
    if baseline_data is not None and args.diff is not None:
        report.diff = compute_diff(baseline_data, report, args.diff)

    formatters = {
        "md": format_markdown,
        "json": format_json,
        "html": format_html,
        "sarif": format_sarif,
    }
    rendered = formatters[args.format](report)

    if args.output:
        try:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"Error writing output file: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    return 1 if _exceeds_fail_threshold(report, args.fail_on) else 0
