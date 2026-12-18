"""Baseline JSON loading and multiset finding diffing for http-header-auditor."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from http_header_auditor.models import AuditReport

FindingKey = tuple[str, str, str]
MAX_BASELINE_BYTES = 10 * 1024 * 1024  # 10 MiB cap


def load_baseline_report(path_str: str) -> dict[str, Any]:
    """Load and validate a baseline JSON report file."""
    path = Path(path_str)
    if not path.is_file():
        raise ValueError(f"Baseline file not found: {path_str}")
    try:
        file_size = path.stat().st_size
        if file_size > MAX_BASELINE_BYTES:
            raise ValueError(
                f"Baseline file exceeds {MAX_BASELINE_BYTES} bytes limit: {path_str}"
            )
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Unable to read baseline file {path_str}: {exc}") from exc

    try:
        data = json.loads(raw_text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Invalid JSON in baseline file {path_str}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("Baseline JSON must be an object.")
    targets = data.get("targets")
    if not isinstance(targets, list):
        raise ValueError("Baseline JSON must contain a 'targets' list.")

    for idx, target in enumerate(targets):
        if not isinstance(target, dict):
            raise ValueError(f"Baseline target at index {idx} must be an object.")
        if not isinstance(target.get("target_url"), str) or not target["target_url"].strip():
            raise ValueError(f"Baseline target at index {idx} is missing a valid 'target_url'.")
        findings = target.get("findings")
        if not isinstance(findings, list):
            raise ValueError(f"Baseline target at index {idx} must contain a 'findings' list.")
        for f_idx, finding in enumerate(findings):
            if not isinstance(finding, dict):
                raise ValueError(
                    f"Baseline finding at target {idx}, index {f_idx} must be an object."
                )
            for req_key in ("check_id", "title", "severity"):
                if not isinstance(finding.get(req_key), str):
                    raise ValueError(
                        f"Baseline finding at target {idx}, index {f_idx} is missing '{req_key}'."
                    )

    return data


def _counter_to_entries(counts: Counter[FindingKey]) -> list[dict[str, str]]:
    """Expand a Counter of (check_id, title, severity) deterministically into dicts."""
    entries: list[dict[str, str]] = []
    for (check_id, title, severity) in sorted(counts.keys()):
        for _ in range(counts[(check_id, title, severity)]):
            entries.append(
                {
                    "check_id": check_id,
                    "title": title,
                    "severity": severity,
                }
            )
    return entries


def compute_diff(
    baseline: dict[str, Any],
    current: AuditReport,
    baseline_path: str,
) -> dict[str, Any]:
    """Compare current AuditReport against a validated baseline JSON report using multiset matching."""
    baseline_by_url: dict[str, Counter[FindingKey]] = {}
    for target in baseline["targets"]:
        url = target["target_url"]
        c = baseline_by_url.setdefault(url, Counter())
        for f in target["findings"]:
            c[(f["check_id"], f["title"], f["severity"])] += 1

    current_by_url: dict[str, Counter[FindingKey]] = {}
    ordered_urls: list[str] = []
    for target in current.targets:
        if target.target_url not in current_by_url:
            ordered_urls.append(target.target_url)
            current_by_url[target.target_url] = Counter()
        for f in target.findings:
            current_by_url[target.target_url][(f.check_id, f.title, f.severity)] += 1

    for url in baseline_by_url:
        if url not in current_by_url:
            ordered_urls.append(url)

    target_diffs: list[dict[str, Any]] = []
    total_new = 0
    total_resolved = 0
    total_unchanged = 0

    for url in ordered_urls:
        base_counts = baseline_by_url.get(url, Counter())
        cur_counts = current_by_url.get(url, Counter())

        unchanged_counts = cur_counts & base_counts
        new_counts = cur_counts - base_counts
        resolved_counts = base_counts - cur_counts

        new_list = _counter_to_entries(new_counts)
        resolved_list = _counter_to_entries(resolved_counts)
        unchanged_list = _counter_to_entries(unchanged_counts)

        total_new += len(new_list)
        total_resolved += len(resolved_list)
        total_unchanged += len(unchanged_list)

        target_diffs.append(
            {
                "target_url": url,
                "in_baseline": url in baseline_by_url,
                "in_current": url in current_by_url,
                "new": new_list,
                "resolved": resolved_list,
                "unchanged": unchanged_list,
            }
        )

    return {
        "baseline_path": baseline_path,
        "summary": {
            "new": total_new,
            "resolved": total_resolved,
            "unchanged": total_unchanged,
        },
        "targets": target_diffs,
    }
