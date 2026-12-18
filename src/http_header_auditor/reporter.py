"""Deterministic JSON and Markdown report formatters."""

from __future__ import annotations

import json

from http_header_auditor.models import AuditReport, SEVERITY_ORDER


def _escape_md_cell(text: str) -> str:
    cleaned = " ".join(text.splitlines()).strip()
    return (
        cleaned.replace("|", "\\|")
        .replace("`", "\\`")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _escape_md_code(text: str) -> str:
    cleaned = " ".join(text.splitlines()).strip()
    return cleaned.replace("`", "'")


def format_json(report: AuditReport) -> str:
    """Serialize AuditReport to formatted JSON."""
    return json.dumps(report.to_dict(), indent=2)


def format_markdown(report: AuditReport) -> str:
    """Render AuditReport as structured Markdown."""
    lines: list[str] = [
        "# HTTP Security Header & Recon Audit Report",
        "",
        f"- **Tool:** `{report.tool}` v{report.version}",
        f"- **Generated at:** `{report.generated_at}`",
        f"- **Targets:** {report.summary['targets_total']} total "
        f"({report.summary['targets_ok']} ok, {report.summary['targets_error']} error)",
        "",
        "## Severity Summary",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    by_sev = report.summary["by_severity"]
    for sev in SEVERITY_ORDER:
        lines.append(f"| {sev} | {by_sev.get(sev, 0)} |")

    for idx, target in enumerate(report.targets, start=1):
        lines.extend(
            [
                "",
                f"## Target {idx}: `{_escape_md_code(target.target_url)}`",
                "",
                f"- **Status:** `{target.status}`",
                f"- **Final URL:** `{_escape_md_code(target.final_url) if target.final_url else 'N/A'}`",
                f"- **HTTP Status:** `{target.http_status if target.http_status is not None else 'N/A'}`",
                f"- **HTTPS:** `{target.tls_info.get('is_https', False)}` | "
                f"**HTTP->HTTPS Redirect:** `{target.tls_info.get('http_to_https_redirect', False)}`",
            ]
        )
        if target.error:
            lines.append(f"- **Error:** {_escape_md_cell(target.error)}")
        if target.tls_info.get("protocol") or target.tls_info.get("cipher"):
            proto = _escape_md_code(str(target.tls_info.get("protocol") or "N/A"))
            cipher = _escape_md_code(str(target.tls_info.get("cipher") or "N/A"))
            not_after = _escape_md_code(str(target.tls_info.get("not_after") or "N/A"))
            issuer = _escape_md_cell(str(target.tls_info.get("issuer") or "N/A"))
            sans = target.tls_info.get("sans") or []
            sans_preview = ", ".join(f"`{_escape_md_code(str(s))}`" for s in sans[:5]) or "None"
            lines.append(
                f"- **TLS Details:** `{proto}` / `{cipher}` | **Expires:** `{not_after}` | "
                f"**Issuer:** {issuer} | **SANs ({len(sans)}):** {sans_preview}"
            )

        if target.redirects:
            lines.append(f"- **Redirects ({len(target.redirects)}):**")
            for hop in target.redirects:
                lines.append(
                    f"  - `{hop.status_code}` `{_escape_md_code(hop.from_url)}` -> `{_escape_md_code(hop.to_url)}`"
                )

        if target.findings:
            lines.extend(
                [
                    "",
                    "### Findings",
                    "",
                    "| Severity | Check | Title | Evidence | Remediation |",
                    "|---|---|---|---|---|",
                ]
            )
            for f in target.findings:
                lines.append(
                    f"| {f.severity} | `{_escape_md_cell(f.check_id)}` | "
                    f"{_escape_md_cell(f.title)} | {_escape_md_cell(f.evidence)} | "
                    f"{_escape_md_cell(f.remediation)} |"
                )

        if target.passive_paths:
            lines.extend(
                [
                    "",
                    "### Passive Paths",
                    "",
                    "| Path | Method | HTTP Status | Truncated | Error |",
                    "|---|---|---|---|---|",
                ]
            )
            for p in target.passive_paths:
                status_str = str(p.status_code) if p.status_code is not None else "N/A"
                err_str = _escape_md_cell(p.error) if p.error else "-"
                lines.append(
                    f"| `/{_escape_md_cell(p.path)}` | `{p.method}` | {status_str} | {p.truncated} | {err_str} |"
                )

    if report.diff is not None:
        diff_summary = report.diff["summary"]
        lines.extend(
            [
                "",
                "## Baseline Diff",
                "",
                f"- **Baseline:** `{_escape_md_code(str(report.diff['baseline_path']))}`",
                f"- **Summary:** {diff_summary['new']} new, "
                f"{diff_summary['resolved']} resolved, "
                f"{diff_summary['unchanged']} unchanged",
            ]
        )
        for td in report.diff["targets"]:
            lines.extend(
                [
                    "",
                    f"### Diff for `{_escape_md_code(str(td['target_url']))}`",
                    "",
                    f"- **New:** {len(td['new'])} | **Resolved:** {len(td['resolved'])} | **Unchanged:** {len(td['unchanged'])}",
                ]
            )
            rows: list[tuple[str, dict[str, str]]] = (
                [("New", item) for item in td["new"]]
                + [("Resolved", item) for item in td["resolved"]]
                + [("Unchanged", item) for item in td["unchanged"]]
            )
            if rows:
                lines.extend(
                    [
                        "",
                        "| Change | Severity | Check | Title |",
                        "|---|---|---|---|",
                    ]
                )
                for change_label, item in rows:
                    safe_check = _escape_md_code(item["check_id"]).replace("|", "\\|")
                    lines.append(
                        f"| {change_label} | {_escape_md_cell(item['severity'])} | "
                        f"`{safe_check}` | {_escape_md_cell(item['title'])} |"
                    )

    lines.append("")
    return "\n".join(lines)
