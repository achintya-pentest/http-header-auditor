"""Deterministic JSON, Markdown, HTML, and SARIF 2.1.0 report formatters."""

from __future__ import annotations

import html
import json

from http_header_auditor.models import AuditReport, SEVERITY_ORDER

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json"
)
_SARIF_LEVEL_MAP: dict[str, str] = {
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Info": "note",
}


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


def _escape_html(text: object) -> str:
    return html.escape(str(text), quote=True)


def format_html(report: AuditReport) -> str:
    """Render AuditReport as a self-contained single-file HTML5 report with strict CSP."""
    by_sev = report.summary["by_severity"]
    parts: list[str] = [
        "<!DOCTYPE html>",
        "<html lang=\"en\">",
        "<head>",
        "<meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';\">",
        f"<title>{_escape_html(report.tool)} v{_escape_html(report.version)} Report</title>",
        "<style>",
        "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem;color:#1f2937;background:#f9fafb;line-height:1.5}",
        "h1,h2,h3{color:#111827}table{width:100%;border-collapse:collapse;margin:1rem 0;background:#fff;box-shadow:0 1px 2px rgba(0,0,0,.05)}",
        "th,td{border:1px solid #e5e7eb;padding:.55rem .75rem;text-align:left;vertical-align:top;word-break:break-word}",
        "th{background:#f3f4f6;font-weight:600}code{background:#f3f4f6;padding:.1rem .3rem;border-radius:3px;font-size:.9em}",
        ".sev-High{color:#991b1b;font-weight:700}.sev-Medium{color:#92400e;font-weight:700}.sev-Low{color:#1e40af;font-weight:600}.sev-Info{color:#374151}",
        ".card{background:#fff;border:1px solid #e5e7eb;border-radius:6px;padding:1rem 1.25rem;margin:1.25rem 0}",
        "</style>",
        "</head>",
        "<body>",
        "<h1>HTTP Security Header &amp; Recon Audit Report</h1>",
        f"<p><strong>Tool:</strong> <code>{_escape_html(report.tool)}</code> v{_escape_html(report.version)} | "
        f"<strong>Generated:</strong> <code>{_escape_html(report.generated_at)}</code> | "
        f"<strong>Targets:</strong> {_escape_html(report.summary['targets_total'])} total "
        f"({_escape_html(report.summary['targets_ok'])} ok, {_escape_html(report.summary['targets_error'])} error)</p>",
        "<h2>Severity Summary</h2>",
        "<table><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>",
    ]
    for sev in SEVERITY_ORDER:
        parts.append(
            f"<tr><td class=\"sev-{_escape_html(sev)}\">{_escape_html(sev)}</td>"
            f"<td>{_escape_html(by_sev.get(sev, 0))}</td></tr>"
        )
    parts.append("</tbody></table>")

    for idx, target in enumerate(report.targets, start=1):
        parts.extend(
            [
                "<div class=\"card\">",
                f"<h2>Target {idx}: <code>{_escape_html(target.target_url)}</code></h2>",
                f"<p><strong>Status:</strong> <code>{_escape_html(target.status)}</code> | "
                f"<strong>Final URL:</strong> <code>{_escape_html(target.final_url or 'N/A')}</code> | "
                f"<strong>HTTP Status:</strong> <code>{_escape_html(target.http_status if target.http_status is not None else 'N/A')}</code> | "
                f"<strong>HTTPS:</strong> <code>{_escape_html(target.tls_info.get('is_https', False))}</code> | "
                f"<strong>HTTP-&gt;HTTPS Redirect:</strong> <code>{_escape_html(target.tls_info.get('http_to_https_redirect', False))}</code></p>",
            ]
        )
        if target.error:
            parts.append(f"<p><strong>Error:</strong> {_escape_html(target.error)}</p>")
        if target.tls_info.get("protocol") or target.tls_info.get("cipher"):
            sans = target.tls_info.get("sans") or []
            sans_html = ", ".join(f"<code>{_escape_html(s)}</code>" for s in sans[:5]) or "None"
            parts.append(
                f"<p><strong>TLS Details:</strong> <code>{_escape_html(target.tls_info.get('protocol') or 'N/A')}</code> / "
                f"<code>{_escape_html(target.tls_info.get('cipher') or 'N/A')}</code> | "
                f"<strong>Expires:</strong> <code>{_escape_html(target.tls_info.get('not_after') or 'N/A')}</code> | "
                f"<strong>Issuer:</strong> {_escape_html(target.tls_info.get('issuer') or 'N/A')} | "
                f"<strong>SANs ({len(sans)}):</strong> {sans_html}</p>"
            )
        if target.redirects:
            parts.append("<h3>Redirects</h3><ul>")
            for hop in target.redirects:
                parts.append(
                    f"<li><code>{_escape_html(hop.status_code)}</code> "
                    f"<code>{_escape_html(hop.from_url)}</code> &rarr; "
                    f"<code>{_escape_html(hop.to_url)}</code></li>"
                )
            parts.append("</ul>")
        if target.findings:
            parts.append(
                "<h3>Findings</h3><table><thead><tr><th>Severity</th><th>Check</th><th>Title</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>"
            )
            for f in target.findings:
                parts.append(
                    f"<tr><td class=\"sev-{_escape_html(f.severity)}\">{_escape_html(f.severity)}</td>"
                    f"<td><code>{_escape_html(f.check_id)}</code></td>"
                    f"<td>{_escape_html(f.title)}</td>"
                    f"<td>{_escape_html(f.evidence)}</td>"
                    f"<td>{_escape_html(f.remediation)}</td></tr>"
                )
            parts.append("</tbody></table>")
        if target.passive_paths:
            parts.append(
                "<h3>Passive Paths</h3><table><thead><tr><th>Path</th><th>Method</th><th>HTTP Status</th><th>Truncated</th><th>Error</th></tr></thead><tbody>"
            )
            for p in target.passive_paths:
                status_str = str(p.status_code) if p.status_code is not None else "N/A"
                parts.append(
                    f"<tr><td><code>/{_escape_html(p.path)}</code></td>"
                    f"<td><code>{_escape_html(p.method)}</code></td>"
                    f"<td>{_escape_html(status_str)}</td>"
                    f"<td>{_escape_html(p.truncated)}</td>"
                    f"<td>{_escape_html(p.error or '-')}</td></tr>"
                )
            parts.append("</tbody></table>")
        parts.append("</div>")

    if report.diff is not None:
        ds = report.diff["summary"]
        parts.extend(
            [
                "<div class=\"card\">",
                "<h2>Baseline Diff</h2>",
                f"<p><strong>Baseline:</strong> <code>{_escape_html(report.diff['baseline_path'])}</code> | "
                f"<strong>Summary:</strong> {_escape_html(ds['new'])} new, "
                f"{_escape_html(ds['resolved'])} resolved, {_escape_html(ds['unchanged'])} unchanged</p>",
            ]
        )
        for td in report.diff["targets"]:
            parts.append(
                f"<h3>Diff for <code>{_escape_html(td['target_url'])}</code></h3>"
                f"<p><strong>New:</strong> {len(td['new'])} | "
                f"<strong>Resolved:</strong> {len(td['resolved'])} | "
                f"<strong>Unchanged:</strong> {len(td['unchanged'])}</p>"
            )
            rows = (
                [("New", item) for item in td["new"]]
                + [("Resolved", item) for item in td["resolved"]]
                + [("Unchanged", item) for item in td["unchanged"]]
            )
            if rows:
                parts.append(
                    "<table><thead><tr><th>Change</th><th>Severity</th><th>Check</th><th>Title</th></tr></thead><tbody>"
                )
                for change_label, item in rows:
                    parts.append(
                        f"<tr><td>{_escape_html(change_label)}</td>"
                        f"<td class=\"sev-{_escape_html(item['severity'])}\">{_escape_html(item['severity'])}</td>"
                        f"<td><code>{_escape_html(item['check_id'])}</code></td>"
                        f"<td>{_escape_html(item['title'])}</td></tr>"
                    )
                parts.append("</tbody></table>")
        parts.append("</div>")

    parts.extend(["</body>", "</html>", ""])
    return "\n".join(parts)


def format_sarif(report: AuditReport) -> str:
    """Serialize AuditReport to valid SARIF v2.1.0 JSON."""
    rules_by_id: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for target in report.targets:
        uri = target.final_url or target.target_url
        for f in target.findings:
            level = _SARIF_LEVEL_MAP.get(f.severity, "note")
            if f.check_id not in rules_by_id:
                rules_by_id[f.check_id] = {
                    "id": f.check_id,
                    "name": f.check_id,
                    "shortDescription": {"text": f.title},
                    "defaultConfiguration": {"level": level},
                }
            results.append(
                {
                    "ruleId": f.check_id,
                    "level": level,
                    "message": {
                        "text": f"{f.title} | Evidence: {f.evidence} | Remediation: {f.remediation}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                            }
                        }
                    ],
                    "properties": {
                        "severity": f.severity,
                        "target_url": target.target_url,
                    },
                }
            )

    sarif_doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool,
                        "version": report.version,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
