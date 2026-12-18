"""Data models for HTTP Security Header & Recon Auditor."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["High", "Medium", "Low", "Info"]

SEVERITY_ORDER: tuple[Severity, ...] = ("High", "Medium", "Low", "Info")


@dataclass(frozen=True)
class Finding:
    """Single security or informational finding for a target."""

    check_id: str
    title: str
    severity: Severity
    evidence: str
    remediation: str


@dataclass(frozen=True)
class RedirectHop:
    """Single HTTP redirect hop observed during target fetch."""

    status_code: int
    from_url: str
    to_url: str


@dataclass(frozen=True)
class PassivePathResult:
    """Result of probing a single allowlisted passive path."""

    path: str
    method: str
    status_code: int | None
    truncated: bool = False
    error: str | None = None


@dataclass
class TargetReport:
    """Complete audit result for one target URL."""

    target_url: str
    final_url: str | None
    status: Literal["ok", "error"]
    error: str | None = None
    http_status: int | None = None
    tls_info: dict[str, Any] = field(
        default_factory=lambda: {
            "is_https": False,
            "http_to_https_redirect": False,
            "tls_error": None,
        }
    )
    redirects: list[RedirectHop] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    passive_paths: list[PassivePathResult] = field(default_factory=list)


@dataclass
class AuditReport:
    """Top-level report across all audited targets."""

    tool: str
    version: str
    generated_at: str
    summary: dict[str, Any]
    targets: list[TargetReport]
    diff: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert report dataclass tree to plain JSON-serializable dict."""
        data = asdict(self)
        if data.get("diff") is None:
            data.pop("diff", None)
        return data
