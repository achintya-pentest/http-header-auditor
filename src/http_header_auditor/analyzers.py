"""Security header, Set-Cookie, TLS/redirect, and passive path analyzers."""

from __future__ import annotations

from http_header_auditor.client import FetchResult, PassiveFetchResult
from http_header_auditor.models import Finding, PassivePathResult

PASSIVE_ALLOWLIST: tuple[tuple[str, str], ...] = (
    ("robots.txt", "GET"),
    (".well-known/security.txt", "GET"),
    (".env", "GET"),
    (".git/HEAD", "GET"),
)


def _truncate_value(value: str, limit: int = 160) -> str:
    cleaned = " ".join(value.split())
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[: limit - 3]}..."


def analyze_headers(headers: dict[str, str], is_https: bool) -> list[Finding]:
    """Inspect the 7 required HTTP security headers."""
    findings: list[Finding] = []
    lower_headers = {k.lower(): v for k, v in headers.items()}

    # 1. Content-Security-Policy
    csp = lower_headers.get("content-security-policy")
    if not csp:
        findings.append(
            Finding(
                check_id="HDR-CSP",
                title="Missing Content-Security-Policy header",
                severity="Medium",
                evidence="Content-Security-Policy header not present.",
                remediation="Define a restrictive Content-Security-Policy (e.g., default-src 'self').",
            )
        )
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        findings.append(
            Finding(
                check_id="HDR-CSP",
                title="Permissive Content-Security-Policy directives",
                severity="Low",
                evidence=f"CSP contains unsafe directive: {_truncate_value(csp)}",
                remediation="Remove 'unsafe-inline' and 'unsafe-eval'; use nonces or hashes.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-CSP",
                title="Content-Security-Policy header present",
                severity="Info",
                evidence=f"Content-Security-Policy: {_truncate_value(csp)}",
                remediation="Review directives periodically to keep policy least-privilege.",
            )
        )

    # 2. Strict-Transport-Security
    hsts = lower_headers.get("strict-transport-security")
    if is_https:
        if not hsts:
            findings.append(
                Finding(
                    check_id="HDR-HSTS",
                    title="Missing Strict-Transport-Security header",
                    severity="Medium",
                    evidence="Strict-Transport-Security header not present on HTTPS response.",
                    remediation="Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                )
            )
        elif "max-age=0" in hsts.lower().replace(" ", ""):
            findings.append(
                Finding(
                    check_id="HDR-HSTS",
                    title="Strict-Transport-Security disabled (max-age=0)",
                    severity="Medium",
                    evidence=f"Strict-Transport-Security: {_truncate_value(hsts)}",
                    remediation="Set max-age to at least 31536000 seconds.",
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="HDR-HSTS",
                    title="Strict-Transport-Security header present",
                    severity="Info",
                    evidence=f"Strict-Transport-Security: {_truncate_value(hsts)}",
                    remediation="Ensure includeSubDomains is set if all subdomains support HTTPS.",
                )
            )
    else:
        findings.append(
            Finding(
                check_id="HDR-HSTS",
                title="Strict-Transport-Security not applicable over plain HTTP",
                severity="Info",
                evidence="Final response was served over HTTP; browsers ignore HSTS on HTTP.",
                remediation="Serve the application over HTTPS and enable Strict-Transport-Security.",
            )
        )

    # 3. X-Content-Type-Options
    xcto = lower_headers.get("x-content-type-options")
    if not xcto:
        findings.append(
            Finding(
                check_id="HDR-XCTO",
                title="Missing X-Content-Type-Options header",
                severity="Low",
                evidence="X-Content-Type-Options header not present.",
                remediation="Set X-Content-Type-Options: nosniff.",
            )
        )
    elif xcto.strip().lower() != "nosniff":
        findings.append(
            Finding(
                check_id="HDR-XCTO",
                title="Unexpected X-Content-Type-Options value",
                severity="Low",
                evidence=f"X-Content-Type-Options: {_truncate_value(xcto)}",
                remediation="Set X-Content-Type-Options: nosniff.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-XCTO",
                title="X-Content-Type-Options properly configured",
                severity="Info",
                evidence="X-Content-Type-Options: nosniff",
                remediation="No action needed.",
            )
        )

    # 4. X-Frame-Options
    xfo = lower_headers.get("x-frame-options")
    has_frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
    if not xfo:
        if has_frame_ancestors:
            findings.append(
                Finding(
                    check_id="HDR-XFO",
                    title="X-Frame-Options omitted (covered by CSP frame-ancestors)",
                    severity="Info",
                    evidence="CSP frame-ancestors is present.",
                    remediation="Optionally add X-Frame-Options: DENY or SAMEORIGIN for legacy clients.",
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="HDR-XFO",
                    title="Missing X-Frame-Options header",
                    severity="Medium",
                    evidence="Neither X-Frame-Options nor CSP frame-ancestors is present.",
                    remediation="Set X-Frame-Options: DENY (or SAMEORIGIN) and/or CSP frame-ancestors.",
                )
            )
    elif xfo.strip().upper() not in {"DENY", "SAMEORIGIN"}:
        findings.append(
            Finding(
                check_id="HDR-XFO",
                title="Non-standard X-Frame-Options value",
                severity="Low",
                evidence=f"X-Frame-Options: {_truncate_value(xfo)}",
                remediation="Use X-Frame-Options: DENY or SAMEORIGIN.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-XFO",
                title="X-Frame-Options properly configured",
                severity="Info",
                evidence=f"X-Frame-Options: {xfo.strip().upper()}",
                remediation="No action needed.",
            )
        )

    # 5. Referrer-Policy
    referrer = lower_headers.get("referrer-policy")
    weak_referrers = {"unsafe-url", "no-referrer-when-downgrade"}
    if not referrer:
        findings.append(
            Finding(
                check_id="HDR-REFERRER",
                title="Missing Referrer-Policy header",
                severity="Low",
                evidence="Referrer-Policy header not present.",
                remediation="Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
            )
        )
    elif any(w in referrer.lower() for w in weak_referrers):
        findings.append(
            Finding(
                check_id="HDR-REFERRER",
                title="Weak Referrer-Policy configuration",
                severity="Low",
                evidence=f"Referrer-Policy: {_truncate_value(referrer)}",
                remediation="Use strict-origin-when-cross-origin or no-referrer.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-REFERRER",
                title="Referrer-Policy header present",
                severity="Info",
                evidence=f"Referrer-Policy: {_truncate_value(referrer)}",
                remediation="No action needed.",
            )
        )

    # 6. Permissions-Policy
    perm = lower_headers.get("permissions-policy")
    if not perm:
        findings.append(
            Finding(
                check_id="HDR-PERMISSIONS",
                title="Missing Permissions-Policy header",
                severity="Low",
                evidence="Permissions-Policy header not present.",
                remediation="Set Permissions-Policy to disable unused browser features (e.g., geolocation=(), camera=()).",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-PERMISSIONS",
                title="Permissions-Policy header present",
                severity="Info",
                evidence=f"Permissions-Policy: {_truncate_value(perm)}",
                remediation="No action needed.",
            )
        )

    # 7. Access-Control-Allow-Origin
    acao = lower_headers.get("access-control-allow-origin")
    if acao is not None:
        if acao.strip() == "*":
            findings.append(
                Finding(
                    check_id="HDR-CORS",
                    title="Wildcard Access-Control-Allow-Origin",
                    severity="Medium",
                    evidence="Access-Control-Allow-Origin: *",
                    remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins if non-public data is served.",
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="HDR-CORS",
                    title="Access-Control-Allow-Origin restricted",
                    severity="Info",
                    evidence=f"Access-Control-Allow-Origin: {_truncate_value(acao)}",
                    remediation="Ensure allowed origin is intentional and validated.",
                )
            )
    else:
        findings.append(
            Finding(
                check_id="HDR-CORS",
                title="Access-Control-Allow-Origin not exposed",
                severity="Info",
                evidence="Access-Control-Allow-Origin header not present (default same-origin policy applies).",
                remediation="No action needed unless cross-origin access is required.",
            )
        )

    return findings


def analyze_cookies(set_cookies: list[str], is_https: bool) -> list[Finding]:
    """Inspect Set-Cookie headers for HttpOnly, Secure, and SameSite flags."""
    findings: list[Finding] = []
    for raw_cookie in set_cookies:
        parts = [part.strip() for part in raw_cookie.split(";") if part.strip()]
        if not parts:
            continue
        name_part = parts[0]
        cookie_name = name_part.split("=", 1)[0].strip() or "<unnamed>"
        attrs = [p.lower() for p in parts[1:]]

        has_httponly = "httponly" in attrs
        has_secure = "secure" in attrs
        samesite_vals = [
            a.split("=", 1)[1].strip()
            for a in attrs
            if a.startswith("samesite=") and "=" in a
        ]

        if not has_httponly:
            findings.append(
                Finding(
                    check_id="COOKIE-HTTPONLY",
                    title=f"Cookie '{cookie_name}' missing HttpOnly flag",
                    severity="Medium",
                    evidence=f"Set-Cookie for '{cookie_name}' lacks HttpOnly.",
                    remediation="Add HttpOnly attribute to prevent client-side script access.",
                )
            )

        if not has_secure:
            findings.append(
                Finding(
                    check_id="COOKIE-SECURE",
                    title=f"Cookie '{cookie_name}' missing Secure flag",
                    severity="Medium" if is_https else "Low",
                    evidence=f"Set-Cookie for '{cookie_name}' lacks Secure.",
                    remediation="Add Secure attribute so the cookie is only sent over HTTPS.",
                )
            )

        if not samesite_vals:
            findings.append(
                Finding(
                    check_id="COOKIE-SAMESITE",
                    title=f"Cookie '{cookie_name}' missing SameSite attribute",
                    severity="Low",
                    evidence=f"Set-Cookie for '{cookie_name}' lacks SameSite.",
                    remediation="Set SameSite=Lax or SameSite=Strict (or SameSite=None; Secure if cross-site required).",
                )
            )
        elif samesite_vals[0] == "none" and not has_secure:
            findings.append(
                Finding(
                    check_id="COOKIE-SAMESITE",
                    title=f"Cookie '{cookie_name}' uses SameSite=None without Secure",
                    severity="Medium",
                    evidence=f"Set-Cookie for '{cookie_name}' has SameSite=None without Secure.",
                    remediation="Add Secure whenever SameSite=None is used.",
                )
            )

    return findings


def analyze_tls_and_redirects(fetch: FetchResult) -> list[Finding]:
    """Produce findings for TLS errors, HTTP->HTTPS redirects, and plain HTTP usage."""
    findings: list[Finding] = []
    if fetch.tls_error:
        findings.append(
            Finding(
                check_id="TLS-CERT",
                title="TLS/certificate verification failed",
                severity="High",
                evidence=f"TLS error encountered: {_truncate_value(fetch.tls_error)}",
                remediation="Install a valid, trusted certificate chain and verify hostname/TLS configuration.",
            )
        )
        return findings

    if fetch.http_to_https_redirect:
        findings.append(
            Finding(
                check_id="REDIRECT-HTTPS",
                title="HTTP to HTTPS redirect observed",
                severity="Info",
                evidence=f"Redirected from {fetch.target_url} to {fetch.final_url}",
                remediation="No action needed; ensure HSTS is also enabled on the HTTPS endpoint.",
            )
        )
    elif not fetch.is_https and fetch.error is None:
        findings.append(
            Finding(
                check_id="TLS-NO-HTTPS",
                title="Target served over unencrypted HTTP without HTTPS redirect",
                severity="Medium",
                evidence=f"Final URL {fetch.final_url} uses plain HTTP.",
                remediation="Serve traffic over HTTPS and redirect HTTP requests to HTTPS.",
            )
        )

    return findings


def analyze_passive_paths(
    results: list[PassiveFetchResult],
) -> tuple[list[PassivePathResult], list[Finding]]:
    """Evaluate allowlisted passive path probes and redact sensitive bodies."""
    path_records: list[PassivePathResult] = []
    findings: list[Finding] = []

    for res in results:
        path_records.append(
            PassivePathResult(
                path=res.path,
                method=res.method,
                status_code=res.status_code,
                truncated=res.truncated,
                error=res.error,
            )
        )
        if res.error is not None:
            findings.append(
                Finding(
                    check_id=f"PATH-{res.path.upper().replace('.', '').replace('/', '-')}",
                    title=f"Passive probe error for /{res.path}",
                    severity="Info",
                    evidence=f"Probe failed: {_truncate_value(res.error)}",
                    remediation="Verify target reachability if this endpoint should be audited.",
                )
            )
            continue

        if res.path == ".env":
            if res.status_code == 200:
                findings.append(
                    Finding(
                        check_id="PATH-ENV",
                        title="Potential .env file exposed",
                        severity="High",
                        evidence="HTTP 200 returned for /.env (content redacted).",
                        remediation="Block public access to .env files and rotate any exposed credentials.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        check_id="PATH-ENV",
                        title="No .env exposure detected",
                        severity="Info",
                        evidence=f"/.env returned HTTP {res.status_code}.",
                        remediation="No action needed.",
                    )
                )
        elif res.path == ".git/HEAD":
            if res.status_code == 200:
                has_ref = b"ref:" in res.body_bytes
                severity = "High" if has_ref else "Medium"
                detail = (
                    "ref indicator detected; content redacted"
                    if has_ref
                    else "content redacted"
                )
                findings.append(
                    Finding(
                        check_id="PATH-GIT",
                        title="Potential .git/HEAD metadata exposed",
                        severity=severity,
                        evidence=f"HTTP 200 returned for /.git/HEAD ({detail}).",
                        remediation="Deny web server access to /.git/ directories.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        check_id="PATH-GIT",
                        title="No .git/HEAD exposure detected",
                        severity="Info",
                        evidence=f"/.git/HEAD returned HTTP {res.status_code}.",
                        remediation="No action needed.",
                    )
                )
        elif res.path == "robots.txt":
            findings.append(
                Finding(
                    check_id="PATH-ROBOTS",
                    title="robots.txt probe completed",
                    severity="Info",
                    evidence=f"/robots.txt returned HTTP {res.status_code}.",
                    remediation="Review robots.txt to ensure sensitive paths are not listed unnecessarily.",
                )
            )
        elif res.path == ".well-known/security.txt":
            if res.status_code == 200:
                findings.append(
                    Finding(
                        check_id="PATH-SECURITY-TXT",
                        title="security.txt present",
                        severity="Info",
                        evidence="/.well-known/security.txt returned HTTP 200.",
                        remediation="Keep vulnerability disclosure contact details up to date.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        check_id="PATH-SECURITY-TXT",
                        title="security.txt not found",
                        severity="Low",
                        evidence=f"/.well-known/security.txt returned HTTP {res.status_code}.",
                        remediation="Consider publishing /.well-known/security.txt per RFC 9116.",
                    )
                )

    return path_records, findings
