"""Security header, Set-Cookie, TLS/redirect, info-disclosure, and passive path analyzers."""

from __future__ import annotations

import re
import urllib.parse
from html.parser import HTMLParser

from http_header_auditor.client import FetchResult, OptionsFetchResult, PassiveFetchResult
from http_header_auditor.models import Finding, PassivePathResult

PASSIVE_ALLOWLIST: tuple[tuple[str, str], ...] = (
    ("robots.txt", "GET"),
    (".well-known/security.txt", "GET"),
    (".env", "GET"),
    (".git/HEAD", "GET"),
)

_SERVER_VERSION_RE = re.compile(r"(?:/|\s)v?\d+(?:\.\d+)*", re.IGNORECASE)
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_MIN_HSTS_MAX_AGE = 31536000
_CERT_EXPIRY_WARN_DAYS = 30


def _truncate_value(value: str, limit: int = 160) -> str:
    cleaned = " ".join(value.split())
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[: limit - 3]}..."


def _parse_csp(csp: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for raw_part in csp.split(";"):
        tokens = raw_part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in directives:
            directives[name] = [t.lower() for t in tokens[1:]]
    return directives


def analyze_headers(headers: dict[str, str], is_https: bool) -> list[Finding]:
    """Inspect the 7 required HTTP security headers with deeper v1.1.0 directive checks."""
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
                remediation="Define a restrictive Content-Security-Policy (e.g., default-src 'self'; object-src 'none').",
            )
        )
    else:
        directives = _parse_csp(csp)
        high_risk_wildcards = [
            d
            for d in ("default-src", "script-src", "object-src")
            if "*" in directives.get(d, ())
        ]
        any_wildcards = [d for d, vals in directives.items() if "*" in vals]
        has_unsafe = any(
            "'unsafe-inline'" in vals or "'unsafe-eval'" in vals
            for vals in directives.values()
        )
        missing_default = "default-src" not in directives
        missing_object = "object-src" not in directives

        if high_risk_wildcards:
            findings.append(
                Finding(
                    check_id="HDR-CSP",
                    title="Wildcard '*' in critical Content-Security-Policy directive",
                    severity="Medium",
                    evidence=f"Wildcard '*' in {', '.join(high_risk_wildcards)}: {_truncate_value(csp)}",
                    remediation="Replace '*' with explicit trusted origins or 'self'.",
                )
            )
        elif has_unsafe or missing_default or any_wildcards or (missing_object and missing_default):
            issues: list[str] = []
            if has_unsafe:
                issues.append("unsafe-inline/unsafe-eval")
            if missing_default:
                issues.append("missing default-src")
            if missing_object:
                issues.append("missing object-src")
            if any_wildcards:
                issues.append(f"wildcard '*' in {', '.join(any_wildcards)}")
            findings.append(
                Finding(
                    check_id="HDR-CSP",
                    title="Weak Content-Security-Policy configuration",
                    severity="Low",
                    evidence=f"CSP issues ({', '.join(issues)}): {_truncate_value(csp)}",
                    remediation="Avoid 'unsafe-inline'/'unsafe-eval' and '*', and define default-src 'self' and object-src 'none'.",
                )
            )
        else:
            note = " (consider adding object-src 'none')" if missing_object else ""
            findings.append(
                Finding(
                    check_id="HDR-CSP",
                    title="Content-Security-Policy header present",
                    severity="Info",
                    evidence=f"Content-Security-Policy: {_truncate_value(csp)}{note}",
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
        else:
            match = _HSTS_MAX_AGE_RE.search(hsts)
            max_age = int(match.group(1)) if match else None
            tokens = {t.strip().lower() for t in hsts.split(";") if t.strip()}
            has_subdomains = "includesubdomains" in tokens
            has_preload = "preload" in tokens

            if max_age is None or max_age == 0:
                findings.append(
                    Finding(
                        check_id="HDR-HSTS",
                        title="Strict-Transport-Security disabled or missing max-age",
                        severity="Medium",
                        evidence=f"Strict-Transport-Security: {_truncate_value(hsts)}",
                        remediation="Set max-age to at least 31536000 seconds.",
                    )
                )
            elif max_age < _MIN_HSTS_MAX_AGE:
                findings.append(
                    Finding(
                        check_id="HDR-HSTS",
                        title="Short Strict-Transport-Security max-age",
                        severity="Low",
                        evidence=f"HSTS max-age={max_age} (< {_MIN_HSTS_MAX_AGE}): {_truncate_value(hsts)}",
                        remediation="Increase max-age to at least 31536000 (1 year) and include includeSubDomains.",
                    )
                )
            elif not has_subdomains:
                findings.append(
                    Finding(
                        check_id="HDR-HSTS",
                        title="Strict-Transport-Security missing includeSubDomains",
                        severity="Low",
                        evidence=f"Strict-Transport-Security: {_truncate_value(hsts)}",
                        remediation="Add includeSubDomains (and optionally preload) if all subdomains support HTTPS.",
                    )
                )
            else:
                preload_note = "" if has_preload else " (preload not set)"
                findings.append(
                    Finding(
                        check_id="HDR-HSTS",
                        title="Strict-Transport-Security header present",
                        severity="Info",
                        evidence=f"Strict-Transport-Security: {_truncate_value(hsts)}{preload_note}",
                        remediation="Consider adding preload if eligible for browser HSTS preload lists.",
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

    # 7. Access-Control-Allow-Origin (+ Access-Control-Allow-Credentials)
    acao = lower_headers.get("access-control-allow-origin")
    acac = lower_headers.get("access-control-allow-credentials", "").strip().lower()
    if acao is not None:
        if acao.strip() == "*" and acac == "true":
            findings.append(
                Finding(
                    check_id="HDR-CORS",
                    title="Wildcard Access-Control-Allow-Origin paired with Access-Control-Allow-Credentials",
                    severity="High",
                    evidence="Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.",
                    remediation="Never combine wildcard ACAO with Allow-Credentials; reflect only explicitly allowlisted origins.",
                )
            )
        elif acao.strip() == "*":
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

    # Permissions-Policy
    perm_policy = headers.get("permissions-policy")
    if not perm_policy:
        findings.append(
            Finding(
                check_id="HDR-PP",
                title="Missing Permissions-Policy header",
                severity="Low",
                evidence="Permissions-Policy header not present.",
                remediation="Set a restrictive Permissions-Policy header to disable unused browser features (e.g., camera=(), microphone=(), geolocation=()).",
            )
        )
    elif "=*" in perm_policy.replace(" ", "") or "(*)" in perm_policy.replace(" ", ""):
        findings.append(
            Finding(
                check_id="HDR-PP",
                title="Permissive wildcard in Permissions-Policy",
                severity="Low",
                evidence=f"Permissions-Policy: {_truncate_value(perm_policy)}",
                remediation="Avoid wildcard '*' allowances in Permissions-Policy; restrict features to 'self' or explicit origins.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-PP",
                title="Permissions-Policy header present",
                severity="Info",
                evidence=f"Permissions-Policy: {_truncate_value(perm_policy)}",
                remediation="Review feature directives periodically to keep them minimal.",
            )
        )

    # Cross-Origin-Opener-Policy (COOP)
    coop = headers.get("cross-origin-opener-policy")
    if not coop:
        findings.append(
            Finding(
                check_id="HDR-COOP",
                title="Missing Cross-Origin-Opener-Policy (COOP) header",
                severity="Low",
                evidence="Cross-Origin-Opener-Policy header not present.",
                remediation="Set Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups) to isolate browsing contexts.",
            )
        )
    elif coop.strip().lower() in {"same-origin", "same-origin-allow-popups"}:
        findings.append(
            Finding(
                check_id="HDR-COOP",
                title="Cross-Origin-Opener-Policy configured",
                severity="Info",
                evidence=f"Cross-Origin-Opener-Policy: {_truncate_value(coop)}",
                remediation="No action needed unless stricter same-origin isolation is required.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-COOP",
                title="Weak Cross-Origin-Opener-Policy value",
                severity="Low",
                evidence=f"Cross-Origin-Opener-Policy: {_truncate_value(coop)}",
                remediation="Use 'same-origin' or 'same-origin-allow-popups' for effective window isolation.",
            )
        )

    # Cross-Origin-Embedder-Policy (COEP)
    coep = headers.get("cross-origin-embedder-policy")
    if not coep:
        findings.append(
            Finding(
                check_id="HDR-COEP",
                title="Missing Cross-Origin-Embedder-Policy (COEP) header",
                severity="Low",
                evidence="Cross-Origin-Embedder-Policy header not present.",
                remediation="Consider setting Cross-Origin-Embedder-Policy: require-corp or credentialless for cross-origin isolation.",
            )
        )
    elif coep.strip().lower() in {"require-corp", "credentialless"}:
        findings.append(
            Finding(
                check_id="HDR-COEP",
                title="Cross-Origin-Embedder-Policy configured",
                severity="Info",
                evidence=f"Cross-Origin-Embedder-Policy: {_truncate_value(coep)}",
                remediation="No action needed.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-COEP",
                title="Weak Cross-Origin-Embedder-Policy value",
                severity="Low",
                evidence=f"Cross-Origin-Embedder-Policy: {_truncate_value(coep)}",
                remediation="Use 'require-corp' or 'credentialless' when enabling cross-origin isolation.",
            )
        )

    # Cross-Origin-Resource-Policy (CORP)
    corp = headers.get("cross-origin-resource-policy")
    if not corp:
        findings.append(
            Finding(
                check_id="HDR-CORP",
                title="Missing Cross-Origin-Resource-Policy (CORP) header",
                severity="Low",
                evidence="Cross-Origin-Resource-Policy header not present.",
                remediation="Set Cross-Origin-Resource-Policy: same-origin or same-site to protect resources from unintended cross-origin reads.",
            )
        )
    elif corp.strip().lower() in {"same-origin", "same-site", "cross-origin"}:
        findings.append(
            Finding(
                check_id="HDR-CORP",
                title="Cross-Origin-Resource-Policy configured",
                severity="Info",
                evidence=f"Cross-Origin-Resource-Policy: {_truncate_value(corp)}",
                remediation="Confirm the selected CORP policy matches intended resource sharing.",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="HDR-CORP",
                title="Unrecognized Cross-Origin-Resource-Policy value",
                severity="Low",
                evidence=f"Cross-Origin-Resource-Policy: {_truncate_value(corp)}",
                remediation="Use one of: same-origin, same-site, or cross-origin.",
            )
        )

    return findings


def analyze_info_disclosure(headers: dict[str, str]) -> list[Finding]:
    """Flag leaky server/framework/proxy version headers."""
    findings: list[Finding] = []
    lower_headers = {k.lower(): v for k, v in headers.items()}

    server = lower_headers.get("server")
    if server and _SERVER_VERSION_RE.search(server):
        findings.append(
            Finding(
                check_id="HDR-INFO-SERVER",
                title="Server header discloses version details",
                severity="Low",
                evidence=f"Server: {_truncate_value(server)}",
                remediation="Suppress or minimize version numbers in the Server response header.",
            )
        )

    powered_by = lower_headers.get("x-powered-by")
    if powered_by:
        findings.append(
            Finding(
                check_id="HDR-INFO-POWERED-BY",
                title="X-Powered-By header discloses technology stack",
                severity="Low",
                evidence=f"X-Powered-By: {_truncate_value(powered_by)}",
                remediation="Remove the X-Powered-By header in web server or framework configuration.",
            )
        )

    aspnet = lower_headers.get("x-aspnet-version")
    if aspnet:
        findings.append(
            Finding(
                check_id="HDR-INFO-ASPNET",
                title="X-AspNet-Version header discloses framework version",
                severity="Low",
                evidence=f"X-AspNet-Version: {_truncate_value(aspnet)}",
                remediation="Disable X-AspNet-Version header emission in application configuration.",
            )
        )

    via = lower_headers.get("via")
    if via:
        findings.append(
            Finding(
                check_id="HDR-INFO-VIA",
                title="Via header discloses upstream proxy details",
                severity="Info",
                evidence=f"Via: {_truncate_value(via)}",
                remediation="Consider stripping internal proxy hostnames/versions from Via headers.",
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
    """Produce findings for TLS errors, rich TLS metadata, HTTP->HTTPS redirects, and plain HTTP."""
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

    if fetch.is_https and fetch.tls_details:
        proto = fetch.tls_details.get("protocol") or "unknown"
        cipher = fetch.tls_details.get("cipher") or "unknown"
        not_after = fetch.tls_details.get("not_after") or "unknown"
        issuer = fetch.tls_details.get("issuer") or "unknown"
        sans = fetch.tls_details.get("sans") or []
        findings.append(
            Finding(
                check_id="TLS-INFO",
                title="TLS connection metadata observed",
                severity="Info",
                evidence=(
                    f"Protocol={proto}, Cipher={cipher}, Issuer={_truncate_value(str(issuer))}, "
                    f"Expires={not_after}, SANs={len(sans)}"
                ),
                remediation="Ensure modern TLS (1.2/1.3) and automated certificate renewal.",
            )
        )
        days_remaining = fetch.tls_details.get("days_remaining")
        if isinstance(days_remaining, int):
            if days_remaining < 0:
                findings.append(
                    Finding(
                        check_id="TLS-CERT-EXPIRY",
                        title="TLS certificate has expired",
                        severity="High",
                        evidence=f"Certificate expired ({days_remaining} days remaining; notAfter={not_after}).",
                        remediation="Renew and deploy a valid TLS certificate immediately.",
                    )
                )
            elif days_remaining <= _CERT_EXPIRY_WARN_DAYS:
                findings.append(
                    Finding(
                        check_id="TLS-CERT-EXPIRY",
                        title="TLS certificate expiring soon",
                        severity="Medium",
                        evidence=f"Certificate expires in {days_remaining} days (notAfter={not_after}).",
                        remediation="Renew the TLS certificate before expiration.",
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


def analyze_http_options(opt: OptionsFetchResult) -> list[Finding]:
    """Inspect advertised HTTP methods from an OPTIONS Allow header."""
    if opt.error is not None:
        return [
            Finding(
                check_id="HDR-METHODS",
                title="OPTIONS method probe failed",
                severity="Info",
                evidence=f"OPTIONS probe failed: {_truncate_value(opt.error)}",
                remediation="Verify target reachability if HTTP method auditing is required.",
            )
        ]

    if not opt.allow_header:
        status_note = f"HTTP {opt.status_code}" if opt.status_code is not None else "HTTP response"
        return [
            Finding(
                check_id="HDR-METHODS",
                title="No Allow header advertised on OPTIONS response",
                severity="Info",
                evidence=f"OPTIONS returned {status_note} without an Allow header.",
                remediation="No action needed.",
            )
        ]

    methods = {m.strip().upper() for m in opt.allow_header.split(",") if m.strip()}
    findings: list[Finding] = []
    if "TRACE" in methods:
        findings.append(
            Finding(
                check_id="HDR-METHODS-TRACE",
                title="HTTP TRACE method advertised",
                severity="Medium",
                evidence=f"Allow: {_truncate_value(opt.allow_header)}",
                remediation="Disable the TRACE HTTP method on the web server/proxy.",
            )
        )
    risky_write = sorted(methods & {"PUT", "DELETE"})
    if risky_write:
        findings.append(
            Finding(
                check_id="HDR-METHODS-RISKY",
                title="Potentially risky HTTP methods advertised",
                severity="Low",
                evidence=f"Allow includes {', '.join(risky_write)}: {_truncate_value(opt.allow_header)}",
                remediation="Restrict PUT/DELETE methods to authenticated, authorized API endpoints only.",
            )
        )
    if not findings:
        findings.append(
            Finding(
                check_id="HDR-METHODS",
                title="Advertised HTTP methods appear safe",
                severity="Info",
                evidence=f"Allow: {_truncate_value(opt.allow_header)}",
                remediation="No action needed.",
            )
        )
    return findings


class _SRIHTMLParser(HTMLParser):
    """Collect external script and stylesheet tags missing SRI attributes."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.resources: list[tuple[str, str, bool]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}
        has_integrity = bool(attr_map.get("integrity"))
        if tag_lower == "script":
            src = attr_map.get("src", "")
            if src:
                self.resources.append(("script", src, has_integrity))
        elif tag_lower == "link":
            rel_tokens = {tok.lower() for tok in attr_map.get("rel", "").split()}
            href = attr_map.get("href", "")
            if "stylesheet" in rel_tokens and href:
                self.resources.append(("stylesheet", href, has_integrity))


def analyze_sri(headers: dict[str, str], body_bytes: bytes, final_url: str) -> list[Finding]:
    """Check cross-origin script and stylesheet tags for Subresource Integrity (SRI)."""
    if not body_bytes or not final_url:
        return []
    content_type = headers.get("content-type", "").lower()
    if "text/html" not in content_type:
        return []

    base_parsed = urllib.parse.urlsplit(final_url)
    base_origin = (base_parsed.scheme.lower(), base_parsed.netloc.lower())

    parser = _SRIHTMLParser()
    try:
        parser.feed(body_bytes.decode("utf-8", errors="replace"))
        parser.close()
    except Exception:
        return []

    missing_scripts: list[str] = []
    missing_styles: list[str] = []

    for kind, ref, has_integrity in parser.resources:
        resolved = urllib.parse.urljoin(final_url, ref)
        parsed = urllib.parse.urlsplit(resolved)
        if parsed.scheme.lower() not in {"http", "https"}:
            continue
        if (parsed.scheme.lower(), parsed.netloc.lower()) == base_origin:
            continue
        if not has_integrity:
            if kind == "script":
                missing_scripts.append(resolved)
            else:
                missing_styles.append(resolved)

    findings: list[Finding] = []
    if missing_scripts:
        sample = ", ".join(_truncate_value(u, 80) for u in missing_scripts[:3])
        findings.append(
            Finding(
                check_id="SRI-SCRIPT",
                title="External script(s) missing Subresource Integrity (SRI)",
                severity="Medium",
                evidence=f"{len(missing_scripts)} cross-origin <script> tag(s) without integrity attribute (e.g., {sample}).",
                remediation='Add an integrity="sha384-..." hash and crossorigin="anonymous" attribute to external scripts.',
            )
        )
    if missing_styles:
        sample = ", ".join(_truncate_value(u, 80) for u in missing_styles[:3])
        findings.append(
            Finding(
                check_id="SRI-STYLE",
                title="External stylesheet(s) missing Subresource Integrity (SRI)",
                severity="Low",
                evidence=f"{len(missing_styles)} cross-origin stylesheet(s) without integrity attribute (e.g., {sample}).",
                remediation='Add an integrity="sha384-..." hash and crossorigin="anonymous" attribute to external stylesheets.',
            )
        )
    return findings
