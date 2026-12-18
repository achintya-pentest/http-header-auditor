"""HTTP/HTTPS client with strict scheme validation, manual redirects, and bounded reads."""

from __future__ import annotations

import http.client
import socket
import ssl
import urllib.parse
from dataclasses import dataclass, field

from http_header_auditor.models import RedirectHop

MAX_BODY_BYTES = 65536  # 64 KiB cap (DEC-04)
ALLOWED_SCHEMES = frozenset({"http", "https"})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DEFAULT_USER_AGENT = "http-header-auditor/1.0"


@dataclass
class FetchResult:
    """Result of fetching a target URL with redirect and TLS tracking."""

    target_url: str
    final_url: str
    status_code: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    set_cookies: list[str] = field(default_factory=list)
    redirects: list[RedirectHop] = field(default_factory=list)
    http_to_https_redirect: bool = False
    is_https: bool = False
    tls_error: str | None = None
    error: str | None = None


@dataclass
class PassiveFetchResult:
    """Result of probing a single allowlisted passive path."""

    path: str
    method: str
    status_code: int | None = None
    body_bytes: bytes = b""
    truncated: bool = False
    error: str | None = None


def validate_http_url(raw_url: str) -> str:
    """Validate that a URL is well-formed and uses http or https with a host."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"URL contains whitespace: {cleaned!r}")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(
            f"Unsupported URL scheme {parsed.scheme!r}; only http and https are allowed."
        )
    if not parsed.netloc or not parsed.hostname:
        raise ValueError(f"URL is missing a valid host: {cleaned!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL must not contain embedded credentials (userinfo).")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"URL has an invalid port: {cleaned!r}") from exc

    return cleaned


def _read_bounded(resp: http.client.HTTPResponse, max_bytes: int = MAX_BODY_BYTES) -> tuple[bytes, bool]:
    """Read at most max_bytes from an HTTPResponse without stalling on large payloads."""
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        return data[:max_bytes], True
    return data, False


def _request_path(parsed: urllib.parse.SplitResult) -> str:
    path = parsed.path or "/"
    if parsed.query:
        return f"{path}?{parsed.query}"
    return path


def _open_connection(
    parsed: urllib.parse.SplitResult, timeout: float
) -> http.client.HTTPConnection:
    host = parsed.hostname
    assert host is not None
    port = parsed.port
    if parsed.scheme.lower() == "https":
        context = ssl.create_default_context()
        return http.client.HTTPSConnection(
            host, port=port, timeout=timeout, context=context
        )
    return http.client.HTTPConnection(host, port=port, timeout=timeout)


def fetch_target(
    url: str, timeout: float = 5.0, max_redirects: int = 5
) -> FetchResult:
    """Fetch target URL using a manual redirect loop with per-hop scheme checks."""
    current_url = validate_http_url(url)
    redirects: list[RedirectHop] = []
    http_to_https = False

    for _ in range(max_redirects + 1):
        parsed = urllib.parse.urlsplit(current_url)
        is_https = parsed.scheme.lower() == "https"
        conn: http.client.HTTPConnection | None = None
        try:
            conn = _open_connection(parsed, timeout=timeout)
            conn.request(
                "GET",
                _request_path(parsed),
                headers={
                    "User-Agent": DEFAULT_USER_AGENT,
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            # Drain at most MAX_BODY_BYTES so connection closes cleanly without stalling.
            _read_bounded(resp, MAX_BODY_BYTES)
            headers_lower = {k.lower(): v for k, v in resp.getheaders()}
            set_cookies = resp.headers.get_all("Set-Cookie") or []
            status_code = resp.status
        except (ssl.SSLError, ssl.CertificateError) as exc:
            return FetchResult(
                target_url=url,
                final_url=current_url,
                redirects=redirects,
                http_to_https_redirect=http_to_https,
                is_https=is_https,
                tls_error=str(exc),
                error=f"TLS/certificate error: {exc}",
            )
        except (socket.timeout, TimeoutError):
            return FetchResult(
                target_url=url,
                final_url=current_url,
                redirects=redirects,
                http_to_https_redirect=http_to_https,
                is_https=is_https,
                error=f"Request timed out after {timeout}s",
            )
        except (http.client.HTTPException, OSError, ValueError) as exc:
            return FetchResult(
                target_url=url,
                final_url=current_url,
                redirects=redirects,
                http_to_https_redirect=http_to_https,
                is_https=is_https,
                error=f"Connection error: {exc}",
            )
        finally:
            if conn is not None:
                conn.close()

        location = headers_lower.get("location")
        if status_code in REDIRECT_STATUSES and location:
            if len(redirects) >= max_redirects:
                return FetchResult(
                    target_url=url,
                    final_url=current_url,
                    status_code=status_code,
                    headers=headers_lower,
                    set_cookies=set_cookies,
                    redirects=redirects,
                    http_to_https_redirect=http_to_https,
                    is_https=is_https,
                    error=f"Exceeded maximum redirects ({max_redirects})",
                )
            resolved = urllib.parse.urljoin(current_url, location.strip())
            try:
                next_url = validate_http_url(resolved)
            except ValueError as exc:
                return FetchResult(
                    target_url=url,
                    final_url=current_url,
                    status_code=status_code,
                    headers=headers_lower,
                    set_cookies=set_cookies,
                    redirects=redirects,
                    http_to_https_redirect=http_to_https,
                    is_https=is_https,
                    error=f"Blocked unsafe or invalid redirect target: {exc}",
                )
            if (
                parsed.scheme.lower() == "http"
                and urllib.parse.urlsplit(next_url).scheme.lower() == "https"
            ):
                http_to_https = True
            redirects.append(
                RedirectHop(
                    status_code=status_code,
                    from_url=current_url,
                    to_url=next_url,
                )
            )
            current_url = next_url
            continue

        return FetchResult(
            target_url=url,
            final_url=current_url,
            status_code=status_code,
            headers=headers_lower,
            set_cookies=set_cookies,
            redirects=redirects,
            http_to_https_redirect=http_to_https,
            is_https=is_https,
        )

    return FetchResult(
        target_url=url,
        final_url=current_url,
        redirects=redirects,
        http_to_https_redirect=http_to_https,
        is_https=urllib.parse.urlsplit(current_url).scheme.lower() == "https",
        error=f"Exceeded maximum redirects ({max_redirects})",
    )


def fetch_passive_path(
    base_url: str,
    path: str,
    timeout: float = 5.0,
    method: str = "GET",
) -> PassiveFetchResult:
    """Probe a single allowlisted passive path using read-only GET or HEAD."""
    method_upper = method.upper()
    if method_upper not in {"GET", "HEAD"}:
        raise ValueError(f"Unsupported passive probe method: {method!r}")

    clean_base = validate_http_url(base_url)
    normalized_path = path.lstrip("/")
    target = urllib.parse.urljoin(clean_base, f"/{normalized_path}")
    parsed = urllib.parse.urlsplit(target)
    conn: http.client.HTTPConnection | None = None
    try:
        conn = _open_connection(parsed, timeout=timeout)
        conn.request(
            method_upper,
            _request_path(parsed),
            headers={
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept": "*/*",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        if method_upper == "HEAD":
            body_bytes, truncated = b"", False
        else:
            body_bytes, truncated = _read_bounded(resp, MAX_BODY_BYTES)
        return PassiveFetchResult(
            path=normalized_path,
            method=method_upper,
            status_code=resp.status,
            body_bytes=body_bytes,
            truncated=truncated,
        )
    except (ssl.SSLError, ssl.CertificateError) as exc:
        return PassiveFetchResult(
            path=normalized_path,
            method=method_upper,
            error=f"TLS error: {exc}",
        )
    except (socket.timeout, TimeoutError):
        return PassiveFetchResult(
            path=normalized_path,
            method=method_upper,
            error=f"Timed out after {timeout}s",
        )
    except (http.client.HTTPException, OSError, ValueError) as exc:
        return PassiveFetchResult(
            path=normalized_path,
            method=method_upper,
            error=f"Connection error: {exc}",
        )
    finally:
        if conn is not None:
            conn.close()
