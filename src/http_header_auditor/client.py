"""HTTP/HTTPS client with strict scheme validation, manual redirects, SSRF guard, and TLS capture."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from http_header_auditor.models import RedirectHop

MAX_BODY_BYTES = 65536  # 64 KiB cap (DEC-04)
ALLOWED_SCHEMES = frozenset({"http", "https"})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DEFAULT_USER_AGENT = "http-header-auditor/1.1"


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
    tls_details: dict[str, Any] = field(default_factory=dict)
    body_bytes: bytes = b""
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


@dataclass
class OptionsFetchResult:
    """Result of a read-only OPTIONS request to inspect advertised HTTP methods."""

    status_code: int | None = None
    allow_header: str | None = None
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


def _is_disallowed_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return True if IP is loopback, private, link-local, multicast, reserved, or unspecified."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if _is_disallowed_ip(ip_obj.ipv4_mapped):
            return True
    return (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _ensure_public_host(hostname: str, port: int | None) -> str:
    """Resolve all addresses for hostname, block non-public IPs, and return first validated IP."""
    target_port = port if port is not None else 80
    try:
        addr_infos = socket.getaddrinfo(hostname, target_port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve host {hostname!r}: {exc}") from exc

    if not addr_infos:
        raise ValueError(f"Host {hostname!r} resolved to no addresses.")

    first_ip: str | None = None
    for info in addr_infos:
        raw_ip = info[4][0].split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ValueError(f"Invalid resolved IP {raw_ip!r} for host {hostname!r}") from exc
        if _is_disallowed_ip(ip_obj):
            raise ValueError(
                f"Blocked non-public IP address {ip_obj} for host {hostname!r} (--no-private-ips)."
            )
        if first_ip is None:
            first_ip = str(ip_obj)

    assert first_ip is not None
    return first_ip


def _extract_tls_details(conn: http.client.HTTPConnection) -> dict[str, Any]:
    """Extract protocol, cipher, expiry, issuer, and SANs from an active SSLSocket."""
    sock = getattr(conn, "sock", None)
    if sock is None:
        return {}

    details: dict[str, Any] = {}
    if hasattr(sock, "version"):
        details["protocol"] = sock.version()
    if hasattr(sock, "cipher"):
        cipher_info = sock.cipher()
        if cipher_info:
            details["cipher"] = cipher_info[0]
    if hasattr(sock, "getpeercert"):
        cert = sock.getpeercert() or {}
        not_after_raw = cert.get("notAfter")
        if isinstance(not_after_raw, str):
            try:
                expiry_ts = ssl.cert_time_to_seconds(not_after_raw)
                expiry_dt = datetime.fromtimestamp(expiry_ts, tz=timezone.utc)
                now_dt = datetime.now(timezone.utc)
                days_remaining = int((expiry_dt - now_dt).total_seconds() // 86400)
                details["not_after"] = expiry_dt.isoformat()
                details["days_remaining"] = days_remaining
            except ValueError:
                details["not_after"] = not_after_raw

        issuer_rdns = cert.get("issuer")
        if issuer_rdns:
            parts = [
                f"{k}={v}"
                for rdn in issuer_rdns
                for k, v in rdn
                if k in {"commonName", "organizationName"}
            ]
            details["issuer"] = ", ".join(parts) if parts else str(issuer_rdns)

        sans = [
            val
            for kind, val in cert.get("subjectAltName", ())
            if kind in {"DNS", "IP Address"}
        ]
        details["sans"] = sans

    return details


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


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to a validated IP while preserving SNI server_hostname."""

    def __init__(
        self,
        connect_host: str,
        server_hostname: str,
        port: int | None = None,
        timeout: float = 5.0,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(connect_host, port=port, timeout=timeout, context=context)
        self._server_hostname = server_hostname

    def connect(self) -> None:
        sock = self._create_connection(
            (self.host, self.port), self.timeout, self.source_address
        )
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
        self.sock = self._context.wrap_socket(
            sock, server_hostname=self._server_hostname
        )


def _open_connection(
    parsed: urllib.parse.SplitResult,
    timeout: float,
    connect_host: str | None = None,
) -> http.client.HTTPConnection:
    host = parsed.hostname
    assert host is not None
    target_host = connect_host if connect_host is not None else host
    port = parsed.port
    if parsed.scheme.lower() == "https":
        context = ssl.create_default_context()
        if connect_host is not None:
            return _PinnedHTTPSConnection(
                target_host,
                server_hostname=host,
                port=port,
                timeout=timeout,
                context=context,
            )
        return http.client.HTTPSConnection(
            target_host, port=port, timeout=timeout, context=context
        )
    return http.client.HTTPConnection(target_host, port=port, timeout=timeout)


def fetch_target(
    url: str,
    timeout: float = 5.0,
    max_redirects: int = 5,
    block_private_ips: bool = False,
) -> FetchResult:
    """Fetch target URL using a manual redirect loop with per-hop scheme and optional IP checks."""
    current_url = validate_http_url(url)
    redirects: list[RedirectHop] = []
    http_to_https = False

    for _ in range(max_redirects + 1):
        parsed = urllib.parse.urlsplit(current_url)
        is_https = parsed.scheme.lower() == "https"
        conn: http.client.HTTPConnection | None = None
        try:
            pinned_ip: str | None = None
            if block_private_ips and parsed.hostname is not None:
                pinned_ip = _ensure_public_host(parsed.hostname, parsed.port)
            if pinned_ip is not None:
                conn = _open_connection(parsed, timeout=timeout, connect_host=pinned_ip)
            else:
                conn = _open_connection(parsed, timeout=timeout)
            req_headers = {
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept": "*/*",
                "Connection": "close",
            }
            if pinned_ip is not None and parsed.netloc:
                req_headers["Host"] = parsed.netloc
            conn.request(
                "GET",
                _request_path(parsed),
                headers=req_headers,
            )
            resp = conn.getresponse()
            tls_details = _extract_tls_details(conn) if is_https else {}
            body_bytes, _ = _read_bounded(resp, MAX_BODY_BYTES)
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
                    tls_details=tls_details,
                    error=f"Exceeded maximum redirects ({max_redirects})",
                )
            resolved = urllib.parse.urljoin(current_url, location.strip())
            try:
                next_url = validate_http_url(resolved)
                if block_private_ips:
                    next_parsed = urllib.parse.urlsplit(next_url)
                    if next_parsed.hostname is not None:
                        _ensure_public_host(next_parsed.hostname, next_parsed.port)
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
                    tls_details=tls_details,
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
            tls_details=tls_details,
            body_bytes=body_bytes,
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
    block_private_ips: bool = False,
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
        pinned_ip: str | None = None
        if block_private_ips and parsed.hostname is not None:
            pinned_ip = _ensure_public_host(parsed.hostname, parsed.port)
        if pinned_ip is not None:
            conn = _open_connection(parsed, timeout=timeout, connect_host=pinned_ip)
        else:
            conn = _open_connection(parsed, timeout=timeout)
        req_headers = {
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "*/*",
            "Connection": "close",
        }
        if pinned_ip is not None and parsed.netloc:
            req_headers["Host"] = parsed.netloc
        conn.request(
            method_upper,
            _request_path(parsed),
            headers=req_headers,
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


def fetch_http_options(
    target_url: str,
    timeout: float = 5.0,
    block_private_ips: bool = False,
) -> OptionsFetchResult:
    """Send a read-only OPTIONS request to inspect advertised HTTP methods in Allow."""
    clean_url = validate_http_url(target_url)
    parsed = urllib.parse.urlsplit(clean_url)
    conn: http.client.HTTPConnection | None = None
    try:
        pinned_ip: str | None = None
        if block_private_ips and parsed.hostname is not None:
            pinned_ip = _ensure_public_host(parsed.hostname, parsed.port)
        if pinned_ip is not None:
            conn = _open_connection(parsed, timeout=timeout, connect_host=pinned_ip)
        else:
            conn = _open_connection(parsed, timeout=timeout)
        req_headers = {
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "*/*",
            "Connection": "close",
        }
        if pinned_ip is not None and parsed.netloc:
            req_headers["Host"] = parsed.netloc
        conn.request(
            "OPTIONS",
            _request_path(parsed),
            headers=req_headers,
        )
        resp = conn.getresponse()
        _read_bounded(resp, MAX_BODY_BYTES)
        headers_lower = {k.lower(): v for k, v in resp.getheaders()}
        return OptionsFetchResult(
            status_code=resp.status,
            allow_header=headers_lower.get("allow"),
        )
    except (ssl.SSLError, ssl.CertificateError) as exc:
        return OptionsFetchResult(error=f"TLS error: {exc}")
    except (socket.timeout, TimeoutError):
        return OptionsFetchResult(error=f"Timed out after {timeout}s")
    except (http.client.HTTPException, OSError, ValueError) as exc:
        return OptionsFetchResult(error=f"Connection error: {exc}")
    finally:
        if conn is not None:
            conn.close()
