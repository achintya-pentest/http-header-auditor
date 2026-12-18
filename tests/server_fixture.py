"""Local ThreadingHTTPServer fixture for offline tests."""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class MockAuditHandler(BaseHTTPRequestHandler):
    """Deterministic HTTP handler simulating headers, cookies, redirects, and passive paths."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send(
        self,
        status: int,
        body: bytes = b"ok",
        headers: dict[str, str] | None = None,
        cookies: list[str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        if cookies:
            for c in cookies:
                self.send_header("Set-Cookie", c)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self) -> None:
        self._route()

    def do_GET(self) -> None:
        self._route()

    def do_OPTIONS(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/leaky":
            self._send(200, b"", headers={"Allow": "GET, HEAD, options, trace, put, DELETE"})
        elif path == "/method-405":
            self._send(405, b"Method Not Allowed")
        else:
            self._send(200, b"", headers={"Allow": "GET, HEAD, OPTIONS"})

    def _route(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/secure":
            self._send(
                200,
                b"secure",
                headers={
                    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "strict-origin-when-cross-origin",
                    "Permissions-Policy": "geolocation=(), camera=()",
                    "Access-Control-Allow-Origin": "https://app.example.local",
                },
                cookies=["session=abc; HttpOnly; Secure; SameSite=Strict"],
            )
        elif path == "/insecure":
            self._send(
                200,
                b"insecure",
                headers={
                    "Access-Control-Allow-Origin": "*",
                },
                cookies=[
                    "sid=123",
                    "prefs=dark; SameSite=None",
                ],
            )
        elif path == "/leaky":
            self._send(
                200,
                b"leaky",
                headers={
                    "Server": "nginx/1.25.3",
                    "X-Powered-By": "PHP/8.2.1",
                    "X-AspNet-Version": "4.0.30319",
                    "Via": "1.1 edge-proxy.local",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        elif path == "/redirect-ok":
            self._send(302, b"", headers={"Location": "/secure"})
        elif path == "/redirect-file":
            self._send(302, b"", headers={"Location": "file:///etc/passwd"})
        elif path == "/redirect-loop":
            self._send(302, b"", headers={"Location": "/redirect-loop"})
        elif path == "/slow":
            time.sleep(0.5)
            self._send(200, b"slow")
        elif path == "/large":
            payload = b"A" * 100000
            self._send(200, payload)
        elif path == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /admin\n")
        elif path == "/.well-known/security.txt":
            self._send(200, b"Contact: mailto:security@example.local\n")
        elif path == "/.env":
            self._send(200, b"SECRET_API_KEY=super_secret_token_do_not_leak\n")
        elif path == "/.git/HEAD":
            self._send(200, b"ref: refs/heads/main\n")
        else:
            self._send(404, b"not found")


class LocalTestServer:
    """Context manager running MockAuditHandler on 127.0.0.1 with an ephemeral port."""

    def __init__(self) -> None:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), MockAuditHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def __enter__(self) -> LocalTestServer:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)
