"""Deterministic synthetic backend for the local ModSecurity validation lab.

The process listens only on the lab network. Responses never include request
bodies, cookies, or authorization headers.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HOST = "0.0.0.0"
PORT = 8080


class Handler(BaseHTTPRequestHandler):
    server_version = "waf-steward-lab"
    sys_version = ""

    def log_message(self, fmt: str, *args: object) -> None:
        # Keep container logs free of query strings and bodies.
        path = urlsplit(self.path).path
        print(f"{self.command} {path} {args[1] if len(args) > 1 else ''}", flush=True)

    def _send(self, code: int, payload: dict[str, object], content_type: str = "application/json") -> None:
        body = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or "0")
        if length < 0 or length > 65536:
            return b""
        return self.rfile.read(length) if length else b""

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def do_POST(self) -> None:  # noqa: N802
        self._handle()

    def do_PUT(self) -> None:  # noqa: N802
        self._handle()

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle()

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._handle()

    def _handle(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=True)
        body = self._read_body() if self.command in {"POST", "PUT", "PATCH"} else b""
        if path == "/healthz":
            self._send(200, {"status": "ok"})
            return
        if path == "/app/forbidden":
            self._send(403, {"error": "application_forbidden", "source": "backend"})
            return
        if path == "/app/error":
            self._send(500, {"error": "application_error", "source": "backend"})
            return
        if path == "/":
            self._send(200, {"app": "waf-steward-lab", "ok": True})
            return
        self._send(
            200,
            {
                "ok": True,
                "method": self.command,
                "path": path,
                "query_keys": sorted(query),
                "body_bytes": len(body),
                "content_type": self.headers.get("Content-Type", ""),
            },
        )


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
