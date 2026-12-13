"""Local HTTP API for the browser extension and the Gmail add-on.

    python integrations/http/server.py [port]      # default 8787, bound to 127.0.0.1

POST /check   {"text": "...", "sender": "optional"}  ->  verdict JSON
GET  /health

Bound to localhost only and CORS-limited to extension / Google origins, so a random web page
cannot use it to read anything: it holds no data, it only analyses the text it is sent.
"""
from __future__ import annotations

import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import MAX_CHARS, check  # noqa: E402

ALLOWED_WEB_ORIGINS = {"https://mail.google.com", "https://script.google.com"}
_EXT_ORIGIN = re.compile(r"^(?:chrome-extension://[a-p]{32}|moz-extension://[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$")


def origin_ok(origin: str) -> bool:
    """Exact match only: a prefix check would accept https://mail.google.com.evil.test."""
    return origin in ALLOWED_WEB_ORIGINS or bool(_EXT_ORIGIN.match(origin or ""))


class Handler(BaseHTTPRequestHandler):
    server_version = "Gatekeeper"

    def _send(self, code: int, body: dict):
        raw = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        origin = self.headers.get("Origin", "")
        if origin_ok(origin):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self):
        self.send_response(204)
        origin = self.headers.get("Origin", "")
        if origin_ok(origin):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "POST, GET")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        self._send(200, {"ok": True}) if self.path == "/health" else self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/check":
            return self._send(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = 0
        if n <= 0 or n > MAX_CHARS * 4:
            return self._send(413, {"error": "body missing or too large"})
        try:
            body = json.loads(self.rfile.read(n))
        except ValueError:
            return self._send(400, {"error": "invalid json"})
        text = body.get("text") if isinstance(body, dict) else None
        if not isinstance(text, str) or not text.strip():
            return self._send(400, {"error": "text must be a non-empty string"})
        self._send(200, check(text, str(body.get("sender") or "")))

    def log_message(self, *_):  # never log message content
        pass


def make_server(port: int = 8787) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8787
    print(f"Gatekeeper API on http://127.0.0.1:{port}")
    make_server(port).serve_forever()
