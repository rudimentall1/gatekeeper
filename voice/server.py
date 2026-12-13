"""Twilio ConversationRelay endpoint, stdlib only.

POST /voice   -> TwiML that connects the call to wss://<PUBLIC_HOST>/relay
GET  /relay   -> WebSocket upgrade; Twilio sends {"type":"prompt","voicePrompt":...}, we answer {"type":"text",...}

The ConversationRelay message shapes below are written from the public docs as remembered and NOT yet checked against
a live call. Every request is authenticated with X-Twilio-Signature (HMAC-SHA1 of the public URL + sorted POST
params, key = TWILIO_AUTH_TOKEN). Without a token the server refuses to start unless --insecure-dev is given.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, quote, urlsplit
from xml.sax.saxutils import quoteattr

from . import dialog as D
from agent.agent import Agent
from agent.llm import LLM, load_config
from agent.store import Store

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_FRAME = 64 * 1024
MAX_BODY = 16 * 1024
MAX_SESSIONS = 8
IDLE_SECONDS = 120
GREETING = "Gatekeeper here. Read me a suspicious message, or tell me who you are about to pay and the account."


def twilio_signature(token: str, url: str, params: dict) -> str:
    data = url + "".join(k + params[k] for k in sorted(params))
    return base64.b64encode(hmac.new(token.encode(), data.encode(), hashlib.sha1).digest()).decode()


def signature_ok(token: str, url: str, params: dict, given: str) -> bool:
    if not token or not given:
        return False
    return hmac.compare_digest(twilio_signature(token, url, params), given)


def twiml(ws_url: str, greeting: str = GREETING) -> str:
    return ('<?xml version="1.0" encoding="UTF-8"?><Response><Connect><ConversationRelay url=%s welcomeGreeting=%s '
            'language="en-US" interruptible="true"/></Connect></Response>' % (quoteattr(ws_url), quoteattr(greeting)))


# ---------- WebSocket (RFC 6455, server side, text frames only) ----------
def accept_key(key: str) -> str:
    return base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()


def read_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def read_frame(sock):
    """(opcode, payload). Client frames must be masked; oversize or fragmented frames are refused."""
    b1, b2 = read_exact(sock, 2)
    fin, op = b1 & 0x80, b1 & 0x0F
    if not fin or op == 0:
        raise ValueError("fragmented frames are not supported")
    if not b2 & 0x80:
        raise ValueError("client frame not masked")
    n = b2 & 0x7F
    if n == 126:
        n = struct.unpack(">H", read_exact(sock, 2))[0]
    elif n == 127:
        n = struct.unpack(">Q", read_exact(sock, 8))[0]
    if n > MAX_FRAME:
        raise ValueError("frame too large")
    mask = read_exact(sock, 4)
    data = bytearray(read_exact(sock, n))
    for i in range(n):
        data[i] ^= mask[i % 4]
    return op, bytes(data)


def frame(op: int, payload: bytes) -> bytes:
    n = len(payload)
    head = bytes([0x80 | op])
    if n < 126:
        head += bytes([n])
    elif n < 65536:
        head += bytes([126]) + struct.pack(">H", n)
    else:
        head += bytes([127]) + struct.pack(">Q", n)
    return head + payload


_NONCES: dict = {}
_NLOCK = threading.Lock()
NONCE_TTL = 120
MAX_CALL_SECONDS = 600


def issue_nonce() -> str:
    """One per call, handed to Twilio inside the signed relay URL; the relay accepts each exactly once."""
    n = base64.urlsafe_b64encode(os.urandom(12)).decode().rstrip("=")
    now = time.time()
    with _NLOCK:
        for k in [k for k, t in _NONCES.items() if now - t > NONCE_TTL]:
            del _NONCES[k]
        if len(_NONCES) > 1000:
            _NONCES.clear()
        _NONCES[n] = now
    return n


def claim_nonce(n: str) -> bool:
    with _NLOCK:
        t = _NONCES.pop(n, None)
    return t is not None and time.time() - t <= NONCE_TTL


class Gate:
    """Counts live calls so one caller cannot exhaust the box."""

    def __init__(self, limit=MAX_SESSIONS):
        self.limit, self.n, self.lock = limit, 0, threading.Lock()

    def enter(self):
        with self.lock:
            if self.n >= self.limit:
                return False
            self.n += 1
            return True

    def leave(self):
        with self.lock:
            self.n -= 1


def serve_relay(sock, agent: Agent, authorized: bool = False):
    """Run one call. Returns when the socket closes or the dialog hangs up."""
    sock.settimeout(IDLE_SECONDS)
    session = D.Session(agent, authorized)
    deadline = time.time() + MAX_CALL_SECONDS
    while time.time() < deadline:
        try:
            op, data = read_frame(sock)
        except (ConnectionError, ValueError, OSError):
            return
        if op == 0x8:
            return
        if op == 0x9:
            sock.sendall(frame(0xA, data[:125]))
            continue
        if op != 0x1:
            continue
        try:
            msg = json.loads(data.decode("utf-8"))
        except ValueError:
            continue
        if not isinstance(msg, dict):
            continue
        if msg.get("type") == "prompt" and msg.get("last", True):
            text, bye = D.reply(session, str(msg.get("voicePrompt") or ""))
            out = [{"type": "text", "token": text, "last": True}]
            if bye:
                out.append({"type": "end"})
            for o in out:
                sock.sendall(frame(0x1, json.dumps(o).encode()))
            if bye:
                return


import re as _re


def norm_number(n: str) -> str:
    """Strict E.164 only ('+15551234567'). sip:/client:/anything else is not a phone number and never matches."""
    n = (n or "").strip()
    return n if _re.fullmatch(r"\+[1-9]\d{6,14}", n) else ""


def make_handler(agent: Agent, token: str, public_url: str, insecure: bool, owners=()):
    gate = Gate()
    owners = {norm_number(x) for x in owners} - {""}
    # callers who are not the owner get a ledger-free agent: they can scan text but cannot probe private records
    blank = Agent(Store(__import__("tempfile").mkdtemp(prefix="gk-voice-blank-")))
    base = urlsplit(public_url)
    ws_url = ("wss://" if base.scheme == "https" else "ws://") + base.netloc + "/relay"

    class H(BaseHTTPRequestHandler):
        server_version = "GatekeeperVoice"
        sys_version = ""

        def log_message(self, *a):  # never log request bodies or headers
            pass

        def _deny(self, code=403):
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _authed(self, params: dict) -> bool:
            if insecure:
                return True
            full = public_url.rstrip("/") + self.path
            return signature_ok(token, full, params, self.headers.get("X-Twilio-Signature", ""))

        def do_POST(self):
            if urlsplit(self.path).path != "/voice":
                return self._deny(404)
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._deny(400)
            if n < 0:
                return self._deny(400)
            if n > MAX_BODY:
                return self._deny(413)
            self.connection.settimeout(10)
            params = dict(parse_qsl(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True))
            if not self._authed(params):
                return self._deny()
            # Twilio signs the exact URL we hand it, so "?o=1" cannot be forged by a caller
            caller = norm_number(params.get("From", ""))
            owner = bool(caller) and caller in owners
            nonce = issue_nonce()
            body = twiml(ws_url + "?c=" + nonce + ("&o=1" if owner else "")).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if urlsplit(self.path).path != "/relay":
                return self._deny(404)
            key = self.headers.get("Sec-WebSocket-Key", "")
            if self.headers.get("Upgrade", "").lower() != "websocket" or not key:
                return self._deny(400)
            if not self._authed({}):
                return self._deny()
            if not claim_nonce(dict(parse_qsl(urlsplit(self.path).query)).get("c", "")) and not insecure:
                return self._deny()
            if not gate.enter():
                return self._deny(503)
            try:
                self.send_response(101)
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Accept", accept_key(key))
                self.end_headers()
                self.wfile.flush()
                owner = dict(parse_qsl(urlsplit(self.path).query)).get("o") == "1" and not insecure
                serve_relay(self.connection, agent if (owner or insecure) else blank, owner or insecure)
            finally:
                gate.leave()
            self.close_connection = True

    return H


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m voice.server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--public-url", default=os.environ.get("PUBLIC_URL", ""), help="https://your.domain (what Twilio calls)")
    ap.add_argument("--insecure-dev", action="store_true", help="skip signature checks (local tests only)")
    ap.add_argument("--owner", action="append", default=[], help="owner phone number (E.164); repeatable, or VOICE_OWNER_NUMBERS=a,b")
    a = ap.parse_args(argv)
    owners = a.owner + [x for x in os.environ.get("VOICE_OWNER_NUMBERS", "").split(",") if x.strip()]
    token = os.environ.get("TWILIO_AUTH_TOKEN", "")
    if not a.insecure_dev and (not token or not a.public_url):
        print("Set TWILIO_AUTH_TOKEN and PUBLIC_URL (or use --insecure-dev for local tests).", file=sys.stderr)
        return 2
    store = Store()
    cfg = load_config(store)
    llm = LLM(cfg) if cfg.configured() else None
    agent = Agent(store, llm)
    srv = ThreadingHTTPServer((a.host, a.port), make_handler(agent, token, a.public_url or f"http://{a.host}:{a.port}", a.insecure_dev, owners))
    print(f"Gatekeeper hotline on {a.host}:{a.port} (owner numbers: {len(owners)}; AI: {'on' if llm else 'off, rules only'})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
