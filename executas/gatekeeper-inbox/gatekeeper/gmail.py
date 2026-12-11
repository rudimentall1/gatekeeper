"""Read-only Gmail client (standard library only).

The OAuth access token is injected by Anna's credential broker into the
Executa invocation context. It is used for this request only and is never
logged, stored, or returned.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Callable, Optional

from .textutil import b64url_decode, parse_html

API = "https://gmail.googleapis.com/gmail/v1/users/me"
_HDRS = ("From", "Reply-To", "Subject", "Date", "Authentication-Results", "Return-Path", "List-Unsubscribe")
TRUSTED_AUTHSERV = "mx.google.com"
_ADDR_OK = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}$")


class GmailError(Exception):
    def __init__(self, status: int, kind: str, message: str = ""):
        super().__init__(f"{status} {kind} {message}".strip())
        self.status = status
        self.kind = kind  # "scope" | "auth" | "quota" | "network" | "other"
        self.message = message


def _request(token: str, path: str, params: Optional[list[tuple[str, str]]] = None, timeout: float = 15.0) -> dict:
    url = API + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https host
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", "replace")[:300]
        except Exception:  # noqa: BLE001
            pass
        low = body.lower()
        if exc.code == 401:
            raise GmailError(401, "auth", "token rejected") from None
        if exc.code == 403 and ("insufficient" in low or "scope" in low or "access_not_configured" in low or "has not been used" in low):
            raise GmailError(403, "scope", "Gmail read access was not granted") from None
        if exc.code in (403, 429):
            raise GmailError(exc.code, "quota", "Gmail rate limit") from None
        raise GmailError(exc.code, "other", body[:120]) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GmailError(0, "network", str(exc)[:120]) from None


def profile_email(token: str) -> str:
    return (_request(token, "/profile").get("emailAddress") or "").lower()


def list_ids(token: str, query: str, limit: int) -> list[str]:
    ids: list[str] = []
    page = None
    while len(ids) < limit:
        params = [("q", query), ("maxResults", str(min(100, limit - len(ids))))]
        if page:
            params.append(("pageToken", page))
        data = _request(token, "/messages", params)
        ids += [m["id"] for m in data.get("messages", [])]
        page = data.get("nextPageToken")
        if not page:
            break
    return ids[:limit]


def has_sent_to(token: str, email: str) -> bool:
    """True if the user has ever written to this address (prior interaction)."""
    if not _ADDR_OK.match(email or ""):
        return False
    data = _request(token, "/messages", [("q", f"in:sent to:{email}"), ("maxResults", "1")])
    return bool(data.get("messages"))


def get_metadata(token: str, mid: str) -> dict:
    params = [("format", "metadata")] + [("metadataHeaders", h) for h in _HDRS]
    return _request(token, f"/messages/{urllib.parse.quote(mid)}", params)


def get_full(token: str, mid: str) -> dict:
    return _request(token, f"/messages/{urllib.parse.quote(mid)}", [("format", "full")])


def fetch_many(fn: Callable[[str], dict], ids: list[str], workers: int = 6) -> list[dict]:
    """Fetch concurrently; individual failures are skipped, auth/scope errors propagate."""
    out: list[dict] = []

    def one(mid: str):
        try:
            return fn(mid)
        except GmailError as exc:
            if exc.kind in ("scope", "auth"):
                raise
            return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for res in pool.map(one, ids):
            if res:
                out.append(res)
    return out


# --------------------------------------------------------------- conversion

def _headers(payload: dict) -> dict[str, str]:
    h: dict[str, list[str]] = {}
    for item in payload.get("headers", []) or []:
        h.setdefault(item.get("name", "").lower(), []).append(item.get("value", ""))
    out = {k: v[0] for k, v in h.items()}
    # A sender can add its own Authentication-Results lines. Only the one stamped
    # by Gmail's receiving server (authserv-id mx.google.com, topmost) is evidence.
    out.pop("authentication-results", None)
    for value in h.get("authentication-results", []):
        if value.split(";", 1)[0].strip().lower() == TRUSTED_AUTHSERV:
            out["authentication-results"] = value
            break
    return out


def _walk(part: dict, acc: dict) -> None:
    mime = (part.get("mimeType") or "").lower()
    fn = part.get("filename") or ""
    body = part.get("body") or {}
    if fn:
        acc["attachments"].append(fn)
    elif mime == "text/plain" and body.get("data"):
        acc["plain"].append(b64url_decode(body["data"]))
    elif mime == "text/html" and body.get("data"):
        acc["html"].append(b64url_decode(body["data"]))
    for sub in part.get("parts", []) or []:
        _walk(sub, acc)


def to_message(g: dict) -> dict:
    """Convert a Gmail API message resource to the engine's message dict."""
    payload = g.get("payload") or {}
    h = _headers(payload)
    acc = {"plain": [], "html": [], "attachments": []}
    _walk(payload, acc)
    text, hidden, links = "", "", []
    if acc["html"]:
        parsed = parse_html("\n".join(acc["html"]))
        text, hidden, links = parsed["text"], parsed["hidden_text"], parsed["links"]
    if acc["plain"] and len(text) < 40:
        text = "\n".join(acc["plain"])
    if not text:
        text = g.get("snippet", "")
    ms = g.get("internalDate")
    try:
        iso = datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc).isoformat() if ms else ""
    except (TypeError, ValueError):
        iso = ""
    return {
        "id": g.get("id", ""),
        "thread_id": g.get("threadId", ""),
        "source": "gmail",
        "from": h.get("from", ""),
        "reply_to": h.get("reply-to", ""),
        "subject": h.get("subject", ""),
        "auth": h.get("authentication-results", ""),
        "bulk": "list-unsubscribe" in h,  # newsletters / marketing carry an unsubscribe header
        "has_headers": True,  # Gmail always returns real headers; a missing trusted result is "unauthenticated", not "unknown"
        "snippet": re.sub(r"\s+", " ", g.get("snippet", "")),
        "text": text,
        "hidden_text": hidden,
        "links": links,
        "attachments": acc["attachments"],
        "date": iso,
    }
