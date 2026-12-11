"""Mail text helpers: HTML -> text, anchors, hidden text, base64url."""

from __future__ import annotations

import base64
import re
from html.parser import HTMLParser

_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|rem|%)?\s*(?:;|$)|"
    r"opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|max-height\s*:\s*0|width\s*:\s*0(?:px)?\s*;?\s*height\s*:\s*0|"
    r"color\s*:\s*(?:#fff(?:fff)?|white|rgba?\(\s*255\s*,\s*255\s*,\s*255)",
    re.IGNORECASE,
)
_VOID = {"br", "hr", "img", "input", "meta", "link", "area", "base", "col", "embed", "source", "track", "wbr"}


class _Extractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self.links: list[dict] = []
        self._skip = 0  # script/style/head
        self._stack: list[tuple[str, bool]] = []  # (tag, is_hidden)
        self._hidden_depth = 0
        self._a: dict | None = None

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        a = {k.lower(): (v or "") for k, v in attrs}
        if t in ("script", "style", "head"):
            self._skip += 1
        if t in _VOID:
            if t == "br":
                self._emit("\n")
            return
        hidden = bool(_HIDDEN_STYLE.search(a.get("style", ""))) or "hidden" in a or a.get("aria-hidden") == "true"
        self._stack.append((t, hidden))
        if hidden:
            self._hidden_depth += 1
        if t == "a":
            self._a = {"href": a.get("href", "").strip(), "text": [], "hidden": self._hidden_depth > 0}
        if t in ("p", "div", "tr", "li", "h1", "h2", "h3", "table", "section"):
            self._emit("\n")

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in ("script", "style", "head") and self._skip:
            self._skip -= 1
        if t in _VOID:
            return
        # pop to the matching open tag (tolerate broken HTML)
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == t:
                for _, hid in self._stack[i:]:
                    if hid and self._hidden_depth:
                        self._hidden_depth -= 1
                del self._stack[i:]
                break
        if t == "a" and self._a is not None:
            text = " ".join("".join(self._a["text"]).split())
            self.links.append({"href": self._a["href"], "text": text, "hidden": self._a["hidden"]})
            self._a = None
        if t in ("p", "div", "tr", "li", "table", "section"):
            self._emit("\n")

    def handle_data(self, data):
        if self._skip:
            return
        self._emit(data)
        if self._a is not None:
            self._a["text"].append(data)

    def _emit(self, s: str):
        (self.hidden if self._hidden_depth else self.visible).append(s)


def _squash(parts: list[str]) -> str:
    text = "".join(parts)
    text = re.sub(r"[ \t ]+", " ", text)
    text = re.sub(r"\n\s*\n\s*\n+", "\n\n", text)
    return text.strip()


def parse_html(src: str) -> dict:
    """Return ``{text, hidden_text, links}`` for an HTML body."""
    p = _Extractor()
    try:
        p.feed(src or "")
        p.close()
    except Exception:  # noqa: BLE001 - malformed HTML must never crash a scan
        pass
    return {"text": _squash(p.visible), "hidden_text": _squash(p.hidden), "links": p.links}


_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)


def urls_in_text(text: str) -> list[str]:
    out, seen = [], set()
    for m in _URL_RE.finditer(text or ""):
        u = m.group(0).rstrip(".,;:!?")
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def b64url_decode(data: str) -> str:
    if not data:
        return ""
    pad = "=" * (-len(data) % 4)
    try:
        return base64.urlsafe_b64decode(data + pad).decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return ""


def clip(s: str, n: int) -> str:
    s = (s or "").strip()
    return s if len(s) <= n else s[: n - 1] + "…"
