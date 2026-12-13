"""Translate the Gatekeeper Python regexes into JavaScript and emit
extension/engine/lexicon.js and extension/engine/patterns.js.

Why a translator: the lexicon holds ~190 multilingual patterns. Re-typing them by hand would drift from the Python
engine. Python's ``re`` and JavaScript's RegExp differ in the places that matter here, so every pattern goes
through ``translate()``:

  Python (str patterns, Unicode)        ->  JavaScript (flag ``u``)
  \\b  Unicode word boundary             ->  lookaround pair over [\\p{L}\\p{N}_]
  \\w  \\W  \\d  \\D                      ->  [\\p{L}\\p{N}_]  [^...]  \\p{Nd}  \\P{Nd}
  \\s  \\S                               ->  the exact Python whitespace set
  .                                     ->  [^\\n]   (Python's dot excludes only \\n)
  ^ / $ (re.M)                          ->  (?<![^\\n]) / (?![^\\n])
  $ (no re.M)                           ->  (?=\\n?(?![\\s\\S]))  (Python also matches before a final newline)
  \\A  \\Z                               ->  (?<![\\s\\S])  (?![\\s\\S])
  (?P<n>..)  (?P=n)                     ->  (?<n>..)  \\k<n>
  (?i) / re.I                            ->  flag i
  bare { } ]  and \\- outside a class    ->  escaped / unescaped so that u-mode accepts them
  non-BMP literals                      ->  \\u{...}

Run:  python -I tools/gen_js_lexicon.py
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "executas", "gatekeeper-inbox"))

from gatekeeper import agentguard as AG  # noqa: E402
from gatekeeper import engine as E  # noqa: E402
from gatekeeper import lexicon as L  # noqa: E402
from gatekeeper import payment as P  # noqa: E402
from gatekeeper import textutil as T  # noqa: E402

OUT = os.path.join(ROOT, "extension", "engine")

WORD = r"\p{L}\p{N}_"
BOUNDARY = rf"(?:(?<![{WORD}])(?=[{WORD}])|(?<=[{WORD}])(?![{WORD}]))"
# str.isspace() / Python's Unicode \s
SPACE_INNER = r"\t\n\v\f\r\x1c-\x1f \x85\xa0  -     　"
SYNTAX = set("^$\\.*+?()[]{}|/")
QUANT = re.compile(r"\{\d+(?:,\d*)?\}")


def _lit(ch: str, in_class: bool) -> str:
    """A literal character, made safe for a u-mode pattern."""
    o = ord(ch)
    if o > 0xFFFF:
        return "\\u{%X}" % o
    if ch in SYNTAX or (in_class and ch in "-"):
        return "\\" + ch
    if o < 0x20 or 0x7F <= o <= 0xA0 or 0x2000 <= o <= 0x206F or o in (0xFEFF, 0x180E, 0x1680, 0x3000, 0x85):
        return "\\u%04X" % o
    return ch


def _class_covers_i(pat: str, start: int) -> bool:
    """Does the character class opening at ``start`` contain the letter i or I (literal or inside a range)?"""
    j = start + 1
    if j < len(pat) and pat[j] == "^":
        j += 1
    items: list[str] = []
    while j < len(pat) and pat[j] != "]":
        if pat[j] == "\\":
            items.append(pat[j:j + 2])
            j += 2
        else:
            items.append(pat[j])
            j += 1
    k = 0
    while k < len(items):
        a = items[k]
        if k + 2 < len(items) and items[k + 1] == "-" and len(a) == 1 and len(items[k + 2]) == 1:
            lo, hi = ord(a), ord(items[k + 2])
            if any(lo <= ord(ch) <= hi for ch in "iI\u0131\u0130"):
                return True
            k += 3
            continue
        if a in ("i", "I", "\u0131", "\u0130"):
            return True
        k += 1
    return False


def translate(pat: str, multiline: bool = False, ci: bool = False) -> str:
    """ci: Python IGNORECASE also equates i / I / \u0131 (dotless) / \u0130 (dotted capital), JS /iu does not,
    so every i-like literal is widened. This is what keeps Turkish upper case ("S\u0130FRE") matching."""
    out: list[str] = []
    i, n = 0, len(pat)
    in_class = False
    cls_has_i = False
    while i < n:
        c = pat[i]
        if c == "\\":
            i += 1
            if i >= n:
                raise ValueError("dangling backslash in " + pat)
            e = pat[i]
            if e == "b" and not in_class:
                out.append(BOUNDARY)
            elif e == "A" and not in_class:
                out.append(r"(?<![\s\S])")
            elif e == "Z" and not in_class:
                out.append(r"(?![\s\S])")
            elif e == "w":
                out.append(WORD if in_class else f"[{WORD}]")
            elif e == "W":
                if in_class:
                    raise ValueError(r"\W in class: " + pat)
                out.append(f"[^{WORD}]")
            elif e == "d":
                out.append(r"\p{Nd}")
            elif e == "D":
                out.append(r"\P{Nd}")
            elif e == "s":
                out.append(SPACE_INNER if in_class else f"[{SPACE_INNER}]")
            elif e == "S":
                if in_class:
                    raise ValueError(r"\S in class: " + pat)
                out.append(f"[^{SPACE_INNER}]")
            elif e == "U":
                out.append("\\u{%X}" % int(pat[i + 1:i + 9], 16))
                i += 8
            elif e == "u":
                out.append("\\u" + pat[i + 1:i + 5])
                i += 4
            elif e == "x":
                out.append("\\x" + pat[i + 1:i + 3])
                i += 2
            elif e in "ntrfv":
                out.append("\\" + e)
            elif e.isdigit():
                out.append("\\" + e)
            elif e.isalpha():
                raise ValueError("unsupported escape \\%s in %s" % (e, pat))
            else:
                out.append(_lit(e, in_class))
            i += 1
            continue
        if in_class:
            if c == "]":
                in_class = False
                if ci and cls_has_i:
                    out.append("\u0131\u0130")
                out.append("]")
            elif c == "[":
                out.append("\\[")
            else:
                out.append(_lit(c, True) if c != "-" else "-")
            i += 1
            continue
        if c == "[":
            in_class = True
            cls_has_i = ci and _class_covers_i(pat, i)
            out.append("[")
            i += 1
            if i < n and pat[i] == "^":
                out.append("^")
                i += 1
            if i < n and pat[i] == "]":
                out.append("\\]")
                i += 1
            continue
        if c == "(":
            if pat.startswith("(?P<", i):
                j = pat.index(">", i)
                out.append("(?<%s>" % pat[i + 4:j])
                i = j + 1
                continue
            if pat.startswith("(?P=", i):
                j = pat.index(")", i)
                out.append("\\k<%s>" % pat[i + 4:j])
                i = j + 1
                continue
            out.append("(")
            i += 1
            continue
        if c == ".":
            out.append(r"[^\n]")
        elif c == "^":
            out.append(r"(?<![^\n])" if multiline else r"(?<![\s\S])")
        elif c == "$":
            out.append(r"(?![^\n])" if multiline else r"(?=\n?(?![\s\S]))")
        elif c == "{":
            m = QUANT.match(pat, i)
            if m:
                out.append(m.group(0))
                i = m.end()
                continue
            out.append("\\{")
        elif c == "}":
            out.append("\\}")
        elif c == "]":
            out.append("\\]")
        elif c in "*+?|)" or c == "-":
            out.append(c)
        elif ci and c in "iI\u0131\u0130":
            out.append("[iI\u0131\u0130]")
        else:
            out.append(_lit(c, False) if ord(c) > 0x7E or ord(c) < 0x20 else c)
        i += 1
    if in_class:
        raise ValueError("unterminated class: " + pat)
    return "".join(out)


def jsstr(s: str) -> str:
    """JSON string literal, ASCII-only for invisible / non-BMP characters, readable otherwise."""
    j = json.dumps(s, ensure_ascii=False)
    return re.sub(r"[\x7f-\xa0 -⁯﻿᠎ 　\u0085]", lambda m: "\\u%04x" % ord(m.group(0)), j)


def rx(pattern: str, flags: int = re.I, inline_flags: str = "") -> str:
    m = bool(flags & re.M)
    ci = bool(flags & re.I)
    if pattern.startswith("(?i)"):
        ci, pattern = True, pattern[4:]
    return "new RegExp(%s, %s)" % (jsstr(translate(pattern, m, ci)), jsstr("g" + ("i" if ci else "") + "u"))


# ---------------------------------------------------------------- lexicon.js

CATEGORIES = ["URGENCY", "THREAT", "CREDENTIALS", "IDENTITY", "SECRECY", "PAYMENT_PRESSURE", "PRIZE", "BILL_WORDS", "AI_INJECTION"]

LEXICON_TAIL = r"""
// ---------------------------------------------------------------- matching helpers (hand-written port of lexicon.py)

import { pyStrip, pslice, search } from "./textutil.js";
export { search };

export function firstMatch(patterns, text) {
  for (const p of patterns) {
    const m = search(p, text);
    if (m) return pslice(pyStrip(m[0]), 0, 80);
  }
  return null;
}

/** Like firstMatch but skips matches negated just before ("never share your seed phrase" is a warning). */
export function firstDirective(patterns, text) {
  for (const p of patterns) {
    let pos = 0;
    for (;;) {
      const m = search(p, text, pos);
      if (!m) break;
      const before = text.slice(Math.max(0, m.index - 30), m.index);
      if (search(NEGATION_BEFORE, before) || search(NEGATION_EXTRA, before)) {
        pos = m.index + 1;
        continue;
      }
      return pslice(pyStrip(m[0]), 0, 80);
    }
  }
  return null;
}

export function countMatches(patterns, text) {
  return patterns.reduce((n, p) => n + (search(p, text) ? 1 : 0), 0);
}
"""


def gen_lexicon() -> str:
    parts = [
        "// AUTO-GENERATED by tools/gen_js_lexicon.py from executas/gatekeeper-inbox/gatekeeper/lexicon.py.",
        "// Do not edit by hand: change the Python lexicon and regenerate.",
        "// Patterns are translated from Python re to JS (Unicode-aware \\b, \\w, \\s etc.), see the generator for the rules.",
        "",
    ]
    for name in CATEGORIES:
        pats = getattr(L, name)
        parts.append("export const %s = [" % name)
        for p in pats:
            parts.append("  " + rx(p.pattern, p.flags) + ",")
        parts.append("];\n")
    for name in ("DANGEROUS_EXT", "MACRO_EXT", "LURE_EXT"):
        parts.append("export const %s = new Set(%s);" % (name, json.dumps(sorted(getattr(L, name)))))
    parts.append("")
    parts.append("export const NEGATION_BEFORE = " + rx(L._NEGATION_BEFORE.pattern, L._NEGATION_BEFORE.flags) + ";")
    parts.append("export const NEGATION_EXTRA = " + rx(L._NEGATION_EXTRA.pattern, L._NEGATION_EXTRA.flags) + ";")
    return "\n".join(parts) + "\n" + LEXICON_TAIL


# ---------------------------------------------------------------- patterns.js

MONTH_RE = P._MONTH_RE

# name -> (python pattern, re flags). Inline patterns that Python builds inside functions.
INLINE = {
    "AUTH_SPF": (r"\bspf=(\w+)", re.I),
    "AUTH_DKIM": (r"\bdkim=(\w+)", re.I),
    "AUTH_DMARC": (r"\bdmarc=(\w+)", re.I),
    "DISPLAY_NAME_EMAIL": (r"[\w.+\-]+@([\w\-]+(?:\.[\w\-]+)+)", 0),
    "URL_SCHEME_PREFIX": (r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", 0),
    "TOKEN_SPLIT": (r"[-_0-9]+", 0),
    "ATTACH_DOUBLE_EXT": (r"\.[a-z0-9]{2,4}\.(exe|scr|js|vbs|bat|cmd|com|lnk|iso|html?|jar|msi)$", 0),
    "HTML_DETECT": (r"<(html|body|a\s|div|p>|table)", re.I),
    "ADDR_ANGLE": (r"<([^<>]+@[^<>]+)>", 0),
    "ADDR_BARE": (r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})", 0),
    "URL_AUTHORITY": (r"^[a-zA-Z][a-zA-Z0-9+.\-]*://([^/?#]*)", 0),
    "BARE_HOST": (r"^[\w.\-]+\.[a-zA-Z]{2,}([/?#:]|$)", 0),
    "PORT_SUFFIX": (r":\d+$", 0),
    "NUMERIC_HOST": (r"\A[\d.:]+\Z", 0),
    "IPV4": (r"\A\d{1,3}(\.\d{1,3}){3}\Z", 0),
    "DIGIT": (r"\d", 0),
    "WS_RUN": (r"\s+", 0),
    "IBAN_FULL": (r"\A[A-Z]{2}\d{2}[A-Z0-9]{11,30}\Z", 0),
    "IBAN_SPLIT": (r"[\xa0 -]+", 0),
    "DIGITS9": (r"\A\d{9}\Z", 0),
    "REF_YEAR": (r"\A(19|20)\d{2}\Z", 0),
    "DATE_ISO": (r"\b(\d{4})-(\d{2})-(\d{2})\b", 0),
    "DATE_DOT": (r"\b(\d{1,2})\.(\d{1,2})\.(\d{4}|\d{2})\b", 0),
    "DATE_SLASH": (r"\b(\d{1,2})/(\d{1,2})/(\d{4}|\d{2})\b", 0),
    "DATE_DAY_MONTH": (rf"\b(\d{{1,2}})(?:st|nd|rd|th)?\s+(?:of\s+)?({MONTH_RE})\.?,?\s*(\d{{4}})?", re.I),
    "DATE_MONTH_DAY": (rf"\b({MONTH_RE})\.?\s+(\d{{1,2}})(?:st|nd|rd|th)?(?:,?\s*(\d{{4}}))?", re.I),
    "SEP_WS_COMMA_SEMI": (r"[\s,;]", 0),
    "SEP_COMMA_SEMI": (r"[,;]", 0),
    "SQUASH_SPACES": (r"[ \t\xa0]+", 0),
    "SQUASH_BLANKS": (r"\n\s*\n\s*\n+", 0),
}

# Compiled module-level patterns: (js name, compiled regex)
MODULE = [
    ("DOMAINISH", E._DOMAINISH), ("HDR", E._HDR),
    ("HIDDEN_STYLE", T._HIDDEN_STYLE), ("URL_RE", T._URL_RE),
    ("AMT_A", P._AMT_A), ("AMT_B", P._AMT_B), ("AMOUNT_KEYS", P._AMOUNT_KEYS), ("DUE_KEYS", P._DUE_KEYS),
    ("IBAN_RE", P._IBAN_RE), ("ETH_RE", P._ETH_RE), ("BTC_BECH", P._BTC_BECH), ("BTC_LEGACY", P._BTC_LEGACY),
    ("TRON_RE", P._TRON_RE), ("RU_ACCT", P._RU_ACCT), ("RU_BIK", P._RU_BIK), ("UK_ACCT", P._UK),
    ("US_ROUTING", P._US_ROUTING), ("US_ACCT", P._US_ACCT), ("CRYPTO_CTX", P._CRYPTO_CTX), ("REF_RE", P._REF_RE),
    ("DELIMITER_ESCAPE", AG.DELIMITER_ESCAPE), ("TAG_CHARS", AG._TAG_CHARS), ("FLAG_SEQUENCE", AG._FLAG_SEQUENCE),
    ("BIDI", AG._BIDI), ("EMAIL_ONE", AG._EMAIL), ("ZERO_WIDTH", AG._ZERO_WIDTH), ("B64", AG._B64), ("MD_IMAGE", AG._MD_IMAGE),
]
MODULE_LISTS = [
    ("ROLE_SPOOF", AG.ROLE_SPOOF), ("TOOL_FORGERY", AG.TOOL_FORGERY),
    ("EXFIL_BEACON", AG.EXFIL_BEACON), ("EXFIL_INSTRUCTION", AG.EXFIL_INSTRUCTION),
]


def gen_patterns() -> str:
    parts = [
        "// AUTO-GENERATED by tools/gen_js_lexicon.py. Do not edit by hand.",
        "// Every regex of the Python engine (payment, domains, agentguard, textutil, engine) translated to JS.",
        "// All carry the g flag: use search() from lexicon.js (or reset lastIndex) instead of .test()/.exec() directly.",
        "",
    ]
    for name, c in MODULE:
        parts.append("export const %s = %s;" % (name, rx(c.pattern, c.flags)))
    for name, lst in MODULE_LISTS:
        parts.append("export const %s = [" % name)
        for c in lst:
            parts.append("  " + rx(c.pattern, c.flags) + ",")
        parts.append("];")
    parts.append("")
    for name, (pat, flags) in INLINE.items():
        parts.append("export const %s = %s;" % (name, rx(pat, flags)))
    return "\n".join(parts) + "\n"


def main() -> None:
    os.makedirs(OUT, exist_ok=True)
    for fn, text in (("lexicon.js", gen_lexicon()), ("patterns.js", gen_patterns())):
        with open(os.path.join(OUT, fn), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print("wrote", os.path.join("extension", "engine", fn), len(text), "bytes")


if __name__ == "__main__":
    main()
