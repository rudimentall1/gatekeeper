"""Domain helpers: registrable domain, lookalike / homoglyph detection, brand map.

Pure standard library. No network access, no public-suffix download: a small
built-in list of multi-part suffixes is enough for the heuristics below.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Iterable, Optional

_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "com.au", "net.au", "org.au", "gov.au",
    "co.nz", "co.jp", "ne.jp", "or.jp", "co.kr", "co.in", "net.in",
    "com.br", "com.ar", "com.mx", "com.tr", "com.cn", "com.hk", "com.sg",
    "com.ua", "co.za", "com.pl", "com.ru", "org.ru", "net.ru", "co.il",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy",
    "ow.ly", "buff.ly", "tiny.cc", "shorturl.at", "rebrand.ly", "t.ly",
    "clck.ru", "vk.cc", "lnkd.in", "s.id", "qrco.de",
}

# Cheap-to-register or frequently abused TLDs: a weak signal only.
RISKY_TLDS = {
    "zip", "mov", "top", "xyz", "click", "work", "support", "loan", "country",
    "gq", "tk", "ml", "cf", "ga", "cam", "rest", "monster", "icu", "buzz",
}

# brand label -> official registrable domains
BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.es", "amazon.it", "amazon.in", "amazon.co.jp", "amazonaws.com", "amazon.ca"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"},
    "google": {"google.com", "gmail.com", "googlemail.com", "youtube.com", "goog.le"},
    "netflix": {"netflix.com"},
    "spotify": {"spotify.com"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com"},
    "facebook": {"facebook.com", "facebookmail.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "whatsapp": {"whatsapp.com"},
    "telegram": {"telegram.org", "t.me"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "metamask": {"metamask.io"},
    "ledger": {"ledger.com"},
    "trezor": {"trezor.io"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "citibank": {"citi.com", "citibank.com"},
    "hsbc": {"hsbc.com", "hsbc.co.uk"},
    "revolut": {"revolut.com"},
    "wise": {"wise.com"},
    "stripe": {"stripe.com"},
    "irs": {"irs.gov"},
    "hmrc": {"hmrc.gov.uk", "gov.uk"},
    "sberbank": {"sberbank.ru", "sber.ru"},
    "sber": {"sberbank.ru", "sber.ru"},
    "tinkoff": {"tinkoff.ru", "tbank.ru"},
    "gosuslugi": {"gosuslugi.ru"},
    "alfabank": {"alfabank.ru"},
    "vtb": {"vtb.ru"},
    "avito": {"avito.ru"},
    "ozon": {"ozon.ru"},
    "wildberries": {"wildberries.ru"},
    "cdek": {"cdek.ru"},
    "boxberry": {"boxberry.ru"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "adobe": {"adobe.com"},
    "zoom": {"zoom.us", "zoom.com"},
    "airbnb": {"airbnb.com"},
    "booking": {"booking.com"},
    "uber": {"uber.com"},
}

# Characters that are visually confusable with ASCII (very small, deliberate).
_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ї": "i", "ѕ": "s", "ј": "j", "ԁ": "d", "ɡ": "g", "ο": "o",
    "ν": "v", "α": "a", "ρ": "p", "ı": "i", "ⅼ": "l", "ǀ": "l", "０": "0",
}


def split_address(value: str) -> tuple[str, str]:
    """Return (display_name, email) from a raw From/Reply-To header value."""
    value = (value or "").strip()
    m = re.search(r"<([^<>]+@[^<>]+)>", value)
    if m:
        email = m.group(1).strip().lower()
        name = value[: m.start()].strip().strip('"').strip("'").strip()
        return name, email
    m = re.search(r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})", value)
    if m:
        email = m.group(1).lower()
        name = value.replace(m.group(1), "").strip(" <>\"'")
        return name, email
    return value.strip('"'), ""


def host_of(url_or_email: str) -> str:
    """Hostname of a URL or the domain of an e-mail address, lowercased."""
    s = (url_or_email or "").strip()
    if "@" in s and "://" not in s:
        return s.rsplit("@", 1)[-1].strip().lower().strip(">.")
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://([^/?#]*)", s)
    if m:
        auth = m.group(1)
    elif re.match(r"^[\w.\-]+\.[a-zA-Z]{2,}([/?#:]|$)", s):
        auth = re.split(r"[/?#]", s, 1)[0]
    else:
        return ""
    auth = auth.rsplit("@", 1)[-1]
    auth = re.sub(r":\d+$", "", auth)
    return auth.strip().lower().rstrip(".")


def registrable(host: str) -> str:
    """Best-effort registrable domain (eTLD+1) of a hostname."""
    host = (host or "").strip().lower().rstrip(".")
    if not host or re.fullmatch(r"[\d.:]+", host):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last2 = ".".join(parts[-2:])
    if last2 in _MULTI_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def label_of(domain: str) -> str:
    """Left-most label of a registrable domain (``paypal`` for paypal.com)."""
    d = registrable(domain)
    return d.split(".")[0] if d else ""


def is_ip_host(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host or "")) or (host or "").startswith("[")


def is_punycode(host: str) -> bool:
    return any(lbl.startswith("xn--") for lbl in (host or "").split("."))


def has_mixed_scripts(host: str) -> bool:
    """True if one label mixes Latin letters with letters of another script."""
    for label in (host or "").split("."):
        scripts = set()
        for ch in label:
            if ch.isalpha():
                try:
                    name = unicodedata.name(ch)
                except ValueError:
                    continue
                if name.startswith("LATIN"):
                    scripts.add("LATIN")
                elif name.startswith("CYRILLIC"):
                    scripts.add("CYRILLIC")
                elif name.startswith("GREEK"):
                    scripts.add("GREEK")
                else:
                    scripts.add(name.split(" ")[0])
        if len(scripts) > 1:
            return True
    return False


def skeleton(label: str) -> str:
    """Collapse visually confusable spellings to one canonical form."""
    s = unicodedata.normalize("NFKC", (label or "").lower())
    s = "".join(_CONFUSABLES.get(ch, ch) for ch in s)
    s = s.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    s = s.replace("0", "o").replace("1", "l").replace("5", "s").replace("3", "e")
    s = s.replace("-", "").replace("_", "")
    return s


def edit_distance(a: str, b: str, limit: int = 3) -> int:
    """Damerau-Levenshtein (optimal string alignment), early exit above ``limit``."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2 = None
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        best = cur[0]
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
            best = min(best, cur[j])
        if best > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def lookalike_of(domain: str, candidates: Iterable[str]) -> Optional[tuple[str, str]]:
    """Return (candidate, reason) if ``domain`` imitates one of ``candidates``.

    The domain must differ from the candidate. Reasons: ``homoglyph``,
    ``typo``, ``tld_swap``, ``affix``.
    """
    dom = registrable(domain)
    if not dom:
        return None
    dlabel, dtld = label_of(dom), dom[len(label_of(dom)) + 1:]
    for cand in candidates:
        cand = registrable(cand)
        if not cand or cand == dom:
            continue
        clabel, ctld = label_of(cand), cand[len(label_of(cand)) + 1:]
        if len(clabel) < 4:
            continue
        if dlabel == clabel and dtld != ctld:
            return cand, "tld_swap"
        if skeleton(dlabel) == skeleton(clabel) and dlabel != clabel:
            return cand, "homoglyph"
        limit = 1 if len(clabel) < 9 else 2
        if edit_distance(dlabel, clabel, limit) <= limit:
            return cand, "typo"
        if clabel in dlabel and dlabel != clabel and re.fullmatch(
            r".*(secure|login|verify|account|support|billing|pay|service|update|help|alert|center|portal).*",
            dlabel,
        ):
            return cand, "affix"
    return None


def brand_in_text(text: str) -> Optional[str]:
    """First brand label mentioned in ``text`` (word-boundary match)."""
    t = (text or "").lower()
    for brand in BRANDS:
        if re.search(rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])", t):
            return brand
    return None


def brand_official(brand: str, domain: str) -> bool:
    return registrable(domain) in BRANDS.get(brand, set())
