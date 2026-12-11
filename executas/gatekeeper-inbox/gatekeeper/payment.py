"""Deterministic extraction of payment instructions, amounts, dates, references.

Nothing here calls a model or the network. Raw account numbers never leave
this module in persisted form: callers store only ``key`` (a salted-free
SHA-256 prefix of the normalised value) and a masked label.
"""

from __future__ import annotations

import hashlib
import re
from datetime import date, timedelta
from typing import Optional

_IBAN_LEN = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22,
    "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28,
    "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23,
    "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26,
    "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LI": 21, "LT": 20, "LU": 20, "LV": 21,
    "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15,
    "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SE": 24,
    "SI": 19, "SK": 24, "SM": 27, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}

_CUR_MAP = {
    "$": "USD", "usd": "USD", "€": "EUR", "eur": "EUR", "£": "GBP", "gbp": "GBP",
    "₽": "RUB", "rub": "RUB", "rur": "RUB", "руб": "RUB", "рублей": "RUB", "рубля": "RUB", "р": "RUB",
    "chf": "CHF", "cad": "CAD", "aud": "AUD", "jpy": "JPY", "¥": "JPY", "cny": "CNY",
    "uah": "UAH", "₴": "UAH", "грн": "UAH", "kzt": "KZT", "₸": "KZT", "try": "TRY", "₺": "TRY",
    "inr": "INR", "₹": "INR",
}

_CUR = r"(?:USD|EUR|GBP|RUB|RUR|CHF|CAD|AUD|JPY|CNY|UAH|KZT|TRY|INR|₽|\$|€|£|¥|₴|₸|₺|₹|руб(?:лей|ля)?\.?|р\.|грн)"
_NUM = r"\d{1,3}(?:[ ,. ]\d{3})+(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?"
_AMT_A = re.compile(rf"(?P<cur>{_CUR})\s?(?P<num>{_NUM})", re.IGNORECASE)
_AMT_B = re.compile(rf"(?P<num>{_NUM})\s?(?P<cur>{_CUR})(?![A-Za-zА-Яа-я])", re.IGNORECASE)

_AMOUNT_KEYS = re.compile(
    r"(total|amount\s+due|balance\s+due|payment\s+due|please\s+pay|pay\s+exactly|grand\s+total|outstanding|"
    r"к\s+оплате|итого|сумма\s+к\s+оплате|сумма|оплатить|задолженность|importe|total\s+a\s+pagar|betrag|montant)",
    re.IGNORECASE,
)
_DUE_KEYS = re.compile(
    r"(due(\s+date)?|pay\s+by|payable\s+by|deadline|no\s+later\s+than|before|expires?|valid\s+until|"
    r"срок\s+оплаты|оплатить\s+до|не\s+позднее|до|vencimiento|f[aä]llig(\s+am)?|[eé]ch[eé]ance|zahlbar\s+bis)",
    re.IGNORECASE,
)

_MONTHS = {
    "january": 1, "jan": 1, "february": 2, "feb": 2, "march": 3, "mar": 3, "april": 4, "apr": 4,
    "may": 5, "june": 6, "jun": 6, "july": 7, "jul": 7, "august": 8, "aug": 8, "september": 9,
    "sep": 9, "sept": 9, "october": 10, "oct": 10, "november": 11, "nov": 11, "december": 12, "dec": 12,
    "января": 1, "февраля": 2, "марта": 3, "апреля": 4, "мая": 5, "июня": 6, "июля": 7, "августа": 8,
    "сентября": 9, "октября": 10, "ноября": 11, "декабря": 12,
    "enero": 1, "febrero": 2, "marzo": 3, "abril": 4, "mayo": 5, "junio": 6, "julio": 7, "agosto": 8,
    "septiembre": 9, "octubre": 10, "noviembre": 11, "diciembre": 12,
    "januar": 1, "februar": 2, "märz": 3, "maerz": 3, "juni": 6, "juli": 7, "oktober": 10, "dezember": 12,
    "janvier": 1, "février": 2, "fevrier": 2, "mars": 3, "avril": 4, "mai": 5, "juin": 6,
    "juillet": 7, "août": 8, "aout": 8, "septembre": 9, "octobre": 10, "novembre": 11, "décembre": 12,
    "decembre": 12,
}
_MONTH_RE = "|".join(sorted((re.escape(k) for k in _MONTHS), key=len, reverse=True))


# ---------------------------------------------------------------- numbers

def parse_number(raw: str) -> Optional[float]:
    s = (raw or "").replace(" ", " ").strip().replace(" ", "")
    if not s or not re.search(r"\d", s):
        return None
    try:
        if "," in s and "." in s:
            if s.rfind(",") > s.rfind("."):
                s = s.replace(".", "").replace(",", ".")
            else:
                s = s.replace(",", "")
        elif "," in s:
            head, _, tail = s.rpartition(",")
            if len(tail) in (1, 2) and "," not in head:
                s = head + "." + tail
            else:
                s = s.replace(",", "")
        elif s.count(".") > 1:
            s = s.replace(".", "")
        elif s.count(".") == 1:
            head, _, tail = s.partition(".")
            if len(tail) == 3 and 1 <= len(head) <= 3:
                s = head + tail
        v = float(s)
        return v if v == v and v < 1e12 else None
    except ValueError:
        return None


def _cur_code(token: str) -> str:
    t = (token or "").lower().rstrip(".")
    return _CUR_MAP.get(t, _CUR_MAP.get(t.rstrip("."), (token or "").upper()[:3]))


def find_amounts(text: str) -> list[dict]:
    out, seen = [], set()
    for rx in (_AMT_A, _AMT_B):
        for m in rx.finditer(text or ""):
            val = parse_number(m.group("num"))
            if val is None or val <= 0:
                continue
            cur = _cur_code(m.group("cur"))
            span = (m.start(), m.end())
            key = (round(val, 2), cur, span[0] // 8)
            if key in seen:
                continue
            seen.add(key)
            ctx = (text or "")[max(0, m.start() - 48): m.start()]
            out.append({"value": round(val, 2), "currency": cur, "pos": m.start(), "keyed": bool(_AMOUNT_KEYS.search(ctx))})
    return out


def primary_amount(amounts: list[dict]) -> Optional[dict]:
    if not amounts:
        return None
    pool = [a for a in amounts if a["keyed"]] or amounts
    return max(pool, key=lambda a: a["value"])


# ------------------------------------------------------------------ dates

def _safe_date(y: int, m: int, d: int) -> Optional[date]:
    try:
        return date(y, m, d)
    except ValueError:
        return None


def find_dates(text: str, ref: Optional[date] = None, prefer_dmy: bool = True) -> list[dict]:
    """All recognisable dates with the 60 characters of context before each."""
    ref = ref or date.today()
    found: list[dict] = []

    def add(d: Optional[date], pos: int, ambiguous=False):
        if d and 2000 <= d.year <= 2100:
            found.append({"date": d, "pos": pos, "ambiguous": ambiguous,
                          "ctx": (text or "")[max(0, pos - 60): pos]})

    for m in re.finditer(r"\b(\d{4})-(\d{2})-(\d{2})\b", text or ""):
        add(_safe_date(int(m[1]), int(m[2]), int(m[3])), m.start())
    for m in re.finditer(r"\b(\d{1,2})\.(\d{1,2})\.(\d{4}|\d{2})\b", text or ""):
        y = int(m[3]) + (2000 if len(m[3]) == 2 else 0)
        add(_safe_date(y, int(m[2]), int(m[1])), m.start())
    for m in re.finditer(r"\b(\d{1,2})/(\d{1,2})/(\d{4}|\d{2})\b", text or ""):
        a, b = int(m[1]), int(m[2])
        y = int(m[3]) + (2000 if len(m[3]) == 2 else 0)
        if a > 12:
            add(_safe_date(y, b, a), m.start())
        elif b > 12:
            add(_safe_date(y, a, b), m.start())
        else:
            add(_safe_date(y, b, a) if prefer_dmy else _safe_date(y, a, b), m.start(), True)
    for m in re.finditer(rf"\b(\d{{1,2}})(?:st|nd|rd|th)?\s+(?:of\s+)?({_MONTH_RE})\.?,?\s*(\d{{4}})?", text or "", re.IGNORECASE):
        mon = _MONTHS[m[2].lower()]
        y = int(m[3]) if m[3] else _guess_year(ref, mon, int(m[1]))
        add(_safe_date(y, mon, int(m[1])), m.start())
    for m in re.finditer(rf"\b({_MONTH_RE})\.?\s+(\d{{1,2}})(?:st|nd|rd|th)?(?:,?\s*(\d{{4}}))?", text or "", re.IGNORECASE):
        mon = _MONTHS[m[1].lower()]
        y = int(m[3]) if m[3] else _guess_year(ref, mon, int(m[2]))
        add(_safe_date(y, mon, int(m[2])), m.start())
    found.sort(key=lambda d: d["pos"])
    return found


def _guess_year(ref: date, month: int, day: int) -> int:
    cand = _safe_date(ref.year, month, day)
    if cand is None:
        return ref.year
    return ref.year if cand >= ref - timedelta(days=45) else ref.year + 1


def due_date(dates: list[dict]) -> Optional[dict]:
    keyed = [d for d in dates if _DUE_KEYS.search(d["ctx"])]
    return keyed[0] if keyed else None


# -------------------------------------------------------- payment methods

def _digest(kind: str, norm: str) -> str:
    return hashlib.sha256(f"{kind}:{norm}".encode()).hexdigest()[:24]


def iban_ok(iban: str) -> bool:
    s = re.sub(r"\s+", "", iban or "").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    want = _IBAN_LEN.get(s[:2])
    if want is not None and len(s) != want:
        return False
    rearr = s[4:] + s[:4]
    num = "".join(str(int(c, 36)) for c in rearr)
    return int(num) % 97 == 1


def aba_ok(routing: str) -> bool:
    if not re.fullmatch(r"\d{9}", routing or ""):
        return False
    d = [int(c) for c in routing]
    return (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])) % 10 == 0


_IBAN_RE = re.compile(r"\b[A-Za-z]{2}\d{2}(?:[  -]?[A-Za-z0-9]{3,4}){3,8}(?:[  -]?[A-Za-z0-9]{1,4})?\b")
_ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
_BTC_BECH = re.compile(r"\b(?:bc1)[ac-hj-np-z02-9]{11,71}\b")
_BTC_LEGACY = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
_TRON_RE = re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")
_RU_ACCT = re.compile(r"(?:р\s*/\s*с|р/сч|расч[её]тн\w*\s+сч[её]т\w*|сч[её]т\w*|account)[^\d]{0,24}(\d{20})\b", re.IGNORECASE)
_RU_BIK = re.compile(r"(?:бик|bik)[^\d]{0,8}(\d{9})\b", re.IGNORECASE)
_UK = re.compile(r"\b(\d{2})-(\d{2})-(\d{2})\b[^\d]{0,40}(\d{8})\b")
_US_ROUTING = re.compile(r"(?:routing|aba|transit)[^\d]{0,24}(\d{9})\b", re.IGNORECASE)
_US_ACCT = re.compile(r"(?:account|acct)(?:\s*(?:no|number|#))?[^\d]{0,16}(\d{6,17})\b", re.IGNORECASE)
_CRYPTO_CTX = re.compile(r"bitcoin|btc|wallet|кошел[её]к|usdt|crypto|крипт", re.IGNORECASE)


def _mask(kind: str, norm: str) -> str:
    tail = norm[-4:]
    if kind == "iban":
        return f"{norm[:2]}•• •••• {tail}"
    if kind in ("eth", "btc", "tron"):
        return f"{norm[:4]}…{norm[-4:]}"
    return f"•••• {tail}"


def find_methods(text: str) -> list[dict]:
    """Payment destinations mentioned in ``text``. No raw values returned."""
    found: dict[str, dict] = {}

    def add(kind: str, norm: str, extra: Optional[dict] = None):
        key = _digest(kind, norm)
        if key not in found:
            rec = {"kind": kind, "key": key, "mask": _mask(kind, norm)}
            if extra:
                rec.update(extra)
            found[key] = rec

    for m in _IBAN_RE.finditer(text or ""):
        # The regex may over-capture trailing words; keep the longest valid prefix.
        tokens = re.split(r"[  -]+", m.group(0))
        for n in range(len(tokens), 2, -1):
            cand = "".join(tokens[:n]).upper()
            if iban_ok(cand):
                add("iban", cand, {"country": cand[:2]})
                break
    for m in _ETH_RE.finditer(text or ""):
        add("eth", m.group(0).lower())
    for m in _BTC_BECH.finditer(text or ""):
        add("btc", m.group(0).lower())
    if _CRYPTO_CTX.search(text or ""):
        for m in _BTC_LEGACY.finditer(text or ""):
            add("btc", m.group(0))
    for m in _TRON_RE.finditer(text or ""):
        add("tron", m.group(0))
    for m in _RU_ACCT.finditer(text or ""):
        bik = _RU_BIK.search(text or "")
        add("ru_acct", (bik.group(1) if bik else "") + m.group(1))
    for m in _UK.finditer(text or ""):
        add("uk_acct", f"{m[1]}{m[2]}{m[3]}-{m[4]}")
    for m in _US_ROUTING.finditer(text or ""):
        if aba_ok(m.group(1)):
            acct = _US_ACCT.search(text or "")
            add("us_acct", m.group(1) + ":" + (acct.group(1) if acct else ""))
    return list(found.values())


_REF_RE = re.compile(
    r"(?:invoice|inv\.?|bill|order|reference|ref\.?|счет|счёт|квитанци\w+|заказ|№|no\.?)\s*(?:number|no\.?|#|№|:|-)*\s*([A-Z0-9][A-Z0-9\-/]{2,24})",
    re.IGNORECASE,
)


def find_refs(text: str) -> list[str]:
    out: list[str] = []
    for m in _REF_RE.finditer(text or ""):
        v = m.group(1).strip("-/").upper()
        if re.search(r"\d", v) and v not in out and not re.fullmatch(r"(19|20)\d{2}", v):
            out.append(v)
        if len(out) >= 3:
            break
    return out


def extract_facts(text: str, ref: Optional[date] = None, prefer_dmy: bool = True) -> dict:
    amounts = find_amounts(text)
    dates = find_dates(text, ref, prefer_dmy)
    dd = due_date(dates)
    pa = primary_amount(amounts)
    return {
        "amount": pa,
        "amounts": amounts[:6],
        "due": dd["date"].isoformat() if dd else None,
        "due_ambiguous": bool(dd and dd["ambiguous"]),
        "methods": find_methods(text),
        "refs": find_refs(text),
    }
