// Port of payment.py: deterministic extraction of payment instructions, amounts, dates and references.
// Raw account numbers never leave this module in persisted form: only ``key`` (SHA-256 prefix) and a mask.
import { search, pyStrip, stripChars, pyInt, asciiDigits } from "./textutil.js";
import {
  AMT_A, AMT_B, AMOUNT_KEYS, DUE_KEYS, IBAN_RE, ETH_RE, BTC_BECH, BTC_LEGACY, TRON_RE, RU_ACCT, RU_BIK, UK_ACCT,
  US_ROUTING, US_ACCT, CRYPTO_CTX, REF_RE, DIGIT, WS_RUN, IBAN_FULL, IBAN_SPLIT, DIGITS9, REF_YEAR, DATE_ISO,
  DATE_DOT, DATE_SLASH, DATE_DAY_MONTH, DATE_MONTH_DAY,
} from "./patterns.js";
import { sha256Hex } from "./sha256.js";

const IBAN_LEN = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22,
  BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28,
  EE: 20, EG: 29, ES: 24, FI: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23,
  GL: 18, GR: 27, GT: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26,
  IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LI: 21, LT: 20, LU: 20, LV: 21,
  MC: 27, MD: 24, ME: 22, MK: 19, MR: 27, MT: 31, MU: 30, NL: 18, NO: 15,
  PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, SA: 24, SE: 24,
  SI: 19, SK: 24, SM: 27, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20,
};

const CUR_MAP = new Map(Object.entries({
  "$": "USD", usd: "USD", "€": "EUR", eur: "EUR", "£": "GBP", gbp: "GBP",
  "₽": "RUB", rub: "RUB", rur: "RUB", "руб": "RUB", "рублей": "RUB", "рубля": "RUB", "р": "RUB",
  chf: "CHF", cad: "CAD", aud: "AUD", jpy: "JPY", "¥": "JPY", cny: "CNY",
  uah: "UAH", "₴": "UAH", "грн": "UAH", kzt: "KZT", "₸": "KZT", try: "TRY", "₺": "TRY",
  inr: "INR", "₹": "INR",
}));

const MONTHS = {
  january: 1, jan: 1, february: 2, feb: 2, march: 3, mar: 3, april: 4, apr: 4,
  may: 5, june: 6, jun: 6, july: 7, jul: 7, august: 8, aug: 8, september: 9,
  sep: 9, sept: 9, october: 10, oct: 10, november: 11, nov: 11, december: 12, dec: 12,
  "января": 1, "февраля": 2, "марта": 3, "апреля": 4, "мая": 5, "июня": 6, "июля": 7, "августа": 8,
  "сентября": 9, "октября": 10, "ноября": 11, "декабря": 12,
  enero: 1, febrero: 2, marzo: 3, abril: 4, mayo: 5, junio: 6, julio: 7, agosto: 8,
  septiembre: 9, octubre: 10, noviembre: 11, diciembre: 12,
  januar: 1, februar: 2, "märz": 3, maerz: 3, juni: 6, juli: 7, oktober: 10, dezember: 12,
  janvier: 1, "février": 2, fevrier: 2, mars: 3, avril: 4, mai: 5, juin: 6,
  juillet: 7, "août": 8, aout: 8, septembre: 9, octobre: 10, novembre: 11, "décembre": 12,
  decembre: 12,
};
const monthNum = (name) => MONTHS[name.toLowerCase()];

/** Python round(x, 2) for the values met here (at most 2 decimals, so no exact ties). */
export const round2 = (x) => Number(x.toFixed(2));

// ---------------------------------------------------------------- numbers

export function parseNumber(raw) {
  let s = pyStrip(String(raw ?? "").replace(/\u00a0/g, " ")).split(" ").join("");
  if (!s || !search(DIGIT, s)) return null;
  s = asciiDigits(s);
  if (s.includes(",") && s.includes(".")) {
    if (s.lastIndexOf(",") > s.lastIndexOf(".")) s = s.split(".").join("").replace(",", ".");
    else s = s.split(",").join("");
  } else if (s.includes(",")) {
    const k = s.lastIndexOf(",");
    const head = s.slice(0, k), tail = s.slice(k + 1);
    if ((tail.length === 1 || tail.length === 2) && !head.includes(",")) s = head + "." + tail;
    else s = s.split(",").join("");
  } else if (s.split(".").length - 1 > 1) {
    s = s.split(".").join("");
  } else if (s.split(".").length - 1 === 1) {
    const k = s.indexOf(".");
    const head = s.slice(0, k), tail = s.slice(k + 1);
    if (tail.length === 3 && head.length >= 1 && head.length <= 3) s = head + tail;
  }
  if (!/^[0-9]+\.?[0-9]*$|^\.[0-9]+$/.test(s)) return null; // Python float() would raise ValueError
  const v = Number(s);
  return v === v && v < 1e12 ? v : null;
}

function curCode(token) {
  const t = String(token || "").toLowerCase().replace(/\.+$/, "");
  if (CUR_MAP.has(t)) return CUR_MAP.get(t);
  return Array.from(String(token || "").toUpperCase()).slice(0, 3).join("");
}

export function findAmounts(text) {
  text = text || "";
  const out = [], seen = new Set();
  for (const rx of [AMT_A, AMT_B]) {
    for (const m of text.matchAll(rx)) {
      const val = parseNumber(m.groups.num);
      if (val === null || val <= 0) continue;
      const cur = curCode(m.groups.cur);
      const key = `${round2(val)}|${cur}|${Math.floor(m.index / 8)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const ctx = text.slice(Math.max(0, m.index - 48), m.index);
      out.push({ value: round2(val), currency: cur, pos: m.index, keyed: !!search(AMOUNT_KEYS, ctx) });
    }
  }
  return out;
}

export function primaryAmount(amounts) {
  if (!amounts.length) return null;
  const keyed = amounts.filter((a) => a.keyed);
  const pool = keyed.length ? keyed : amounts;
  let best = pool[0];
  for (const a of pool) if (a.value > best.value) best = a;
  return best;
}

// ------------------------------------------------------------------ dates (plain {y,m,d}, UTC calendar)

const dayNum = (d) => Date.UTC(d.y, d.m - 1, d.d) / 86400000;

function safeDate(y, m, d) {
  if (!(y >= 1 && y <= 9999) || !(m >= 1 && m <= 12) || d < 1) return null;
  const t = new Date(Date.UTC(2000, m - 1, d)); // year handled separately to dodge the 0-99 quirk
  t.setUTCFullYear(y, m - 1, d);
  if (t.getUTCFullYear() !== y || t.getUTCMonth() !== m - 1 || t.getUTCDate() !== d) return null;
  return { y, m, d };
}

export const isoDate = (d) => `${String(d.y).padStart(4, "0")}-${String(d.m).padStart(2, "0")}-${String(d.d).padStart(2, "0")}`;

function guessYear(ref, month, day) {
  const cand = safeDate(ref.y, month, day);
  if (cand === null) return ref.y;
  return dayNum(cand) >= dayNum(ref) - 45 ? ref.y : ref.y + 1;
}

/** ``ref`` is {y,m,d}. Returns [{date:{y,m,d}, pos, ambiguous, ctx}] ordered by position. */
export function findDates(text, ref, preferDmy = true) {
  text = text || "";
  const found = [];
  const add = (d, pos, ambiguous = false) => {
    if (d && d.y >= 2000 && d.y <= 2100) found.push({ date: d, pos, ambiguous, ctx: text.slice(Math.max(0, pos - 60), pos) });
  };
  for (const m of text.matchAll(DATE_ISO)) add(safeDate(pyInt(m[1]), pyInt(m[2]), pyInt(m[3])), m.index);
  for (const m of text.matchAll(DATE_DOT)) {
    const y = pyInt(m[3]) + (m[3].length === 2 ? 2000 : 0);
    add(safeDate(y, pyInt(m[2]), pyInt(m[1])), m.index);
  }
  for (const m of text.matchAll(DATE_SLASH)) {
    const a = pyInt(m[1]), b = pyInt(m[2]);
    const y = pyInt(m[3]) + (m[3].length === 2 ? 2000 : 0);
    if (a > 12) add(safeDate(y, b, a), m.index);
    else if (b > 12) add(safeDate(y, a, b), m.index);
    else add(preferDmy ? safeDate(y, b, a) : safeDate(y, a, b), m.index, true);
  }
  for (const m of text.matchAll(DATE_DAY_MONTH)) {
    const mon = monthNum(m[2]);
    const day = pyInt(m[1]);
    const y = m[3] ? pyInt(m[3]) : guessYear(ref, mon, day);
    add(safeDate(y, mon, day), m.index);
  }
  for (const m of text.matchAll(DATE_MONTH_DAY)) {
    const mon = monthNum(m[1]);
    const day = pyInt(m[2]);
    const y = m[3] ? pyInt(m[3]) : guessYear(ref, mon, day);
    add(safeDate(y, mon, day), m.index);
  }
  found.sort((a, b) => a.pos - b.pos);
  return found;
}

export function dueDate(dates) {
  return dates.find((d) => search(DUE_KEYS, d.ctx)) || null;
}

// -------------------------------------------------------- payment methods

const digest = (kind, norm) => sha256Hex(`${kind}:${norm}`).slice(0, 24);

export function ibanOk(iban) {
  let s = String(iban ?? "").replace(WS_RUN, "").toUpperCase();
  if (!search(IBAN_FULL, s)) return false;
  s = asciiDigits(s);
  const want = IBAN_LEN[s.slice(0, 2)];
  if (want !== undefined && s.length !== want) return false;
  const rearr = s.slice(4) + s.slice(0, 4);
  let num = "";
  for (const c of rearr) num += parseInt(c, 36).toString();
  return BigInt(num) % 97n === 1n;
}

export function abaOk(routing) {
  if (!search(DIGITS9, routing || "")) return false;
  const d = Array.from(asciiDigits(routing), Number);
  return (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])) % 10 === 0;
}

function mask(kind, norm) {
  const tail = norm.slice(-4);
  if (kind === "iban") return `${norm.slice(0, 2)}•• •••• ${tail}`;
  if (kind === "eth" || kind === "btc" || kind === "tron") return `${norm.slice(0, 4)}…${norm.slice(-4)}`;
  return `•••• ${tail}`;
}

/** Payment destinations mentioned in ``text``. No raw values returned. */
export function findMethods(text) {
  text = text || "";
  const found = new Map();
  const add = (kind, norm, extra) => {
    const key = digest(kind, norm);
    if (!found.has(key)) found.set(key, { kind, key, mask: mask(kind, norm), ...(extra || {}) });
  };
  for (const m of text.matchAll(IBAN_RE)) {
    const tokens = m[0].split(IBAN_SPLIT);
    for (let n = tokens.length; n > 2; n--) {
      const cand = tokens.slice(0, n).join("").toUpperCase();
      if (ibanOk(cand)) { add("iban", cand, { country: cand.slice(0, 2) }); break; }
    }
  }
  for (const m of text.matchAll(ETH_RE)) add("eth", m[0].toLowerCase());
  for (const m of text.matchAll(BTC_BECH)) add("btc", m[0].toLowerCase());
  if (search(CRYPTO_CTX, text)) for (const m of text.matchAll(BTC_LEGACY)) add("btc", m[0]);
  for (const m of text.matchAll(TRON_RE)) add("tron", m[0]);
  for (const m of text.matchAll(RU_ACCT)) {
    const bik = search(RU_BIK, text);
    add("ru_acct", (bik ? bik[1] : "") + m[1]);
  }
  for (const m of text.matchAll(UK_ACCT)) add("uk_acct", `${m[1]}${m[2]}${m[3]}-${m[4]}`);
  for (const m of text.matchAll(US_ROUTING)) {
    if (abaOk(m[1])) {
      const acct = search(US_ACCT, text);
      add("us_acct", m[1] + ":" + (acct ? acct[1] : ""));
    }
  }
  return Array.from(found.values());
}

export function findRefs(text) {
  const out = [];
  for (const m of (text || "").matchAll(REF_RE)) {
    const v = stripChars(m[1], "-/").toUpperCase();
    if (search(DIGIT, v) && !out.includes(v) && !search(REF_YEAR, v)) out.push(v);
    if (out.length >= 3) break;
  }
  return out;
}

export function extractFacts(text, ref, preferDmy = true) {
  const amounts = findAmounts(text);
  const dates = findDates(text, ref, preferDmy);
  const dd = dueDate(dates);
  const pa = primaryAmount(amounts);
  return {
    amount: pa,
    amounts: amounts.slice(0, 6),
    due: dd ? isoDate(dd.date) : null,
    due_ambiguous: !!(dd && dd.ambiguous),
    methods: findMethods(text),
    refs: findRefs(text),
  };
}
