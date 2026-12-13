// Port of domains.py: registrable domain, look-alike / homoglyph detection, brand map.
import { search } from "./textutil.js";
import { pyStrip, stripChars, rstripChars } from "./textutil.js";
import { ADDR_ANGLE, ADDR_BARE, URL_AUTHORITY, BARE_HOST, PORT_SUFFIX, NUMERIC_HOST, IPV4 } from "./patterns.js";

const MULTI_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
  "com.au", "net.au", "org.au", "gov.au",
  "co.nz", "co.jp", "ne.jp", "or.jp", "co.kr", "co.in", "net.in",
  "com.br", "com.ar", "com.mx", "com.tr", "com.cn", "com.hk", "com.sg",
  "com.ua", "co.za", "com.pl", "com.ru", "org.ru", "net.ru", "co.il",
]);

export const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy",
  "ow.ly", "buff.ly", "tiny.cc", "shorturl.at", "rebrand.ly", "t.ly",
  "clck.ru", "vk.cc", "lnkd.in", "s.id", "qrco.de",
]);

export const RISKY_TLDS = new Set([
  "zip", "mov", "top", "xyz", "click", "work", "support", "loan", "country",
  "gq", "tk", "ml", "cf", "ga", "cam", "rest", "monster", "icu", "buzz",
]);

// Insertion order matters (first brand mentioned wins), so this is a Map.
export const BRANDS = new Map(Object.entries({
  paypal: ["paypal.com", "paypal.me"],
  amazon: ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.es", "amazon.it", "amazon.in", "amazon.co.jp", "amazonaws.com", "amazon.ca"],
  apple: ["apple.com", "icloud.com"],
  microsoft: ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"],
  google: ["google.com", "gmail.com", "googlemail.com", "youtube.com", "goog.le"],
  netflix: ["netflix.com"],
  spotify: ["spotify.com"],
  dhl: ["dhl.com", "dhl.de"],
  fedex: ["fedex.com"],
  ups: ["ups.com"],
  usps: ["usps.com"],
  docusign: ["docusign.com", "docusign.net"],
  dropbox: ["dropbox.com"],
  facebook: ["facebook.com", "facebookmail.com", "fb.com", "meta.com"],
  instagram: ["instagram.com"],
  linkedin: ["linkedin.com"],
  whatsapp: ["whatsapp.com"],
  telegram: ["telegram.org", "t.me"],
  binance: ["binance.com"],
  coinbase: ["coinbase.com"],
  metamask: ["metamask.io"],
  ledger: ["ledger.com"],
  trezor: ["trezor.io"],
  chase: ["chase.com"],
  wellsfargo: ["wellsfargo.com"],
  bankofamerica: ["bankofamerica.com"],
  citibank: ["citi.com", "citibank.com"],
  hsbc: ["hsbc.com", "hsbc.co.uk"],
  revolut: ["revolut.com"],
  wise: ["wise.com"],
  stripe: ["stripe.com"],
  irs: ["irs.gov"],
  hmrc: ["hmrc.gov.uk", "gov.uk"],
  sberbank: ["sberbank.ru", "sber.ru"],
  sber: ["sberbank.ru", "sber.ru"],
  tinkoff: ["tinkoff.ru", "tbank.ru"],
  gosuslugi: ["gosuslugi.ru"],
  alfabank: ["alfabank.ru"],
  vtb: ["vtb.ru"],
  avito: ["avito.ru"],
  ozon: ["ozon.ru"],
  wildberries: ["wildberries.ru"],
  cdek: ["cdek.ru"],
  boxberry: ["boxberry.ru"],
  steam: ["steampowered.com", "steamcommunity.com"],
  adobe: ["adobe.com"],
  zoom: ["zoom.us", "zoom.com"],
  airbnb: ["airbnb.com"],
  booking: ["booking.com"],
  uber: ["uber.com"],
}).map(([k, v]) => [k, new Set(v)]));

const CONFUSABLES = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
  "і": "i", "ї": "i", "ѕ": "s", "ј": "j", "ԁ": "d", "ɡ": "g", "ο": "o",
  "ν": "v", "α": "a", "ρ": "p", "ı": "i", "ⅼ": "l", "ǀ": "l", "０": "0",
};

export function splitAddress(value) {
  value = pyStrip(value ?? "");
  let m = search(ADDR_ANGLE, value);
  if (m) {
    const email = pyStrip(m[1]).toLowerCase();
    const name = pyStrip(stripChars(pyStrip(stripChars(pyStrip(value.slice(0, m.index)), '"')), "'"));
    return [name, email];
  }
  m = search(ADDR_BARE, value);
  if (m) {
    const email = m[1].toLowerCase();
    const name = stripChars(value.split(m[1]).join(""), " <>\"'");
    return [name, email];
  }
  return [stripChars(value, '"'), ""];
}

export function hostOf(urlOrEmail) {
  const s = pyStrip(urlOrEmail ?? "");
  if (s.includes("@") && !s.includes("://")) {
    return stripChars(pyStrip(s.slice(s.lastIndexOf("@") + 1)).toLowerCase(), ">.");
  }
  let auth;
  let m = search(URL_AUTHORITY, s);
  if (m) auth = m[1];
  else if (search(BARE_HOST, s)) auth = s.split(/[/?#]/, 1)[0];
  else return "";
  auth = auth.slice(auth.lastIndexOf("@") + 1);
  auth = auth.replace(PORT_SUFFIX, "");
  return rstripChars(pyStrip(auth).toLowerCase(), ".");
}

export function registrable(host) {
  host = rstripChars(pyStrip(host ?? "").toLowerCase(), ".");
  if (!host || search(NUMERIC_HOST, host)) return host;
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const last2 = parts.slice(-2).join(".");
  if (MULTI_SUFFIXES.has(last2) && parts.length >= 3) return parts.slice(-3).join(".");
  return last2;
}

export function labelOf(domain) {
  const d = registrable(domain);
  return d ? d.split(".")[0] : "";
}

export function isIpHost(host) {
  host = host || "";
  return !!search(IPV4, host) || host.startsWith("[");
}

export function isPunycode(host) {
  return (host || "").split(".").some((l) => l.startsWith("xn--"));
}

// Python names a character's script from its Unicode name ("LATIN SMALL LETTER A" -> LATIN). JS has no
// character names, so the script property is used. Scripts that are not listed collapse into one "OTHER" bucket
// (differs from Python only for a label mixing two different unlisted scripts).
const SCRIPTS = [
  ["LATIN", /\p{Script=Latin}/u], ["CYRILLIC", /\p{Script=Cyrillic}/u], ["GREEK", /\p{Script=Greek}/u],
  ["ARMENIAN", /\p{Script=Armenian}/u], ["HEBREW", /\p{Script=Hebrew}/u], ["ARABIC", /\p{Script=Arabic}/u],
  ["CJK", /\p{Script=Han}/u], ["HIRAGANA", /\p{Script=Hiragana}/u], ["KATAKANA", /\p{Script=Katakana}/u],
  ["HANGUL", /\p{Script=Hangul}/u], ["THAI", /\p{Script=Thai}/u], ["DEVANAGARI", /\p{Script=Devanagari}/u],
  ["GEORGIAN", /\p{Script=Georgian}/u],
];

function scriptOf(ch) {
  const cp = ch.codePointAt(0);
  // Python takes the first word of the character NAME: these Latin-script look-alikes are not named "LATIN ..."
  if ((cp >= 0xff21 && cp <= 0xff3a) || (cp >= 0xff41 && cp <= 0xff5a)) return "FULLWIDTH";
  if (cp >= 0x1d400 && cp <= 0x1d7ff) return "MATHEMATICAL";
  if (/\p{Lm}/u.test(ch)) return "MODIFIER";
  if (cp === 0xaa) return "FEMININE";
  if (cp === 0xba) return "MASCULINE";
  for (const [name, re] of SCRIPTS) if (re.test(ch)) return name;
  return "OTHER";
}

export function hasMixedScripts(host) {
  for (const label of (host || "").split(".")) {
    const scripts = new Set();
    for (const ch of label) if (/\p{L}/u.test(ch)) scripts.add(scriptOf(ch));
    if (scripts.size > 1) return true;
  }
  return false;
}

export function skeleton(label) {
  let s = (label || "").toLowerCase().normalize("NFKC");
  s = Array.from(s, (ch) => CONFUSABLES[ch] ?? ch).join("");
  s = s.split("rn").join("m").split("vv").join("w").split("cl").join("d");
  s = s.split("0").join("o").split("1").join("l").split("5").join("s").split("3").join("e");
  return s.split("-").join("").split("_").join("");
}

/** Damerau-Levenshtein (optimal string alignment), early exit above ``limit``. */
export function editDistance(a, b, limit = 3) {
  if (a === b) return 0;
  a = Array.from(a);
  b = Array.from(b);
  if (Math.abs(a.length - b.length) > limit) return limit + 1;
  let prev2 = null;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = new Array(b.length + 1).fill(0);
    cur[0] = i;
    let best = cur[0];
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (prev2 !== null && i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        cur[j] = Math.min(cur[j], prev2[j - 2] + 1);
      }
      best = Math.min(best, cur[j]);
    }
    if (best > limit) return limit + 1;
    prev2 = prev;
    prev = cur;
  }
  return prev[prev.length - 1];
}

const AFFIX = ["secure", "login", "verify", "account", "support", "billing", "pay", "service", "update", "help", "alert", "center", "portal"];

/** [candidate, reason] if ``domain`` imitates one of ``candidates``, else null. */
export function lookalikeOf(domain, candidates) {
  const dom = registrable(domain);
  if (!dom) return null;
  const dlabel = labelOf(dom);
  const dtld = dom.slice(dlabel.length + 1);
  for (let cand of candidates) {
    cand = registrable(cand);
    if (!cand || cand === dom) continue;
    const clabel = labelOf(cand);
    const ctld = cand.slice(clabel.length + 1);
    if (Array.from(clabel).length < 4) continue;
    if (dlabel === clabel && dtld !== ctld) return [cand, "tld_swap"];
    if (skeleton(dlabel) === skeleton(clabel) && dlabel !== clabel) return [cand, "homoglyph"];
    const limit = Array.from(clabel).length < 9 ? 1 : 2;
    if (editDistance(dlabel, clabel, limit) <= limit) return [cand, "typo"];
    if (dlabel.includes(clabel) && dlabel !== clabel && !dlabel.includes("\n") && AFFIX.some((w) => dlabel.includes(w))) {
      return [cand, "affix"];
    }
  }
  return null;
}

const BRAND_RES = new Map(Array.from(BRANDS.keys(), (b) => [b, new RegExp(`(?<![a-z0-9])${b.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![a-z0-9])`)]));

export function brandInText(text) {
  const t = (text || "").toLowerCase();
  for (const [brand, re] of BRAND_RES) if (re.test(t)) return brand;
  return null;
}

export function brandOfficial(brand, domain) {
  const set = BRANDS.get(brand);
  return !!set && set.has(registrable(domain));
}

export function allOfficialDomains() {
  const s = new Set();
  for (const ds of BRANDS.values()) for (const d of ds) s.add(d);
  return Array.from(s).sort();
}
