// Port of textutil.py plus the Python string semantics the engine relies on
// (code-point slicing, str.strip(), str.splitlines(), Unicode digits). Pure JS, no DOM: works in a service worker.
import { HIDDEN_STYLE, URL_RE, SQUASH_SPACES, SQUASH_BLANKS } from "./patterns.js";

// ---------------------------------------------------------------- Python string helpers

/** Stateless search: regexes carry the g flag so lastIndex can be used as Python's ``pos``. */
export function search(re, text, pos = 0) {
  re.lastIndex = pos;
  const m = re.exec(text);
  re.lastIndex = 0;
  return m;
}

const SURROGATE = /[\ud800-\udfff]/;
// str.isspace(): used by strip(), split(), splitlines()-adjacent logic
const PY_SPACE = "\\t\\n\\v\\f\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
const STRIP_RE = new RegExp(`^[${PY_SPACE}]+|[${PY_SPACE}]+$`, "gu");
const SPLIT_WS = new RegExp(`[${PY_SPACE}]+`, "u");
const LINE_BREAKS = /\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]/;

/** Number of code points (Python len()). */
export function plen(s) {
  if (!SURROGATE.test(s)) return s.length;
  let n = 0;
  for (const _ of s) n++; // eslint-disable-line no-unused-vars
  return n;
}

/** Python s[a:b] for non-negative a, b counted in code points. */
export function pslice(s, a = 0, b = undefined) {
  s = s ?? "";
  if (!SURROGATE.test(s)) return s.slice(a, b);
  return Array.from(s).slice(a, b).join("");
}

/** str.strip() with no argument (Unicode whitespace, not U+FEFF). */
export function pyStrip(s) {
  return String(s ?? "").replace(STRIP_RE, "");
}

/** str.strip(chars) */
export function stripChars(s, chars) {
  const set = new Set(Array.from(chars));
  const a = Array.from(String(s ?? ""));
  let i = 0, j = a.length;
  while (i < j && set.has(a[i])) i++;
  while (j > i && set.has(a[j - 1])) j--;
  return a.slice(i, j).join("");
}

export function rstripChars(s, chars) {
  const set = new Set(Array.from(chars));
  const a = Array.from(String(s ?? ""));
  let j = a.length;
  while (j > 0 && set.has(a[j - 1])) j--;
  return a.slice(0, j).join("");
}

/** str.split() with no argument. */
export function pySplitWs(s) {
  return pyStrip(s).split(SPLIT_WS).filter((x) => x !== "");
}

/** str.splitlines() */
export function splitlines(s) {
  s = String(s ?? "");
  if (!s) return [];
  const parts = s.split(LINE_BREAKS);
  if (parts.length && parts[parts.length - 1] === "") parts.pop();
  return parts;
}

/** Python int()/float() accept any Unicode decimal digit; JS does not. Map them to ASCII. */
export function asciiDigits(s) {
  return String(s).replace(/\p{Nd}/gu, (ch) => {
    let cp = ch.codePointAt(0);
    let zero = cp;
    while (zero > 0 && /\p{Nd}/u.test(String.fromCodePoint(zero - 1)) && cp - zero < 9) zero--;
    return String(cp - zero);
  });
}

export function pyInt(s) {
  return parseInt(asciiDigits(s), 10);
}

export function clip(s, n) {
  s = pyStrip(s ?? "");
  return plen(s) <= n ? s : pslice(s, 0, n - 1) + "…";
}

// ---------------------------------------------------------------- HTML -> text

const VOID = new Set(["br", "hr", "img", "input", "meta", "link", "area", "base", "col", "embed", "source", "track", "wbr"]);
const BLOCK_OPEN = new Set(["p", "div", "tr", "li", "h1", "h2", "h3", "table", "section"]);
const BLOCK_CLOSE = new Set(["p", "div", "tr", "li", "table", "section"]);

// The common named entities. Python's html.unescape knows all 2231 of the HTML5 table; the rest stay as typed.
const ENT = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0", copy: "©", reg: "®", trade: "™", hellip: "…",
  mdash: "—", ndash: "–", lsquo: "‘", rsquo: "’", ldquo: "“", rdquo: "”", laquo: "«", raquo: "»", bull: "•",
  middot: "·", times: "×", euro: "€", pound: "£", yen: "¥", cent: "¢", sect: "§", deg: "°", plusmn: "±",
  eacute: "é", egrave: "è", agrave: "à", aacute: "á", iacute: "í", oacute: "ó", uacute: "ú", ntilde: "ñ",
  uuml: "ü", ouml: "ö", auml: "ä", szlig: "ß", ccedil: "ç", zwnj: "‌", zwj: "‍", shy: "­",
  ensp: " ", emsp: " ", thinsp: " ",
};
const CP1252 = { 0x80: 0x20ac, 0x82: 0x201a, 0x83: 0x192, 0x84: 0x201e, 0x85: 0x2026, 0x86: 0x2020, 0x87: 0x2021, 0x88: 0x2c6, 0x89: 0x2030, 0x8a: 0x160, 0x8b: 0x2039, 0x8c: 0x152, 0x8e: 0x17d, 0x91: 0x2018, 0x92: 0x2019, 0x93: 0x201c, 0x94: 0x201d, 0x95: 0x2022, 0x96: 0x2013, 0x97: 0x2014, 0x98: 0x2dc, 0x99: 0x2122, 0x9a: 0x161, 0x9b: 0x203a, 0x9c: 0x153, 0x9e: 0x17e, 0x9f: 0x178 };

export function unescapeHtml(s) {
  if (!s.includes("&")) return s;
  return s.replace(/&(?:#([0-9]+);?|#[xX]([0-9a-fA-F]+);?|([A-Za-z][A-Za-z0-9]*);)/g, (all, dec, hex, name) => {
    if (name !== undefined) return Object.prototype.hasOwnProperty.call(ENT, name) ? ENT[name] : all;
    let cp = dec !== undefined ? parseInt(dec, 10) : parseInt(hex, 16);
    if (cp in CP1252) cp = CP1252[cp];
    if (cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return "�";
    return String.fromCodePoint(cp);
  });
}

/** A small tolerant tokenizer that mirrors what Python's html.parser feeds the extractor. */
function* tokens(src) {
  let i = 0;
  const n = src.length;
  let text = "";
  let cdata = null; // "script" | "style" while inside raw text
  const flush = function* () {
    if (text) { const t = text; text = ""; yield { type: "data", data: t }; }
  };
  while (i < n) {
    if (cdata) {
      const re = new RegExp(`</${cdata}(?=[\\s/>])`, "i");
      const m = re.exec(src.slice(i));
      if (!m) { text += src.slice(i); i = n; break; }
      text += src.slice(i, i + m.index);
      i += m.index;
      yield* flush();
      cdata = null;
      // fall through: the end tag is parsed below
    }
    const lt = src.indexOf("<", i);
    if (lt === -1) { text += src.slice(i); i = n; break; }
    text += src.slice(i, lt);
    i = lt;
    if (src.startsWith("<!--", i)) {
      const end = src.indexOf("-->", i + 4);
      yield* flush();
      i = end === -1 ? n : end + 3;
      continue;
    }
    const next = src[i + 1] || "";
    if (next === "!" || next === "?") {
      const end = src.indexOf(">", i + 2);
      yield* flush();
      i = end === -1 ? n : end + 1;
      continue;
    }
    const isEnd = next === "/";
    const nameStart = i + (isEnd ? 2 : 1);
    const nm = /^[A-Za-z][^\s/>]*/.exec(src.slice(nameStart, nameStart + 80));
    if (!nm) { text += "<"; i += 1; continue; }
    // read to the closing '>' honouring quotes
    let j = nameStart + nm[0].length;
    let q = null;
    while (j < n) {
      const c = src[j];
      if (q) { if (c === q) q = null; }
      else if (c === '"' || c === "'") q = c;
      else if (c === ">") break;
      j++;
    }
    if (j >= n) { text += src.slice(i); i = n; break; } // unterminated tag: treated as text
    const inner = src.slice(nameStart + nm[0].length, j);
    yield* flush();
    const tag = nm[0].toLowerCase();
    if (isEnd) {
      yield { type: "end", tag };
    } else {
      const selfClose = /\/\s*$/.test(inner);
      const attrs = parseAttrs(inner);
      yield { type: "start", tag, attrs };
      if (selfClose) yield { type: "end", tag };
      else if (tag === "script" || tag === "style") cdata = tag;
    }
    i = j + 1;
  }
  yield* flush();
}

function parseAttrs(s) {
  const out = [];
  const re = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(s))) {
    const v = m[2] ?? m[3] ?? m[4] ?? "";
    out.push([m[1].toLowerCase(), unescapeHtml(v)]);
  }
  return out;
}

function squash(parts) {
  let text = parts.join("");
  text = text.replace(SQUASH_SPACES, " ");
  text = text.replace(SQUASH_BLANKS, "\n\n");
  return pyStrip(text);
}

/** Return {text, hidden_text, links} for an HTML body (port of textutil.parse_html). */
export function parseHtml(src) {
  const visible = [], hidden = [], links = [];
  let skip = 0, hiddenDepth = 0, anchor = null;
  const stack = [];
  const emit = (s) => (hiddenDepth ? hidden : visible).push(s);
  try {
    for (const tk of tokens(src || "")) {
      if (tk.type === "data") {
        if (skip) continue;
        const d = unescapeHtml(tk.data);
        emit(d);
        if (anchor) anchor.text.push(d);
      } else if (tk.type === "start") {
        const t = tk.tag;
        const a = {};
        for (const [k, v] of tk.attrs) a[k] = v;
        if (t === "script" || t === "style" || t === "head") skip++;
        if (VOID.has(t)) {
          if (t === "br") emit("\n");
          continue;
        }
        const isHidden = !!search(HIDDEN_STYLE, a.style ?? "") || "hidden" in a || a["aria-hidden"] === "true";
        stack.push([t, isHidden]);
        if (isHidden) hiddenDepth++;
        if (t === "a") anchor = { href: pyStrip(a.href ?? ""), text: [], hidden: hiddenDepth > 0 };
        if (BLOCK_OPEN.has(t)) emit("\n");
      } else {
        const t = tk.tag;
        if ((t === "script" || t === "style" || t === "head") && skip) skip--;
        if (VOID.has(t)) continue;
        for (let i = stack.length - 1; i >= 0; i--) {
          if (stack[i][0] === t) {
            for (const [, hid] of stack.slice(i)) if (hid && hiddenDepth) hiddenDepth--;
            stack.length = i;
            break;
          }
        }
        if (t === "a" && anchor) {
          links.push({ href: anchor.href, text: pySplitWs(anchor.text.join("")).join(" "), hidden: anchor.hidden });
          anchor = null;
        }
        if (BLOCK_CLOSE.has(t)) emit("\n");
      }
    }
  } catch (e) { /* malformed HTML must never crash a scan */ }
  return { text: squash(visible), hidden_text: squash(hidden), links };
}

export function urlsInText(text) {
  const out = [], seen = new Set();
  URL_RE.lastIndex = 0;
  for (const m of String(text ?? "").matchAll(URL_RE)) {
    const u = rstripChars(m[0], ".,;:!?");
    if (!seen.has(u)) { seen.add(u); out.push(u); }
  }
  return out;
}
