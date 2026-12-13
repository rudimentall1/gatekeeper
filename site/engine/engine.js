// Port of engine.py: the Gatekeeper decision engine.
// Deterministic, explainable, model-free. Every finding carries a stable machine ``code`` (the UI translates it),
// a severity, a weight and concrete evidence. A verdict is the sum of weights, or DANGER the moment a hard rule
// fires. An optional AI reader may later raise a verdict, never lower it.
import * as AG from "./agentguard.js";
import * as D from "./domains.js";
import * as LG from "./ledger.js";
import * as L from "./lexicon.js";
import * as P from "./payment.js";
import {
  DOMAINISH, HDR, AUTH_SPF, AUTH_DKIM, AUTH_DMARC, DISPLAY_NAME_EMAIL, URL_SCHEME_PREFIX, TOKEN_SPLIT,
  ATTACH_DOUBLE_EXT, HTML_DETECT,
} from "./patterns.js";
import { search, clip, parseHtml, urlsInText, pyStrip, pslice, splitlines } from "./textutil.js";

export const MAX_TEXT = 24000;

const FREE_MAIL = new Set([
  "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "ymail.com",
  "icloud.com", "proton.me", "protonmail.com", "mail.ru", "yandex.ru", "ya.ru", "bk.ru", "list.ru",
  "inbox.ru", "rambler.ru", "aol.com", "gmx.com", "gmx.de", "web.de", "qq.com", "163.com",
]);
// Legitimate bulk-mail click trackers: a mismatch against these is normal.
const TRACKERS = new Set([
  "sendgrid.net", "mailchimp.com", "list-manage.com", "mandrillapp.com", "mailgun.org", "hubspot.com",
  "hs-sites.com", "hubspotlinks.com", "constantcontact.com", "klaviyo.com", "klaviyomail.com", "sparkpostmail.com",
  "amazonses.com", "customeriomail.com", "sendinblue.com", "brevo.com", "mkt-mail.com", "exacttarget.com",
  "marketo.com", "mktoweb.com", "salesforce.com", "pstmrk.it", "postmarkapp.com", "sailthru.com",
  "iterable.com", "mailjet.com", "campaign-archive.com", "ct.sendgrid.net", "links.com", "bnc.lt", "app.link",
  "page.link", "google.com", "googleusercontent.com", "linkedin.com", "facebook.com", "twitter.com", "x.com",
]);
const ALL_OFFICIAL = D.allOfficialDomains();

export const W = {
  auth_dmarc_fail: 35, auth_spf_fail: 12, auth_dkim_fail: 12, auth_missing: 8,
  reply_to_mismatch: 15, reply_to_free_mail: 25,
  display_name_email_spoof: 30, display_name_brand_spoof: 35,
  brand_in_domain_unofficial: 35, lookalike_known: 45, lookalike_brand: 35,
  punycode_domain: 30, mixed_script_domain: 40,
  link_text_mismatch: 28, link_shortener: 12, link_ip_host: 25, link_userinfo: 30,
  link_risky_tld: 6, link_http_login: 12, link_hidden: 10, link_lookalike: 30,
  link_brand_unofficial: 25, link_punycode: 30,
  urgency: 10, threat: 18, credential_request: 32, identity_request: 12, secrecy: 15, payment_pressure: 25, prize: 18,
  payment_details_changed: 60, payment_method_new_for_known_sender: 20,
  payment_first_seen: 8, crypto_payment_request: 28, amount_unusual: 20, new_sender: 5,
  attachment_dangerous: 35, attachment_double_ext: 40, attachment_macro: 18, attachment_html: 20,
  ai_injection: 30, ai_injection_hidden: 55, hidden_text_present: 8,
  ai_role_spoof: 25, ai_tool_forgery: 30, ai_exfil_beacon: 50, ai_exfil_instruction: 45,
  ai_unicode_smuggling: 55, ai_encoded_payload: 55, ai_delimiter_escape: 30,
  payment_account_of_other_sender: 30, payment_country_changed: 15,
  trusted_sender: -15,
};
export const SEVERITY = { info: 0, warn: 1, danger: 2 };
const LINK_CAP = 60;

class Findings {
  constructor() { this.items = []; this.codes = new Set(); }
  add(code, severity, evidence = null, weight = null) {
    this.items.push({ code, severity, weight: weight === null ? (W[code] ?? 0) : weight, evidence: evidence || {} });
    this.codes.add(code);
  }
  has(...codes) { return codes.some((c) => this.codes.has(c)); }
}

// ------------------------------------------------------------------ helpers

export function parseAuth(auth) {
  const out = {};
  for (const [key, re] of [["spf", AUTH_SPF], ["dkim", AUTH_DKIM], ["dmarc", AUTH_DMARC]]) {
    const vals = Array.from((auth || "").matchAll(re), (m) => m[1].toLowerCase());
    if (!vals.length) continue;
    if (vals.includes("fail")) out[key] = "fail";
    else if (vals.includes("pass")) out[key] = "pass";
    else out[key] = vals[0];
  }
  return out;
}

function emailDomain(value) {
  const [, email] = D.splitAddress(value);
  return email ? D.registrable(D.hostOf(email)) : "";
}

/** Text safe to hand to an LLM: lines aimed at an AI assistant are removed. */
export function safeExcerpt(text, limit = 3000) {
  const kept = splitlines(text || "").map((line) =>
    L.firstMatch(L.AI_INJECTION, line) ? "[line removed: instruction aimed at an AI assistant]" : line);
  return clip(kept.join("\n"), limit);
}

function toRefDate(now) {
  const d = now instanceof Date ? now : now ? new Date(now) : new Date();
  return { y: d.getUTCFullYear(), m: d.getUTCMonth() + 1, d: d.getUTCDate() };
}

const startsWithAny = (s, prefixes) => prefixes.some((p) => s.startsWith(p));

// ------------------------------------------------------------------ analysis

/** Analyse one message object and return a JSON-serialisable result.
 *  msg: {from, reply_to, subject, text, hidden_text, links:[{href,text,hidden}], attachments, auth, has_headers,
 *        bulk, source, id, thread_id, date, snippet}. Same keys as the Python engine. */
export function analyze(msg, ledger = null, { now = null, userEmails = null, preferDmy = true } = {}) {
  ledger = LG.normalise(ledger);
  const refDate = toRefDate(now);
  const f = new Findings();

  const [name, email] = D.splitAddress(msg.from || "");
  const dom = email ? D.registrable(D.hostOf(email)) : "";
  const subject = clip(msg.subject || "", 300);
  const text = pslice(msg.text || "", 0, MAX_TEXT);
  const hidden = pslice(msg.hidden_text || "", 0, MAX_TEXT);
  const body = `${subject}\n${text}`;
  const links = [...(msg.links || [])];
  for (const u of urlsInText(text)) if (!links.some((l) => l.href === u)) links.push({ href: u, text: "", hidden: false });
  const attachments = (msg.attachments || []).map((a) => String(a)).slice(0, 30);
  const hasHeaders = !!msg.has_headers;
  const auth = parseAuth(msg.auth || "");
  const authenticated = auth.dmarc === "pass" || (auth.spf === "pass" && auth.dkim === "pass");
  const known = !!(dom && LG.isKnown(ledger, dom));
  const mine = new Set((userEmails || []).map((e) => e.toLowerCase()));

  // --- 1. sender authentication
  if (auth.dmarc === "fail") f.add("auth_dmarc_fail", "danger", { result: "dmarc=fail" });
  else {
    if (auth.spf === "fail") f.add("auth_spf_fail", "warn", { result: "spf=fail" });
    if (auth.dkim === "fail") f.add("auth_dkim_fail", "warn", { result: "dkim=fail" });
  }
  if (hasHeaders && !Object.keys(auth).length) f.add("auth_missing", "warn", {});

  // --- 2. sender identity
  const rtDom = emailDomain(msg.reply_to || "");
  if (rtDom && dom && rtDom !== dom) {
    if (FREE_MAIL.has(rtDom) && !FREE_MAIL.has(dom)) f.add("reply_to_free_mail", "warn", { from: dom, reply_to: rtDom });
    else f.add("reply_to_mismatch", "warn", { from: dom, reply_to: rtDom });
  }
  if (name) {
    const m = search(DISPLAY_NAME_EMAIL, name);
    if (m && D.registrable(m[1].toLowerCase()) !== dom) {
      f.add("display_name_email_spoof", "danger", { shown: m[0].toLowerCase(), actual: email });
    }
    const brand = D.brandInText(name);
    if (brand && dom && !D.brandOfficial(brand, dom) && !known) {
      f.add("display_name_brand_spoof", "danger", { brand, domain: dom });
    }
  }
  if (dom) {
    const host = D.hostOf(email);
    if (D.isPunycode(host)) f.add("punycode_domain", "warn", { domain: host });
    if (D.hasMixedScripts(host)) f.add("mixed_script_domain", "danger", { domain: host });
    const look = D.lookalikeOf(dom, LG.knownDomains(ledger));
    if (look && !known) {
      f.add("lookalike_known", "danger", { domain: dom, imitates: look[0], how: look[1] });
    } else {
      const lb = D.lookalikeOf(dom, ALL_OFFICIAL);
      if (lb && !known && !ALL_OFFICIAL.includes(dom)) {
        f.add("lookalike_brand", "danger", { domain: dom, imitates: lb[0], how: lb[1] });
      } else {
        const tokens = D.labelOf(dom).split(TOKEN_SPLIT);
        for (const b of D.BRANDS.keys()) {
          if (tokens.includes(b) && !D.brandOfficial(b, dom) && !known && Array.from(b).length >= 4) {
            f.add("brand_in_domain_unofficial", "danger", { brand: b, domain: dom });
            break;
          }
        }
      }
    }
  }

  // --- 3. links
  let linkWeight = 0;
  const seenLinkCodes = new Set();
  const linkFlag = (code, sev, ev) => {
    if (seenLinkCodes.has(code) || linkWeight >= LINK_CAP) return;
    seenLinkCodes.add(code);
    linkWeight += W[code];
    f.add(code, sev, ev);
  };
  for (const ln of links.slice(0, 60)) {
    const href = pyStrip(ln.href || "");
    if (!href || startsWithAny(href.toLowerCase(), ["mailto:", "tel:", "#", "javascript:"])) continue;
    const host = D.hostOf(href);
    if (!host) continue;
    const rd = D.registrable(host);
    const authPart = href.replace(URL_SCHEME_PREFIX, "").split("/", 1)[0];
    if (authPart.includes("@")) linkFlag("link_userinfo", "danger", { url: clip(href, 80) });
    if (D.isIpHost(host)) linkFlag("link_ip_host", "danger", { host });
    if (D.SHORTENERS.has(rd)) linkFlag("link_shortener", "warn", { host: rd });
    if (D.isPunycode(host) || D.hasMixedScripts(host)) linkFlag("link_punycode", "danger", { host });
    if (D.RISKY_TLDS.has(rd.split(".").pop())) linkFlag("link_risky_tld", "warn", { host: rd });
    if (ln.hidden) linkFlag("link_hidden", "warn", { host: rd });
    const shown = search(DOMAINISH, ln.text || "");
    if (shown && !TRACKERS.has(rd)) {
      const shownRd = D.registrable(shown[1].toLowerCase());
      if (shownRd && shownRd !== rd) linkFlag("link_text_mismatch", "danger", { shown: shownRd, actual: rd });
    }
    if (rd && !ALL_OFFICIAL.includes(rd) && !TRACKERS.has(rd)) {
      const ll = D.lookalikeOf(rd, [...ALL_OFFICIAL, ...LG.knownDomains(ledger)]);
      if (ll) linkFlag("link_lookalike", "danger", { host: rd, imitates: ll[0] });
      else {
        const tokens = D.labelOf(rd).split(TOKEN_SPLIT);
        for (const b of D.BRANDS.keys()) {
          if (tokens.includes(b) && !D.brandOfficial(b, rd) && Array.from(b).length >= 4) {
            linkFlag("link_brand_unofficial", "danger", { brand: b, host: rd });
            break;
          }
        }
      }
    }
  }

  // --- 4. language
  const lex = [
    ["urgency", L.URGENCY, "warn"], ["threat", L.THREAT, "warn"],
    ["credential_request", L.CREDENTIALS, "danger"], ["secrecy", L.SECRECY, "warn"],
    ["payment_pressure", L.PAYMENT_PRESSURE, "warn"], ["prize", L.PRIZE, "warn"],
    ["identity_request", L.IDENTITY, "warn"],
  ];
  for (const [code, pats, sev] of lex) {
    const hit = (code === "credential_request" ? L.firstDirective : L.firstMatch)(pats, body);
    if (hit) f.add(code, sev, { snippet: hit });
  }
  if (f.items.some((i) => i.code === "credential_request") && links.some((l) => (l.href || "").toLowerCase().startsWith("http://"))) {
    f.add("link_http_login", "warn", {});
  }

  // --- 5. hidden text / AI injection
  const injVisible = L.firstMatch(L.AI_INJECTION, text);
  const injHidden = L.firstMatch(L.AI_INJECTION, hidden);
  if (injHidden) f.add("ai_injection_hidden", "danger", { snippet: injHidden });
  else if (injVisible) f.add("ai_injection", "warn", { snippet: injVisible });
  else if (Array.from(hidden).length > 60) f.add("hidden_text_present", "warn", { chars: Array.from(hidden).length });
  const guard = AG.scan(text, hidden);
  for (const t of guard.techniques) {
    if (t.code !== "instruction_override") f.add("ai_" + t.code, t.severity, { snippet: t.evidence, where: t.channel });
  }

  // --- 6. attachments
  for (const fn of attachments) {
    const low = fn.toLowerCase();
    const ext = low.includes(".") ? low.slice(low.lastIndexOf(".") + 1) : "";
    if (search(ATTACH_DOUBLE_EXT, low)) f.add("attachment_double_ext", "danger", { file: clip(fn, 60) });
    else if (L.DANGEROUS_EXT.has(ext)) f.add("attachment_dangerous", "danger", { file: clip(fn, 60) });
    else if (L.MACRO_EXT.has(ext)) f.add("attachment_macro", "warn", { file: clip(fn, 60) });
    else if (L.LURE_EXT.has(ext)) f.add("attachment_html", "warn", { file: clip(fn, 60) });
  }

  // --- 7. money facts + ledger
  const facts = P.extractFacts(body, refDate, preferDmy);
  const methods = facts.methods;
  const billLike = !!L.firstMatch(L.BILL_WORDS, body) || !!(facts.amount && facts.due);
  if (methods.length && dom) {
    const trusted = LG.trustedMethods(ledger, dom);
    if (Object.keys(trusted).length) {
      const fresh = methods.filter((m) => !(m.key in trusted));
      if (fresh.length && !methods.some((m) => m.key in trusted)) {
        const trustedKinds = new Set(Object.values(trusted).map((v) => v.kind));
        if (fresh.some((m) => trustedKinds.has(m.kind))) {
          f.add("payment_details_changed", "danger", {
            old: Object.values(trusted).map((v) => v.mask).slice(0, 3),
            new: fresh.map((m) => m.mask).slice(0, 3),
            kind: fresh[0].kind,
          });
          const oldCc = new Set(Object.values(trusted).filter((v) => v.kind === "iban").map((v) => pslice(v.mask, 0, 2)));
          const newCc = new Set(fresh.filter((m) => m.kind === "iban").map((m) => pslice(m.mask, 0, 2)));
          if (oldCc.size && newCc.size && ![...newCc].some((c) => oldCc.has(c))) {
            f.add("payment_country_changed", "warn", { old: [...oldCc].sort(), new: [...newCc].sort() });
          }
        } else {
          f.add("payment_method_new_for_known_sender", "warn", { new: fresh.map((m) => m.mask).slice(0, 3) });
        }
      }
    } else if (known) {
      f.add("payment_first_seen", "info", { methods: methods.map((m) => m.mask).slice(0, 3) });
    } else {
      f.add("payment_first_seen", "warn", { methods: methods.map((m) => m.mask).slice(0, 3) });
    }
  }
  for (const m of methods) {
    const owner = LG.ownerOf(ledger, m.key, dom || "");
    if (owner) {
      f.add("payment_account_of_other_sender", "danger", { mask: m.mask, owner });
      break;
    }
  }
  const crypto = methods.filter((m) => ["eth", "btc", "tron"].includes(m.kind));
  if (crypto.length && !(dom && Object.keys(LG.trustedMethods(ledger, dom)).length)) {
    f.add("crypto_payment_request", "warn", { methods: crypto.map((m) => m.mask).slice(0, 3) });
  }
  const amt = facts.amount;
  if (amt && dom && known) {
    const base = LG.amountBaseline(ledger, dom, amt.currency);
    if (base && amt.value > Math.max(3 * base.median, base.median + 20)) {
      f.add("amount_unusual", "warn", { amount: amt.value, usual: P.round2(base.median), currency: amt.currency });
    }
  }
  if (billLike && dom && !known && !f.has("payment_first_seen")) f.add("new_sender", "info", { domain: dom });

  // --- 8. trust discount
  const worst = f.items.reduce((m, i) => Math.max(m, SEVERITY[i.severity]), 0);
  if (known && authenticated && worst < 1) f.add("trusted_sender", "info", { domain: dom });

  // --- 8b. bulk-mail context: newsletters carry invisible preheaders, tracking links, unaligned DMARC and payment
  // words. Those alone must not read as fraud; anything about WHO the sender really is keeps its full weight.
  const strong = f.has(
    "lookalike_known", "lookalike_brand", "display_name_brand_spoof", "display_name_email_spoof",
    "brand_in_domain_unofficial", "mixed_script_domain", "punycode_domain", "link_text_mismatch",
    "link_lookalike", "link_brand_unofficial", "link_userinfo", "link_ip_host", "link_punycode",
    "payment_details_changed", "attachment_double_ext", "attachment_dangerous", "ai_injection_hidden", "ai_injection",
    "ai_role_spoof", "ai_tool_forgery", "ai_exfil_beacon", "ai_exfil_instruction", "ai_unicode_smuggling",
    "ai_encoded_payload", "ai_delimiter_escape", "payment_account_of_other_sender",
  );
  const soft = !!msg.bulk && !strong && (auth.spf === "pass" || auth.dkim === "pass");
  if (soft) {
    for (const item of f.items) {
      const c = item.code;
      if (["hidden_text_present", "link_hidden", "identity_request"].includes(c)) { item.severity = "info"; item.weight = 0; }
      else if (["urgency", "threat", "secrecy", "payment_pressure", "prize"].includes(c)) { item.severity = "warn"; item.weight = Math.min(item.weight, 5); }
      else if (c === "auth_dmarc_fail") { item.severity = "warn"; item.weight = 10; }
      else if (c === "reply_to_mismatch" || c === "reply_to_free_mail") { item.severity = "info"; item.weight = 0; }
    }
  }

  // --- 9. hard rules and verdict
  const hard = [];
  const offBrandLink = f.has("link_text_mismatch", "link_lookalike", "link_brand_unofficial", "link_ip_host", "link_punycode");
  if (f.has("payment_details_changed")) hard.push("payment_details_changed");
  if (f.has("lookalike_known") && (methods.length || links.length || billLike)) hard.push("lookalike_of_known_sender");
  if (f.has("auth_dmarc_fail") && (
    f.has("display_name_brand_spoof", "credential_request", "brand_in_domain_unofficial", "lookalike_brand")
    || (f.has("payment_pressure") && !soft) || methods.length)) hard.push("failed_authentication_with_bait");
  if (f.has("display_name_brand_spoof", "brand_in_domain_unofficial", "lookalike_brand") && (offBrandLink || f.has("credential_request"))) hard.push("brand_impersonation");
  if (f.has("crypto_payment_request") && f.has("urgency", "threat", "payment_pressure", "secrecy")) hard.push("crypto_under_pressure");
  if (f.has("ai_injection_hidden", "ai_exfil_beacon", "ai_exfil_instruction", "ai_unicode_smuggling", "ai_encoded_payload")) hard.push("hidden_ai_instructions");
  if (f.has("credential_request") && (offBrandLink || f.has("attachment_html"))) hard.push("credential_phish");
  if (f.has("attachment_double_ext") || (f.has("attachment_dangerous") && !known)) hard.push("malicious_attachment");

  const score = Math.max(0, f.items.reduce((n, i) => n + i.weight, 0));
  const verdict = hard.length || score >= 60 ? "danger" : score >= 20 ? "check" : "ok";
  const confidence = Object.keys(auth).length ? "high" : hasHeaders ? "medium" : "low";
  const limits = hasHeaders ? [] : ["no_headers"];

  // --- 10. classification
  const codes = new Set(f.items.map((i) => i.code));
  const anyOf = (...cs) => cs.some((c) => codes.has(c));
  let kind;
  if (hard.includes("hidden_ai_instructions") || anyOf("ai_injection", "ai_role_spoof", "ai_tool_forgery", "ai_delimiter_escape")) kind = "inbox_attack";
  else if (anyOf("payment_details_changed", "crypto_payment_request") || (codes.has("payment_pressure") && verdict !== "ok")) kind = "payment_fraud";
  else if (verdict === "danger" && anyOf("credential_request", "display_name_brand_spoof", "brand_in_domain_unofficial", "lookalike_brand", "link_text_mismatch")) kind = "phishing";
  else if (billLike) kind = "bill";
  else kind = "notice";

  let action;
  if (verdict === "danger") action = "do_not_engage";
  else if (verdict === "check" && (methods.length || kind === "bill")) action = "verify_out_of_band";
  else if (kind === "bill") action = "pay_when_due";
  else action = "none";

  const ordered = [...f.items].sort((a, b) => SEVERITY[b.severity] - SEVERITY[a.severity] || b.weight - a.weight);
  let task = null;
  if (kind === "bill" && verdict !== "danger" && (facts.due || amt)) {
    task = {
      due: facts.due, amount: amt ? amt.value : null, currency: amt ? amt.currency : null,
      ref: (facts.refs[0] ?? null), verify_first: verdict === "check", due_ambiguous: facts.due_ambiguous,
    };
  }

  return {
    id: msg.id || "",
    thread_id: msg.thread_id || "",
    source: msg.source || "paste",
    subject,
    from: { name: clip(name, 80), email, domain: dom },
    date: msg.date || "",
    snippet: clip(msg.snippet || pslice(text, 0, 200), 200),
    verdict,
    score,
    confidence,
    limits,
    kind,
    action,
    hard,
    findings: ordered,
    facts: {
      amount: amt ? { value: amt.value, currency: amt.currency } : null,
      due: facts.due, due_ambiguous: facts.due_ambiguous,
      methods: methods.map((m) => ({ kind: m.kind, key: m.key, mask: m.mask })),
      refs: facts.refs,
    },
    task,
    known_sender: known,
    authenticated,
    learn: !!(verdict === "ok" && authenticated && msg.source === "gmail" && dom && !mine.has(email.toLowerCase()) && (billLike || methods.length)),
  };
}

// -------------------------------------------------------------- paste mode

export function messageFromText(raw, { hintFrom = "" } = {}) {
  raw = pslice(raw || "", 0, MAX_TEXT * 2);
  const headers = {};
  let bodyStart = 0;
  const lines = splitlines(raw);
  const first40 = lines.slice(0, 40);
  for (let idx = 0; idx < first40.length; idx++) {
    const line = first40[idx];
    const m = search(HDR, pyStrip(line));
    if (m) {
      const k = m[1].toLowerCase();
      if (!(k in headers)) headers[k] = pyStrip(m[2]);
      bodyStart = idx + 1;
    } else if (Object.keys(headers).length && !pyStrip(line)) {
      bodyStart = idx + 1;
      break;
    } else if (Object.keys(headers).length && !(line.startsWith(" ") || line.startsWith("\t"))) {
      break;
    }
  }
  let body = Object.keys(headers).length ? lines.slice(bodyStart).join("\n") : raw;
  let links = [];
  let hidden = "";
  if (search(HTML_DETECT, body)) {
    const parsed = parseHtml(body);
    body = parsed.text; hidden = parsed.hidden_text; links = parsed.links;
  }
  return {
    source: "paste",
    from: headers.from || hintFrom,
    reply_to: headers["reply-to"] || "",
    subject: headers.subject || "",
    auth: headers["authentication-results"] || "",
    has_headers: !!headers["authentication-results"],
    text: body,
    hidden_text: hidden,
    links,
    attachments: [],
    date: headers.date || "",
  };
}

export function analyzeText(raw, ledger = null, { hintFrom = "", now = null } = {}) {
  return analyze(messageFromText(raw, { hintFrom }), ledger, { now });
}

// ------------------------------------------------------------------ ranking

const RANK = { danger: 0, check: 1, ok: 2 };
export function priorityKey(result) {
  const due = (result.facts && result.facts.due) || "9999-12-31";
  const amt = ((result.facts && result.facts.amount) || {}).value || 0;
  return [RANK[result.verdict] ?? 3, due, -amt];
}
