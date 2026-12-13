// Port of ledger.py: the personal ledger (trusted senders / payment destinations) with a tamper-evident audit chain.
// The ledger is a plain JSON object, byte-compatible with the Python version (same fields, same hashes).
import { sha256Hex } from "./sha256.js";

export const MAX_SENDERS = 400;
export const MAX_METHODS_PER_SENDER = 16;
export const MAX_AMOUNTS = 12;
export const MAX_NAMES = 5;
export const MAX_ADDRS = 8;
export const MAX_AUDIT = 100;

const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

export function newLedger() {
  return { v: 1, senders: {}, methods: {}, amounts: {} };
}

export function normalise(ledger) {
  if (!isObj(ledger) || ledger.v !== 1) return newLedger();
  for (const k of ["senders", "methods", "amounts"]) if (!isObj(ledger[k])) ledger[k] = {};
  return ledger;
}

export const sender = (ledger, domain) => (has(ledger.senders, domain) ? ledger.senders[domain] : undefined);
export function isKnown(ledger, domain) {
  const s = sender(ledger, domain);
  return !!(s && s.trusted);
}
export const knownDomains = (ledger) => Object.entries(ledger.senders).filter(([, s]) => s.trusted).map(([d]) => d);

export function trustedMethods(ledger, domain) {
  const out = {};
  const m = has(ledger.methods, domain) ? ledger.methods[domain] : {};
  for (const [k, v] of Object.entries(m)) if (v.trusted) out[k] = v;
  return out;
}

const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0); // code-point order like Python, not locale order

function median(xs) {
  const s = [...xs].sort((a, b) => a - b);
  const n = s.length;
  return n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2;
}

export function amountBaseline(ledger, domain, currency) {
  const byCur = has(ledger.amounts, domain) ? ledger.amounts[domain] : {};
  const hist = has(byCur, currency) ? byCur[currency] : [];
  if (hist.length < 3) return null;
  return { median: median(hist), n: hist.length };
}

function trim(ledger) {
  const senders = ledger.senders;
  const keys = Object.keys(senders);
  if (keys.length > MAX_SENDERS) {
    const oldest = Object.entries(senders).sort((a, b) => cmp(a[1].last || "", b[1].last || "")); // stable
    for (const [dom] of oldest.slice(0, keys.length - MAX_SENDERS)) {
      delete senders[dom]; delete ledger.methods[dom]; delete ledger.amounts[dom];
    }
  }
}

const freshSender = (now) => ({ first: now, last: now, count: 0, names: [], addrs: [], trusted: true });

export function learn(ledger, { domain, email, name, now, facts, trust }) {
  if (!trust || !domain) return;
  const isNew = !has(ledger.senders, domain);
  if (isNew) ledger.senders[domain] = freshSender(now);
  const s = ledger.senders[domain];
  if (isNew) audit(ledger, "learn_sender", domain, now);
  s.last = now;
  s.count = (parseInt(s.count ?? 0, 10) || 0) + 1;
  s.trusted = true;
  if (name && !s.names.includes(name)) s.names = [name, ...s.names].slice(0, MAX_NAMES);
  if (email && !s.addrs.includes(email)) s.addrs = [email, ...s.addrs].slice(0, MAX_ADDRS);
  if (!has(ledger.methods, domain)) ledger.methods[domain] = {};
  const meths = ledger.methods[domain];
  for (const m of facts.methods || []) {
    const rec = has(meths, m.key) ? meths[m.key] : null;
    if (rec) {
      rec.last = now;
      rec.count = (parseInt(rec.count ?? 0, 10) || 0) + 1;
    } else if (Object.keys(meths).length < MAX_METHODS_PER_SENDER) {
      meths[m.key] = { kind: m.kind, mask: m.mask, first: now, last: now, count: 1, trusted: true };
      audit(ledger, "learn_method", domain, now);
    }
  }
  const amt = facts.amount;
  if (amt) {
    if (!has(ledger.amounts, domain)) ledger.amounts[domain] = {};
    if (!has(ledger.amounts[domain], amt.currency)) ledger.amounts[domain][amt.currency] = [];
    const hist = ledger.amounts[domain][amt.currency];
    hist.push(amt.value);
    if (hist.length > MAX_AMOUNTS) hist.splice(0, hist.length - MAX_AMOUNTS);
  }
  trim(ledger);
}

export function confirmSender(ledger, { domain, name, email, now }) {
  audit(ledger, "confirm_sender", domain, now);
  if (!has(ledger.senders, domain)) ledger.senders[domain] = freshSender(now);
  const s = ledger.senders[domain];
  s.trusted = true;
  s.last = now;
  if (name && !s.names.includes(name)) s.names = [name, ...s.names].slice(0, MAX_NAMES);
  if (email && !s.addrs.includes(email)) s.addrs = [email, ...s.addrs].slice(0, MAX_ADDRS);
  trim(ledger);
}

/** User-verified payment destinations (e.g. after a phone call). Returns how many were added. */
export function confirmMethods(ledger, { domain, methods, now }) {
  if (!has(ledger.methods, domain)) ledger.methods[domain] = {};
  const meths = ledger.methods[domain];
  let added = 0;
  audit(ledger, "confirm_methods", domain, now, methods.length);
  for (const m of methods) {
    if (has(meths, m.key)) {
      meths[m.key].trusted = true;
      meths[m.key].last = now;
    } else if (Object.keys(meths).length < MAX_METHODS_PER_SENDER) {
      meths[m.key] = { kind: m.kind, mask: m.mask, first: now, last: now, count: 1, trusted: true };
      added++;
    }
  }
  return added;
}

export function replaceMethods(ledger, { domain, methods, now }) {
  audit(ledger, "replace_methods", domain, now, methods.length);
  ledger.methods[domain] = {};
  confirmMethods(ledger, { domain, methods, now });
}

export function forget(ledger, domain, now = "") {
  audit(ledger, "forget", domain, now);
  const existed = has(ledger.senders, domain) || has(ledger.methods, domain);
  for (const k of ["senders", "methods", "amounts"]) delete ledger[k][domain];
  return existed;
}

/** Domain that has this payment destination as a trusted one (other than ``exclude``), else "". */
export function ownerOf(ledger, key, exclude = "") {
  for (const [dom, meths] of Object.entries(ledger.methods)) {
    if (dom !== exclude && has(meths, key) && meths[key].trusted) return dom;
  }
  return "";
}

// ----------------------------------------------------------------- audit chain
// Every change is appended to a hash chain: editing or deleting an old entry breaks verification.
// Tamper-evident, not tamper-proof. Hashes are identical to the Python implementation.

function entryHash(prev, e) {
  const body = [prev, String(e.t ?? ""), String(e.a ?? ""), String(e.d ?? ""), String(e.n ?? "")].join("|");
  return sha256Hex(body).slice(0, 24);
}

export function audit(ledger, action, domain, now, n = 0) {
  if (!Array.isArray(ledger.audit)) ledger.audit = [];
  const chain = ledger.audit;
  const prev = chain.length ? chain[chain.length - 1].h : ledger.audit_base ?? "";
  const e = { t: now, a: action, d: domain, n };
  e.h = entryHash(prev, e);
  chain.push(e);
  if (chain.length > MAX_AUDIT) {
    const drop = chain.length - MAX_AUDIT;
    ledger.audit_base = chain[drop - 1].h;
    chain.splice(0, drop);
  }
}

export function verifyChain(ledger) {
  const chain = ledger.audit || [];
  let prev = ledger.audit_base ?? "";
  for (let i = 0; i < chain.length; i++) {
    const e = chain[i];
    if (!isObj(e) || e.h !== entryHash(prev, e)) return { ok: false, broken_at: i, entries: chain.length };
    prev = e.h;
  }
  return { ok: true, entries: chain.length };
}

export function summary(ledger) {
  const rows = [];
  for (const [dom, s] of Object.entries(ledger.senders)) {
    const meths = has(ledger.methods, dom) ? ledger.methods[dom] : {};
    rows.push({
      domain: dom, names: s.names ?? [], count: s.count ?? 0, first: s.first, last: s.last, trusted: !!s.trusted,
      methods: Object.entries(meths).map(([k, v]) => ({ key: k, kind: v.kind, mask: v.mask, trusted: !!v.trusted, last: v.last })),
    });
  }
  rows.sort((a, b) => cmp(b.last || "", a.last || ""));
  return { senders: rows, total: rows.length, audit: verifyChain(ledger) };
}
