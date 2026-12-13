// Gatekeeper Desk page. Everything runs in this browser tab. The ledger lives in localStorage on this origin.
// The assistant and the page's own buttons call the same methods (App.page), so there is one set of rules.
import { analyzeText } from "./engine/engine.js";
import { scan, checkAction } from "./engine/agentguard.js";
import * as LG from "./engine/ledger.js";
import * as P from "./engine/payment.js";
import { renderResult } from "./ui/render.js";
import { PAGE_LANGS, PAGE_LANG_NAMES, pageLang, setPageLang, T } from "./ui/page-i18n.js";

const KEY = "gatekeeper.ledger.v1";
const nowIso = () => new Date().toISOString().replace(/\.\d+Z$/, "Z");

/** The page's operations. Each refuses bad input with {ok:false, reason}; none throws on ordinary input. */
class GatekeeperPage {
  constructor(storage) {
    this.storage = storage;
    this.version = 0;
  }

  loadLedger() {
    try { return LG.normalise(JSON.parse(this.storage.getItem(KEY) || "null")); } catch { return LG.newLedger(); }
  }

  saveLedger(ledger) {
    this.storage.setItem(KEY, JSON.stringify(ledger));
    this.version += 1;
  }

  /** Summary only: domains, masked accounts and counts. Never a full account number. */
  getState() {
    const s = LG.summary(this.loadLedger());
    return {
      version: this.version,
      senders: s.senders.map((r) => ({ domain: r.domain, trusted: r.trusted, accounts: r.methods.filter((m) => m.trusted).map((m) => m.mask) })),
      total: s.total,
      auditChain: s.audit,
    };
  }

  /** Deterministic check of untrusted text. The verdict comes from rules, never from a model. */
  scanText(text) {
    if (typeof text !== "string" || !text.trim()) return { ok: false, reason: "Give the text to check." };
    const t = text.slice(0, 24000);
    const guard = scan(t);
    const r = analyzeText(t, this.loadLedger());
    const rank = { ok: 0, check: 1, danger: 2 };
    const verdict = rank[guard.verdict] > rank[r.verdict] ? guard.verdict : r.verdict;
    return {
      ok: true, verdict, allow: verdict === "ok",
      reasons: r.findings.filter((f) => f.severity !== "info").map((f) => ({ code: f.code, severity: f.severity })).slice(0, 12),
      aiAttackTechniques: guard.techniques.map((x) => ({ code: x.code, channel: x.channel })),
      action: r.action,
    };
  }

  /** May an agent pay this destination? Compares with the ledger and with where the instruction came from. */
  checkPayment(args) {
    const a = args || {};
    if (!a.destination || typeof a.destination !== "string") return { ok: false, reason: "Give the destination account." };
    const res = checkAction(
      { type: "pay", payee: a.payee || "", domain: a.domain || "", destination: a.destination, amount: a.amount, currency: a.currency },
      this.loadLedger(), typeof a.sourceText === "string" ? a.sourceText.slice(0, 24000) : "");
    return { ok: true, verdict: res.verdict, allow: res.allow, reasons: res.reasons.map((r) => r.code), advice: res.advice };
  }

  /** Read-only check run before the confirmation dialog: what would be saved, and is it sane? */
  checkAddToLedger(args) {
    const a = args || {};
    const domain = String(a.domain || "").trim().toLowerCase();
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain)) return { ok: false, reason: "That is not a valid domain." };
    const methods = P.findMethods(String(a.destination || ""));
    if (methods.length !== 1) return { ok: false, reason: "Give exactly one account (IBAN or wallet)." };
    const known = LG.trustedMethods(this.loadLedger(), domain);
    return { ok: true, domain, account: methods[0].mask, replacesExisting: Object.keys(known).length > 0 && !(methods[0].key in known) };
  }

  /** Irreversible for the ledger's purpose: it creates trust. The visitor confirms in a dialog first. */
  addToLedger(args) {
    const check = this.checkAddToLedger(args);
    if (!check.ok) return check;
    const ledger = this.loadLedger();
    const methods = P.findMethods(String(args.destination));
    const now = nowIso();
    LG.confirmSender(ledger, { domain: check.domain, name: String(args.name || "").slice(0, 60), email: "", now });
    LG.confirmMethods(ledger, { domain: check.domain, methods: methods.map((m) => ({ kind: m.kind, key: m.key, mask: m.mask })), now });
    this.saveLedger(ledger);
    return { ok: true, saved: check.domain, account: check.account, version: this.version };
  }
}

export class App {
  static page = new GatekeeperPage(typeof localStorage !== "undefined" ? localStorage : { getItem: () => null, setItem() {} });

  static lang = "en";

  /** Fill every [data-i18n] element, then redraw what depends on the language. */
  static applyLang(lang) {
    App.lang = lang;
    setPageLang(lang);
    document.documentElement.lang = lang;
    for (const el of document.querySelectorAll("[data-i18n]")) if (!el.dataset.settled) el.textContent = T(lang, el.dataset.i18n);
    for (const el of document.querySelectorAll("[data-i18n-ph]")) el.setAttribute("placeholder", T(lang, el.dataset.i18nPh));
    const sel = document.getElementById("lang");
    if (sel && sel.value !== lang) sel.value = lang;
    App.drawLedger();
    const res = document.getElementById("result");
    if (res && App.lastResult) renderResult(res, App.lastResult, lang);
  }

  static wire() {
    const $ = (id) => document.getElementById(id);
    const sel = $("lang");
    for (const l of PAGE_LANGS) { const o = document.createElement("option"); o.value = l; o.textContent = PAGE_LANG_NAMES[l]; sel.appendChild(o); }
    sel.addEventListener("change", () => App.applyLang(sel.value));
    $("scan").addEventListener("click", () => {
      const r = App.page.scanText($("text").value);
      if (!r.ok) { App.lastResult = null; $("result").textContent = T(App.lang, "needText"); return; }
      const full = analyzeText($("text").value.slice(0, 24000), App.page.loadLedger());
      full.verdict = r.verdict;
      App.lastResult = full;
      renderResult($("result"), full, App.lang);
    });
    $("forget").addEventListener("click", () => { localStorage.removeItem(KEY); App.drawLedger(); });
    const rb = document.getElementById("resetai");
    // shown only while the selected AI profile is Otari; hidden once another provider is selected
    const otariSelected = () => {
      try {
        const st = JSON.parse(localStorage.getItem("nsweb-byok-profiles-v1") || "null");
        const p = st && (st.profiles || []).find((x) => x.id === st.selectedId);
        return !!p && /otari/i.test(String(p.name || "") + String(p.router || ""));
      } catch { return false; }
    };
    const syncReset = () => { if (rb) rb.parentElement.hidden = !otariSelected(); };
    syncReset(); setInterval(syncReset, 1000);
    if (rb) rb.addEventListener("click", () => {
      // clear the saved AI provider/key (organiser runtime storage names) and reload
      try { for (const k of Object.keys(localStorage)) if (/byok|otari|openrouter/i.test(k)) localStorage.removeItem(k); } catch {}
      try { for (const k of Object.keys(sessionStorage)) if (/byok|otari|openrouter/i.test(k)) sessionStorage.removeItem(k); } catch {}
      try { document.cookie = "nsweb_byok_profiles_v1=; Max-Age=0; path=/"; } catch {}
      location.reload();
    });
    App.applyLang(pageLang());
  }

  static drawLedger() {
    const box = document.getElementById("ledger");
    if (!box) return;
    const s = App.page.getState();
    box.textContent = s.total ? s.senders.map((r) => r.domain + (r.accounts.length ? " — " + r.accounts.join(", ") : "")).join("\n") : T(App.lang, "empty");
    document.getElementById("chain").textContent = s.auditChain.ok ? T(App.lang, "chainOk", { n: s.auditChain.entries }) : T(App.lang, "chainBad");
  }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => App.wire());
  else App.wire();
}
