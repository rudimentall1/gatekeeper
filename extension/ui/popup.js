import { analyzeText } from "../engine/engine.js";
import * as LG from "../engine/ledger.js";
import * as P from "../engine/payment.js";
import { getLedger, saveLedger, getSettings, getLast, saveLast, nowIso } from "./store.js";
import { pickLang, renderResult } from "./render.js";
import { aiSecondRead } from "./ai.js";

const $ = (id) => document.getElementById(id);
const api = typeof browser !== "undefined" ? browser : chrome;
let lang = "en", current = null;

function show(tab) {
  $("vCheck").classList.toggle("hidden", tab !== "check");
  $("vLedger").classList.toggle("hidden", tab !== "ledger");
  $("tCheck").classList.toggle("on", tab === "check");
  $("tLedger").classList.toggle("on", tab === "ledger");
  if (tab === "ledger") drawLedger();
}

async function run(text) {
  const ledger = await getLedger();
  const settings = await getSettings();
  let r = analyzeText(text, ledger);
  let note = "Checked on this device. Nothing was sent anywhere.";
  if (settings.ai.enabled && settings.ai.baseUrl) {
    const res = await aiSecondRead(r, text, settings.ai);
    r = res.result;
    note = res.note;
  }
  current = { result: r, text };
  renderResult($("result"), r, lang);
  $("note").textContent = note;
  // Offer to remember a sender only for a clean message. Pasted text can carry forged headers, so nothing is taken
  // on trust: the user must type the domain themselves, and the account is shown masked for them to compare.
  const canLearn = r.verdict === "ok" && r.from && r.from.domain && (r.facts.methods.length || r.kind === "bill");
  $("learnRow").classList.toggle("hidden", !canLearn);
  $("typed").value = ""; $("trust").disabled = true;
  if (canLearn) {
    const masks = (r.facts.methods || []).map((m) => m.mask).join(", ");
    $("learnInfo").textContent = "Only after you confirmed this by phone or on the company's own site. Sender domain: " +
      r.from.domain + (masks ? "; account: " + masks : "") + ". Type the domain to confirm.";
  }
}

async function drawLedger() {
  const ledger = await getLedger();
  const s = LG.summary(ledger);
  $("chain").textContent = s.audit.ok ? `Audit chain: ${s.audit.entries} entries, intact.` : "Audit chain BROKEN: the ledger was changed outside Gatekeeper.";
  const box = $("people");
  box.textContent = "";
  if (!s.senders.length) { box.textContent = "Nothing remembered yet."; return; }
  for (const row of s.senders) {
    const d = document.createElement("div"); d.className = "dom";
    d.textContent = row.domain;
    const small = document.createElement("small");
    small.textContent = row.methods.map((m) => m.mask).join(", ") || "no payment details";
    const del = document.createElement("button"); del.type = "button"; del.textContent = "Forget";
    del.addEventListener("click", async () => { LG.forget(ledger, row.domain, nowIso()); await saveLedger(ledger); drawLedger(); });
    d.append(small, del);
    box.appendChild(d);
  }
}

$("go").addEventListener("click", () => { const t = $("text").value.trim(); if (t) run(t); });
$("useLast").addEventListener("click", async () => { const l = await getLast(); if (l) { $("text").value = l.text; run(l.text); } });
$("typed").addEventListener("input", () => {
  const d = current && current.result.from ? current.result.from.domain : "";
  $("trust").disabled = !d || $("typed").value.trim().toLowerCase() !== d;
});
$("trust").addEventListener("click", async () => {
  if (!current || $("trust").disabled) return;
  const r = current.result, ledger = await getLedger(), now = nowIso();
  LG.confirmSender(ledger, { domain: r.from.domain, name: r.from.name || "", email: r.from.email || "", now });
  const methods = (r.facts.methods || []).map((m) => ({ kind: m.kind, key: m.key, mask: m.mask }));
  if (methods.length) LG.confirmMethods(ledger, { domain: r.from.domain, methods, now });
  await saveLedger(ledger);
  $("learnRow").classList.add("hidden");
  $("note").textContent = "Saved. Future changes to these details will raise a red alert.";
});
$("verify").addEventListener("click", drawLedger);
$("tCheck").addEventListener("click", () => show("check"));
$("tLedger").addEventListener("click", () => show("ledger"));
$("tOpt").addEventListener("click", () => api.runtime.openOptionsPage());

(async () => {
  lang = pickLang((await getSettings()).lang);
  const last = await getLast();
  if (last && Date.now() - last.at < 120000) { $("text").value = last.text; renderResult($("result"), last.result, lang); }
})();
