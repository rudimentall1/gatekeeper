import { analyzeText, analyze } from "../engine/engine.js";
import { collectPage } from "./pagecollect.js";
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
    small.textContent = row.methods.map((m) => m.mask + (m.trusted ? "" : " (not trusted)")).join(", ") || "no payment details";
    const del = document.createElement("button"); del.type = "button"; del.textContent = "Forget";
    del.addEventListener("click", async () => { LG.forget(ledger, row.domain, nowIso()); await saveLedger(ledger); drawLedger(); });
    d.append(small);
    // Each imported account is trusted one by one, by typing the last 4 characters of the account you verified yourself.
    for (const m of row.methods.filter((x) => !x.trusted)) {
      const bt = document.createElement("button"); bt.type = "button"; bt.textContent = "Trust " + m.mask;
      bt.addEventListener("click", async () => {
        // The mask in an imported file can lie, and the key is a hash. So the only real proof is the account itself:
        // you type the whole account you verified, and it must hash to this record's key.
        const typed = (prompt("Type the FULL account you verified by phone or on the company's own site (not copied from the email) to trust " + m.mask) || "").trim();
        const found = typed ? P.findMethods(typed) : [];
        if (found.length !== 1 || found[0].key !== m.key) { $("chain").textContent = "That account does not match this record. Nothing was trusted."; return; }
        const rec = ledger.methods[row.domain][m.key];
        if (rec) { rec.trusted = true; LG.audit(ledger, "confirm_imported_method", row.domain, nowIso(), 1); await saveLedger(ledger); drawLedger(); }
      });
      d.append(bt);
    }
    if (!row.trusted) {
      const re = document.createElement("button"); re.type = "button"; re.textContent = "Re-confirm";
      re.addEventListener("click", async () => {
        if ((prompt("Imported, not trusted yet. Type the domain to trust it again: " + row.domain) || "").trim().toLowerCase() !== row.domain) return;
        const now = nowIso();
        LG.confirmSender(ledger, { domain: row.domain, name: "", email: "", now });  // the sender only: accounts stay untrusted
        await saveLedger(ledger); drawLedger();
      });
      d.append(re);
      small.textContent += " (imported: not trusted)";
    }
    d.append(del);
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

// Scan the page in the active tab, including text a reader cannot see. Needs a user click (activeTab).
$("page").addEventListener("click", async () => {
  $("note").textContent = "";
  try {
    const [tab] = await api.tabs.query({ active: true, currentWindow: true });
    if (!tab || !/^https?:/.test(tab.url || "")) { $("result").textContent = "Open a normal web page first."; return; }
    const [{ result: page }] = await api.scripting.executeScript({ target: { tabId: tab.id }, func: collectPage });
    const ledger0 = await getLedger();
    // Overlapping chunks, so a phrase split across a boundary is still seen whole.
    const CH = 20000, OV = 2000, STEP = CH - OV, MAXCH = 25;
    const rank = { ok: 0, check: 1, danger: 2 };
    let r = null;
    const chunks = Math.min(MAXCH, Math.max(1, Math.ceil(Math.max(page.text.length, page.hidden_text.length) / STEP)));
    for (let i = 0; i < chunks; i++) {
      const a = i * STEP, b = a + CH;
      const msg = { id: "page", source: "web", from: "", reply_to: "", subject: page.title,
        auth: "", has_headers: false, text: page.text.slice(a, b), hidden_text: page.hidden_text.slice(a, b),
        links: i === 0 ? page.links : [], attachments: [], date: "" };
      const part = analyze(msg, ledger0);
      if (!r) r = part;
      else {
        if (rank[part.verdict] > rank[r.verdict]) { r.verdict = part.verdict; r.action = part.action; }
        const have = new Set(r.findings.map((f) => f.code));
        for (const f of part.findings) if (!have.has(f.code)) { r.findings.push(f); have.add(f.code); }
      }
    }
    // A page with an enormous amount of hidden text is itself a red flag, and anything past the cap was not read.
    if (page.truncated || chunks === MAXCH || page.hidden_text.length > 100000) {
      if (r.verdict === "ok") r.verdict = "check";
      r.limited = true;
    }
    current = { result: r, text: page.text };
    renderResult($("result"), r, lang);
    $("learnRow").classList.add("hidden");
    const hid = page.hidden_text.length;
    $("note").textContent = (r.limited ? "This page is huge or hides a lot of text; not everything was read, treat it with care. " : "") + "Scanned " + new URL(page.url).host + " on this device: " + page.text.length + " visible and " + hid + " hidden characters read.";
  } catch (e) {
    $("result").textContent = "Could not read this page (browser pages and the store cannot be scanned).";
  }
});

$("export").addEventListener("click", async () => {
  const blob = new Blob([JSON.stringify(await getLedger(), null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = "gatekeeper-ledger.json"; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
});
$("import").addEventListener("click", () => $("file").click());
$("file").addEventListener("change", async () => {
  const f = $("file").files[0]; if (!f) return;
  try {
    const incoming = LG.normalise(JSON.parse(await f.text()));
    const chain = LG.verifyChain(incoming);
    if (!chain.ok) { $("chain").textContent = "Import refused: the audit chain in that file is broken (it was edited)."; return; }
    if (!confirm("Replace your ledger with this file? It has " + Object.keys(incoming.senders).length + " senders. Nothing in it will be trusted until you re-confirm each sender.")) return;
    // The hash chain only shows a file is internally consistent: anyone can compute one. So an imported ledger
    // is never trusted as it stands. Every sender and account arrives untrusted and must be re-confirmed by you.
    const now = nowIso();
    for (const sd of Object.values(incoming.senders)) sd.trusted = false;
    for (const ms of Object.values(incoming.methods)) for (const m of Object.values(ms)) m.trusted = false;
    LG.audit(incoming, "import_untrusted", "*", now, Object.keys(incoming.senders).length);
    await saveLedger(incoming); drawLedger();
  } catch { $("chain").textContent = "Import refused: not a Gatekeeper ledger."; }
  $("file").value = "";
});
$("tCheck").addEventListener("click", () => show("check"));
$("tLedger").addEventListener("click", () => show("ledger"));
$("tOpt").addEventListener("click", () => api.runtime.openOptionsPage());

(async () => {
  lang = pickLang((await getSettings()).lang);
  const last = await getLast();
  if (last && Date.now() - last.at < 120000) { $("text").value = last.text; renderResult($("result"), last.result, lang); }
})();
