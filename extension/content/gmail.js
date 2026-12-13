// Shows a small verdict badge for the Gmail message you are reading. It only reads what is on screen in this tab.
// Gmail changes its markup now and then: if the selectors below stop matching, the badge simply does not appear.
(async () => {
  const api = typeof browser !== "undefined" ? browser : chrome;
  const url = (p) => api.runtime.getURL(p);
  let engine, store, render, D;
  try {
    engine = await import(url("engine/engine.js"));
    store = await import(url("ui/store.js"));
    render = await import(url("ui/render.js"));
    D = await import(url("engine/domains.js"));
  } catch (e) { return; }

  const SEL = { message: "div.adn", sender: "span.gD", subject: "h2.hP", body: "div.a3s" };
  const seen = new WeakMap();
  const badge = document.createElement("div");
  badge.style.cssText = "position:fixed;right:16px;bottom:16px;z-index:2147483647;max-width:320px;padding:10px 12px;border-radius:8px;font:13px/1.4 system-ui,sans-serif;color:#fff;box-shadow:0 2px 10px rgba(0,0,0,.3);display:none;cursor:pointer";
  badge.addEventListener("click", () => { badge.style.display = "none"; });
  document.documentElement.appendChild(badge);
  const COLORS = { ok: "#1e8e4e", check: "#b7791f", danger: "#c0392b" };

  function isHidden(el, root) {
    for (let n = el; n && n !== root; n = n.parentElement) {
      const cs = getComputedStyle(n);
      if (cs.display === "none" || cs.visibility === "hidden" || parseFloat(cs.opacity) === 0 || parseFloat(cs.fontSize) === 0) return true;
    }
    return false;
  }

  function readMessage(box) {
    const body = box.querySelector(SEL.body);
    if (!body) return null;
    const senderEl = box.querySelector(SEL.sender);
    const email = senderEl ? (senderEl.getAttribute("email") || "") : "";
    const name = senderEl ? (senderEl.getAttribute("name") || senderEl.textContent || "") : "";
    // The display name is chosen by the sender. Keep "<", ">" and "@" out of it so it cannot smuggle a second address.
    const cleanName = String(name).replace(/[<>"@,;]/g, " ").replace(/\s+/g, " ").trim().slice(0, 80);
    const subject = (document.querySelector(SEL.subject) || {}).textContent || "";
    const hidden = [], links = [];
    const walker = document.createTreeWalker(body, NodeFilter.SHOW_TEXT);
    let text = "";
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const t = n.nodeValue.trim();
      if (!t) continue;
      if (isHidden(n.parentElement, body)) hidden.push(t); else text += t + "\n";
    }
    for (const a of body.querySelectorAll("a[href]")) {
      links.push({ href: a.getAttribute("href") || "", text: (a.textContent || "").trim(), hidden: isHidden(a, body) });
    }
    return {
      id: "gmail-dom", source: "web", from: cleanName && email ? `${cleanName} <${email}>` : (email || cleanName), reply_to: "", subject,
      auth: "", has_headers: false, text: text.slice(0, 24000), hidden_text: hidden.join("\n").slice(0, 24000), links, attachments: [], date: "",
    };
  }

  // A link whose visible text names one site while the address goes to another is the classic phishing link.
  // Outline it and ask before following it. Only anchors inside the open message body are touched.
  function guardLinks(body) {
    for (const a of body.querySelectorAll("a[href]")) {
      if (a.dataset.gkChecked) continue;
      a.dataset.gkChecked = "1";
      // NFKC and no zero-width/format characters, so look-alike or padded text cannot dodge the comparison.
      const txt = (a.textContent || "").normalize("NFKC").replace(/[\u200b-\u200f\u2060\u180e\ufeff\u202a-\u202e\u2066-\u2069]/g, "").trim();
      const m = txt.match(/^(?:https?:\/\/)?((?:[\p{L}\p{N}-]+\.)+\p{L}{2,})(?:[\/:?#]|$)/iu);
      let host = "";
      try { host = new URL(a.href).hostname; } catch { continue; }
      const regHost = D.registrable(host.toLowerCase().replace(/\.$/, ""));
      if (!m || ["google.com", "gmail.com"].includes(regHost)) continue;  // exact registrable domain, never a suffix test
      if (D.registrable(m[1].toLowerCase()) !== D.registrable(host.toLowerCase())) {
        a.style.outline = "2px solid #c0392b";
        a.title = "Gatekeeper: this link says " + m[1] + " but goes to " + host;
        a.addEventListener("click", (e) => {
          if (!confirm("Gatekeeper: this link says " + m[1] + " but goes to " + host + ". Open it anyway?")) { e.preventDefault(); e.stopPropagation(); }
        }, true);
      }
    }
  }

  let timer = null;
  async function scanNow() {
    const boxes = document.querySelectorAll(SEL.message);
    const box = boxes[boxes.length - 1];
    if (!box) { badge.style.display = "none"; return; }
    const msg = readMessage(box);
    if (!msg || !msg.text) return;
    const sig = msg.from + "|" + msg.subject + "|" + msg.text.length + "|" + msg.hidden_text.length;
    if (seen.get(box) === sig) return;
    seen.set(box, sig);
    const ledger = await store.getLedger();
    const lang = render.pickLang((await store.getSettings()).lang);
    const r = engine.analyze(msg, ledger);
    guardLinks(box.querySelector(SEL.body));
    badge.style.background = COLORS[r.verdict];
    badge.textContent = "";
    const h = document.createElement("strong");
    h.textContent = "Gatekeeper: " + render.strings(lang).verdict[r.verdict];
    badge.appendChild(h);
    const lines = render.reasonLines(r, lang);
    for (const line of lines.slice(0, r.verdict === "ok" ? 0 : 5)) {
      const p = document.createElement("div"); p.style.marginTop = "4px"; p.textContent = line.text; badge.appendChild(p);
    }
    // Clean mail: confirm quietly and get out of the way. Anything else stays until you dismiss it.
    if (r.verdict === "ok") { setTimeout(() => { badge.style.display = "none"; }, 2500); }
    badge.style.display = "block";
  }
  new MutationObserver(() => { clearTimeout(timer); timer = setTimeout(scanNow, 600); }).observe(document.body, { childList: true, subtree: true });
  scanNow();
})();
