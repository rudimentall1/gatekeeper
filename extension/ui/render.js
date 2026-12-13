import { STR, fmt, LANGS } from "./i18n.js";

export function pickLang(pref) {
  if (pref && LANGS.includes(pref)) return pref;
  const nav = (navigator.language || "en").toLowerCase();
  return LANGS.find((l) => nav.startsWith(l)) || "en";
}
export function strings(lang) { return { ...STR.en, ...(STR[lang] || {}), findings: { ...STR.en.findings, ...((STR[lang] || {}).findings || {}) } }; }

/** Plain-language reasons for a result. Uses textContent only: evidence comes from untrusted mail. */
export function reasonLines(result, lang) {
  const S = strings(lang);
  const out = [];
  for (const f of result.findings || []) {
    if (f.severity === "info" && f.weight <= 0) continue;
    const tpl = S.findings[f.code];
    if (!tpl) continue;
    out.push({ sev: f.severity, text: fmt(tpl, f.evidence || {}) });
  }
  return out;
}

export function renderResult(el, result, lang) {
  const S = strings(lang);
  el.textContent = "";
  const head = document.createElement("div");
  head.className = "verdict " + result.verdict;
  head.textContent = S.verdict[result.verdict] || result.verdict;
  el.appendChild(head);
  const ul = document.createElement("ul");
  for (const r of reasonLines(result, lang).slice(0, 8)) {
    const li = document.createElement("li");
    li.className = r.sev;
    li.textContent = r.text;
    ul.appendChild(li);
  }
  if (!ul.childElementCount) {
    const li = document.createElement("li");
    li.textContent = S.verdict.ok;
    ul.appendChild(li);
  }
  el.appendChild(ul);
  const hint = S.action && S.action[result.action];
  if (hint) {
    const p = document.createElement("p");
    p.className = "hint";
    p.textContent = hint;
    el.appendChild(p);
  }
}
