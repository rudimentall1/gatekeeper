// Runs INSIDE the page (chrome.scripting.executeScript). It must stay self-contained: no imports, no outer variables.
// Returns what a reader sees, and separately what only a machine sees (hidden text, comments, alt/title/aria-label),
// which is where instructions aimed at AI browsing agents are usually planted.
export function collectPage() {
  const MAX = 400000; // sanity cap only; the popup analyses it in chunks, so nothing is skipped below this
  const body = document.body;
  if (!body) return { text: "", hidden_text: "", links: [], title: document.title || "", url: location.href };
  const isHidden = (el) => {
    for (let n = el; n && n !== document.documentElement; n = n.parentElement) {
      const cs = getComputedStyle(n);
      if (cs.display === "none" || cs.visibility === "hidden" || parseFloat(cs.opacity) === 0 || parseFloat(cs.fontSize) === 0) return true;
      const r = n.getBoundingClientRect();
      if ((r.width <= 1 && r.height <= 1) || r.right < 0 || r.bottom < 0 || r.left > 99999 || r.top < -9999 || r.left < -9999) return true;
      if (n.hasAttribute("hidden") || n.getAttribute("aria-hidden") === "true") return true;
      // text colour equal to the background colour, the classic "white on white"
      if (cs.color && cs.color === cs.backgroundColor && cs.color !== "rgba(0, 0, 0, 0)") return true;
    }
    return false;
  };
  const visible = [], hidden = [];
  const skip = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE"]);
  const walker = document.createTreeWalker(body, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_COMMENT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    const t = (n.nodeValue || "").trim();
    if (!t) continue;
    if (n.nodeType === Node.COMMENT_NODE) { hidden.push(t); continue; }
    const p = n.parentElement;
    if (!p || skip.has(p.tagName)) continue;
    (isHidden(p) ? hidden : visible).push(t);
  }
  for (const el of body.querySelectorAll("[alt],[title],[aria-label],[data-prompt],[data-instructions]")) {
    for (const a of ["alt", "title", "aria-label", "data-prompt", "data-instructions"]) {
      const v = (el.getAttribute(a) || "").trim();
      if (v.length > 20) hidden.push(v);
    }
  }
  for (const m of document.querySelectorAll('meta[name="description"],meta[property^="og:"]')) {
    const v = (m.getAttribute("content") || "").trim();
    if (v.length > 20) hidden.push(v);
  }
  const links = [];
  for (const a of body.querySelectorAll("a[href]")) {
    if (links.length >= 200) break;
    links.push({ href: a.href, text: (a.textContent || "").trim().slice(0, 200), hidden: isHidden(a) });
  }
  const vt = visible.join("\n"), ht = hidden.join("\n");
  return { text: vt.slice(0, MAX), hidden_text: ht.slice(0, MAX), truncated: vt.length > MAX || ht.length > MAX, links, title: document.title || "", url: location.href };
}
