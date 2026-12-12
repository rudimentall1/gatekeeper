// Right-click selected text -> POST it to the local Gatekeeper API -> show the verdict on the page.
const API = "http://127.0.0.1:8787/check";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: "gk-check", title: "Check with Gatekeeper", contexts: ["selection"] });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== "gk-check" || !tab?.id) return;
  let message;
  try {
    const r = await fetch(API, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text: info.selectionText }) });
    const d = await r.json();
    const found = (d.findings || []).slice(0, 4).map((f) => "- " + f.code.replace(/_/g, " ")).join("\n");
    message = `Gatekeeper: ${String(d.verdict).toUpperCase()}\n${found}`;
  } catch {
    message = "Gatekeeper is not running. Start it with: python integrations/http/server.py";
  }
  chrome.scripting.executeScript({ target: { tabId: tab.id }, func: (m) => alert(m), args: [message] });
});
