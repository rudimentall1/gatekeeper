import { analyzeText } from "./engine/engine.js";
import { getLedger, saveLast } from "./ui/store.js";

const api = typeof browser !== "undefined" ? browser : chrome;
const COLORS = { ok: "#1e8e4e", check: "#b7791f", danger: "#c0392b" };
const LABEL = { ok: "OK", check: "?", danger: "!" };

api.runtime.onInstalled.addListener(() => {
  api.contextMenus.create({ id: "gk-check", title: "Check with Gatekeeper", contexts: ["selection"] });
});

api.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== "gk-check" || !info.selectionText) return;
  const text = info.selectionText.slice(0, 24000);
  const result = analyzeText(text, await getLedger());
  await saveLast({ text, result, at: Date.now() });
  const tabId = tab && tab.id;
  api.action.setBadgeText({ text: LABEL[result.verdict], tabId });
  api.action.setBadgeBackgroundColor({ color: COLORS[result.verdict], tabId });
  try { await api.action.openPopup(); } catch { /* older browsers: click the toolbar icon, the result is waiting */ }
});
