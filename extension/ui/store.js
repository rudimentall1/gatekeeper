// Everything lives in chrome.storage.local on this device. Nothing is sent anywhere.
import * as LG from "../engine/ledger.js";

const api = typeof browser !== "undefined" ? browser : chrome;

export async function getLedger() {
  const { ledger } = await api.storage.local.get("ledger");
  return LG.normalise(ledger || null);
}
export async function saveLedger(ledger) { await api.storage.local.set({ ledger }); }
export async function getSettings() {
  const { settings } = await api.storage.local.get("settings");
  return { lang: "", ai: { enabled: false, baseUrl: "", model: "", apiKey: "" }, ...(settings || {}) };
}
export async function saveSettings(settings) { await api.storage.local.set({ settings }); }
export async function getLast() { const { last } = await api.storage.local.get("last"); return last || null; }
export async function saveLast(last) { await api.storage.local.set({ last }); }
export const nowIso = () => new Date().toISOString().replace(/\.\d+Z$/, "Z");
