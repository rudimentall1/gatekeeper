import { LANGS, LANG_NAMES } from "./i18n.js";
import { getSettings, saveSettings } from "./store.js";
const $ = (id) => document.getElementById(id);
for (const l of LANGS) { const o = document.createElement("option"); o.value = l; o.textContent = LANG_NAMES[l]; $("lang").appendChild(o); }
(async () => {
  const s = await getSettings();
  $("lang").value = s.lang; $("aiOn").checked = !!s.ai.enabled; $("url").value = s.ai.baseUrl; $("model").value = s.ai.model; $("key").value = s.ai.apiKey;
})();
$("save").addEventListener("click", async () => {
  await saveSettings({ lang: $("lang").value, ai: { enabled: $("aiOn").checked, baseUrl: $("url").value.trim(), model: $("model").value.trim(), apiKey: $("key").value } });
  $("ok").textContent = "Saved";
});
