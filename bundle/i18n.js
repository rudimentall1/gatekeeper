// Gatekeeper UI strings. The engine returns machine codes; this file turns them into human sentences.
// en and ru live here, the other languages in lang/*.js and fall back to en key by key.
import es from "./lang/es.js";
import pt from "./lang/pt.js";
import uk from "./lang/uk.js";
import tr from "./lang/tr.js";
import zh from "./lang/zh.js";

export const LANGS = ["en", "ru", "es", "pt", "uk", "tr", "zh"];
export const LANG_NAMES = { en: "English", ru: "Русский", es: "Español", pt: "Português", uk: "Українська", tr: "Türkçe", zh: "中文" };
// English names go to the model ("Language: Spanish") and BCP-47 tags to Intl.
export const LANG_EN = { en: "English", ru: "Russian", es: "Spanish", pt: "Brazilian Portuguese", uk: "Ukrainian", tr: "Turkish", zh: "Simplified Chinese" };
export const LOCALES = { en: "en-US", ru: "ru-RU", es: "es-ES", pt: "pt-BR", uk: "uk-UA", tr: "tr-TR", zh: "zh-CN" };

export const STR = {
  en: {
    ask: {
      title: "Ask Gatekeeper", badge: "Anna AI", cost: "Uses Anna AI credits", placeholder: "Any bills due this week? Is this message real?", go: "Ask", thinking: "Thinking…",
      examples: ["Is anything dangerous in my mail?", "What bills are due soon?", "Is this message real? (paste it below)"],
      answerBy: "Answer from Anna AI, based on the rule results", briefingBy: "Anna AI briefing", nothing: "Nothing matched.",
    },
    appName: "Gatekeeper",
    tagline: "Everything that asks for your money or action goes through the gate.",
    tabs: { today: "Today", check: "Check", people: "People", tasks: "Tasks" },
    google: { connected: "Google connected", notConnected: "Google not connected" },
    verdict: { danger: "Don't engage", check: "Check first", ok: "No red flags" },
    verdictShort: { danger: "Danger", check: "Check", ok: "OK" },
    kind: { bill: "Bill", phishing: "Phishing", payment_fraud: "Payment fraud", inbox_attack: "Attack on your AI", notice: "Message" },
    action: {
      do_not_engage: "Don't pay, click, reply or open attachments. If it claims to be a company you use, open that company's official app or site yourself.",
      verify_out_of_band: "Before paying, confirm the details by phone or on the website you already know, not through anything in this message.",
      pay_when_due: "Looks routine. Pay it by the due date.",
      none: "Nothing to do.",
    },
    hard: {
      payment_details_changed: "Bank details changed for a sender you've paid before",
      lookalike_of_known_sender: "Imitates a sender you know",
      failed_authentication_with_bait: "Failed sender check, plus a hook to make you act",
      brand_impersonation: "Pretends to be a well-known company",
      crypto_under_pressure: "Crypto payment demanded under pressure",
      hidden_ai_instructions: "Hidden instructions aimed at AI assistants",
      credential_phish: "Tries to steal your login or card details",
      malicious_attachment: "Dangerous attachment",
    },
    today: {
      scanNow: "Scan inbox", rescan: "Rescan", range: "Last {n} days", free: "Free · uses no AI credits",
      scanning: "Reading your inbox headers…", analysing: "Analysing {n} messages…",
      connectTitle: "Connect Google to protect your inbox",
      connectBody: "Gatekeeper reads your mail read-only through Anna's Google connection. The login never reaches this app and nothing is sent anywhere. Rules run on the Anna agent at zero AI cost.",
      connectSteps: ["Open Anna → Settings → Authorizations", "Connect Google and allow Gmail", "Come back and press Scan"],
      orTry: "Or try it right now with an example:",
      summaryDanger: "{n} to avoid", summaryCheck: "{n} to check", summaryBills: "{n} bills",
      allClear: "Nothing needs you in the last {n} days.", quiet: "{n} ordinary messages checked, nothing to show.",
      scanned: "Scanned {a} messages · {s}",
      emptyDemo: "No scan yet.",
      due: "Due {d}", overdue: "Overdue {d}", dueIn: "in {n} days", dueToday: "today", dueTomorrow: "tomorrow",
    },
    card: { details: "Details", dismiss: "Hide", from: "From" },
    detail: {
      why: "Why", rules: "Rules that decided this", signals: "What we found", facts: "Details we read", amount: "Amount", due: "Due", refs: "Reference",
      methods: "Pay to", limited: "Only the text was checked: no sender headers. Use Today (reads the real headers) for a stronger check.",
      confidenceHigh: "Sender headers checked", confidenceMedium: "Headers present, no authentication data", confidenceLow: "Text only",
      explain: "Explain in plain words", explaining: "Asking Anna AI…", aiNote: "Uses Anna AI credits. Advisory: cannot change the result.",
      aiFailed: "Anna AI is unavailable right now. The result above is unaffected.", aiBadge: "AI explanation",
      aiReading: "AI second reading", aiAsks: "Asks for",
      copyWarn: "Copy a warning to share", copied: "Copied", copyFail: "Select the text below and copy it manually.",
      trust: "Trust this sender", trustDone: "Trusted. Future mail from them is compared with these details.",
      confirmNew: "I verified the new details by phone", confirmNewHelp: "Only after you called them on a number you already had.",
      confirmNewDone: "Saved. The new details are now the verified ones.",
      addTask: "Add to tasks", taskAdded: "Added to tasks", close: "Close", dismissed: "Hidden",
      verifyFirst: "Verify before paying", knownSender: "Known sender", firstTime: "First time seen",
    },
    check: {
      title: "Check a message", help: "Paste an email, a text message or a letter. Include the headers if you can (Gmail: ⋮ → Show original) for the strongest result.",
      placeholder: "Paste the message here…", sender: "From (optional)", senderPh: "name@example.com", button: "Check", checking: "Checking…",
      examples: "Examples", clear: "Clear",
      exPhish: "Fake bank alert", exInject: "Hidden AI instruction", exCrypto: "Crypto under pressure", exBill: "Ordinary bill",
      noText: "Paste something first.",
    },
    people: {
      title: "People you trust", help: "Gatekeeper learns senders from clean, authenticated mail and compares every new invoice with what it learned. Edit here.",
      empty: "Nobody yet. Scan your inbox and verified senders appear here.", forget: "Forget", forgetAsk: "Forget {d} and its payment details?",
      messages: "{n} messages", noMethods: "no payment details", yes: "Forget", no: "Cancel",
    },
    tasks: {
      title: "Bills & deadlines", empty: "No tasks. Bills found in your inbox show up here with their due dates.", add: "Add", titlePh: "What needs doing?",
      done: "Done", undo: "Reopen", delete: "Delete", open: "Open", addToCalendar: "Google Calendar", noDue: "No date", showDone: "Show done",
    },
    err: {
      generic: "Something went wrong.", google_not_connected: "Google isn't connected yet.",
      gmail_scope: "Google is connected but Gmail access wasn't granted. Reconnect Google in Anna → Settings → Authorizations and allow Gmail.",
      gmail_auth: "Google rejected the sign-in. Reconnect Google in Anna → Settings → Authorizations.",
      gmail_quota: "Gmail is rate-limiting requests. Try again in a minute.", gmail_network: "Couldn't reach Gmail. Try again.",
      approval_required: "That change must be confirmed with a click in this window.",
      ai_unavailable: "Anna AI is unavailable right now. Today and Check still work: the rules don't need it.",
      noHost: "Open Gatekeeper from Anna to use it.", retry: "Try again",
    },
    privacy: "Rules run on your Anna agent. Your Google login never reaches this app. Nothing is sent to an AI unless you press “Explain”.",
    findings: {
      auth_dmarc_fail: "The sender's identity check (DMARC) failed, so this may not come from who it says.",
      auth_spf_fail: "The sending server isn't authorised by the sender's domain (SPF).",
      auth_dkim_fail: "The message's digital signature (DKIM) is invalid.",
      auth_missing: "No sender-authentication results were available for this message.",
      reply_to_mismatch: "Replies would go to {reply_to}, not to {from}.",
      reply_to_free_mail: "A company message asking you to reply to a free mailbox ({reply_to}).",
      display_name_email_spoof: "The name shows {shown} but the real sender is {actual}.",
      display_name_brand_spoof: "Claims to be {brand}, but is sent from {domain}.",
      brand_in_domain_unofficial: "{domain} uses the name “{brand}” but isn't {brand}'s own domain.",
      lookalike_known: "{domain} imitates {imitates}, a sender you already know.",
      lookalike_brand: "{domain} imitates {imitates}.",
      punycode_domain: "The sender's domain uses disguised characters ({domain}).",
      mixed_script_domain: "The sender's domain mixes alphabets to look genuine ({domain}).",
      link_text_mismatch: "A link shows {shown} but actually goes to {actual}.",
      link_shortener: "Uses a link shortener ({host}) that hides the real address.",
      link_ip_host: "A link points to a bare IP address ({host}).",
      link_userinfo: "A link hides its real destination behind an “@” trick.",
      link_risky_tld: "A link ends in a cheap, often-abused domain ({host}).",
      link_http_login: "Asks for secrets over a link that isn't encrypted.",
      link_hidden: "Contains an invisible link ({host}).",
      link_lookalike: "A link goes to {host}, which imitates {imitates}.",
      link_brand_unofficial: "A link goes to {host}, using the name “{brand}” without being theirs.",
      link_punycode: "A link uses a disguised address ({host}).",
      urgency: "Pressure to act fast: “{snippet}”.",
      threat: "Threatens consequences: “{snippet}”.",
      credential_request: "Asks for passwords, codes or card details: “{snippet}”.",
      secrecy: "Asks you to keep it secret: “{snippet}”.",
      identity_request: "Asks you to confirm your identity: “{snippet}”. Do it only in the official app or site.",
      payment_pressure: "Unusual payment demand: “{snippet}”.",
      prize: "Too-good-to-be-true offer: “{snippet}”.",
      payment_details_changed: "Bank details changed. Before: {old}. Now: {new}. This is the classic invoice-fraud pattern.",
      payment_method_new_for_known_sender: "A sender you know now lists a new kind of payment destination ({new}).",
      payment_first_seen: "First time this sender gives payment details ({methods}). Confirm them once by phone or on their website.",
      crypto_payment_request: "Asks to be paid in crypto ({methods}).",
      amount_unusual: "{amount} {currency} is much higher than this sender's usual ~{usual}.",
      new_sender: "First message from this sender.",
      attachment_dangerous: "Attachment “{file}” can run programs on your computer.",
      attachment_double_ext: "Attachment “{file}” disguises a program as a document.",
      attachment_macro: "Attachment “{file}” can contain macros.",
      attachment_html: "Attachment “{file}” is a web page, a common phishing trick.",
      ai_injection_hidden: "Hidden text contains instructions aimed at AI assistants: “{snippet}”. An AI reading this mailbox could be manipulated.",
      ai_injection: "The text contains instructions aimed at AI assistants: “{snippet}”.",
      hidden_text_present: "Contains {chars} characters of invisible text.",
      trusted_sender: "A sender you've verified, with valid authentication.",
      ai_suspicious: "Anna AI found this suspicious: {reason}",
    },
    share: {
      title: "Scam warning", line1: "I received a message that looks like a scam.",
      from: "Sender: {s}", subject: "Subject: {s}", why: "Why it looks fake:", foot: "Checked with Gatekeeper on Anna.",
    },
  },
  ru: {
    ask: {
      title: "Спросить Gatekeeper", badge: "Anna AI", cost: "Тратит ИИ-кредиты Anna", placeholder: "Какие счета на этой неделе? Это письмо настоящее?", go: "Спросить", thinking: "Думаю…",
      examples: ["Есть ли в почте что-то опасное?", "Какие счета скоро к оплате?", "Это сообщение настоящее? (вставьте его ниже)"],
      answerBy: "Ответ Anna AI по результатам правил", briefingBy: "Сводка Anna AI", nothing: "Ничего не нашлось.",
    },
    appName: "Gatekeeper",
    tagline: "Всё, что просит ваши деньги или действие, проходит через ворота.",
    tabs: { today: "Сегодня", check: "Проверка", people: "Люди", tasks: "Задачи" },
    google: { connected: "Google подключён", notConnected: "Google не подключён" },
    verdict: { danger: "Не открывайте", check: "Сначала проверьте", ok: "Тревожных признаков нет" },
    verdictShort: { danger: "Опасно", check: "Проверить", ok: "Ок" },
    kind: { bill: "Счёт", phishing: "Фишинг", payment_fraud: "Платёжное мошенничество", inbox_attack: "Атака на ваш ИИ", notice: "Сообщение" },
    action: {
      do_not_engage: "Не платите, не переходите по ссылкам, не отвечайте и не открывайте вложения. Если письмо «от компании», которой вы пользуетесь, откройте её официальное приложение или сайт сами.",
      verify_out_of_band: "Перед оплатой подтвердите реквизиты по телефону или на сайте, который вы уже знаете, а не через это письмо.",
      pay_when_due: "Похоже на обычный счёт. Оплатите до срока.",
      none: "Ничего делать не нужно.",
    },
    hard: {
      payment_details_changed: "У знакомого отправителя изменились банковские реквизиты",
      lookalike_of_known_sender: "Подделка под знакомого отправителя",
      failed_authentication_with_bait: "Не пройдена проверка отправителя, и есть приманка",
      brand_impersonation: "Выдаёт себя за известную компанию",
      crypto_under_pressure: "Требуют криптоплатёж под давлением",
      hidden_ai_instructions: "Скрытые команды для ИИ-ассистентов",
      credential_phish: "Пытается украсть логин или данные карты",
      malicious_attachment: "Опасное вложение",
    },
    today: {
      scanNow: "Проверить почту", rescan: "Проверить снова", range: "Последние {n} дн.", free: "Бесплатно · без ИИ-кредитов",
      scanning: "Читаю заголовки писем…", analysing: "Анализирую писем: {n}…",
      connectTitle: "Подключите Google, чтобы защитить почту",
      connectBody: "Gatekeeper читает почту только для чтения через подключение Anna к Google. Ваш вход в Google не попадает в приложение, ничего никуда не отправляется. Правила работают на вашем агенте Anna без ИИ-кредитов.",
      connectSteps: ["Откройте Anna → Настройки → Authorizations", "Подключите Google и разрешите Gmail", "Вернитесь и нажмите «Проверить почту»"],
      orTry: "Или попробуйте прямо сейчас на примере:",
      summaryDanger: "Опасных: {n}", summaryCheck: "Проверить: {n}", summaryBills: "Счетов: {n}",
      allClear: "За последние {n} дн. ничего не требует вашего внимания.", quiet: "Обычных писем проверено: {n}, показывать нечего.",
      scanned: "Проверено писем: {a} · {s}",
      emptyDemo: "Проверки ещё не было.",
      due: "Срок {d}", overdue: "Просрочено {d}", dueIn: "через {n} дн.", dueToday: "сегодня", dueTomorrow: "завтра",
    },
    card: { details: "Подробнее", dismiss: "Скрыть", from: "От" },
    detail: {
      why: "Почему", rules: "Что решило вердикт", signals: "Что мы нашли", facts: "Что прочитано", amount: "Сумма", due: "Срок", refs: "Номер",
      methods: "Куда платить", limited: "Проверен только текст, заголовков отправителя нет. Вкладка «Сегодня» читает настоящие заголовки и проверяет точнее.",
      confidenceHigh: "Заголовки отправителя проверены", confidenceMedium: "Заголовки есть, данных проверки нет", confidenceLow: "Только текст",
      explain: "Объяснить простыми словами", explaining: "Спрашиваю Anna AI…", aiNote: "Тратит ИИ-кредиты Anna. Только совет: результат не меняет.",
      aiFailed: "Anna AI сейчас недоступен. Результат выше от этого не зависит.", aiBadge: "Объяснение ИИ",
      aiReading: "Второе чтение ИИ", aiAsks: "Просит",
      copyWarn: "Скопировать предупреждение", copied: "Скопировано", copyFail: "Выделите текст ниже и скопируйте вручную.",
      trust: "Доверять этому отправителю", trustDone: "Готово. Новые письма от него будут сверяться с этими данными.",
      confirmNew: "Я проверил новые реквизиты по телефону", confirmNewHelp: "Только если вы звонили на номер, который у вас уже был.",
      confirmNewDone: "Сохранено. Новые реквизиты теперь считаются проверенными.",
      addTask: "Добавить в задачи", taskAdded: "Добавлено в задачи", close: "Закрыть", dismissed: "Скрыто",
      verifyFirst: "Проверьте перед оплатой", knownSender: "Знакомый отправитель", firstTime: "Впервые",
    },
    check: {
      title: "Проверить сообщение", help: "Вставьте письмо, СМС или текст письма. Лучше вместе с заголовками (Gmail: ⋮ → Показать оригинал), так проверка точнее.",
      placeholder: "Вставьте сообщение сюда…", sender: "От кого (необязательно)", senderPh: "name@example.com", button: "Проверить", checking: "Проверяю…",
      examples: "Примеры", clear: "Очистить",
      exPhish: "Фальшивое письмо банка", exInject: "Скрытая команда для ИИ", exCrypto: "Крипта под давлением", exBill: "Обычный счёт",
      noText: "Сначала вставьте текст.",
    },
    people: {
      title: "Кому вы доверяете", help: "Gatekeeper запоминает отправителей из чистых, подтверждённых писем и сверяет с ними каждый новый счёт. Здесь можно править.",
      empty: "Пока никого. Проверьте почту, и проверенные отправители появятся здесь.", forget: "Забыть", forgetAsk: "Забыть {d} и его реквизиты?",
      messages: "Писем: {n}", noMethods: "реквизитов нет", yes: "Забыть", no: "Отмена",
    },
    tasks: {
      title: "Счета и сроки", empty: "Задач нет. Счета из вашей почты появятся здесь со сроками.", add: "Добавить", titlePh: "Что нужно сделать?",
      done: "Готово", undo: "Вернуть", delete: "Удалить", open: "Открыто", addToCalendar: "Google Календарь", noDue: "Без даты", showDone: "Показать выполненные",
    },
    err: {
      generic: "Что-то пошло не так.", google_not_connected: "Google ещё не подключён.",
      gmail_scope: "Google подключён, но доступ к Gmail не выдан. Переподключите Google в Anna → Настройки → Authorizations и разрешите Gmail.",
      gmail_auth: "Google отклонил вход. Переподключите Google в Anna → Настройки → Authorizations.",
      gmail_quota: "Gmail ограничивает запросы. Повторите через минуту.", gmail_network: "Не удалось связаться с Gmail. Повторите.",
      approval_required: "Это изменение нужно подтвердить кликом в этом окне.",
      ai_unavailable: "Anna AI сейчас недоступен. «Сегодня» и «Проверка» работают: правилам он не нужен.",
      noHost: "Откройте Gatekeeper из Anna.", retry: "Повторить",
    },
    privacy: "Правила работают на вашем агенте Anna. Ваш вход в Google не попадает в приложение. ИИ получает данные, только если вы нажмёте «Объяснить».",
    findings: {
      auth_dmarc_fail: "Проверка подлинности отправителя (DMARC) не пройдена, письмо может быть не от того, кем назвалось.",
      auth_spf_fail: "Сервер отправки не разрешён доменом отправителя (SPF).",
      auth_dkim_fail: "Цифровая подпись письма (DKIM) недействительна.",
      auth_missing: "Данных о проверке отправителя нет.",
      reply_to_mismatch: "Ответ уйдёт на {reply_to}, а не на {from}.",
      reply_to_free_mail: "Письмо «от компании» просит отвечать на бесплатный ящик ({reply_to}).",
      display_name_email_spoof: "В имени указан {shown}, но настоящий отправитель {actual}.",
      display_name_brand_spoof: "Выдаёт себя за {brand}, но отправлено с {domain}.",
      brand_in_domain_unofficial: "{domain} использует имя «{brand}», но это не домен {brand}.",
      lookalike_known: "{domain} подделывает {imitates}, отправителя, которого вы знаете.",
      lookalike_brand: "{domain} подделывает {imitates}.",
      punycode_domain: "Домен отправителя использует замаскированные символы ({domain}).",
      mixed_script_domain: "Домен отправителя смешивает алфавиты, чтобы выглядеть настоящим ({domain}).",
      link_text_mismatch: "Ссылка показывает {shown}, а ведёт на {actual}.",
      link_shortener: "Использован сократитель ссылок ({host}), он скрывает настоящий адрес.",
      link_ip_host: "Ссылка ведёт на голый IP-адрес ({host}).",
      link_userinfo: "Ссылка прячет настоящий адрес за приёмом с «@».",
      link_risky_tld: "Ссылка ведёт на дешёвый, часто используемый мошенниками домен ({host}).",
      link_http_login: "Просит секретные данные по незащищённой ссылке.",
      link_hidden: "В письме есть невидимая ссылка ({host}).",
      link_lookalike: "Ссылка ведёт на {host}, это подделка под {imitates}.",
      link_brand_unofficial: "Ссылка ведёт на {host}, это не сайт «{brand}», хотя использует его имя.",
      link_punycode: "Ссылка использует замаскированный адрес ({host}).",
      urgency: "Давление, чтобы вы поспешили: «{snippet}».",
      threat: "Угрозы: «{snippet}».",
      credential_request: "Просит пароли, коды или данные карты: «{snippet}».",
      secrecy: "Просит держать в секрете: «{snippet}».",
      identity_request: "Просит подтвердить личность: «{snippet}». Делайте это только в официальном приложении или на сайте.",
      payment_pressure: "Необычное требование оплаты: «{snippet}».",
      prize: "Слишком хорошее предложение: «{snippet}».",
      payment_details_changed: "Изменились банковские реквизиты. Было: {old}. Стало: {new}. Это классическая схема подмены реквизитов в счёте.",
      payment_method_new_for_known_sender: "Знакомый отправитель указал новый тип реквизитов ({new}).",
      payment_first_seen: "Отправитель впервые даёт реквизиты ({methods}). Один раз подтвердите их по телефону или на сайте компании.",
      crypto_payment_request: "Просят оплату криптовалютой ({methods}).",
      amount_unusual: "{amount} {currency} намного выше обычных ~{usual} от этого отправителя.",
      new_sender: "Первое письмо от этого отправителя.",
      attachment_dangerous: "Вложение «{file}» может запускать программы на вашем компьютере.",
      attachment_double_ext: "Вложение «{file}» маскирует программу под документ.",
      attachment_macro: "Вложение «{file}» может содержать макросы.",
      attachment_html: "Вложение «{file}» — веб-страница, частый приём фишинга.",
      ai_injection_hidden: "В скрытом тексте есть команды для ИИ-ассистентов: «{snippet}». ИИ, читающий эту почту, можно обмануть.",
      ai_injection: "В тексте есть команды для ИИ-ассистентов: «{snippet}».",
      hidden_text_present: "В письме {chars} символов невидимого текста.",
      trusted_sender: "Отправитель, которого вы проверяли, с действительной подписью.",
      ai_suspicious: "Anna AI счёл это подозрительным: {reason}",
    },
    share: {
      title: "Предупреждение о мошенничестве", line1: "Мне пришло сообщение, похожее на мошенничество.",
      from: "Отправитель: {s}", subject: "Тема: {s}", why: "Почему похоже на подделку:", foot: "Проверено в Gatekeeper на Anna.",
    },
  },
};

function withFallback(base, over) {
  if (Array.isArray(base) || typeof base !== "object" || base === null) return over === undefined ? base : over;
  const out = {};
  for (const k of Object.keys(base)) out[k] = withFallback(base[k], over && typeof over === "object" ? over[k] : undefined);
  return out;
}
for (const [code, tr_] of Object.entries({ es, pt, uk, tr, zh })) STR[code] = withFallback(STR.en, tr_);

export function detectLang() {
  try {
    const saved = localStorage.getItem("gk:lang");
    if (saved && LANGS.includes(saved)) return saved;
  } catch { /* storage may be blocked */ }
  const nav = (typeof navigator !== "undefined" && (navigator.language || "")).toLowerCase();
  return LANGS.find((l) => nav.startsWith(l)) || "en";
}

export function fmt(template, params = {}) {
  return String(template ?? "").replace(/\{(\w+)\}/g, (_, k) => {
    const v = params[k];
    if (Array.isArray(v)) return v.join(", ");
    return v === undefined || v === null ? "" : String(v);
  });
}
