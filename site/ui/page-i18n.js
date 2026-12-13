// Text of the Gatekeeper Desk page in 7 languages. English is the fallback for any missing key.
// The assistant's chat panel belongs to the organisers' runtime and stays English.
export const PAGE_LANGS = ["en", "ru", "es", "pt", "uk", "tr", "zh"];
export const PAGE_LANG_NAMES = { en: "English", ru: "Русский", es: "Español", pt: "Português", uk: "Українська", tr: "Türkçe", zh: "中文" };

const en = {
  lead: "A guard between your inbox and your AI assistant. Paste anything you are about to act on, or let an AI agent ask this page first.",
  c1t: "Changed bank details", c1d: "Remembers where each sender normally asks you to pay. A different account from the same sender, or an account that belongs to another company, is a red alert.",
  c2t: "Attacks on AI agents", c2d: "Hidden or overriding instructions, forged system roles and tool calls, data-stealing image links, invisible characters, encoded payloads.",
  c3t: "Rules decide, not a model", c3d: "The verdict comes from deterministic rules in your browser. An AI can explain it but cannot make it milder.",
  checkH: "Check a message", ph: "Paste an email, an invoice, a web page or another agent's answer…", check: "Check", needText: "Give the text to check.",
  ledgerH: "Your ledger", ledgerNote: "Verified senders and masked accounts. Stored only in this browser (localStorage on this site). Anyone who can run scripts on this origin could read it, so this page loads no third-party scripts.",
  empty: "Nothing saved yet.", chainOk: "Audit chain intact ({n} entries).", chainBad: "Audit chain BROKEN.", del: "Delete my ledger",
  askH: "Ask Gatekeeper Desk", askP: "Ask the assistant to check a message, to check a payment before you make it, or to save an account you verified by phone.",
  note: "Your messages and this page's data go to the LLM provider you choose in the settings below. You confirm anything that cannot be undone before it happens. The verdict itself always comes from the rules, not from the model.",
  boot: "Connecting the assistant… If this message stays, the assistant could not load. You can still use the page directly.",
  f1: "Open source (MIT):", f2: "Browser runtime by Cognizant AI Labs (Apache-2.0), unmodified. Rules can be bypassed; confirm new bank details by phone. Built with AI assistance (Claude).",
  greeting: "I can check a message for fraud and for hidden instructions aimed at AI, compare a payment with the accounts you verified, and save a verified account once you confirm.",
  dTitle: "Save this account as verified?", dSentence: "From now on this account will be accepted for this payee, and any different account from them will raise a red alert. Save it only if you confirmed it yourself by phone or on the company's own site.",
  dConfirm: "Save the account", dDecline: "Don't save",
};
export const PAGE = {
  en,
  ru: {
    lead: "Защитник между вашей почтой и вашим ИИ-помощником. Вставьте всё, на что собираетесь реагировать, или пусть ИИ-агент сначала спросит эту страницу.",
    c1t: "Подмена реквизитов", c1d: "Запоминает, куда каждый отправитель обычно просит платить. Другой счёт от того же отправителя или счёт, который принадлежит другой компании, это красная тревога.",
    c2t: "Атаки на ИИ-агентов", c2d: "Скрытые и переопределяющие команды, поддельные системные роли и вызовы инструментов, картинки-ссылки, которые уносят данные, невидимые символы, закодированные вставки.",
    c3t: "Решают правила, а не модель", c3d: "Вердикт выносят жёсткие правила в вашем браузере. ИИ может его объяснить, но не может смягчить.",
    checkH: "Проверить сообщение", ph: "Вставьте письмо, счёт, веб-страницу или ответ другого агента…", check: "Проверить", needText: "Дайте текст для проверки.",
    ledgerH: "Ваша книга реквизитов", ledgerNote: "Проверенные отправители и счета в маске. Хранится только в этом браузере (localStorage этого сайта). Любой, кто может запускать скрипты на этом адресе, мог бы её прочитать, поэтому страница не грузит чужих скриптов.",
    empty: "Пока ничего не сохранено.", chainOk: "Цепочка аудита цела (записей: {n}).", chainBad: "Цепочка аудита НАРУШЕНА.", del: "Удалить мою книгу",
    askH: "Спросить Gatekeeper Desk", askP: "Попросите ассистента проверить сообщение, проверить платёж до оплаты или сохранить счёт, который вы подтвердили по телефону.",
    note: "Ваши сообщения и данные этой страницы уходят тому ИИ-провайдеру, которого вы выберете в настройках ниже. Всё, что нельзя отменить, вы подтверждаете до выполнения. Сам вердикт всегда выносят правила, а не модель.",
    boot: "Подключаем ассистента… Если это сообщение не пропадает, ассистент не загрузился. Страницей можно пользоваться и без него.",
    f1: "Открытый код (MIT):", f2: "Браузерный рантайм Cognizant AI Labs (Apache-2.0), без изменений. Правила можно обойти; новые реквизиты подтверждайте по телефону. Сделано с помощью ИИ (Claude).",
    greeting: "Я могу проверить сообщение на мошенничество и на скрытые команды для ИИ, сверить платёж с подтверждёнными счетами и сохранить подтверждённый счёт, когда вы согласитесь.",
    dTitle: "Сохранить счёт как проверенный?", dSentence: "Теперь этот счёт будет приниматься для этого получателя, а любой другой счёт от него вызовет красную тревогу. Сохраняйте, только если вы сами подтвердили его по телефону или на сайте компании.",
    dConfirm: "Сохранить счёт", dDecline: "Не сохранять",
  },
  es: {
    lead: "Un guardián entre tu correo y tu asistente de IA. Pega lo que vayas a atender, o deja que un agente de IA consulte primero esta página.",
    c1t: "Datos bancarios cambiados", c1d: "Recuerda dónde suele pedirte pagar cada remitente. Una cuenta distinta del mismo remitente, o una cuenta que pertenece a otra empresa, es una alerta roja.",
    c2t: "Ataques a agentes de IA", c2d: "Instrucciones ocultas o que anulan las tuyas, roles de sistema y llamadas a herramientas falsos, enlaces de imagen que roban datos, caracteres invisibles, cargas codificadas.",
    c3t: "Deciden las reglas, no un modelo", c3d: "El veredicto sale de reglas deterministas en tu navegador. Una IA puede explicarlo, pero no suavizarlo.",
    checkH: "Comprobar un mensaje", ph: "Pega un correo, una factura, una página web o la respuesta de otro agente…", check: "Comprobar", needText: "Indica el texto a comprobar.",
    ledgerH: "Tu libro de cuentas", ledgerNote: "Remitentes verificados y cuentas enmascaradas. Se guarda solo en este navegador (localStorage de este sitio). Cualquiera que ejecute scripts en este origen podría leerlo, por eso esta página no carga scripts de terceros.",
    empty: "Aún no hay nada guardado.", chainOk: "Cadena de auditoría íntegra ({n} entradas).", chainBad: "Cadena de auditoría ROTA.", del: "Borrar mi libro",
    askH: "Pregunta a Gatekeeper Desk", askP: "Pide al asistente que revise un mensaje, que compruebe un pago antes de hacerlo o que guarde una cuenta que verificaste por teléfono.",
    note: "Tus mensajes y los datos de esta página van al proveedor de LLM que elijas en los ajustes de abajo. Confirmas todo lo irreversible antes de que ocurra. El veredicto siempre sale de las reglas, no del modelo.",
    boot: "Conectando el asistente… Si este mensaje no desaparece, el asistente no pudo cargar. Aún puedes usar la página directamente.",
    f1: "Código abierto (MIT):", f2: "Entorno de ejecución del navegador de Cognizant AI Labs (Apache-2.0), sin modificar. Las reglas pueden eludirse; confirma por teléfono los datos bancarios nuevos. Hecho con ayuda de IA (Claude).",
    greeting: "Puedo revisar un mensaje en busca de fraude y de instrucciones ocultas para la IA, comparar un pago con las cuentas que verificaste y guardar una cuenta verificada cuando lo confirmes.",
    dTitle: "¿Guardar esta cuenta como verificada?", dSentence: "A partir de ahora se aceptará esta cuenta para este destinatario, y cualquier otra cuenta suya dará una alerta roja. Guárdala solo si la confirmaste tú mismo por teléfono o en el sitio de la empresa.",
    dConfirm: "Guardar la cuenta", dDecline: "No guardar",
  },
  pt: {
    lead: "Um guardião entre o seu e-mail e o seu assistente de IA. Cole o que você vai atender, ou deixe um agente de IA consultar esta página primeiro.",
    c1t: "Dados bancários alterados", c1d: "Lembra onde cada remetente costuma pedir o pagamento. Uma conta diferente do mesmo remetente, ou uma conta que pertence a outra empresa, é alerta vermelho.",
    c2t: "Ataques a agentes de IA", c2d: "Instruções ocultas ou que anulam as suas, papéis de sistema e chamadas de ferramenta falsos, links de imagem que roubam dados, caracteres invisíveis, cargas codificadas.",
    c3t: "As regras decidem, não um modelo", c3d: "O veredito vem de regras determinísticas no seu navegador. Uma IA pode explicá-lo, mas não pode suavizá-lo.",
    checkH: "Verificar uma mensagem", ph: "Cole um e-mail, uma fatura, uma página web ou a resposta de outro agente…", check: "Verificar", needText: "Informe o texto a verificar.",
    ledgerH: "Seu livro de contas", ledgerNote: "Remetentes verificados e contas mascaradas. Fica guardado só neste navegador (localStorage deste site). Quem puder executar scripts nesta origem poderia lê-lo, por isso esta página não carrega scripts de terceiros.",
    empty: "Nada salvo ainda.", chainOk: "Cadeia de auditoria íntegra ({n} entradas).", chainBad: "Cadeia de auditoria QUEBRADA.", del: "Apagar meu livro",
    askH: "Pergunte ao Gatekeeper Desk", askP: "Peça ao assistente para verificar uma mensagem, conferir um pagamento antes de fazê-lo ou salvar uma conta que você confirmou por telefone.",
    note: "Suas mensagens e os dados desta página vão para o provedor de LLM que você escolher nas configurações abaixo. Você confirma o que não pode ser desfeito antes de acontecer. O veredito sempre vem das regras, não do modelo.",
    boot: "Conectando o assistente… Se esta mensagem não sumir, o assistente não carregou. Você ainda pode usar a página diretamente.",
    f1: "Código aberto (MIT):", f2: "Ambiente de execução do navegador da Cognizant AI Labs (Apache-2.0), sem modificações. As regras podem ser contornadas; confirme por telefone novos dados bancários. Feito com ajuda de IA (Claude).",
    greeting: "Posso verificar uma mensagem quanto a fraude e a instruções ocultas para IA, comparar um pagamento com as contas que você verificou e salvar uma conta verificada quando você confirmar.",
    dTitle: "Salvar esta conta como verificada?", dSentence: "A partir de agora esta conta será aceita para este beneficiário, e qualquer outra conta dele gerará alerta vermelho. Salve só se você mesmo confirmou por telefone ou no site da empresa.",
    dConfirm: "Salvar a conta", dDecline: "Não salvar",
  },
  uk: {
    lead: "Захисник між вашою поштою та вашим ШІ-помічником. Вставте все, на що збираєтеся реагувати, або нехай ШІ-агент спершу запитає цю сторінку.",
    c1t: "Змінені банківські реквізити", c1d: "Запам'ятовує, куди кожен відправник зазвичай просить платити. Інший рахунок від того самого відправника або рахунок іншої компанії — червона тривога.",
    c2t: "Атаки на ШІ-агентів", c2d: "Приховані та перевизначальні команди, підроблені системні ролі й виклики інструментів, посилання-картинки, що виносять дані, невидимі символи, закодовані вставки.",
    c3t: "Вирішують правила, а не модель", c3d: "Вердикт виносять детерміновані правила у вашому браузері. ШІ може його пояснити, але не може пом'якшити.",
    checkH: "Перевірити повідомлення", ph: "Вставте лист, рахунок, вебсторінку або відповідь іншого агента…", check: "Перевірити", needText: "Дайте текст для перевірки.",
    ledgerH: "Ваша книга реквізитів", ledgerNote: "Перевірені відправники та рахунки в масці. Зберігається лише в цьому браузері (localStorage цього сайту). Будь-хто, хто може запускати скрипти на цій адресі, міг би її прочитати, тому сторінка не вантажить сторонніх скриптів.",
    empty: "Поки що нічого не збережено.", chainOk: "Ланцюг аудиту цілий (записів: {n}).", chainBad: "Ланцюг аудиту ПОРУШЕНО.", del: "Видалити мою книгу",
    askH: "Запитати Gatekeeper Desk", askP: "Попросіть асистента перевірити повідомлення, перевірити платіж до оплати або зберегти рахунок, який ви підтвердили телефоном.",
    note: "Ваші повідомлення та дані цієї сторінки йдуть ШІ-провайдеру, якого ви оберете в налаштуваннях нижче. Усе, що не можна скасувати, ви підтверджуєте до виконання. Сам вердикт завжди виносять правила, а не модель.",
    boot: "Підключаємо асистента… Якщо це повідомлення не зникає, асистент не завантажився. Сторінкою можна користуватися й без нього.",
    f1: "Відкритий код (MIT):", f2: "Браузерне середовище Cognizant AI Labs (Apache-2.0), без змін. Правила можна обійти; нові реквізити підтверджуйте телефоном. Створено за допомогою ШІ (Claude).",
    greeting: "Я можу перевірити повідомлення на шахрайство та приховані команди для ШІ, звірити платіж із підтвердженими рахунками та зберегти підтверджений рахунок, коли ви погодитеся.",
    dTitle: "Зберегти рахунок як перевірений?", dSentence: "Відтепер цей рахунок прийматиметься для цього отримувача, а будь-який інший його рахунок викличе червону тривогу. Зберігайте, лише якщо ви самі підтвердили його телефоном або на сайті компанії.",
    dConfirm: "Зберегти рахунок", dDecline: "Не зберігати",
  },
  tr: {
    lead: "Gelen kutunuz ile yapay zekâ asistanınız arasında bir bekçi. İşlem yapacağınız her şeyi yapıştırın ya da bir yapay zekâ ajanı önce bu sayfaya sorsun.",
    c1t: "Değişen banka bilgileri", c1d: "Her göndericinin ödemeyi normalde nereye istediğini hatırlar. Aynı göndericiden farklı bir hesap ya da başka bir şirkete ait hesap kırmızı alarmdır.",
    c2t: "Yapay zekâ ajanlarına saldırılar", c2d: "Gizli veya geçersiz kılan talimatlar, sahte sistem rolleri ve araç çağrıları, veri çalan görsel bağlantıları, görünmez karakterler, kodlanmış yükler.",
    c3t: "Kurallar karar verir, model değil", c3d: "Karar, tarayıcınızdaki deterministik kurallardan gelir. Yapay zekâ bunu açıklayabilir ama yumuşatamaz.",
    checkH: "Bir mesajı kontrol et", ph: "Bir e-posta, fatura, web sayfası veya başka bir ajanın yanıtını yapıştırın…", check: "Kontrol et", needText: "Kontrol edilecek metni girin.",
    ledgerH: "Defteriniz", ledgerNote: "Doğrulanmış göndericiler ve maskelenmiş hesaplar. Yalnızca bu tarayıcıda saklanır (bu sitenin localStorage'ı). Bu kaynakta betik çalıştırabilen herkes okuyabilir, bu yüzden sayfa üçüncü taraf betik yüklemez.",
    empty: "Henüz kayıtlı bir şey yok.", chainOk: "Denetim zinciri sağlam ({n} kayıt).", chainBad: "Denetim zinciri BOZUK.", del: "Defterimi sil",
    askH: "Gatekeeper Desk'e sorun", askP: "Asistandan bir mesajı kontrol etmesini, ödeme yapmadan önce ödemeyi denetlemesini veya telefonla doğruladığınız bir hesabı kaydetmesini isteyin.",
    note: "Mesajlarınız ve bu sayfanın verileri, aşağıdaki ayarlarda seçtiğiniz LLM sağlayıcısına gider. Geri alınamayan her şeyi gerçekleşmeden önce siz onaylarsınız. Karar her zaman kurallardan gelir, modelden değil.",
    boot: "Asistan bağlanıyor… Bu mesaj kalırsa asistan yüklenemedi. Sayfayı yine de doğrudan kullanabilirsiniz.",
    f1: "Açık kaynak (MIT):", f2: "Tarayıcı çalışma zamanı Cognizant AI Labs'a ait (Apache-2.0), değiştirilmeden. Kurallar atlatılabilir; yeni banka bilgilerini telefonla doğrulayın. Yapay zekâ desteğiyle yapıldı (Claude).",
    greeting: "Bir mesajı dolandırıcılık ve yapay zekâya yönelik gizli talimatlar açısından kontrol edebilir, bir ödemeyi doğruladığınız hesaplarla karşılaştırabilir ve onayınızla doğrulanmış bir hesabı kaydedebilirim.",
    dTitle: "Bu hesap doğrulanmış olarak kaydedilsin mi?", dSentence: "Bundan sonra bu hesap bu alıcı için kabul edilir, ondan gelen farklı her hesap kırmızı alarm verir. Yalnızca telefonla veya şirketin kendi sitesinde kendiniz doğruladıysanız kaydedin.",
    dConfirm: "Hesabı kaydet", dDecline: "Kaydetme",
  },
  zh: {
    lead: "守在你的收件箱和 AI 助手之间。把你要处理的内容粘贴进来，或者让 AI 代理先来问这个页面。",
    c1t: "银行信息被改", c1d: "记住每个发件人通常让你付款的账户。同一发件人给出不同账户，或账户属于另一家公司，就是红色警报。",
    c2t: "针对 AI 代理的攻击", c2d: "隐藏或覆盖指令、伪造的系统角色和工具调用、窃取数据的图片链接、不可见字符、编码载荷。",
    c3t: "由规则决定，而不是模型", c3d: "结论来自你浏览器里的确定性规则。AI 可以解释，但不能把结论说轻。",
    checkH: "检查一条消息", ph: "粘贴邮件、发票、网页或另一个代理的回答……", check: "检查", needText: "请提供要检查的文本。",
    ledgerH: "你的账本", ledgerNote: "已验证的发件人和掩码账户。只保存在这个浏览器中（本站的 localStorage）。任何能在此源运行脚本的人都可能读到它，所以本页不加载第三方脚本。",
    empty: "还没有保存任何内容。", chainOk: "审计链完好（{n} 条记录）。", chainBad: "审计链已损坏。", del: "删除我的账本",
    askH: "询问 Gatekeeper Desk", askP: "请助手检查一条消息、付款前核对付款，或保存你已通过电话确认的账户。",
    note: "你的消息和本页数据会发送给你在下方设置中选择的 LLM 提供商。任何无法撤销的操作都会在执行前请你确认。结论始终来自规则，而不是模型。",
    boot: "正在连接助手……如果这条消息一直不消失，说明助手没有加载成功。你仍可直接使用本页。",
    f1: "开源（MIT）：", f2: "浏览器运行时来自 Cognizant AI Labs（Apache-2.0），未作修改。规则可能被绕过；新的银行信息请用电话核实。由 AI 协助制作（Claude）。",
    greeting: "我可以检查消息中的欺诈和针对 AI 的隐藏指令，把付款与你已验证的账户比对，并在你确认后保存已验证的账户。",
    dTitle: "把此账户保存为已验证？", dSentence: "此后这个收款方将接受该账户，其任何其他账户都会触发红色警报。只有当你亲自通过电话或公司官网确认过，才保存。",
    dConfirm: "保存账户", dDecline: "不保存",
  },
};

export function pageLang() {
  try { const s = localStorage.getItem("gatekeeper.lang"); if (s && PAGE[s]) return s; } catch { /* storage may be blocked */ }
  const nav = (typeof navigator !== "undefined" && (navigator.language || "") || "").toLowerCase();
  return PAGE_LANGS.find((l) => nav.startsWith(l)) || "en";
}
export function setPageLang(l) { try { localStorage.setItem("gatekeeper.lang", l); } catch { /* ignore */ } }
export function T(lang, key, params = {}) {
  const t = (PAGE[lang] && PAGE[lang][key]) ?? en[key] ?? key;
  return String(t).replace(/\{(\w+)\}/g, (_, k) => (params[k] ?? ""));
}
