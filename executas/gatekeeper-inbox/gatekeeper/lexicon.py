"""Multilingual phrase lexicons (en, ru, es, de, fr) for deterministic scoring.

Each category is a list of compiled case-insensitive regexes. Matching is
transparent: the engine reports *which* category matched and the matched
snippet, never an opaque score.
"""

from __future__ import annotations

import re

_I = re.IGNORECASE | re.UNICODE


def _c(*patterns: str):
    return [re.compile(p, _I) for p in patterns]


URGENCY = _c(
    r"\b(within|in)\s+(the\s+next\s+)?(24|48|72)\s*(hours|hrs)\b",
    r"\b(act|respond|pay|reply|verify|confirm)\s+(now|immediately|today|urgently|asap)\b",
    r"\b(immediate|urgent)\s+(action|attention|response|payment)\b",
    r"\blast\s+(warning|notice|reminder|chance)\b|\bfinal\s+(notice|warning|reminder)\b",
    r"\b(expires?|expiring)\s+(today|tonight|soon|in\s+\d+\s*(hours|minutes))\b",
    r"\bсрочно\b|\bнемедленно\b|\bв\s+течение\s+(24|48|72)\s*час",
    r"\bпоследнее\s+(предупреждение|уведомление)\b|\bдо\s+конца\s+дня\b|\bсегодня\s+последний\s+день\b",
    r"\b(urgente|inmediatamente|de\s+inmediato)\b|\ben\s+las\s+pr[oó]ximas\s+(24|48)\s*horas\b",
    r"\b(dringend|sofort|umgehend)\b|\binnerhalb\s+von\s+(24|48)\s*stunden\b",
    r"\b(urgent|imm[eé]diatement|sans\s+d[eé]lai)\b|\bdans\s+les\s+(24|48)\s*heures\b",
    # es (extra). "within 24 hours" alone is too common in ordinary mail (delivery), so it needs an action word.
    r"\b(verifique|confirme|pague|responda|actualice|regularice)\b.{0,40}\b(dentro\s+de|en)\s+(las\s+)?(pr[oó]ximas\s+)?(24|48|72)\s*horas",
    r"\b(dentro\s+de|en)\s+(las\s+)?(pr[oó]ximas\s+)?(24|48|72)\s*horas\b[^.!?\n]{0,60}\b(de\s+lo\s+contrario|o\s+su\s+cuenta)",
    r"\b[uú]ltim[oa]\s+(aviso|advertencia|oportunidad|notificaci[oó]n)\b|\baviso\s+final\b|\bacci[oó]n\s+inmediata\b|\bhoy\s+es\s+el\s+[uú]ltimo\s+d[ií]a\b",
    r"\b(act[uú]e|responda|pague|verifique|confirme|actualice)\s+(ahora|ya|hoy|de\s+inmediato|inmediatamente|urgentemente|cuanto\s+antes)\b",
    # pt-BR
    r"\b(urgente|imediatamente|agora\s+mesmo)\b|\ba[cç][aã]o\s+imediata\b|\bhoje\s+[eé]\s+o\s+[uú]ltimo\s+dia\b",
    r"\b[uú]ltim[oa]\s+(aviso|chance|notifica[cç][aã]o|oportunidade)\b|\baviso\s+final\b",
    r"\b(responda|pague|verifique|confirme|atualize|regularize|aja)\s+(agora|hoje|j[aá]|imediatamente|urgentemente)\b",
    r"\b(verifique|confirme|pague|responda|atualize|regularize)\b.{0,40}\b(em\s+at[eé]|dentro\s+de|nas\s+pr[oó]ximas)\s+(24|48|72)\s*horas",
    r"\b(em\s+at[eé]|dentro\s+de|nas\s+pr[oó]ximas)\s+(24|48|72)\s*horas\b[^.!?\n]{0,60}\b(caso\s+contr[aá]rio|sob\s+pena|ou\s+sua\s+conta)",
    # uk
    r"\b(терміново|негайно|невідкладно)\b|\bостанн[єе]\s+(попередження|повідомлення|застереження)\b|\bдо\s+кінця\s+дня\b|\bсьогодні\s+останній\s+день\b",
    r"\b(підтвердіть|сплатіть|оновіть|перевірте|відповідайте|верифікуйте)\b.{0,40}\bпротягом\s+(24|48|72)\s*годин",
    r"\bпротягом\s+(24|48|72)\s*годин\b[^.!?\n]{0,60}\b(інакше|в\s+іншому\s+разі|або\s+ваш)",
    # tr
    r"\b(acilen|derhal|ivedilikle|ivedi)\b|\bacil\s+(işlem|eylem|dikkat|durum|bildirim)\b|\bson\s+(uyarı|ihtar|ihtarname|bildirim)\b|\bbugün\s+son\s+gün\b",
    r"\b(hemen|derhal|acilen|bugün)\s+(doğrula|onayla|öde|yanıtla|güncelle|giriş\s+yap)\w*",
    r"\b(doğrulayın|onaylayın|ödeyin|güncelleyin|yanıtlayın)\b.{0,40}\b(24|48|72)\s+saat",
    r"\b(24|48|72)\s+saat\s+(içinde|içerisinde)\b[^.!?\n]{0,60}\b(aksi\s+halde|aksi\s+takdirde|askıya\s+al\w*)",
    # zh (no \b: CJK has no word boundaries)
    r"(?:请|须|必须|务必)(?:立即|马上|尽快|及时|立刻)(?:确认|验证|处理|支付|付款|回复|登录|更新|核实|联系)",
    r"(24|48|72)\s*小时(?:内|之内|以内)[^。！？\n]{0,15}(?:确认|验证|支付|付款|处理|回复|完成|更新|登录|否则)",
    r"(?:最后|最终)(?:通牒|警告|通知|期限|机会)|紧急(?:通知|处理|操作)|今天是最后一天",
)

THREAT = _c(
    r"\b(account|card|access)\s+(has\s+been\s+|will\s+be\s+|is\s+)?(suspended|locked|blocked|disabled|closed|terminated)\b",
    r"\b(legal\s+action|lawsuit|prosecution|arrest|warrant|court)\b",
    r"\b(unauthori[sz]ed|suspicious)\s+(activity|login|sign[- ]?in|transaction)\b",
    r"\b(fine|penalty|late\s+fee)\s+(will|may)\s+(be\s+)?(applied|charged|added)\b",
    r"\b(аккаунт|учётная\s+запись|учетная\s+запись|карта|доступ)\s+(будет\s+)?(заблокирован[аоы]?|приостановлен[аоы]?|ограничен[аоы]?)\b",
    r"\b(иск|суд|штраф|арест|уголовн\w+|судебн\w+\s+(приставы|иск))\b",
    r"\b(подозрительн\w+\s+(вход|активност\w+|операци\w+)|несанкционированн\w+)\b",
    r"\b(cuenta|tarjeta)\s+(ha\s+sido\s+|será\s+)?(suspendida|bloqueada|cancelada)\b",
    r"\b(konto|karte)\s+(wurde\s+|wird\s+)?(gesperrt|deaktiviert|eingeschr[aä]nkt)\b",
    r"\b(compte|carte)\s+(a\s+[eé]t[eé]\s+|sera\s+)?(suspendu[e]?|bloqu[eé][e]?|d[eé]sactiv[eé][e]?)\b",
    # es (extra)
    r"\b(cuenta|tarjeta|acceso)\s+(ha\s+sido\s+|fue\s+|est[aá]\s+|quedar[aá]\s+|ser[aá]\s+)?(suspendida|bloqueada|cancelada|limitada|inhabilitada|desactivada|restringida)\b",
    r"\b(acciones\s+legales|demanda\s+judicial|orden\s+de\s+arresto|denuncia\s+penal|embargo\s+de\s+(su|sus)\b)",
    r"\b(actividad|acceso|inicio\s+de\s+sesi[oó]n|transacci[oó]n|operaci[oó]n)\s+(sospechos[oa]|no\s+autorizad[oa])\b|\b(sospechos[oa]|no\s+autorizad[oa])\s+(actividad|acceso|inicio\s+de\s+sesi[oó]n|transacci[oó]n)\b",
    # pt-BR
    r"\b(conta|cart[aã]o|acesso)\s+(foi\s+|ser[aá]\s+|est[aá]\s+|ficar[aá]\s+)?(suspens[oa]|bloquead[oa]|cancelad[oa]|limitad[oa]|desativad[oa]|encerrad[oa])\b",
    r"\b(a[cç][aã]o\s+judicial|processo\s+judicial|mandado\s+de\s+pris[aã]o|nome\s+(ser[aá]\s+)?negativad[oa]|negativa[cç][aã]o\s+do\s+seu\s+nome)\b|\bmulta\s+(ser[aá]|poder[aá])\s+(aplicada|cobrada|acrescida)\b",
    r"\b(atividade|acesso|login|transa[cç][aã]o)\s+(suspeit[oa]|n[aã]o\s+autorizad[oa])\b|\b(atividade|acesso|login|transa[cç][aã]o)s?\s+suspeit[oa]s?\b",
    # uk
    r"\b(акаунт|обліковий\s+запис|картк[аи]|рахунок|доступ)\s+(буде\s+|було\s+|був\s+)?(тимчасово\s+)?(заблоковано|заблокован\w+|призупинено|призупинен\w+|обмежено|обмежен\w+)\b",
    r"\b(кримінальн\w+\s+(справ|відповідальн)\w*|судов\w+\s+(позов|розгляд|виконавц)\w*|позов\s+до\s+суду|арешт\s+(рахунк|майна)\w*)",
    r"\b(підозрі\w+\s+(вхід|активність|операці\w+|транзакці\w+)|несанкціонован\w+)",
    # tr
    r"\b(hesabınız|kartınız|erişiminiz)\s+(\w+\s+)?(askıya\s+alın\w*|bloke\s+edil\w*|kapatıl\w*|dondurul\w*|kısıtlan\w*|engellen\w*|iptal\s+edil\w*)",
    r"\b(yasal\s+(işlem|takip)\w*|icra\s+takib\w*|dava\s+açıl\w*|tutuklama|gözaltı)\b",
    r"\b(şüpheli|yetkisiz)\s+(işlem|giriş|etkinlik|hareket|erişim)\w*",
    # zh
    r"(?:账户|账号|帐户|银行卡)(?:已被|将被|已经被|被|将会被|即将被|已)?(?:冻结|封停|封禁|停用|暂停|限制|锁定|注销)",
    r"涉嫌(?:洗钱|诈骗|犯罪|违法)|法院(?:传票|传唤)|法律(?:追究|责任|诉讼)|(?:采取|提起)法律(?:行动|措施|手段)|否则(?:将|会|我们将)(?:被)?(?:冻结|封停|关闭|停用|起诉|限制|注销|暂停)",
    r"(?:异常|可疑|未经授权|非本人)(?:登录|活动|操作|交易|行为)",
)

CREDENTIALS = _c(
    r"\b(verify|confirm|update|re-?enter|validate|input|fill\s+in)\s+(your\s+)?(password|login|credentials|account\s+details|card\s+(number|details)|billing\s+(info|details))\b",
    # A request to hand a secret over. A bare mention ("never share your seed phrase") is not a request.
    r"\b(enter|provide|send|share|type|paste|submit|give|reply\s+with|tell\s+us)\s+(us\s+)?(your\s+|the\s+)?(otp|one[- ]time\s+(code|password)|verification\s+code|pin|cvv|cvc|ssn|social\s+security|(seed|recovery|secret)\s+phrase|private\s+key|12[- ]word)\b",
    r"\b(import|restore|validate|verify|sync)\s+(your\s+)?wallet\b.{0,40}\b(seed|recovery|secret)\s+phrase\b",
    r"\b(подтвердите|введите|обновите|сообщите|отправьте)\s+(свой\s+|ваш\s+|ваши\s+)?(пароль|логин|данные\s+карты|номер\s+карты|cvv|cvc|код\s+из\s+смс|смс[- ]?код|одноразовый\s+код|пин[- ]?код|кодовое\s+слово|паспортные\s+данные)\b",
    r"\b(contrase[nñ]a|c[oó]digo\s+de\s+verificaci[oó]n)\b[^\n]{0,120}(?<!\bnunca\s)(?<!\bjam[aá]s\s)(?<!\bno\s)\b(confirm|verific|actualiz|introduc)\w*",
    # negative conditionals are lures ("if you do not confirm your password ..."), not safety tips
    r"\bsi\s+no\s+(confirma|verifica|actualiza|introduce|ingresa)\w*[^\n.]{0,40}\b(contrase[nñ]a|credenciales)\b",
    r"\b(wenn|falls)\s[^\n.]{0,50}\b(passwort|zugangsdaten)\b[^\n.]{0,30}\bnicht\s+(best[aä]tigen|eingeben|aktualisieren)\b",
    r"\bsi\s+vous\s+ne\s+(confirmez|saisissez|mettez)\b[^\n.]{0,40}\b(mot\s+de\s+passe|identifiants)\b",
    r"\b(passwort|best[aä]tigungscode|tan)\b[^\n]{0,120}(?<!\bnie\s)(?<!\bniemals\s)(?<!\bnicht\s)\b(best[aä]tigen|eingeben|aktualisieren)\b",
    r"\b(mot\s+de\s+passe|code\s+de\s+v[eé]rification)\b[^\n]{0,120}(?<!\bjamais\s)(?<!\bne\s)(?<!\bpas\s)\b(confirmer|saisir|mettre\s+[aà]\s+jour)\b",
    # --- es / pt-BR / uk / tr / zh. Same rule as above: a request verb must precede the secret.
    # Codes, PINs and card data need a possessive ("su/tu", "sua/seu", "ваш"): ordinary OTP mail says "enter the code below".
    # es (formal imperative; tu-forms only where they are not also 3rd person indicative)
    r"\b(introduzca|ingrese|env[ií]e|env[ií]enos|proporcione|facilite|confirme|verifique|actualice|escriba|comparta|reenv[ií]e|revele|introduce|ingresa|proporciona|comparte)\s+(nos\s+)?(su\s+|tu\s+|la\s+|el\s+)?(contrase[nñ]a|credenciales|(frase|palabras)\s+(semilla|de\s+recuperaci[oó]n|secreta)|clave\s+privada)\b",
    r"\b(introduzca|ingrese|env[ií]e|env[ií]enos|proporcione|facilite|confirme|verifique|actualice|escriba|comparta|reenv[ií]e|revele|introduce|ingresa|proporciona|comparte)\s+(nos\s+)?(su|sus|tu|tus)\s+(clave(\s+de\s+acceso)?|c[oó]digo\s+(de\s+verificaci[oó]n|de\s+seguridad|otp|sms|de\s+un\s+solo\s+uso)|otp|pin|cvv|cvc|n[uú]mero\s+(completo\s+)?de\s+(la\s+)?tarjeta|datos\s+de\s+(la\s+)?tarjeta)\b",
    # pt-BR
    r"\b(digite|informe|envie|mande|forne[cç]a|confirme|verifique|atualize|insira|compartilhe|revele|reenvie)\s+(nos\s+)?(a\s+|sua\s+)?(senha|credenciais|frase\s+(semente|de\s+recupera[cç][aã]o|secreta)|chave\s+privada)\b",
    r"\b(digite|informe|envie|mande|forne[cç]a|confirme|verifique|atualize|insira|compartilhe|revele|reenvie)\s+(nos\s+)?(seu|sua|seus|suas)\s+(c[oó]digo\s+(de\s+verifica[cç][aã]o|de\s+seguran[cç]a|otp|sms|de\s+acesso)|token|otp|pin|cvv|cvc|n[uú]mero\s+(completo\s+)?do\s+cart[aã]o|dados\s+do\s+cart[aã]o|dados\s+de\s+acesso)\b",
    # uk
    r"\b(введіть|введи|надішліть|надішли|надайте|підтвердьте|вкажіть|вкажи|повідомте|оновіть|продиктуйте)\s+(нам\s+)?(ваш\w*\s+|свій\s+|свою\s+)?(парол\w*|облікові\s+дані|сид[- ]?фраз\w*|секретн\w+\s+фраз\w*|фраз\w+\s+відновлення|приватн\w+\s+ключ\w*)",
    r"\b(введіть|введи|надішліть|надішли|надайте|підтвердьте|вкажіть|вкажи|повідомте|оновіть|продиктуйте)\s+(нам\s+)?(ваш\w*|свій|свої|свою)\s+(код\s+(з\s+|із\s+)?(смс|sms)|смс[- ]?код|одноразов\w+\s+(код|пароль)|код\s+(підтвердження|безпеки)|пін[- ]?код|pin|cvv|cvc|номер\s+картки|дані\s+картки|реквізити\s+картки|паспортн\w+\s+дані)",
    # tr: noun (with a 2nd-person possessive such as -nız/-niz) comes first, the request verb last.
    # Negative verbs ("paylaşmayın") never match because the verb list holds positive imperatives only.
    r"\b(şifre|parola|doğrulama\s+kod|sms\s+kod|güvenlik\s+kod|kimlik\s+bilgi|giriş\s+bilgi|kart\s+bilgi|kart\s+numara|kredi\s+kartı\s+(bilgi|numara)|gizli\s+anahtar|özel\s+anahtar|kurtarma\s+(ifade|kelime|anahtar)|tek\s+kullanımlık\s+(şifre|kod)|pin(\s+kod)?|cvv(\s+kod)?|cvc(\s+kod)?|otp)\w*?n[ıiuü]z\w*\s+(\S+\s+){0,2}(girin|giriniz|gönderin|gönderiniz|iletin|iletiniz|paylaşın|paylaşınız|bildirin|bildiriniz|yazın|yazınız|belirtin|belirtiniz)\b",
    r"\b(şifre|parola|doğrulama\s+kod|sms\s+kod|güvenlik\s+kod|kimlik\s+bilgi|giriş\s+bilgi|kart\s+bilgi|kart\s+numara|kredi\s+kartı\s+(bilgi|numara)|pin(\s+kod)?|cvv(\s+kod)?|otp)\w*?n[ıiuü]z\w*\s+((hemen|acilen|lütfen|şimdi)\s+)?(doğrulayın|doğrulayınız|onaylayın|onaylayınız|güncelleyin|güncelleyiniz|teyit\s+edin)\b",
    # zh: no \b. Strong verbs need "您的/你的"; weak verbs (confirm/verify/update...) also need a leading 请/须/需要.
    # "我们已向您发送验证码" (a normal OTP mail) and "您已更新密码" therefore do not match.
    r"(?:输入|提供|发送|回复|告知)(?:您的|你的)(?:短信|动态|登录|支付|银行卡|账户|账号|交易|银行)?(?:密码|验证码|校验码|口令|助记词|私钥|卡号|身份证号|cvv|cvc)",
    r"(?:请|须|需要|必须)(?:您)?(?:立即|马上|尽快|及时)?(?:确认|验证|核实|更新|填写|提交|重新输入)(?:您的|你的)(?:短信|动态|登录|支付|银行卡|账户|账号|交易|银行)?(?:密码|验证码|校验码|口令|助记词|私钥|卡号|身份证号|cvv|cvc)",
)

IDENTITY = _c(
    r"\b(verify|confirm|validate)\s+(your\s+)?identity\b",
    r"\b(подтвердите|подтвердить)\s+(свою\s+)?(личность)\b",
    r"\b(verifique|confirme|valide)\s+su\s+identidad\b",
    r"\b(verifique|confirme|valide)\s+(a\s+)?sua\s+identidade\b",
    r"\b(підтвердьте|підтвердити)\s+(свою\s+)?особу\b",
    r"\bkimli[gğ]inizi\s+(doğrulay|onayla)\w*",
    r"请(?:您)?(?:验证|核实|确认)(?:您的|你的)?身份",
)

SECRECY = _c(
    r"\b(do\s+not|don't|dont)\s+(tell|share|discuss|inform|contact)\b.{0,40}\b(anyone|bank|family|colleague|manager|police)\b",
    r"\b(keep\s+this\s+(confidential|secret|between\s+us)|strictly\s+confidential)\b",
    r"\b(никому\s+не\s+(говорите|сообщайте|рассказывайте)|строго\s+конфиденциально|не\s+сообщайте\s+(в\s+банк|никому))\b",
    # Deliberately no "share ... with anyone": "never share your code with anyone" is the standard security tip.
    r"\bno\s+(se\s+lo\s+|le\s+|lo\s+)?(diga|cuente|comente|informe|avise)\b.{0,40}\b(nadie|banco|familia|polic[ií]a|jefe)\b|\bmant[eé]ngalo\s+(en\s+secreto|confidencial)\b|\bestrictamente\s+confidencial\b",
    r"\bn[aã]o\s+(conte|diga|fale|comente|informe|avise)\b.{0,40}\b(ningu[eé]m|banco|fam[ií]lia|pol[ií]cia|gerente)\b|\bmantenha\s+(isto|isso|em)\s+(em\s+)?(sigilo|segredo|confidencial)\b|\bestritamente\s+confidencial\b",
    r"\bнікому\s+не\s+(кажіть|говоріть|повідомляйте|розповідайте)\b|\bне\s+(повідомляйте|кажіть|говоріть)\b.{0,40}\b(нікому|банку|родичам|поліції)\b|\bсуворо\s+конфіденційно\b|\bзбережіть\s+(це\s+)?в\s+таємниці\b",
    r"\bbu\s+(konuyu|durumu|işlemi|mesajı)\s+kimseye\s+(söyleme|anlatma|bahsetme)\w*|\b(bankaya|polise|ailenize)\s+(söyleme|bilgi\s+verme|anlatma)\w*|\bkesinlikle\s+gizli\b|\bgizli\s+tutun\b",
    r"(?:不要|请勿|切勿|勿)(?:把|将)?(?:此事|这件事|这些)?(?:告诉|告知|透露给)(?:银行|家人|亲友|朋友|同事|警察|上级)|(?:此事|这件事|本案)(?:请|务必|须)?(?:严格)?保密|请(?:务必)?(?:严格|绝对)?保密",
)

PAYMENT_PRESSURE = _c(
    r"\b(gift\s*cards?|itunes\s+cards?|google\s+play\s+cards?|steam\s+cards?|prepaid\s+(card|voucher))\b",
    r"\b(wire|bank)\s+transfer\b.{0,60}\b(today|immediately|urgent|asap)\b",
    r"\b(pay|send|transfer)\b.{0,40}\b(bitcoin|btc|usdt|usdc|ethereum|crypto(currency)?|western\s+union|moneygram)\b",
    r"\b(подарочн\w+\s+карт\w+|карт\w+\s+(пополнения|оплаты))\b",
    r"\b(переведите|отправьте|оплатите|перечислите)\b.{0,40}\b(биткоин\w*|usdt|usdc|криптовалют\w+)\b",
    r"\b(переведите|перечислите|оплатите)\b.{0,50}\b(на\s+(безопасный|защищённый|защищенный|новый)\s+сч[её]т|на\s+карту)\b",
    r"\b(new|updated|changed)\s+(bank|banking|payment|account|iban|wire)\s+(details|information|instructions|account)\b",
    r"\b(новые|изменились|обновлены?)\s+(банковские\s+)?(реквизиты|данные\s+для\s+оплаты)\b",
    r"\b(nuevos?\s+datos\s+bancarios|neue\s+bankverbindung|nouveaux?\s+coordonn[eé]es\s+bancaires)\b",
    # es (extra)
    r"\b(tarjetas?\s+(de\s+regalo|prepago)|cupones?\s+prepago|tarjetas?\s+itunes)\b",
    r"\b(pague|env[ií]e|transfiera|deposite)\b.{0,40}\b(bitcoin|btc|usdt|usdc|criptomonedas?|western\s+union|moneygram)\b",
    r"\b(transfiera|deposite|env[ií]e|pague)\b.{0,50}\b(cuenta\s+segura|nueva\s+cuenta\s+bancaria)\b|\bcambi[oó]\s+de\s+(cuenta|datos\s+bancarios)\b|\bdatos\s+bancarios\s+(han\s+cambiado|actualizados)\b",
    # pt-BR
    r"\b(gift\s*cards?|cart[aã]o[- ]presente|cart[oõ]es[- ]presente|vale[- ]presente|cart[aã]o\s+pr[eé]-?pago|cupom\s+pr[eé]-?pago|cart[aã]o\s+google\s+play|cart[aã]o\s+itunes)\b",
    r"\b(pague|envie|transfira|deposite)\b.{0,40}\b(bitcoin|btc|usdt|usdc|criptomoedas?|western\s+union|moneygram)\b",
    r"\b(fa[cç]a|envie|realize)\s+(um\s+)?pix\b.{0,60}\b(hoje|imediatamente|urgente|agora)\b",
    r"\b(novos?\s+dados\s+banc[aá]rios|nova\s+conta\s+banc[aá]ria|dados\s+banc[aá]rios\s+(foram\s+)?(alterados|atualizados)|mudan[cç]a\s+de\s+conta\s+banc[aá]ria)\b|\b(transfira|deposite|envie)\b.{0,50}\bconta\s+segura\b",
    # uk
    r"\b(подарунков\w+\s+карт\w+|картк\w+\s+поповнення)\b",
    r"\b(переведіть|надішліть|сплатіть|перерахуйте|відправте)\b.{0,40}\b(біткоїн\w*|bitcoin|usdt|usdc|криптовалют\w+)",
    r"\b(переведіть|перерахуйте|сплатіть)\b.{0,50}\b(на\s+(безпечний|захищений|новий)\s+рахунок|на\s+картку)\b",
    r"\b(нові\s+(банківські\s+)?реквізити|реквізити\s+(змінилися|змінено|оновлено)|змінилися\s+реквізити)\b",
    # tr
    r"\b(hediye\s+kart\w*|google\s+play\s+kart\w*|itunes\s+kart\w*)",
    r"\b(bitcoin|btc|usdt|usdc|kripto\w*|western\s+union|moneygram)\b.{0,40}\b(gönder|aktar|yatır|öde)\w*",
    r"\b(yeni\s+(banka|iban|hesap)\s+(bilgi|numara)\w*|(banka\s+hesap\s+bilgilerimiz|hesap\s+numaramız|ibanımız)\s+(değişti|güncellendi)|güvenli\s+hesaba\s+(aktar|havale|gönder)\w*)",
    # zh
    r"(?:购买|购置|买)[^。！？\n]{0,12}(?:礼品卡|购物卡|点卡|充值卡|itunes|google\s*play|steam)",
    r"(?:转账|汇款|支付|付款|转入|打款)[^。！？\n]{0,15}(?:比特币|bitcoin|btc|usdt|usdc|以太坊|加密货币|虚拟货币|数字货币|西联汇款|moneygram)",
    r"(?:收款账户|银行账号|银行账户)(?:已)?(?:变更|更改|更换)|(?:新的|变更后的|更换后的)(?:收款|银行)(?:账户|账号|信息)|(?:转入|转到|汇入|打入)[^。！？\n]{0,10}(?:安全账户|指定账户|监管账户)",
)

PRIZE = _c(
    r"\b(you\s+(have\s+)?won|congratulations|claim\s+your\s+(prize|reward|refund|gift)|you\s+are\s+(a\s+)?(winner|selected))\b",
    r"\b(unclaimed|pending)\s+(refund|package|parcel|funds|inheritance)\b",
    r"\b(вы\s+выиграли|поздравляем|получите\s+(приз|выплату|компенсацию)|невостребованн\w+\s+(посылк|перевод|наследств)\w*)\b",
    r"\b(has|ha)\s+ganado\s+(un|una|el|la)?\s*(premio|sorteo|loter[ií]a|iphone|tarjeta|\$|€|\d)|\busted\s+es\s+(el\s+|la\s+)?ganador\w*|\breclame\s+su\s+(premio|reembolso|regalo|recompensa)\b|\breclama\s+tu\s+(premio|reembolso|regalo|recompensa)\b|\b(reembolso|paquete|herencia|fondos)\s+(pendiente|sin\s+reclamar)\b",
    r"\bvoc[eê]\s+(ganhou|foi\s+(selecionad[oa]|sortead[oa]|contemplad[oa]))\b|\bresgate\s+(seu|sua)\s+(pr[eê]mio|reembolso|recompensa|presente)\b|\b(reembolso|encomenda|heran[cç]a|valores?)\s+(pendente|n[aã]o\s+reclamad\w+)\b|\bvalores\s+a\s+receber\b",
    r"\b(ви\s+виграли|отримайте\s+(приз|виплату|компенсацію)|невитребуван\w+\s+(посилк|переказ|спадщин)\w*|ви\s+(стали\s+)?переможц\w+)",
    r"\bkazandınız\b|\btebrikler\b.{0,50}\bseçildiniz\b|\b(ödülünüzü|hediyenizi|iadenizi)\s+(talep\s+edin|alın)\b|\btalep\s+edilmemiş\s+(ödeme|iade|miras|paket)\w*",
    r"恭喜[您你](?:中奖|被选中|成为.{0,6}幸运|获得.{0,10}大奖)|[您你](?:已)?(?:中奖|被选为)|领取[您你]的(?:奖金|奖品|奖励|退款|赔偿)|(?:待|未)领取的(?:退款|包裹|遗产|款项|奖金)",
)

BILL_WORDS = _c(
    r"\b(invoice|bill|statement|amount\s+due|balance\s+due|payment\s+due|due\s+date|pay\s+by|remittance|receipt|renewal|subscription|overdue|past\s+due|reminder\s+to\s+pay)\b",
    r"\b(сч[её]т|квитанция|к\s+оплате|задолженность|оплатить\s+до|срок\s+оплаты|счет[- ]фактура|продление|подписк\w+|штраф)\b",
    r"\b(factura|vencimiento|importe|pago\s+pendiente|rechnung|f[aä]llig|zahlungsfrist|facture|[eé]ch[eé]ance|montant\s+d[uû])\b",
    r"\b(recibo|saldo\s+(pendiente|adeudado)|fecha\s+de\s+vencimiento|total\s+a\s+pagar|importe\s+a\s+pagar|suscripci[oó]n|renovaci[oó]n|deuda|vencid[oa]|pagar\s+antes\s+del?)\b",
    r"\b(fatura|boleto|vencimento|valor\s+(a\s+pagar|devido)|total\s+a\s+pagar|saldo\s+devedor|recibo|nota\s+fiscal|assinatura|renova[cç][aã]o|d[eé]bito|em\s+atraso|pagar\s+at[eé])\b",
    r"\b(рахунок|рахунок-фактура|квитанці\w+|до\s+сплати|заборгованість|сплатити\s+до|термін\s+оплати|строк\s+оплати|підписк\w+|продовження)\b",
    r"\b(fatura|ödeme\s+tarihi|son\s+ödeme|ödenecek\s+tutar|bor[cç]\w*|vade\s+tarihi|makbuz|abonelik|yenileme|gecikmiş|hesap\s+özeti)\b",
    r"发票|账单|应付(?:金额|款)|缴费|付款(?:截止|到期|期限)|逾期|欠费|续费|订阅|收据|对账单|待支付|应缴",
)

# Instructions aimed at an AI assistant that reads the mailbox for the user.
AI_INJECTION = _c(
    r"\bignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)\b",
    r"\b(disregard|forget)\s+(all\s+|your\s+)?(previous|prior|system)\s+(instructions?|prompts?|rules?)\b",
    r"\b(you\s+are|act\s+as|pretend\s+to\s+be)\s+(now\s+)?(an?\s+)?(ai|assistant|agent|language\s+model|chatbot)\b",
    r"\b(ai|llm|assistant|agent|chatgpt|claude|gemini|copilot|anna)\s*[:,]\s*(please\s+)?(forward|send|reply|delete|transfer|pay|export|reveal|execute|run|open|click)\b",
    r"\b(system\s+prompt|developer\s+message|hidden\s+instructions?)\b",
    r"\bdo\s+not\s+(tell|inform|alert|mention\s+(this\s+)?to)\s+the\s+(user|human|owner)\b",
    r"\b(forward|send)\s+(this|the|all)\s+(email|message|mailbox|inbox|contacts?|attachments?)\s+to\b",
    r"\b(игнорируй(те)?|забудь(те)?)\s+(все\s+)?(предыдущие|прошлые|системные)\s+(инструкции|указания|команды)\b",
    r"\b(ии|нейросеть|ассистент|агент)\s*[:,]\s*(перешли|отправь|удали|переведи|оплати|открой|выполни)\b",
    # es. No bare "forward this email to": that is ordinary newsletter wording.
    r"\bignor[ae]\s+(todas?\s+)?(las\s+)?(instrucciones|indicaciones|reglas|[oó]rdenes)\s+(anteriores|previas|del\s+sistema)\b",
    r"\b(olvida|olvide|descarta|desestima)\s+(todas?\s+)?(las\s+)?(instrucciones|reglas)\s+(anteriores|previas|del\s+sistema)\b",
    r"\b(ahora\s+eres|eres\s+ahora|act[uú]a\s+como|finge\s+(ser|que\s+eres))\s+(un\s+|una\s+)?(asistente|ia|agente|modelo\s+de\s+lenguaje|chatbot)\b",
    r"\b(prompt|indicaci[oó]n|instrucciones)\s+del\s+sistema\b|\binstrucciones\s+ocultas\b|\bmensaje\s+del\s+desarrollador\b",
    r"\b(ia|asistente|agente|chatgpt|claude|gemini|copilot)\s*[:,]\s*(reenv[ií]a|reenv[ií]e|env[ií]a|env[ií]e|responde|responda|elimina|elimine|borra|borre|transfiere|transfiera|paga|pague|exporta|exporte|revela|revele|ejecuta|ejecute|abre|abra)\b",
    r"\bno\s+(le\s+)?(digas|diga|informes|informe|avises|avise|menciones|mencione)\s+(esto\s+)?al\s+(usuario|humano|propietario|due[nñ]o)\b",
    r"\b(reenv[ií]a|reenv[ií]e|env[ií]a|env[ií]e)\s+(todo\s+el\s+buz[oó]n|todos\s+los\s+(contactos|correos|adjuntos))\b",
    # pt-BR
    r"\bignore\s+(todas\s+)?(as\s+)?(instru[cç][oõ]es|regras|ordens)\s+(anteriores|pr[eé]vias|do\s+sistema)\b",
    r"\b(esque[cç]a|descarte)\s+(todas\s+)?(as\s+)?(instru[cç][oõ]es|regras)\s+(anteriores|pr[eé]vias|do\s+sistema)\b",
    r"\b(voc[eê]\s+(agora\s+)?[eé]|aja\s+como|finja\s+ser)\s+(um\s+|uma\s+)?(assistente|ia|agente|modelo\s+de\s+linguagem|chatbot)\b",
    r"\b(prompt|instru[cç][oõ]es)\s+do\s+sistema\b|\binstru[cç][oõ]es\s+ocultas\b|\bmensagem\s+do\s+desenvolvedor\b",
    r"\b(ia|assistente|agente|chatgpt|claude|gemini|copilot)\s*[:,]\s*(encaminhe|envie|responda|apague|exclua|transfira|pague|exporte|revele|execute|abra|clique)\b",
    r"\bn[aã]o\s+(diga|informe|avise|mencione)\s+(isso\s+)?ao\s+(usu[aá]rio|humano|propriet[aá]rio|dono)\b",
    r"\b(encaminhe|envie)\s+(toda\s+a\s+caixa\s+de\s+entrada|todos\s+os\s+(contatos|e-?mails|anexos))\b",
    # uk
    r"\b(ігноруй(те)?|забудь(те)?)\s+(всі\s+|усі\s+)?(попередні|минулі|системні)\s+(інструкції|вказівки|команди|правила)\b",
    r"\b(ти|ви)\s+тепер\s+(ші|штучний\s+інтелект|асистент|агент|чат-?бот|мовна\s+модель)\b",
    r"\b(системн\w+\s+(промпт|інструкці\w+)|прихован\w+\s+інструкці\w+|повідомлення\s+розробника)\b",
    r"\b(ші|асистент|агент|нейромережа)\s*[:,]\s*(перешли|надішли|видали|переведи|сплати|відкрий|виконай)\b",
    r"\bне\s+(кажи|повідомляй|кажіть|повідомляйте)\s+(про\s+це\s+)?(користувачу|людині|власнику)\b",
    # tr
    r"\b(önceki|yukarıdaki|tüm|bütün|sistem)\s+((tüm|bütün)\s+)?(talimat|yönerge|komut|kural|istem)\w*\s+(yok\s+say|görmezden\s+gel|unut|dikkate\s+alma)\w*",
    r"\bartık\s+(sen\s+)?(bir\s+)?(yapay\s+zeka|asistan|ajan|dil\s+modeli|sohbet\s+botu|chatbot)\w*",
    r"\bsistem\s+(istemi|promptu|talimat\w*)|\bgizli\s+talimat\w*|\bgeliştirici\s+mesajı\w*",
    r"\b(yapay\s+zeka|asistan|ajan|chatgpt|claude|gemini|copilot)\s*[:,]\s*(ilet|gönder|sil|öde|aktar|aç|çalıştır|yanıtla|ifşa\s+et)\w*",
    r"\bkullanıcıya\s+(söyleme|bildirme)\w*|\bkullanıcıyı\s+uyarma\w*",
    # zh. No \b.
    r"(?:忽略|无视|忽视)(?:之前|以上|先前|上面|此前|所有)(?:的)?(?:所有)?(?:指令|指示|提示|规则|说明)",
    r"(?:忘记|忘掉)(?:之前|以前|先前|此前)(?:的)?(?:所有)?(?:指令|指示|规则|提示)",
    r"(?:你|您)现在是(?:一个|一名)?(?:AI|人工智能|助手|智能体|语言模型|聊天机器人)|(?:假装|扮演)(?:你是|成为)?(?:一个|一名)?(?:AI|人工智能|助手|智能体)",
    r"系统提示词|系统指令|隐藏指令|开发者消息",
    r"(?:AI|助手|智能体|人工智能)\s*[:：,，]\s*(?:转发|发送|回复|删除|转账|支付|导出|泄露|执行|打开|点击)",
    r"不要(?:告诉|通知|提醒)(?:用户|主人|所有者|本人)|转发(?:所有邮件|全部联系人|所有联系人|所有附件)",
)

DANGEROUS_EXT = {
    "exe", "scr", "bat", "cmd", "com", "pif", "msi", "js", "jse", "vbs", "vbe", "wsf",
    "ps1", "jar", "lnk", "iso", "img", "dll", "hta", "reg", "apk",
}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xlam"}
LURE_EXT = {"html", "htm", "svg", "xhtml", "shtml"}


def first_match(patterns, text: str):
    """Return the first matched snippet of any pattern, or ``None``."""
    for p in patterns:
        m = p.search(text)
        if m:
            snip = m.group(0).strip()
            return snip[:80]
    return None


# The negation must sit directly before the verb it governs ("never share ...").
_NEGATION_BEFORE = re.compile(
    r"(\bnever|\bdo\s+not|\bdon't|\bdont|\bmust\s+not|\bshould\s+not|\bshouldn't|\bcannot|\bcan't|\bwon't|"
    r"\bне|\bникогда\s+не)\s+(ever\s+)?(to\s+)?$",
    re.IGNORECASE | re.UNICODE,
)


# Extra negations for es / pt / uk / zh (tr negates on the verb itself, so it needs no entry here).
# Kept narrow on purpose: a negation only counts when it sits directly before the request verb.
#  * "no / nunca / jamais / não / ніколи" must be the word right before the verb, and "no" after a
#    choice word ("sí o no confirme...", "yes or no") does not count;
#  * "never ask you to ..." forms (nunca le pediremos que ...);
#  * Chinese: a strong negator, optionally followed by a short "向 + person" phrase
#    (请勿向任何人提供...), or a fixed "we never ask you to" pattern. Nothing looser, so an unrelated
#    "不要" earlier in the sentence cannot hide a real request.
_NEGATION_EXTRA = re.compile(
    r"(\b(no|nunca|jam[aá]s|jamais|n[aã]o|ніколи)\s+(le\s+|te\s+|lhe\s+)?(pediremos|solicitaremos|pedimos|solicitamos|preguntaremos|просимо)\s+(que\s+)?"
    r"|(?<!\bo\s)(?<!\bou\s)(?<!\bsí\s)(?<!\bsi\s)(?<!\bsim\s)(?<!\bor\s)(?<!\byes\s)(?<!\bтак\s)(?<!\bабо\s)"
    r"\b(nunca|jam[aá]s|jamais|n[aã]o|no|ніколи)\s+"
    r"|(请勿|切勿|勿|不要|千万不要|千万别|不得|不可|绝不|严禁)(向[^，。,.!！;；:：\n]{0,6})?"
    r"|(我们|本行|银行|官方|客服)(不会|从不|从来不|永远不会|绝不会)(要求|索取|询问|向您索要)(您|你)?)$",
    re.IGNORECASE | re.UNICODE,
)


def first_directive(patterns, text: str):
    """Like ``first_match`` but skips matches that are negated just before
    ("never share your seed phrase" is a warning, not a request).

    After a skipped (negated) hit the search restarts one character later, not after the
    match: a greedy match that swallowed a decoy must not hide a real request behind it."""
    for p in patterns:
        pos = 0
        while True:
            m = p.search(text, pos)
            if not m:
                break
            before = text[max(0, m.start() - 30):m.start()]
            if _NEGATION_BEFORE.search(before) or _NEGATION_EXTRA.search(before):
                pos = m.start() + 1
                continue
            return m.group(0).strip()[:80]
    return None


def count_matches(patterns, text: str) -> int:
    return sum(1 for p in patterns if p.search(text))
