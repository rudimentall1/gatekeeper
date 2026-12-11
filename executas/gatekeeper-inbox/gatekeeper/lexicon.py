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
)

CREDENTIALS = _c(
    r"\b(verify|confirm|update|re-?enter|validate|input|fill\s+in)\s+(your\s+)?(password|login|credentials|account\s+details|card\s+(number|details)|billing\s+(info|details))\b",
    # A request to hand a secret over. A bare mention ("never share your seed phrase") is not a request.
    r"\b(enter|provide|send|share|type|paste|submit|give|reply\s+with|tell\s+us)\s+(us\s+)?(your\s+|the\s+)?(otp|one[- ]time\s+(code|password)|verification\s+code|pin|cvv|cvc|ssn|social\s+security|(seed|recovery|secret)\s+phrase|private\s+key|12[- ]word)\b",
    r"\b(import|restore|validate|verify|sync)\s+(your\s+)?wallet\b.{0,40}\b(seed|recovery|secret)\s+phrase\b",
    r"\b(подтвердите|введите|обновите|сообщите|отправьте)\s+(свой\s+|ваш\s+|ваши\s+)?(пароль|логин|данные\s+карты|номер\s+карты|cvv|cvc|код\s+из\s+смс|смс[- ]?код|одноразовый\s+код|пин[- ]?код|кодовое\s+слово|паспортные\s+данные)\b",
    r"\b(contrase[nñ]a|c[oó]digo\s+de\s+verificaci[oó]n)\b.*\b(confirm|verific|actualiz|introduc)\w*",
    r"\b(passwort|best[aä]tigungscode|tan)\b.*\b(best[aä]tigen|eingeben|aktualisieren)\b",
    r"\b(mot\s+de\s+passe|code\s+de\s+v[eé]rification)\b.*\b(confirmer|saisir|mettre\s+[aà]\s+jour)\b",
)

IDENTITY = _c(
    r"\b(verify|confirm|validate)\s+(your\s+)?identity\b",
    r"\b(подтвердите|подтвердить)\s+(свою\s+)?(личность)\b",
)

SECRECY = _c(
    r"\b(do\s+not|don't|dont)\s+(tell|share|discuss|inform|contact)\b.{0,40}\b(anyone|bank|family|colleague|manager|police)\b",
    r"\b(keep\s+this\s+(confidential|secret|between\s+us)|strictly\s+confidential)\b",
    r"\b(никому\s+не\s+(говорите|сообщайте|рассказывайте)|строго\s+конфиденциально|не\s+сообщайте\s+(в\s+банк|никому))\b",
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
)

PRIZE = _c(
    r"\b(you\s+(have\s+)?won|congratulations|claim\s+your\s+(prize|reward|refund|gift)|you\s+are\s+(a\s+)?(winner|selected))\b",
    r"\b(unclaimed|pending)\s+(refund|package|parcel|funds|inheritance)\b",
    r"\b(вы\s+выиграли|поздравляем|получите\s+(приз|выплату|компенсацию)|невостребованн\w+\s+(посылк|перевод|наследств)\w*)\b",
)

BILL_WORDS = _c(
    r"\b(invoice|bill|statement|amount\s+due|balance\s+due|payment\s+due|due\s+date|pay\s+by|remittance|receipt|renewal|subscription|overdue|past\s+due|reminder\s+to\s+pay)\b",
    r"\b(сч[её]т|квитанция|к\s+оплате|задолженность|оплатить\s+до|срок\s+оплаты|счет[- ]фактура|продление|подписк\w+|штраф)\b",
    r"\b(factura|vencimiento|importe|pago\s+pendiente|rechnung|f[aä]llig|zahlungsfrist|facture|[eé]ch[eé]ance|montant\s+d[uû])\b",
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


def first_directive(patterns, text: str):
    """Like ``first_match`` but skips matches that are negated just before
    ("never share your seed phrase" is a warning, not a request)."""
    for p in patterns:
        for m in p.finditer(text):
            if _NEGATION_BEFORE.search(text[max(0, m.start() - 30):m.start()]):
                continue
            return m.group(0).strip()[:80]
    return None


def count_matches(patterns, text: str) -> int:
    return sum(1 for p in patterns if p.search(text))
