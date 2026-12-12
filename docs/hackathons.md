# Gatekeeper: хакатоны и гранты (исследование от 2026-12-12)

Критерии отбора: дедлайн после 2026-12-20, тематика (security / anti-fraud / безопасность ИИ-агентов / MCP / fintech / open source). Никуда не регистрировался и никому не писал.

## Главный вывод

Хакатона, заточенного именно под «защиту почты от фишинга и prompt injection», в открытом доступе сейчас нет. Хорошо совпадающие по теме события либо уже закончились (iSAFE 2026, Agents Assemble, Google All Things Agentic, OpenAI/Kaggle Agent Security), либо требуют чужой платформы. Реалистичный план: 1 основная цель + 1 грант (NLnet) + 1-2 запасных.

Ограничения проверки:
- HackQuest MCP (`search_opportunities`) вернул пустой список на оба запроса (security; AI agent MCP).
- Страницы правил Devpost отдают 403 (Cloudflare, WebFetch и Playwright). Цитаты по Devpost взяты из выдержек поиска с указанием на официальную /rules; там, где текста нет, написано «правила не найдены».

## Таблица (ранжирование: fit x приз x реализуемость)

| # | Событие | Дедлайн | Приз | Формат | Fit | Правила про готовый код | Оценка |
|---|---|---|---|---|---|---|---|
| 1 | [NLnet open call (грант)](https://nlnet.nl/propose/) | 2027-01-03 12:00 CET | EUR 5 000 - 50 000 (первый грант) | онлайн, заявка | Высокий: open-source, trust/приватность, нужна «strong European dimension» | Правила про существующие проекты не найдены. Форма сама спрашивает про «other funding» и «existing and historical» аналоги, то есть работа до заявки допустима. Цитата: «Proposals and projects should be made by humans, not AI»; форма спрашивает, есть ли в коде AI-генерация | Лучший по ценности, но 3 недели и риск по AI-коду / не-европейскому профилю |
| 2 | [Open Agentic Web Challenge (Cognizant/Mozilla), Devpost](https://cognizant-agenticweb.devpost.com/) | 2027-01-11 16:00 UTC | $10 000 ($5k / $3k / $2k) + кредиты Mozilla Otari | онлайн | Средний: надо упаковать как «open agentic website» по спецификации cognizant-ai-labs/agentic-web (браузерные агенты). Расширение/веб-демо Gatekeeper как «агентификация» сайта/почтовой страницы | Подтверждено: «Projects must be either newly created or, if existed before the Submission Period, significantly updated after the period started» (Submission Period с 2026-11-11). Нужен open source. Нельзя из Бразилии, Квебека, РФ/Крыма, Кубы, Ирана, КНДР | Хорошо по правилам, но тема уводит от почты |
| 3 | [ContextCon (Yugabyte), HackerEarth](https://www.hackerearth.com/challenges/hackathon/contextcon-remember-everything/) | 2027-01-17 23:59 PT (=01-18 07:59 UTC) | $10 000 (4000 / 2500 / 1500 + 2 по $1000) | полностью онлайн, до 4 человек | Хороший: тема «fraud detection» (ATO + объяснимые решения), всё через MCP-endpoint. Ledger доверенных отправителей ложится на «память» | Правила не найдены: «The page says nothing» про готовые проекты; на странице сказано «no formal competition rules». Обязательно: «Every project must use Meko as its context layer». Готовый core + интеграция, вероятно, ок, но нужно написать support@hackerearth.com | Лучший по теме среди хакатонов, но привязка к Meko и синтетические данные (ядро Gatekeeper придётся адаптировать) |
| 4 | [Beyond Limits 2027 (Unstop)](https://unstop.com/hackathons/beyond-limits-2027-beunwrapd-1844080) | Сдача 2027-03-20 (квалиф. 1-13 фев; финал 24 апр) | INR 450 000+ (200k / 150k / 100k) + стажировки | онлайн до финала; формат финала не объявлен | Высокий: трек «Security & Privacy» (AI-угрозы, phishing, scam, fraud) | Правила не найдены («The page doesn't specify any rules on pre-existing projects»); сказано, что команды сохраняют 100% прав на код. Страница Unstop отдаёт 403, нужно читать вручную. Даты на листинге противоречат (3 дек vs 1 фев) | Самый долгий горизонт, хорошая тема; надо проверить правила |
| 5 | [Terminal 3 Build+Scale Agent Micro Grant (DoraHacks)](https://dorahacks.io/hackathon/t3-build-scale-grant) | 2026-12-24 (22:59 WIB / 23:59 UTC+8, проверить) | $1 800 на топ-2 + покрытие кредитов T3 | онлайн | Низкий-средний: «trusted agents» на TEE-платформе T3 | Подтверждено (FAQ по выдержке поиска): «Can it be an existing build? Yes». Судейство: трекшн 80%, видимость 20% | Слишком мало времени и нужен трекшн + SDK T3 |
| 6 | [Build on SGLang Online Hackathon (Datawhale/ModelScope)](https://datawhalechina.github.io/zero-to-sglang/ch/hackathon/) | 2027-01-15 15:59 UTC (регистрация до 01-04) | CNY 29 000 (около $4.3k) + GPU | онлайн, 7 дней, команды 3-5 | Низкий-средний: «second reader» LLM на open-модели через SGLang | Подтверждено (по странице-агрегатору): «You can build on old code, but only what is added during the contest is judged» | Реально, но чужая экосистема (WeCom, AMD-аккаунты) |
| 7 | [Codegeist 2026 (Atlassian), Devpost](https://codegeist2026.devpost.com/) | 2026-12-22 12:00 PST | $120 000 | онлайн | Низкий: только Forge-приложение для Jira/Confluence/JSM/Rovo, бонус за MCP через rovo:mcp | По выдержке официальных правил: проект, существовавший до периода, должен быть «updated or rebuilt» на Forge; иначе новый и не опубликованный | 10 дней, другая платформа; только если делать Forge-версию Gatekeeper для JSM |
| 8 | [Twilio Voice AI Hackathon, Devpost](https://twilio.devpost.com/) | 2027-01-25 17:00 PST | $30 000 | онлайн | Низкий: голосовой «anti-scam hotline» | Правила не найдены | Стретч-идея: проверка подозрительного сообщения голосом |
| 9 | [Agents & APIs (Postman x Anthropic), Luma](https://luma.com/anthropic-postman-SF-hackathon) | 2027-01-29 | $23 000 ($18k cash + Claude credits) | очно, Сан-Франциско, 1 день, нужен approve хоста | Низкий | Правила не найдены | Не подходит по формату |
| 10 | [Alibaba Agent Attack and Defense Challenge](https://xz.aliyun.com/agent) | регистрация до 2027-01-13, сдача 2027-01-31 15:59 UTC | CNY 1 000 000 | онлайн | Низкий: нужен автономный pentest-агент в контейнере, китайские модели | Правила про существующий код не найдены | Не наш профиль (атака, а не защита почты) |
| 11 | [ViKernel Red Team (VIDRAFT, Hugging Face)](https://huggingface.co/spaces/FINAL-Bench/ViKernel-RedTeam) | сезоны до 2027-01-16 и 02-15 | $500 + $500 за сезон | онлайн | Тема prompt injection, но участники атакуют, а не строят | n/a | Только как разовый челлендж |

## Гранты и программы без дедлайна-хакатона (на будущее)

| Программа | Статус | Заметка |
|---|---|---|
| [GitHub Secure Open Source Fund](https://github.com/open-source/github-secure-open-source-fund) | rolling, $10 000 | Для зрелых OSS-проектов; сначала нужны звёзды/пользователи |
| Alpha-Omega | раунд открывается 2027-01-01, $50-100k | Для значимых OSS-проектов, пока рано |
| Anthropic: портал отправки MCP-коннекторов (с 2026-09-25) | постоянный канал | Это не конкурс, а дистрибуция MCP-сервера Gatekeeper |
| iSAFE Hackathon (CyberPeace), трек «Defend the Digital Citizen» | издание 2026 закончилось (финал июль 2026) | Идеальный fit (ИИ-защита от скама; open-source лицензия обязательна). Следить за новым изданием. Правила: «no explicit statement» про прежний код |
| GASA Scam Fighter Awards / GASS Europe 2027 (12-13 мая, Амстердам) | награды организациям, хакатона нет | Витрина, не конкурс |

## Уже закрыты или слишком близко (не брать)

Rogue AI (Apart Research) закончился 13 дек; AGENT STACK 48 до 13 дек; Cortensor #5 до 18 дек; Tenable CyberAgents Awards закрыты 4 дек (итоги 17 дек); AWS Partnerships re:Imagined только для сотрудников партнёров AWS; Agents Assemble (май 2026), All Things Agentic (авг 2026), Kaggle/OpenAI Agent Security (сент 2026), TON AI Agent Hackathon (март 2026) закончились. Telegram/TON: открытых хакатонов с дедлайном 2027 не найдено (смотреть t.me/toncontests и ton.org/grants). Gmail/Workspace и Chrome-extension хакатонов 2027 не найдено.

## Рекомендации

1. Подать заявку в NLnet до 2027-01-03: основное окно финансирования; заранее решить вопрос с «not AI» и европейским измерением (спросить у NLnet по почте, не угадывать).
2. Основной хакатон: ContextCon (если Meko-память подходит под ledger) либо Open Agentic Web Challenge (если делать браузерное расширение под спецификацию). Перед стартом уточнить правила про готовый core письменно организаторам.
3. Запасной долгий вариант: Beyond Limits (сдача 20 марта), после чтения полных правил на Unstop.
4. Универсальная формулировка для организаторов: «The core engine is an existing open-source library; the MCP server / Telegram bot / Gmail add-on / extension will be built during the event.» Там, где правила допускают «существующий проект, существенно обновлённый в период» (Open Agentic Web, Codegeist, SGLang, T3), это допустимо; где правил нет (ContextCon, Beyond Limits, Twilio), нужно подтверждение.
