# Хакатоны, баунти и гранты для Gatekeeper (на 2026-12-12)

Что искал: открытые онлайн-события с дедлайном после 2026-12-20, куда можно подать готовый open-source проект.
Как собрано: поиск по Devpost, Kaggle, HackQuest, Lablab, трекерам (agentdeadlines, resourcehive) и сайтам грантов.
Важно: страницы Devpost с правилами часто отдавали 403. Где правила не прочитал сам, это помечено "по пересказу". Перед подачей открой Rules на официальной странице. Дедлайны и призы сверяй там же.
Допуск по странам и гражданству не проверял. Решай сам.

## Описание проекта для подачи (3 предложения, EN)

Gatekeeper is a dependency-free Python rule engine that detects scams, phishing, changed bank details and prompt injection in any text, with an optional LLM "second reader" for borderline cases. It ships as an Anna App, an MCP server, a Telegram bot, a local HTTP API and a browser extension, so the same detector works inside agents, chats and the browser. It is open source, runs locally with no data leaving the machine by default, and is built to protect ordinary people and AI agents from being tricked by malicious text.

Короткая версия (1 строка): Open-source scam, phishing and prompt-injection detector for text: rules first, LLM second opinion, ships as MCP server, Telegram bot, HTTP API and Chrome extension.

## Что делать в первую очередь

1. Если правило "старый проект допустим только при существенном обновлении": до дедлайна добавь заметную новую фичу и опиши её в README и в форме. Лучше фича под тему события (голосовые звонки для Twilio, коннектор для AWS и т.д.).
2. Сделай один общий демо-ролик до 2-3 минут и один публичный репозиторий с лицензией MIT или Apache-2.0.
3. Держи под рукой хронологию коммитов: многие правила требуют показать, что сделано в период подачи.

---

## A. Лучшие совпадения (онлайн, дедлайн близко, приз реальный)

### 1. Twilio Voice AI Hackathon
- Ссылка: https://twilio.devpost.com/
- Дедлайн: 2027-01-25, 17:00 PT
- Приз: $30,000 (наличные)
- Формат: онлайн
- Как подходит: добавить режим "звонок/голосовое": транскрипт звонка идёт в Gatekeeper, агент предупреждает, что это мошенник или смена реквизитов. Нужна заметная новая фича на Twilio.
- Правила про старый код (поиск по официальным правилам): "Projects must be newly created by the Entrant. If a Project existed before the Submission Period, it must have been significantly modified after the period started. Entrants should explain how their Project was significantly updated." Нужен публичный репозиторий с open-source лицензией.

### 2. Open Agentic Web Challenge (Cognizant)
- Ссылка: https://cognizant-agenticweb.devpost.com/
- Дедлайн: 2027-01-11 (08:00 PT)
- Приз: $10,000 ($5,000 за 1 место)
- Формат: онлайн
- Как подходит: сайт, который агенты могут найти и использовать: Gatekeeper как "агентский" сервис проверки текста по открытой спецификации. Нужен сайт по спецификации agentic-web (MVP profile 0.3), это отсев.
- Правила про старый код (по пересказу): существующие проекты должны быть "significantly updated during the submission period" (2026-11-11 до 2027-01-11). Всё, что строишь, открытый код.

### 3. 2026 Bittensor Global Hackathon (HackQuest)
- Ссылка: https://www.hackquest.io/hackathons/2026-Bittensor-Global-Hackathon
- Дедлайн: 2027-01-12, 23:59 UTC+8
- Приз: $17,000 (трек Developer Tools & Infrastructure: $3,000; Build with Bittensor Subnets: $3,000)
- Формат: онлайн
- Как подходит: Gatekeeper как инструмент защиты или "валидатор текста" для сабнета/агентов. Нужна привязка к Bittensor.
- Правила про старый код (со страницы): "Older work is permitted only if you disclose it plainly in both your README and the submission form. Judges look only at new code, features, or subnet/testnet work created during the event." Нужен open-source репозиторий, прототип, демо-видео.

### 4. Arbitrum Open House Sao Paulo: Online Buildathon (HackQuest)
- Ссылка: https://www.hackquest.io/hackathons/Arbitrum-Open-House-Sao-Paulo-Online-Buildathon
- Дедлайн: 2027-03-01 (подача с 2027-02-08)
- Приз: около 100,000 USDG (Overall 55,000; Promising Products 15,000; Grants 30,000)
- Формат: онлайн
- Как подходит: Web3-безопасность: проверка текста транзакции/сообщения перед подписью (фишинг, подмена адреса). Проект надо задеплоить в сети Arbitrum (контракт, например реестр репутации/жалоб), иначе не пройдёт.
- Правила про старый код (прошлые выпуски, по пересказу): "develop a brand new idea or push an existing project further". Требования о новом коде в период не нашёл.

### 5. Hack-Nation 8th Global AI Hackathon
- Ссылка: https://hack-nation.ai/hackathon (и https://luma.com/9j6zoc6n)
- Дедлайн: заявка по батчам (срок не объявлен); сдача 2027-02-28, 09:00 ET
- Приз: более $30,000 наличными и API-кредитами, плюс инструменты и кредиты
- Формат: онлайн или хаб (гибрид)
- Как подходит: выбираешь один из челленджей спонсоров, Gatekeeper подходит под "AI safety / trust / consumer". Нужен одобренный заявкой допуск.
- Правила про старый код: не нашёл.

### 6. Google Cloud "Agents for Impact", Phase III
- Ссылка: https://cloud.google.com/resources/agents-for-impact-2026
- Дедлайн: окно январь-март 2027, подача на скользящей основе (точной даты нет)
- Приз: денежные призы, суммы не опубликованы; выход на сцену Next '27
- Формат: онлайн
- Как подходит: агентное решение с социальной пользой: защита людей от мошенничества. Советуют Agent Development Kit, добавь ADK-обёртку.
- Правила про старый код: не нашёл (правила ещё не опубликованы).

### 7. Codegeist 2026 (Atlassian)
- Ссылка: https://codegeist2026.devpost.com/
- Дедлайн: 2026-12-22, 12:00 PT (коротко, успеть сложно)
- Приз: $120,000; есть бонус $1,500 за лучшее приложение с Atlassian MCP server
- Формат: онлайн
- Как подходит: Forge-приложение для Jira/Confluence, которое проверяет входящие тикеты и страницы на фишинг и инъекции. Нужно писать на Forge (JS), то есть почти новый код.
- Правила про старый код (по пересказу): существующее приложение допустимо, если "updated or rebuilt in Forge after the submission period started" (после 27 октября).

### 8. Dark Factory Hackathon (Lablab)
- Ссылка: https://lablab.ai/ai-hackathons (страница события редиректит; ищи "Dark Factory" на https://lablab.ai/guide)
- Дедлайн: 2026-12-21 (событие 14-21 декабря)
- Приз: $3,500
- Формат: онлайн
- Как подходит: мультиагентная система из 3 агентов; Gatekeeper может быть агентом-проверяющим. Ограничение: нужен BAND.
- Правила про старый код: не нашёл.

### 9. Build with AI: PICO Space Program
- Ссылка: https://pico-space-program.devpost.com/
- Дедлайн: 2027-02-01, 12:00 PT
- Приз: $51,000
- Формат: онлайн (эмулятор, шлем не нужен)
- Как подходит: слабо. Нужно портировать в Unity/XR-приложение. Только если хочешь сделать сторонний XR-демо.
- Правила про старый код (по пересказу): работа должна быть сделана после 18 ноября 2026; для старого приложения нужно "summarize what was added".

### 10. Cloud9 x JetBrains: Sky's The Limit
- Ссылка: https://cloud9.devpost.com/
- Дедлайн: 2027-01-12
- Приз: $25,000
- Формат: онлайн
- Как подходит: слабо (киберспорт-тема: скаут, драфт, мини-игра). Только если сделать игровой чат-модератор от токсичности/скама.
- Правила про старый код (по пересказу): "build or significantly update a working application" с JetBrains-инструментом.

---

## B. Хорошо по теме (агенты, dev tools, фин, безопасность)

### 11. AWS Partnerships re:Imagined: Agents and Automations
- Ссылка: https://awspartnerautomation.devpost.com/
- Дедлайн: 2027-01-20, 10:00 PT
- Приз: около $40,000; в треке Community Connectors "Best Open-Source Solution" по $2,500 на двоих
- Формат: онлайн
- Как подходит: MCP-коннектор для AWS Partner Central (проверка писем партнёров на смену реквизитов). Требуется членство в APN, проверь условие.
- Правила про старый код: не нашёл для этого события. На других AWS-хакатонах стандарт: "must have been significantly updated after the period began".

### 12. Agent Harness on Physical-Engineering's Last Exam (Google, Kaggle)
- Ссылка: https://www.kaggle.com/competitions/physical-engineerings-last-exam
- Дедлайн: 2027-01-05
- Приз: $400,000
- Формат: онлайн
- Как подходит: плохо по теме (инженерные задачи), но требует open-source харнесс. Только если захочешь отдельно.
- Правила про старый код: победитель обязан открыть код под "Apache 2.0 or MIT"; про старый код не нашёл.

### 13. Pi Next hackathon / Pi Developer Console
- Ссылка: https://www.coingabbar.com/en/pi-developer-console-ai-agents (пересказ; официальную страницу найди сам)
- Дедлайн: 2027-01-05
- Приз: 200,000 USDT
- Формат: онлайн
- Как подходит: MCP-инструменты для приложений Pi; Gatekeeper как MCP-проверка сообщений и платежей.
- Правила про старый код: не нашёл. Источник слабый, проверь.

### 14. DeveloperWeek 2027 Hackathon (Santa Clara)
- Ссылка: https://developerweek-2027-hackathon.devpost.com/
- Дедлайн: 2027-02-11 (окно 25 янв - 11 фев)
- Приз: около $11,000-12,500, спонсорские челленджи по $1,000
- Формат: гибрид (онлайн допустим)
- Как подходит: dev tools; спонсорские челленджи (Descope и др.) под вход/аутентификацию.
- Правила про старый код: не нашёл.

### 15. DeveloperWeek New York 2027 Hackathon
- Ссылка: https://developerweek-new-york-2027.devpost.com/
- Дедлайн: 2027-06-17 (окно 31 мая - 17 июня)
- Приз: около $12,500
- Формат: гибрид
- Как подходит: dev tools, агенты.
- Правила про старый код: не нашёл.

### 16. Microsoft Imagine Cup 2027
- Ссылка: https://imaginecup.microsoft.com/
- Дедлайн: 2027-02-28, 23:59 CST
- Приз: $250,000 наличными и $1M кредитов (первое место)
- Формат: онлайн-заявка
- Как подходит: стартап на Azure. Нужна зарегистрированная компания и использование 10 сервисов Azure, это тяжёлое условие.
- Правила про старый код: нет, это конкурс стартапов (основан не раньше 2024-11-02).

### 17. Build Beyond Hackathon
- Ссылка: https://build-beyond.devpost.com/
- Дедлайн: 2027-03-15 (окно 1-15 марта)
- Приз: $5,000
- Формат: онлайн
- Как подходит: общий "построй что угодно".
- Правила про старый код: не нашёл.

### 18. AI for Human Impact (BASIS)
- Ссылка: https://aiforhumanimpact.devpost.com/
- Дедлайн: 2027-02-12 (полночь PT)
- Приз: $10,200
- Формат: онлайн
- Как подходит: трек "accessibility and inclusion" (защита уязвимых людей). Только для школьников 9-12 классов.
- Правила про старый код (по пересказу): "Projects must be substantially built during build week (Feb 6-12, 2027)". Для готового проекта не подходит.

### 19. HackOut! 2027
- Ссылка: https://hackout-branchout.devpost.com/
- Дедлайн: 2027-02-01
- Приз: $3,000
- Формат: онлайн
- Как подходит: общий хакатон.
- Правила про старый код: не нашёл.

### 20. MLH Global Hack Week: Agents (5-11 февраля 2027)
- Ссылка: https://ghw.mlh.com/events
- Дедлайн: 2027-02-11
- Приз: без денег, значки и свэг; спонсорские призы на других MLH-событиях
- Формат: онлайн
- Как подходит: неделя про агентов, хороший повод показать MCP-сервер.
- Правила про старый код: не нашёл.

### 21. Winter of Code 6.0 (Devfolio)
- Ссылка: найди на https://devfolio.co/hackathons
- Дедлайн: регистрация до 2026-12-30; событие 9-19 января 2027
- Приз: не нашёл
- Формат: онлайн
- Как подходит: общий, не про ИИ. Данные из пересказа, слабая проверка.
- Правила про старый код: не нашёл.

### 22. ForgeHacks December 2026
- Ссылка: https://forgehacks-december-2026.devpost.com/
- Дедлайн: событие 20-27 декабря 2026
- Приз: $11,808
- Формат: онлайн
- Как подходит: общий хакатон, если тема подходит.
- Правила про старый код: не нашёл.

### 23. Arbiter Hacks V1
- Ссылка: https://arbiter-hacks-v1.devpost.com/
- Дедлайн: около 2026-12-21
- Приз: $7,800
- Формат: онлайн
- Как подходит: общий.
- Правила про старый код: не нашёл.

### 24. SLAY HACKS 2026 / Hackstead Winterfest / GenHacks
- Ссылки: https://slayy-hacks.devpost.com/ , https://hackstead.devpost.com/ , https://genhacks-open.devpost.com/
- Дедлайны: 2026-12-26 / 2026-12-21 / 2026-12-27
- Призы: $4,500 / $2,930 / CAD 1,050
- Формат: онлайн
- Как подходит: мелкие общие хакатоны для быстрой подачи.
- Правила про старый код: не нашёл.

### 25. Agents & APIs Hackathon (Postman и Anthropic)
- Ссылка: https://luma.com/anthropic-postman-SF-hackathon
- Дедлайн: 2027-01-29
- Приз: $23,000
- Формат: очно (Сан-Франциско)
- Как подходит: агенты и API, прямо под MCP.
- Правила про старый код: не нашёл.

---

## C. Гранты и баунти (скользящий приём)

### 26. GitHub Secure Open Source Fund
- Ссылка: https://github.com/open-source/github-secure-open-source-fund
- Дедлайн: скользящий
- Приз: $10,000 на проект ($6,000 + по $2,000 на проверках через 6 и 12 мес.) и трёхнедельная программа по безопасности
- Формат: онлайн
- Как подходит: безопасность open source; подаёт мейнтейнер проекта с валидной лицензией.
- Правила про старый код: нужен существующий open-source проект, это и есть условие.

### 27. Open Technology Fund (Internet Freedom Fund, Rapid Response Fund)
- Ссылка: https://www.opentech.fund/
- Дедлайн: скользящий
- Приз: $10,000-$900,000 (Rapid Response: до $50,000)
- Формат: онлайн
- Как подходит: защита людей от цифровых атак и обмана. Нужна заявка с планом работ.
- Правила про старый код: не нашёл.

### 28. NLnet (NGI Zero и преемники)
- Ссылка: https://nlnet.nl/
- Дедлайн: на странице стоит "next deadline January 3, 2027", но источники противоречат: Commons Fund закрыт после июньского раунда. Проверь вручную.
- Приз: EUR 5,000-50,000
- Формат: онлайн
- Как подходит: open source, приватность, защита пользователя.
- Правила про старый код: не нашёл.

### 29. Sovereign Tech Agency (Sovereign Tech Fund)
- Ссылка: https://www.sovereign.tech/
- Дедлайн: скользящий
- Приз: проекты от EUR 50,000 стоимости работы
- Формат: онлайн
- Как подходит: слабо (для базовой инфраструктуры: библиотеки, протоколы).
- Правила про старый код: не нашёл.

### 30. Base Builder Grants, Season 2
- Ссылка: https://www.base.org/ (раздел grants)
- Дедлайн: срок не опубликован; Base Batches следующий ожидается в марте 2027
- Приз: до $5,000
- Формат: онлайн
- Как подходит: нужен живой продукт на Base (например, Gatekeeper как проверка в кошельке).
- Правила про старый код: нужен существующий продукт на Base.

### 31. Superteam Earn (Solana) бaунти и гранты
- Ссылка: https://superteam.fun/earn
- Дедлайн: у каждого бaунти свой, смотри на сайте; есть агентный API и метки AGENT_ALLOWED
- Приз: гранты до $10,000
- Формат: онлайн
- Как подходит: баунти на безопасность, инструменты для кошельков.
- Правила про старый код: не нашёл.

### 32. NEAR Foundation Grants / Protocol Rewards
- Ссылка: https://near.org/grants , https://nearprotocolrewards.com
- Дедлайн: скользящий
- Приз: $10,000-$100,000
- Формат: онлайн
- Как подходит: AI x Web3; у тебя уже есть агенты на market.near.ai.
- Правила про старый код: Protocol Rewards рассчитан на проекты после MVP.

### 33. BNB Chain Builder Grants, Season 3
- Ссылка: https://www.bnbchain.org/ (раздел grants)
- Дедлайн: 2026-12-29
- Приз: не нашёл
- Формат: онлайн
- Как подходит: Web3-безопасность.
- Правила про старый код: не нашёл.

### 34. GOAT Network AI Builder Grants / ChainGPT Web3-AI Grant
- Ссылка: найди на https://x.com/shelleymaeph/status/2092554015397876182 (пересказ)
- Дедлайн: не подтверждён (листинг около августа)
- Приз: ChainGPT до $10k кредитов и $5k наличными
- Формат: онлайн
- Как подходит: ИИ-агенты и инструменты.
- Правила про старый код: не нашёл. Источник слабый.

### 35. ETHGlobal 2027 онлайн-хакатоны
- Ссылка: https://ethglobal.com/
- Дедлайн: даты 2027 не подтверждены (в списке: апрель 14-16, август 23-25, октябрь 14-16)
- Приз: у агрегатора $300,000+ на событие, не подтверждено
- Формат: онлайн и очно
- Как подходит: Web3-безопасность, агенты.
- Правила про старый код: у ETHGlobal обычно нужно, чтобы проект был начат на хакатоне. Проверь на странице события.

---

## Что не подошло (закрыто или не по теме)

- Delphi Agent Competition (DoraHacks): закрыт 2026-12-11.
- AWS MSP AI Hackathon, Relate by Neo4j: закрылись 2026-12-11.
- Kaggle AI Without Limits 2027: закрыт 2026-11-30.
- Zyrelyx Global AI Hackathon: до 2026-12-31, только студенты.
- Optimism Retro Funding и Grants Council: приостановлены.
- Aihackathon.dev (MCP): приём закрыт.
- Generalist Gaming Agents, WSDM Cup: не по теме.
- Chrome Built-in AI Challenge: нового выпуска 2026-2027 не нашёл.
- TON AI Agent Hackathon: прошёл, нового раунда не нашёл. Следи за @toncontests.
- DoraHacks: открытых ИИ-хакатонов с дедлайном 2027 не нашёл.
- Unstop/HackerEarth: онлайн-ИИ без ограничений для всех в 2027 не нашёл, в основном очно или для студентов.

## Что я бы подал в порядке приоритета

1. Twilio Voice AI (самый сильный приз, понятная новая фича).
2. Bittensor (старый код разрешён при раскрытии, трек Dev Tools).
3. Open Agentic Web Challenge.
4. Hack-Nation (подать заявку сейчас, места по заявкам).
5. Google Agents for Impact (следить за публикацией правил).
6. Гранты: GitHub Secure Open Source Fund, OTF.
7. Arbitrum Open House (если готов добавить контракт).
8. Codegeist, если успеешь до 22 декабря.
