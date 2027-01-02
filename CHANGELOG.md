# Changelog

**English** · [Русский](#по-русски)

Format — [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Only the latest releases are listed here.

## [0.4.67] — 2027-01-02

### Changed
- **The key no longer blinks when nothing happens.** Until the vault
  changes, git sync (every 5 minutes) neither reads the key nor writes to
  it. Before, every sync read the vault from the key and wrote the same
  data back. A full check against the key runs once a day and on demand.
- The window and the extension get the key state from the service's memory;
  the key itself is asked a few times a minute instead of twice a second.

### Fixed
- **Every ECDSA SSH key can be imported.** One in 256 P-256 and P-384 keys
  and every second P-521 key was rejected as unreadable.
- An edit made while sync is uploading no longer drops out of the service's
  memory until the next sync.

## [0.4.66] — 2027-01-01

### Changed
- **Firefox extension 0.4.8**, signed by Mozilla. It works the same as
  0.4.7; only comments in its code changed.

## [0.4.65] — 2027-01-01

### Added
- **Mail, Google and Telegram without a question.** A switch when you
  grant AI access: the agent sends, moves and trashes at once, and
  everything stays in the journal. Sharing passwords with people, deleting
  records and server keys always ask.

### Changed
- **The Claude app on the Mac is one agent.** Access granted to one chat
  works in all chats of the app. The app is recognised by its signature;
  the journal says which chat acted.
- Packages no longer contain build machine paths; their links lead to the
  website and GitHub.

### Fixed
- Agents cannot open the chat with the notification bot.
- Access granted from a plain `ssh` request works at once; before, every
  login asked for a touch until the first xFloat tool call.

## [0.4.64] — 2027-01-01

### Added
- **AI agents use plain `ssh`, `scp`, `rsync` and `git`** on the servers
  you granted, without a touch for every login (Mac and Linux). When you
  grant access, the key signs a temporary pass: it lives in the service's
  memory, works only on the granted servers and ends with the access.
  xFloat adds the pass line to a server on the first visit. Network
  devices are left alone — there xFloat logs in itself.
- **Three choices when granting AI access:** "Full access", "Use only, for
  1 hour", "Customize…".
- **Access survives a restart of Claude.** The same chat picks it up
  silently; an unknown process still asks the owner. Stopping the xFloat
  service still resets access.
- **Telegram for agents:** files from the granted chats, sending files
  with the owner's confirmation, and reading a chat to its beginning
  instead of the last 200 messages.
- **Mail for agents:** formatted messages with attachments, replies in the
  same thread, replacing their own draft, downloading attachments, search
  in all folders, folders by role (Sent, Drafts…).

### Changed
- **Secrets and Keys** are compact lists with keyboard control.
- **Journal:** three outcomes — done, error (the command, server or
  network failed) and refused (by xFloat or the owner).
- The guide for agents is shorter and arrives by topic.

### Removed
- The AI tool `xfloat_connect`: plain `ssh` does the same. `xfloat_ssh`
  stays for `sudo` with the record's password, background jobs, Windows
  and chats without a terminal.

### Fixed
- **Rutoken on Windows** no longer fails right after the PIN is entered;
  the token PIN is 4 to 8 digits if the token allows it.
- **Windows:** starting xFloat again shows the open window instead of a
  second copy.
- **SSH login PIN window** no longer appears when the key was simply not
  touched, says who is connecting and where, and is one for several
  logins at once.
- CSV and TXT attachments in other encodings are no longer damaged.

## [0.4.62] — 2026-12-19

### Fixed
- **AI edits:** several edits of one record in one batch kept only the
  last one, while the answer said all were saved. Now each applies on top
  of the previous one.
- **Firefox:** when the extension works but has not reported its version
  (an old one reports it only when its icon is opened), Browsers and
  Readiness still offer the signed extension bundled with xFloat.
- **Trusted programs:** the xFloat helper (browser bridge and AI) is named
  "helper: browser extension and AI" instead of "the app itself".

## [0.4.61] — 2026-12-19

### Added
- **Token health check:** Cloudflare, GitHub, Forgejo/Gitea and Telegram
  bots. The service checks once a day and when you click the icon; the
  token icon turns green when it works and red when the service rejects
  it. A dead token shows up in Readiness and the tray. Values that only
  look like a service token by address are not checked, so there are no
  false red marks.
- **Tokens in the record:** the card shows each token by purpose, with its
  expiry, where it is used and the status icon; the form has "Expires" and
  "Used in" for every token.
- **"Other" login type** — a value without a login: a BIOS password, a
  management key, a signing key passphrase. It stays out of the API tab.
- **Settings → Browsers:** every browser with its extension version and
  the right button. Readiness offers to update the extension when the
  browser has an older one than xFloat ships.

### Fixed
- Moving a login into a record without logins hid that record's own login;
  the service now brings such logins back.

## [0.4.60] — 2026-12-19

### Added
- **Firefox extension 0.4.7, signed by Mozilla:** the xFloat icon in login
  fields, "Save to xFloat?", the password generator and two languages —
  the same as in Chrome. Installed with one button from Readiness; the
  file is also attached to the release.
- **README and "How it works":** an encryption table — AES-256-GCM,
  ECDH P-384 / GOST VKO, HKDF-SHA-256, Argon2id, Ed25519; updates come
  from GitHub without a token.

### Security
- **Signing in with an RSA key from the Vault now uses `rsa` 0.10** with
  constant-time arithmetic (Marvin attack, GHSA-c38w-74pg-36hr). The
  practical risk was low: one signature per sign-in, computed locally.

## [0.4.59] — 2026-12-19

### Added
- **Browser extension:** an xFloat icon in login fields to pick the
  site's record; "Save to xFloat?" after signing in or up on a new site
  (new records go to the "Inbox" folder, critical ones are never touched);
  a password generator; English and Russian by the browser language.
- **Mail in Communication:** the mailbox password is entered right in the
  form and the record is created by itself. Icons: Gmail, other mail —
  envelope, Telegram — plane.
- **Tokens:** an optional "Account" instead of a login; an "Expires" date
  with a reminder 14 days ahead; expiry and usage in the API tab.
- **Sync conflicts** show where the other version came from (git, key,
  file), when each was edited and what differs.
- **Help** rewritten for the current tabs.
- **Updates come from GitHub** — public releases, no token needed. Release
  signatures are checked as before.

### Fixed
- Sync could lose a password: editing a login password did not move the
  record's edit time, so sync took its own older version for a foreign
  one. Records now carry their own edit stamp; stale conflicts are dropped.
- Two syncs at once no longer get in each other's way.
- The extension saw no records after an xFloat update: the browser bridge
  stayed old. It now restarts by itself.
- The window is no wider than its content.
- `xfloat_put_secret` signs in to a server with a key when password login
  is closed.

## [0.4.58] — 2026-12-18

### Added
- **Sync runs by itself.** An edit goes to your git in a couple of seconds
  without a touch; fresh changes are pulled when the vault opens, after
  sleep and every 5 minutes; unsent changes are pushed before locking.
  Status is shown in the tray menu.
- **Tray menu and a lock icon** showing the state: open, locked, no key,
  service not running.
- **Settings in pages** and a "What to show" section to hide unused menu
  items.
- **Scheduled playbooks** after a successful manual run; the result
  arrives as a notification.
- **"Check access"** for servers: by key without a touch, by password in
  one attempt.
- **Plain ssh for AI agents (macOS and Linux).** `xfloat_connect` opens a
  connection to a record's server and returns an `xf-…` host name; the
  agent then uses ordinary `ssh`, `scp`, `rsync`, `git`. Revoking access
  closes it; every command goes to the journal.
- **Changed server key — a red window** with the old and new fingerprint;
  the main button is "Do not trust".
- **Google in "Communication"** (Gmail, Drive, Docs, Sheets, Calendar)
  over OAuth with PKCE, mail cleanup rules, sharing over two channels,
  the People tab, Exchange mail over EWS.
- **Windows (first version):** the service, autostart, an installer into
  the user profile.

### Security
- **Updates install only when signed by the owner's key** (SSHSIG over
  a release manifest with versions and sha256 of every file; no
  downgrades).
- **The service identifies its clients itself:** the window by its code
  signature, the browser bridge by its parent browser, AI agents only
  through granted access. Model commands run in a sandbox without access
  to the service.
- **Linux:** only the installed window `/opt/xfloat/xfloat` acts as the
  owner.
- **AI access** is bound to the process it was granted to; expiry and
  revocation are enforced on a timer and close open connections.
- **Windows:** service memory is closed to other programs of the same
  user.
- Weakening protection in settings requires the PIN and a touch.

### Changed
- Readiness screen as a short list by importance with a "Not used"
  option.
- Plain words instead of jargon across the interface.

### Fixed
- Windows: handle leak in the service; the window talks to the service
  again; updates install over the old version.
- macOS: update checks were silently failing.
- Linux: the tray icon on GNOME, COSMIC and Unity.

## По-русски

### [0.4.67] — 2027-01-02

**Изменено**
- **Ключ больше не мигает без дела.** Пока хранилище не изменилось, сверка
  с git (раз в 5 минут) не читает ключ и не пишет на него. Раньше каждая
  сверка читала хранилище с ключа и записывала то же самое обратно. Полная
  сверка с ключом — раз в сутки и по кнопке.
- Состояние ключа окно и расширение узнают из памяти службы; сам ключ
  спрашиваем несколько раз в минуту, а не дважды в секунду.

**Исправлено**
- **Ключи SSH типа ECDSA читаются все.** Каждый 256-й ключ P-256 и P-384 и
  каждый второй P-521 отвергался как нечитаемый.
- Правка, сделанная во время отправки, больше не пропадает из памяти службы
  до следующей сверки.

### [0.4.66] — 2027-01-01

**Изменено**
- **Расширение Firefox 0.4.8**, подписано Mozilla. Работает как 0.4.7,
  изменились только комментарии в коде.

### [0.4.65] — 2027-01-01

**Добавлено**
- **Почта, Google и Telegram — без вопроса.** Переключатель при выдаче
  доступа ИИ: агент отправляет, переносит и убирает в корзину сразу, всё
  остаётся в журнале. Передача паролей людям, удаление записей и ключи
  серверов спрашивают всегда.

**Изменено**
- **Приложение Claude на Маке — один агент.** Доступ, выданный одному
  чату, действует во всех чатах приложения. Узнаётся оно по подписи;
  журнал пишет, из какого чата пришло действие.
- В пакетах больше нет путей сборочной машины, ссылки ведут на сайт и
  GitHub.

**Исправлено**
- Чат с ботом уведомлений закрыт для агентов.
- Доступ, выданный по просьбе из обычного `ssh`, действует сразу. Раньше
  до первого вызова инструмента xFloat каждый вход просил касание.

### [0.4.64] — 2027-01-01

**Добавлено**
- **ИИ-агенты ходят обычным `ssh`, `scp`, `rsync` и `git`** на выданные
  серверы без касания на каждый вход (Мак и Linux). При выдаче доступа
  ключ подписывает временный пропуск: он живёт в памяти службы, действует
  только на выданные серверы и гаснет вместе с доступом. Строку пропуска
  xFloat ставит на сервер при первом заходе. Сетевое железо не трогает —
  туда входит сам.
- **Три варианта выдачи доступа ИИ:** «Полный доступ», «Только
  пользоваться, на 1 час», «Настроить…».
- **Доступ переживает перезапуск Claude.** Тот же чат подхватывает его
  молча; незнакомый процесс по-прежнему спрашивает владельца. Остановка
  службы xFloat доступ сбрасывает, как и раньше.
- **Telegram для агентов:** файлы из выданных чатов, отправка своих с
  подтверждением владельца, чтение чата до начала, а не последних 200
  сообщений.
- **Почта для агентов:** письма с оформлением и вложениями, ответ в ту же
  цепочку, замена своего черновика, скачивание вложений, поиск по всем
  папкам, папки по роли («Отправленные», «Черновики»…).

**Изменено**
- **«Секреты» и «Ключи»** — плотными списками, с управлением с клавиатуры.
- **Журнал:** три исхода — выполнено, ошибка (у команды, сервера или
  сети) и отказ (xFloat или владельца).
- Справка агентам короче и приходит по темам.

**Убрано**
- Инструмент ИИ `xfloat_connect`: то же делает обычный `ssh`. `xfloat_ssh`
  остаётся для `sudo` с паролем записи, фоновых задач, Windows и чатов без
  терминала.

**Исправлено**
- **Рутокен на Windows** больше не падает сразу после ввода PIN; PIN
  токена — от 4 до 8 цифр, если токен это разрешает.
- **Windows:** повторный запуск показывает открытое окно, а не вторую
  копию.
- **Окно PIN при входе по SSH** не появляется, когда ключа просто не
  коснулись; говорит, кто и куда входит; одно на несколько входов разом.
- Вложения CSV и TXT в других кодировках больше не портятся.

### [0.4.62] — 2026-12-19

**Исправлено**
- **Правки ИИ:** несколько правок одной записи в одной пачке сохраняли
  только последнюю, хотя ответ говорил «записано все». Теперь каждая
  ложится поверх предыдущей.
- **Firefox:** если расширение работает, но не назвало свою версию,
  «Браузеры» и «Готовность» всё равно предлагают подписанное расширение
  из xFloat.
- **Доверенные программы:** помощник xFloat назван «помощник: расширение
  браузера и ИИ», а не «само приложение».

### [0.4.61] — 2026-12-19

**Добавлено**
- **Проверка токенов «жив ли»:** Cloudflare, GitHub, Forgejo/Gitea и боты
  Telegram. Служба проверяет сама раз в сутки и по нажатию на значок;
  значок зелёный — работает, красный — сервис его не принимает. Мёртвый
  токен — в «Готовности» и трее. Значения, лишь похожие по адресу на токен
  сервиса, не проверяются — без ложных красных меток.
- **Токены в записи:** в карточке — назначение заголовком, срок, «где
  используется» и значок; в форме у каждого токена свои «Истекает» и «Где
  используется».
- **Вид входа «Другое»** — значение без входа: пароль BIOS, ключ
  управления, пароль к ключу подписи. Во вкладку API не попадает.
- **Настройки → «Браузеры»:** все браузеры, версия расширения и кнопка по
  делу. «Готовность» предлагает обновить расширение, если в браузере стоит
  старая версия.

**Исправлено**
- Перенос входа в запись без входов прятал её собственный логин; служба
  сама возвращает такие логины во входы.

### [0.4.60] — 2026-12-19

**Добавлено**
- **Расширение для Firefox 0.4.7, подписанное Mozilla:** значок xFloat в
  полях входа, «Сохранить в xFloat?», генератор паролей, два языка — то же,
  что в Chrome. Ставится одной кнопкой из «Готовности»; файл есть и в
  выпуске.
- **README и «Как это работает»:** таблица шифрования — AES-256-GCM,
  ECDH P-384 / ГОСТ VKO, HKDF-SHA-256, Argon2id, Ed25519; обновления — с
  GitHub без токена.

**Безопасность**
- **Подпись входа RSA-ключом из Vault — на `rsa` 0.10** с арифметикой
  постоянного времени (атака Marvin, GHSA-c38w-74pg-36hr). Практический
  риск был низким: подпись одна на вход и считается локально.

### [0.4.59] — 2026-12-19

**Добавлено**
- **Расширение браузера:** значок xFloat в полях входа с выбором записи
  сайта; «Сохранить в xFloat?» после входа или регистрации на новом сайте
  (новые записи — в папку «Входящие», критичные не трогаются); генератор
  паролей; русский и английский по языку браузера.
- **Почта в «Связи»:** пароль ящика вписывается прямо в форме, запись
  заводится сама. Значки: Gmail, конверт, самолётик Telegram.
- **Токены:** необязательный «Аккаунт» вместо логина; срок «Истекает» с
  напоминанием за 14 дней; срок и где используется — во вкладке API.
- **Конфликты синхронизации** показывают, откуда другая версия, когда
  правили каждую и чем они отличаются.
- **Справка** переписана по нынешним вкладкам.
- **Обновления — с GitHub**, без токена; подпись выпусков проверяется, как
  прежде.

**Исправлено**
- Синхронизация могла потерять пароль: теперь у записи своя отметка
  правки, устаревший конфликт отбрасывается.
- Две синхронизации одновременно больше не мешают друг другу.
- Расширение не видело записей после обновления xFloat — мост браузера
  теперь перезапускается сам.
- Окно не шире содержимого.
- `xfloat_put_secret` входит на сервер ключом, если вход паролем закрыт.

### [0.4.58] — 2026-12-18

**Добавлено**
- **Синхронизация сама:** правка уходит в git через пару секунд без
  касания, свежее забирается при открытии, после сна и раз в 5 минут;
  статус — в меню трея.
- **Меню трея и значок-замок** с состоянием.
- **Настройки страницами** и раздел «Что показывать».
- **Плейбуки по расписанию** после удачного ручного применения.
- **«Проверить доступ»** к серверам.
- **Обычный ssh для ИИ-агента (Mac и Linux)** через `xfloat_connect`;
  отзыв доступа закрывает соединение, каждая команда — в журнале.
- **Смена ключа сервера — красное окно** с прежним и новым отпечатком.
- **Google в «Связи»**, правила уборки почты, «Поделиться» двумя
  каналами, вкладка «Люди», почта Exchange по EWS.
- **Windows (первый заход):** служба, автозапуск, установщик в профиль.

**Безопасность**
- Обновление ставится только подписанное ключом владельца.
- Служба сама узнаёт клиентов: окно — по подписи кода, мост браузера —
  по браузеру-родителю, агентов ИИ — только через выданный доступ.
- Linux: правами окна обладает только установленное окно.
- Доступ ИИ привязан к процессу, которому выдан; срок и отзыв
  доводятся до конца.
- Windows: память службы закрыта от программ того же пользователя.
- Ослабление защиты в настройках — с PIN и касанием.

**Изменено**
- Экран готовности — короткий список по важности.
- Слова без жаргона по всему интерфейсу.

**Исправлено**
- Windows: утечка дескрипторов службы, связь окна со службой,
  обновление поверх.
- macOS: проверка обновлений молча не удавалась.
- Linux: значок в трее на GNOME, COSMIC и Unity.
