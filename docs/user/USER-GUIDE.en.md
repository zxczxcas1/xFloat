# xFloat — how to use it

[Русский](USER-GUIDE.md) · **English**

The same help is in the app: the **"Help"** tab at the bottom of the left
panel. This page has the same content with a few more details. How to
install and set up from scratch — [SETUP.en.md](SETUP.en.md). How it all
works inside — [../how-it-works.en.md](../how-it-works.en.md).

## Table of contents

1. [Getting started: key, PIN, touch](#1-getting-started-key-pin-touch)
2. [Regular and critical records](#2-regular-and-critical-records)
3. [Tabs on the left](#3-tabs-on-the-left)
4. [Tray icon](#4-tray-icon)
5. [Browser extension](#5-browser-extension)
6. [Confirmation: touch, code, Telegram](#6-confirmation-touch-code-telegram)
7. [Do not lose access](#7-do-not-lose-access)
8. [If something is wrong](#8-if-something-is-wrong)

---

## 1. Getting started: key, PIN, touch

- Insert your key — a YubiKey or a Rutoken — and enter the **PIN**. The
  same screen shows how many attempts are left. After three wrong PINs the
  key is blocked; you can unblock it with the PUK.
- A YubiKey may ask for a **touch** — the key blinks, touch it. A touch
  proves that a live person is nearby: a program cannot do that.
- When idle, the Vault **locks itself** — after 10 minutes by default. The
  period is in "Settings" → "Sign-in and protection" → "Lock after idle".
  If you remove the key, the Vault locks too.
- A new key with no Vault on it — the window offers to set it up: your own
  PIN, PUK and management key. **A YubiKey is erased in the process.** The
  PUK is shown once — write it down on paper.
- On a Mac you can use Touch ID instead of the PIN: "Settings" → "Sign-in
  and protection".

## 2. Regular and critical records

Each login of a record has its own level:

| Level | How it is given out | What for |
|---|---|---|
| **regular** | at once, while the Vault is open | what you use every day |
| **critical** | PIN and touch (or confirmation) every time | production servers, bank, money, digital signature |

- **"Copy"** — the password goes to the clipboard. After 25 seconds the
  clipboard is cleared by itself.
- **"Show"** — the value is on screen for 15 seconds.
- **"2FA code"** — a one-time sign-in code.
- The **login** is not a secret: it is visible on the card and is copied
  without questions.
- **"Type it"** — for programs the extension cannot reach (RDP, VNC,
  Winbox, installers): choose what to type, put the cursor in the field —
  in a few seconds xFloat types it. On a Mac, the first time, the system
  asks for the "Accessibility" permission. If the field is protected by the
  system, the password goes to the clipboard.
- A **digital signature file** (.p12) is stored encrypted and is written
  to disk for 10 minutes after PIN and touch, then deleted by itself.

While the Vault is open, regular records are available to the app window
without questions — this is the price of convenience. Make everything
important critical.

## 3. Tabs on the left

The tabs are grouped: your records, communication and AI, logins by type,
keys and exchange, and at the bottom "Help" and "Settings". You can hide
tabs you do not need: "Settings" → "This computer" → "What to show".

### Secrets — all records

- **"Add"** creates a record. Search, the type chips, "All folders",
  "Attention" and "Not checked" narrow the list. "Favorites" and "Recent"
  are at the top.
- **"Sign in"** opens the site or the connection. The two-sheets icon in a
  row puts the password on the clipboard. **"2FA code"** is a one-time
  sign-in code.
- From the keyboard: the cursor starts in the search field (Cmd+F or
  Ctrl+F brings it back), arrows move through records, Enter copies the
  password, Cmd+Enter or Ctrl+Enter signs in.
- Which key is in use and "Lock" are in the window title.
- **"Share"** sends the record to a person, **"Edit"** opens its form.
- The slider button next to "Add": "Check passwords", "Import from
  Bitwarden", "Import .p12", "Backup under phrase", "Tidy up".
- **"Tidy up"** is edit mode: changes pile up and reach the key all at once
  on "Save all", with a single touch.

### Communication — Telegram, bots, mail, Google

- Four blocks: "Telegram — accounts", "Telegram — bots", "Mail", "Google".
  Each has "Add".
- A mailbox: "Add" → Gmail, Exchange or "Other" → address and mailbox
  password → "Check the login" → "Save". The record with the password is
  created for you.
- On a mailbox: "Rules" to clean up mail, "Verify", "Edit". xFloat never
  deletes mail permanently — only to the mailbox trash.
- Agents read only what is opened to them. A message or an email in your
  name is sent only after you confirm it — unless you turned on "Mail,
  Google, Telegram without asking" when granting access. Then the agent
  sends, moves and trashes by itself (nothing is deleted for good), and
  the journal shows what went out. Sharing passwords with people,
  deleting records and server keys always ask.
- An agent's email can be formatted (tables, lists, links) and carry
  files. Before it is sent you see the recipients, the subject, the names
  and sizes of the attachments and the start of the text — what the
  recipient will see. Scripts, forms and images loaded by link do not
  pass into such emails.
- An agent can also save and read files and photos from the Telegram
  chats opened to it, and send its own only after you confirm: you see
  the chat, the file names and sizes. It does not get what the sender
  forbade saving, nor password transfer files (`.xfs`).
- An agent's reply lands in the same conversation as the original
  message. An agent can replace its own draft with a new version: the old
  one goes to the mailbox trash. A draft you edited yourself is left
  alone.
- An agent can save the attachments of messages opened to it to a file —
  the journal names each one. Searching all folders at once is for an
  agent that has the whole mailbox; spam and trash are not searched.
- The bot marked "xFloat notifications" is never given to agents: you
  confirm access through it.

### AI — what AI agents can use

- **"Connect an AI agent"** connects xFloat to Claude Code (and to Claude
  Desktop if it is installed).
- **"Waiting for you"** — an agent asks for access or confirmation. Answer
  "Grant…", "Allow" or "Decline". Granting needs PIN and touch: you choose
  which records are visible, for how long, and whether values may be shown.
- **"Agents"** — who got what. **"Revoke"** closes access.
- On a Mac the Claude app is one agent: grant access to one chat and all
  its chats have it ("Claude · all chats"); "Revoke" closes it for all of
  them too. Restarting Claude keeps the access, restarting or updating
  xFloat resets it. The journal says which chat an action came from;
  for commands on servers, see the login line.
- **"Journal"** — what was given, to whom and when.
- An agent uses a secret (signs in to a server, runs a command), but does
  not see the password itself unless you allowed showing it.
- **Server pass.** Together with a "one touch" grant (the same as "Full
  access") the key signs a temporary pass for the agent. With it the
  agent's plain `ssh` signs in to the servers from the granted records by
  itself — no PIN and no touches until you revoke the access. The agent's
  line shows "server pass". Revoke the access and the pass is destroyed
  and the sessions it opened are closed. The pass lives only in xFloat's
  memory: the agent never receives it and cannot hand it to another
  server or another program.
- For a server to accept the pass, its `authorized_keys` has a
  `cert-authority` line with your key and the name of this login next to
  the key itself. xFloat adds it on the agent's first
  visit (by the key or by the record's password) and when it deploys the
  key to a server; it leaves network gear alone and does not bring back a
  line you removed. In
  the server's key list it is marked "agent pass". The pass covers only
  the logins of the granted access: other servers will not accept it. A
  server record added after the grant gets into the pass with the next
  grant. Where the pass is not supported, xFloat opens the connection and
  types the record's password itself.

### Web, Servers, Remote desktops, Folders, API and databases — logins by type

- Not service cards here but single logins: address, user name and a
  button. The full card is in "Secrets".
- The tab shows up once the Vault has at least one login of this kind.
  "Servers" is always shown.
- The main button is **"Sign in"**; for tokens, databases and logins
  without an address it is **"Copy"**. Next to it: copy the password,
  "Share", "Edit".
- What to open with (terminal, RDP client, file manager, Winbox) —
  "Settings" → "This computer" → "How to open". The password is not typed
  into other programs' windows by itself: where the client cannot take it
  another way, it goes to the clipboard.

### Servers — SSH devices

- **"Add"** adds a device: address, user and password. The password is
  needed once and is not stored.
- Chips show how we sign in: "Password", "Key added", "Key only", "Key
  refused". Tap a chip to keep only those.
- **"Check access"** tries to sign in to every device; the result is in
  each row.
- In the row menu: "Deploy my key", "Disable password login" (it checks the
  key login first), "Access" — whose keys the device lets in.
- At the bottom, **"Playbook catalog"** — 16 ready playbooks: first-time
  setup, SSH protection, firewall, fail2ban, updates, restic backups,
  WireGuard and others. First **"Preview"** — it changes nothing, then
  **"Apply"**.

### Keys — your key, backup key, recovery code

- Each connected key is one row: which one is in use, which is the backup
  and when it was last merged. "Change the PIN" is on the key in use,
  "Update" is on the backup (it brings in the latest changes). Click the
  row ("details") for the key's properties and its other actions.
- Below is the "What you can do" list, one row per task:
  - **"Set up a backup key"** — a second key with the same Vault.
  - **"Recovery code on paper"** — 24 words, write them down on paper. The
    row shows whether the code is written down; once it is, the row opens
    a check that changes nothing.
  - **"Merge two keys"**, **"Move to another key"**, **"Set up a new
    key"** (it will be erased); on a Mac, **"macOS login with the key
    only"** (the order — [runbook-smartcard-only.en.md](runbook-smartcard-only.en.md)).
- **"Key lost"** is the last row, in red; see [section 8](#8-if-something-is-wrong).

### People — who you shared what with

- **"New person"** — a card: name, position, mail, Telegram, SSH key.
- **"Share"**: pick records and a way to send. The file goes one way, its
  password (12 words) another. You can also skip sending — "Save as a
  file".
- **"Server access"** — let the person onto servers with their SSH key.
- **"Journal"** — what went to whom and when. No passwords in it.

### Exchange — sync, moving, accepting a file

- **Git sync** runs by itself: an edit goes out in about 2 seconds, new
  changes are fetched on unlock and every 5 minutes. The server sees only
  ciphertext.
- **"Set up git"** — repository address and token. **"Sync"** — run it now.
- If a record was changed differently in two places, **"Sync conflicts"**
  appears. "Resolve" shows where the other version is from (git, a key and
  its number, a transfer file), when each was edited and how they differ.
  Pick "Keep this one" or take the other.
- A deleted record is deleted on the other computers too.
- **"Move to another machine"**: "Export" packs the whole Vault into one
  file, "Import" takes such a file. Only the same key opens it.
- **"Accept a file"** — when someone sent you a .xfs file and a 12-word
  password.

What sync carries: records, playbooks, the run log, servers, categories,
folders, "How to open", the second channel. What **does not travel**:
theme, scale, language and the settings of this computer.

### Password rotation — what is overdue for a change

- At the top are passwords that have not changed for a long time.
- **"Rotate"** on a site: xFloat makes a new password and puts it on the
  clipboard, keeping the previous one. Change it on the site and press "New
  one works" or "Restore previous".
- Servers (Linux, PostgreSQL, Forgejo, Proxmox, Windows) have **"Change on
  the server"**: xFloat changes the password itself and checks the login
  with the new one.
- Tokens: "Paste new", then "New one works". Until then you can "Roll
  back".
- After a key is lost, the list of what to change shows up here too.

### Settings

- **"Readiness"** — what is set up and what is not. Tap an item to see what
  to do. "Optional" items can be hidden with "Hide".
- **"Sign-in and protection"** — "Lock after idle", "Lock when the key is
  removed", on a Mac "Touch ID instead of the PIN".
- **"Confirmation"** — "Touch for critical secrets", "Presence code",
  "Second channel — Telegram" (see [section 6](#6-confirmation-touch-code-telegram)).
- **"Key"** — which key we work with, "Open the window when a key is
  inserted".
- **"This computer"** — "How to open", "Appearance", "Reminders" and "What
  to show".
- **"Service"** — "Updates", "Usage log", "Maintenance".
  A failure in the log has two different words: "ERROR" — xFloat did its
  part, but the command, the server or the network failed; "DENIED" —
  xFloat itself or you refused. The "Refusals" filter shows refusals only.

## 4. Tray icon

- The icon menu shows whether the Vault is open, whether the key is in, and
  when the last sync was.
- "Sync now" — do not wait for the next sync.
- "Lock" or "Unlock…", "Show window".
- The "The key asks for the PIN" notification — the link to the key was
  interrupted (the computer slept, another program took it) and the PIN
  check on the key was reset. The Vault is open, but sync and SSH key login
  are waiting: open the window and press "PIN needed". Sync resumes by
  itself.
- The "An agent is waiting for the PIN" notification — an AI agent with
  granted access needs the Vault open. It comes once, until the next
  unlock.
- A closed window folds into the icon and the service keeps running. To
  turn everything off — "Stop the service and quit".

## 5. Browser extension

Works in Chrome, Chromium, Edge, Brave and Firefox. How to install —
[SETUP.en.md](SETUP.en.md#10-browser-extension).

The extension's own buttons are in Russian only for now; their names are
given in brackets.

- An xFloat icon appears in sign-in fields. Click it and pick a record for
  this site.
- The extension window has the records for this site («Для этого сайта»)
  and all records with search («Все записи»). Its fill button («Вставить»)
  fills the fields; copy and 2FA code work as in the app.
- It can make up a password for sign-up and password-change forms
  («Придумать пароль»).
- After you sign in or sign up, it offers to save the password in xFloat
  («Сохранить в xFloat?»). A new record goes to the Inbox folder
  («Входящие»).
- While the Vault is locked, the extension offers to unlock it. **The PIN
  is typed into a system window, not into the browser.**
- When the key is pulled out, the browser signs out of sites from the
  Vault — the auto sign-out switch («Автовыход при извлечении ключа») is in
  the extension settings.

## 6. Confirmation: touch, code, Telegram

A critical record is given out only if it is proven that you are nearby.
The ways, in order:

1. **Touching the key** — if touch is on for the key. The fastest.
2. **Confirmation through Telegram** — the bot sends a question, you answer
   from your phone. It waits one minute. If you press "Decline", the Vault
   locks at once: it means the request was not yours.
3. **Presence code** — a six-digit code from an authenticator app. Works
   without network. It is set up in "Settings" → "Confirmation": a QR code
   appears.

A Rutoken has no button — it needs way 2 or 3. If no way is set up, a
critical record is protected only by the PIN, and the window says so
plainly.

The Telegram bot also sends notifications about Vault events. Messages
contain no secret values.

## 7. Do not lose access

> **The main thing.** The Vault is opened **only by the key** (or by the
> 24-word recovery code). A copy in git or on disk is ciphertext; it cannot
> be read without the key. If you lose your only key and did not set up a
> recovery code, **the Vault cannot be recovered**.

- **Backup key** — a second YubiKey or Rutoken with the same Vault. The
  keys are equal: any of them can open the Vault.
- **Recovery code** — 24 words on paper, checked by typing them back. It
  opens the Vault without the key. Do not keep it next to the key.
- **Moving by file** and **git sync** carry ciphertext — they do not replace
  a backup key or a recovery code.
- If you lost one key, set up a new one from the remaining key right away
  and change the passwords from the list in "Password rotation".

## 8. If something is wrong

- First open "Settings" → **"Readiness"**: it shows what is not set up and
  what to do about it.
- **"The service is not running"** — press "Start the service" on the same
  screen.
- **The key is not seen** — pull it out and insert it again; check that a
  virtual machine has not taken it. USB hubs sometimes lose keys — plug it
  into the computer itself.
- A detailed check — "Settings" → "Service" → "Maintenance" →
  "Diagnostics".
- **A key is lost:** open the Vault with the backup key, then "Keys" →
  "Key lost" → "Reissue". The lost key will open nothing new, but whatever
  was already on it must be changed on the services themselves — the list
  shows up in "Password rotation".
- Without a backup key and a recovery code, losing the key means losing the
  whole Vault. Set them up in advance on the "Keys" tab.
- Service log: Linux — `journalctl --user -u secrets-yubikey`,
  Windows — `%LOCALAPPDATA%\xFloat\daemon.log`.
