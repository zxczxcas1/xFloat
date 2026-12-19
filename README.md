# xFloat

**English** · [Русский](README.ru.md)

**Passwords that open only with a hardware key — for your bank, your family
and your servers. AI agents can use them, but never see them.**

<p align="center"><img src="docs/img/tour/hero.en.webp" alt="xFloat: insert the key, sign in in one click, AI agents, servers, sync" width="880"></p>

xFloat keeps every password, 2FA code and SSH key encrypted on a YubiKey 5
or a Rutoken ECP. Pull the key out — the vault is locked and nothing is
left on the computer. Runs on macOS, Linux and Windows; open source
(AGPL-3.0).

Website and downloads: **[xfloat.code-nox.com](https://xfloat.code-nox.com)**.

## Highlights

- **One click — and you are in.** «Sign in» opens the right program already
  signed in: browser with the form filled and sent, SSH terminal, Remote
  Desktop, SMB share, SFTP, Winbox. Nothing to copy or paste.
- **AI agents use secrets but never see them.** Claude Code and others
  sign in to servers, run commands, read mail and Telegram through
  xFloat — the password itself never reaches the agent. Access is only
  what you granted, for a set time, and every action is in your journal.
- **Pull the key — and you are signed out.** Sessions of your sites are
  dropped the moment the key leaves the computer.
- **Critical secrets need a touch** of the key (or a «yes» from your phone
  in Telegram) every time.
- **Password health check:** weak, reused, leaked (checked privately
  against known breaches) and long-unchanged passwords, with change-by
  dates and reminders.
- **API tokens checked for life.** Cloudflare, GitHub, Forgejo and
  Telegram tokens are checked once a day: green icon — works, red — dead;
  a dead one also shows in the tray and in «Readiness». Each token keeps
  its expiry date and a «Where used» note.
- **Passwords change in one click** on Linux, PostgreSQL, Forgejo, Proxmox
  and Windows — the new one is checked before the old one is dropped.
- **«Check access»** shows which server passwords and keys still let you in.
- **16 server playbooks** — setup, firewall, SSH hardening, backups,
  WireGuard: «Preview», then «Apply», or on a schedule.
- **Colleague access to a server with their own key**, revoked in one click.
- **Passkeys and 2FA codes** in the same vault.
- **Never lose access:** a backup key and a 24-word recovery code; sync
  between computers through your own git, encrypted end to end.

## Why xFloat

How it differs from a regular password manager:

- **Secrets live on a hardware key, not in a cloud or in a file on disk.**
  The encryption key cannot be extracted from the device. There is no
  master password to spy on or guess: the PIN gets three attempts on the
  key itself.
- **Critical secrets need a touch.** A password for a production server or
  a bank is released anew every time, after the PIN and a touch of the key
  (or a "yes" from your phone). A program on an infected computer cannot
  touch the key.
- **AI agents work through granted access.** An agent gets only the
  records you chose, and only for a set time. It uses a secret — signs in
  to a server, runs a command — but does not see the password itself.
  Every action goes to the journal.
- **Sync goes through your own git.** There is no server of ours. The
  repository holds only ciphertext, and only your key opens it.

## Screenshots

| | | | |
|:-:|:-:|:-:|:-:|
| <a href="https://xfloat.code-nox.com/screens?lang=en#1"><img src="docs/img/screens/01-secrets.en.jpg" width="200" alt="Secrets"></a><br><sub>Secrets</sub> | <a href="https://xfloat.code-nox.com/screens?lang=en#2"><img src="docs/img/screens/02-record.en.jpg" width="200" alt="A record"></a><br><sub>A record</sub> | <a href="https://xfloat.code-nox.com/screens?lang=en#3"><img src="docs/img/screens/09-touch.en.jpg" width="200" alt="Key touch"></a><br><sub>Key touch</sub> | <a href="https://xfloat.code-nox.com/screens?lang=en#4"><img src="docs/img/screens/03-servers.en.jpg" width="200" alt="Servers"></a><br><sub>Servers</sub> |
| <a href="https://xfloat.code-nox.com/screens?lang=en#5"><img src="docs/img/screens/04-ai.en.jpg" width="200" alt="AI agents"></a><br><sub>AI agents</sub> | <a href="https://xfloat.code-nox.com/screens?lang=en#6"><img src="docs/img/screens/11-ai-journal.en.jpg" width="200" alt="Agent journal"></a><br><sub>Agent journal</sub> | <a href="https://xfloat.code-nox.com/screens?lang=en#7"><img src="docs/img/screens/05-comm.en.jpg" width="200" alt="Telegram and mail"></a><br><sub>Telegram and mail</sub> | <a href="https://xfloat.code-nox.com/screens?lang=en#8"><img src="docs/img/screens/06-keys.en.jpg" width="200" alt="Keys"></a><br><sub>Keys</sub> |
| <a href="https://xfloat.code-nox.com/screens?lang=en#9"><img src="docs/img/screens/07-sync.en.jpg" width="200" alt="Sync"></a><br><sub>Sync</sub> | <a href="https://xfloat.code-nox.com/screens?lang=en#10"><img src="docs/img/screens/08-readiness.en.jpg" width="200" alt="Readiness"></a><br><sub>Readiness</sub> | <a href="https://xfloat.code-nox.com/screens?lang=en#11"><img src="docs/img/screens/12-sync-setup.en.jpg" width="200" alt="Git setup"></a><br><sub>Git setup</sub> | <a href="https://xfloat.code-nox.com/screens?lang=en#12"><img src="docs/img/screens/10-help.en.jpg" width="200" alt="Help"></a><br><sub>Help</sub> |
| <a href="https://xfloat.code-nox.com/screens?lang=en#13"><img src="docs/img/screens/13-secrets-light.en.jpg" width="200" alt="Light theme"></a><br><sub>Light theme</sub> | <a href="https://xfloat.code-nox.com/screens?lang=en#14"><img src="docs/img/screens/14-secrets-narrow.en.jpg" width="200" alt="Narrow window"></a><br><sub>Narrow window</sub> | <a href="https://xfloat.code-nox.com/screens?lang=en#15"><img src="docs/img/screens/15-record-narrow.en.jpg" width="200" alt="Record, narrow"></a><br><sub>Record, narrow</sub> | <a href="https://xfloat.code-nox.com/screens?lang=en#16"><img src="docs/img/screens/16-keys-narrow.en.jpg" width="200" alt="Keys, narrow"></a><br><sub>Keys, narrow</sub> |

Click a screenshot to open the gallery with arrows · all files: [docs/img/screens](docs/img/screens/) · in Russian: [README.ru.md](README.ru.md)

## What it does

- **Stores secrets** — passwords, tokens, 2FA codes, passkeys, SSH keys
  and e-signature files (.p12). The vault is kept encrypted on the key.
- **Two levels of records.** A regular record is given out at once while
  the vault is open. A critical one needs the PIN and a key touch every
  time.
- **Fills passwords in the browser** — an extension for Chrome, Chromium,
  Edge, Brave and Firefox. The PIN never goes into the browser.
  «Settings → Browsers» shows which browsers are connected and offers an
  update when the extension is out of date.
- **Copies to the clipboard** — the clipboard clears itself after 25
  seconds.
- **Signs you in to servers over SSH** — its own ssh-agent; the key lives
  inside the hardware key and never leaves it. "Open" buttons: browser,
  terminal, SFTP, SMB, RDP, Winbox.
- **Sets up servers** — 16 ready Ansible playbooks: initial setup,
  firewall, SSH hardening, fail2ban, restic backups, WireGuard and more.
  First "Preview", then "Apply".
- **Rotates passwords** — due dates, reminders, automatic change on Linux,
  PostgreSQL, Forgejo, Proxmox and Windows.
- **Lets AI agents in** (Claude Code and others, over MCP) — only to what
  you allowed, for a set time, with the PIN and a touch when you grant
  access. The agent uses secrets but does not see them. Every action goes
  to the journal.
- **Communication** — Telegram (confirming critical access from your
  phone, your chats for agents), mail over IMAP/SMTP and Exchange, Google
  (Gmail, Drive, Docs, Sheets, Calendar).
- **Shares access** — an encrypted file by one channel, a 12-word
  password by another.
- **Keeps you from losing access** — a backup key and a 24-word recovery
  code.
- **Syncs computers** — through your private git; the server sees only
  ciphertext.
- **Keeps a journal** — what was given out, when and to whom. Secret
  values never go into the journal.
- **Updates itself** — installs only versions signed with the owner's key.

## How it works

```mermaid
flowchart LR
    key["Hardware key<br/>YubiKey or Rutoken<br/>Vault: AES-256-GCM"]
    svc["xFloat service<br/>on the computer"]
    app["xFloat window"]
    ext["Browser extension"]
    ai["AI agents (MCP)"]
    ssh["ssh, git, servers"]
    git[("Your private git<br/>AES-256-GCM ciphertext only")]
    tg["Telegram and mail"]

    key <-- "PIN and touch<br/>ECDH P-384 / GOST VKO" --> svc
    svc <--> app
    svc <-- "bridge" --> ext
    svc <-- "granted access" --> ai
    svc <-- "ssh-agent" --> ssh
    svc <-- "sync" --> git
    svc <--> tg
```

The main points:

- The key to the vault is locked inside the hardware key and cannot be
  extracted. Only the inserted key and its PIN can open the vault (or the
  24-word recovery code).
- All the work is done by the **service** — a background program on the
  computer. The window, the extension and agents only ask it. The service
  itself puts the password on the clipboard — the window never sees it.
- The vault locks itself: when the key is pulled out or after 10 minutes
  idle (the period can be changed in settings).

### Encryption

| What | Protected by |
|---|---|
| Vault records | **AES-256-GCM**. Two data keys: a regular one for the whole Vault and a critical one — a second layer on critical records; it is never kept in memory and is recovered from the key for every request |
| Data keys | Wrapped by a key that never leaves the device. YubiKey — **ECDH P-384** in slot 9D (PIN every time, touch). Rutoken — **GOST R 34.10-2012 (512-bit), VKO**. **HKDF-SHA-256** derives separate wrapping keys for the regular and the critical key from the shared secret |
| Recovery code | 24 words (256 bits) → **Argon2id** (256 MB of memory, 3 passes) → wrapping key |
| Sync | git only receives AES-256-GCM ciphertext; the server cannot see the contents |
| Sharing records | A file under **AES-256-GCM**, key from Argon2id over 12 words; the file and the words go through different channels |
| Updates | **Ed25519** signature (SSHSIG) by the owner's key + **SHA-256** and size of every file |

No home-made cryptography: only the open-source RustCrypto libraries.

In detail, with diagrams — [docs/how-it-works.en.md](docs/how-it-works.en.md).

## Installation

Download from **[xfloat.code-nox.com](https://xfloat.code-nox.com)**: the
site serves the latest signed version. The same files are on the
[releases page](https://github.com/zxczxcas1/xFloat/releases).
Nothing needs to be built: the service installs itself on the first launch
of the window.

### Where it runs

| System | Version | Note |
|---|---|---|
| macOS | 12 and newer | Apple Silicon only (M1 and newer) |
| Ubuntu | 24.04 and newer | 22.04 won't work: the service needs glibc 2.39 |
| Linux Mint, Pop!_OS | 22 / 24.04 and newer | based on Ubuntu 24.04 |
| Debian | 13 and newer | |
| Fedora | 40 and newer | |
| RHEL and relatives | 10 and newer | |
| Windows | 10 and 11, 64-bit | |

### Which keys work

| Key | Works | Where |
|---|---|---|
| YubiKey 5 (5 NFC, 5C, 5C NFC, 5Ci, 5 Nano) | yes | everywhere |
| Rutoken ECP 2.0 and 3.0 | yes | Linux and Windows (on a Mac — YubiKey only) |
| YubiKey Security Key, YubiKey Bio | **no** | they have no PIV, only website sign-in (FIDO) |

### macOS

1. Unzip `xFloat-<version>-macos.zip`.
2. Move `xFloat.app` to Applications **before the first launch**.
3. Remove the quarantine flag — the build is signed without an Apple
   Developer ID:
   ```
   xattr -dr com.apple.quarantine /Applications/xFloat.app
   ```
   Without the terminal: open the app, then "System Settings → Privacy &
   Security" → "Open Anyway".
4. Open xFloat. The window installs the service and asks you to insert
   the key.

Updates on a Mac are manual: the app tells you about a new version, the
file is on the website.

### Linux

```
sudo apt install ./xfloat_<version>_amd64.deb     # Ubuntu, Debian, Mint, Pop!_OS
sudo dnf install ./xfloat-<version>-1.x86_64.rpm  # Fedora, RHEL
```

Open **xFloat** from the applications menu — the service starts by itself.
The package pulls in the smart card service (`pcscd`) and the `ccid`
driver. A Rutoken also needs the Rutoken drivers from the Aktiv website.

Updates: "Settings → Updates" → download and install. The package is
checked against the owner's signature; the system asks for the
administrator password.

### Windows 10 and 11

Run `xFloat-Setup-<version>-x64.exe`. Administrator rights are not needed:
the program installs into your profile. The installer is not signed by
Microsoft, so SmartScreen says "Unknown publisher" → "More info" → "Run
anyway". A Rutoken needs the Rutoken drivers for Windows.

Updates install themselves while the vault is locked — signed ones only.

### First launch

1. Insert the key. The window offers a wizard: your own PIN, PUK and
   management key.
2. Write down the **24-word recovery code** on paper. Without it and
   without a second key, losing the key means losing all records.
3. Browser extension: "Settings → Browsers" shows a button for your
   browser.

Step by step, with sync, Telegram and the extension —
[docs/user/SETUP.en.md](docs/user/SETUP.en.md).

### Build from source

```
bash scripts/build-mac.sh     # macOS: service, window and extension in one bundle
scripts/install-linux.sh      # Linux: dependencies
scripts/build-linux.sh        # Linux: service packages
scripts/build-linux-gui.sh    # Linux: window packages
```

## Documentation

Full index — **[docs/README.en.md](docs/README.en.md)**. The most useful:

| Document | What |
|---|---|
| [docs/user/SETUP.en.md](docs/user/SETUP.en.md) | installation and setup, step by step |
| [docs/user/USER-GUIDE.en.md](docs/user/USER-GUIDE.en.md) | how to use it: sections, buttons, common questions |
| [docs/how-it-works.en.md](docs/how-it-works.en.md) | how it works, with diagrams |

Changes by version — [CHANGELOG.md](CHANGELOG.md). Reporting a
vulnerability — [SECURITY.md](SECURITY.md).

## License

The xFloat core is licensed under the [GNU AGPL-3.0](LICENSE).

Companies that need a commercial license (to embed xFloat in a closed
product) or the upcoming features for teams — write to
[xfloat@code-nox.com](mailto:xfloat@code-nox.com).

Website: [xfloat.code-nox.com](https://xfloat.code-nox.com).
