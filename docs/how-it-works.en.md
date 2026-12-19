# How xFloat works

[Русский](how-it-works.md) · **English**

An overview in plain words. Every statement was checked against the code on
18.12.2026. The file in brackets is where it is done (`rust/agent/src/…`
unless stated otherwise).

## Table of contents

- [In short](#in-short)
- [What it is made of](#what-it-is-made-of)
- [Where the Vault is stored and what protects it](#where-the-vault-is-stored-and-what-protects-it)
- [Unlock and auto-lock](#unlock-and-auto-lock)
- [Getting a secret](#getting-a-secret)
- [Backup key and recovery code](#backup-key-and-recovery-code)
- [Sync via git](#sync-via-git)
- [AI agent access (MCP)](#ai-agent-access-mcp)
- [Browser extension and bridge](#browser-extension-and-bridge)
- [Telegram, mail, Google](#telegram-mail-google)
- [Updates](#updates)
- [Who can talk to the service](#who-can-talk-to-the-service)
- [What is stored where on disk](#what-is-stored-where-on-disk)
- [Known limits](#known-limits)

## In short

- Records are stored encrypted **on the hardware key itself** (YubiKey or
  Rutoken). The key that encrypts them is in turn protected by a key that
  cannot be extracted from the device.
- A **service** (Rust) runs on the computer. Only the service talks to the
  key, keeps the open Vault in memory and hands out secrets.
- The app window, the browser extension, AI agents and the terminal are
  **clients of the service**. The service answers each of them differently:
  the window gets everything, the extension gets only what autofill needs,
  an agent gets only what it was granted.

## What it is made of

```mermaid
flowchart TB
    subgraph dev["Hardware key"]
        vault["Vault: ciphertext"]
        slot["Vault private key<br/>(not extractable)"]
        sshk["SSH key (slot 9A)"]
    end

    subgraph pc["Computer"]
        svc["xFloat service (rust/agent)<br/>Vault in memory while open"]
        app["App window (app/, Flutter)"]
        nm["Browser bridge<br/>(same agent binary)"]
        mcp["MCP server for AI<br/>(agent mcp)"]
        sshag["Service ssh-agent"]
    end

    ext["Browser extension (extension/)"]
    claude["AI agent: Claude Code and others"]
    git[("Your git: workspace.xfb,<br/>ciphertext only")]
    tg["Telegram"]
    mail["Mail, Google"]
    rel["Releases: signed packages"]

    dev <-- "PC/SC or PKCS#11" --> svc
    app <-- "socket" --> svc
    ext <-- "native messaging" --> nm
    nm <-- "socket" --> svc
    claude <-- "stdio" --> mcp
    mcp <-- "socket" --> svc
    sshag --- svc
    svc <--> git
    svc <--> tg
    svc <--> mail
    svc -- "check once a day" --> rel
```

| Part | Where in the repository | What it does |
|---|---|---|
| Service | `rust/agent/src/` (`daemon.rs`) | talks to the key, encrypts, hands out secrets, syncs, keeps the journal |
| App window | `app/` | the interface; secrets do not enter it, except for an explicit "Show" |
| Browser bridge | the same `agent` binary, native messaging mode (`nmhost.rs`, `browser.rs`) | passes extension requests to the service |
| MCP | the same binary, `agent mcp` (`mcp.rs`) | `xfloat_*` tools for AI agents |
| Extension | `extension/` | finds fields on the page and fills in the login and password; see [extension/README.md](../extension/README.md) |
| Safari | `safari/` | wrapper for Safari; not built and not tested |
| Website | [xfloat.code-nox.com](https://xfloat.code-nox.com) (the site code is not part of this repository) | landing page, download of the latest signed release, the "Copy password" page |
| Build | `scripts/` | building packages for macOS, Linux and Windows |

How the service starts: macOS — LaunchAgent `com.code-nox.secrets-yubikey`,
Linux — systemd user unit `secrets-yubikey.service`, Windows — autostart via
`HKCU\…\CurrentVersion\Run` (`launchd.rs`). The app window installs the
service by itself on first launch.

## Where the Vault is stored and what protects it

**Where.** The Vault is one encrypted block on the hardware key: a header and
parts of ciphertext (on YubiKey — up to 15 parts of 3000 bytes, `token.rs`,
`vault.rs`). Records are compressed (brotli) before encryption. On the
computer, the Vault exists in plain form only in the service's memory, while
it is open.

A copy of the ciphertext outside the key (file `vault-backup.bin`,
`recovery.rs`) exists in two cases:

- a recovery code is set up;
- a backup key is set up in "access only" mode: it holds only the
  wrappings, and the Vault itself is this file (see below).

**What protects it.** Two data encryption keys (DEK), both AES-256-GCM:

| Key | What it protects | Where it lives |
|---|---|---|
| **regular** | the whole Vault, including names and logins | in the service's memory while the Vault is open |
| **critical** | a second layer on critical records: their passwords, SSH keys, digital signature files | nowhere; it is recovered from the key again for every request |

Both DEKs are wrapped with a key that lives inside the device (`wrap.rs`):

- **YubiKey** — slot 9D, ECDH key agreement on the **P-384** curve. The slot
  is created with the "PIN every time" policy. Touch is turned on in the
  setup wizard.
- **Rutoken** — **GOST R 34.10-2012 (512)** key agreement, VKO.
- Old P-256 and RSA-2048 keys are read only. New keys are not created on
  them.

HKDF derives two different wrapping keys from the shared secret — one for the
regular DEK and one for the critical DEK. So the regular key in memory does
not open critical records.

**What is visible without a PIN.** The header and the public part of the key
can be read without a PIN — this is how PIV works. It is ciphertext: without
the PIN and the key agreement on the device itself it gives nothing, and the
PIN allows three attempts.

**Levels.** The level is set for each login of a record separately
(`vault.rs`, field `tier`): "regular" or "critical". In one record the web
login can be regular, while SSH to a production server is critical. A
digital signature file is always under the critical key.

## Unlock and auto-lock

**Unlock** (`daemon.rs`, `unlock`):

1. You enter the PIN in the app window.
2. The service checks the PIN on the key and asks the key to do the key
   agreement. If touch is on, the key blinks and you need to touch it.
3. From the answer the service gets both DEKs, decrypts the Vault and keeps
   in memory **only the regular DEK** and the Vault itself. The critical DEK
   is wiped right away.

**The Vault locks by itself:**

| When | Default | Where to set it |
|---|---|---|
| no activity for N minutes | 10 minutes, can be from 1 minute to 8 hours | "Settings", `idle_minutes` |
| the key was removed | on | "Settings", `lock_on_removal` |
| "Decline" was pressed in Telegram on a request for a secret | always | — |
| the "Lock" button | — | app window, tray icon menu |

Before locking, the service pushes unsent edits to git. If the key was
removed and the edits did not go out, you get the notification "Edits not
sent".

On lock, the Vault, the regular DEK and the Telegram bot token are removed
from memory, and handed-out digital signature files are deleted.
Access granted to AI **is not cut off**: the service keeps for the agent a
copy of only those records that are in its scope, until the end of the term
(`ai_freeze`), and reports this in Telegram.

## Getting a secret

**Regular record.** If the Vault is open, the service returns the value at
once, without going to the key. "Copy" puts the value on the clipboard —
the service does it itself, the value does not pass through the app window.
After 25 seconds the clipboard is cleared, if this secret is still there
(`daemon.rs`, `clip_for_25s`). "Show" — the value is on screen for 15
seconds.

**Critical record.** Every time — proof of presence, the PIN and a request
to the key:

```mermaid
sequenceDiagram
    actor U as You
    participant W as xFloat window
    participant S as Service
    participant T as Telegram
    participant K as Hardware key

    U->>W: “Copy” on a critical record
    W->>S: get the record
    S->>S: login level is critical
    alt the key has no touch (Rutoken) or it is off
        S->>T: “Show the secret …?”
        T-->>S: “Yes” from the phone
        Note over S,T: no Telegram — code from the authenticator
    end
    S-->>W: PIN needed
    U->>W: PIN
    W->>S: get the record + PIN
    S->>K: check PIN, do key agreement
    K-->>U: blinks
    U->>K: touch
    K-->>S: shared secret
    S->>S: critical DEK → decrypt the value
    S->>S: to clipboard for 25 s, event to journal
    S-->>W: copied
```

What proves presence (`presence.rs`), in order:

1. **Touching the key** — if touch is on for the key. It is not asked
   separately: the key asks for touch itself during key agreement.
2. **Confirmation in Telegram** — if a second channel is set up. We wait 60
   seconds. "Decline" locks the Vault.
3. **Code from an authenticator** (TOTP) — works without network. The code's
   secret is protected by the critical key, and no command gives it out.
4. **Nothing** — then a critical record is protected only by the PIN. The app
   window shows this as weakened protection, and the journal records what
   happened.

The same proof is needed to hand out a digital signature file (for 10
minutes) and to lower a record's level from critical to regular.

## Backup key and recovery code

Both work the same way: each is one more "recipient" of the same two DEKs.
There is no spare Vault with different contents.

```mermaid
flowchart LR
    dek["Regular and critical DEK"]
    k1["Main key"]
    k2["Backup key<br/>YubiKey or Rutoken"]
    code["Recovery code<br/>24 words on paper"]
    dek -- "wrapping" --> k1
    dek -- "wrapping" --> k2
    dek -- "wrapping via Argon2id" --> code
```

- **Backup key** (`backup.rs`). The second device gets its own private key
  and wrappings of the same DEKs. Options: **mirror** (full Vault on board)
  or **access only** (only the wrappings; the Vault itself is a file on the
  computer). The device type does not have to match: a Rutoken can back up
  a YubiKey, and the other way round. The keys are equal — any of them can
  open the Vault.
- **Recovery code** (`recovery.rs`). 24 words (256 bits). From them Argon2id
  (256 MB of memory, 3 passes) derives a key that wraps the same DEKs. The
  words are shown once and are checked by typing them back. So that the code
  helps when you lose your only key, a copy of the ciphertext,
  `vault-backup.bin`, is kept next to the settings — it is updated on every
  Vault write.
- A lost key cannot be revoked: there is no way to reach it. The protection
  is the PIN with three attempts and changing the passwords it gave access
  to.

## Sync via git

Sync carries the **workspace** between computers: the Vault, playbooks, the
run log and shared settings (servers, categories, tags, "how to open", the
second channel). Theme, scale, language and this computer's policies never
travel (`gitsync.rs`, `bundle.rs`).

The repository holds one file — `workspace.xfb`, encrypted with the regular
DEK. The git server sees only ciphertext. The repository access token is a
regular Vault record. The service passes it to git through an environment
variable; it does not reach the disk or the command line.

**When it runs** (turned on by the "Automatic" checkbox, `daemon.rs`):

| Event | What it does |
|---|---|
| Vault edit | pushes after about 2 seconds (in a batch) |
| the Vault was just opened | pulls fresh data right away |
| the computer woke up | pulls fresh data right away |
| every 5 minutes while the Vault is open | pulls fresh data |
| error | retry after 1, 2, 4, then every 5 minutes |
| the "Sync" button | right away |

Sync does not need a touch: the regular DEK is already in memory.

```mermaid
flowchart TD
    start(["Edit, timer or button"]) --> clone["Fresh clone of the repository<br/>into a temporary folder"]
    clone --> has{"Is the file in the repository?"}
    has -- "no" --> pack
    has -- "yes" --> dec["Decrypt with the regular DEK"]
    dec -- "does not decrypt" --> reset["Error: the file is under old keys.<br/>Button “Overwrite the repository”"]
    dec --> merge["Merge record by record"]
    merge --> rule{"For each record:<br/>revision here and there"}
    rule -- "there is newer" --> take["Take theirs"]
    rule -- "here is newer" --> keep["Keep ours"]
    rule -- "equal, content differs" --> conf["Conflict: ours stays,<br/>theirs goes to “Sync conflicts”"]
    take --> save
    keep --> save
    conf --> save
    save["Write the merged Vault to the key"] --> pack["Build the workspace file"]
    pack --> same{"Different from what<br/>is in the repository?"}
    same -- "yes" --> push["Encrypt and push"]
    same -- "no" --> done(["Done"])
    push --> done
```

Merge rules (`vault.rs`, `Vault::merge`):

- **Record revision** — the latest of three: when the record was edited
  (field `mtime`), when its secret was changed (`changed`) and when the
  password of any of its logins was changed.
- **Conflict** — the same revision and different content. It is not
  resolved automatically. The panel shows where the other version came from
  (`git:<computer name>`), when each was edited and how they differ: login,
  address, folder, level, "password set / empty / different". The passwords
  themselves are not shown.
- **Deletion** reaches other computers: a deleted record leaves a
  "tombstone" for six months. A record created again after the deletion
  wins over the tombstone.
- **Playbooks** — if they differ, the version from the repository is taken.
  **Run log** — union.
- Push happens only if something changed after the merge.

The repository address can only be `https`, `http`, `ssh`, `git` or `file`.
Addresses like `user@host:` and `ext::` are not accepted (`gitsync.rs`,
`check_url`).

## AI agent access (MCP)

An AI agent (Claude Code and others) connects xFloat as an MCP server:
`agent mcp`, communication over stdio. The main rule (`mcp.rs`): everything
a tool returns goes into the conversation with the model. So by default a
secret is **used** inside xFloat, and only the result goes out.

| Tool | What it does |
|---|---|
| `xfloat_ssh` | a command on a server: the service logs in (with the record's key or password), the agent sees the output |
| `xfloat_connect` | opens a persistent SSH connection and gives the agent a host name for plain `ssh`, `scp`, `rsync`, `git`. One login, then no touches. Revocation or the end of the term closes the connection. Not on Windows |
| `xfloat_run` | a local command with secrets in environment variables; the values are removed from the output |
| `xfloat_reveal` | shows a value — only if the owner allowed showing, and each time with PIN and touch |
| `xfloat_tg_*`, `xfloat_mail_*`, `xfloat_gmail` and others | Telegram, mail, Google — as separate grants |

```mermaid
sequenceDiagram
    actor U as Owner
    participant A as AI agent
    participant M as agent mcp
    participant S as Service
    participant W as xFloat window
    participant K as Hardware key

    A->>M: xfloat_request_access
    M->>S: access request
    S->>W: “An agent asks for access” (AI tab)
    U->>W: scope, term, flags
    W->>S: grant
    S->>U: PIN
    S->>K: check PIN, do key agreement
    U->>K: touch
    S->>S: access bound to the MCP process
    S-->>W: granted, notification in Telegram
    A->>M: xfloat_ssh, xfloat_run, …
    M->>S: action within the access
    S->>S: event to journal
```

What the owner sets when granting (`daemon.rs`, `ai_grant`):

- **Term** — 2 hours by default, no more than a day, or "until I revoke it".
- **Scope** — all records, folders (tags), categories or a list of records.
  Service records (sync, bot and update tokens, mail passwords, Google
  logins) are never visible to an agent.
- **Flags** — showing values, editing records, critical records without
  touch until the end of the term; access to Telegram chats, mailboxes,
  Google services.

Who gets the access. Access is bound not to the name the agent gave, but
to the **MCP process** — its number and start time, which the service gets
from the system (`aibind.rs`). If the same chat reconnects, the access moves
to the new process by itself, with a journal entry. If it is the same agent
from the same folder, but without these markers, the app window asks "keep
access?", and you answer with one click, without a PIN. Everything else is a
new request with PIN and touch. Granted access lives in the service's
memory: after the service restarts, it has to be granted again.

Revoking — in the app window (AI tab) or from the phone in Telegram. Every
10 seconds the MCP process checks with the service and stops everything
started under revoked access.

Commands written by the model (`xfloat_run` and others) run without
`SSH_AUTH_SOCK`. On macOS they also run in a `sandbox-exec` sandbox with no
access to the service sockets; on Linux — only with a clean environment; on
Windows — with a clean environment and in a Windows job object (`mcp.rs`,
`confined`).

**Journal** (`audit.rs`): the file `audit.jsonl` in the service folder, one
line per event — time, event, record, who asked (app window, extension, AI,
phone), what proved presence, result, and for AI — the tool and the command.
There are no secret values in the journal. At 2 MB the file is renamed to
`audit.jsonl.1`. The journal can be read only while the Vault is open.

## Browser extension and bridge

```mermaid
flowchart LR
    page["Website page"] <-- "fill-in for one call" --> ext["Extension"]
    ext <-- "native messaging" --> nm["agent (bridge),<br/>started by the browser"]
    nm <-- "socket" --> svc["Service"]
    svc -- "PIN: its own system window" --> pin["You"]
```

- The browser starts the bridge itself — the `agent` binary — using the
  native messaging manifest. The service installs the manifest
  (`browser.rs`): Chrome, Chromium, Brave, Edge, Firefox, including Flatpak
  versions.
- The service recognizes the bridge by the fact that the browser started
  it, and allows it only what autofill needs: list, get, copy, 2FA code,
  passkeys, unlock (`gate.rs`).
- **The PIN never reaches the browser.** For unlock and for a critical
  record the service asks in its own system window.
- The extension first looks for fields on the page and only then asks for
  the secret — so that PIN and touch are not wasted. Autofill on page load
  is off by default; for a critical record only the login is filled in
  automatically.
- The extension makes no network requests.
- When the key is removed, the extension deletes site cookies from the
  Vault (can be turned off in the popup).
- Firefox is installed from a signed file (AMO, "On your own"), Chrome — in
  developer mode. Safari — the wrapper is prepared but was not built.

More about the extension — [extension/README.md](../extension/README.md).

## Telegram, mail, Google

All passwords and tokens for these services are Vault records. The service
takes them itself at the moment of use; the app window and agents get only
the results.

| What | How it works | File |
|---|---|---|
| **Second channel** — notification bot | notifications about Vault events and "yes / no" for critical requests; the bot token is a regular Vault record and exists only while the Vault is open; messages contain no secret values | `telegram.rs` |
| **Your Telegram account** | a full client (TDLib); agents get chats as a separate grant; each message from an agent is sent only after your "yes" | `tg_user.rs` |
| **Bots for agents** | Bot API; an agent reads and writes as the bot with your confirmation; agents never get the notification bot | `tg_bot.rs` |
| **Mail** | IMAP and SMTP over TLS only, Exchange — via EWS over HTTPS; reading does not clear "unread"; sending needs your confirmation every time, a draft does not; the service runs clean-up rules every half hour; there is no permanent deletion — only to the mailbox trash | `mail.rs`, `mail_ews.rs`, `mail_org.rs` |
| **Google** | Gmail, Drive, Docs, Sheets, Calendar; OAuth sign-in with PKCE to a local address; the refresh token is a Vault record (can be critical), the access token is only in memory | `google.rs` |
| **Share** | records are sent as an encrypted file (Argon2id from 12 words); the file and the words go through different channels (Telegram, mail) | `share.rs`, `share_send.rs` |

## Updates

```mermaid
flowchart LR
    owner["Owner on their own Mac:<br/>scripts/release-sign.sh"] -- "SSHSIG Ed25519 signature" --> rel["Release: packages +<br/>xfloat-release.json + .sig"]
    rel --> svc["Service: once a day<br/>checks releases"]
    svc --> chk{"Signature by the key in the binary,<br/>tag, newer version,<br/>sha256 and file size"}
    chk -- "all match" --> inst["Linux: installs the window via pkexec<br/>Windows: installs by itself while the Vault is locked<br/>macOS: only reports"]
    chk -- "no" --> stop["Do not install"]
```

- Only the owner signs, on their own Mac. The private key never gets into
  CI. The public key is built into the service at build time
  (`release_sig.rs`).
- The service checks the signature (Ed25519 only), that the manifest tag is
  this exact release, that the version is **newer** than the current one (no
  downgrades), and the checksum and size of the downloaded file. On Linux
  the install helper checks the same again, already as root, on its own copy
  of the file.
- **Where updates come from.** Public releases on GitHub
  (`github.com/zxczxcas1/xFloat`), read without any token: the service
  never sends a token to GitHub (`update.rs`). A private release server
  can be used instead; then a **read-only** token is put into the package
  at build time (file `update-token`) or taken from the Vault record
  `update-bot`.
- The site xfloat.code-nox.com serves only signed releases for download.

## Who can talk to the service

The service socket is available only to your user. But other programs also
run under your user, so the service also checks **who** is on the other end
(`gate.rs`):

| Client | How the service recognizes it | What it is allowed |
|---|---|---|
| **xFloat window** | see the table below | everything |
| **Browser bridge** | our `agent` binary, its parent is a browser | autofill: list, get, copy, 2FA code, passkeys, unlock |
| **Agent** | our binary in any other mode: MCP, the `agent` command in a terminal, a run from `xfloat_run` | only through granted AI access; plus "status", "readiness" and "lock" |
| **Others** | everything else | only "status", "readiness" and "lock" |

How the service recognizes the app window on each system:

| System | How |
|---|---|
| **macOS** | code signature: the window is signed with **the same certificate** as the service and has the id `com.code-nox.secretsYubikey`. The process is identified by its audit token, not by its number — the number can be reused (`codesign.rs`). In addition — strict mode: a list of allowed programs by cdhash (`trust.json`) |
| **Linux** | process path and integrity (`linpeer.rs`): the executable is exactly `/opt/xfloat/xfloat`, it and its folder are owned by root; no `LD_PRELOAD` and similar; no debugger attached; all executable code in memory comes from root-owned files. Checked on every connection. There is no strict cdhash mode on Linux |
| **Windows** | exact path of `xfloat.exe` next to the service and a check of the installed files against the fingerprints in `xfloat-pins.txt` (`winpeer.rs`). The service listens on `127.0.0.1` on a random port; the port and a one-time token are in a file in the user profile (`plat.rs`). The ssh-agent pipe is open only to your SID and closed to the network. The service process gets an access list that forbids non-administrators from reading its memory (`harden.rs`) |

## What is stored where on disk

Service folder: macOS — `~/Library/Application Support/secrets-yubikey`,
Linux — `~/.local/share/secrets-yubikey`, Windows — `%LOCALAPPDATA%\xFloat`
(`daemon.rs`, `dir`).

| File | What is in it | Secrets? |
|---|---|---|
| `agent.sock` | service socket (on Windows — port and token) | no |
| `ssh-agent.sock` | ssh-agent socket (on Windows — named pipe) | no |
| `audit.jsonl` | journal of secret requests | no, only names and events |
| `sync-git.json` | repository address and the **name** of the record with the token | no |
| `vault-backup.bin` | copy of the Vault ciphertext for the recovery code | ciphertext |
| `trust.json` | macOS strict mode: allowed programs | no |
| `update.json` | update settings | no |
| `mail.json`, `google.json`, `tg_bots.json` | addresses, logins and **names** of the Vault records with passwords | no |
| `tdlib/` | Telegram client database, encrypted with its own key | Telegram data |

## Known limits

- **Linux:** there is no strict mode with a list of programs. The service
  recognizes the app window, but with `kernel.yama.ptrace_scope = 0` a
  program of the same user can attach a debugger to the window after the
  check (`linpeer.rs`).
- **Windows:** no code signature. The install folder belongs to the user: a
  program running as the same user can overwrite both the files and the
  fingerprint list. Isolation of AI commands is weaker than on Mac.
- **macOS:** updates are manual only — the build is signed without an Apple
  Developer ID.
- **Safari:** the extension wrapper was not built.
- **Regular records** are available to the app window without questions
  while the Vault is open — this is the price of convenience. Make
  everything important critical.
