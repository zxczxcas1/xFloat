# Install and set up — step by step

[Русский](SETUP.md) · **English**

Short and in order. Each step says what to do and how to tell it worked.
Everything is done in the app. Commands in brackets are for people who
built from source; the service does not answer requests to the open Vault
from the terminal.

You can check yourself at any time: **"Settings" → "Readiness"**. It shows
what is set up and what is not, and every item has a button.

How to use it every day — [USER-GUIDE.en.md](USER-GUIDE.en.md).

---

## 0. What you need

* **YubiKey 5** (PIV) or **Rutoken ECP 2.0 / 3.0** (Linux and Windows only)
  — they work equally well. Two keys — if you want a backup, and you do.
  YubiKey Security Key and YubiKey Bio will not work: they have no PIV.
* **macOS 12+** on Apple Silicon, **Linux** (Ubuntu 24.04+, Debian 13+,
  Fedora 40+, RHEL 10+) or **Windows 10/11**. The full table is in the
  [README](../../README.md#where-it-runs).
* A ready build from the site [xfloat.code-nox.com](https://xfloat.code-nox.com)
  or from the [releases page](https://github.com/zxczxcas1/xFloat/releases).
  **You do not need to build anything** — no Rust, no Flutter. They are
  only needed by people who build from source (at the end of step 1).
* Five minutes, and paper and a pen — in step 3 you will have to write
  down 24 words.

For the browser extension you only need the browser itself (Firefox or the
Chrome family) and one click from you: step 10.

---

## 1. Install

You do not need to build anything: the site
[xfloat.code-nox.com](https://xfloat.code-nox.com) has ready builds of the
latest signed version. You will not need Rust or Flutter.

### macOS — four steps

1. Download `xFloat-<version>-macos.zip` and unzip it. Inside are the app
   window, the service and the extension in one bundle.
2. **Move `xFloat.app` to "Applications"** — before the first launch.
   Autostart remembers the path to the binary inside the bundle, and a
   service installed from "Downloads" will look for itself there.
3. **Remove the quarantine flag:**

   ```bash
   xattr -dr com.apple.quarantine /Applications/xFloat.app
   ```

   Without this the system refuses with "xFloat" Not Opened. The bundle
   is signed ad-hoc — with its own signature, without an Apple Developer ID
   and notarization — and the browser puts a quarantine flag on the
   downloaded file; in macOS 26 the old "right-click → Open" workaround no
   longer works. Without a terminal you can do the same here: **System
   Settings → Privacy & Security**, scroll down — after a failed attempt a
   line about xFloat appears there with an **"Open Anyway"** button.

   The signature stays intact after the flag is removed, and ad-hoc signing
   does not get in the way of the program allowlist inside xFloat: it checks
   the cdhash, not an Apple certificate.
4. Open the app. **The service installs itself** — the window says
   "Installing the service", and a second later it changes to "Insert your
   key". You do not need the terminal.

   On the first launch macOS shows a notification that the app "agent" can
   run in the background — this is our service added to autostart. That is
   expected.

To check with your own eyes that the service is up:

```bash
launchctl list | grep secrets-yubikey     # a line with a PID means it is alive
```

### Linux — one package

```bash
sudo apt install ./xfloat_<version>_amd64.deb     # Ubuntu 24.04+ / Debian 13+
sudo dnf install ./xfloat-<version>-1.x86_64.rpm  # Fedora 40+ / RHEL 10+
```

The package installs the app window, the service, the extension and the
autostart unit at once. Then just **open xFloat from the applications
menu** — the service starts by itself, as on the Mac.

Why this is needed although the package already turned on autostart:
`systemctl --global enable` in the installer turns on the user unit for
FUTURE sessions and does not touch the current one — root cannot start the
service in someone else's session. Before, this meant "log out and back
in"; now the app window starts it itself.

The separate `xfloat-agent-*` packages are the service only, for a server
without a window: there is no window there and nothing to start the
service, so after installing run
`systemctl --user enable --now secrets-yubikey.service`.

### Windows 10 and 11

1. Download `xFloat-Setup-<version>-x64.exe` and run it.
2. Administrator rights are not needed: the program installs into your
   profile (`%LOCALAPPDATA%\Programs\xFloat`), the service — into autostart
   at sign-in.
3. The installer has no Microsoft signature, so SmartScreen says "Unknown
   publisher" → "More info" → "Run anyway".
4. YubiKey needs no drivers. For Rutoken — "Rutoken drivers for Windows"
   from the Aktiv website.

The Windows port is new: its isolation is weaker than on Mac and Linux
(see [How xFloat works](../how-it-works.en.md#known-limits)).

Next — **step 2**. Everything below in this section is only for people who
build from source.

---

### Build from source

```bash
git clone https://github.com/zxczxcas1/xFloat.git
cd xFloat
```

**macOS** — one command; it builds the agent and the app and puts them
together:

```bash
bash scripts/build-mac.sh
open app/build/macos/Build/Products/Release/xFloat.app
```

**Linux:**

```bash
scripts/install-linux.sh      # dependencies: libccid, zenity, polkit
scripts/build-linux.sh        # agent packages
scripts/build-linux-gui.sh    # app packages
```

> Do not build the app on a Mac with `flutter build macos` directly: only
> `build-mac.sh` puts the agent into the bundle.

The service installs itself in step 2. (`agent install-daemon`)

---

## 2. First launch

1. Insert the key and open the app.
2. The app sees a key with factory settings and offers the setup wizard.

> **If for some reason the service did not install** (the window keeps
> saying "The service is not running"): press **"Start the service"**
> right on that screen.
> The same from the terminal:
> `/Applications/xFloat.app/Contents/MacOS/agent install-daemon`.

> **If the key is already set up** (it has your own codes and a Vault),
> there is no wizard — the app just asks for the PIN, and the records are
> there. But local things — categories, tags, the device list, edited
> playbooks and the journal — live on the computer, not on the key, and
> will be empty on a clean machine. **Step 7** (sync) or "Move to another
> machine" with a file brings them over.

**First-time setup wizard** (it also changes the factory codes):

* **PIN** — you choose it, 6–8 digits, entered twice. This is what you
  will type every day.
* **PUK** — random, shown **once**. Write it down. It is needed only if
  the PIN gets blocked after three wrong attempts.
* **Management key** — random, stored on the card itself under the PIN.
  You do not need to remember it.
* **Touch** — turn it on. Then critical records need a finger on the key,
  not only the PIN.

⚠️ Three wrong PINs in a row lock the key. Recall the PIN, do not guess it.

After the wizard the key holds an empty Vault, and you are in.

---

## 3. Recovery code — 24 words on paper

**"Keys" → "Recovery code" → "Create a code"** (or the item in
"Settings" → "Readiness").

The words are shown once. Write them on paper; the app asks you to type
them back — this checks that you wrote them down and did not just scroll
past.

Why: it is the **only** way to open the Vault if the key is lost and there
is no backup key.

Do not keep it next to the key.

---

## 4. Backup key (recommended)

A second YubiKey or Rutoken. **"Keys" → "Set up a backup key" → "Add"**.

The wizard erases the second key, gives it **its own** PIN/PUK/management
key (not the same as on the main key) and puts the same Vault on it — in
full (mirror) or only access to it.

The backup key falls behind while it is not inserted: the window shows
this, and "Update the backup" brings in the latest changes.

---

## 5. Records

**"Secrets" → "Add"**.

* **Name, login** — required.
* **Secret** — either "Generate the secret for me" (20 characters; the
  service generates it and puts it straight into the Vault — the value
  never enters the app), or your own.
* **Level** — think here:

| Level | How it is given out | What for |
|---|---|---|
| **regular** | at once, while the Vault is open | what you use every day |
| **critical** | PIN **and** touch on every request | production, bank, digital signature, tokens with money |

What to understand about regular records: while the Vault is open, they
are given to the app window and the extension **without a single
question**. This is the price of convenience.

* **"Description and note"**, **"Category and folder"**, **"Sign-in
  methods"** — collapsed, they open on click.

---

## 6. Servers and playbooks (if you need servers)

1. **"Servers" → "Add"**: address, user and password. The password is
   needed once and is not stored.
2. The SSH key lives in the hardware key: the private part never leaves it.
   (`agent ssh-init`, if it is not created yet.)
3. In the device row menu — **"Deploy my key"**: puts the public half of
   the key on the server. After that you can use "Disable password login" —
   xFloat first checks the key login.
4. At the bottom of the tab — **"Playbook catalog"**: 16 ready playbooks.
   Each has targets, variables from the Vault, "Preview" (changes nothing)
   and "Apply".

The order is always the same: first **"Preview"**, then "Apply".

---

## 7. Sync via your git

It carries **ciphertext**: the Vault, playbooks, the run log and shared
settings (servers, categories, folders, "How to open", the second
channel). The server sees only ciphertext — the file cannot be opened
without the key. Theme, scale and language do not travel.

1. Create an **empty private** repository, for example `xfloat-sync`
   (Forgejo or GitHub — does not matter).
2. Create a token with write access **to this repository only**:
   * Forgejo: Settings → Applications → new token, scope `write:repository`;
   * GitHub: fine-grained PAT, Contents: read/write, only this repository.
   Do not use a general admin token.
3. **"Exchange" → "Sync via your git" → "Set up git"**: the repository
   address and the name of the record for the token (for example
   `git-sync-token`). The name is not a secret; do not paste the token
   itself there.
4. Paste the token into the form field or into the service window. The
   service checks it against the live repository and puts it into the
   Vault itself as a regular record.
5. Turn on the **"Automatic"** checkbox so that sync runs without the
   button.
6. On the second machine — the same steps with the same repository and the
   same key (or the backup key).

How sync runs with the "Automatic" checkbox: an edit goes out in about 2
seconds, fresh data is pulled on unlock, after sleep and every 5 minutes.
No touch is needed.

Merging is record by record: the later edit wins. If a record was changed
differently in two places, **"Sync conflicts"** appears: you see where the
other version came from, when each was edited and how they differ; you
choose. **Deletion also reaches** other machines.

To turn it off: in the same place, with a button.

## 8. Second channel — Telegram

It gives two things: notifications about events and **confirmation of a
critical request from your phone**. Even if someone got to the computer,
they do not have your phone. For Rutoken (it has no button) this is one of
two ways to confirm critical requests; the other is a code from an
authenticator app.

**"Settings" → "Confirmation" → "Second channel — Telegram" → "Bot
wizard"**. The wizard takes you through the steps:

1. "Open @BotFather" → send it `/newbot` → get the bot token.
2. "Enter the token" — the service asks for the token in its own window:
   it does not enter the app and is not written to disk.
3. Send your bot the code the wizard shows — this is how the service finds
   your chat. You do not need to type the chat id by hand.
4. The name of the record for the token — it goes into the Vault as a
   regular secret.
5. A test message — it should arrive.

The authenticator code is set up in the same "Confirmation" section:
"Presence code" → a QR code appears.

## 9. Program allowlist (macOS only)

Even without the list, the service recognizes its own app window by the
code signature and does not answer other programs as the owner (see
[../how-it-works.en.md](../how-it-works.en.md#who-can-talk-to-the-service)).
Strict mode adds a list of allowed programs on top of that. Linux does not
have it: there the app window is recognized by the process path and
integrity, and the service keeps a log of connections.

1. Open the app, the browser with the extension and, if you use one, the
   AI agent — so that the service sees them.
2. **"Settings" → "Service" → "Verify application signatures" → "Open"**.
3. In the **"Who knocked"** section press **"Let in"** next to your own
   programs. The app names its own programs directly: "xFloat — the app
   itself", "xFloat — the helper program". Everything else is marked as
   **unknown** — do not let it in.
4. Press **"Enable strict"**.

### The `agent` helper program

`agent` is the same file as the service. It is started by the browser
(the extension bridge) and by AI agents (the MCP server). If you use the
extension or agents, let it in, otherwise strict mode cuts them off.

This does not open regular records to anyone: even without the list, the
service answers `agent` only as the browser bridge (if a browser started
it) or within granted AI access. Terminal commands like `agent reveal` do
not get owner answers — only the status.

### Two more caveats

* A build **without a developer signature** loses trust on every rebuild —
  you will have to let it in again.
* Locked yourself out — delete `trust.json` in the app folder, and the
  service goes back to the log. A button in the same panel shows the path.

---

## 9b. Updates

Once a day the program checks by itself whether a new version is out and
shows what changed. **Only a version signed with the owner's key** is
installed: the service checks the signature, the version number (it never
goes back to an older one) and the file checksum.

**"Settings" → "Service" → "Updates"**:

* **"What changed"** — the release notes;
* **"Do not offer this version"** — we stay quiet about it and show the
  next one;
* **"Check on our own"** can be turned off completely — then only the
  button is left.

How it is installed:

| System | How |
|---|---|
| **Linux** | "Download and install": the service downloads the package, the system asks for the administrator password |
| **Windows** | by itself while the Vault is locked; to install right away — with the button |
| **macOS** | only a message; download the new version from the [site](https://xfloat.code-nox.com) and replace the app |

The token for access to releases is already in the package. If it is not
there (a build from source), the service takes it from the Vault record
`update-bot` — the "Enter the token" button creates it.

## 10. Browser extension

Everything about browsers is on the **"Settings" → "Browsers"** page
(the same items also show in "Readiness"). First the bridge: the item
about the browser extension — its buttons install the bridge, open the browser and
show the folder. (`agent install-browser`)

**Firefox — installed for good, from a signed file.**

The extension is signed on AMO in "On your own" mode: Mozilla signed the
file but did not publish it in the public catalog — for a private secrets
manager this is the only fitting way.

The simplest way is from the app: **"Settings" → "Browsers"** → the item
about the extension → "Install the extension". The button opens
the signed file in the browser itself, and you only need to press
**"Add"**. The extension is installed for good and survives a restart. When xFloat
brings a newer extension, an "Update the extension" button appears in the
same place.

By hand, if you prefer: `about:addons` → gear icon → **"Install Add-on
From File…"** → the `.xpi` file from the extension folder. Where it is:

| Where you installed from | Extension folder |
|---|---|
| macOS bundle | `/Applications/xFloat.app/Contents/Resources/extension` |
| Linux package | `/usr/share/xfloat/extension` |
| source | `extension/` in the tree |

The signed file is in the `dist/` subfolder.

> The extension cannot be installed entirely without your click: Firefox
> always asks for consent. Only enterprise policies install extensions
> silently, and that means editing browser files with administrator rights.

> Regular Firefox does not install an unsigned extension at all: the
> `xpinstall.signatures.required` setting is ignored on the Release
> channel. To rebuild the package for a new signature:
> `scripts/pack-extension.sh`.

**Chrome — developer mode.**

`chrome://extensions` → "Developer mode" → "Load unpacked" → the extension
folder (table above; a button in the wizard puts the path on the clipboard
and opens the folder). It survives a restart as long as developer mode is
on. The ID is fixed in the manifest and matches what the bridge expects.

> **The extension will not install automatically, and this is not our
> unfinished work.** Neither Chrome nor Firefox lets a program install an
> unpublished extension — only through the store or with your click. The
> bridge, on the other hand, installs itself. In total: one click in
> Firefox, three in Chrome.

**Safari** — the wrapper has never been built (it needs Xcode); consider
this channel absent.

---

## 11. Computer login with the key (optional)

* macOS: "Keys" → "Set up sign-in" (`agent os-cert`), then the profile.
  Order and rollback — [runbook-smartcard-only.en.md](runbook-smartcard-only.en.md).
* Linux: the `os-login-linux` playbook. Run it **with a second terminal
  open as root** — it changes system authentication, and it is easy to
  lock yourself out.

---

## 12. Check that everything is in place

**"Settings" → "Readiness"** — the required items must all be done:

- [x] Service and autostart
- [x] Key connected
- [x] Vault on the key
- [x] Your own PIN, PUK and management key
- [x] Recovery code
- [x] Backup key (if you set one up)

And check by hand: **"Settings" → "Service" → "Maintenance" →
"Self-test"**. It should pass without errors.

---

## 13. If something is wrong

| Symptom | What to do |
|---|---|
| "The service is not running" | "Settings" → "Readiness" → "Start the service" |
| "Insert your key", but the key is inserted | check the port; USB hubs often lose keys — plug it into the computer itself. Make sure a virtual machine has not taken the key |
| "The service refuses us" | strict mode rejected this build. Delete `trust.json` — the "Show the file" button is on the screen |
| "PIN rejected" with the right PIN | pull the key out, insert it again and try again. The attempt counter is shown in Keys |
| The key is locked | you need the PUK from paper: "Keys" → "Change the PIN" |
| Everything is broken | "Settings" → "Service" → "Maintenance" → "Diagnostics" |

---

## The order in one line

Download the build → move it to "Applications" (macOS), or install the
package (Linux), or run the installer (Windows) → open the app window, the
service installs itself → key wizard → 24 words on paper → backup key →
records → git sync → Telegram → browser extension → check readiness.
