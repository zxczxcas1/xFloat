# Runbook: "card only" for macOS

[Русский](runbook-smartcard-only.md) · **English**

Two profiles in `config/`. The owner installs them by hand, knowing what they
do. The order is strict: **soft profile — live with it for a week — only then
the production profile.** The production profile turns off the password for
login/sudo completely: a mistake here means a locked Mac.

## What the profiles do

| | `smartcard-soft` | `smartcard-only` |
|---|---|---|
| Login with the card | yes | yes |
| Login with a password | **stays** | **off** (enforceSmartCard) |
| Key removed → screen locks | yes (tokenRemovalAction=1) | yes |
| Certificate chain check | no (our cert is self-signed — with the check it would lock you out) | no |

Important: **FileVault pre-boot stays a password** — smart cards do not exist
before the system boots. You must not forget the disk password in any case.

## Step 1 — soft profile (now)

1. Check that card login works: lock screen → the card PIN lets you in;
   `sudo true` asks for the PIN and lets you in.
2. `open config/smartcard-soft.mobileconfig` → Settings →
   General → Profiles → install.
3. Check: remove the key → the screen must lock by itself.

Live like this for at least a week. If the card behaves strangely even
once — do not install the production profile, find out why first.

## Step 2 — checklist before the production profile (all items required)

- [ ] Card login has worked for weeks without failures (step 1).
- [ ] The PIN is known; **the PUK is written on paper** and checked by eye.
- [ ] **The backup YubiKey is paired too**: `agent os-cert` on it +
      `sc_auth pair` — otherwise losing the main key = lockout.
- [ ] The FileVault password is known (pre-boot will keep using it).
- [ ] The account password is written on paper: it is needed to REMOVE the
      profile and for emergency rollback.
- [ ] Understood: never run `creds-factory` on the production key.

## Step 3 — production profile

`open config/smartcard-only.mobileconfig` → install. Check right away
WITHOUT logging out: new terminal tab → `sudo -k true` — it must ask for the
card PIN and let you in. Then lock the screen and log in with the card.

## Rollback

**Normal** (the card works): Settings → Profiles → remove
"xFloat · ТОЛЬКО карта" (the profile name is in Russian: "card ONLY"). It
asks for the account password — it is on paper (checklist).

**Emergency** (both cards are lost/dead):
1. Restart into Recovery (hold the power button).
2. Utilities → Terminal. Unlock the data with the FileVault password.
3. Remove the local configuration profiles:
   ```
   mv "/Volumes/Macintosh HD - Data/private/var/db/ConfigurationProfiles" \
      "/Volumes/Macintosh HD - Data/private/var/db/ConfigurationProfiles.off"
   ```
   (check the volume name with `ls /Volumes`).
4. Restart — log in with the account password (it is on paper).
5. Next — rotate access: the keys are lost, recovery is done with the
   24-word recovery code (see [../how-it-works.en.md](../how-it-works.en.md#backup-key-and-recovery-code)).

## Order with two keys (after checking the backup key)

Install the production profile ONLY when both keys are paired. To check the
backup key: lock the screen, log in with the SECOND key, keep the main one
in your pocket.
