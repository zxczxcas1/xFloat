//! Канал ssh-agent: SSH, SCP, SFTP, git, VS Code Remote, Ansible, RouterOS.
//!
//! Говорим штатным протоколом агента (draft-miller-ssh-agent), поэтому
//! клиент не нужен свой: `ssh` видит обычный агент через SSH_AUTH_SOCK.
//!
//! Приватного ключа у нас нет и быть не может — он на железке и наружу
//! не выходит. Поэтому агент умеет ровно две вещи: перечислить открытый
//! ключ и подписать. Добавление и удаление ключей отклоняем: класть в
//! такой агент софтовый ключ означало бы обойти железо.
//!
//! **Железки две, алгоритм один.** У YubiKey ключ живёт в слоте 9A, у
//! Рутокена — парой под ярлыком `xfloat-ssh`; и там и там это RSA-2048,
//! и наружу уходят одинаковые `rsa-sha2-256`/`rsa-sha2-512`. Сервер
//! разницы не видит вовсе — как и обещано: одна и та же работа, разные
//! железки под ней.
//!
//! Разница ровно в одном месте, и она техническая: PIV делает голое
//! возведение в степень, поэтому набивку PKCS#1 v1.5 мы собираем сами;
//! PKCS#11 в режиме `CKM_RSA_PKCS` добавляет её на борту и ждёт на входе
//! готовый DigestInfo — тот самый, что мы и так считаем.
//!
//! Транспорт: на macOS и Linux — unix-сокет; на Windows — свой
//! именованный канал `\\.\pipe\xfloat-ssh-agent-<пользователь>` (DACL только на
//! этого человека, см. plat::pipe). Штатный `openssh-ssh-agent` занят
//! службой Windows; Pageant IPC (PuTTY, WinSCP) не делаем.

use crate::daemon::t2;
use crate::card;
use crate::peer;
use crate::token::SLOT_SSH;
use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256, Sha512};
use ssh_key::public::KeyData;
use ssh_key::{HashAlg, PublicKey, Signature};
use std::io::{Read, Write};
#[cfg(unix)]
use crate::plat::fs::PermissionsExt;
#[cfg(unix)]
use crate::plat::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use yubikey::piv::{self, AlgorithmId, ManagementAlgorithmId};
use yubikey::YubiKey;

// Номера сообщений протокола.
const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;
const EXTENSION_FAILURE: u8 = 28;

/// Потолок привязок на соединение — как AGENT_MAX_SESSION_IDS у OpenSSH.
const MAX_BINDS: usize = 16;

// Флаги запроса подписи: какой хеш хочет клиент.
const FLAG_RSA_SHA2_256: u32 = 0x02;
const FLAG_RSA_SHA2_512: u32 = 0x04;

/// Потолок на длину сообщения — как у OpenSSH. Без него сосед по машине
/// заказал бы буфер на четыре гигабайта одной строкой.
const MAX_MSG: u32 = 256 * 1024;

/// Ключ SSH живёт в 9A. На прошивках до 5.7 это RSA-2048: там именно
/// подпись, а ECDSA на этих прошивках задета EUCLEAK (YSA-2024-03).
pub const SSH_ALG: AlgorithmId = AlgorithmId::Rsa2048;
const RSA_BYTES: usize = 256;

#[cfg(unix)]
pub fn socket_path() -> PathBuf {
    crate::daemon::dir().join("ssh-agent.sock")
}

/// Windows: путь канала, а не файла. Его же ставим в SSH_AUTH_SOCK
/// (Win32-OpenSSH понимает там `\\.\pipe\…`) и в ssh_config (там — с
/// прямыми косыми, см. plat::pipe_cfg_form). Окно считает то же имя
/// (platform.dart::sshAgentSocket).
#[cfg(windows)]
pub fn socket_path() -> PathBuf {
    let user = std::env::var("USERNAME").unwrap_or_default();
    PathBuf::from(format!(r"\\.\pipe\xfloat-ssh-agent-{}", crate::plat::pipe_user_suffix(&user)))
}

// ── упаковка по правилам SSH ────────────────────────────────────────────

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// Целое в форме SSH: старший бит занят знаком, поэтому положительное
/// число с единицей в старшем бите получает ведущий ноль.
fn put_mpint(out: &mut Vec<u8>, v: &[u8]) {
    let v = &v[v.iter().take_while(|b| **b == 0).count()..];
    if v.first().is_some_and(|b| b & 0x80 != 0) {
        let mut with_zero = Vec::with_capacity(v.len() + 1);
        with_zero.push(0);
        with_zero.extend_from_slice(v);
        put_str(out, &with_zero);
    } else {
        put_str(out, v);
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b, at: 0 }
    }
    fn u32(&mut self) -> Result<u32> {
        if self.b.len() < self.at + 4 {
            bail!("{}", t2("запрос оборван", "the request was cut short"));
        }
        let v = u32::from_be_bytes(self.b[self.at..self.at + 4].try_into().unwrap());
        self.at += 4;
        Ok(v)
    }
    fn u8(&mut self) -> Result<u8> {
        if self.b.len() < self.at + 1 {
            bail!("{}", t2("запрос оборван", "the request was cut short"));
        }
        let v = self.b[self.at];
        self.at += 1;
        Ok(v)
    }
    fn str(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        if self.b.len() < self.at + n {
            bail!("{}", t2("строка выходит за границу запроса", "the string runs past the end of the request"));
        }
        let s = &self.b[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }
}

// ── привязка к сессии: session-bind@openssh.com ─────────────────────────
//
// Клиент OpenSSH (с 8.9) привязывает каждое соединение с агентом к своей
// SSH-сессии: присылает хост-ключ сервера, идентификатор сессии и подпись
// хост-ключом по этому идентификатору — ту самую, из обмена ключами.
// Подпись проверяется: привязка доказуема, а не заявлена на словах.
//
// При пробросе агента (`ssh -A`) локальный `ssh` сам помечает соединение
// привязкой с флагом forwarding ещё ДО того, как отдать канал удалённой
// стороне, — удалённая сторона снять эту метку не может. На этом стоит
// наша политика: подпись через проброшенное соединение по умолчанию
// запрещена — «по умолчанию критично всё, метка снимается по раздражению».

pub struct Bind {
    key: KeyData,
    sid: Vec<u8>,
    forwarded: bool,
}

/// Пустить ли новую привязку. Правила — как у OpenSSH:
/// после привязки к аутентификации соединение закрыто для новых,
/// один идентификатор сессии не может жить под двумя хост-ключами.
/// Ok(true) — записать, Ok(false) — уже есть, ничего не делать.
fn admit_bind(binds: &[Bind], new: &Bind) -> Result<bool> {
    for b in binds {
        if !b.forwarded {
            bail!("{}", t2("соединение уже привязано к аутентификации — новые привязки не принимаются", "the connection is already bound to an authentication — new bindings are not accepted"));
        }
        let sid_match = b.sid == new.sid;
        if sid_match && b.key == new.key {
            return Ok(false);
        }
        if sid_match {
            bail!("{}", t2("тот же идентификатор сессии под другим хост-ключом — похоже на подмену", "the same session id under a different host key — this looks like a substitution"));
        }
    }
    if binds.len() >= MAX_BINDS {
        bail!("{}", t2("слишком много привязок на одном соединении", "too many bindings on one connection"));
    }
    Ok(true)
}

fn session_bind(r: &mut Reader, binds: &mut Vec<Bind>, who: &peer::Peer) -> Vec<u8> {
    let res = (|| -> Result<()> {
        let key = PublicKey::from_bytes(r.str()?)
            .map_err(|e| anyhow!("{}", crate::f2!("хост-ключ неразборен: {e}", "the host key cannot be parsed: {e}")))?
            .key_data()
            .clone();
        let sid = r.str()?.to_vec();
        let sig = Signature::try_from(r.str()?)
            .map_err(|e| anyhow!("{}", crate::f2!("подпись неразборна: {e}", "the signature cannot be parsed: {e}")))?;
        let forwarded = r.u8()? != 0;

        // Хост-ключ обязан доказать, что сессия его: подпись по её
        // идентификатору. Без проверки привязка была бы декорацией.
        use signature::Verifier;
        key.verify(&sid, &sig)
            .map_err(|_| anyhow!("{}", t2("подпись хост-ключа по сессии не сходится", "the host key signature over the session does not match")))?;

        let new = Bind { key, sid, forwarded };
        if admit_bind(binds, &new)? {
            println!(
                "ssh: привязка {} · {} (pid {})",
                new.key.fingerprint(HashAlg::Sha256),
                if new.forwarded { "проброс" } else { "аутентификация" },
                who.pid
            );
            binds.push(new);
        }
        Ok(())
    })();
    match res {
        Ok(()) => vec![SUCCESS],
        Err(e) => {
            eprintln!("ssh: привязка отвергнута (pid {}) — {e}", who.pid);
            vec![FAILURE]
        }
    }
}

/// Состояние привязок соединения — для журнала подписи.
fn bind_context(binds: &[Bind]) -> String {
    if binds.is_empty() {
        return "не привязано".into();
    }
    binds
        .iter()
        .map(|b| if b.forwarded { "проброс" } else { "аутентификация" })
        .collect::<Vec<_>>()
        .join(" → ")
}

// ── открытый ключ из слота ──────────────────────────────────────────────

/// Минимальный разбор DER: SEQUENCE { INTEGER modulus, INTEGER exponent }.
/// Отдельный крейт ради двух целых тянуть не стали.
fn rsa_parts(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    fn tlv(b: &[u8], at: &mut usize, tag: u8) -> Result<Vec<u8>> {
        if b.len() < *at + 2 || b[*at] != tag {
            bail!("в открытом ключе не тот тег DER");
        }
        let mut i = *at + 1;
        let first = b[i] as usize;
        i += 1;
        let len = if first < 0x80 {
            first
        } else {
            let n = first & 0x7f;
            if n == 0 || n > 4 || b.len() < i + n {
                bail!("неразборная длина DER");
            }
            let mut v = 0usize;
            for k in 0..n {
                v = (v << 8) | b[i + k] as usize;
            }
            i += n;
            v
        };
        if b.len() < i + len {
            bail!("DER оборван");
        }
        *at = i + len;
        Ok(b[i..i + len].to_vec())
    }

    let mut at = 0;
    let seq = tlv(der, &mut at, 0x30)?;
    let mut at = 0;
    let n = tlv(&seq, &mut at, 0x02)?;
    let e = tlv(&seq, &mut at, 0x02)?;
    Ok((n, e))
}

/// Открытый ключ слота 9A в формате провода SSH.
/// PIN не нужен: открытая часть на то и открытая.
/// Открытый ключ в формате провода SSH из голых (модуль, экспонента).
///
/// Общее место обеих железок: PIV отдаёт их разбором DER, PKCS#11 —
/// готовыми атрибутами, а дальше провод один и тот же.
pub fn blob_from_parts(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut blob = Vec::new();
    put_str(&mut blob, b"ssh-rsa");
    put_mpint(&mut blob, e);
    put_mpint(&mut blob, n);
    blob
}

pub fn pubkey_blob(yk: &mut YubiKey) -> Result<Vec<u8>> {
    let m = piv::metadata(yk, SLOT_SSH).context("слот 9A пуст — сделайте `agent ssh-init`")?;
    match m.algorithm {
        ManagementAlgorithmId::Asymmetric(AlgorithmId::Rsa2048) => {}
        other => bail!(
            "{}",
            crate::f2!(
                "в слоте 9A {other:?}, а для подписи SSH нужен RSA-2048 \
                 (ECDSA до прошивки 5.7 задета EUCLEAK). Сделайте `agent ssh-init --force`",
                "slot 9A holds {other:?}, and SSH signing needs RSA-2048 \
                 (ECDSA before firmware 5.7 is affected by EUCLEAK). Run `agent ssh-init --force`"
            )
        ),
    }
    let spki = m.public.context(t2("карта не отдала открытый ключ слота 9A", "the card did not return the public key of slot 9A"))?;
    let der = spki.subject_public_key.as_bytes().context("в SPKI нет открытого ключа")?;
    let (n, e) = rsa_parts(der)?;
    Ok(blob_from_parts(&n, &e))
}

/// Строка для `authorized_keys`. Форма «карта уже в руках» нужна там,
/// где мы уже внутри сессии: замок сессии не рекурсивный, и повторный
/// вход в него из-под себя же встал бы намертво.
pub fn pub_line_from(yk: &mut YubiKey) -> Result<String> {
    use base64::Engine;
    let blob = pubkey_blob(yk)?;
    Ok(format!(
        "ssh-rsa {} secrets-yubikey {} slot 9A",
        base64::engine::general_purpose::STANDARD.encode(&blob),
        yk.serial()
    ))
}

/// Открытая часть и человеческая метка рабочей железки.
///
/// У токена «слота» нет — есть ярлык объекта; называть его 9A было бы
/// враньём в строке, которую человек копирует на сервер и потом ищет
/// глазами среди других ключей.
fn pub_parts() -> Result<(Vec<u8>, String)> {
    match crate::device::current() {
        Some(crate::device::Kind::Rt) => {
            let (serial, (n, e)) = crate::rtcard::with_verified(|h| {
                let serial = h.serial.clone();
                Ok((serial, h.ssh_pubkey()?))
            })?;
            Ok((blob_from_parts(&n, &e), format!("xfloat rutoken {serial}")))
        }
        // Нет сессии — идём путём ключа: он же и даст человеку честную
        // ошибку про PIN, а гадать за него тут не о чем.
        _ => card::with(|yk| {
            let b = pubkey_blob(yk)?;
            Ok((b, format!("secrets-yubikey {} slot 9A", yk.serial())))
        }),
    }
}

pub fn pub_line() -> Result<String> {
    use base64::Engine;
    let (blob, label) = pub_parts()?;
    Ok(format!(
        "ssh-rsa {} {label}",
        base64::engine::general_purpose::STANDARD.encode(&blob)
    ))
}

// ── подпись ─────────────────────────────────────────────────────────────

/// Набивка PKCS#1 v1.5 для подписи: 00 01 FF..FF 00 || DigestInfo(hash).
/// Делаем сами, потому что карта выполняет голое возведение в степень и
/// ждёт ровно длину модуля. Набивка подписи целиком открытая — секрета в
/// ней нет, и постоянное время здесь ни при чём (в отличие от снятия OAEP,
/// из-за которого мы и ушли с RSA в слоте Vault).
fn pkcs1_v15(digest_info: &[u8]) -> Result<Vec<u8>> {
    if digest_info.len() + 11 > RSA_BYTES {
        bail!("{}", t2("хеш не помещается в блок RSA", "the hash does not fit into the RSA block"));
    }
    let mut out = Vec::with_capacity(RSA_BYTES);
    out.push(0x00);
    out.push(0x01);
    out.resize(RSA_BYTES - digest_info.len() - 1, 0xff);
    out.push(0x00);
    out.extend_from_slice(digest_info);
    Ok(out)
}

const DI_SHA256: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const DI_SHA512: [u8; 19] = [
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

/// Подписать данные ключом рабочей железки. У YubiKey здесь срабатывают
/// политика PIN (проверен при разблокировке) и политика касания; у
/// Рутокена кнопки нет, и подпись держится на PIN открытой сессии — то
/// же, что и на ключе с выключенным касанием (см. presence.rs).
fn sign(data: &[u8], flags: u32, client_pid: i32) -> Result<(&'static str, Vec<u8>)> {
    // SHA-1 не подписываем. OpenSSH с 8.8 сам не принимает `ssh-rsa`,
    // а молча подписать слабым хешем хуже, чем отказать вслух.
    let (alg, di) = if flags & FLAG_RSA_SHA2_512 != 0 {
        let mut v = DI_SHA512.to_vec();
        v.extend_from_slice(&Sha512::digest(data));
        ("rsa-sha2-512", v)
    } else if flags & FLAG_RSA_SHA2_256 != 0 {
        let mut v = DI_SHA256.to_vec();
        v.extend_from_slice(&Sha256::digest(data));
        ("rsa-sha2-256", v)
    } else {
        bail!("клиент просит подпись SHA-1 (ssh-rsa) — отказано, нужен rsa-sha2-256 или -512");
    };

    let raw = match crate::device::current() {
        // Набивку добавляет сам токен: на вход идёт DigestInfo как есть.
        Some(crate::device::Kind::Rt) => crate::rtcard::with_verified(|h| h.ssh_sign(&di))?,
        _ => {
            let block = pkcs1_v15(&di)?;
            // Подпись в 9A. Одна закрытая функция — зовём её и на обычном
            // пути, и на повторе после переввода PIN.
            let do_sign = |yk: &mut yubikey::YubiKey| {
                piv::sign_data(yk, &block, SSH_ALG, SLOT_SSH)
                    .map(|b| b.to_vec())
                    .map_err(|e| anyhow!("{}", crate::f2!("подпись в слоте 9A не прошла: {e} — коснитесь ключа", "signing in slot 9A failed: {e} — touch the key")))
            };
            let first = {
                let _touch = crate::daemon::Touching::begin();
                card::with_verified(|yk| do_sign(yk))
            };
            match first {
                Ok(v) => v,
                Err(e) if e.to_string().contains("authentication") => {
                    eprintln!("ssh: 9A — PIN на карте сброшен, прошу подтвердить заново");
                    if let Some(pin) = crate::daemon::ai_pin_for(client_pid) {
                        let _touch = crate::daemon::Touching::begin();
                        card::with_pin(&pin, |yk| do_sign(yk))?
                    } else {
                    let pin = crate::daemon::prompt_secret(
                        t2("Вход по SSH: подтвердите PIN", "SSH login: confirm your PIN"),
                        t2("Войти", "Sign in"),
                    )?
                    .ok_or_else(|| anyhow!("{}", t2("PIN не введён — вход по SSH отменён", "PIN not entered — the SSH login was cancelled")))?;
                    let _touch = crate::daemon::Touching::begin();
                    card::with_pin(&pin, |yk| do_sign(yk))?
                    }
                }
                Err(e) => return Err(e),
            }
        }
    };
    if raw.len() != RSA_BYTES {
        bail!("{}", crate::f2!("ключ вернул подпись длиной {} вместо {RSA_BYTES}", "the device returned a signature of length {} instead of {RSA_BYTES}", raw.len()));
    }

    let mut out = Vec::new();
    put_str(&mut out, alg.as_bytes());
    put_str(&mut out, &raw);
    Ok((alg, out))
}

// ── протокол ────────────────────────────────────────────────────────────

fn identities() -> Result<Vec<u8>> {
    let mut out = vec![IDENTITIES_ANSWER];
    match pub_parts() {
        Ok((b, label)) => {
            out.extend_from_slice(&1u32.to_be_bytes());
            put_str(&mut out, &b);
            put_str(&mut out, label.as_bytes());
        }
        Err(e) => {
            // Ключа нет — это не ошибка протокола, это пустой агент.
            eprintln!("ssh: ключей не отдаём — {e}");
            out.extend_from_slice(&0u32.to_be_bytes());
        }
    }
    Ok(out)
}

fn remember_pub(blob: &[u8], label: &str) {
    use base64::Engine;
    let serial = label.split_whitespace().nth(1).unwrap_or("").to_string();
    if serial.is_empty() {
        return;
    }
    let line = format!("ssh-rsa {} {label}", base64::engine::general_purpose::STANDARD.encode(blob));
    if crate::daemon::ssh_pubs_load().get(&serial) != Some(&line) {
        crate::daemon::ssh_pubs_save(&serial, &line);
    }
}

#[cfg(unix)]
fn describe_client(pid: i32) -> (String, String, String) {
    fn ps(pid: i32, field: &str) -> String {
        std::process::Command::new("ps").args(["-o", &format!("{field}="), "-p", &pid.to_string()])
            .output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
    }
    fn cwd_name(pid: i32) -> String {
        std::process::Command::new("lsof").args(["-a", "-p", &pid.to_string(), "-d", "cwd", "-Fn"])
            .output().ok()
            .and_then(|o| String::from_utf8_lossy(&o.stdout).lines()
                .find_map(|l| l.strip_prefix('n').map(str::to_string)))
            .and_then(|p| std::path::Path::new(&p).file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_default()
    }
    let cmd = ps(pid, "command");
    let dest = dest_of(&cmd);
    // Кто: вверх по родителям до узнаваемой программы.
    let mut who = String::new();
    let mut p = pid;
    for _ in 0..14 {
        let pp: i32 = ps(p, "ppid").parse().unwrap_or(0);
        if pp <= 1 {
            break;
        }
        let comm = ps(pp, "comm");
        let base = comm.rsplit('/').next().unwrap_or("").to_lowercase();
        if base == "claude" || comm.contains("/claude") || base.starts_with("claude") {
            let dir = cwd_name(pp);
            who = if dir.is_empty() { "ai:Claude Code".into() } else { format!("ai:Claude Code · {dir}") };
            break;
        }
        if comm.contains("Terminal.app") || base == "terminal" {
            who = "Терминал".into();
            break;
        }
        if base.contains("iterm") {
            who = "iTerm".into();
            break;
        }
        if comm.contains("xFloat.app") {
            who = "xFloat".into();
            break;
        }
        if comm.contains("Visual Studio Code") || comm.contains("Cursor") || base == "code helper" {
            who = "редактор".into();
            break;
        }
        p = pp;
    }
    if who.is_empty() {
        who = format!("pid {pid}");
    }
    let short: String = cmd.chars().take(160).collect();
    (who, dest, short)
}

/// Куда идёт ssh: первый аргумент, который не флаг и не значение флага.
fn dest_of(cmd: &str) -> String {
    let mut it = cmd.split_whitespace().skip(1);
    while let Some(a) = it.next() {
        if a.starts_with('-') {
            let f = a.trim_start_matches('-');
            if f.len() == 1 && "bcDEeFIiJLlmOoPpQRSWw".contains(f) {
                it.next();
            }
            continue;
        }
        return a.to_string();
    }
    String::new()
}

/// Windows: те же три ответа без ps и lsof — командная строка и цепочка
/// родителей системными вызовами (plat::proc).
#[cfg(windows)]
fn describe_client(pid: i32) -> (String, String, String) {
    use crate::plat::proc;
    let cmd = proc::cmdline(pid as u32).unwrap_or_default();
    // Командная строка Windows — с кавычками вокруг путей и адресов.
    let dest = dest_of(&cmd).trim_matches('"').to_string();
    let mut who = String::new();
    let mut p = pid as u32;
    for _ in 0..14 {
        let Some((pp, name)) = proc::parent_of(p) else { break };
        if pp == 0 || pp == 4 {
            break;
        }
        let line = proc::cmdline(pp).unwrap_or_default().to_lowercase();
        if name.starts_with("claude") || (name == "node.exe" && line.contains("claude")) {
            who = "ai:Claude Code".into();
            break;
        }
        match name.as_str() {
            "windowsterminal.exe" | "conhost.exe" | "openconsole.exe" => {
                who = "Терминал".into();
                break;
            }
            "xfloat.exe" => {
                who = "xFloat".into();
                break;
            }
            "code.exe" | "cursor.exe" => {
                who = "редактор".into();
                break;
            }
            _ => {}
        }
        p = pp;
    }
    if who.is_empty() {
        who = format!("pid {pid}");
    }
    let short: String = cmd.chars().take(160).collect();
    (who, dest, short)
}

fn sign_request(body: &[u8], who: &peer::Peer, binds: &[Bind], allow_forwarded: bool) -> Vec<u8> {
    let mut r = Reader::new(body);
    let res = (|| -> Result<Vec<u8>> {
        let key = r.str()?;
        let data = r.str()?;
        let flags = r.u32()?;

        // Соединение пришло через проброшенный агент (`ssh -A`): метку
        // поставил наш локальный ssh до передачи канала, снять её удалённая
        // сторона не могла. По умолчанию таким не подписываем.
        if !allow_forwarded && binds.iter().any(|b| b.forwarded) {
            bail!(
                "{}", t2("подпись через проброшенный агент запрещена — \
                 запустите демон с --allow-forwarded-sign, если проброс ваш",
                         "signing through a forwarded agent is not allowed — \
                 start the daemon with --allow-forwarded-sign if the forwarding is yours")
            );
        }

        let (ours, label) = pub_parts()?;
        if key != ours {
            bail!("{}", t2("просят подписать чужим ключом", "asked to sign with someone else's key"));
        }
        // Кто и куда входит — до подписи: короткая команда ssh может
        // закончиться раньше, чем мы её разглядим.
        let (client, dest, cmd) = describe_client(who.pid);
        let signed = sign(data, flags, who.pid);
        crate::audit::log_detail("ssh_sign", &dest, &client, signed.is_ok(), &cmd);
        crate::daemon::ai_note_ssh(&client, &dest);
        let (alg, sig) = signed?;
        // Открытую часть рабочего ключа — в хранилище открытых ключей:
        // проба серверов берёт её оттуда и к самому ключу не ходит
        // (обращение к ключу сбивало ему проверку PIN — «вылезает PIN»).
        remember_pub(&ours, &label);
        // Подпись — тоже работа: без этой отметки автоблокировка по
        // простою запирала бы Vault прямо посреди живой ssh-сессии.
        crate::daemon::note_activity();
        println!("ssh: подпись {alg} · {} (pid {}) · {client} → {dest}", bind_context(binds), who.pid);
        let mut out = vec![SIGN_RESPONSE];
        put_str(&mut out, &sig);
        Ok(out)
    })();
    match res {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ssh: отказ в подписи (pid {}) — {e}", who.pid);
            vec![FAILURE]
        }
    }
}

fn handle(msg: &[u8], who: &peer::Peer, binds: &mut Vec<Bind>, allow_forwarded: bool) -> Vec<u8> {
    match msg.first().copied() {
        Some(REQUEST_IDENTITIES) => identities().unwrap_or_else(|_| vec![FAILURE]),
        Some(SIGN_REQUEST) => sign_request(&msg[1..], who, binds, allow_forwarded),
        Some(EXTENSION) => {
            let mut r = Reader::new(&msg[1..]);
            match r.str().map(|n| n.to_vec()) {
                Ok(name) if name == b"session-bind@openssh.com" => {
                    session_bind(&mut r, binds, who)
                }
                Ok(name) => {
                    let name = String::from_utf8_lossy(&name);
                    eprintln!("ssh: расширение {name} не поддерживаем (pid {})", who.pid);
                    vec![EXTENSION_FAILURE]
                }
                Err(_) => vec![EXTENSION_FAILURE],
            }
        }
        // Добавление, удаление, блокировка агента: у нас ключ железный,
        // управлять им из ssh-add нечего. Отказываем явно.
        Some(other) => {
            eprintln!("ssh: не поддерживаем сообщение {other} (pid {})", who.pid);
            vec![FAILURE]
        }
        None => vec![FAILURE],
    }
}

#[cfg(unix)]
fn serve_conn(s: UnixStream, allow_forwarded: bool) -> Result<()> {
    // [РЕШЕНИЕ] Белый список клиентов по cdhash (trust.json) на ssh-agent
    // НЕ распространяется сознательно: подписи нужны /usr/bin/ssh и git
    // того же пользователя — это стандартная модель ssh-agent, и cdhash
    // приложения сломал бы обычный `git push`. Защита критичного здесь —
    // политика касания ключа (TouchPolicy::Cached) и запрет подписи через
    // проброс (allow_forwarded=false по умолчанию), а не список процессов.
    let who = peer::check(&s)?;
    serve_io(s, &who, allow_forwarded)
}

/// Windows: тот же протокол поверх именованного канала; пользователь —
/// по pid клиента, который записало ядро (peer::check_pipe).
#[cfg(windows)]
fn serve_pipe_conn(s: crate::plat::pipe::PipeStream, allow_forwarded: bool) -> Result<()> {
    let who = peer::check_pipe(&s)?;
    serve_io(s, &who, allow_forwarded)
}

/// Сам протокол — над любым потоком байт.
fn serve_io<S: Read + Write>(mut s: S, who: &peer::Peer, allow_forwarded: bool) -> Result<()> {
    // Привязки живут ровно столько, сколько соединение: у ssh на каждую
    // сессию своё, и чужая привязка на нашу подпись влиять не должна.
    let mut binds: Vec<Bind> = Vec::new();
    loop {
        let mut len = [0u8; 4];
        if s.read_exact(&mut len).is_err() {
            return Ok(()); // клиент ушёл
        }
        let n = u32::from_be_bytes(len);
        if n == 0 || n > MAX_MSG {
            bail!("{}", crate::f2!("сообщение длиной {n} — отказ", "a message of length {n} — refused"));
        }
        let mut msg = vec![0u8; n as usize];
        s.read_exact(&mut msg).context(t2("сообщение оборвано", "the message was cut short"))?;
        let resp = handle(&msg, who, &mut binds, allow_forwarded);
        s.write_all(&(resp.len() as u32).to_be_bytes())?;
        s.write_all(&resp)?;
        s.flush()?;
    }
}

/// Поднять сокет агента. Вызывается и демоном, и отдельной командой.
/// `allow_forwarded` — разрешить подпись через проброшенный агент;
/// по умолчанию она запрещена.
#[cfg(windows)]
pub fn serve(allow_forwarded: bool) -> Result<()> {
    // OpenSSH на Windows ходит к агенту по именованному каналу, а наш
    // «сокет» службы там — TCP с токеном (plat::net), которого ssh.exe не
    // поймёт. Поэтому свой канал: SSH_AUTH_SOCK=\\.\pipe\… или
    // IdentityAgent //./pipe/… в ~/.ssh/config (окно пишет его само).
    let path = socket_path();
    let name = path.to_string_lossy().into_owned();
    let mut listener = crate::plat::pipe::PipeListener::bind(&name).with_context(|| {
        crate::f2!("занять канал ssh-agent {} (уже занят? второй экземпляр службы или чужая программа)",
                   "taking the ssh-agent pipe {} (already taken? a second service instance or another program)", name)
    })?;
    println!("ssh-agent слушает {name}");
    println!("  $env:SSH_AUTH_SOCK = '{name}'");
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                std::thread::spawn(move || {
                    if let Err(e) = serve_pipe_conn(s, allow_forwarded) {
                        eprintln!("ssh: соединение закрыто — {e}");
                    }
                });
            }
            Err(e) => {
                eprintln!("ssh: канал — {e}");
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn serve(allow_forwarded: bool) -> Result<()> {
    let dir = crate::daemon::dir();
    std::fs::create_dir_all(&dir).context(t2("каталог агента", "the agent directory"))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;

    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).context(t2("занять сокет ssh-agent", "taking the ssh-agent socket"))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    println!("ssh-agent слушает {}", path.display());
    println!("  export SSH_AUTH_SOCK={}", path.display());

    for stream in listener.incoming().flatten() {
        std::thread::spawn(move || {
            if let Err(e) = serve_conn(stream, allow_forwarded) {
                eprintln!("ssh: соединение закрыто — {e}");
            }
        });
    }
    Ok(())
}

/// Круг вокруг привязок без железа и без сокета: правила и криптопроверка.
/// Зовётся из `agent selftest` — тем же способом, каким проверяется Vault.
pub fn selftest_binds() -> Result<()> {
    use signature::{Signer, Verifier};
    use ssh_key::{Algorithm, PrivateKey};

    let mut rng = rand::thread_rng();
    let k1 = PrivateKey::random(&mut rng, Algorithm::Ed25519)?;
    let k2 = PrivateKey::random(&mut rng, Algorithm::Ed25519)?;
    let sid_a = b"session-a".to_vec();
    let sid_b = b"session-b".to_vec();

    // Подпись хост-ключа проверяется по-настоящему.
    let sig: Signature = k1.try_sign(&sid_a)?;
    k1.public_key().key_data().verify(&sid_a, &sig).map_err(|_| {
        anyhow!("{}", t2("верная подпись привязки не прошла проверку", "a valid binding signature failed the check"))
    })?;
    if k1.public_key().key_data().verify(&sid_b, &sig).is_ok() {
        bail!("{}", t2("подпись по ЧУЖОЙ сессии прошла проверку — верификация не работает", "a signature over a FOREIGN session passed the check — verification does not work"));
    }
    println!("привязка: подпись хост-ключа проверяется, чужая отвергается");

    let bind = |k: &PrivateKey, sid: &[u8], fwd: bool| Bind {
        key: k.public_key().key_data().clone(),
        sid: sid.to_vec(),
        forwarded: fwd,
    };

    // После привязки к аутентификации соединение закрыто.
    let auth = vec![bind(&k1, &sid_a, false)];
    if admit_bind(&auth, &bind(&k2, &sid_b, true)).is_ok() {
        bail!("{}", t2("привязка ПОСЛЕ аутентификации прошла — правило не работает", "a binding AFTER authentication went through — the rule does not work"));
    }
    // Один идентификатор сессии — один хост-ключ.
    let fwd = vec![bind(&k1, &sid_a, true)];
    if admit_bind(&fwd, &bind(&k2, &sid_a, true)).is_ok() {
        bail!("{}", t2("та же сессия под другим ключом прошла — правило не работает", "the same session under a different key went through — the rule does not work"));
    }
    // Повтор той же привязки — тихий no-op, а не запись и не отказ.
    if admit_bind(&fwd, &bind(&k1, &sid_a, true))? {
        bail!("{}", t2("повтор привязки записался бы второй раз", "a repeated binding would be recorded a second time"));
    }
    // Цепочка пробросов до потолка, дальше отказ.
    let mut chain: Vec<Bind> = Vec::new();
    for i in 0..MAX_BINDS {
        let sid = format!("hop-{i}").into_bytes();
        assert!(admit_bind(&chain, &bind(&k1, &sid, true))?);
        chain.push(bind(&k1, &sid, true));
    }
    if admit_bind(&chain, &bind(&k1, b"one-more", true)).is_ok() {
        bail!("{}", t2("потолок привязок не сработал", "the binding ceiling did not fire"));
    }
    println!("привязка: правила OpenSSH выполняются (аутентификация закрывает, подмена и переполнение отвергаются)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kuda_idet_ssh() {
        assert_eq!(dest_of("ssh -p 2222 -o BatchMode=yes root@10.0.0.1 uptime"), "root@10.0.0.1");
        assert_eq!(dest_of("ssh -A host"), "host");
        assert_eq!(dest_of("ssh -i key -l user host"), "host");
        assert_eq!(dest_of("ssh"), "");
        // Windows: путь к ssh.exe в кавычках идёт первым словом и пропускается.
        assert_eq!(dest_of(r#""C:\Windows\System32\OpenSSH\ssh.exe" -T git@git.example"#), "git@git.example");
    }
}
