
use crate::daemon::t2;
use anyhow::{anyhow, bail, Result};
use ssh_key::known_hosts::{HostPatterns, KnownHosts, Marker};
use ssh_key::public::KeyData;
use ssh_key::{certificate, Algorithm, HashAlg, PrivateKey, PublicKey, Signature};
use std::collections::HashSet;
use std::sync::Mutex;

/// Срок сертификата у доступа «пока не отзову»: сам доступ столько не
/// живёт (перезапуск службы его снимает), а бессрочный сертификат на ключ
/// в памяти — лишний риск.
pub(crate) const MAX_LIFE: u64 = 30 * 24 * 3600;

/// Запас на расхождение часов сервера и этого компьютера.
const SKEW: u64 = 300;

/// Потолок логинов в сертификате — у sshd их не больше 256.
const MAX_PRINCIPALS: usize = 250;

const CERT_ALG: &str = "ssh-ed25519-cert-v01@openssh.com";

/// Вход по SSH из записи доступа: куда и под кем.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Target {
    pub host: String,
    pub port: u16,
    pub user: String,
}

pub(crate) fn principal(user: &str, host: &str, port: u16) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(format!("{user}@{}:{port}", host.trim().to_ascii_lowercase()).as_bytes());
    let mut out = String::from("xf-");
    for b in &h[..12] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

impl Target {
    pub(crate) fn principal(&self) -> String {
        principal(&self.user, &self.host, self.port)
    }

    pub(crate) fn words(&self) -> String {
        if self.port == 22 {
            format!("{}@{}", self.user, self.host)
        } else {
            format!("{}@{}:{}", self.user, self.host, self.port)
        }
    }
}

/// ssh-процесс, вошедший по пропуску: номер и время запуска (номер
/// умершего процесса система отдаёт новым).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Proc {
    pub pid: i32,
    pub start: u64,
    /// Его соединения с сервером: ssh, ушедший в фон (ControlPersist),
    /// меняет номер, а соединение остаётся тем же.
    pub tcp: Vec<crate::procinfo::Tcp>,
}

pub(crate) struct Pass {
    /// Временный ключ. Обнуляется при сбросе (ssh-key: Drop → zeroize).
    key: PrivateKey,
    /// Сертификат в проводном виде — он же «открытый ключ» для агента.
    blob: Vec<u8>,
    /// До какого времени сертификат действует (секунды эпохи).
    until: u64,
    key_id: String,
    /// Имена входов, вписанные в сертификат при выдаче. Вход, которого
    /// тут нет (запись завели позже), сервер по этому пропуску не пустит.
    granted: HashSet<String>,
    /// Входы из записей доступа — из числа вписанных в сертификат.
    /// Обновляются, когда меняются записи.
    targets: Mutex<Vec<Target>>,
    /// Где пропуск уже приняли: просьба о подписи приходит только после
    /// того, как сервер согласился на этот ключ.
    works: Mutex<HashSet<Target>>,
    /// Кто вошёл по пропуску — закрыть при отзыве.
    used: Mutex<Vec<Proc>>,
}

impl std::fmt::Debug for Pass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Pass({}, до {})", self.key_id, self.until)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// Имя агента для `key_id`: его пишет sshd в журнал входов сервера —
/// только буквы, цифры и дефис, чтобы строка журнала читалась.
fn id_safe(who: &str) -> String {
    let s: String = who.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let s = s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-");
    if s.is_empty() { "agent".into() } else { s.chars().take(48).collect() }
}

/// Аппаратный ключ в роли подписывающего сертификат. `sign` — подпись
/// RSA PKCS#1 v1.5 по SHA-512 от данных (сырые 256 байт): так же ключ
/// подписывает и входы.
pub(crate) struct HwCa<F> {
    pub key: KeyData,
    pub sign: F,
    /// Причина отказа ключа: трейт подписи её не переносит.
    pub err: std::cell::RefCell<Option<anyhow::Error>>,
}

impl<F: Fn(&[u8]) -> Result<Vec<u8>>> signature::Signer<Signature> for HwCa<F> {
    fn try_sign(&self, msg: &[u8]) -> std::result::Result<Signature, signature::Error> {
        let made = (self.sign)(msg).and_then(|raw| {
            Signature::new(Algorithm::Rsa { hash: Some(HashAlg::Sha512) }, raw).map_err(|e| anyhow!("{e}"))
        });
        made.map_err(|e| {
            *self.err.borrow_mut() = Some(e);
            signature::Error::new()
        })
    }
}

impl<F> From<&HwCa<F>> for KeyData {
    fn from(c: &HwCa<F>) -> KeyData {
        c.key.clone()
    }
}

pub(crate) fn ca_line(pub_line: &str, principal: &str) -> String {
    format!("cert-authority,principals=\"{principal}\" {}", pub_line.trim())
}

/// Коды выхода `auto_script`.
pub(crate) const LINE_ADDED: i32 = 10;
pub(crate) const LINE_THERE: i32 = 0;

/// Команда, которой xFloat сам ставит строку пропуска при первом заходе
/// агента. Только строка пропуска: ни ключа, ни пароля не трогает.
///
/// Сначала — та ли это машина: обычный Linux (systemd) или macOS. Роутеры,
/// точки доступа и камеры либо не поймут команду, либо сами переписывают
/// свой authorized_keys (у UniFi примета — /etc/board.info): код 11.
/// Последняя строка файла без перевода строки — сначала перевод: иначе
/// приписали бы свою к чужому ключу и испортили его.
/// Строка — один раз: ssh пишет в журнал соединения не больше 1024 знаков,
/// а узнаём мы свою команду там только целиком.
pub(crate) fn auto_script(ca: &str) -> String {
    format!(
        "{{ [ -d /run/systemd/system ] || [ \"$(uname -s)\" = Darwin ]; }} && [ ! -e /etc/board.info ] || exit 11; \
         f=~/.ssh/authorized_keys; l='{ca}'; grep -qF \"$l\" \"$f\" 2>/dev/null && exit 0; \
         umask 077; mkdir -p ~/.ssh && touch \"$f\" || exit 12; \
         {{ [ ! -s \"$f\" ] || [ -z \"$(tail -c1 \"$f\")\" ] || echo >> \"$f\"; }} && echo \"$l\" >> \"$f\" || exit 12; exit 10"
    )
}

/// Выдать пропуск. `ca` — подписывающий (аппаратный ключ), `until` — срок
/// доступа (`u64::MAX` — пока не отзовут).
pub(crate) fn issue<S: ssh_key::SigningKey>(ca: &S, who: &str, targets: Vec<Target>, now: u64, until: u64) -> Result<Pass> {
    use rand::RngCore;
    if targets.is_empty() {
        bail!("{}", t2("в записях доступа нет входов по SSH", "the access has no SSH logins in its records"));
    }
    // Имена входов — в сертификат: сервер примет его, только если имя из
    // его строки есть в этом списке. У OpenSSH предел — 256 имён; входы
    // сверх него идут по-старому (соединение xFloat), пропуск их не знает.
    let mut names: Vec<String> = Vec::new();
    for t in &targets {
        let n = t.principal();
        if !names.contains(&n) && names.len() < MAX_PRINCIPALS {
            names.push(n);
        }
    }
    let granted: HashSet<String> = names.iter().cloned().collect();
    let targets: Vec<Target> = targets.into_iter().filter(|t| granted.contains(&t.principal())).collect();
    let mut rng = rand::rngs::OsRng;
    let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(|e| anyhow!("{}", crate::f2!("временный ключ не создан: {e}", "the temporary key was not created: {e}")))?;
    let end = until.min(now.saturating_add(MAX_LIFE));
    let key_id = format!("xfloat-{}-{now}", id_safe(who));
    let made = (|| -> ssh_key::Result<certificate::Certificate> {
        let mut b = certificate::Builder::new_with_random_nonce(
            &mut rng, key.public_key().key_data().clone(), now.saturating_sub(SKEW), end)?;
        b.serial(rng.next_u64())?;
        b.cert_type(certificate::CertType::User)?;
        b.key_id(key_id.clone())?;
        for n in &names {
            b.valid_principal(n.clone())?;
        }
        // Терминал и проброс портов (ProxyJump идёт через него). Проброс
        // агента и X11 не даём: пропуск — для входа, а не для переноса.
        for e in ["permit-port-forwarding", "permit-pty", "permit-user-rc"] {
            b.extension(e, "")?;
        }
        b.sign(ca)
    })();
    let cert = made.map_err(|e| anyhow!("{}", crate::f2!("сертификат не собран: {e}", "the certificate was not built: {e}")))?;
    // Подпись ключа — проверяем сразу: кривой пропуск хуже, чем никакого
    // (ssh молча перешёл бы к касанию, а причина осталась бы загадкой).
    cert.validate_at(now, &[ca.public_key().fingerprint(HashAlg::Sha256)])
        .map_err(|e| anyhow!("{}", crate::f2!("подпись ключа под пропуском не сошлась: {e}", "the key signature under the pass does not verify: {e}")))?;
    let blob = cert.to_bytes().map_err(|e| anyhow!("{}", crate::f2!("сертификат не упакован: {e}", "the certificate was not encoded: {e}")))?;
    Ok(Pass {
        key,
        blob,
        until: end,
        key_id,
        granted,
        targets: Mutex::new(targets),
        works: Mutex::new(HashSet::new()),
        used: Mutex::new(Vec::new()),
    })
}

impl Pass {
    pub(crate) fn blob(&self) -> &[u8] {
        &self.blob
    }

    pub(crate) fn until(&self) -> u64 {
        self.until
    }

    pub(crate) fn key_id(&self) -> &str {
        &self.key_id
    }

    pub(crate) fn valid(&self, now: u64) -> bool {
        now < self.until
    }

    /// Записи поменялись. Остаются только входы, вписанные в сертификат:
    /// новый вход появится в пропуске со следующей выдачей доступа.
    pub(crate) fn set_targets(&self, t: Vec<Target>) {
        *lock(&self.targets) = t.into_iter().filter(|t| self.granted.contains(&t.principal())).collect();
    }

    pub(crate) fn targets_len(&self) -> usize {
        lock(&self.targets).len()
    }

    /// Вход из записей доступа, которому принадлежит эта сессия: ключ
    /// сервера записан в `known_hosts` под адресом входа. `user` — логин
    /// из запроса входа (при перечислении ключей его ещё нет).
    pub(crate) fn target(&self, known: &Known, host_key: &KeyData, user: Option<&str>) -> Option<Target> {
        lock(&self.targets).iter()
            .filter(|t| user.is_none_or(|u| u == t.user))
            .find(|t| known.has(&t.host, t.port, host_key))
            .cloned()
    }

    /// Подпись запроса входа временным ключом — в виде, который ждёт ssh.
    pub(crate) fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        use signature::Signer;
        let sig: Signature = self.key.try_sign(data)
            .map_err(|e| anyhow!("{}", crate::f2!("подпись пропуском не прошла: {e}", "signing with the pass failed: {e}")))?;
        let mut out = Vec::new();
        put_str(&mut out, b"ssh-ed25519");
        put_str(&mut out, sig.as_bytes());
        Ok(out)
    }

    /// Сервер пропуск принял: дальше обычный ssh агента идёт на него
    /// напрямую, без удерживаемого соединения.
    pub(crate) fn note_works(&self, t: &Target) {
        lock(&self.works).insert(t.clone());
    }

    /// Сервер пропуск не принял (строку убрали): отметку снять.
    pub(crate) fn unwork(&self, t: &Target) -> bool {
        lock(&self.works).remove(t)
    }

    /// Есть ли такой вход в этом пропуске.
    pub(crate) fn covers(&self, host: &str, port: u16, user: &str) -> bool {
        lock(&self.targets).iter().any(|t| t.port == port && t.user == user && t.host.eq_ignore_ascii_case(host))
    }

    /// Сертификат строкой открытого ключа — для пробного входа «только
    /// пропуском» (IdentitiesOnly). Секрета в нём нет.
    pub(crate) fn cert_line(&self) -> String {
        use base64::Engine;
        format!("{CERT_ALG} {}", base64::engine::general_purpose::STANDARD.encode(&self.blob))
    }

    pub(crate) fn works(&self, host: &str, port: u16, user: &str) -> bool {
        lock(&self.works).iter().any(|t| t.port == port && t.user == user && t.host.eq_ignore_ascii_case(host))
    }

    pub(crate) fn works_len(&self) -> usize {
        lock(&self.works).len()
    }

    pub(crate) fn note_used(&self, p: Proc) {
        let mut v = lock(&self.used);
        if !v.contains(&p) {
            // Потолок: агент в цикле не раздует список; старые давно вышли.
            if v.len() >= 512 {
                v.remove(0);
            }
            v.push(p);
        }
    }

    /// Кого закрыть при отзыве (и забыть).
    pub(crate) fn take_used(&self) -> Vec<Proc> {
        std::mem::take(&mut *lock(&self.used))
    }
}

// ── запрос входа ────────────────────────────────────────────────────────

/// То, что ssh просит подписать при входе по ключу (RFC 4252, п. 7).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Auth<'a> {
    pub sid: &'a [u8],
    pub user: &'a str,
    pub alg: &'a str,
    pub key: &'a [u8],
    /// Ключ сервера — в привязанном к серверу виде запроса (OpenSSH 8.9+).
    pub host_key: Option<&'a [u8]>,
}

/// Разобрать данные под подпись. `None` — это не запрос входа по ключу
/// (например, подпись файла `ssh-keygen -Y sign`): пропуском такое не
/// подписываем.
pub(crate) fn parse_auth(data: &[u8]) -> Option<Auth<'_>> {
    let mut r = Rd { b: data, at: 0 };
    let sid = r.str()?;
    // SSH_MSG_USERAUTH_REQUEST
    if r.u8()? != 50 {
        return None;
    }
    let user = std::str::from_utf8(r.str()?).ok()?;
    if r.str()? != b"ssh-connection" {
        return None;
    }
    let bound = match r.str()? {
        b"publickey" => false,
        b"publickey-hostbound-v00@openssh.com" => true,
        _ => return None,
    };
    // «С подписью»: проба ключа без подписи агенту не приходит.
    if r.u8()? != 1 {
        return None;
    }
    let alg = std::str::from_utf8(r.str()?).ok()?;
    let key = r.str()?;
    let host_key = if bound { Some(r.str()?) } else { None };
    // Хвоста быть не должно: подписываем ровно запрос входа.
    if r.at != data.len() || sid.is_empty() || user.is_empty() {
        return None;
    }
    Some(Auth { sid, user, alg, key, host_key })
}

struct Rd<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Rd<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.at)?;
        self.at += 1;
        Some(v)
    }
    fn str(&mut self) -> Option<&'a [u8]> {
        let n = u32::from_be_bytes(self.b.get(self.at..self.at.checked_add(4)?)?.try_into().ok()?) as usize;
        let from = self.at + 4;
        let s = self.b.get(from..from.checked_add(n)?)?;
        self.at = from + n;
        Some(s)
    }
}

/// Можно ли подписать этот запрос пропуском, и для какого входа.
/// `bind_key`, `bind_sid` — привязка соединения с агентом к сессии
/// (session-bind): ключ сервера с проверенной подписью и идентификатор
/// сессии.
pub(crate) fn check(pass: &Pass, known: &Known, data: &[u8], bind_key: &KeyData, bind_sid: &[u8], now: u64) -> Result<Target> {
    if !pass.valid(now) {
        bail!("{}", t2("срок пропуска вышел — нужен новый доступ", "the pass has expired — a new access is needed"));
    }
    let Some(a) = parse_auth(data) else {
        bail!("{}", t2("пропуском подписывается только вход на сервер", "the pass signs server logins only"));
    };
    if a.alg != CERT_ALG || a.key != pass.blob() {
        bail!("{}", t2("в запросе входа не этот пропуск", "the login request does not carry this pass"));
    }
    // Сессия та самая, к которой привязано соединение: подпись под чужим
    // идентификатором сессии годилась бы для входа на другой сервер.
    if a.sid != bind_sid {
        bail!("{}", t2("запрос входа — от другой сессии", "the login request belongs to another session"));
    }
    if let Some(hk) = a.host_key {
        let same = PublicKey::from_bytes(hk).is_ok_and(|k| k.key_data() == bind_key);
        if !same {
            bail!("{}", t2("в запросе входа другой ключ сервера", "the login request names another server key"));
        }
    }
    pass.target(known, bind_key, Some(a.user))
        .ok_or_else(|| anyhow!("{}", crate::f2!("сервер или логин «{}» не из записей этого доступа",
            "the server or the login \"{}\" is not in this access's records", a.user)))
}

// ── known_hosts ─────────────────────────────────────────────────────────

/// Ключи серверов, которым этот компьютер уже доверяет.
#[derive(Default)]
pub(crate) struct Known {
    lines: Vec<(HostPatterns, KeyData)>,
    revoked: Vec<KeyData>,
}

impl Known {
    #[cfg(test)]
    pub(crate) fn parse(text: &str) -> Known {
        let mut k = Known::default();
        k.add(text);
        k
    }

    fn add(&mut self, text: &str) {
        // Построчно: одна кривая строка не должна прятать остальные.
        for line in text.lines() {
            let Some(Ok(e)) = KnownHosts::new(line).next() else { continue };
            let key = e.public_key().key_data().clone();
            match e.marker() {
                Some(Marker::Revoked) => self.revoked.push(key),
                // Ключи, удостоверяющие сертификаты серверов, — не ключи серверов.
                Some(Marker::CertAuthority) => {}
                None => self.lines.push((e.host_patterns().clone(), key)),
            }
        }
    }

    /// Файлы пользователя — те же, что читает ssh.
    pub(crate) fn load() -> Known {
        let mut k = Known::default();
        let home = std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default();
        if home.is_empty() {
            return k;
        }
        for f in ["known_hosts", "known_hosts2"] {
            if let Ok(text) = std::fs::read_to_string(std::path::Path::new(&home).join(".ssh").join(f)) {
                k.add(&text);
            }
        }
        k
    }

    /// Записан ли `key` за сервером `host:port`.
    pub(crate) fn has(&self, host: &str, port: u16, key: &KeyData) -> bool {
        if host.is_empty() || self.revoked.contains(key) {
            return false;
        }
        let name = if port == 22 { host.to_string() } else { format!("[{host}]:{port}") };
        self.lines.iter().any(|(p, k)| k == key && name_matches(p, &name))
    }
}

fn name_matches(p: &HostPatterns, name: &str) -> bool {
    match p {
        HostPatterns::Patterns(list) => {
            let lower = name.to_ascii_lowercase();
            let mut hit = false;
            for pat in list {
                let (neg, pat) = match pat.strip_prefix('!') {
                    Some(x) => (true, x),
                    None => (false, pat.as_str()),
                };
                if glob(pat.to_ascii_lowercase().as_bytes(), lower.as_bytes()) {
                    if neg {
                        return false;
                    }
                    hit = true;
                }
            }
            hit
        }
        HostPatterns::HashedName { salt, hash } => {
            use hmac::{Hmac, Mac};
            let Ok(mut m) = Hmac::<sha1::Sha1>::new_from_slice(salt) else { return false };
            m.update(name.as_bytes());
            m.verify_slice(hash).is_ok()
        }
    }
}

/// Шаблон known_hosts: `*` — любая строка, `?` — один знак.
fn glob(p: &[u8], s: &[u8]) -> bool {
    match (p.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => glob(&p[1..], s) || (!s.is_empty() && glob(p, &s[1..])),
        (Some(b'?'), Some(_)) => glob(&p[1..], &s[1..]),
        (Some(a), Some(b)) if a == b => glob(&p[1..], &s[1..]),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> PrivateKey {
        PrivateKey::random(&mut rand::rngs::OsRng, Algorithm::Ed25519).unwrap()
    }

    fn t(user: &str, host: &str, port: u16) -> Target {
        Target { host: host.into(), port, user: user.into() }
    }

    fn line(host: &str, k: &PrivateKey) -> String {
        format!("{host} {}", k.public_key().to_openssh().unwrap())
    }

    /// Запрос входа, как его собирает ssh.
    fn auth(sid: &[u8], user: &str, alg: &str, key: &[u8], host_key: Option<&[u8]>) -> Vec<u8> {
        let mut d = Vec::new();
        put_str(&mut d, sid);
        d.push(50);
        put_str(&mut d, user.as_bytes());
        put_str(&mut d, b"ssh-connection");
        put_str(&mut d, if host_key.is_some() { b"publickey-hostbound-v00@openssh.com".as_slice() } else { b"publickey" });
        d.push(1);
        put_str(&mut d, alg.as_bytes());
        put_str(&mut d, key);
        if let Some(h) = host_key {
            put_str(&mut d, h);
        }
        d
    }

    #[test]
    fn propusk_sobiraetsya_i_proveryaetsya() {
        let ca = key();
        let now = 1_800_000_000;
        let p = issue(&ca, "Claude Code · Project", vec![t("dev", "192.0.2.21", 22), t("root", "192.0.2.5", 2222), t("dev", "192.0.2.22", 22)],
            now, now + 3600).unwrap();
        assert!(p.valid(now) && p.valid(now + 3599) && !p.valid(now + 3600));
        assert_eq!(p.key_id(), format!("xfloat-Claude-Code-Project-{now}"));
        let cert = certificate::Certificate::from_bytes(p.blob()).unwrap();
        assert_eq!(cert.cert_type(), certificate::CertType::User);
        // Имена входов — по одному на «логин@адрес:порт», сами адреса не видны.
        assert_eq!(cert.valid_principals(), [principal("dev", "192.0.2.21", 22), principal("root", "192.0.2.5", 2222),
            principal("dev", "192.0.2.22", 22)]);
        assert!(cert.valid_principals().iter().all(|n| n.starts_with("xf-") && n.len() == 27 && !n.contains("192")));
        assert_eq!(principal("dev", " Srv.Example.ORG ", 22), principal("dev", "srv.example.org", 22));
        assert_ne!(principal("dev", "192.0.2.21", 22), principal("root", "192.0.2.21", 22));
        assert_ne!(principal("dev", "192.0.2.21", 22), principal("dev", "192.0.2.21", 2222));
        assert_eq!(cert.valid_before(), now + 3600);
        assert_eq!(cert.valid_after(), now - SKEW);
        assert!(cert.critical_options().is_empty());
        let ext: Vec<&str> = cert.extensions().keys().map(String::as_str).collect();
        assert_eq!(ext, ["permit-port-forwarding", "permit-pty", "permit-user-rc"], "без проброса агента и X11");
        // Подписан именно этим ключом, чужим — нет.
        let fp = ca.public_key().fingerprint(HashAlg::Sha256);
        assert!(cert.validate_at(now, &[fp]).is_ok());
        assert!(cert.validate_at(now, &[key().public_key().fingerprint(HashAlg::Sha256)]).is_err());
        assert!(cert.validate_at(now + 3600, &[ca.public_key().fingerprint(HashAlg::Sha256)]).is_err(), "срок вышел");
        // Подпись пропуском проверяется ключом из сертификата.
        let sig = p.sign(b"data").unwrap();
        let parsed = Signature::try_from(sig.as_slice()).unwrap();
        use signature::Verifier;
        assert!(cert.public_key().verify(b"data", &parsed).is_ok());
        assert!(cert.public_key().verify(b"other", &parsed).is_err());
        // Отладочный вывод ключа не содержит.
        assert_eq!(format!("{p:?}"), format!("Pass(xfloat-Claude-Code-Project-{now}, до {})", now + 3600));
    }

    #[test]
    fn srok_bessrochnogo_dostupa_ogranichen() {
        let ca = key();
        let now = 1_800_000_000;
        let p = issue(&ca, "a", vec![t("u", "h", 22)], now, u64::MAX).unwrap();
        assert_eq!(p.until(), now + MAX_LIFE);
        assert!(issue(&ca, "a", vec![], now, u64::MAX).is_err(), "без входов по SSH пропуск не нужен");
        assert_eq!(id_safe("Агент №1"), "1");
        assert_eq!(id_safe("…"), "agent");
    }

    #[test]
    fn zapros_vhoda_razbiraetsya_strogo() {
        let a = auth(b"SID", "dev", CERT_ALG, b"KEY", None);
        assert_eq!(parse_auth(&a), Some(Auth { sid: b"SID", user: "dev", alg: CERT_ALG, key: b"KEY", host_key: None }));
        let b = auth(b"SID", "dev", CERT_ALG, b"KEY", Some(b"HOST"));
        assert_eq!(parse_auth(&b).unwrap().host_key, Some(b"HOST".as_slice()));
        // Хвост, обрыв, другой способ входа, пустой логин.
        let mut tail = a.clone();
        tail.push(0);
        assert_eq!(parse_auth(&tail), None);
        assert_eq!(parse_auth(&a[..a.len() - 1]), None);
        assert_eq!(parse_auth(&auth(b"SID", "", CERT_ALG, b"KEY", None)), None);
        assert_eq!(parse_auth(&auth(b"", "dev", CERT_ALG, b"KEY", None)), None);
        let mut pw = Vec::new();
        put_str(&mut pw, b"SID");
        pw.push(50);
        put_str(&mut pw, b"dev");
        put_str(&mut pw, b"ssh-connection");
        put_str(&mut pw, b"password");
        pw.push(1);
        put_str(&mut pw, b"x");
        put_str(&mut pw, b"y");
        assert_eq!(parse_auth(&pw), None);
        // Подпись файла (ssh-keygen -Y sign) — не вход.
        assert_eq!(parse_auth(b"SSHSIG\0\0\0\x04file"), None);
        assert_eq!(parse_auth(b""), None);
        // Длина строки за границей данных.
        assert_eq!(parse_auth(&[0xff, 0xff, 0xff, 0xff, 1, 2]), None);
    }

    #[test]
    fn known_hosts_po_adresu_portu_i_klyuchu() {
        let (a, b, c) = (key(), key(), key());
        let (ka, kb, kc) = (a.public_key().key_data().clone(), b.public_key().key_data().clone(), c.public_key().key_data().clone());
        let text = [
            line("192.0.2.21", &a),
            line("[192.0.2.5]:2222,srv.example.org", &b),
            "кривая строка без ключа".to_string(),
            line("*.lab.example.org,!bad.lab.example.org", &c),
            String::new(),
        ].join("\n");
        let k = Known::parse(&text);
        assert!(k.has("192.0.2.21", 22, &ka));
        assert!(!k.has("192.0.2.21", 22, &kb), "ключ другого сервера");
        assert!(!k.has("192.0.2.21", 2222, &ka), "другой порт — другая запись");
        assert!(k.has("192.0.2.5", 2222, &kb));
        assert!(!k.has("192.0.2.5", 22, &kb));
        assert!(k.has("SRV.example.org", 22, &kb), "регистр имени не важен");
        assert!(k.has("a.lab.example.org", 22, &kc));
        assert!(!k.has("bad.lab.example.org", 22, &kc), "исключение в шаблоне");
        assert!(!k.has("", 22, &ka));
        // Отозванный ключ не годится ни для какого адреса.
        let rev = format!("{text}\n@revoked * {}", a.public_key().to_openssh().unwrap());
        assert!(!Known::parse(&rev).has("192.0.2.21", 22, &ka));
        // Хешированная запись (HashKnownHosts yes).
        use base64::Engine;
        use hmac::{Hmac, Mac};
        let salt = b"0123456789abcdefghij";
        let mut m = Hmac::<sha1::Sha1>::new_from_slice(salt).unwrap();
        m.update(b"192.0.2.77");
        let b64 = |x: &[u8]| base64::engine::general_purpose::STANDARD.encode(x);
        let hashed = format!("|1|{}|{} {}", b64(salt), b64(&m.finalize().into_bytes()), a.public_key().to_openssh().unwrap());
        let kh = Known::parse(&hashed);
        assert!(kh.has("192.0.2.77", 22, &ka));
        assert!(!kh.has("192.0.2.78", 22, &ka));
        assert!(glob(b"a*c?", b"abbbcd") && !glob(b"a*c?", b"abbbc") && glob(b"*", b""));
    }

    /// Главное правило: пропуск подписывает вход только на сервер из
    /// записей доступа — и узнаёт сервер по его ключу, а не со слов ssh.
    #[test]
    fn podpis_tolko_dlya_servera_iz_dostupa() {
        let ca = key();
        let now = 1_800_000_000;
        let (srv, other) = (key(), key());
        let (ks, ko) = (srv.public_key().key_data().clone(), other.public_key().key_data().clone());
        let known = Known::parse(&[line("192.0.2.21", &srv), line("198.51.100.9", &other)].join("\n"));
        let p = issue(&ca, "a", vec![t("dev", "192.0.2.21", 22)], now, now + 600).unwrap();
        let hk = srv.public_key().to_bytes().unwrap();
        let ok = auth(b"SID-1", "dev", CERT_ALG, p.blob(), Some(&hk));
        assert_eq!(check(&p, &known, &ok, &ks, b"SID-1", now).unwrap(), t("dev", "192.0.2.21", 22));
        // Без привязки к серверу в самом запросе (старый ssh) — тоже да:
        // сервер известен по привязке соединения.
        let plain = auth(b"SID-1", "dev", CERT_ALG, p.blob(), None);
        assert!(check(&p, &known, &plain, &ks, b"SID-1", now).is_ok());
        let no = |data: &[u8], key: &KeyData, sid: &[u8], at: u64| check(&p, &known, data, key, sid, at).unwrap_err().to_string();
        // Сервер известен компьютеру, но в доступ не входит.
        assert!(no(&auth(b"SID-1", "dev", CERT_ALG, p.blob(), None), &ko, b"SID-1", now).contains("не из записей"));
        // Логин не из записи.
        assert!(no(&auth(b"SID-1", "root", CERT_ALG, p.blob(), None), &ks, b"SID-1", now).contains("не из записей"));
        // Чужая сессия: подпись ушла бы на другой сервер.
        assert!(no(&ok, &ks, b"SID-2", now).contains("другой сессии"));
        // В запросе ключ одного сервера, соединение привязано к другому.
        let hk2 = other.public_key().to_bytes().unwrap();
        assert!(no(&auth(b"SID-1", "dev", CERT_ALG, p.blob(), Some(&hk2)), &ks, b"SID-1", now).contains("другой ключ сервера"));
        // Не этот пропуск, не тот алгоритм, не вход вовсе, срок вышел.
        assert!(no(&auth(b"SID-1", "dev", CERT_ALG, b"other", None), &ks, b"SID-1", now).contains("не этот пропуск"));
        assert!(no(&auth(b"SID-1", "dev", "ssh-ed25519", p.blob(), None), &ks, b"SID-1", now).contains("не этот пропуск"));
        assert!(no(b"SSHSIG...", &ks, b"SID-1", now).contains("только вход"));
        assert!(no(&ok, &ks, b"SID-1", now + 600).contains("срок"));
        // Записи обновились: сервер добавили — в сертификате его имени нет,
        // сервер пропуск не принял бы; служба его и не предлагает.
        p.set_targets(vec![t("dev", "192.0.2.21", 22), t("dev", "198.51.100.9", 22)]);
        assert!(check(&p, &known, &auth(b"S", "dev", CERT_ALG, p.blob(), None), &ko, b"S", now).is_err());
        assert_eq!(p.targets_len(), 1);
    }

    /// Строка ставится настоящим шеллом: один раз, не портя соседей.
    /// Проверка «та ли машина» здесь отвечает «да» только на macOS и на
    /// Linux с systemd — на прочих (контейнер CI) тест молчит.
    #[cfg(unix)]
    #[test]
    fn stroka_stavitsya_sama_i_ne_portit_sosedey() {
        let home = std::env::temp_dir().join(format!("xf-auto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let ca = ca_line("ssh-rsa AAAAB3NzaC1yc2E xfloat", "xf-0a1b");
        let run = || std::process::Command::new("sh").arg("-c").arg(auto_script(&ca)).env("HOME", &home).status().unwrap().code();
        let first = run();
        if first == Some(11) {
            return;
        }
        let f = home.join(".ssh/authorized_keys");
        let text = || std::fs::read_to_string(&f).unwrap();
        assert_eq!(first, Some(LINE_ADDED));
        assert_eq!(text(), format!("{ca}\n"));
        assert_eq!(run(), Some(LINE_THERE));
        assert_eq!(text(), format!("{ca}\n"));
        // У последнего ключа нет перевода строки — он должен уцелеть.
        std::fs::write(&f, "ssh-ed25519 AAAA other").unwrap();
        assert_eq!(run(), Some(LINE_ADDED));
        assert_eq!(text(), format!("ssh-ed25519 AAAA other\n{ca}\n"));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn otmetki_rabotaet_i_kto_voshyol() {
        let p = issue(&key(), "a", vec![t("dev", "192.0.2.21", 22)], 1, 100).unwrap();
        assert!(!p.works("192.0.2.21", 22, "dev"));
        p.note_works(&t("dev", "192.0.2.21", 22));
        assert!(p.works("192.0.2.21", 22, "dev") && !p.works("192.0.2.21", 22, "root") && !p.works("192.0.2.21", 2222, "dev"));
        assert_eq!(p.works_len(), 1);
        let pr = |pid, start| Proc { pid, start, tcp: Vec::new() };
        p.note_used(pr(10, 5));
        p.note_used(pr(10, 5));
        p.note_used(pr(11, 6));
        assert_eq!(p.take_used(), [pr(10, 5), pr(11, 6)]);
        assert!(p.take_used().is_empty());
        assert_eq!(ca_line(" ssh-rsa AAAA xfloat 1 \n", "xf-0a1b"), "cert-authority,principals=\"xf-0a1b\" ssh-rsa AAAA xfloat 1");
        assert_eq!(t("u", "h", 22).words(), "u@h");
        assert_eq!(t("u", "h", 2222).words(), "u@h:2222");
    }

    /// Аппаратный ключ подписывает RSA: проверяем ту же дорогу с ключом
    /// из памяти — сырая подпись PKCS#1 v1.5 по SHA-512 принимается.
    #[test]
    fn podpis_apparatnym_klyuchom_rsa() {
        use rsa::signature::{SignatureEncoding, Signer as _};
        let sk = PrivateKey::random(&mut rand::rngs::OsRng, Algorithm::Rsa { hash: None }).unwrap();
        // Подписываем крейтом rsa: в ssh-key 0.6.7 подпись RSA не работает
        // (см. sshkey::rsa_key) — а проверка работает, она здесь и нужна.
        let ssh_key::private::KeypairData::Rsa(kp) = sk.key_data() else { panic!("не RSA") };
        let k = crate::sshkey::rsa_key(kp).unwrap();
        let ca = HwCa {
            key: sk.public_key().key_data().clone(),
            sign: |data: &[u8]| -> Result<Vec<u8>> {
                Ok(rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha512>::new(k.clone()).try_sign(data)?.to_vec())
            },
            err: std::cell::RefCell::new(None),
        };
        let now = 1_800_000_000;
        let p = issue(&ca, "a", vec![t("dev", "192.0.2.21", 22)], now, now + 60)
            .unwrap_or_else(|e| panic!("{e} / {:?}", ca.err.borrow()));
        let cert = certificate::Certificate::from_bytes(p.blob()).unwrap();
        assert_eq!(cert.signature_key(), &ca.key);
        assert!(cert.validate_at(now, &[sk.public_key().fingerprint(HashAlg::Sha256)]).is_ok());
        // Ключ отказал (не коснулись) — причина доходит до человека.
        let bad = HwCa {
            key: ca.key.clone(),
            sign: |_: &[u8]| -> Result<Vec<u8>> { bail!("ключа не коснулись") },
            err: std::cell::RefCell::new(None),
        };
        assert!(issue(&bad, "a", vec![t("dev", "192.0.2.21", 22)], now, now + 60).is_err());
        assert_eq!(bad.err.borrow().as_ref().unwrap().to_string(), "ключа не коснулись");
    }
}
