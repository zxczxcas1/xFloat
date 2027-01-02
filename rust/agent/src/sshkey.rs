
use crate::daemon::t2;
use anyhow::{bail, Context, Result};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
use std::io::{Read, Write};
use crate::plat::fs::PermissionsExt;
#[cfg(unix)]
use crate::plat::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Проверенный и приведённый к одному виду ключ.
pub struct Parsed {
    /// OpenSSH PEM без пароля, переводы строк — `\n`.
    pub pem: Zeroizing<String>,
    /// SHA256:… — им ключ узнаётся в списках и журнале.
    pub fp: String,
    /// Открытая строка `тип base64 комментарий`.
    pub pub_line: String,
}

/// Ключ в отладочный вывод не попадает — только отпечаток.
impl std::fmt::Debug for Parsed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Parsed({})", self.fp)
    }
}

/// Похоже ли значение на закрытый ключ — чтобы `password=value` и
/// `secret_file` с ключом легли в поле ключа, а не паролем.
pub fn looks_private(text: &str) -> bool {
    let t = text.trim_start();
    t.starts_with("-----BEGIN ") && t.contains("PRIVATE KEY-----")
}

/// Закрытый ключ из текста OpenSSH.
///
/// ssh-keygen пишет закрытое число ECDSA без ведущих нулей, а библиотека
/// (ssh-key 0.6) ждёт его полной длины: не читался каждый 256-й ключ P-256
/// и P-384 и каждый второй P-521. Дополняем число нулями и пробуем ещё раз.
pub(crate) fn from_openssh(pem: &str) -> Result<PrivateKey, ssh_key::Error> {
    PrivateKey::from_openssh(pem).or_else(|e| {
        match remake_ecdsa(pem, |d, size| {
            let at = d.iter().position(|b| *b != 0).unwrap_or(d.len());
            let d = &d[at..];
            (d.len() < size).then(|| {
                let mut out = Zeroizing::new(vec![0u8; size]);
                out[size - d.len()..].copy_from_slice(d);
                out
            })
        }) {
            Some(wide) => PrivateKey::from_openssh(wide.as_str()),
            None => Err(e),
        }
    })
}

/// Пересобрать незашифрованный ключ ECDSA, заменив закрытое число.
/// `None` — это не такой ключ или менять нечего.
fn remake_ecdsa(
    pem: &str,
    f: impl FnOnce(&[u8], usize) -> Option<Zeroizing<Vec<u8>>>,
) -> Option<Zeroizing<String>> {
    use base64::Engine as _;
    const HEAD: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
    const TAIL: &str = "-----END OPENSSH PRIVATE KEY-----";
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    let b64 = base64::engine::general_purpose::STANDARD;
    let body = pem.trim().strip_prefix(HEAD)?.strip_suffix(TAIL)?;
    let body: Zeroizing<String> = Zeroizing::new(body.split_whitespace().collect());
    let raw = Zeroizing::new(b64.decode(body.as_bytes()).ok()?);
    let mut r = raw.strip_prefix(MAGIC)?;
    let (cipher, kdf, opts) = (take_str(&mut r)?, take_str(&mut r)?, take_str(&mut r)?);
    if cipher != b"none" || r.get(..4)? != 1u32.to_be_bytes() {
        return None;
    }
    r = &r[4..];
    let public = take_str(&mut r)?;
    let mut p = take_str(&mut r)?;
    let check = p.get(..8)?;
    p = &p[8..];
    let (alg, curve, point) = (take_str(&mut p)?, take_str(&mut p)?, take_str(&mut p)?);
    let size = match curve {
        b"nistp256" => 32,
        b"nistp384" => 48,
        b"nistp521" => 66,
        _ => return None,
    };
    if !alg.starts_with(b"ecdsa-sha2-") {
        return None;
    }
    let d = f(take_str(&mut p)?, size)?;
    let comment = take_str(&mut p)?;
    // Запас с лихвой: рост вектора оставил бы копию секрета в куче.
    let mut inner = Zeroizing::new(Vec::with_capacity(raw.len() + 128));
    inner.extend_from_slice(check);
    for x in [alg, curve, point, d.as_slice(), comment] {
        put_str(&mut inner, x);
    }
    let mut pad = 1u8;
    while inner.len() % 8 != 0 {
        inner.push(pad);
        pad += 1;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(raw.len() + 256));
    out.extend_from_slice(MAGIC);
    for x in [cipher, kdf, opts] {
        put_str(&mut out, x);
    }
    out.extend_from_slice(&1u32.to_be_bytes());
    put_str(&mut out, public);
    put_str(&mut out, &inner);
    let text = Zeroizing::new(b64.encode(out.as_slice()));
    let mut pem = Zeroizing::new(String::with_capacity(text.len() * 2 + 128));
    pem.push_str(HEAD);
    for line in text.as_bytes().chunks(70) {
        pem.push('\n');
        pem.push_str(std::str::from_utf8(line).ok()?);
    }
    pem.push('\n');
    pem.push_str(TAIL);
    pem.push('\n');
    Some(pem)
}

/// Разобрать вставленный текст ключа. Старый PEM и ключ под паролем —
/// отказ с подсказкой, что сделать, а не «не получилось».
pub fn parse(text: &str) -> Result<Parsed> {
    let t = text.trim();
    if t.len() > 32 * 1024 {
        bail!("{}", t2("ключ длиннее 32 КБ — это не ключ SSH", "the key is over 32 KB — this is not an SSH key"));
    }
    if !looks_private(t) {
        bail!("{}", t2(
            "это не закрытый ключ: нужен текст, начинающийся с -----BEGIN OPENSSH PRIVATE KEY-----",
            "this is not a private key: expected text starting with -----BEGIN OPENSSH PRIVATE KEY-----"));
    }
    if !t.contains("BEGIN OPENSSH PRIVATE KEY") {
        bail!("{}", t2(
            "ключ в старом формате PEM — пересохраните его в формате OpenSSH: ssh-keygen -p -f <файл>",
            "the key is in the old PEM format — re-save it as OpenSSH: ssh-keygen -p -f <file>"));
    }
    // Вставка из почты и мессенджеров приносит \r\n и пробелы по краям строк.
    let norm: Zeroizing<String> = Zeroizing::new(
        t.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n") + "\n");
    let key = from_openssh(&norm).map_err(|e| anyhow::anyhow!("{}",
        crate::f2!("ключ не разобрать: {e}", "the key cannot be parsed: {e}")))?;
    if key.is_encrypted() {
        bail!("{}", t2(
            "ключ защищён паролем — сохраните копию без пароля (ssh-keygen -p -N \"\" -f <копия>) и вставьте её",
            "the key is passphrase-protected — save a copy without it (ssh-keygen -p -N \"\" -f <copy>) and paste that"));
    }
    let pem = key.to_openssh(LineEnding::LF).context(t2("ключ не пересобрать", "the key cannot be re-encoded"))?;
    let public = key.public_key();
    Ok(Parsed {
        pem,
        fp: public.fingerprint(HashAlg::Sha256).to_string(),
        pub_line: public.to_openssh().unwrap_or_default(),
    })
}

/// Разовый агент: сокет, открытая половина ключа и рубильник. Сам гаснет
/// по сроку или после `max_signs` подписей; `close` — раньше.
pub struct OneShot {
    pub sock: PathBuf,
    pub pubfile: PathBuf,
    pub fp: String,
    stop: Arc<AtomicBool>,
}

impl OneShot {
    pub fn close(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
    /// Флаги ssh: только этот ключ, только из этого агента.
    pub fn ssh_opts(&self) -> Vec<String> {
        identity_opts(&self.sock.display().to_string(), &self.pubfile.display().to_string())
    }
}

/// Значение пути для `-o Ключ=…` в кавычках ssh. Каталог службы на маке —
/// «Application Support», с пробелом, и без кавычек ssh режет путь на
/// слова: «keyword identityagent extra arguments at end of line» — вход
/// закрытым ключом не шёл вовсе.
///
/// Канал Windows (`\\.\pipe\…`) пишется прямыми косыми: в кавычках ssh
/// понимает `\\` как экранирование и съел бы половину пути.
pub fn cfg_path(p: &str) -> String {
    format!("\"{}\"", crate::plat::pipe_cfg_form(&p.replace('"', "")))
}

/// `-o` разового агента: только этот ключ, только из этого агента.
pub fn identity_opts(sock: &str, pubfile: &str) -> Vec<String> {
    vec![
        "-o".into(), format!("IdentityAgent={}", cfg_path(sock)),
        "-o".into(), "IdentitiesOnly=yes".into(),
        "-o".into(), format!("IdentityFile={}", cfg_path(pubfile)),
    ]
}

/// Слово для оболочки в одинарных кавычках.
pub fn sh_word(w: &str) -> String {
    if !w.is_empty() && w.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:=@%,+".contains(c)) {
        return w.to_string();
    }
    format!("'{}'", w.replace('\'', "'\\''"))
}

/// Промежуточный хост («ходить через»).
pub struct Hop {
    pub host: String,
    pub port: u16,
    pub user: String,
}

/// Флаги ssh для входа через промежуточный хост. Свой закрытый ключ у
/// промежуточного (`key` — сокет и открытая половина разового агента) —
/// ProxyCommand со СВОИМ ssh и своим агентом: ProxyJump флаги `-o`
/// внешнего ssh промежуточному не передаёт, и тот пошёл бы ключом YubiKey.
/// Без ключа — ProxyJump: промежуточный входит ключом YubiKey из
/// SSH_AUTH_SOCK. `batch` — служба без окна: вопросов ssh не задаёт, и
/// промежуточный тоже идёт своим ssh с теми же правилами.
pub fn hop_opts(h: &Hop, key: Option<(&str, &str)>, batch: bool) -> Vec<String> {
    if key.is_none() && !batch {
        return vec!["-o".into(), format!("ProxyJump={}@{}:{}", h.user, h.host, h.port)];
    }
    let mut w: Vec<String> = vec!["ssh".into()];
    if let Some((sock, pubfile)) = key {
        w.extend(identity_opts(sock, pubfile));
    }
    if batch {
        for o in ["BatchMode=yes", "StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null",
                  "ConnectTimeout=8", "LogLevel=ERROR"] {
            w.extend(["-o".to_string(), o.to_string()]);
        }
    }
    w.extend(["-p".into(), h.port.to_string(), "-W".into(), "[%h]:%p".into(), format!("{}@{}", h.user, h.host)]);
    let cmd = w.iter().map(|x| sh_word(x)).collect::<Vec<_>>().join(" ");
    vec!["-o".into(), format!("ProxyCommand={cmd}")]
}

/// Держит агент, пока жив: для работы службы (несколько сессий подряд).
pub struct Guard(pub OneShot);
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.close();
    }
}

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn take_str<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    if b.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
    let rest = &b[4..];
    if rest.len() < n {
        return None;
    }
    let (s, tail) = rest.split_at(n);
    *b = tail;
    Some(s)
}

/// Закрытый ключ RSA для крейта rsa. Сами, а не `TryFrom` из ssh-key:
/// в 0.6.7 он собирает ключ из множителей (p, p) вместо (p, q), и
/// подпись RSA там не работает вовсе.
pub(crate) fn rsa_key(kp: &ssh_key::private::RsaKeypair) -> Option<rsa::PrivateKey> {
    let n = |m: &ssh_key::Mpint| m.as_positive_bytes().map(rsa::BoxedUint::from_be_slice_vartime);
    let k = rsa::PrivateKey::from_components(
        n(&kp.public.n)?, n(&kp.public.e)?, n(&kp.private.d)?,
        vec![n(&kp.private.p)?, n(&kp.private.q)?],
    ).ok()?;
    k.validate().ok()?;
    Some(k)
}

/// Подпись в проводном виде SSH: string(алгоритм) + string(подпись).
fn sign_blob(key: &PrivateKey, data: &[u8], flags: u32) -> Option<Vec<u8>> {
    use signature::Signer;
    let sig: ssh_key::Signature = match key.key_data() {
        // RSA: хэш выбирает клиент флагом; ssh-rsa (SHA-1) не подписываем.
        ssh_key::private::KeypairData::Rsa(kp) => {
            use rsa::signature::{SignatureEncoding, Signer as _};
            let k = rsa_key(kp)?;
            let (hash, raw) = if flags & RSA_SHA2_512 != 0 {
                (HashAlg::Sha512, rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha512>::new(k).try_sign(data).ok()?.to_vec())
            } else if flags & RSA_SHA2_256 != 0 {
                (HashAlg::Sha256, rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(k).try_sign(data).ok()?.to_vec())
            } else {
                return None;
            };
            ssh_key::Signature::new(Algorithm::Rsa { hash: Some(hash) }, raw).ok()?
        }
        _ => key.try_sign(data).ok()?,
    };
    let mut out = Vec::new();
    put_str(&mut out, sig.algorithm().as_str().as_bytes());
    put_str(&mut out, sig.as_bytes());
    Some(out)
}

/// Ответ на одно сообщение агента. Второй элемент — была ли подпись.
fn answer(key: &PrivateKey, blob: &[u8], msg: &[u8]) -> (Vec<u8>, bool) {
    match msg.first() {
        Some(&REQUEST_IDENTITIES) => {
            let mut out = vec![IDENTITIES_ANSWER];
            out.extend_from_slice(&1u32.to_be_bytes());
            put_str(&mut out, blob);
            put_str(&mut out, b"xfloat");
            (out, false)
        }
        Some(&SIGN_REQUEST) => {
            let mut b = &msg[1..];
            let (Some(k), Some(data)) = (take_str(&mut b), take_str(&mut b)) else {
                return (vec![FAILURE], false);
            };
            let flags = if b.len() >= 4 { u32::from_be_bytes([b[0], b[1], b[2], b[3]]) } else { 0 };
            if k != blob {
                return (vec![FAILURE], false);
            }
            match sign_blob(key, data, flags) {
                Some(sig) => {
                    let mut out = vec![SIGN_RESPONSE];
                    put_str(&mut out, &sig);
                    (out, true)
                }
                None => (vec![FAILURE], false),
            }
        }
        // session-bind и прочие расширения не поддерживаем: ssh это
        // переживает, а ключ живёт не дольше одной-двух сессий.
        _ => (vec![FAILURE], false),
    }
}

/// Одно соединение: сообщения до обрыва. Возвращает число подписей.
fn serve_conn<S: Read + Write>(mut s: S, key: &PrivateKey, blob: &[u8], left: u32) -> u32 {
    let mut signed = 0;
    loop {
        let mut len = [0u8; 4];
        if s.read_exact(&mut len).is_err() {
            return signed;
        }
        let n = u32::from_be_bytes(len) as usize;
        if n == 0 || n > 256 * 1024 {
            return signed;
        }
        let mut msg = vec![0u8; n];
        if s.read_exact(&mut msg).is_err() {
            return signed;
        }
        let (resp, did) = if signed >= left {
            (vec![FAILURE], false)
        } else {
            answer(key, blob, &msg)
        };
        if did {
            signed += 1;
        }
        if s.write_all(&(resp.len() as u32).to_be_bytes()).is_err() || s.write_all(&resp).is_err() {
            return signed;
        }
    }
}

/// Поднять разовый агент для ключа `pem` в каталоге `base` (каталог
/// службы). Срок `ttl` и предел подписей — чем меньше, тем лучше: ssh
/// просит одну подпись на вход.
pub fn serve_in(base: &std::path::Path, pem: &str, ttl: Duration, max_signs: u32) -> Result<OneShot> {
    let key = from_openssh(pem).context(t2("ключ не разобрать", "the key cannot be parsed"))?;
    if key.is_encrypted() {
        bail!("{}", t2("ключ защищён паролем", "the key is passphrase-protected"));
    }
    let public = key.public_key().clone();
    let blob = public.to_bytes().context(t2("открытая половина ключа", "the public half of the key"))?;
    std::fs::create_dir_all(base).ok();
    // Короткое имя: у пути unix-сокета предел ~104 байта.
    let dir = base.join(format!("k-{:08x}", rand::random::<u32>()));
    std::fs::create_dir(&dir).context(t2("каталог разового агента", "the one-shot agent directory"))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let sock = dir.join("a.sock");
    let pubfile = dir.join("id.pub");
    let cleanup = {
        let dir = dir.clone();
        move || {
            let _ = std::fs::remove_dir_all(&dir);
        }
    };
    #[cfg(windows)]
    {
        let _ = sock;
        serve_pipe(dir, pubfile, cleanup, key, blob, public, ttl, max_signs)
    }
    #[cfg(unix)]
    serve_sock(sock, pubfile, cleanup, key, blob, public, ttl, max_signs)
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn serve_sock(
    sock: PathBuf,
    pubfile: PathBuf,
    cleanup: impl FnOnce() + Send + 'static,
    key: PrivateKey,
    blob: Vec<u8>,
    public: ssh_key::PublicKey,
    ttl: Duration,
    max_signs: u32,
) -> Result<OneShot> {
    let listener = match UnixListener::bind(&sock) {
        Ok(l) => l,
        Err(e) => {
            cleanup();
            return Err(e).context(t2("сокет разового агента", "the one-shot agent socket"));
        }
    };
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
    std::fs::write(&pubfile, format!("{}\n", public.to_openssh().unwrap_or_default()))?;
    std::fs::set_permissions(&pubfile, std::fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    std::thread::spawn(move || {
        let deadline = Instant::now() + ttl;
        let mut left = max_signs;
        while left > 0 && Instant::now() < deadline && !stop2.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    // Свой пользователь — как у основного агента (peer.rs).
                    if crate::peer::check(&s).is_err() {
                        continue;
                    }
                    left = left.saturating_sub(serve_conn(s, &key, &blob, left));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(40)),
            }
        }
        drop(listener);
        cleanup();
        // `key` уходит здесь: ssh-key зануляет закрытую часть при сбросе.
    });
    Ok(OneShot { sock, pubfile, fp: public.fingerprint(HashAlg::Sha256).to_string(), stop })
}

/// Windows: разовый агент — на своём именованном канале со случайным
/// именем (ACL — только этот пользователь, см. plat::pipe). Блокирующий
/// accept будит отдельный поток: по сроку или `close` он сам подключается
/// к каналу, и цикл видит, что пора гаснуть. Открытая половина ключа —
/// файлом в каталоге службы, как на unix.
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn serve_pipe(
    _dir: PathBuf,
    pubfile: PathBuf,
    cleanup: impl FnOnce() + Send + 'static,
    key: PrivateKey,
    blob: Vec<u8>,
    public: ssh_key::PublicKey,
    ttl: Duration,
    max_signs: u32,
) -> Result<OneShot> {
    use crate::plat::pipe::{PipeListener, PipeStream};
    let name = format!(r"\\.\pipe\xfloat-k-{:016x}", rand::random::<u64>());
    let mut listener = match PipeListener::bind(&name) {
        Ok(l) => l,
        Err(e) => {
            cleanup();
            return Err(e).context(t2("канал разового агента", "the one-shot agent pipe"));
        }
    };
    std::fs::write(&pubfile, format!("{}\n", public.to_openssh().unwrap_or_default()))?;
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + ttl;
    {
        let (stop, done, name) = (stop.clone(), done.clone(), name.clone());
        std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                if stop.load(Ordering::SeqCst) || Instant::now() >= deadline {
                    let _ = PipeStream::connect(&name);
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        });
    }
    let stop2 = stop.clone();
    let me = std::process::id();
    std::thread::spawn(move || {
        let mut left = max_signs;
        while left > 0 && Instant::now() < deadline && !stop2.load(Ordering::SeqCst) {
            let Ok(s) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(40));
                continue;
            };
            // Свой же будильник — не клиент.
            if s.client_pid() == Some(me) {
                continue;
            }
            if crate::peer::check_pipe(&s).is_err() {
                continue;
            }
            left = left.saturating_sub(serve_conn(s, &key, &blob, left));
        }
        done.store(true, Ordering::SeqCst);
        drop(listener);
        cleanup();
    });
    Ok(OneShot { sock: PathBuf::from(name), pubfile, fp: public.fingerprint(HashAlg::Sha256).to_string(), stop })
}

/// В каталоге службы.
pub fn serve(pem: &str, ttl: Duration, max_signs: u32) -> Result<OneShot> {
    serve_in(&crate::daemon::dir(), pem, ttl, max_signs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn ed25519() -> PrivateKey {
        PrivateKey::random(&mut rand::thread_rng(), Algorithm::Ed25519).unwrap()
    }

    fn tmp(tag: &str) -> PathBuf {
        // Короткий путь: предел длины пути сокета.
        let d = PathBuf::from(format!("/tmp/xfk-{tag}-{:06x}", rand::random::<u32>() & 0xffffff));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Что ssh поймёт из наших `-o` — его же разбором (`ssh -G` ничего
    /// не соединяет). Нет ssh в системе — проверять нечем.
    fn ssh_g(opts: &[String]) -> Option<String> {
        let out = Command::new("ssh").arg("-G").args(opts).arg("target.example").output().ok()?;
        Some(format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
    }

    /// Путь с пробелом («Application Support») — ssh видит его целиком.
    #[test]
    fn put_s_probelom_ssh_ponimaet() {
        let sock = "/Users/user/Library/Application Support/secrets-yubikey/k-1/a.sock";
        let pubf = "/Users/user/Library/Application Support/secrets-yubikey/k-1/id.pub";
        let o = identity_opts(sock, pubf);
        assert_eq!(o[1], format!("IdentityAgent=\"{sock}\""));
        let Some(g) = ssh_g(&o) else { return };
        assert!(!g.contains("extra arguments"), "{g}");
        assert!(g.contains(&format!("identityagent {sock}")), "{g}");
        assert!(g.contains(&format!("identityfile {pubf}")), "{g}");
        assert!(g.contains("identitiesonly yes"), "{g}");
    }

    /// Промежуточный без ключа — ProxyJump; с ключом — свой ssh со своим
    /// агентом; служба — всегда свой ssh без вопросов. На Windows нет `sh`.
    #[cfg(unix)]
    #[test]
    fn promezhutochnyy_hop() {
        let h = Hop { host: "10.0.0.1".into(), port: 2222, user: "jump".into() };
        assert_eq!(hop_opts(&h, None, false), vec!["-o".to_string(), "ProxyJump=jump@10.0.0.1:2222".into()]);
        let sock = "/Users/user/Library/Application Support/s/k-2/a.sock";
        let o = hop_opts(&h, Some((sock, "/tmp/k/id.pub")), false);
        let pc = o[1].strip_prefix("ProxyCommand=").unwrap();
        assert!(pc.starts_with("ssh -o 'IdentityAgent=\"/Users/user/Library/Application Support/s/k-2/a.sock\"'"), "{pc}");
        assert!(pc.contains("IdentitiesOnly=yes") && pc.ends_with("-p 2222 -W '[%h]:%p' jump@10.0.0.1"), "{pc}");
        assert!(!pc.contains("BatchMode"));
        // Оболочка разбирает команду в те же слова, что мы собрали.
        let words = Command::new("sh").arg("-c").arg(format!("for w in {}; do printf '%s\\n' \"$w\"; done",
            pc.replace("%h", "H").replace("%p", "P"))).output().unwrap();
        let words = String::from_utf8_lossy(&words.stdout);
        assert!(words.lines().any(|l| l == format!("IdentityAgent=\"{sock}\"")), "{words}");
        let b = hop_opts(&h, None, true);
        assert!(b[1].starts_with("ProxyCommand=ssh -o BatchMode=yes"), "{}", b[1]);
        if let Some(g) = ssh_g(&o) {
            assert!(g.contains("proxycommand ssh -o 'IdentityAgent="), "{g}");
        }
        // Кавычка в имени не ломает оболочку.
        assert_eq!(sh_word("a'b"), "'a'\\''b'");
    }

    #[test]
    fn razbor_privodit_k_odnomu_vidu() {
        let k = ed25519();
        let pem = k.to_openssh(LineEnding::LF).unwrap();
        // Вставка с \r\n и отступами — тот же ключ.
        let messy = format!("  \r\n{}\r\n", pem.replace('\n', "\r\n  "));
        let p = parse(&messy).unwrap();
        assert_eq!(p.fp, k.public_key().fingerprint(HashAlg::Sha256).to_string());
        assert!(p.pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        assert!(p.pub_line.starts_with("ssh-ed25519 "));
        assert!(looks_private(&pem));
        assert!(!looks_private("hunter2"));
    }

    #[test]
    fn musor_i_staryy_pem_otkaz() {
        assert!(parse("hunter2").is_err());
        assert!(parse("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq x").is_err());
        let e = parse("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----").unwrap_err();
        assert!(e.to_string().contains("ssh-keygen -p"), "{e}");
        let e = parse("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----").unwrap_err();
        assert!(!e.to_string().contains("AAAA\n"), "{e}");
    }

    #[test]
    fn klyuch_pod_parolem_otkaz() {
        let Ok(out) = Command::new("ssh-keygen").arg("-V").output() else { return };
        let _ = out;
        let d = tmp("enc");
        let f = d.join("k");
        let ok = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "secret-pass", "-f"]).arg(&f)
            .status().map(|s| s.success()).unwrap_or(false);
        if !ok { return; }
        let text = std::fs::read_to_string(&f).unwrap();
        let e = parse(&text).unwrap_err();
        assert!(e.to_string().contains("-N"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Подпись разбирается и проверяется открытым ключом: ed25519, ECDSA
    /// и оба хэша RSA (флаг клиента выбирает алгоритм).
    #[test]
    fn podpis_proveryaetsya() {
        use signature::Verifier;
        let keys = [
            (ed25519(), 0u32, "ssh-ed25519"),
            (PrivateKey::random(&mut rand::thread_rng(), Algorithm::Ecdsa { curve: ssh_key::EcdsaCurve::NistP256 }).unwrap(), 0, "ecdsa-sha2-nistp256"),
        ];
        for (k, flags, alg) in keys {
            let blob = k.public_key().to_bytes().unwrap();
            let mut msg = vec![SIGN_REQUEST];
            put_str(&mut msg, &blob);
            put_str(&mut msg, b"data");
            msg.extend_from_slice(&flags.to_be_bytes());
            let (resp, did) = answer(&k, &blob, &msg);
            assert!(did && resp[0] == SIGN_RESPONSE, "{alg}");
            let mut b = &resp[1..];
            let sig = take_str(&mut b).unwrap();
            let mut s = sig;
            assert_eq!(take_str(&mut s).unwrap(), alg.as_bytes());
            let raw = take_str(&mut s).unwrap();
            let sig = ssh_key::Signature::new(k.algorithm(), raw.to_vec()).unwrap();
            k.public_key().key_data().verify(b"data", &sig).unwrap();
        }
        // Чужой ключ — отказ.
        let k = ed25519();
        let other = ed25519().public_key().to_bytes().unwrap();
        let mut msg = vec![SIGN_REQUEST];
        put_str(&mut msg, &other);
        put_str(&mut msg, b"data");
        msg.extend_from_slice(&0u32.to_be_bytes());
        let (resp, did) = answer(&k, &k.public_key().to_bytes().unwrap(), &msg);
        assert!(!did && resp == vec![FAILURE]);
    }

    #[test]
    fn rsa_oba_hesha() {
        use signature::Verifier;
        let k = PrivateKey::random(&mut rand::thread_rng(), Algorithm::Rsa { hash: None }).unwrap();
        let _blob = k.public_key().to_bytes().unwrap();
        for (flags, hash, name) in [(RSA_SHA2_256, HashAlg::Sha256, "rsa-sha2-256"), (RSA_SHA2_512, HashAlg::Sha512, "rsa-sha2-512")] {
            let sig = sign_blob(&k, b"data", flags).unwrap();
            let mut s = &sig[..];
            assert_eq!(take_str(&mut s).unwrap(), name.as_bytes());
            let raw = take_str(&mut s).unwrap();
            let sig = ssh_key::Signature::new(Algorithm::Rsa { hash: Some(hash) }, raw.to_vec()).unwrap();
            k.public_key().key_data().verify(b"data", &sig).unwrap();
        }
        assert!(sign_blob(&k, b"data", 0).is_none(), "ssh-rsa (SHA-1) не подписываем");
    }

    /// Закрытое число ECDSA с нулями впереди: ssh-keygen их не пишет, и
    /// такой ключ обязан читаться, подписывать и годиться самому ssh.
    #[test]
    fn ecdsa_s_korotkim_chislom() {
        use ssh_key::EcdsaCurve::{NistP256, NistP384, NistP521};
        use ssh_key::private::{EcdsaKeypair, KeypairData};
        let base = tmp("ec");
        for (i, curve) in [NistP256, NistP384, NistP521].into_iter().enumerate() {
            let first = |k: &PrivateKey| match k.key_data() {
                KeypairData::Ecdsa(EcdsaKeypair::NistP256 { private, .. }) => private.as_slice()[0],
                KeypairData::Ecdsa(EcdsaKeypair::NistP384 { private, .. }) => private.as_slice()[0],
                KeypairData::Ecdsa(EcdsaKeypair::NistP521 { private, .. }) => private.as_slice()[0],
                _ => unreachable!(),
            };
            let k = loop {
                let k = PrivateKey::random(&mut rand::thread_rng(), Algorithm::Ecdsa { curve }).unwrap();
                if first(&k) == 0 { break k }
            };
            // Как пишет ssh-keygen: без нулей, но с нулём перед старшим битом.
            let short = remake_ecdsa(&k.to_openssh(LineEnding::LF).unwrap(), |d, _| {
                let at = d.iter().position(|b| *b != 0).unwrap();
                let from = if d[at] >= 0x80 { at - 1 } else { at };
                Some(Zeroizing::new(d[from..].to_vec()))
            }).unwrap();
            let p = parse(&short).unwrap_or_else(|e| panic!("{curve:?}: {e:#}"));
            assert_eq!(p.fp, k.public_key().fingerprint(HashAlg::Sha256).to_string());
            let back = from_openssh(&p.pem).unwrap();
            assert!(back.key_data() == k.key_data(), "{curve:?}: закрытое число изменилось");
            // Наш текст ключа понимает и сам OpenSSH.
            let f = base.join(format!("k{i}"));
            std::fs::write(&f, p.pem.as_bytes()).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
            if let Ok(o) = Command::new("ssh-keygen").arg("-y").arg("-f").arg(&f).output() {
                assert!(o.status.success(), "{curve:?}: {}", String::from_utf8_lossy(&o.stderr));
                let line = String::from_utf8_lossy(&o.stdout).to_string();
                let key = |l: &str| l.split(' ').nth(1).unwrap_or("").trim().to_string();
                assert_eq!(key(&line), key(&p.pub_line), "{curve:?}");
            }
        }
        let _ = std::fs::remove_dir_all(&base);
        // Не ECDSA и мусор — прежняя ошибка, без паники.
        assert!(remake_ecdsa(&ed25519().to_openssh(LineEnding::LF).unwrap(), |_, _| None).is_none());
        for bad in ["", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"] {
            assert!(from_openssh(bad).is_err());
        }
    }

    /// Настоящий OpenSSH говорит с разовым агентом: ключи, выпущенные
    /// самим ssh-keygen (ed25519, ECDSA, RSA), разбираются; ssh-add видит
    /// ровно один ключ; ssh-keygen -Y sign подписывает им, подпись
    /// сходится. После предела подписей сокет исчезает вместе с каталогом.
    #[test]
    fn openssh_govorit_s_razovym_agentom() {
        if Command::new("ssh-add").arg("-h").output().is_err() {
            return;
        }
        let base = tmp("agt");
        for (kt, bits) in [("ed25519", ""), ("ecdsa", "256"), ("rsa", "2048")] {
            let f = base.join(format!("id_{kt}"));
            let mut c = Command::new("ssh-keygen");
            c.args(["-q", "-N", "", "-t", kt, "-f"]).arg(&f);
            if !bits.is_empty() { c.args(["-b", bits]); }
            assert!(c.status().unwrap().success());
            let p = parse(&std::fs::read_to_string(&f).unwrap()).unwrap();
            let one = serve_in(&base, &p.pem, Duration::from_secs(20), 1).unwrap();
            assert_eq!(one.fp, p.fp);
            let l = Command::new("ssh-add").arg("-L").env("SSH_AUTH_SOCK", &one.sock).output().unwrap();
            let listed = String::from_utf8_lossy(&l.stdout).to_string();
            assert_eq!(listed.lines().count(), 1, "{kt}: {listed}");
            let msg = base.join(format!("m-{kt}"));
            std::fs::write(&msg, b"hello").unwrap();
            let st = Command::new("ssh-keygen")
                .args(["-Y", "sign", "-n", "file", "-f"]).arg(&one.pubfile).arg(&msg)
                .env("SSH_AUTH_SOCK", &one.sock).output().unwrap();
            assert!(st.status.success(), "{kt}: {}", String::from_utf8_lossy(&st.stderr));
            let signers = base.join("allowed");
            std::fs::write(&signers, format!("t@x {}\n", p.pub_line)).unwrap();
            let v = Command::new("ssh-keygen")
                .args(["-Y", "verify", "-n", "file", "-I", "t@x", "-f"]).arg(&signers)
                .arg("-s").arg(base.join(format!("m-{kt}.sig")))
                .stdin(std::fs::File::open(&msg).unwrap()).output().unwrap();
            assert!(v.status.success(), "{kt}: {}", String::from_utf8_lossy(&v.stderr));
            // Предел исчерпан — агент гаснет и убирает за собой.
            let t0 = Instant::now();
            while one.sock.exists() && t0.elapsed() < Duration::from_secs(3) {
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(!one.sock.exists() && !one.pubfile.exists(), "{kt}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn srok_i_rubilnik() {
        let base = tmp("ttl");
        let pem = ed25519().to_openssh(LineEnding::LF).unwrap();
        let one = serve_in(&base, &pem, Duration::from_millis(200), 5).unwrap();
        assert!(one.sock.exists());
        let t0 = Instant::now();
        while one.sock.exists() && t0.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!one.sock.exists(), "срок вышел — сокета нет");
        let two = serve_in(&base, &pem, Duration::from_secs(30), 5).unwrap();
        drop(Guard(OneShot { sock: two.sock.clone(), pubfile: two.pubfile.clone(), fp: two.fp.clone(), stop: two.stop.clone() }));
        let t0 = Instant::now();
        while two.sock.exists() && t0.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!two.sock.exists(), "рубильник гасит раньше срока");
        let _ = std::fs::remove_dir_all(&base);
    }
}
