
use crate::daemon::t2;
use crate::f2;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IO_TIMEOUT: Duration = Duration::from_secs(45);
/// Сколько текста письма отдаём наружу. Письма длиннее — обрезаются
/// с пометкой `truncated`: переписке с моделью мегабайт ни к чему.
pub const TEXT_CAP: usize = 64 * 1024;
/// Сколько письма тянем с сервера. Вложения на десятки мегабайт читать
/// незачем: текст письма в начале, вложения нам нужны только по имени.
const FETCH_CAP: usize = 8 * 1024 * 1024;
const SEARCH_DEFAULT: usize = 20;
const SEARCH_MAX: usize = 100;
/// Сколько последних писем просматривать, если сервер не понял поиск
/// по-русски и ищем сами по заголовкам.
const LOCAL_SCAN: usize = 400;
const SEND_TEXT_CAP: usize = 256 * 1024;
const MAX_RCPT: usize = 50;

/// «Папки» шлюза для действий, у которых папки нет: агенту выдают их
/// так же, как настоящие (`gmail/#send`, `gmail/*`).
pub const GATE_DRAFTS: &str = "#drafts";
pub const GATE_SEND: &str = "#send";
/// Список папок — только при доступе ко всему ящику.
pub const GATE_ALL: &str = "*";

// ───────────────────────────── настройка ─────────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Account {
    /// Короткое имя ящика: по нему его зовут агенты и шлюз («gmail»).
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub title: String,
    pub email: String,
    /// "imap" (IMAP + SMTP) или "ews" — Exchange через веб-службу по
    /// HTTPS (`mail_ews.rs`). Ящики, заведённые до EWS, — IMAP.
    #[serde(default = "default_protocol")]
    pub protocol: String,
    /// Адрес EWS. Пусто — https://<сервер>/EWS/Exchange.asmx.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ews_url: String,
    /// Серверы IMAP/SMTP. У ящика EWS могут быть пустыми.
    #[serde(default)]
    pub imap_host: String,
    #[serde(default = "default_imap_port")]
    pub imap_port: u16,
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    /// Логин. Пусто — логин записи Vault, а если и там пусто — адрес.
    #[serde(default)]
    pub login: String,
    /// Запись Vault с паролем ящика.
    pub secret_record: String,
    /// Доступ карточки v2, если в записи их несколько.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_access: Option<String>,
    /// "ssl" | "starttls". Пусто — по порту: 993/465 — ssl, иначе starttls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imap_tls: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_tls: Option<String>,
    /// Класть копию отправленного в «Отправленные». Пусто — да, кроме
    /// Gmail: он кладёт копию сам, и вторая была бы дублем.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_sent: Option<bool>,
    /// Правила уборки (`mail_org.rs`). У ящиков, заведённых раньше, — пусто.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<crate::mail_org::Rule>,
}

fn default_protocol() -> String {
    "imap".into()
}
fn default_imap_port() -> u16 {
    993
}
fn default_smtp_port() -> u16 {
    587
}

pub fn path() -> std::path::PathBuf {
    crate::daemon::dir().join("mail.json")
}

pub fn parse_accounts(raw: &str) -> Result<Vec<Account>> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let v: Vec<Account> = serde_json::from_str(raw)
        .context(t2("mail.json не разобрать", "mail.json cannot be parsed"))?;
    Ok(v)
}

/// Ящики из `mail.json`. Нет файла — нет ящиков; битый файл — тоже
/// пусто (с жалобой в лог): почта не должна ронять службу.
pub fn load() -> Vec<Account> {
    match std::fs::read_to_string(path()) {
        Ok(raw) => parse_accounts(&raw).unwrap_or_else(|e| {
            eprintln!("mail.json: {e:#}");
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}

pub fn save(list: &[Account]) -> Result<()> {
    use crate::plat::fs::OpenOptionsExt;
    let p = path();
    let tmp = p.with_extension("json.tmp");
    {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .context(t2("запись настройки почты", "writing the mail settings"))?;
        f.write_all(serde_json::to_string_pretty(list)?.as_bytes())?;
        f.sync_all().ok();
    }
    std::fs::rename(&tmp, &p).context(t2("запись настройки почты", "writing the mail settings"))?;
    Ok(())
}

/// Записи Vault, которые держат пароли ящиков. Служба прячет их от ИИ
/// так же, как токены бота и синка: почта агенту выдаётся своим шлюзом,
/// а пароль ящика — не секрет «для работы», а ключ от всей переписки.
pub fn secret_records() -> Vec<String> {
    load()
        .into_iter()
        .map(|a| a.secret_record)
        .filter(|r| !r.is_empty())
        .collect()
}

fn clean_line(s: &str) -> String {
    s.trim().chars().filter(|c| !c.is_control()).collect()
}

fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
}

/// Короткое имя из адреса: «owner@gmail.com» → «gmail».
fn slug_from_email(email: &str) -> String {
    let dom = email.rsplit('@').next().unwrap_or(email);
    let first = dom.split('.').next().unwrap_or(dom);
    let s: String = first
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let s = s.trim_matches('-').to_string();
    if s.is_empty() { "mail".into() } else { s }
}

fn tls_mode_ok(m: &Option<String>) -> bool {
    m.as_deref().is_none_or(|m| m.is_empty() || m == "ssl" || m == "starttls")
}

/// Проверить и причесать ящик перед сохранением. `existing` — уже
/// сохранённые: пустой id получает свободное имя из адреса.
pub fn validate(mut a: Account, existing: &[Account]) -> Result<Account> {
    a.title = clean_line(&a.title);
    a.email = clean_line(&a.email);
    a.imap_host = clean_line(&a.imap_host).to_lowercase();
    a.smtp_host = clean_line(&a.smtp_host).to_lowercase();
    a.login = clean_line(&a.login);
    a.secret_record = a.secret_record.trim().to_string();
    a.secret_access = a.secret_access.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    a.imap_tls = a.imap_tls.filter(|s| !s.is_empty());
    a.smtp_tls = a.smtp_tls.filter(|s| !s.is_empty());
    let (local, dom) = a.email.split_once('@').unwrap_or(("", ""));
    if local.is_empty() || !dom.contains('.') || a.email.contains(' ') {
        bail!("{}", t2("адрес ящика не похож на почтовый", "the mailbox address does not look like an e-mail"));
    }
    a.protocol = a.protocol.trim().to_lowercase();
    if a.protocol.is_empty() {
        a.protocol = default_protocol();
    }
    if a.protocol != "imap" && a.protocol != "ews" {
        bail!("{}", t2("протокол ящика — imap или ews", "the mailbox protocol is imap or ews"));
    }
    a.ews_url = clean_line(&a.ews_url);
    if crate::mail_ews::is_ews(&a) {
        // Серверы IMAP/SMTP ящику EWS не нужны, но набранное — проверяем.
        for h in [&a.imap_host, &a.smtp_host] {
            if !h.is_empty() && !host_ok(h) {
                bail!("{}", t2("сервер — имя или адрес, без схемы и пути", "a server is a host name or address, without scheme or path"));
            }
        }
        // Адрес без схемы и пути («mail0.corp.example») — это сервер.
        if !a.ews_url.contains("://") && host_ok(&a.ews_url) {
            a.ews_url = crate::mail_ews::default_url(&a.ews_url.to_lowercase());
        }
        if a.ews_url.is_empty() {
            let host = [a.imap_host.as_str(), a.smtp_host.as_str(), dom]
                .into_iter()
                .find(|h| !h.is_empty())
                .unwrap_or_default()
                .to_lowercase();
            a.ews_url = crate::mail_ews::default_url(&host);
        }
        if !crate::mail_ews::url_ok(&a.ews_url) {
            bail!("{}", t2("адрес EWS — https://сервер/EWS/Exchange.asmx", "the EWS address is https://server/EWS/Exchange.asmx"));
        }
    } else {
        if !host_ok(&a.imap_host) || !host_ok(&a.smtp_host) {
            bail!("{}", t2("сервер — имя или адрес, без схемы и пути", "a server is a host name or address, without scheme or path"));
        }
        if a.imap_port == 0 || a.smtp_port == 0 {
            bail!("{}", t2("порт сервера не задан", "a server port is missing"));
        }
    }
    if !tls_mode_ok(&a.imap_tls) || !tls_mode_ok(&a.smtp_tls) {
        bail!("{}", t2("шифрование — ssl или starttls", "encryption is ssl or starttls"));
    }
    if a.secret_record.is_empty() {
        bail!("{}", t2("не выбрана запись с паролем ящика", "no record holding the mailbox password is chosen"));
    }
    let id: String = a
        .id
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();
    a.id = if id.trim_matches('-').is_empty() {
        let base = slug_from_email(&a.email);
        let mut cand = base.clone();
        let mut n = 2;
        while existing.iter().any(|e| e.id == cand) {
            cand = format!("{base}-{n}");
            n += 1;
        }
        cand
    } else {
        id
    };
    if a.title.is_empty() {
        a.title = a.email.clone();
    }
    Ok(a)
}

/// Новый ящик или правка прежнего (по id).
pub fn upsert(list: &mut Vec<Account>, a: Account) {
    match list.iter_mut().find(|x| x.id == a.id) {
        Some(x) => *x = a,
        None => list.push(a),
    }
}

/// Ящик по имени, адресу или подписи — агент может назвать любое.
pub fn find<'a>(list: &'a [Account], key: &str) -> Option<&'a Account> {
    let k = key.trim();
    list.iter()
        .find(|a| a.id == k)
        .or_else(|| list.iter().find(|a| a.email.eq_ignore_ascii_case(k)))
        .or_else(|| list.iter().find(|a| a.title.to_lowercase() == k.to_lowercase()))
}

/// Логин для входа: явный, иначе логин записи, иначе адрес.
pub fn login_for(a: &Account, record_username: &str) -> String {
    if !a.login.is_empty() {
        a.login.clone()
    } else if !record_username.trim().is_empty() {
        record_username.trim().to_string()
    } else {
        a.email.clone()
    }
}

fn is_gmail(a: &Account) -> bool {
    a.imap_host.ends_with("gmail.com") || a.imap_host.ends_with("googlemail.com")
}

fn save_sent(a: &Account) -> bool {
    a.save_sent.unwrap_or(!is_gmail(a))
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Wire {
    /// TLS с первого байта (993, 465).
    Ssl,
    /// Открытое соединение, которое ОБЯЗАНО перейти в TLS до пароля.
    StartTls,
}

pub fn imap_wire(a: &Account) -> Wire {
    match a.imap_tls.as_deref() {
        Some("ssl") => Wire::Ssl,
        Some("starttls") => Wire::StartTls,
        _ if a.imap_port == 993 => Wire::Ssl,
        _ => Wire::StartTls,
    }
}

pub fn smtp_wire(a: &Account) -> Wire {
    match a.smtp_tls.as_deref() {
        Some("ssl") => Wire::Ssl,
        Some("starttls") => Wire::StartTls,
        _ if a.smtp_port == 465 => Wire::Ssl,
        _ => Wire::StartTls,
    }
}

// ───────────────────────────── вход ─────────────────────────────

/// Логин и пароль ящика. Живут ровно на время обращения.
pub struct Creds {
    pub login: String,
    pub password: Zeroizing<String>,
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>> {
    // ring, а не aws-lc-rs: ring уже собирается ради ctap-hid-fido2, а
    // aws-lc тянет cmake и C-сборку в каждую машину сборки. Пометка
    // «без постквантовых алгоритмов» для почты не довод: тот же выбор
    // делает и lettre внутри себя.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())
        .map_err(|e| anyhow!("TLS: {e}"))?;
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("TLS: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn tcp(host: &str, port: u16) -> Result<TcpStream> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .with_context(|| f2!("сервер {host} не находится", "server {host} cannot be resolved"))?
        .collect();
    let mut last = None;
    for a in addrs {
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
            Ok(s) => {
                s.set_read_timeout(Some(IO_TIMEOUT))?;
                s.set_write_timeout(Some(IO_TIMEOUT))?;
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        Some(e) => {
            // «(os error 61)» человеку ничего не говорит — причина словами есть и без него.
            let full = e.to_string();
            let e = full.split(" (os error").next().unwrap_or(&full);
            anyhow::Error::new(NoConnect(f2!("нет связи с {host}:{port}: {e}", "no connection to {host}:{port}: {e}")))
        }
        None => anyhow!(f2!("сервер {host} не находится", "server {host} cannot be resolved")),
    })
}

/// Порт закрыт или молчит — отдельным типом: проверка ящика по нему
/// понимает, что стоит спросить сервер про EWS.
#[derive(Debug)]
pub struct NoConnect(String);

impl std::fmt::Display for NoConnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NoConnect {}

/// Сертификат сервера, снятый без проверки — только чтобы назвать
/// причину отказа. Рукопожатие обрывается сразу после снятия: ни пароль,
/// ни что-либо ещё по такому соединению не уходит.
#[derive(Debug)]
struct Grab {
    cert: std::sync::Mutex<Option<Vec<u8>>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for Grab {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        *self.cert.lock().unwrap_or_else(|e| e.into_inner()) = Some(end_entity.to_vec());
        Err(rustls::Error::General("grab".into()))
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("grab".into()))
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("grab".into()))
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Протокол до TLS: что сказать серверу, чтобы он перешёл на шифрование.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Plain {
    Imap,
    Smtp,
}

/// Ответ SMTP целиком (строки «250-…» до «250 …»).
fn smtp_reply(s: &mut TcpStream) -> Result<String> {
    loop {
        let l = read_line_raw(s)?;
        if l.len() < 4 || l.as_bytes()[3] != b'-' {
            return Ok(l);
        }
    }
}

/// Снять сертификат сервера: (субъект, издатель, самоподписан ли).
fn peek_cert(host: &str, port: u16, wire: Wire, plain: Plain) -> Result<(String, String, bool)> {
    use der::Decode;
    let mut tcp = tcp(host, port)?;
    if wire == Wire::StartTls {
        match plain {
            Plain::Imap => {
                let _ = read_line_raw(&mut tcp)?;
                tcp.write_all(b"x0 STARTTLS\r\n")?;
                while !read_line_raw(&mut tcp)?.starts_with("x0 ") {}
            }
            Plain::Smtp => {
                let _ = smtp_reply(&mut tcp)?;
                tcp.write_all(b"EHLO localhost\r\n")?;
                let _ = smtp_reply(&mut tcp)?;
                tcp.write_all(b"STARTTLS\r\n")?;
                let _ = smtp_reply(&mut tcp)?;
            }
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let grab = Arc::new(Grab { cert: std::sync::Mutex::new(None), provider: provider.clone() });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("TLS: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(grab.clone())
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| anyhow!("TLS"))?;
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| anyhow!("TLS: {e}"))?;
    while conn.is_handshaking() {
        if conn.complete_io(&mut tcp).is_err() {
            break;
        }
    }
    let der = grab.cert.lock().unwrap_or_else(|e| e.into_inner()).take().ok_or_else(|| anyhow!("TLS"))?;
    let c = x509_cert::Certificate::from_der(&der).map_err(|e| anyhow!("x509: {e}"))?;
    let tbs = &c.tbs_certificate;
    Ok((tbs.subject.to_string(), tbs.issuer.to_string(), tbs.subject == tbs.issuer))
}

/// Отказ сертификата — словами: самоподписанный ли он и чей. Пусто —
/// сертификат снять не удалось, остаётся исходный текст. Сервер в тексте
/// не повторяется: итог проверки стоит в форме прямо под его полем.
fn cert_words(host: &str, port: u16, wire: Wire, plain: Plain) -> Option<String> {
    let (subject, issuer, selfsigned) = peek_cert(host, port, wire, plain).ok()?;
    Some(if selfsigned {
        f2!(
            "порт {port} предъявляет самоподписанный сертификат «{subject}» — система ему не доверяет",
            "port {port} presents a self-signed certificate \"{subject}\" — the system does not trust it"
        )
    } else {
        f2!(
            "порт {port}: система не доверяет сертификату «{subject}», выданному «{issuer}»",
            "port {port}: the system does not trust the certificate \"{subject}\" issued by \"{issuer}\""
        )
    })
}

fn is_cert_err(text: &str) -> bool {
    let t = text.to_lowercase();
    t.contains("certificate") || t.contains("сертификат")
}

pub(crate) type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

fn wrap(host: &str, tcp: TcpStream) -> Result<Tls> {
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!(f2!("имя сервера {host} не годится для TLS", "server name {host} is not valid for TLS")))?;
    let conn = rustls::ClientConnection::new(tls_config()?, name).map_err(|e| anyhow!("TLS: {e}"))?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    // Рукопожатие сразу: ошибка сертификата должна прозвучать как
    // ошибка сертификата, а не как «сервер не ответил на LOGIN».
    while s.conn.is_handshaking() {
        s.conn
            .complete_io(&mut s.sock)
            .map_err(|e| anyhow!(f2!("TLS с {host} не установлен: {e}", "TLS with {host} failed: {e}")))?;
    }
    Ok(s)
}

/// Строка ответа сервера до перевода строки. По байту: всё, что после
/// неё, принадлежит уже TLS-рукопожатию.
fn read_line_raw(s: &mut TcpStream) -> Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let n = s.read(&mut b)?;
        if n == 0 {
            bail!("{}", t2("сервер закрыл соединение", "the server closed the connection"));
        }
        out.push(b[0]);
        if b[0] == b'\n' || out.len() > 8192 {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&out).trim_end().to_string())
}

pub(crate) type Session = imap::Session<Tls>;

pub(crate) fn imap_open(a: &Account, c: &Creds) -> Result<Session> {
    let tcp = tcp(&a.imap_host, a.imap_port)?;
    let client = match imap_wire(a) {
        Wire::Ssl => {
            let mut cl = imap::Client::new(wrap(&a.imap_host, tcp)?);
            cl.read_greeting().map_err(|e| anyhow!("IMAP: {e}"))?;
            cl
        }
        Wire::StartTls => {
            let mut tcp = tcp;
            let _greeting = read_line_raw(&mut tcp)?;
            tcp.write_all(b"x0 STARTTLS\r\n")?;
            loop {
                let line = read_line_raw(&mut tcp)?;
                if let Some(rest) = line.strip_prefix("x0 ") {
                    if !rest.to_ascii_uppercase().starts_with("OK") {
                        bail!("{}", f2!("сервер не перешёл на шифрование (STARTTLS): {rest}",
                                        "the server refused encryption (STARTTLS): {rest}"));
                    }
                    break;
                }
            }
            imap::Client::new(wrap(&a.imap_host, tcp)?)
        }
    };
    client.login(&c.login, c.password.as_str()).map_err(|(e, _)| match e {
        imap::Error::No(r) => anyhow!(f2!(
            "ящик не принял логин или пароль: {}",
            "the mailbox rejected the login or password: {}",
            r.information
        )),
        imap::Error::Bad(r) => anyhow!(f2!(
            "ящик не принял логин или пароль: {}",
            "the mailbox rejected the login or password: {}",
            r.information
        )),
        e => anyhow!("IMAP: {e}"),
    })
}

pub(crate) fn imap_err(e: imap::Error) -> anyhow::Error {
    anyhow!("IMAP: {e}")
}

// ─────────────────── modified UTF-7 (имена папок IMAP) ───────────────────

fn mutf7_engine() -> base64::engine::GeneralPurpose {
    use base64::engine::{DecodePaddingMode, GeneralPurposeConfig};
    let abc = base64::alphabet::Alphabet::new(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,",
    )
    .expect("алфавит mUTF-7");
    base64::engine::GeneralPurpose::new(
        &abc,
        GeneralPurposeConfig::new()
            .with_encode_padding(false)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
}

/// «&BCcENQRABD0EPgQyBDgEOgQ4-» → «Черновики» (RFC 3501 §5.1.3).
/// Нечитаемое оставляем как есть: лучше странное имя, чем пропавшая папка.
pub fn mutf7_decode(raw: &str) -> String {
    use base64::Engine;
    let mut out = String::new();
    let mut rest = raw;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 1..];
        let Some(j) = tail.find('-') else {
            out.push_str(&rest[i..]);
            return out;
        };
        if j == 0 {
            out.push('&');
        } else {
            let bytes = match mutf7_engine().decode(&tail[..j]) {
                Ok(b) if b.len() % 2 == 0 => b,
                _ => return raw.to_string(),
            };
            let units: Vec<u16> = bytes.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            match String::from_utf16(&units) {
                Ok(s) => out.push_str(&s),
                Err(_) => return raw.to_string(),
            }
        }
        rest = &tail[j + 1..];
    }
    out.push_str(rest);
    out
}

/// Обратно: «Черновики» → «&BCcENQRABD0EPgQyBDgEOgQ4-», «R&D» → «R&-D».
pub fn mutf7_encode(name: &str) -> String {
    use base64::Engine;
    let mut out = String::new();
    let mut run: Vec<u16> = Vec::new();
    let flush = |run: &mut Vec<u16>, out: &mut String| {
        if !run.is_empty() {
            let bytes: Vec<u8> = run.iter().flat_map(|u| u.to_be_bytes()).collect();
            out.push('&');
            out.push_str(&mutf7_engine().encode(bytes));
            out.push('-');
            run.clear();
        }
    };
    for ch in name.chars() {
        if (' '..='~').contains(&ch) {
            flush(&mut run, &mut out);
            if ch == '&' {
                out.push_str("&-");
            } else {
                out.push(ch);
            }
        } else {
            let mut buf = [0u16; 2];
            run.extend_from_slice(ch.encode_utf16(&mut buf));
        }
    }
    flush(&mut run, &mut out);
    out
}

// ───────────────────────────── папки ─────────────────────────────

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Folder {
    /// Имя по-человечески — его же принимают поиск и чтение.
    pub name: String,
    /// drafts / sent / trash / junk / archive / all / flagged — по RFC 6154.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub special: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub noselect: bool,
}

fn special_of(attrs: &[String]) -> String {
    for a in attrs {
        let k = a.to_ascii_lowercase();
        for s in ["drafts", "sent", "trash", "junk", "archive", "all", "flagged", "important"] {
            if k == s || k.ends_with(&format!("\\{s}")) || k.contains(&format!("\"\\\\{s}\"")) {
                return s.to_string();
            }
        }
    }
    String::new()
}

pub(crate) fn list_folders(s: &mut Session) -> Result<Vec<Folder>> {
    let names = s.list(Some(""), Some("*")).map_err(imap_err)?;
    let mut out: Vec<Folder> = names
        .iter()
        .map(|n| {
            // Атрибуты из imap-proto наружу не экспортируются — берём их
            // имена из Debug: «Drafts», «NoSelect», «Extension("\\Foo")».
            let attrs: Vec<String> = n.attributes().iter().map(|a| format!("{a:?}")).collect();
            Folder {
                name: mutf7_decode(n.name()),
                special: special_of(&attrs),
                noselect: attrs.iter().any(|a| a == "NoSelect"),
            }
        })
        .collect();
    out.sort_by(|a, b| (a.name != "INBOX", &a.name).cmp(&(b.name != "INBOX", &b.name)));
    Ok(out)
}

/// Папка по назначению: сначала по пометке сервера (RFC 6154), потом по
/// привычным именам — у старых Exchange пометок нет.
pub(crate) fn special_folder(list: &[Folder], kind: &str) -> Option<String> {
    if let Some(f) = list.iter().find(|f| f.special == kind && !f.noselect) {
        return Some(f.name.clone());
    }
    let names: &[&str] = match kind {
        "drafts" => &["Drafts", "[Gmail]/Drafts", "Черновики", "INBOX.Drafts", "INBOX/Drafts"],
        "sent" => &["Sent", "Sent Items", "Sent Messages", "[Gmail]/Sent Mail", "Отправленные", "INBOX.Sent", "INBOX/Sent"],
        // Корзина — для «удалить»: письмо туда переезжает, а не стирается.
        "trash" => &["Trash", "[Gmail]/Trash", "[Gmail]/Корзина", "Deleted Items", "Deleted Messages", "Deleted",
                     "Удаленные", "Удалённые", "Корзина", "INBOX.Trash", "INBOX/Trash"],
        "junk" => &["Junk", "Junk E-mail", "Junk Email", "Spam", "[Gmail]/Spam", "[Gmail]/Спам", "Спам",
                    "Нежелательная почта", "INBOX.Junk", "INBOX.Spam"],
        "archive" => &["Archive", "Archives", "Архив", "INBOX.Archive"],
        _ => &[],
    };
    for n in names {
        if let Some(f) = list.iter().find(|f| f.name.eq_ignore_ascii_case(n) && !f.noselect) {
            return Some(f.name.clone());
        }
    }
    None
}

/// Роли папок, которыми агент может назвать папку вместо её имени на
/// сервере: имена у каждого ящика свои («Sent Items», «Отправленные»,
/// «[Gmail]/Черновики»), и угадать их без списка папок нельзя.
pub const ROLES: &[&str] = &["inbox", "sent", "drafts", "trash", "junk", "archive"];

/// Роль по слову агента — английская или привычное русское название.
pub(crate) fn role_of(word: &str) -> Option<&'static str> {
    Some(match word.trim().to_lowercase().as_str() {
        "inbox" | "входящие" => "inbox",
        "sent" | "отправленные" => "sent",
        "drafts" | "черновики" => "drafts",
        "trash" | "корзина" | "удаленные" | "удалённые" => "trash",
        "junk" | "spam" | "спам" => "junk",
        "archive" | "архив" => "archive",
        _ => return None,
    })
}

/// Настоящее имя папки по списку папок ящика: точное имя всегда главнее
/// роли (папка «Sent» у Dovecot — это она сама), потом роль.
pub(crate) fn folder_by_word(list: &[Folder], word: &str) -> Option<String> {
    let w = word.trim();
    if let Some(f) = list.iter().find(|f| f.name == w && !f.noselect) {
        return Some(f.name.clone());
    }
    let role = role_of(w)?;
    if role == "inbox" {
        return Some("INBOX".into());
    }
    special_folder(list, role)
        .or_else(|| list.iter().find(|f| f.name.to_lowercase() == w.to_lowercase() && !f.noselect).map(|f| f.name.clone()))
}

/// Роли ящика с настоящими именами — для статуса агента: «sent «Отправленные»».
pub fn roles_words(list: &[Folder]) -> String {
    ROLES.iter()
        .filter(|r| **r != "inbox")
        .filter_map(|r| special_folder(list, r).map(|n| format!("{r} «{n}»")))
        .collect::<Vec<_>>()
        .join(", ")
}

// ───────────────────────────── поиск ─────────────────────────────

pub(crate) fn imap_quote(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        if c == '"' || c == '\\' {
            o.push('\\');
        }
        o.push(c);
    }
    o.push('"');
    o
}

const MON: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// «2026-12-01» или «01-Dec-2026» → (год, месяц, день).
pub fn parse_date(s: &str) -> Result<(u32, usize, u32)> {
    let s = s.trim();
    let bad = || anyhow!(f2!("дата «{s}» — ожидается ГГГГ-ММ-ДД", "date \"{s}\" — YYYY-MM-DD expected"));
    let p: Vec<&str> = s.split('-').collect();
    if p.len() != 3 {
        return Err(bad());
    }
    if let (Ok(y), Ok(m), Ok(d)) = (p[0].parse::<u32>(), p[1].parse::<usize>(), p[2].parse::<u32>()) {
        if p[0].len() == 4 && (1..=12).contains(&m) && (1..=31).contains(&d) {
            return Ok((y, m, d));
        }
        return Err(bad());
    }
    if let (Ok(d), Some(mi), Ok(y)) = (
        p[0].parse::<u32>(),
        MON.iter().position(|m| m.eq_ignore_ascii_case(p[1])),
        p[2].parse::<u32>(),
    ) {
        if (1..=31).contains(&d) && p[2].len() == 4 {
            return Ok((y, mi + 1, d));
        }
    }
    Err(bad())
}

/// «2026-12-01» (или «01-Dec-2026») → «1-Dec-2026» для SINCE.
pub fn imap_date(s: &str) -> Result<String> {
    let (y, m, d) = parse_date(s)?;
    Ok(format!("{d}-{}-{y}", MON[m - 1]))
}

/// Условия поиска IMAP. Второе — нужен ли CHARSET UTF-8 (русский текст).
///
/// Управляющие символы отвергаем: перевод строки в условии закончил бы
/// команду, и остаток ушёл бы серверу отдельной командой от нашего имени.
pub fn criteria(query: &str, from: &str, since: &str) -> Result<(String, bool)> {
    for v in [query, from, since] {
        if v.chars().any(|c| c.is_control()) {
            bail!("{}", t2("в условиях поиска управляющие символы", "control characters in the search terms"));
        }
    }
    let mut parts = Vec::new();
    if !since.trim().is_empty() {
        parts.push(format!("SINCE {}", imap_date(since)?));
    }
    if !from.trim().is_empty() {
        parts.push(format!("FROM {}", imap_quote(from.trim())));
    }
    if !query.trim().is_empty() {
        parts.push(format!("TEXT {}", imap_quote(query.trim())));
    }
    let utf8 = !query.is_ascii() || !from.is_ascii();
    let body = if parts.is_empty() { "ALL".to_string() } else { parts.join(" ") };
    Ok((if utf8 { format!("CHARSET UTF-8 {body}") } else { body }, utf8))
}

/// Номер письма. У IMAP — число (UID в папке), у Exchange по EWS —
/// строка (ItemId): агенту она отдаётся и принимается обратно как есть.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Uid {
    Num(u32),
    Ews(String),
}

impl Default for Uid {
    fn default() -> Uid {
        Uid::Num(0)
    }
}

impl Serialize for Uid {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Uid::Num(n) => s.serialize_u32(*n),
            Uid::Ews(id) => s.serialize_str(id),
        }
    }
}

impl Uid {
    /// Для журнала: id Exchange длинный, хватит его хвоста.
    pub fn brief(&self) -> String {
        match self {
            Uid::Num(n) => n.to_string(),
            Uid::Ews(id) => crate::mail_ews::short_id(id),
        }
    }
}

#[derive(Serialize, Clone, Debug, PartialEq, Default)]
pub struct Header {
    pub uid: Uid,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: String,
    pub seen: bool,
    /// Папка письма — только в поиске по всем папкам: чтобы прочитать
    /// письмо, агенту нужны и uid, и папка.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub folder: String,
    /// Когда письмо пришло в ящик (unix, UTC): IMAP — INTERNALDATE,
    /// EWS — DateTimeReceived. 0 — неизвестно: правило «старше N часов»
    /// такое письмо не трогает. Наружу не уходит — там есть `date`.
    #[serde(skip)]
    pub received: i64,
}

fn addr_str(a: &mail_parser::Addr) -> String {
    match (a.name(), a.address()) {
        (Some(n), Some(e)) if !n.trim().is_empty() => format!("{} <{e}>", n.trim()),
        (_, Some(e)) => e.to_string(),
        (Some(n), None) => n.to_string(),
        _ => String::new(),
    }
}

fn addrs(a: Option<&mail_parser::Address>) -> String {
    let Some(a) = a else { return String::new() };
    let all: Vec<String> = a.iter().map(addr_str).filter(|s| !s.is_empty()).collect();
    if all.len() > 10 {
        format!("{} (+{})", all[..10].join(", "), all.len() - 10)
    } else {
        all.join(", ")
    }
}

/// Заголовок письма из сырых байтов заголовка (RFC 5322 + RFC 2047).
pub fn summarize(uid: u32, raw_header: &[u8], seen: bool, internal: Option<String>) -> Header {
    let received = internal.as_deref().and_then(crate::mail_org::parse_stamp).unwrap_or(0);
    let parser = mail_parser::MessageParser::default();
    let Some(m) = parser.parse_headers(raw_header) else {
        return Header { uid: Uid::Num(uid), seen, date: internal.unwrap_or_default(), received, ..Default::default() };
    };
    Header {
        uid: Uid::Num(uid),
        from: addrs(m.from()),
        to: addrs(m.to()),
        subject: m.subject().unwrap_or("").to_string(),
        date: m.date().map(|d| d.to_rfc3339()).or(internal).unwrap_or_default(),
        seen,
        folder: String::new(),
        received,
    }
}

fn contains_ci(hay: &str, needle: &str) -> bool {
    needle.trim().is_empty() || hay.to_lowercase().contains(&needle.trim().to_lowercase())
}

/// Поиск сами по заголовкам: для серверов, что не понимают CHARSET UTF-8.
pub fn local_filter(list: Vec<Header>, query: &str, from: &str) -> Vec<Header> {
    list.into_iter()
        .filter(|h| contains_ci(&h.from, from))
        .filter(|h| contains_ci(&format!("{} {} {}", h.subject, h.from, h.to), query))
        .collect()
}

pub(crate) fn fetch_headers(s: &mut Session, uids: &[u32]) -> Result<Vec<Header>> {
    if uids.is_empty() {
        return Ok(Vec::new());
    }
    let set = uids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    let fs = s
        .uid_fetch(&set, "(UID FLAGS INTERNALDATE BODY.PEEK[HEADER])")
        .map_err(imap_err)?;
    let mut out: Vec<Header> = fs
        .iter()
        .filter_map(|f| {
            let uid = f.uid?;
            let seen = f.flags().contains(&imap::types::Flag::Seen);
            let internal = f.internal_date().map(|d| d.to_rfc3339());
            Some(summarize(uid, f.header().unwrap_or(b""), seen, internal))
        })
        .collect();
    out.sort_by(|a, b| b.uid.cmp(&a.uid));
    Ok(out)
}

pub(crate) fn newest(uids: impl IntoIterator<Item = u32>, n: usize) -> Vec<u32> {
    let mut v: Vec<u32> = uids.into_iter().collect();
    v.sort_unstable_by(|a, b| b.cmp(a));
    v.truncate(n);
    v
}

pub struct Query {
    pub folder: String,
    pub query: String,
    pub from: String,
    pub since: String,
    pub limit: usize,
}

impl Query {
    fn of(req: &Value) -> Query {
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let folder = s("folder");
        Query {
            folder: if folder.trim().is_empty() { "INBOX".into() } else { folder.trim().to_string() },
            query: s("query"),
            from: s("from"),
            since: s("since"),
            limit: req
                .get("limit")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .unwrap_or(SEARCH_DEFAULT)
                .clamp(1, SEARCH_MAX),
        }
    }
}

/// Поиск: (заголовки новых первыми, искали ли сами по заголовкам).
fn search(s: &mut Session, q: &Query) -> Result<(Vec<Header>, bool)> {
    let (crit, utf8) = criteria(&q.query, &q.from, &q.since)?;
    s.examine(mutf7_encode(&q.folder)).map_err(|e| {
        anyhow!(f2!("папка «{}» не открылась: {e}", "folder \"{}\" did not open: {e}", q.folder))
    })?;
    match s.uid_search(&crit) {
        Ok(uids) => Ok((fetch_headers(s, &newest(uids, q.limit))?, false)),
        // Exchange и часть старых серверов не принимают русский текст в
        // кавычках. Тогда берём последние письма и ищем сами по
        // заголовкам: тело так не найдётся, но тема и отправитель — да.
        Err(imap::Error::No(_)) | Err(imap::Error::Bad(_)) if utf8 => {
            let (base, _) = criteria("", "", &q.since)?;
            let uids = s.uid_search(&base).map_err(imap_err)?;
            let heads = fetch_headers(s, &newest(uids, LOCAL_SCAN))?;
            let mut hit = local_filter(heads, &q.query, &q.from);
            hit.truncate(q.limit);
            Ok((hit, true))
        }
        Err(e) => Err(imap_err(e)),
    }
}

/// Слово «искать во всех папках» в поле folder.
pub const ALL_FOLDERS: &str = "*";

pub(crate) fn is_all_folders(word: &str) -> bool {
    matches!(word.trim().to_lowercase().as_str(), "*" | "all" | "все" | "везде")
}

/// Сколько папок обходит поиск по всему ящику: дальше — слишком долго.
pub const ALL_FOLDERS_CAP: usize = 40;

/// Папки для поиска по всему ящику: без служебных копий («Вся почта»,
/// «Помеченные» — те же письма второй раз), без спама и корзины.
pub(crate) fn folders_to_search(list: &[Folder]) -> (Vec<String>, usize) {
    // У кого пометок нет (старый Exchange) — спам и корзина по имени.
    let (junk, trash) = (special_folder(list, "junk"), special_folder(list, "trash"));
    let all: Vec<String> = list.iter()
        // «Вся почта», «Помеченные», «Важное» — те же письма второй раз.
        .filter(|f| !f.noselect && !matches!(f.special.as_str(), "all" | "flagged" | "important" | "junk" | "trash"))
        .filter(|f| junk.as_deref() != Some(f.name.as_str()) && trash.as_deref() != Some(f.name.as_str()))
        .map(|f| f.name.clone())
        .collect();
    let extra = all.len().saturating_sub(ALL_FOLDERS_CAP);
    (all.into_iter().take(ALL_FOLDERS_CAP).collect(), extra)
}

/// Свести найденное по папкам: новые первыми, не больше `limit`.
pub(crate) fn merge_found(mut all: Vec<Header>, limit: usize) -> Vec<Header> {
    all.sort_by(|a, b| b.received.cmp(&a.received).then_with(|| b.date.cmp(&a.date)));
    all.truncate(limit);
    all
}

/// Итог поиска по всему ящику.
pub struct FoundAll {
    pub list: Vec<Header>,
    /// Сколько папок просмотрено и какие не открылись.
    pub searched: usize,
    pub failed: Vec<String>,
    /// Папок сверх предела — их не смотрели.
    pub extra: usize,
    pub local: bool,
}

/// Поиск по всем папкам ящика одним входом.
fn search_all(s: &mut Session, q: &Query) -> Result<FoundAll> {
    let (names, extra) = folders_to_search(&list_folders(s)?);
    let mut out = FoundAll { list: Vec::new(), searched: 0, failed: Vec::new(), extra, local: false };
    for name in names {
        let one = Query { folder: name.clone(), query: q.query.clone(), from: q.from.clone(),
                          since: q.since.clone(), limit: q.limit };
        match search(s, &one) {
            Ok((mut list, local)) => {
                for h in &mut list {
                    h.folder = name.clone();
                }
                out.list.extend(list);
                out.searched += 1;
                out.local |= local;
            }
            Err(_) => out.failed.push(name),
        }
    }
    out.list = merge_found(std::mem::take(&mut out.list), q.limit);
    none_opened(&out)?;
    Ok(out)
}

/// Не открылась ни одна папка — это сбой, а не «писем нет».
pub(crate) fn none_opened(f: &FoundAll) -> Result<()> {
    if f.searched == 0 && !f.failed.is_empty() {
        bail!("{}", f2!("ни одна папка не открылась ({}) — поиска не было, повтори", "no folder opened ({}) — nothing was searched, try again", f.failed.len()));
    }
    Ok(())
}

// ───────────────────────────── чтение ─────────────────────────────

#[derive(Serialize, Clone, Debug, Default)]
pub struct Letter {
    pub uid: Uid,
    pub from: String,
    pub to: String,
    pub cc: String,
    pub subject: String,
    pub date: String,
    pub message_id: String,
    /// Цепочка письма (References) — для ответа; агенту не показываем.
    #[serde(skip)]
    pub references: Vec<String>,
    /// Куда просили отвечать (Reply-To) — тоже только для ответа.
    #[serde(skip)]
    pub reply_to: String,
    pub text: String,
    pub truncated: bool,
    /// Вложения — имя и размер; сами файлы — по просьбе (save_dir).
    pub attachments: Vec<Value>,
}

/// Что нужно от исходного письма, чтобы ответ лёг в ту же цепочку
/// (RFC 5322 §3.6.4): его идентификатор, цепочка до него, тема и кому
/// отвечать.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Reply {
    pub in_reply_to: String,
    pub references: String,
    pub subject: String,
    pub from: String,
    /// Кому было исходное: ответ на СВОЁ письмо идёт им, а не себе.
    pub to: String,
}

/// Идентификатор письма для заголовка. Он из чужого письма: пробел или
/// перевод строки в нём дописал бы в наше письмо чужие заголовки.
fn msg_id_clean(id: &str) -> Option<String> {
    let t = id.trim().trim_start_matches('<').trim_end_matches('>');
    if t.is_empty() || t.len() > 250 || !t.contains('@')
        || t.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"')) {
        return None;
    }
    Some(format!("<{t}>"))
}

/// Адреса из строки «Имя <a@b>, c@d» — только сами адреса: имя из чужого
/// письма в поле «кому» не несём.
pub(crate) fn emails_in(s: &str) -> String {
    s.split([',', ';'])
        .filter_map(|p| {
            let p = p.trim();
            let e = match (p.rfind('<'), p.rfind('>')) {
                (Some(a), Some(b)) if a < b => &p[a + 1..b],
                _ => p,
            };
            let e = e.trim();
            (e.contains('@') && !e.chars().any(|c| c.is_whitespace() || c.is_control())).then(|| e.to_string())
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// «Re: тема» — если тема ещё не ответная.
pub(crate) fn re_subject(subject: &str) -> String {
    let s: String = subject.chars().filter(|c| !c.is_control()).collect();
    let s = s.trim();
    let low = s.to_lowercase();
    if low.starts_with("re:") || low.starts_with("ответ:") {
        s.to_string()
    } else {
        format!("Re: {s}")
    }
}

/// Собрать данные ответа из заголовков исходного письма.
pub fn reply_from(message_id: &str, references: &[String], subject: &str, from: &str) -> Result<Reply> {
    let id = msg_id_clean(message_id).ok_or_else(|| anyhow!(t2(
        "у исходного письма нет Message-ID — ответ к цепочке не привязать; напиши письмо без reply_to_uid",
        "the original message has no Message-ID — the reply cannot be threaded; write it without reply_to_uid")))?;
    let mut refs: Vec<String> = references.iter().filter_map(|r| msg_id_clean(r)).filter(|r| r != &id).collect();
    // Длинную цепочку режем с начала: важны последние письма.
    let keep = refs.len().saturating_sub(20);
    let mut refs = refs.split_off(keep);
    refs.push(id.clone());
    Ok(Reply { in_reply_to: id, references: refs.join(" "), subject: subject.to_string(), from: emails_in(from), to: String::new() })
}

pub(crate) fn cap_text(s: &str, cap: usize) -> (String, bool) {
    let norm = s.replace("\r\n", "\n");
    // Пустые строки подряд — от вёрстки HTML; три и больше сжимаем в две.
    let mut out = String::with_capacity(norm.len().min(cap + 8));
    let mut blank = 0;
    for line in norm.lines() {
        let l = line.trim_end();
        if l.is_empty() {
            blank += 1;
            if blank > 1 {
                continue;
            }
        } else {
            blank = 0;
        }
        out.push_str(l);
        out.push('\n');
    }
    let out = out.trim().to_string();
    if out.len() <= cap {
        return (out, false);
    }
    let mut end = cap;
    while !out.is_char_boundary(end) {
        end -= 1;
    }
    (out[..end].to_string(), true)
}

/// Письмо целиком → заголовки, текст и список вложений. HTML без
/// текстовой части mail-parser сводит к тексту сам.
pub fn render(uid: u32, raw: &[u8], cut_on_server: bool) -> Letter {
    use mail_parser::MimeHeaders;
    let parser = mail_parser::MessageParser::default();
    let Some(m) = parser.parse(raw) else {
        let (text, t) = cap_text(&String::from_utf8_lossy(raw), TEXT_CAP);
        return Letter { uid: Uid::Num(uid), text, truncated: t || cut_on_server, ..Default::default() };
    };
    let body = m.body_text(0).map(|c| c.into_owned()).unwrap_or_default();
    let (text, t) = cap_text(&body, TEXT_CAP);
    Letter {
        uid: Uid::Num(uid),
        from: addrs(m.from()),
        to: addrs(m.to()),
        cc: addrs(m.cc()),
        subject: m.subject().unwrap_or("").to_string(),
        date: m.date().map(|d| d.to_rfc3339()).unwrap_or_default(),
        message_id: m.message_id().unwrap_or("").to_string(),
        references: refs_of(m.references()),
        reply_to: addrs(m.reply_to()),
        text,
        truncated: t || cut_on_server,
        attachments: m
            .attachments()
            .map(|p| json!({"name": p.attachment_name().unwrap_or(""), "size": p.contents().len()}))
            .collect(),
    }
}

fn refs_of(v: &mail_parser::HeaderValue) -> Vec<String> {
    match v {
        mail_parser::HeaderValue::Text(t) => vec![t.to_string()],
        mail_parser::HeaderValue::TextList(l) => l.iter().map(|x| x.to_string()).collect(),
        _ => Vec::new(),
    }
}

/// Заголовки исходного письма для ответа — без тела.
fn reply_meta(s: &mut Session, folder: &str, uid: u32) -> Result<Reply> {
    s.examine(mutf7_encode(folder))
        .map_err(|e| anyhow!(f2!("папка «{folder}» не открылась: {e}", "folder \"{folder}\" did not open: {e}")))?;
    let fs = s.uid_fetch(uid.to_string(), "(UID BODY.PEEK[HEADER])").map_err(imap_err)?;
    let f = fs.iter().find(|f| f.uid == Some(uid))
        .ok_or_else(|| anyhow!(f2!("письма {uid} в папке «{folder}» нет", "there is no message {uid} in folder \"{folder}\"")))?;
    let parser = mail_parser::MessageParser::default();
    let m = parser.parse_headers(f.header().unwrap_or(b""))
        .ok_or_else(|| anyhow!(t2("заголовки исходного письма не разобрать", "the original message headers cannot be parsed")))?;
    let to = match m.reply_to() {
        Some(a) if a.iter().next().is_some() => addrs(Some(a)),
        _ => addrs(m.from()),
    };
    let mut r = reply_from(m.message_id().unwrap_or(""), &refs_of(m.references()), m.subject().unwrap_or(""), &to)?;
    r.to = emails_in(&addrs(m.to()));
    Ok(r)
}

fn read(s: &mut Session, folder: &str, uid: u32) -> Result<Letter> {
    s.examine(mutf7_encode(folder))
        .map_err(|e| anyhow!(f2!("папка «{folder}» не открылась: {e}", "folder \"{folder}\" did not open: {e}")))?;
    let fs = s
        .uid_fetch(uid.to_string(), format!("(UID RFC822.SIZE BODY.PEEK[]<0.{FETCH_CAP}>)"))
        .map_err(imap_err)?;
    let f = fs
        .iter()
        .find(|f| f.uid == Some(uid))
        .ok_or_else(|| anyhow!(f2!("письма {uid} в папке «{folder}» нет", "there is no message {uid} in folder \"{folder}\"")))?;
    let raw = f.body().unwrap_or(b"");
    let cut = f.size.map(|n| n as usize > raw.len()).unwrap_or(false);
    Ok(render(uid, raw, cut))
}

/// Письмо с вложениями целиком, не больше этого: сверх — не качаем.
const FULL_CAP: usize = 40 * 1024 * 1024;

/// Вложения письма, которые просил агент, и те, что не отдали (с причиной).
#[derive(Default)]
pub struct Files {
    pub got: Vec<FilePart>,
    pub skipped: Vec<String>,
}

/// То ли это вложение, что просили: пусто — все, иначе имя без учёта регистра.
pub(crate) fn file_wanted(want: &str, name: &str) -> bool {
    let w = want.trim();
    w.is_empty() || w.to_lowercase() == name.trim().to_lowercase()
}

/// Файл, который не отдать и поодиночке.
pub(crate) fn too_big(name: &str) -> String {
    f2!("{name} — больше 25 МБ, такие файлы xFloat не достаёт: попроси владельца", "{name} — over 25 MB, xFloat does not fetch such files: ask the owner")
}

/// Отобрать вложения под общий предел (25 МБ): что не влезло — в пропуски.
pub(crate) fn pick_files(all: Vec<FilePart>, want: &str) -> Result<Files> {
    let mut out = Files::default();
    let mut total = 0usize;
    let mut seen = false;
    for f in all {
        if !file_wanted(want, &f.name) {
            continue;
        }
        seen = true;
        if f.bytes.len() > ATTACH_CAP {
            out.skipped.push(too_big(&f.name));
            continue;
        }
        if total + f.bytes.len() > ATTACH_CAP || out.got.len() >= MAX_FILES {
            out.skipped.push(f2!("{} — не влезло в 25 МБ за раз, запроси его отдельно по имени",
                "{} — did not fit into 25 MB at once, ask for it separately by name", f.name));
            continue;
        }
        total += f.bytes.len();
        out.got.push(f);
    }
    if !seen && !want.trim().is_empty() {
        bail!("{}", f2!("вложения «{}» в письме нет", "the message has no attachment \"{}\"", want.trim()));
    }
    Ok(out)
}

/// Письмо вместе с вложениями: ради файлов качаем его целиком.
fn read_files(s: &mut Session, folder: &str, uid: u32, want: &str) -> Result<(Letter, Files)> {
    s.examine(mutf7_encode(folder))
        .map_err(|e| anyhow!(f2!("папка «{folder}» не открылась: {e}", "folder \"{folder}\" did not open: {e}")))?;
    let none = || anyhow!(f2!("письма {uid} в папке «{folder}» нет", "there is no message {uid} in folder \"{folder}\""));
    let size = s.uid_fetch(uid.to_string(), "(UID RFC822.SIZE)").map_err(imap_err)?
        .iter().find(|f| f.uid == Some(uid)).ok_or_else(none)?.size.unwrap_or(0) as usize;
    if size > FULL_CAP {
        bail!("{}", f2!("письмо {} — больше 40 МБ, вложения из него не достаём",
            "the message is {} — over 40 MB, its attachments are not fetched", size_words(size)));
    }
    let fs = s.uid_fetch(uid.to_string(), "(UID BODY.PEEK[])").map_err(imap_err)?;
    let f = fs.iter().find(|f| f.uid == Some(uid)).ok_or_else(none)?;
    let raw = f.body().unwrap_or(b"");
    Ok((render(uid, raw, false), pick_files(files_in(raw), want)?))
}

/// Вложения разобранного письма. Имя — как в письме; вложенное письмо без
/// имени получает «письмо.eml».
pub(crate) fn files_in(raw: &[u8]) -> Vec<FilePart> {
    use mail_parser::MimeHeaders;
    let parser = mail_parser::MessageParser::default();
    let Some(m) = parser.parse(raw) else { return Vec::new() };
    m.attachments()
        .map(|p| FilePart {
            name: match p.attachment_name() {
                Some(n) if !n.trim().is_empty() => n.to_string(),
                _ if p.is_message() => "письмо.eml".to_string(),
                _ => String::new(),
            },
            bytes: file_bytes(&m, p),
        })
        .collect()
}

/// Файл — байт в байт. Текстовые части (CSV, TXT, XML) разбор письма
/// переводит в UTF-8, и выписка в windows-1251 превращалась бы в «����»:
/// для них снимаем кодировку передачи с исходных байт сами.
fn file_bytes(m: &mail_parser::Message, p: &mail_parser::MessagePart) -> Vec<u8> {
    use mail_parser::{decoders, Encoding, PartType};
    if matches!(p.body, PartType::Text(_) | PartType::Html(_)) {
        if let Some(src) = m.raw_message.get(p.offset_body as usize..p.offset_end as usize) {
            let made = match p.encoding {
                Encoding::Base64 => decoders::base64::base64_decode(src),
                Encoding::QuotedPrintable => decoders::quoted_printable::quoted_printable_decode(src),
                Encoding::None => Some(src.to_vec()),
            };
            if let Some(b) = made {
                return b;
            }
        }
    }
    p.contents().to_vec()
}

// ───────────────────────────── письмо наружу ─────────────────────────────

pub(crate) fn rcpts(s: &str) -> Result<Vec<lettre::message::Mailbox>> {
    let mut out = Vec::new();
    for part in s.split([',', ';']).map(str::trim).filter(|p| !p.is_empty()) {
        let m: lettre::message::Mailbox = part
            .parse()
            .map_err(|_| anyhow!(f2!("адрес «{part}» не разобрать", "address \"{part}\" cannot be parsed")))?;
        out.push(m);
    }
    Ok(out)
}

pub struct Draft {
    pub to: String,
    pub cc: String,
    pub subject: String,
    pub text: String,
}

impl Draft {
    fn of(req: &Value) -> Draft {
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        Draft { to: s("to"), cc: s("cc"), subject: s("subject"), text: s("text") }
    }
}

/// Файл-вложение письма.
#[derive(Clone, Debug, PartialEq)]
pub struct FilePart {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// Оформление и вложения письма агента — рядом с `Draft`. Пустое — это
/// обычное письмо простым текстом.
#[derive(Clone, Debug, Default)]
pub struct Extra {
    /// HTML, прошедший `mail_html::check`.
    pub html: Option<HtmlBody>,
    pub html_text: String,
    pub files: Vec<FilePart>,
    /// Письмо — ответ: заголовки цепочки исходного письма.
    pub reply: Option<Reply>,
}

impl Extra {
    pub fn files(&self) -> Vec<(&str, &[u8])> {
        self.files.iter().map(|f| (f.name.as_str(), f.bytes.as_slice())).collect()
    }
}

/// Сколько файлов и байт во вложениях одного письма.
pub const MAX_FILES: usize = 20;
pub const ATTACH_CAP: usize = 25 * 1024 * 1024;

/// Вложения из запроса: `attachments` — список `{name, data_b64}`
/// (прежнее `attachment` — один такой же). Файлы читает процесс MCP с
/// правами агента; служба чужих путей не открывает.
pub fn files_of(req: &Value) -> Result<Vec<FilePart>, String> {
    use base64::Engine;
    let mut list: Vec<&Value> = Vec::new();
    if let Some(a) = req.get("attachment").filter(|v| !v.is_null()) {
        list.push(a);
    }
    match req.get("attachments") {
        None | Some(Value::Null) => {}
        Some(Value::Array(l)) => list.extend(l.iter()),
        Some(_) => return Err(t2("вложения не разобрать", "the attachments cannot be decoded").into()),
    }
    if list.len() > MAX_FILES {
        return Err(f2!("вложений больше {}", "more than {} attachments", MAX_FILES));
    }
    let mut out = Vec::with_capacity(list.len());
    let mut total = 0usize;
    for a in list {
        // Имя — только имя: без пути и управляющих знаков.
        let name: String = a["name"].as_str().unwrap_or("").rsplit(['/', '\\']).next().unwrap_or("").chars()
            .filter(|c| !c.is_control()).take(120).collect();
        let bytes = base64::engine::general_purpose::STANDARD.decode(a["data_b64"].as_str().unwrap_or(""))
            .map_err(|_| t2("вложение не разобрать", "the attachment cannot be decoded").to_string())?;
        if name.trim().is_empty() || bytes.is_empty() {
            return Err(t2("у вложения нет имени или содержимого", "the attachment has no name or content").into());
        }
        total += bytes.len();
        if total > ATTACH_CAP {
            return Err(t2("вложения вместе больше 25 МБ", "the attachments are over 25 MB in total").into());
        }
        out.push(FilePart { name, bytes });
    }
    Ok(out)
}

/// Оформление и вложения из запроса. Без своего `text` простой текст
/// письма берётся из HTML — в `d.text`.
pub fn extra_of(req: &Value, d: &mut Draft) -> Result<Extra, String> {
    let mut x = Extra { files: files_of(req)?, ..Default::default() };
    let html = req.get("html").and_then(Value::as_str).unwrap_or("");
    if !html.trim().is_empty() {
        if html.len() > SEND_TEXT_CAP {
            return Err(t2("текст письма слишком длинный", "the message text is too long").into());
        }
        x.html_text = crate::mail_html::check(html).map_err(|e| format!("{e:#}"))?;
        x.html = Some(HtmlBody { html: html.to_string(), inline: Vec::new() });
        if d.text.trim().is_empty() {
            d.text = x.html_text.clone();
        }
    }
    Ok(x)
}

/// Письмо агента целиком: адресаты, тема, текст, оформление, вложения.
pub fn letter_of(req: &Value) -> Result<(Draft, Extra), String> {
    let mut d = Draft::of(req);
    let x = extra_of(req, &mut d)?;
    Ok((d, x))
}

/// Размер словами: «840 Б», «84 КБ», «1,2 МБ».
pub fn size_words(n: usize) -> String {
    if n < 1024 {
        return f2!("{n} Б", "{n} B");
    }
    if n < 1024 * 1024 {
        let kb = n.div_ceil(1024);
        return f2!("{kb} КБ", "{kb} KB");
    }
    let tenths = (n as u64 * 10).div_ceil(1024 * 1024);
    f2!("{},{} МБ", "{}.{} MB", tenths / 10, tenths % 10)
}

pub fn compose(a: &Account, d: &Draft, need_to: bool) -> Result<lettre::Message> {
    compose_plain(a, d, need_to, None)
}

fn compose_plain(a: &Account, d: &Draft, need_to: bool, reply: Option<&Reply>) -> Result<lettre::Message> {
    use lettre::message::header::ContentType;
    head(a, d, need_to, reply)?
        .header(ContentType::TEXT_PLAIN)
        .body(d.text.replace("\r\n", "\n"))
        .map_err(|e| anyhow!(f2!("письмо не собралось: {e}", "the message could not be built: {e}")))
}

/// Заголовки письма (от кого, кому, тема, Message-ID) с проверками —
/// общие для простого письма и письма с вложением.
fn head(a: &Account, d: &Draft, need_to: bool, reply: Option<&Reply>) -> Result<lettre::message::MessageBuilder> {
    let to = rcpts(&d.to)?;
    let cc = rcpts(&d.cc)?;
    if need_to && to.is_empty() {
        bail!("{}", t2("не указан получатель", "no recipient given"));
    }
    if to.len() + cc.len() > MAX_RCPT {
        bail!("{}", f2!("получателей больше {}", "more than {} recipients", MAX_RCPT));
    }
    if d.text.len() > SEND_TEXT_CAP {
        bail!("{}", t2("текст письма слишком длинный", "the message text is too long"));
    }
    let subject: String = d.subject.chars().filter(|c| !c.is_control()).take(300).collect();
    let from: lettre::message::Mailbox = a
        .email
        .parse()
        .map_err(|_| anyhow!(t2("адрес ящика не разобрать", "the mailbox address cannot be parsed")))?;
    let domain = a.email.rsplit('@').next().unwrap_or("localhost");
    let mid = format!("<{:016x}{:08x}.xfloat@{domain}>", rand::random::<u64>(), rand::random::<u32>());
    let mut b = lettre::Message::builder().from(from.clone()).subject(subject).message_id(Some(mid))
        // Язык письма — иначе Gmail принимает русское письмо за английское.
        .raw_header(lettre::message::header::HeaderValue::new(
            lettre::message::header::HeaderName::new_from_ascii_str("Content-Language"),
            crate::mail_ews::content_language().to_string()));
    // Черновику адресат не обязателен, а lettre без него письмо не
    // собирает: конверт (он в текст письма не входит и для APPEND не
    // нужен) ставим на сам ящик.
    if to.is_empty() && cc.is_empty() {
        let me = from.email.clone();
        b = b.envelope(
            lettre::address::Envelope::new(Some(me.clone()), vec![me])
                .map_err(|e| anyhow!(f2!("письмо не собралось: {e}", "the message could not be built: {e}")))?,
        );
    }
    for m in to {
        b = b.to(m);
    }
    for m in cc {
        b = b.cc(m);
    }
    // Ответ: по этим двум заголовкам почтовики кладут письмо в цепочку.
    if let Some(r) = reply {
        b = b.in_reply_to(r.in_reply_to.clone()).references(r.references.clone());
    }
    Ok(b)
}

/// Картинка внутри HTML-письма: на неё ссылаются `cid:<cid>`.
#[derive(Clone, Debug)]
pub struct Inline {
    pub cid: String,
    pub name: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// HTML-вариант письма рядом с простым текстом (`Draft::text`) и
/// картинки к нему. Почтовики без HTML покажут текст.
#[derive(Clone, Debug)]
pub struct HtmlBody {
    pub html: String,
    pub inline: Vec<Inline>,
}

/// Письмо «Поделиться»: текст и, если есть, вложение (шифрованный файл).
#[allow(dead_code)] // прежний вход без HTML — для других каналов отправки
pub fn compose_with(a: &Account, d: &Draft, attach: Option<(&str, &[u8])>) -> Result<lettre::Message> {
    compose_rich(a, d, None, attach)
}

/// То же с HTML — письмо «Поделиться» с одним файлом.
pub fn compose_rich(a: &Account, d: &Draft, html: Option<&HtmlBody>, attach: Option<(&str, &[u8])>)
    -> Result<lettre::Message> {
    compose_all(a, d, true, html, attach.as_slice())
}

/// Единственный сборщик писем с оформлением и вложениями. Строение:
/// mixed( related( alternative(текст, html), картинки ), файлы… ) —
/// без файлов внешнего mixed нет, без картинок нет related, без HTML на
/// месте alternative простой текст. Без HTML и файлов — обычное письмо.
pub fn compose_all(a: &Account, d: &Draft, need_to: bool, html: Option<&HtmlBody>, files: &[(&str, &[u8])])
    -> Result<lettre::Message> {
    compose_letter(a, d, need_to, html, files, None)
}

/// То же для письма агента: с заголовками цепочки, если это ответ.
pub fn compose_letter(a: &Account, d: &Draft, need_to: bool, html: Option<&HtmlBody>, files: &[(&str, &[u8])],
    reply: Option<&Reply>) -> Result<lettre::Message> {
    use lettre::message::header::{ContentTransferEncoding, ContentType};
    use lettre::message::{Attachment, Body, MultiPart, SinglePart};
    let bad = |e: &dyn std::fmt::Display| anyhow!(f2!("письмо не собралось: {e}", "the message could not be built: {e}"));
    if html.is_none() && files.is_empty() {
        return compose_plain(a, d, need_to, reply);
    }
    let text = d.text.replace("\r\n", "\n");
    let body = match html {
        None => None,
        Some(h) => {
            if h.html.len() > SEND_TEXT_CAP {
                bail!("{}", t2("текст письма слишком длинный", "the message text is too long"));
            }
            let alt = MultiPart::alternative_plain_html(text.clone(), h.html.clone());
            Some(if h.inline.is_empty() {
                alt
            } else {
                let mut rel = MultiPart::related().multipart(alt);
                for i in &h.inline {
                    let ct = ContentType::parse(&i.mime).map_err(|e| bad(&e))?;
                    rel = rel.singlepart(Attachment::new_inline_with_name(i.cid.clone(), i.name.clone()).body(i.bytes.clone(), ct));
                }
                rel
            })
        }
    };
    if files.is_empty() {
        let body = body.expect("без файлов сюда приходят только с HTML");
        return head(a, d, need_to, reply)?.multipart(body).map_err(|e| bad(&e));
    }
    let mut mixed = match body {
        Some(b) => MultiPart::mixed().multipart(b),
        None => MultiPart::mixed().singlepart(SinglePart::plain(text)),
    };
    for (name, bytes) in files {
        let ct = ContentType::parse(crate::google_api::mime_by_name(name)).map_err(|e| bad(&e))?;
        // Всегда base64: текстовый файл в «7bit» сервер по дороге правит
        // (переводы строк), а вложение должно дойти байт в байт.
        let body = Body::new_with_encoding(bytes.to_vec(), ContentTransferEncoding::Base64)
            .map_err(|_| bad(&"base64"))?;
        mixed = mixed.singlepart(Attachment::new(name.to_string()).body(body, ct));
    }
    head(a, d, need_to, reply)?.multipart(mixed).map_err(|e| bad(&e))
}

#[allow(clippy::too_many_arguments)]
pub fn share_send(host: &dyn Host, key: &str, to: &str, subject: &str, text: &str, html: Option<&HtmlBody>,
    attach: Option<(&str, &[u8])>, agent: Option<&str>) -> Result<String, String> {
    use lettre::Transport;
    let a = share_check(host, key, to, agent)?;
    let d = Draft { to: to.to_string(), cc: String::new(), subject: subject.to_string(), text: text.to_string() };
    let msg = compose_rich(&a, &d, html, attach).map_err(|e| format!("{e:#}"))?;
    let c = host.creds(&a).map_err(|v| v.get("error").and_then(Value::as_str).unwrap_or("").to_string())?;
    if crate::mail_ews::is_ews(&a) {
        crate::mail_ews::send_rich(&a, &c, &d, false, html, attach).map_err(|e| format!("{e:#}"))?;
    } else {
        smtp(&a, &c).and_then(|t| t.send(&msg).map_err(smtp_err)).map_err(|e| format!("{e:#}"))?;
    }
    Ok(a.email)
}

pub fn share_check(host: &dyn Host, key: &str, to: &str, agent: Option<&str>) -> Result<Account, String> {
    let a = account_of(host, key).map_err(|v| v.get("error").and_then(Value::as_str).unwrap_or("").to_string())?;
    let list = rcpts(to).map_err(|e| format!("{e:#}"))?;
    if list.len() != 1 {
        return Err(t2("нужен один адрес получателя", "exactly one recipient address is needed").into());
    }
    if let Some(ag) = agent {
        host.gate(ag, &gate_item(&a, GATE_SEND))?;
    }
    Ok(a)
}

/// Сколько знаков просьбы показывает окно (`daemon::ai_confirm`).
const PREVIEW_CAP: usize = 600;

#[allow(dead_code)] // простое письмо без оформления — вход для проверок
pub fn send_preview(a: &Account, d: &Draft) -> String {
    send_preview_rich(a, d, &Extra::default())
}

/// То же для письма с оформлением и вложениями. Вложения — выше текста:
/// окно показывает первые 600 знаков, и имена файлов не должны уехать
/// под обрез. Текст письма с HTML берётся из самого HTML (его и увидит
/// получатель), а не из `text` рядом.
pub fn send_preview_rich(a: &Account, d: &Draft, x: &Extra) -> String {
    let mut s = f2!("Отправить письмо от {}\nКому: {}", "Send a message from {}\nTo: {}", a.email, people_words(&d.to, 170));
    if !d.cc.trim().is_empty() {
        s.push_str(&f2!("\nКопия: {}", "\nCc: {}", people_words(&d.cc, 90)));
    }
    s.push_str(&f2!("\nТема: {}", "\nSubject: {}", short(d.subject.trim(), 120)));
    if let Some(r) = &x.reply {
        let about: String = r.subject.chars().filter(|c| !c.is_control()).take(80).collect();
        s.push_str(&f2!("\nОтвет в переписке «{}»", "\nA reply in the thread \"{}\"", about.trim()));
    }
    if !x.files.is_empty() {
        s.push_str(&f2!("\nВложения ({}, {}): {}", "\nAttachments ({}, {}): {}",
            x.files.len(), size_words(x.files.iter().map(|f| f.bytes.len()).sum()), files_words(&x.files, 120, true)));
    }
    let src = if x.html.is_some() {
        s.push_str(t2("\nС оформлением (HTML); ниже — его текст", "\nFormatted (HTML); its text is below"));
        x.html_text.as_str()
    } else {
        d.text.as_str()
    };
    let room = PREVIEW_CAP.saturating_sub(s.chars().count() + 3).max(80);
    let body: String = src.chars().take(room).collect();
    let more = if src.chars().count() > room { "…" } else { "" };
    s.push_str(&format!("\n\n{body}{more}"));
    s
}

/// Адресаты для окна подтверждения, не длиннее `cap`: что не влезло —
/// «и ещё N». Иначе два десятка адресов вытеснили бы из окна и вложения,
/// и сам текст письма.
fn people_words(s: &str, cap: usize) -> String {
    let all: Vec<&str> = s.split([',', ';']).map(str::trim).filter(|x| !x.is_empty()).collect();
    let mut out = String::new();
    for (i, x) in all.iter().enumerate() {
        if i > 0 && out.chars().count() + x.chars().count() + 2 > cap {
            out.push_str(&f2!(" и ещё {}", " and {} more", all.len() - i));
            break;
        }
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&short(x, cap));
    }
    out
}

/// Имена файлов через запятую (с размерами, если просят), не длиннее
/// `cap` знаков: что не влезло — «и ещё N».
pub fn files_words(files: &[FilePart], cap: usize, sizes: bool) -> String {
    let mut out = String::new();
    for (i, f) in files.iter().enumerate() {
        let name = short(&f.name, 40);
        let one = if sizes { format!("{name} ({})", size_words(f.bytes.len())) } else { name };
        if i > 0 && out.chars().count() + one.chars().count() + 2 > cap {
            out.push_str(&f2!(" и ещё {}", " and {} more", files.len() - i));
            break;
        }
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&one);
    }
    out
}

fn smtp(a: &Account, c: &Creds) -> Result<lettre::SmtpTransport> {
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::transport::smtp::client::{Tls, TlsParameters};
    use lettre::transport::smtp::extension::ClientId;
    let params = TlsParameters::new_rustls(a.smtp_host.clone()).map_err(|e| anyhow!("TLS: {e}"))?;
    let tls = match smtp_wire(a) {
        Wire::Ssl => Tls::Wrapper(params),
        Wire::StartTls => Tls::Required(params),
    };
    Ok(lettre::SmtpTransport::builder_dangerous(a.smtp_host.as_str())
        .port(a.smtp_port)
        .tls(tls)
        .credentials(Credentials::new(c.login.clone(), c.password.to_string()))
        .timeout(Some(IO_TIMEOUT))
        // Имя машины в EHLO уехало бы в заголовок Received каждого письма.
        .hello_name(ClientId::Domain("localhost".into()))
        .build())
}

fn smtp_err(e: lettre::transport::smtp::Error) -> anyhow::Error {
    if e.is_permanent() || e.is_transient() {
        anyhow!(f2!("сервер отправки отказал: {e}", "the outgoing server refused: {e}"))
    } else {
        anyhow!("SMTP: {e}")
    }
}

/// Положить письмо в папку. uid нового письма — если сервер его сообщил
/// (UIDPLUS, RFC 4315).
fn append(s: &mut Session, folder: &str, msg: &[u8], flags: Vec<imap::types::Flag<'static>>) -> Result<Option<u32>> {
    let done = s.append(&mutf7_encode(folder), msg).flags(flags).finish().map_err(imap_err)?;
    // Тип элемента из imap-proto наружу не экспортируется — берём число
    // из его Debug («Uid(42)» или «UidRange(42..=42)»), как и атрибуты папок.
    Ok(done.uids.and_then(|l| l.first().and_then(|m| first_number(&format!("{m:?}")))))
}

/// Первое число в строке.
pub(crate) fn first_number(s: &str) -> Option<u32> {
    let digits: String = s.chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// uid только что положенного письма по его Message-ID — для серверов,
/// которые uid при добавлении не сообщают.
fn uid_by_message_id(s: &mut Session, folder: &str, mid: &str) -> Option<u32> {
    if mid.is_empty() || mid.chars().any(|c| c.is_control()) {
        return None;
    }
    s.examine(mutf7_encode(folder)).ok()?;
    s.uid_search(format!("HEADER Message-ID {}", imap_quote(mid))).ok()?.into_iter().max()
}

fn draft_to_trash(s: &mut Session, list: &[Folder], drafts: &str, old: u32) -> Result<()> {
    let trash = special_folder(list, "trash")
        .ok_or_else(|| anyhow!(t2("в ящике не нашлась корзина", "the mailbox has no trash folder")))?;
    s.select(mutf7_encode(drafts)).map_err(imap_err)?;
    if s.uid_search(format!("UID {old}")).map_err(imap_err)?.is_empty() {
        bail!("{}", t2("в черновиках его уже нет — изменён, отправлен или убран", "it is no longer in drafts — edited, sent or removed"));
    }
    let caps = s.capabilities().map_err(imap_err)?;
    let (mv, plus) = (caps.has_str("MOVE"), caps.has_str("UIDPLUS"));
    drop(caps);
    for cmd in crate::mail_org::imap_move_cmds(&[old], &trash, mv, plus) {
        s.run_command_and_check_ok(&cmd).map_err(imap_err)?;
    }
    Ok(())
}

/// uid одной строкой — ключ для «свой ли это черновик».
pub fn uid_key(u: &Uid) -> String {
    match u {
        Uid::Num(n) => n.to_string(),
        Uid::Ews(s) => s.clone(),
    }
}

// ─────────────────────────── шлюз для службы ───────────────────────────

/// То, что почте нужно от службы. Отдельным типажом — чтобы проверять
/// шлюз и журнал без сети, без Vault и без боевых файлов настройки.
pub trait Host {
    fn accounts(&self) -> Vec<Account>;
    fn save_accounts(&self, list: &[Account]) -> Result<(), String>;
    /// Запись с паролем существует (и доступ в ней, если назван).
    /// Ошибка — готовый ответ службы (Vault заблокирован и т.п.).
    fn record_ok(&self, name: &str, access: Option<&str>) -> Result<(), Value>;
    /// Пароль ящика из Vault — в момент обращения.
    fn creds(&self, a: &Account) -> Result<Creds, Value>;
    /// Шлюз ИИ: `ai_gate(агент, "mail", item)`.
    fn gate(&self, agent: &str, item: &str) -> Result<(), String>;
    fn confirm(&self, agent: &str, text: &str) -> bool;
    fn audit(&self, ev: &str, target: &str, ok: bool, detail: &str);
    /// Список папок ящика, запомненный с прошлого обращения: по нему роль
    /// папки (sent, drafts…) переводится в имя без лишнего входа в ящик.
    fn folders_known(&self, _id: &str) -> Option<Vec<Folder>> {
        None
    }
    fn folders_remember(&self, _id: &str, _list: &[Folder]) {}
    fn draft_remember(&self, _account: &str, _uid: &Uid, _mark: &str) {}
    fn draft_forget(&self, _account: &str, _uid: &Uid) {}
    /// Метка версии своего черновика; `None` — черновик не наш.
    fn draft_known(&self, _account: &str, _uid: &Uid) -> Option<String> {
        None
    }
    /// Открыт ли агенту весь ящик — тихая проба: в журнал и в отметку
    /// «отказ» она не идёт, решает по-прежнему `gate` на самом действии.
    fn whole_mailbox(&self, agent: &str, a: &Account) -> bool {
        self.gate(agent, &gate_item(a, GATE_ALL)).is_ok()
    }
}

pub(crate) fn fail(e: impl std::fmt::Display) -> Value {
    json!({"ok": false, "error": e.to_string()})
}

pub(crate) fn fail_any(e: anyhow::Error) -> Value {
    json!({"ok": false, "error": format!("{e:#}")})
}

/// Элемент шлюза: «gmail/INBOX», «gmail/#send», «gmail/*».
pub fn gate_item(a: &Account, folder: &str) -> String {
    format!("{}/{}", a.id, folder)
}

pub(crate) fn account_of(host: &dyn Host, key: &str) -> Result<Account, Value> {
    let list = host.accounts();
    if let Some(a) = find(&list, key) {
        return Ok(a.clone());
    }
    let known = list.iter().map(|a| format!("{} ({})", a.id, a.email)).collect::<Vec<_>>().join(", ");
    Err(if known.is_empty() {
        fail(t2("почтовых ящиков не настроено: владелец добавляет их в xFloat",
                "no mailboxes are set up: the owner adds them in xFloat"))
    } else {
        fail(f2!("ящик «{key}» не найден; есть: {known}", "mailbox \"{key}\" not found; available: {known}"))
    })
}

/// Ящик для агента: не назван, а настроен один — он и есть. Несколько —
/// просим назвать и показываем, какие есть.
pub(crate) fn account_for_agent(host: &dyn Host, key: &str) -> Result<Account, Value> {
    if !key.trim().is_empty() {
        return account_of(host, key);
    }
    let mut list = host.accounts();
    match list.len() {
        0 => account_of(host, key),
        1 => Ok(list.remove(0)),
        _ => {
            let known = list.iter().map(|a| format!("{} ({})", a.id, a.email)).collect::<Vec<_>>().join(", ");
            Err(fail(f2!("ящиков несколько — назови нужный в account: {known}",
                         "there are several mailboxes — name one in account: {known}")))
        }
    }
}

pub(crate) fn folder_for_agent(host: &dyn Host, a: &Account, agent: &str, word: &str) -> Result<String, Value> {
    let w = word.trim();
    if w.is_empty() || w.eq_ignore_ascii_case("inbox") {
        return Ok("INBOX".into());
    }
    let Some(role) = role_of(w) else { return Ok(w.to_string()) };
    if role == "inbox" {
        return Ok("INBOX".into());
    }
    if !host.whole_mailbox(agent, a) {
        return Ok(w.to_string());
    }
    if let Some(n) = host.folders_known(&a.id).and_then(|l| folder_by_word(&l, w)) {
        return Ok(n);
    }
    // В памяти нет или там такой папки нет (её могли завести) — спросим ящик.
    let list = do_folders(host, a)?;
    folder_by_word(&list, w).ok_or_else(|| fail(f2!(
        "в ящике «{}» нет папки с ролью {role}; имена папок — xfloat_mail_folders",
        "mailbox \"{}\" has no {role} folder; folder names — xfloat_mail_folders", a.id)))
}

pub(crate) fn short(s: &str, n: usize) -> String {
    let t: String = s.chars().take(n).collect();
    if s.chars().count() > n { format!("{t}…") } else { t }
}

fn with_imap<T>(host: &dyn Host, a: &Account, f: impl FnOnce(&mut Session) -> Result<T>) -> Result<T, Value> {
    let c = host.creds(a)?;
    let mut s = imap_open(a, &c).map_err(fail_any)?;
    drop(c);
    let r = f(&mut s);
    let _ = s.logout();
    r.map_err(fail_any)
}

/// Ящик EWS: пароль на время одного действия, дальше — `mail_ews`.
fn with_ews<T>(host: &dyn Host, a: &Account, f: impl FnOnce(&Creds) -> Result<T>) -> Result<T, Value> {
    let c = host.creds(a)?;
    f(&c).map_err(fail_any)
}

fn do_folders(host: &dyn Host, a: &Account) -> Result<Vec<Folder>, Value> {
    let list = do_folders_raw(host, a)?;
    host.folders_remember(&a.id, &list);
    Ok(list)
}

fn do_folders_raw(host: &dyn Host, a: &Account) -> Result<Vec<Folder>, Value> {
    if crate::mail_ews::is_ews(a) {
        return with_ews(host, a, |c| crate::mail_ews::folders(a, c));
    }
    with_imap(host, a, list_folders)
}

fn do_search(host: &dyn Host, a: &Account, q: &Query) -> Value {
    // Условия проверяем до пароля: кривой запрос не стоит касания ключа.
    if let Err(e) = criteria(&q.query, &q.from, &q.since) {
        return fail_any(e);
    }
    if q.folder == ALL_FOLDERS {
        let r = if crate::mail_ews::is_ews(a) {
            with_ews(host, a, |c| crate::mail_ews::search_all(a, c, q))
        } else {
            with_imap(host, a, |s| search_all(s, q))
        };
        return match r {
            Ok(f) => json!({"ok": true, "account": a.id, "folder": ALL_FOLDERS, "messages": f.list,
                "local_filter": f.local, "folders_searched": f.searched, "folders_failed": f.failed,
                "folders_extra": f.extra}),
            Err(v) => v,
        };
    }
    let r = if crate::mail_ews::is_ews(a) {
        with_ews(host, a, |c| crate::mail_ews::search(a, c, q))
    } else {
        with_imap(host, a, |s| search(s, q))
    };
    match r {
        Ok((list, local)) => json!({"ok": true, "account": a.id, "folder": q.folder,
            "messages": list, "local_filter": local}),
        Err(v) => v,
    }
}

/// Прочитать письмо. `files` — агент просит ещё и вложения (все или одно
/// по имени): они уходят ему файлами, и журнал называет каждое.
fn do_read(host: &dyn Host, a: &Account, folder: &str, uid: &Uid, files: Option<&str>) -> Value {
    let r = match (crate::mail_ews::is_ews(a), uid, files) {
        (false, Uid::Num(n), None) => with_imap(host, a, |s| read(s, folder, *n)).map(|l| (l, Files::default())),
        (false, Uid::Num(n), Some(w)) => with_imap(host, a, |s| read_files(s, folder, *n, w)),
        (true, Uid::Ews(id), None) => with_ews(host, a, |c| crate::mail_ews::read(a, c, folder, id)).map(|l| (l, Files::default())),
        (true, Uid::Ews(id), Some(w)) => with_ews(host, a, |c| crate::mail_ews::read_files(a, c, folder, id, w)),
        (false, Uid::Ews(_), _) => Err(fail(t2("uid письма — число из поиска", "a message uid is the number from the search"))),
        (true, Uid::Num(_), _) => Err(fail(t2(
            "у ящика Exchange uid письма — строка из поиска, как есть",
            "an Exchange mailbox message uid is the string from the search, as is"))),
    };
    let tag = format!("{folder} #{}", uid.brief());
    match r {
        Ok((l, mut f)) => {
            // Передачу паролей (.xfs) агенту не отдаём: фраза к ней могла
            // прийти соседним письмом.
            f.got.retain(|p| {
                let sealed = crate::tg_files::is_transfer(&p.name, &p.bytes);
                if sealed {
                    f.skipped.push(crate::tg_files::transfer_refusal(&p.name));
                }
                !sealed
            });
            let mut detail = short(&format!("{tag}: {}", l.subject), 200);
            if files.is_some() {
                detail.push_str(&format!("; {} {}", t2("вложения агенту:", "attachments to the agent:"),
                    if f.got.is_empty() { t2("нет", "none").to_string() } else { files_words(&f.got, 240, false) }));
            }
            host.audit("mail_read", &a.id, true, &detail);
            let mut out = json!({"ok": true, "account": a.id, "folder": folder, "message": l});
            if files.is_some() {
                use base64::Engine;
                let b64 = base64::engine::general_purpose::STANDARD;
                out["files"] = f.got.iter().map(|p| json!({"name": p.name, "data_b64": b64.encode(&p.bytes)})).collect();
                out["files_skipped"] = json!(f.skipped);
            }
            out
        }
        Err(v) => {
            host.audit("mail_read", &a.id, false, &tag);
            v
        }
    }
}

fn draft_detail(d: &Draft) -> String {
    short(&format!("{} {}; {} {}", t2("кому:", "to:"), d.to.trim(), t2("тема:", "subject:"), d.subject.trim()), 200)
}

/// То же с именами вложений: что ушло файлами, в журнале видно; текста
/// письма и содержимого файлов там нет.
fn rich_detail(d: &Draft, x: &Extra) -> String {
    let mut s = draft_detail(d);
    if x.html.is_some() {
        s.push_str("; HTML");
    }
    if !x.files.is_empty() {
        s.push_str(&format!("; {} {}", t2("вложения:", "attachments:"), files_words(&x.files, 240, false)));
    }
    if x.reply.is_some() {
        s.push_str(t2("; ответ в цепочке", "; a reply in the thread"));
    }
    s
}

/// Что вышло с черновиком в ящике.
struct Drafted {
    folder: String,
    uid: Option<Uid>,
    /// Метка версии нового черновика (Exchange).
    mark: String,
    /// Ответ лёг в цепочку.
    threaded: bool,
    /// Замена прежнего черновика: удалось ли убрать его в корзину.
    replaced: Option<std::result::Result<(), String>>,
}

fn do_draft(host: &dyn Host, a: &Account, d: &Draft, x: &Extra, replace: Option<&(Uid, String)>) -> Value {
    let files = x.files();
    let msg = match compose_letter(a, d, false, x.html.as_ref(), &files, x.reply.as_ref()) {
        Ok(m) => m,
        Err(e) => return fail_any(e),
    };
    let r = if crate::mail_ews::is_ews(a) {
        with_ews(host, a, |c| {
            let made = crate::mail_ews::draft_all(a, c, d, x.html.as_ref(), &files, x.reply.as_ref())?;
            let replaced = replace.map(|(old, mark)| match old {
                Uid::Ews(id) => crate::mail_ews::to_trash(a, c, id, mark).map_err(|e| format!("{e:#}")),
                Uid::Num(_) => Err(t2("uid черновика Exchange — строка", "an Exchange draft uid is a string").to_string()),
            });
            let (uid, mark) = match made.id {
                Some((id, key)) => (Some(Uid::Ews(id)), key),
                None => (None, String::new()),
            };
            Ok(Drafted { folder: made.folder.unwrap_or_default(), uid, mark, threaded: made.threaded, replaced })
        })
    } else {
        let raw = msg.formatted();
        let mid = msg.headers().get_raw("Message-ID").unwrap_or("").trim().to_string();
        with_imap(host, a, |s| {
            let list = list_folders(s)?;
            let folder = special_folder(&list, "drafts")
                .ok_or_else(|| anyhow!(t2("папка черновиков не найдена", "the drafts folder was not found")))?;
            let uid = append(s, &folder, &raw, vec![imap::types::Flag::Draft, imap::types::Flag::Seen])?
                .or_else(|| uid_by_message_id(s, &folder, &mid));
            let replaced = replace.map(|(old, _)| match old {
                Uid::Num(n) => draft_to_trash(s, &list, &folder, *n).map_err(|e| format!("{e:#}")),
                Uid::Ews(_) => Err(t2("uid черновика — число", "a draft uid is a number").to_string()),
            });
            Ok(Drafted { folder, uid: uid.map(Uid::Num), mark: String::new(), threaded: true, replaced })
        })
    };
    let mut detail = rich_detail(d, x);
    if let Some((old, _)) = replace {
        detail.push_str(&format!("; {} #{}", t2("вместо черновика", "replaces draft"), old.brief()));
    }
    host.audit("mail_draft", &a.id, r.is_ok(), &short(&detail, 480));
    match r {
        Ok(m) => {
            if let Some(u) = &m.uid {
                host.draft_remember(&a.id, u, &m.mark);
            }
            // Прежний забываем, только когда он убран: не вышло (сеть) —
            // следующая замена уберёт и его.
            if let (Some((old, _)), Some(Ok(()))) = (replace, &m.replaced) {
                host.draft_forget(&a.id, old);
            }
            json!({"ok": true, "account": a.id, "folder": m.folder, "attachments": x.files.len(),
                "uid": m.uid, "threaded": x.reply.as_ref().map(|_| m.threaded),
                "replaced": m.replaced.as_ref().map(|r| r.is_ok()),
                "replace_error": m.replaced.as_ref().and_then(|r| r.as_ref().err().cloned())})
        }
        Err(v) => v,
    }
}

/// Письму агента нужна тема: у ответа она берётся от исходного письма.
fn no_subject() -> Value {
    fail(t2("нужна тема письма (subject); у ответа (reply_to_uid) она берётся от исходного письма",
            "the message needs a subject; a reply (reply_to_uid) takes it from the original message"))
}

fn refused(host: &dyn Host, ev: &str, a: &Account, d: &Draft, x: &Extra, v: Value) -> Value {
    let why = v.get("error").and_then(Value::as_str).unwrap_or("");
    host.audit(ev, &a.id, false, &short(&format!("{} — {why}", rich_detail(d, x)), 480));
    v
}

/// uid из поля запроса: число (или строка из цифр) — IMAP, иная строка — EWS.
fn uid_at(req: &Value, key: &str) -> Option<Uid> {
    uid_of(&json!({"uid": req.get(key).cloned().unwrap_or(Value::Null)}))
}

/// Письмо — ответ (`reply_to_uid`): берём у исходного заголовки цепочки,
/// а тему и адресата — если агент их не назвал. Исходное письмо читается
/// из папки `reply_folder` (по умолчанию входящие) через её шлюз.
fn reply_into(host: &dyn Host, a: &Account, agent: &str, req: &Value, d: &mut Draft, x: &mut Extra)
    -> std::result::Result<(), Value> {
    if req.get("reply_to_uid").is_none_or(|v| v.is_null()) {
        return Ok(());
    }
    let Some(uid) = uid_at(req, "reply_to_uid") else {
        return Err(fail(t2("reply_to_uid — uid исходного письма из поиска", "reply_to_uid is the original message uid from the search")));
    };
    let folder = folder_for_agent(host, a, agent, req.get("reply_folder").and_then(Value::as_str).unwrap_or(""))?;
    host.gate(agent, &gate_item(a, &folder)).map_err(fail)?;
    let r = match (crate::mail_ews::is_ews(a), &uid) {
        (false, Uid::Num(n)) => with_imap(host, a, |s| reply_meta(s, &folder, *n))?,
        (true, Uid::Ews(id)) => with_ews(host, a, |c| crate::mail_ews::reply_meta(a, c, &folder, id))?,
        _ => return Err(fail(t2("uid исходного письма передавай как в поиске", "pass the original message uid as in the search"))),
    };
    if d.subject.trim().is_empty() {
        d.subject = re_subject(&r.subject);
    }
    if d.to.trim().is_empty() {
        let own = r.from.trim().eq_ignore_ascii_case(a.email.trim());
        d.to = if own && !r.to.is_empty() { r.to.clone() } else { r.from.clone() };
    }
    x.reply = Some(r);
    Ok(())
}

fn replace_of(host: &dyn Host, a: &Account, req: &Value) -> std::result::Result<Option<(Uid, String)>, Value> {
    if req.get("replace_uid").is_none_or(|v| v.is_null()) {
        return Ok(None);
    }
    let Some(uid) = uid_at(req, "replace_uid") else {
        return Err(fail(t2("replace_uid — uid черновика из ответа xfloat_mail_draft", "replace_uid is the draft uid from the xfloat_mail_draft answer")));
    };
    let Some(mark) = host.draft_known(&a.id, &uid) else {
        return Err(fail(t2(
            "заменить можно только черновик, который xFloat сам положил (uid из ответа xfloat_mail_draft, пока служба не перезапускалась). Сохрани новый без replace_uid — прежний уберёт владелец",
            "only a draft that xFloat itself saved can be replaced (the uid from the xfloat_mail_draft answer, until the service restarts). Save a new one without replace_uid — the owner will remove the old one")));
    };
    Ok(Some((uid, mark)))
}

/// Отправка. Копию в «Отправленные» кладём сами там, где сервер этого
/// не делает (Exchange по SMTP); её сбой отправку не отменяет. По EWS
/// копию кладёт сам Exchange — той же командой, что отправляет.
fn do_send(host: &dyn Host, a: &Account, d: &Draft, x: &Extra, msg: lettre::Message) -> Value {
    use lettre::Transport;
    let detail = rich_detail(d, x);
    let c = match host.creds(a) {
        Ok(c) => c,
        Err(v) => {
            host.audit("mail_send", &a.id, false, &detail);
            return v;
        }
    };
    if crate::mail_ews::is_ews(a) {
        let r = crate::mail_ews::send_all(a, &c, d, save_sent(a), x.html.as_ref(), &x.files(), x.reply.as_ref());
        host.audit("mail_send", &a.id, r.is_ok(), &detail);
        return match r {
            Ok(m) => json!({"ok": true, "account": a.id, "sent_copy": m.folder,
                "threaded": x.reply.as_ref().map(|_| m.threaded)}),
            Err(e) => fail_any(e),
        };
    }
    let sent = smtp(a, &c).and_then(|t| t.send(&msg).map_err(smtp_err));
    if let Err(e) = sent {
        host.audit("mail_send", &a.id, false, &detail);
        return fail_any(e);
    }
    host.audit("mail_send", &a.id, true, &detail);
    let mut copy = Value::Null;
    if save_sent(a) {
        let raw = msg.formatted();
        let r = imap_open(a, &c).and_then(|mut s| {
            let list = list_folders(&mut s)?;
            let f = special_folder(&list, "sent")
                .ok_or_else(|| anyhow!(t2("папка отправленных не найдена", "the sent folder was not found")))?;
            append(&mut s, &f, &raw, vec![imap::types::Flag::Seen])?;
            let _ = s.logout();
            Ok(f)
        });
        copy = match r {
            Ok(f) => json!(f),
            Err(e) => json!({"error": format!("{e:#}")}),
        };
    }
    json!({"ok": true, "account": a.id, "sent_copy": copy, "threaded": x.reply.as_ref().map(|_| true)})
}

/// Почему не пустил сервер — с причиной, которую можно чинить. Закрытый
/// порт и чужой сертификат дополняются фактом: отвечает ли на этом
/// сервере Exchange по HTTPS (тогда ящику дорога в EWS).
struct Why {
    text: String,
    /// Порт закрыт или сертификат не принят — стоит спросить про EWS.
    ews_worth: bool,
}

fn imap_why(a: &Account, e: &anyhow::Error) -> Why {
    let text = format!("{e:#}");
    if e.downcast_ref::<NoConnect>().is_some() {
        // «Connection refused» и «timed out» для человека — одно: порт
        // закрыт стеной или выключен на сервере.
        // Сервер в строке не повторяем: он в поле прямо над итогом.
        let p = a.imap_port;
        return Why { text: f2!("порт {p} закрыт или не отвечает", "port {p} is closed or not answering"), ews_worth: true };
    }
    if is_cert_err(&text) {
        let text = cert_words(&a.imap_host, a.imap_port, imap_wire(a), Plain::Imap).unwrap_or(text);
        return Why { text, ews_worth: true };
    }
    Why { text, ews_worth: false }
}

fn smtp_why(a: &Account, e: lettre::transport::smtp::Error) -> Why {
    let cert = e.is_tls() || is_cert_err(&format!("{e} {e:?}"));
    let conn = !cert && !e.is_permanent() && !e.is_transient() && !e.is_response();
    let text = format!("{:#}", smtp_err(e));
    if cert {
        let text = cert_words(&a.smtp_host, a.smtp_port, smtp_wire(a), Plain::Smtp).unwrap_or(text);
        return Why { text, ews_worth: true };
    }
    Why { text, ews_worth: conn }
}

/// Подсказка EWS: проверено, что сервер отвечает как Exchange.
fn ews_hint() -> &'static str {
    t2(". Exchange отвечает по HTTPS — переключите ящик на EWS",
       ". Exchange answers over HTTPS — switch the mailbox to EWS")
}

fn do_test(host: &dyn Host, a: &Account) -> Value {
    let c = match host.creds(a) {
        Ok(c) => c,
        Err(v) => return v,
    };
    if crate::mail_ews::is_ews(a) {
        return match crate::mail_ews::test(a, &c) {
            Ok(()) => json!({"ok": true, "ews": {"ok": true}}),
            Err(e) => {
                let m = format!("{e:#}");
                json!({"ok": false, "error": m, "ews": {"ok": false, "error": m}})
            }
        };
    }
    let imap = match imap_open(a, &c) {
        Ok(mut s) => {
            let _ = s.logout();
            Ok(())
        }
        Err(e) => Err(imap_why(a, &e)),
    };
    let smtp = match smtp(a, &c) {
        Ok(t) => match t.test_connection() {
            Ok(true) => Ok(()),
            Ok(false) => Err(Why { text: t2("сервер отправки не ответил", "the outgoing server did not answer").into(),
                                   ews_worth: true }),
            Err(e) => Err(smtp_why(a, e)),
        },
        Err(e) => Err(Why { text: format!("{e:#}"), ews_worth: false }),
    };
    drop(c);
    // Сервер про EWS спрашиваем один раз и без пароля — только если
    // IMAP или SMTP не пустили по сети или сертификату.
    let worth = [&imap, &smtp].iter().any(|r| matches!(r, Err(w) if w.ews_worth));
    let ews = worth && crate::mail_ews::probe(if a.imap_host.is_empty() { &a.smtp_host } else { &a.imap_host });
    // Подсказка — один раз, у первой стороны, где она к месту.
    let mut hinted = false;
    let mut side = |r: Result<(), Why>| match r {
        Ok(()) => json!({"ok": true}),
        Err(w) if ews && w.ews_worth && !hinted => {
            hinted = true;
            json!({"ok": false, "error": format!("{}{}", w.text, ews_hint())})
        }
        Err(w) => json!({"ok": false, "error": w.text}),
    };
    let (imap, smtp) = (side(imap), side(smtp));
    let ok = imap["ok"] == json!(true) && smtp["ok"] == json!(true);
    let mut out = json!({"ok": ok, "imap": imap, "smtp": smtp});
    if ews && !ok {
        out["suggest"] = json!("ews");
        out["ews_url"] = json!(crate::mail_ews::default_url(if a.imap_host.is_empty() { &a.smtp_host } else { &a.imap_host }));
    }
    out
}

/// uid из запроса: число (или строка из цифр) — IMAP, иная строка — EWS.
fn uid_of(req: &Value) -> Option<Uid> {
    match req.get("uid") {
        Some(Value::Number(n)) => n.as_u64().and_then(|n| u32::try_from(n).ok()).map(Uid::Num),
        Some(Value::String(s)) => {
            let s = s.trim();
            match s.parse() {
                Ok(n) => Some(Uid::Num(n)),
                Err(_) if !s.is_empty() => Some(Uid::Ews(s.to_string())),
                Err(_) => None,
            }
        }
        _ => None,
    }
}

pub(crate) fn folder_of(req: &Value) -> String {
    let f = req.get("folder").and_then(Value::as_str).unwrap_or("").trim();
    if f.is_empty() { "INBOX".into() } else { f.to_string() }
}

pub fn app_op(action: &str, req: &Value, host: &dyn Host) -> Value {
    let id = req.get("id").and_then(Value::as_str).unwrap_or("");
    match action {
        "mail_accounts" => json!({"ok": true, "accounts": host.accounts()}),
        "mail_account_save" => {
            let Some(raw) = req.get("account") else {
                return fail("нужен account");
            };
            let a: Account = match serde_json::from_value(raw.clone()) {
                Ok(a) => a,
                Err(e) => return fail(f2!("ящик не разобрать: {e}", "the mailbox cannot be parsed: {e}")),
            };
            let mut list = host.accounts();
            let mut a = match validate(a, &list) {
                Ok(a) => a,
                Err(e) => return fail_any(e),
            };
            // Окно прежней версии правил не знает и не присылает — тогда
            // они остаются как были, а не стираются молча.
            if raw.get("rules").is_none() {
                a.rules = list.iter().find(|x| x.id == a.id).map(|x| x.rules.clone()).unwrap_or_default();
            }
            a.rules = match crate::mail_org::validate_all(std::mem::take(&mut a.rules)) {
                Ok(r) => r,
                Err(e) => return fail_any(e),
            };
            if let Err(v) = host.record_ok(&a.secret_record, a.secret_access.as_deref()) {
                return v;
            }
            let target = a.id.clone();
            upsert(&mut list, a);
            let r = host.save_accounts(&list);
            host.audit("mail_account", &target, r.is_ok(), t2("сохранён", "saved"));
            match r {
                Ok(()) => json!({"ok": true, "id": target, "accounts": list}),
                Err(e) => fail(e),
            }
        }
        "mail_account_delete" => {
            let mut list = host.accounts();
            let before = list.len();
            list.retain(|a| a.id != id);
            if list.len() == before {
                return fail(f2!("ящик «{id}» не найден", "mailbox \"{id}\" not found"));
            }
            let r = host.save_accounts(&list);
            host.audit("mail_account", id, r.is_ok(), t2("удалён", "deleted"));
            match r {
                Ok(()) => json!({"ok": true, "accounts": list}),
                Err(e) => fail(e),
            }
        }
        _ => {
            let a = match account_of(host, id) {
                Ok(a) => a,
                Err(v) => return v,
            };
            match action {
                "mail_test" => do_test(host, &a),
                "mail_folders" => match do_folders(host, &a) {
                    Ok(f) => json!({"ok": true, "account": a.id, "folders": f}),
                    Err(v) => v,
                },
                "mail_search" => do_search(host, &a, &Query::of(req)),
                "mail_read" => match uid_of(req) {
                    Some(uid) => do_read(host, &a, &folder_of(req), &uid, None),
                    None => fail("нужен uid"),
                },
                "mail_draft" => do_draft(host, &a, &Draft::of(req), &Extra::default(), None),
                "mail_folder_create" | "mail_move" | "mail_delete" | "mail_rules" | "mail_rule_save"
                | "mail_rule_delete" | "mail_rules_run" => crate::mail_org::app_op(action, req, host, &a),
                "mail_send" => {
                    let d = Draft::of(req);
                    match compose(&a, &d, true) {
                        Ok(m) => do_send(host, &a, &d, &Extra::default(), m),
                        Err(e) => fail_any(e),
                    }
                }
                _ => fail(format!("op: {action}")),
            }
        }
    }
}

pub fn mcp_op(action: &str, req: &Value, agent: &str, host: &dyn Host) -> Value {
    let key = req.get("account").and_then(Value::as_str).unwrap_or("");
    let a = match account_for_agent(host, key) {
        Ok(a) => a,
        Err(v) => return v,
    };
    // Папки, названные ролью (sent, drafts, trash…), — в настоящие имена:
    // дальше, в шлюзе и в журнале, везде идёт имя с сервера.
    let mut named = req.clone();
    let everywhere = action == "mcp_mail_search"
        && is_all_folders(req.get("folder").and_then(Value::as_str).unwrap_or(""));
    if everywhere {
        named["folder"] = json!(ALL_FOLDERS);
    } else if matches!(action, "mcp_mail_search" | "mcp_mail_read" | "mcp_mail_move" | "mcp_mail_delete") {
        let word = req.get("folder").and_then(Value::as_str).unwrap_or("");
        match folder_for_agent(host, &a, agent, word) {
            Ok(n) => named["folder"] = json!(n),
            Err(v) => return v,
        }
    }
    // Куда перекладывать: роль — если такая папка есть; нет — слово идёт
    // как имя (с create=true папка с этим именем будет заведена).
    if action == "mcp_mail_move" {
        if let Some(to) = req.get("to").and_then(Value::as_str).filter(|t| role_of(t).is_some()) {
            if let Ok(n) = folder_for_agent(host, &a, agent, to) {
                named["to"] = json!(n);
            }
        }
    }
    let req = &named;
    let gate = |folder: &str| host.gate(agent, &gate_item(&a, folder));
    match action {
        "mcp_mail_folders" => {
            if let Err(e) = gate(GATE_ALL) {
                return fail(f2!(
                    "{e} — список папок даётся при доступе ко всему ящику; знаешь папку — ищи в ней сразу",
                    "{e} — the folder list needs access to the whole mailbox; if you know the folder, search it directly"
                ));
            }
            match do_folders(host, &a) {
                Ok(f) => json!({"ok": true, "account": a.id, "folders": f}),
                Err(v) => v,
            }
        }
        "mcp_mail_search" => {
            let q = Query::of(req);
            // Поиск по всем папкам — тому, кому открыт весь ящик.
            if let Err(e) = gate(if everywhere { GATE_ALL } else { &q.folder }) {
                return fail(if everywhere {
                    f2!("{e} — поиск по всем папкам даётся при доступе ко всему ящику; назови папку",
                        "{e} — searching all folders needs access to the whole mailbox; name a folder")
                } else {
                    e
                });
            }
            do_search(host, &a, &q)
        }
        "mcp_mail_read" => {
            let folder = folder_of(req);
            let Some(uid) = uid_of(req) else { return fail("нужен uid") };
            if let Err(e) = gate(&folder) {
                host.audit("mail_read", &a.id, false, &format!("{folder} #{}", uid.brief()));
                return fail(e);
            }
            // with_files — агент сохраняет вложения к себе (save_dir).
            let want = req.get("with_files").and_then(Value::as_bool).unwrap_or(false)
                .then(|| req.get("attachment").and_then(Value::as_str).unwrap_or(""));
            do_read(host, &a, &folder, &uid, want)
        }
        "mcp_mail_draft" => {
            let (mut d, mut x) = match letter_of(req) {
                Ok(v) => v,
                Err(e) => return fail(e),
            };
            // Ответ и замена ходят в ящик — сначала право на черновики.
            let wants = |k: &str| req.get(k).is_some_and(|v| !v.is_null());
            if wants("reply_to_uid") || wants("replace_uid") {
                if let Err(e) = gate(GATE_DRAFTS) {
                    host.audit("mail_draft", &a.id, false, &rich_detail(&d, &x));
                    return fail(e);
                }
            }
            let no = |d: &Draft, x: &Extra, v: Value| refused(host, "mail_draft", &a, d, x, v);
            let replace = match replace_of(host, &a, req) {
                Ok(r) => r,
                Err(v) => return no(&d, &x, v),
            };
            if let Err(v) = reply_into(host, &a, agent, req, &mut d, &mut x) {
                return no(&d, &x, v);
            }
            if d.subject.trim().is_empty() {
                return no(&d, &x, no_subject());
            }
            if let Err(e) = compose_letter(&a, &d, false, x.html.as_ref(), &x.files(), x.reply.as_ref()) {
                return no(&d, &x, fail_any(e));
            }
            if let Err(e) = gate(GATE_DRAFTS) {
                host.audit("mail_draft", &a.id, false, &rich_detail(&d, &x));
                return fail(e);
            }
            do_draft(host, &a, &d, &x, replace.as_ref())
        }
        "mcp_mail_send" => {
            let (mut d, mut x) = match letter_of(req) {
                Ok(v) => v,
                Err(e) => return fail(e),
            };
            if req.get("reply_to_uid").is_some_and(|v| !v.is_null()) {
                if let Err(e) = gate(GATE_SEND) {
                    host.audit("mail_send", &a.id, false, &rich_detail(&d, &x));
                    return fail(e);
                }
                if let Err(v) = reply_into(host, &a, agent, req, &mut d, &mut x) {
                    return refused(host, "mail_send", &a, &d, &x, v);
                }
            }
            if d.subject.trim().is_empty() {
                return refused(host, "mail_send", &a, &d, &x, no_subject());
            }
            let msg = match compose_letter(&a, &d, true, x.html.as_ref(), &x.files(), x.reply.as_ref()) {
                Ok(m) => m,
                Err(e) => return refused(host, "mail_send", &a, &d, &x, fail_any(e)),
            };
            if let Err(e) = gate(GATE_SEND) {
                host.audit("mail_send", &a.id, false, &rich_detail(&d, &x));
                return fail(e);
            }
            if !host.confirm(agent, &send_preview_rich(&a, &d, &x)) {
                host.audit("mail_send", &a.id, false,
                    &short(&format!("{} {}", rich_detail(&d, &x), t2("— владелец не подтвердил", "— the owner did not confirm")), 480));
                return fail(t2("владелец не подтвердил отправку", "the owner did not confirm sending"));
            }
            do_send(host, &a, &d, &x, msg)
        }
        "mcp_mail_move" | "mcp_mail_delete" | "mcp_mail_rules" => crate::mail_org::mcp_op(action, req, agent, host, &a),
        _ => fail(format!("op: {action}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Файл приходит байт в байт, в какой бы кодировке он ни был.
    #[test]
    fn tekstovoe_vlozhenie_bayt_v_bayt() {
        use base64::Engine;
        let csv: &[u8] = b"\xc8\xcd\xcd;\xd1\xf3\xec\xec\xe0\r\n123;45\r\n"; // «ИНН;Сумма», windows-1251
        let b64 = base64::engine::general_purpose::STANDARD.encode(csv);
        let qp: String = csv.iter().map(|b| format!("={b:02X}")).collect();
        for (enc, body, ct) in [("base64", b64.as_str(), "text/csv"), ("base64", b64.as_str(), "text/csv; charset=windows-1251"),
                                ("quoted-printable", qp.as_str(), "text/plain")] {
            let raw = format!("From: a@example.com\r\nTo: b@example.com\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: {ct}\r\nContent-Transfer-Encoding: {enc}\r\nContent-Disposition: attachment; filename=\"v.csv\"\r\n\r\n{body}\r\n--B--\r\n");
            let f = files_in(raw.as_bytes());
            assert_eq!((f.len(), f[0].bytes.as_slice()), (1, csv), "{enc} {ct}");
        }
    }

    #[test]
    fn mnogo_adresatov_ne_vytesnyayut_pismo() {
        let to: Vec<String> = (0..40).map(|i| format!("sotrudnik{i}@example.com")).collect();
        let w = people_words(&to.join(", "), 170);
        assert!(w.chars().count() < 200 && w.contains("и ещё") && w.starts_with("sotrudnik0@example.com, "), "{w}");
        assert_eq!(people_words("a@example.com; b@example.com", 170), "a@example.com, b@example.com");
    }
    use std::cell::RefCell;

    fn gmail() -> Account {
        Account {
            id: "gmail".into(),
            title: "Gmail".into(),
            email: "owner@gmail.com".into(),
            imap_host: "imap.gmail.com".into(),
            imap_port: 993,
            smtp_host: "smtp.gmail.com".into(),
            smtp_port: 465,
            secret_record: "Gmail · пароль приложения".into(),
            ..Default::default()
        }
    }

    #[test]
    fn nastroyka_razbiraetsya_i_bez_paroley() {
        let raw = r#"[{"id":"work","title":"Работа","email":"me@corp.example",
            "imap_host":"mail0.corp.example","smtp_host":"mail0.corp.example",
            "login":"CORP\\me","secret_record":"Exchange","secret_access":"a1"}]"#;
        let v = parse_accounts(raw).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].imap_port, 993, "порт IMAP по умолчанию");
        assert_eq!(v[0].smtp_port, 587, "порт SMTP по умолчанию");
        assert_eq!(v[0].login, "CORP\\me");
        assert_eq!(v[0].secret_access.as_deref(), Some("a1"));
        assert_eq!(imap_wire(&v[0]), Wire::Ssl);
        assert_eq!(smtp_wire(&v[0]), Wire::StartTls);
        assert!(parse_accounts("").unwrap().is_empty());
        assert!(parse_accounts("{").is_err());
        // Пароля в настройке нет: поле с паролем — не наше поле.
        let s = serde_json::to_string(&v).unwrap();
        assert!(!s.contains("password"), "{s}");
        // Явное шифрование побеждает порт.
        let mut a = v[0].clone();
        a.imap_tls = Some("starttls".into());
        a.imap_port = 993;
        assert_eq!(imap_wire(&a), Wire::StartTls);
        a.smtp_tls = Some("ssl".into());
        assert_eq!(smtp_wire(&a), Wire::Ssl);
    }

    #[test]
    fn proverka_yashchika() {
        let mut a = gmail();
        a.id = String::new();
        a.imap_host = " IMAP.Gmail.com ".into();
        let ok = validate(a.clone(), &[]).unwrap();
        assert_eq!(ok.id, "gmail", "имя из адреса");
        assert_eq!(ok.imap_host, "imap.gmail.com");
        // Имя занято — берём следующее свободное.
        let next = validate(a.clone(), std::slice::from_ref(&ok)).unwrap();
        assert_eq!(next.id, "gmail-2");
        let mut bad = gmail();
        bad.imap_host = "imaps://imap.gmail.com/".into();
        assert!(validate(bad, &[]).is_err(), "схема в имени сервера");
        let mut bad = gmail();
        bad.email = "owner".into();
        assert!(validate(bad, &[]).is_err());
        let mut bad = gmail();
        bad.secret_record = " ".into();
        assert!(validate(bad, &[]).is_err(), "без записи с паролем ящик не сохраняется");
        let mut bad = gmail();
        bad.smtp_tls = Some("plain".into());
        assert!(validate(bad, &[]).is_err(), "открытого SMTP не бывает");
        let mut list = vec![gmail()];
        let mut g2 = gmail();
        g2.title = "Почта".into();
        upsert(&mut list, g2);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].title, "Почта");
        assert_eq!(find(&list, "OWNER@gmail.com").map(|a| a.id.as_str()), Some("gmail"));
        assert_eq!(find(&list, "почта").map(|a| a.id.as_str()), Some("gmail"));
        assert!(find(&list, "work").is_none());
    }

    #[test]
    fn login_po_starshinstvu() {
        let mut a = gmail();
        assert_eq!(login_for(&a, ""), "owner@gmail.com");
        assert_eq!(login_for(&a, "rec-user"), "rec-user");
        a.login = "explicit".into();
        assert_eq!(login_for(&a, "rec-user"), "explicit");
        assert!(!save_sent(&a), "Gmail кладёт копию сам");
        a.imap_host = "mail0.corp.example".into();
        assert!(save_sent(&a));
    }

    #[test]
    fn mutf7_tuda_i_obratno() {
        assert_eq!(mutf7_decode("&BCcENQRABD0EPgQyBDgEOgQ4-"), "Черновики");
        assert_eq!(mutf7_encode("Черновики"), "&BCcENQRABD0EPgQyBDgEOgQ4-");
        assert_eq!(mutf7_encode("R&D"), "R&-D");
        assert_eq!(mutf7_decode("R&-D"), "R&D");
        assert_eq!(mutf7_encode("INBOX"), "INBOX");
        for s in ["Отправленные", "[Gmail]/Вся почта", "a&b/Входящие x", "😀"] {
            assert_eq!(mutf7_decode(&mutf7_encode(s)), s);
        }
        // Битое — как есть, а не пропажа папки.
        assert_eq!(mutf7_decode("&@@@-"), "&@@@-");
    }

    #[test]
    fn papki_po_naznacheniyu() {
        let list = vec![
            Folder { name: "INBOX".into(), special: "".into(), noselect: false },
            Folder { name: "[Gmail]".into(), special: "".into(), noselect: true },
            Folder { name: "[Gmail]/Черновики".into(), special: "drafts".into(), noselect: false },
            Folder { name: "Sent Items".into(), special: "".into(), noselect: false },
        ];
        assert_eq!(special_folder(&list, "drafts").as_deref(), Some("[Gmail]/Черновики"));
        assert_eq!(special_folder(&list, "sent").as_deref(), Some("Sent Items"), "Exchange без пометок");
        assert!(special_folder(&list, "trash").is_none());
        let mut ex = list.clone();
        ex.push(Folder { name: "Deleted Items".into(), special: "".into(), noselect: false });
        assert_eq!(special_folder(&ex, "trash").as_deref(), Some("Deleted Items"), "корзина Exchange без пометок");
        assert_eq!(special_of(&["Drafts".into()]), "drafts");
        assert_eq!(special_of(&["Extension(\"\\\\Sent\")".into()]), "sent");
        assert_eq!(special_of(&["HasNoChildren".into()]), "");
    }

    #[test]
    fn usloviya_poiska() {
        assert_eq!(criteria("", "", "").unwrap(), ("ALL".into(), false));
        assert_eq!(
            criteria("invoice", "bank@x.example", "2026-12-01").unwrap().0,
            "SINCE 1-Dec-2026 FROM \"bank@x.example\" TEXT \"invoice\""
        );
        let (c, utf8) = criteria("счёт \"срочно\"", "", "").unwrap();
        assert!(utf8);
        assert_eq!(c, "CHARSET UTF-8 TEXT \"счёт \\\"срочно\\\"\"");
        assert!(criteria("a\r\nx1 DELETE INBOX", "", "").is_err(), "перевод строки — новая команда");
        assert!(criteria("", "", "2026-13-01").is_err());
        assert!(criteria("", "", "вчера").is_err());
        assert_eq!(imap_date("05-dec-2026").unwrap(), "5-Dec-2026");
    }

    const HEADER: &[u8] = b"Received: from x by y; Mon, 7 Dec 2026 10:00:00 +0000\r\n\
From: =?windows-1251?B?yOLg7SDP5fLw7uI=?= <ivan@corp.example>\r\n\
To: owner@gmail.com, =?utf-8?Q?=D0=91=D1=83=D1=85=D0=B3=D0=B0=D0=BB=D1=82=D0=B5=D1=80=D0=B8=D1=8F?= <acc@corp.example>\r\n\
Subject: =?koi8-r?B?79Teo9Qg2sEgzs/RwtLY?=\r\n\
\x20=?utf-8?Q?_=E2=84=96_7?=\r\n\
Date: Mon, 7 Dec 2026 15:04:05 +0500\r\n\r\n";

    #[test]
    fn zagolovok_s_kodirovkami() {
        let h = summarize(42, HEADER, true, None);
        assert_eq!(h.uid, Uid::Num(42));
        assert_eq!(h.from, "Иван Петров <ivan@corp.example>");
        assert_eq!(h.to, "owner@gmail.com, Бухгалтерия <acc@corp.example>");
        assert_eq!(h.subject, "Отчёт за ноябрь № 7");
        assert!(h.date.starts_with("2026-12-07T15:04:05"), "{}", h.date);
        assert!(h.seen);
        // Пустой заголовок — не паника, а дата с сервера.
        let e = summarize(1, b"", false, Some("2026-01-01T00:00:00+00:00".into()));
        assert_eq!(e.date, "2026-01-01T00:00:00+00:00");
        // Поиск сами: русская тема, регистр не важен.
        let hit = local_filter(vec![h.clone(), e], "НОЯБРЬ", "ivan");
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].uid, Uid::Num(42));
    }

    #[test]
    fn html_v_tekst_i_vlozheniya_bez_soderzhimogo() {
        let raw = b"From: a@b.example\r\nTo: c@d.example\r\nSubject: Hi\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n\
--XX\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
<html><head><style>p{color:red}</style></head><body><p>=D0=9F=D1=80=D0=B8=D0=B2=D0=B5=D1=82,</p>\
<p>see <b>report</b></p><script>alert(1)</script></body></html>\r\n\
--XX\r\nContent-Type: application/pdf; name=\"r.pdf\"\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\nSGVsbG8=\r\n--XX--\r\n";
        let l = render(7, raw, false);
        assert_eq!(l.subject, "Hi");
        assert!(l.text.contains("Привет,"), "{}", l.text);
        assert!(l.text.contains("report"), "{}", l.text);
        assert!(!l.text.contains("<p>"), "разметка снята: {}", l.text);
        assert!(!l.text.contains("color:red"), "стили не текст: {}", l.text);
        assert_eq!(l.attachments.len(), 1);
        assert_eq!(l.attachments[0]["name"], "r.pdf");
        assert_eq!(l.attachments[0]["size"], 5);
        assert!(!serde_json::to_string(&l).unwrap().contains("SGVsbG8"), "вложение наружу не идёт");
    }

    #[test]
    fn tekst_obrezaetsya_po_granitse_bukvy() {
        let long = "я".repeat(TEXT_CAP);
        let (t, cut) = cap_text(&long, TEXT_CAP);
        assert!(cut);
        assert!(t.len() <= TEXT_CAP);
        let (t, cut) = cap_text("a\r\n\r\n\r\n\r\nb", TEXT_CAP);
        assert!(!cut);
        assert_eq!(t, "a\n\nb");
    }

    #[test]
    fn pismo_sobiraetsya_i_proveryaetsya() {
        let a = gmail();
        let d = Draft { to: "Иван <ivan@corp.example>; acc@corp.example".into(), cc: "".into(),
                        subject: "Отчёт\r\nBcc: evil@x.com.example".into(), text: "Добрый день".into() };
        let m = compose(&a, &d, true).unwrap();
        let raw = String::from_utf8(m.formatted()).unwrap();
        assert!(raw.contains("From: owner@gmail.com"), "{raw}");
        assert!(!raw.contains("Bcc: evil"), "перевод строки в теме — не новый заголовок: {raw}");
        assert!(raw.contains("@gmail.com>"), "Message-ID с домена ящика: {raw}");
        assert!(!raw.to_lowercase().contains("localhost"), "{raw}");
        let none = Draft { to: " ".into(), cc: "".into(), subject: "".into(), text: "".into() };
        assert!(compose(&a, &none, true).is_err(), "отправка без получателя");
        assert!(compose(&a, &none, false).is_ok(), "черновик без получателя можно");
        let bad = Draft { to: "not an address".into(), cc: "".into(), subject: "".into(), text: "".into() };
        assert!(compose(&a, &bad, true).is_err());
        let p = send_preview(&a, &d);
        assert!(p.contains("ivan@corp.example") && p.contains("Добрый день"), "{p}");
    }

    /// Поддельная служба: шлюз и подтверждение по настройке, пароль
    /// никогда не выдаётся — значит до сети тесты не доходят, а счётчик
    /// показывает, спрашивали ли пароль вообще.
    struct Mock {
        allow: Vec<&'static str>,
        confirm: bool,
        creds_asked: RefCell<usize>,
        confirms: RefCell<Vec<String>>,
        gates: RefCell<Vec<String>>,
        log: RefCell<Vec<(String, bool, String)>>,
        saved: RefCell<Option<Vec<Account>>>,
        /// Список папок, который служба «помнит» с прошлого обращения.
        folders: RefCell<Option<Vec<Folder>>>,
        /// Черновики, которые xFloat положил сам (ящик, uid, метка версии).
        drafts: RefCell<Vec<(String, String, String)>>,
    }

    impl Mock {
        fn new(allow: Vec<&'static str>, confirm: bool) -> Mock {
            Mock { allow, confirm, creds_asked: RefCell::new(0), confirms: RefCell::new(vec![]),
                   gates: RefCell::new(vec![]), log: RefCell::new(vec![]), saved: RefCell::new(None),
                   folders: RefCell::new(None), drafts: RefCell::new(vec![]) }
        }
    }

    /// Папки русского Exchange: имена свои, роли — по пометкам сервера.
    fn ru_folders() -> Vec<Folder> {
        let f = |name: &str, special: &str| Folder { name: name.into(), special: special.into(), noselect: false };
        vec![f("INBOX", ""), f("Отправленные", "sent"), f("Черновики", "drafts"), f("Удаленные", "trash"),
             f("Нежелательная почта", ""), f("Архив", ""), f("Счета", "")]
    }

    impl Host for Mock {
        fn accounts(&self) -> Vec<Account> {
            self.saved.borrow().clone().unwrap_or_else(|| vec![gmail()])
        }
        fn save_accounts(&self, list: &[Account]) -> Result<(), String> {
            *self.saved.borrow_mut() = Some(list.to_vec());
            Ok(())
        }
        fn record_ok(&self, name: &str, _access: Option<&str>) -> Result<(), Value> {
            if name == "есть" { Ok(()) } else { Err(json!({"ok": false, "error": "запись не найдена"})) }
        }
        fn creds(&self, _a: &Account) -> Result<Creds, Value> {
            *self.creds_asked.borrow_mut() += 1;
            Err(json!({"ok": false, "error": "нет пароля в тесте"}))
        }
        fn gate(&self, _agent: &str, item: &str) -> Result<(), String> {
            self.gates.borrow_mut().push(item.to_string());
            if self.allow.contains(&item) { Ok(()) } else { Err("нет доступа".into()) }
        }
        fn confirm(&self, _agent: &str, text: &str) -> bool {
            self.confirms.borrow_mut().push(text.to_string());
            self.confirm
        }
        fn audit(&self, ev: &str, _target: &str, ok: bool, detail: &str) {
            self.log.borrow_mut().push((ev.to_string(), ok, detail.to_string()));
        }
        fn folders_known(&self, _id: &str) -> Option<Vec<Folder>> {
            self.folders.borrow().clone()
        }
        fn folders_remember(&self, _id: &str, list: &[Folder]) {
            *self.folders.borrow_mut() = Some(list.to_vec());
        }
        // Проба «весь ящик» — тихая: в список обращений к шлюзу не идёт.
        fn whole_mailbox(&self, _agent: &str, a: &Account) -> bool {
            self.allow.contains(&gate_item(a, GATE_ALL).as_str())
        }
        fn draft_remember(&self, account: &str, uid: &Uid, mark: &str) {
            self.drafts.borrow_mut().push((account.to_string(), uid_key(uid), mark.to_string()));
        }
        fn draft_forget(&self, account: &str, uid: &Uid) {
            let key = uid_key(uid);
            self.drafts.borrow_mut().retain(|(a, u, _)| !(a == account && u == &key));
        }
        fn draft_known(&self, account: &str, uid: &Uid) -> Option<String> {
            let key = uid_key(uid);
            self.drafts.borrow().iter().find(|(a, u, _)| a == account && u == &key).map(|(_, _, m)| m.clone())
        }
    }

    #[test]
    fn otvet_v_tsepochke() {
        let r = reply_from("<m3@example.com>", &["m1@example.com".into(), "<m2@example.com>".into()],
            "Счёт за декабрь", "Иван Петров <ivan@example.com>").unwrap();
        assert_eq!(r.in_reply_to, "<m3@example.com>");
        assert_eq!(r.references, "<m1@example.com> <m2@example.com> <m3@example.com>");
        assert_eq!(r.from, "ivan@example.com", "имя из чужого письма в адресаты не несём");
        // Без Message-ID цепочку не построить — говорим прямо.
        assert!(reply_from("", &[], "x", "a@example.com").is_err());
        // Подложенные заголовки: перевод строки и пробел в идентификаторе.
        assert!(reply_from("<a@example.com>\r\nBcc: evil@example.com", &[], "x", "").is_err());
        let r2 = reply_from("<ok@example.com>", &["<x@example.com>\r\nBcc: evil@example.com".into(), "bad id@example.com".into(),
            "<ok@example.com>".into()], "x", "a@example.com\r\nBcc: evil@example.com, Пётр <p@example.com>").unwrap();
        assert_eq!(r2.references, "<ok@example.com>", "плохие звенья выброшены, само письмо — один раз");
        assert_eq!(r2.from, "p@example.com");
        // Длинная цепочка: остаются последние письма.
        let long: Vec<String> = (0..40).map(|i| format!("<n{i}@example.com>")).collect();
        let r3 = reply_from("<last@example.com>", &long, "x", "").unwrap();
        assert_eq!(r3.references.split(' ').count(), 21);
        assert!(r3.references.starts_with("<n20@example.com>") && r3.references.ends_with("<last@example.com>"));

        assert_eq!(re_subject("Счёт"), "Re: Счёт");
        assert_eq!(re_subject("RE: Счёт"), "RE: Счёт");
        assert_eq!(re_subject("Ответ: Счёт"), "Ответ: Счёт");
        assert_eq!(re_subject("Счёт\r\nBcc: x@example.com"), "Re: СчётBcc: x@example.com", "без перевода строки");
        assert_eq!(emails_in("a@example.com; Б <b@example.com>, просто текст"), "a@example.com, b@example.com");

        // Письмо несёт оба заголовка — и простое, и с вложением.
        let d = Draft { to: "ivan@example.com".into(), cc: String::new(), subject: "Re: Счёт".into(), text: "Принято".into() };
        let raw = String::from_utf8(compose_letter(&gmail(), &d, true, None, &[], Some(&r)).unwrap().formatted()).unwrap();
        assert!(raw.contains("In-Reply-To: <m3@example.com>\r\n"), "{raw}");
        let refs: String = raw.split("\r\n").skip_while(|l| !l.starts_with("References:"))
            .take_while(|l| l.starts_with("References:") || l.starts_with(' ')).collect::<Vec<_>>().join("");
        assert!(refs.contains("<m1@example.com>") && refs.contains("<m3@example.com>"), "{raw}");
        let raw = String::from_utf8(compose_letter(&gmail(), &d, true, None, &[("a.txt", b"hi")], Some(&r)).unwrap().formatted()).unwrap();
        assert!(raw.contains("In-Reply-To: <m3@example.com>"));
        // Обычное письмо этих заголовков не несёт.
        let raw = String::from_utf8(compose_all(&gmail(), &d, true, None, &[]).unwrap().formatted()).unwrap();
        assert!(!raw.contains("In-Reply-To") && !raw.contains("References"));
        let x = Extra { reply: Some(r.clone()), ..Default::default() };
        assert!(send_preview_rich(&gmail(), &d, &x).contains("\nОтвет в переписке «Счёт за декабрь»\n"));
        assert!(!send_preview_rich(&gmail(), &d, &Extra::default()).contains("Ответ в переписке"));
        assert!(rich_detail(&d, &x).ends_with("; ответ в цепочке"));
    }

    #[test]
    fn zamena_tolko_svoego_chernovika() {
        let m = Mock::new(vec!["gmail/#drafts"], false);
        // uid не из наших — отказ, в ящик не ходили.
        let r = mcp_op("mcp_mail_draft", &json!({"account": "gmail", "subject": "x", "text": "y", "replace_uid": 77}), "C", &m);
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("сам положил"), "{r}");
        assert_eq!(*m.creds_asked.borrow(), 0);
        // Свой — пропускаем дальше (тест упрётся в пароль: сети тут нет).
        m.draft_remember("gmail", &Uid::Num(77), "CK1");
        assert_eq!(m.draft_known("gmail", &Uid::Num(77)).as_deref(), Some("CK1"));
        assert!(m.draft_known("gmail", &Uid::Num(78)).is_none());
        assert!(m.draft_known("other", &Uid::Num(77)).is_none(), "черновик другого ящика — не наш");
        let r = mcp_op("mcp_mail_draft", &json!({"account": "gmail", "subject": "x", "text": "y", "replace_uid": "77"}), "C", &m);
        assert_eq!(r["error"], "нет пароля в тесте");
        assert_eq!(*m.creds_asked.borrow(), 1);
        assert!(m.log.borrow().last().unwrap().2.contains("вместо черновика #77"), "{:?}", m.log.borrow());
        assert_eq!(replace_of(&m, &gmail(), &json!({"replace_uid": 77})).unwrap(), Some((Uid::Num(77), "CK1".to_string())));
        m.draft_forget("gmail", &Uid::Num(77));
        assert!(m.draft_known("gmail", &Uid::Num(77)).is_none());
        assert_eq!(replace_of(&m, &gmail(), &json!({})).unwrap(), None);
        assert!(replace_of(&m, &gmail(), &json!({"replace_uid": ""})).is_err());

        // Письмо без темы (и не ответ) — отказ до ящика.
        let r = mcp_op("mcp_mail_draft", &json!({"account": "gmail", "text": "y"}), "C", &m);
        assert!(r["error"].as_str().unwrap().contains("нужна тема"), "{r}");
        let r = mcp_op("mcp_mail_send", &json!({"account": "gmail", "to": "a@example.com", "text": "y"}), "C", &m);
        assert!(r["error"].as_str().unwrap().contains("нужна тема"), "{r}");

        // Без права на черновики ни ответ, ни замена в ящик не ходят.
        let m = Mock::new(vec!["gmail/INBOX"], false);
        for extra in [json!({"reply_to_uid": 5}), json!({"replace_uid": 5})] {
            let mut req = json!({"account": "gmail", "subject": "x", "text": "y"});
            req.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            assert_eq!(mcp_op("mcp_mail_draft", &req, "C", &m)["ok"], false);
        }
        assert_eq!(*m.creds_asked.borrow(), 0);
        // Ответ: исходное письмо читается через шлюз своей папки.
        let m = Mock::new(vec!["gmail/#drafts"], false);
        let r = mcp_op("mcp_mail_draft", &json!({"account": "gmail", "text": "y", "reply_to_uid": 5}), "C", &m);
        assert_eq!(r["ok"], false);
        assert_eq!(m.gates.borrow().last().unwrap(), "gmail/INBOX", "{:?}", m.gates.borrow());
        assert_eq!(*m.creds_asked.borrow(), 0, "без доступа к папке исходное письмо не читаем");
        let m = Mock::new(vec!["gmail/#send", "gmail/INBOX"], true);
        let r = mcp_op("mcp_mail_send", &json!({"account": "gmail", "text": "y", "reply_to_uid": 5}), "C", &m);
        assert_eq!(r["error"], "нет пароля в тесте", "дошли до чтения исходного письма");
        assert!(m.confirms.borrow().is_empty(), "владельца не спрашиваем о письме, которое не собралось");
    }

    /// Вложения из письма: имена и байты как отправлены; одно по имени;
    /// общий предел — 25 МБ за раз. Без доступа к папке — отказ.
    #[test]
    fn vlozheniya_iz_pisma() {
        let d = Draft { to: "ivan@example.com".into(), cc: String::new(), subject: "Файлы".into(), text: "см. вложения".into() };
        let raw = compose_all(&gmail(), &d, true, None, &[("отчёт.pdf", b"%PDF-1.7 fake"), ("data.csv", b"a;b\n1;2\n")])
            .unwrap().formatted();
        let all = files_in(&raw);
        assert_eq!(all.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["отчёт.pdf", "data.csv"]);
        assert_eq!(all[0].bytes, b"%PDF-1.7 fake");
        assert_eq!(all[1].bytes, b"a;b\n1;2\n");
        assert_eq!(render(1, &raw, false).attachments.len(), 2, "список письма — те же вложения");
        let one = pick_files(all.clone(), "DATA.csv").unwrap();
        assert_eq!(one.got.len(), 1);
        assert_eq!(one.got[0].name, "data.csv");
        assert!(format!("{:#}", pick_files(all.clone(), "нет.txt").err().unwrap()).contains("нет.txt"));
        assert_eq!(pick_files(all, "").unwrap().got.len(), 2);
        assert!(pick_files(Vec::new(), "").unwrap().got.is_empty(), "письмо без вложений — не ошибка");
        // Сверх 25 МБ за раз не отдаём: лишнее — в пропуски, с подсказкой.
        let big = |n: &str| FilePart { name: n.into(), bytes: vec![0u8; 13 * 1024 * 1024] };
        let f = pick_files(vec![big("a.bin"), big("b.bin"), FilePart { name: "c.txt".into(), bytes: b"x".to_vec() }], "").unwrap();
        assert_eq!(f.got.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["a.bin", "c.txt"]);
        assert_eq!(f.skipped.len(), 1);
        assert!(f.skipped[0].contains("b.bin"));

        assert_eq!(first_number("Uid(42)"), Some(42));
        assert_eq!(first_number("UidRange(7..=9)"), Some(7));
        assert_eq!(first_number("нет"), None);

        let m = Mock::new(vec!["gmail/Счета"], false);
        let r = mcp_op("mcp_mail_read", &json!({"account": "gmail", "uid": 3, "with_files": true}), "C", &m);
        assert_eq!(r["ok"], false);
        assert_eq!(*m.creds_asked.borrow(), 0);
    }

    #[test]
    fn papka_po_roli() {
        let l = ru_folders();
        assert_eq!(folder_by_word(&l, "sent").as_deref(), Some("Отправленные"));
        assert_eq!(folder_by_word(&l, "Drafts").as_deref(), Some("Черновики"));
        assert_eq!(folder_by_word(&l, "trash").as_deref(), Some("Удаленные"));
        assert_eq!(folder_by_word(&l, "корзина").as_deref(), Some("Удаленные"));
        assert_eq!(folder_by_word(&l, "spam").as_deref(), Some("Нежелательная почта"), "по привычному имени");
        assert_eq!(folder_by_word(&l, "archive").as_deref(), Some("Архив"));
        assert_eq!(folder_by_word(&l, "входящие").as_deref(), Some("INBOX"));
        assert_eq!(folder_by_word(&l, "Счета").as_deref(), Some("Счета"), "обычная папка — как есть");
        assert_eq!(folder_by_word(&l, "Нет такой"), None);
        // Точное имя главнее роли: папка «Sent» — это она сама, даже если
        // сервер пометил отправленными другую.
        let f = |name: &str, special: &str| Folder { name: name.into(), special: special.into(), noselect: false };
        let both = vec![f("INBOX", ""), f("Sent", ""), f("Sent Items", "sent")];
        assert_eq!(folder_by_word(&both, "Sent").as_deref(), Some("Sent"));
        assert_eq!(folder_by_word(&both, "sent").as_deref(), Some("Sent Items"), "роль — по пометке сервера");
        assert_eq!(roles_words(&l), "sent «Отправленные», drafts «Черновики», trash «Удаленные», junk «Нежелательная почта», archive «Архив»");
        assert_eq!(role_of("Inbox"), Some("inbox"));
        assert_eq!(role_of("Счета"), None);
    }

    /// Роль переводится в имя до шлюза: шлюз, журнал и ответ видят имя с
    /// сервера. Перевод — только тому, кому открыт весь ящик.
    #[test]
    fn rol_papki_v_zaprose_agenta() {
        let m = Mock::new(vec!["gmail/*", "gmail/Отправленные", "gmail/Удаленные"], false);
        *m.folders.borrow_mut() = Some(ru_folders());
        let _ = mcp_op("mcp_mail_search", &json!({"account": "gmail", "folder": "sent"}), "C", &m);
        assert_eq!(m.gates.borrow().last().unwrap(), "gmail/Отправленные");
        let _ = mcp_op("mcp_mail_read", &json!({"account": "gmail", "folder": "Trash", "uid": 5}), "C", &m);
        assert_eq!(m.gates.borrow().last().unwrap(), "gmail/Удаленные");
        // Входящие — без списка папок вовсе.
        let m = Mock::new(vec!["gmail/*", "gmail/INBOX"], false);
        let _ = mcp_op("mcp_mail_search", &json!({"account": "gmail", "folder": "Inbox"}), "C", &m);
        assert_eq!(m.gates.borrow().last().unwrap(), "gmail/INBOX");
        assert_eq!(*m.creds_asked.borrow(), 1, "один вход — сам поиск, не список папок");
        // Список неизвестен — спрашиваем ящик (в тесте пароля нет: отказ
        // оттуда, а не молчаливая подмена имени).
        let m = Mock::new(vec!["gmail/*"], false);
        let r = mcp_op("mcp_mail_search", &json!({"account": "gmail", "folder": "sent"}), "C", &m);
        assert_eq!(r["ok"], false);
        assert_eq!(*m.creds_asked.borrow(), 1);
        assert!(m.gates.borrow().is_empty(), "до шлюза по папке дело не дошло: {:?}", m.gates.borrow());
        // В ящике нет такой роли — понятный отказ.
        let m = Mock::new(vec!["gmail/*"], false);
        *m.folders.borrow_mut() = Some(vec![Folder { name: "INBOX".into(), special: String::new(), noselect: false }]);
        let r = mcp_op("mcp_mail_search", &json!({"account": "gmail", "folder": "archive"}), "C", &m);
        assert_eq!(r["ok"], false);
        // Доступ к отдельным папкам: слово идёт как есть, в ящик за списком
        // не ходим — шлюз сверит имя буквально.
        let m = Mock::new(vec!["gmail/Sent"], false);
        *m.folders.borrow_mut() = Some(ru_folders());
        let _ = mcp_op("mcp_mail_search", &json!({"account": "gmail", "folder": "Sent"}), "C", &m);
        assert_eq!(m.gates.borrow().last().unwrap(), "gmail/Sent");
    }

    /// Поиск по всем папкам: без «Всей почты», спама и корзины; найденное
    /// сводится по времени, у каждого письма — его папка.
    #[test]
    fn poisk_po_vsem_papkam() {
        let f = |name: &str, special: &str| Folder { name: name.into(), special: special.into(), noselect: false };
        let mut list = vec![f("INBOX", ""), f("[Gmail]/Вся почта", "all"), f("[Gmail]/Помеченные", "flagged"), f("[Gmail]/Важное", "important"),
            f("[Gmail]/Спам", "junk"), f("[Gmail]/Корзина", "trash"), f("[Gmail]/Отправленные", "sent"),
            f("[Gmail]/Черновики", "drafts"), f("Счета", "")];
        list.push(Folder { name: "[Gmail]".into(), special: String::new(), noselect: true });
        let (names, extra) = folders_to_search(&list);
        assert_eq!(names, ["INBOX", "[Gmail]/Отправленные", "[Gmail]/Черновики", "Счета"]);
        assert_eq!(extra, 0);
        // Старый Exchange без пометок: спам и корзина — по привычным именам.
        let ex = vec![f("INBOX", ""), f("Sent Items", ""), f("Deleted Items", ""), f("Junk E-mail", ""), f("Проекты", "")];
        assert_eq!(folders_to_search(&ex).0, ["INBOX", "Sent Items", "Проекты"]);
        // Папок больше предела — лишние не смотрим и говорим об этом.
        let many: Vec<Folder> = (0..55).map(|i| f(&format!("Папка {i}"), "")).collect();
        let (names, extra) = folders_to_search(&many);
        assert_eq!((names.len(), extra), (ALL_FOLDERS_CAP, 15));
        // Сведение: новые первыми, не больше предела.
        let h = |folder: &str, received: i64| Header { folder: folder.into(), received, ..Default::default() };
        let got = merge_found(vec![h("INBOX", 10), h("Sent", 30), h("INBOX", 20), h("Счета", 5)], 3);
        assert_eq!(got.iter().map(|x| (x.folder.as_str(), x.received)).collect::<Vec<_>>(),
            [("Sent", 30), ("INBOX", 20), ("INBOX", 10)]);
        for w in ["*", "all", "ВСЕ", " везде "] {
            assert!(is_all_folders(w), "{w}");
        }
        assert!(!is_all_folders("INBOX") && !is_all_folders(""));
        // Папка письма уходит агенту только там, где она есть.
        assert!(serde_json::to_string(&h("Sent", 1)).unwrap().contains("\"folder\":\"Sent\""));
        assert!(!serde_json::to_string(&h("", 1)).unwrap().contains("folder"));
        // Шлюз: поиск по всем папкам — только при доступе ко всему ящику.
        let m = Mock::new(vec!["gmail/INBOX"], false);
        let r = mcp_op("mcp_mail_search", &json!({"account": "gmail", "folder": "*"}), "C", &m);
        assert_eq!(r["ok"], false);
        assert_eq!(m.gates.borrow().last().unwrap(), "gmail/*");
        assert_eq!(*m.creds_asked.borrow(), 0, "без доступа в ящик не ходим");
        let m = Mock::new(vec!["gmail/*"], false);
        let _ = mcp_op("mcp_mail_search", &json!({"account": "gmail", "folder": "все"}), "C", &m);
        assert_eq!(*m.creds_asked.borrow(), 1);
    }

    /// Ящик один — агент может его не называть; несколько — просим назвать.
    #[test]
    fn yashchik_po_umolchaniyu() {
        let m = Mock::new(vec!["gmail/INBOX"], false);
        let _ = mcp_op("mcp_mail_search", &json!({}), "C", &m);
        assert_eq!(m.gates.borrow().last().unwrap(), "gmail/INBOX", "единственный ящик и входящие");
        let mut work = gmail();
        work.id = "work".into();
        work.email = "me@example.com".into();
        *m.saved.borrow_mut() = Some(vec![gmail(), work]);
        let r = mcp_op("mcp_mail_search", &json!({}), "C", &m);
        assert_eq!(r["ok"], false);
        let e = r["error"].as_str().unwrap();
        assert!(e.contains("gmail (owner@gmail.com)") && e.contains("work (me@example.com)"), "{e}");
        // Названный — как раньше.
        let _ = mcp_op("mcp_mail_search", &json!({"account": "work"}), "C", &m);
        assert_eq!(m.gates.borrow().last().unwrap(), "work/INBOX");
    }

    fn send_req() -> Value {
        json!({"account": "gmail", "to": "ivan@corp.example", "subject": "Тема", "text": "секретное тело письма"})
    }

    #[test]
    fn shlyuz_otpravki_shlyuz_potom_vladelets_potom_parol() {
        let m = Mock::new(vec!["gmail/INBOX"], true);
        let r = mcp_op("mcp_mail_send", &send_req(), "Claude", &m);
        assert_eq!(r["ok"], false);
        assert_eq!(*m.gates.borrow(), vec!["gmail/#send".to_string()]);
        assert!(m.confirms.borrow().is_empty());
        assert_eq!(*m.creds_asked.borrow(), 0);
        assert_eq!(m.log.borrow()[0].0, "mail_send");
        assert!(!m.log.borrow()[0].1);

        let m = Mock::new(vec!["gmail/#send"], false);
        let r = mcp_op("mcp_mail_send", &send_req(), "Claude", &m);
        assert_eq!(r["ok"], false);
        assert_eq!(m.confirms.borrow().len(), 1);
        assert!(m.confirms.borrow()[0].contains("ivan@corp.example"));
        assert_eq!(*m.creds_asked.borrow(), 0);
        let log = m.log.borrow();
        assert_eq!(log.len(), 1);
        assert!(!log[0].2.contains("секретное"), "тело письма в журнал не идёт: {}", log[0].2);

        // Доступ и согласие — дальше пароль (в тесте его нет, до сети не дойдём).
        let m = Mock::new(vec!["gmail/#send"], true);
        let _ = mcp_op("mcp_mail_send", &send_req(), "Claude", &m);
        assert_eq!(*m.creds_asked.borrow(), 1);
        let log = m.log.borrow();
        assert!(log.iter().all(|(ev, ok, d)| ev == "mail_send" && !ok && d.contains("Тема")));

        let m = Mock::new(vec!["gmail/#send"], true);
        let mut bad = send_req();
        bad["to"] = json!("кому-то");
        assert_eq!(mcp_op("mcp_mail_send", &bad, "Claude", &m)["ok"], false);
        assert!(m.gates.borrow().is_empty() && m.confirms.borrow().is_empty());
    }

    #[test]
    fn shlyuz_chteniya_i_chernovika() {
        // Чтение — по папке; чужая папка закрыта, пароль не трогаем.
        let m = Mock::new(vec!["gmail/INBOX"], false);
        let r = mcp_op("mcp_mail_read", &json!({"account": "gmail", "folder": "Работа", "uid": 5}), "C", &m);
        assert_eq!(r["ok"], false);
        assert_eq!(*m.creds_asked.borrow(), 0);
        assert_eq!(m.gates.borrow().last().unwrap(), "gmail/Работа");
        let _ = mcp_op("mcp_mail_read", &json!({"account": "gmail", "uid": "5"}), "C", &m);
        assert_eq!(m.gates.borrow().last().unwrap(), "gmail/INBOX", "папка по умолчанию — входящие");
        assert_eq!(*m.creds_asked.borrow(), 1);
        // Поиск — тот же шлюз.
        let _ = mcp_op("mcp_mail_search", &json!({"account": "owner@gmail.com", "folder": "Spam"}), "C", &m);
        assert_eq!(m.gates.borrow().last().unwrap(), "gmail/Spam");
        assert_eq!(*m.creds_asked.borrow(), 1);
        // Папки — только при доступе ко всему ящику.
        let r = mcp_op("mcp_mail_folders", &json!({"account": "gmail"}), "C", &m);
        assert_eq!(r["ok"], false);
        assert_eq!(m.gates.borrow().last().unwrap(), "gmail/*");
        // Черновик подтверждения не просит.
        let m = Mock::new(vec!["gmail/#drafts"], false);
        let _ = mcp_op("mcp_mail_draft", &json!({"account": "gmail", "subject": "x"}), "C", &m);
        assert!(m.confirms.borrow().is_empty());
        assert_eq!(*m.creds_asked.borrow(), 1);
        // Неизвестный ящик — подсказка со списком, без шлюза.
        let m = Mock::new(vec![], false);
        let r = mcp_op("mcp_mail_search", &json!({"account": "work"}), "C", &m);
        assert!(r["error"].as_str().unwrap().contains("gmail"), "{r}");
        assert!(m.gates.borrow().is_empty());
    }

    /// Письмо передачи: файл — вложением с именем, текст — рядом; шлюз
    /// агента — «ящик/#send»; два адресата — отказ до пароля.
    #[test]
    fn pismo_peredachi_s_vlozheniem_i_shlyuzom() {
        let d = Draft { to: "ivan@example.com".into(), cc: String::new(),
            subject: "Файл xFloat".into(), text: "Пароль придёт отдельно.".into() };
        let raw = String::from_utf8(compose_with(&gmail(), &d, Some(("xfloat-peredacha.xfs", b"XFS1abc")))
            .unwrap().formatted()).unwrap();
        assert!(raw.contains("multipart/mixed"), "{raw}");
        assert!(raw.contains("filename=\"xfloat-peredacha.xfs\""), "{raw}");
        assert!(raw.contains("application/octet-stream"), "{raw}");
        let m = Mock::new(vec![], false);
        assert!(share_check(&m, "gmail", "ivan@example.com", Some("C")).is_err(), "агенту без шлюза нельзя");
        assert_eq!(m.gates.borrow().as_slice(), ["gmail/#send"]);
        let m = Mock::new(vec!["gmail/#send"], false);
        assert!(share_check(&m, "gmail", "ivan@example.com", Some("C")).is_ok());
        assert!(share_check(&m, "gmail", "a@x.com.example, b@x.com.example", None).is_err());
        assert!(share_check(&m, "gmail", "ivan@example.com", None).is_ok(), "окну шлюз не нужен");
        assert_eq!(*m.creds_asked.borrow(), 0, "проверка — без пароля");
    }

    /// Карточка передачи: mixed( related( alternative(текст, html),
    /// логотип inline с Content-ID ), вложение ); письмо с паролем —
    /// без внешнего mixed.
    #[test]
    fn pismo_peredachi_html_s_logotipom() {
        let l = crate::share_send::file_letter(2, "me@gmail.com", crate::share_send::PwWay::Other);
        let d = Draft { to: "ivan@example.com".into(), cc: String::new(), subject: l.subject.clone(), text: l.text.clone() };
        let raw = String::from_utf8(compose_rich(&gmail(), &d, Some(&l.html), Some(("xfloat-peredacha.xfs", b"XFS1abc")))
            .unwrap().formatted()).unwrap();
        let at = |needle: &str| raw.find(needle).unwrap_or_else(|| panic!("{needle}: {raw}"));
        let (mixed, related, alt) = (at("multipart/mixed"), at("multipart/related"), at("multipart/alternative"));
        assert!(mixed < related && related < alt, "вложенность частей");
        assert!(at("text/plain") < at("text/html"), "простой текст первым, HTML — предпочтительный");
        assert!(at("text/html") < at("image/png") && at("image/png") < at("application/octet-stream"));
        assert!(raw.contains(&format!("Content-ID: <{}>", crate::share_send::LOGO_CID)), "{raw}");
        assert!(raw.contains("Content-Disposition: inline"), "{raw}");
        assert!(raw.contains("filename=\"xfloat-peredacha.xfs\""));
        // Разобрать обратно: агент читает простой текст, вложение — одно.
        let back = render(1, raw.as_bytes(), false);
        assert!(back.text.contains("xfloat-peredacha.xfs") && back.text.contains("me@gmail.com"), "{}", back.text);
        assert!(back.attachments.iter().any(|a| a["name"] == "xfloat-peredacha.xfs"));
        let p = crate::share_send::phrase_letter("alpha beta gamma");
        let d = Draft { to: "ivan@example.com".into(), cc: String::new(), subject: p.subject.clone(), text: p.text.clone() };
        let raw = String::from_utf8(compose_rich(&gmail(), &d, Some(&p.html), None).unwrap().formatted()).unwrap();
        assert!(!raw.contains("multipart/mixed") && raw.contains("multipart/related") && raw.contains("multipart/alternative"), "{raw}");
    }

    fn b64(b: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    const TABLE_HTML: &str = "<p>Добрый день, <b>Иван</b>!</p>\
<table border=\"1\"><tr><th>Статья</th><th>Сумма</th></tr><tr><td>Аренда</td><td>120 000</td></tr></table>\
<p>Подробности <a href=\"https://example.com/report\">в отчёте</a>.</p>";

    fn rich_req() -> Value {
        json!({"account": "gmail", "to": "ivan@example.com", "subject": "Отчёт за ноябрь", "html": TABLE_HTML,
            "attachments": [
                {"name": "отчёт.pdf", "data_b64": b64(b"%PDF-1.7 fake")},
                {"name": "../../etc/данные.csv", "data_b64": b64(b"a;b\n1;2\n")},
            ]})
    }

    /// Письмо агента с таблицей и двумя файлами: mixed( alternative(текст,
    /// html), файл, файл ). Простой текст выведен из HTML, файлы доходят
    /// байт в байт, имя — без пути.
    #[test]
    fn pismo_agenta_s_oformleniem_i_vlozheniyami() {
        let (d, x) = letter_of(&rich_req()).unwrap();
        assert!(d.text.contains("Статья | Сумма\nАренда | 120 000"), "текст из HTML: {}", d.text);
        assert_eq!(x.files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["отчёт.pdf", "данные.csv"]);
        // Черновику адресат не обязателен.
        let none = Draft { to: String::new(), ..Draft::of(&rich_req()) };
        assert!(compose_all(&gmail(), &none, false, x.html.as_ref(), &x.files()).is_ok());
        assert!(compose_all(&gmail(), &none, true, x.html.as_ref(), &x.files()).is_err());
        let raw = compose_all(&gmail(), &d, true, x.html.as_ref(), &x.files()).unwrap().formatted();
        let s = String::from_utf8(raw.clone()).unwrap();
        let at = |needle: &str| s.find(needle).unwrap_or_else(|| panic!("{needle}: {s}"));
        assert!(at("multipart/mixed") < at("multipart/alternative"));
        assert!(at("text/plain") < at("text/html") && at("text/html") < at("application/pdf"));
        assert!(at("application/pdf") < at("text/csv"), "файлы — в порядке запроса");
        assert!(!s.contains("multipart/related"), "картинок внутри нет");
        let m = mail_parser::MessageParser::default().parse(&raw).unwrap();
        assert!(m.body_html(0).unwrap().contains("<table border=\"1\">"), "вёрстка как написана");
        assert!(m.body_text(0).unwrap().contains("Аренда | 120 000"));
        use mail_parser::MimeHeaders as _;
        let att: Vec<_> = m.attachments().collect();
        assert_eq!(att.len(), 2);
        assert_eq!(att[0].attachment_name(), Some("отчёт.pdf"));
        assert_eq!(att[0].contents(), b"%PDF-1.7 fake");
        assert_eq!(att[1].contents(), b"a;b\n1;2\n", "текстовый файл не правится по дороге");
        // Только файлы, без HTML: текст и вложения.
        let plain = json!({"to": "ivan@example.com", "subject": "x", "text": "см. файл",
            "attachment": {"name": "a.txt", "data_b64": b64(b"hello")}});
        let (d, x) = letter_of(&plain).unwrap();
        assert!(x.html.is_none() && x.files.len() == 1, "прежнее attachment — один файл");
        let s = String::from_utf8(compose_all(&gmail(), &d, true, None, &x.files()).unwrap().formatted()).unwrap();
        assert!(s.contains("multipart/mixed") && !s.contains("multipart/alternative") && s.contains("filename=\"a.txt\""), "{s}");
        // Обычное письмо — как раньше: одна текстовая часть.
        let (d, x) = letter_of(&send_req()).unwrap();
        assert!(x.html.is_none() && x.files.is_empty());
        let s = String::from_utf8(compose_all(&gmail(), &d, true, None, &[]).unwrap().formatted()).unwrap();
        assert!(!s.contains("multipart/") && s.contains("text/plain"), "{s}");
    }

    #[test]
    fn plohoy_html_i_vlozheniya_otkaz_do_shlyuza() {
        let m = Mock::new(vec!["gmail/#send", "gmail/#drafts"], true);
        let mut bad = rich_req();
        bad["html"] = json!("<p>x</p><script>alert(1)</script>");
        for op in ["mcp_mail_send", "mcp_mail_draft"] {
            let r = mcp_op(op, &bad, "Claude", &m);
            assert!(r["error"].as_str().unwrap().contains("<script>"), "{r}");
        }
        let mut pix = rich_req();
        pix["html"] = json!("<img src=\"https://example.com/p.gif\">");
        assert!(mcp_op("mcp_mail_send", &pix, "Claude", &m)["error"].as_str().unwrap().contains("attach_paths"));
        assert!(m.gates.borrow().is_empty() && m.confirms.borrow().is_empty() && m.log.borrow().is_empty());
        assert_eq!(*m.creds_asked.borrow(), 0);

        let f = |list: Value| files_of(&json!({"attachments": list}));
        assert!(f(json!([{"name": "a.txt", "data_b64": "не base64"}])).is_err());
        assert!(f(json!([{"name": "", "data_b64": "aGk="}])).is_err());
        assert!(f(json!([{"name": "a.txt", "data_b64": ""}])).is_err());
        assert!(f(json!("a.txt")).is_err());
        let many: Vec<Value> = (0..MAX_FILES + 1).map(|i| json!({"name": format!("{i}.txt"), "data_b64": "aGk="})).collect();
        assert!(f(json!(many)).unwrap_err().contains(&MAX_FILES.to_string()));
        assert_eq!(f(json!([])).unwrap().len(), 0);
        // Вместе больше 25 МБ — отказ, хотя каждый файл меньше.
        let half = b64(&vec![0u8; ATTACH_CAP / 2 + 1]);
        let e = f(json!([{"name": "a.bin", "data_b64": half}, {"name": "b.bin", "data_b64": half}])).unwrap_err();
        assert!(e.contains("25"), "{e}");
    }

    /// Окно подтверждения: вложения с размерами — выше текста и в первых
    /// 600 знаках; текст — из HTML, со ссылкой, а не из `text` рядом.
    #[test]
    fn podtverzhdenie_pokazyvaet_vlozheniya_i_tekst_iz_html() {
        let mut req = rich_req();
        req["text"] = json!("совсем другой текст");
        req["html"] = json!(format!("{TABLE_HTML}<p>{}</p>", "длинный хвост письма ".repeat(80)));
        let (d, x) = letter_of(&req).unwrap();
        assert_eq!(d.text, "совсем другой текст", "свой text остаётся простой версией");
        let p = send_preview_rich(&gmail(), &d, &x);
        if crate::daemon::ui_lang() != "en" {
            assert!(p.contains("Вложения (2, 21 Б): отчёт.pdf (13 Б), данные.csv (8 Б)"), "{p}");
            assert!(p.contains("С оформлением (HTML)"), "{p}");
        }
        assert!(p.find("отчёт.pdf").unwrap() < p.find("Добрый день, Иван!").unwrap(), "вложения выше текста: {p}");
        assert!(p.contains("Аренда | 120 000") && p.contains("в отчёте (https://example.com/report)"), "{p}");
        assert!(!p.contains("совсем другой текст"), "в окне — то, что увидит получатель: {p}");
        assert!(p.chars().count() <= 600 && p.ends_with('…'), "влезает в окно целиком: {}", p.chars().count());
        // Много файлов с длинными именами — строка вложений не съедает окно.
        let files: Vec<Value> = (0..12).map(|i| json!({"name": format!("очень-длинное-имя-файла-отчёта-за-квартал-{i}.xlsx"), "data_b64": "aGk="})).collect();
        let (d, x) = letter_of(&json!({"to": "ivan@example.com", "subject": "x", "text": "текст письма", "attachments": files})).unwrap();
        let p = send_preview_rich(&gmail(), &d, &x);
        assert!(p.contains("(12, ") && p.contains("текст письма"), "{p}");
        if crate::daemon::ui_lang() != "en" {
            assert!(p.contains(" и ещё "), "{p}");
        }
        assert!(p.chars().count() <= 600, "{}", p.chars().count());
        // Простое письмо — как раньше.
        let (d, x) = letter_of(&send_req()).unwrap();
        assert_eq!(send_preview_rich(&gmail(), &d, &x), send_preview(&gmail(), &d));
        assert!(send_preview(&gmail(), &d).ends_with("\n\nсекретное тело письма"));
    }

    #[test]
    fn shlyuz_i_zhurnal_pisma_s_vlozheniyami() {
        let m = Mock::new(vec!["gmail/#send"], false);
        let r = mcp_op("mcp_mail_send", &rich_req(), "Claude", &m);
        assert_eq!(r["ok"], false);
        assert_eq!(m.confirms.borrow().len(), 1);
        let asked = m.confirms.borrow()[0].clone();
        assert!(asked.contains("отчёт.pdf") && asked.contains("Аренда | 120 000"), "{asked}");
        assert_eq!(*m.creds_asked.borrow(), 0, "владелец отказал — пароля не спрашиваем");
        let log = m.log.borrow();
        assert_eq!(log.len(), 1);
        assert!(log[0].2.contains("отчёт.pdf") && log[0].2.contains("HTML") && log[0].2.contains("Отчёт за ноябрь"), "{}", log[0].2);
        assert!(!log[0].2.contains("Аренда") && !log[0].2.contains("PDF-1.7"), "текст и файлы в журнал не идут: {}", log[0].2);
        drop(log);
        // Черновик: без подтверждения, файлы — в журнале.
        let m = Mock::new(vec!["gmail/#drafts"], false);
        let _ = mcp_op("mcp_mail_draft", &rich_req(), "Claude", &m);
        assert!(m.confirms.borrow().is_empty());
        assert_eq!(*m.creds_asked.borrow(), 1);
        let log = m.log.borrow();
        assert!(log[0].0 == "mail_draft" && log[0].2.contains("данные.csv"), "{:?}", log[0]);
        // Нет доступа к черновикам — отказ, но имена файлов в журнале есть.
        drop(log);
        let m = Mock::new(vec![], false);
        assert_eq!(mcp_op("mcp_mail_draft", &rich_req(), "Claude", &m)["ok"], false);
        assert!(m.log.borrow()[0].2.contains("отчёт.pdf"));
        assert_eq!(*m.creds_asked.borrow(), 0);
    }

    #[test]
    fn razmer_slovami() {
        if crate::daemon::ui_lang() != "en" {
            assert_eq!(size_words(840), "840 Б");
            assert_eq!(size_words(84 * 1024), "84 КБ");
            assert_eq!(size_words(1024 * 1024 + 150_000), "1,2 МБ");
            assert_eq!(size_words(25 * 1024 * 1024), "25,0 МБ");
        }
    }

    /// «Одним письмом»: тот же каркас, что у письма с файлом (mixed →
    /// related → alternative + вложение), а в HTML — шаги, сетка из 12
    /// слов и строка целиком для копирования; в тексте — тоже.
    #[test]
    fn odnim_pismom_mime() {
        const P: &str = "panic foam warfare wage early mix shoe fall modify shaft dog arrange";
        let l = crate::share_send::together_letter(2, "me@gmail.com", P);
        let d = Draft { to: "ivan@example.com".into(), cc: String::new(), subject: l.subject.clone(), text: l.text.clone() };
        let raw = compose_rich(&gmail(), &d, Some(&l.html), Some(("xfloat-peredacha.xfs", b"XFS1abc"))).unwrap().formatted();
        let s = String::from_utf8(raw.clone()).unwrap();
        let at = |needle: &str| s.find(needle).unwrap_or_else(|| panic!("{needle}: {s}"));
        assert!(at("multipart/mixed") < at("multipart/related") && at("multipart/related") < at("multipart/alternative"));
        assert!(at("text/html") < at("image/png") && at("image/png") < at("application/octet-stream"));
        assert_eq!(s.matches("filename=\"xfloat-peredacha.xfs\"").count(), 1, "вложение одно");
        let m = mail_parser::MessageParser::default().parse(&raw).unwrap();
        let html = m.body_html(0).unwrap();
        assert_eq!(html.matches("class=\"xf-cell\"").count(), 12, "сетка");
        assert!(html.contains("user-select:all") && !html.contains(&format!(">{P}</div>")), "одна сетка, выделяется целиком");
        assert!(html.contains("Как открыть") || html.contains("How to open it"));
        let text = m.body_text(0).unwrap();
        assert!(text.contains("12. arrange") && text.contains("xfloat-peredacha.xfs"), "{text}");
        use mail_parser::MimeHeaders as _;
        let att: Vec<_> = m.attachments().filter(|a| a.attachment_name() == Some("xfloat-peredacha.xfs")).collect();
        assert_eq!(att.len(), 1);
        assert_eq!(att[0].contents(), b"XFS1abc");
    }

    #[test]
    fn okno_sohranyaet_i_udalyaet_yashchik() {
        let m = Mock::new(vec![], false);
        let mut acc = serde_json::to_value(gmail()).unwrap();
        acc["id"] = json!("");
        acc["email"] = json!("me@corp.example");
        acc["secret_record"] = json!("нет такой");
        let r = app_op("mail_account_save", &json!({"account": acc.clone()}), &m);
        assert_eq!(r["ok"], false, "запись с паролем обязана существовать");
        acc["secret_record"] = json!("есть");
        let r = app_op("mail_account_save", &json!({"account": acc}), &m);
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["id"], "corp");
        assert_eq!(app_op("mail_accounts", &json!({}), &m)["accounts"].as_array().unwrap().len(), 2);
        let r = app_op("mail_account_delete", &json!({"id": "corp"}), &m);
        assert_eq!(r["accounts"].as_array().unwrap().len(), 1);
        assert_eq!(app_op("mail_account_delete", &json!({"id": "corp"}), &m)["ok"], false);
        assert!(m.log.borrow().iter().all(|(ev, _, _)| ev == "mail_account"));
    }

    /// Ящик EWS: протокол по умолчанию — IMAP, адрес веб-службы — от
    /// сервера или домена, только https; uid Exchange — строка, и
    /// перепутанный вид uid отвергается до пароля.
    #[test]
    fn yashchik_ews() {
        let raw = r#"[{"email":"me@corp.example","imap_host":"mail0.corp.example","smtp_host":"mail0.corp.example","secret_record":"x"}]"#;
        let v = parse_accounts(raw).unwrap();
        assert_eq!(v[0].protocol, "imap", "старые ящики — IMAP");
        assert!(!crate::mail_ews::is_ews(&v[0]));
        let ews: Vec<Account> = parse_accounts(r#"[{"email":"me@corp.example","protocol":"ews","secret_record":"x"}]"#).unwrap();
        assert!(crate::mail_ews::is_ews(&ews[0]), "серверы IMAP/SMTP у EWS не обязательны");

        let mut a = gmail();
        a.protocol = " EWS ".into();
        a.email = "me@corp.example".into();
        a.imap_host = String::new();
        a.smtp_host = String::new();
        a.imap_port = 0;
        let ok = validate(a.clone(), &[]).unwrap();
        assert_eq!(ok.protocol, "ews");
        assert_eq!(ok.ews_url, "https://corp.example/EWS/Exchange.asmx", "по домену адреса");
        a.imap_host = "Mail0.corp.example".into();
        assert_eq!(validate(a.clone(), &[]).unwrap().ews_url, "https://mail0.corp.example/EWS/Exchange.asmx");
        a.ews_url = "mail1.corp.example".into();
        assert_eq!(validate(a.clone(), &[]).unwrap().ews_url, "https://mail1.corp.example/EWS/Exchange.asmx", "сервер без схемы");
        a.ews_url = "http://mail1.corp.example/EWS/Exchange.asmx".into();
        assert!(validate(a.clone(), &[]).is_err(), "пароль без TLS не уходит");
        a.ews_url = String::new();
        a.protocol = "pop3".into();
        assert!(validate(a.clone(), &[]).is_err());
        let s = serde_json::to_value(&ok).unwrap();
        assert_eq!(s["protocol"], "ews");
        assert!(s["ews_url"].is_string());

        assert_eq!(uid_of(&json!({"uid": 5})), Some(Uid::Num(5)));
        assert_eq!(uid_of(&json!({"uid": " 7 "})), Some(Uid::Num(7)));
        assert_eq!(uid_of(&json!({"uid": "AAMkA+/="})), Some(Uid::Ews("AAMkA+/=".into())));
        assert_eq!(uid_of(&json!({"uid": ""})), None);
        assert_eq!(serde_json::to_value(Uid::Num(3)).unwrap(), json!(3));

        // Ящик EWS и числовой uid (и наоборот) — отказ без пароля.
        let m = Mock::new(vec!["work/INBOX"], false);
        let mut w = ok.clone();
        w.id = "work".into();
        *m.saved.borrow_mut() = Some(vec![w, gmail()]);
        let r = mcp_op("mcp_mail_read", &json!({"account": "work", "uid": 5}), "C", &m);
        assert_eq!(r["ok"], false);
        assert_eq!(*m.creds_asked.borrow(), 0);
        let m2 = Mock::new(vec!["gmail/INBOX"], false);
        let r = mcp_op("mcp_mail_read", &json!({"account": "gmail", "uid": "AAMkA="}), "C", &m2);
        assert_eq!(r["ok"], false);
        assert_eq!(*m2.creds_asked.borrow(), 0);
        assert!(m2.log.borrow()[0].2.contains("#AAMkA="), "в журнале — папка и uid: {:?}", m2.log.borrow());
    }
}
