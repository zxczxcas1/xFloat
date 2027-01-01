
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use zeroize::Zeroizing;

use crate::daemon::t2;
use crate::f2;

pub const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const REVOKE_URL: &str = "https://oauth2.googleapis.com/revoke";
/// Адрес записей Vault — и клиента, и входов.
pub const RECORD_ADDR: &str = "accounts.google.com";

const CONNECT_TIMEOUT: &str = "15";
const MAX_TIME: u64 = 120;
/// Потолок ответа: выгрузка файла с Диска больше этого — не наш случай.
pub const MAX_REPLY: usize = 50 * 1024 * 1024;
/// Тело запроса больше этого уходит времянкой, а не строкой конфига.
const INLINE_BODY: usize = 1024 * 1024;
const STATUS_MARK: &[u8] = b"\nXFLOAT-HTTP ";
const END_MARK: &[u8] = b"\nXFLOAT-END\n";
/// Повторы при 429 и 5xx: паузы 1, 2, 4 с.
const RETRIES: u32 = 3;

// ───────────────────────────── службы ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Service {
    Gmail,
    Drive,
    Docs,
    Sheets,
    Calendar,
}

impl Service {
    pub const ALL: [Service; 5] = [Service::Gmail, Service::Drive, Service::Docs, Service::Sheets, Service::Calendar];

    pub fn code(self) -> &'static str {
        match self {
            Service::Gmail => "gmail",
            Service::Drive => "drive",
            Service::Docs => "docs",
            Service::Sheets => "sheets",
            Service::Calendar => "calendar",
        }
    }

    pub fn parse(s: &str) -> Option<Service> {
        Service::ALL.into_iter().find(|x| x.code() == s.trim().to_lowercase())
    }

    /// Разрешения OAuth службы. У Gmail два: письма (чтение, метки,
    /// корзина, черновики, отправка) и фильтры (settings.basic).
    pub fn scopes(self) -> &'static [&'static str] {
        match self {
            Service::Gmail => &[
                "https://www.googleapis.com/auth/gmail.modify",
                "https://www.googleapis.com/auth/gmail.settings.basic",
            ],
            Service::Drive => &["https://www.googleapis.com/auth/drive"],
            Service::Docs => &["https://www.googleapis.com/auth/documents"],
            Service::Sheets => &["https://www.googleapis.com/auth/spreadsheets"],
            Service::Calendar => &["https://www.googleapis.com/auth/calendar"],
        }
    }

    /// Имя API в библиотеке Google Cloud (ссылка «Включить»).
    pub fn api(self) -> &'static str {
        match self {
            Service::Gmail => "gmail.googleapis.com",
            Service::Drive => "drive.googleapis.com",
            Service::Docs => "docs.googleapis.com",
            Service::Sheets => "sheets.googleapis.com",
            Service::Calendar => "calendar-json.googleapis.com",
        }
    }

    pub fn words(self) -> &'static str {
        match self {
            Service::Gmail => "Gmail",
            Service::Drive => t2("Google Диск", "Google Drive"),
            Service::Docs => t2("Google Документы", "Google Docs"),
            Service::Sheets => t2("Google Таблицы", "Google Sheets"),
            Service::Calendar => t2("Google Календарь", "Google Calendar"),
        }
    }
}

/// Что просить у Google: адрес аккаунта (openid email) и разрешения служб.
pub fn scopes_for(services: &[Service]) -> Vec<&'static str> {
    let mut v = vec!["openid", "email"];
    for s in services {
        for x in s.scopes() {
            if !v.contains(x) {
                v.push(x);
            }
        }
    }
    v
}

/// Какие службы открыты выданными разрешениями. Человек мог снять
/// галочку на экране согласия — тогда службы нет, хоть мы её и просили.
pub fn services_of(scopes: &[String]) -> Vec<Service> {
    Service::ALL
        .into_iter()
        // У Gmail главное — письма; без фильтров он всё равно работает.
        .filter(|s| scopes.iter().any(|x| x == s.scopes()[0]))
        .collect()
}

// ───────────────────────────── настройка ─────────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Client {
    /// Имя записи Vault с client_secret.
    pub record: String,
    pub client_id: String,
    #[serde(default)]
    pub project: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Account {
    pub email: String,
    /// Имя записи Vault с refresh token.
    pub record: String,
    /// Имя записи клиента, через который вошли.
    pub client: String,
    /// Разрешения, которые Google выдал на самом деле.
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub added: u64,
}

impl Account {
    pub fn services(&self) -> Vec<Service> {
        services_of(&self.scopes)
    }
    pub fn has(&self, s: Service) -> bool {
        self.services().contains(&s)
    }
    /// Фильтры Gmail — отдельное разрешение.
    pub fn has_filters(&self) -> bool {
        self.scopes.iter().any(|x| x == Service::Gmail.scopes()[1])
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Config {
    #[serde(default)]
    pub clients: Vec<Client>,
    #[serde(default)]
    pub accounts: Vec<Account>,
}

fn path() -> std::path::PathBuf {
    crate::daemon::dir().join("google.json")
}

static STORE: Mutex<Option<Config>> = Mutex::new(None);

pub fn load() -> Config {
    let mut g = STORE.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_none() {
        let c = std::fs::read_to_string(path())
            .ok()
            .and_then(|s| serde_json::from_str::<Config>(&s).ok())
            .unwrap_or_default();
        *g = Some(c);
    }
    g.clone().unwrap_or_default()
}

pub fn save(cfg: &Config) -> Result<(), String> {
    let body = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    write_private(&path(), body.as_bytes())
        .map_err(|e| f2!("настройка Google не записалась: {e}", "the Google settings were not written: {e}"))?;
    *STORE.lock().unwrap_or_else(|e| e.into_inner()) = Some(cfg.clone());
    Ok(())
}

pub(crate) fn write_private(p: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(p)?;
    f.write_all(data)
}

/// Записи Vault Google — служебные: ИИ их не видит ни при какой области.
pub fn secret_records() -> Vec<String> {
    let c = load();
    c.clients.iter().map(|x| x.record.clone()).chain(c.accounts.iter().map(|x| x.record.clone())).collect()
}

/// Запись переименовали в окне — настройка идёт за ней. true — что-то поменялось.
pub fn follow_rename(cfg: &mut Config, old: &str, new: &str) -> bool {
    let mut hit = false;
    for c in &mut cfg.clients {
        if c.record == old {
            c.record = new.to_string();
            hit = true;
        }
    }
    for a in &mut cfg.accounts {
        if a.record == old {
            a.record = new.to_string();
            hit = true;
        }
        if a.client == old {
            a.client = new.to_string();
            hit = true;
        }
    }
    hit
}

pub fn client_record_name(project: &str) -> String {
    let p = if project.trim().is_empty() { "desktop" } else { project.trim() };
    format!("Google OAuth · {p}")
}

pub fn account_record_name(email: &str) -> String {
    format!("Google · {}", email.trim().to_lowercase())
}

/// Аккаунт по ключу: адрес целиком или имя до «@». Пустой ключ — годится
/// единственный аккаунт (с нужной службой, если она названа).
pub fn find_account(cfg: &Config, key: &str, need: Option<Service>) -> Result<Account, String> {
    let k = key.trim().trim_start_matches("gmail-api:").to_lowercase();
    let pool: Vec<&Account> = cfg.accounts.iter().filter(|a| need.is_none_or(|s| a.has(s))).collect();
    if k.is_empty() {
        return match pool.as_slice() {
            [one] => Ok((*one).clone()),
            [] => Err(match need {
                Some(s) => f2!("нет аккаунта Google с доступом к {}: подключите его в «Связи»",
                               "no Google account has access to {}: connect one in Communication", s.words()),
                None => t2("аккаунтов Google нет: подключите аккаунт в «Связи»",
                           "there are no Google accounts: connect one in Communication").into(),
            }),
            many => Err(f2!("укажите account: {}", "name the account: {}",
                many.iter().map(|a| a.email.clone()).collect::<Vec<_>>().join(", "))),
        };
    }
    let hit = cfg.accounts.iter().find(|a| {
        let e = a.email.to_lowercase();
        e == k || e.split('@').next() == Some(k.as_str())
    });
    match hit {
        Some(a) => {
            if let Some(s) = need {
                if !a.has(s) {
                    return Err(f2!(
                        "у входа {} нет доступа к {}: войдите в аккаунт заново в «Связи», отметив эту службу",
                        "the sign-in for {} has no access to {}: sign in again in Communication with this service ticked",
                        a.email, s.words()));
                }
            }
            Ok(a.clone())
        }
        None => Err(f2!("аккаунта Google «{}» нет. Есть: {}", "there is no Google account \"{}\". Available: {}",
            key.trim(),
            if cfg.accounts.is_empty() { "—".to_string() } else {
                cfg.accounts.iter().map(|a| a.email.clone()).collect::<Vec<_>>().join(", ")
            })),
    }
}

/// Пункт шлюза ИИ: «<адрес>/gmail», «<адрес>/gmail#send».
pub fn gate_item(a: &Account, what: &str) -> String {
    format!("{}/{}", a.email.to_lowercase(), what)
}

// ───────────────────────────── клиент OAuth из файла ─────────────────────────────

/// Скачанный из Google Cloud файл клиента «Desktop app».
pub struct ClientFile {
    pub client_id: String,
    pub client_secret: Zeroizing<String>,
    pub project: String,
}

pub fn parse_client_json(raw: &str) -> Result<ClientFile, String> {
    let v: Value = serde_json::from_str(raw.trim()).map_err(|_| {
        t2("это не файл клиента Google: ждали JSON, скачанный кнопкой «Download JSON»",
           "this is not a Google client file: the JSON from “Download JSON” is expected").to_string()
    })?;
    if v.get("web").is_some() && v.get("installed").is_none() {
        return Err(t2(
            "это клиент «Web application» — нужен «Desktop app»: создайте его заново с этим типом",
            "this is a “Web application” client — a “Desktop app” one is needed: create it again with that type").into());
    }
    let Some(c) = v.get("installed") else {
        return Err(t2("в файле нет клиента «Desktop app» (раздел installed)",
                      "the file has no “Desktop app” client (the installed section)").into());
    };
    let s = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
    let id = s("client_id");
    let secret = Zeroizing::new(s("client_secret"));
    if !id.ends_with(".apps.googleusercontent.com") || id.len() > 200 || id.contains(['"', '\\', ' ']) {
        return Err(t2("client_id в файле не похож на клиент Google", "the client_id in the file does not look like a Google client").into());
    }
    if secret.is_empty() || secret.len() > 200 {
        return Err(t2("в файле нет client_secret", "the file has no client_secret").into());
    }
    let project: String = s("project_id").chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(64)
        .collect();
    Ok(ClientFile { client_id: id, client_secret: secret, project })
}

// ───────────────────────────── OAuth: PKCE, адрес, ответ ─────────────────────────────

fn b64url(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let t = s.trim().trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t).ok()
}

/// Код проверки PKCE: 32 случайных байта → 43 знака base64url.
pub fn pkce_verifier() -> Zeroizing<String> {
    let b: [u8; 32] = rand::random();
    Zeroizing::new(b64url(&b))
}

/// S256: base64url(sha256(verifier)).
pub fn pkce_challenge(verifier: &str) -> String {
    use sha2::Digest;
    b64url(&sha2::Sha256::digest(verifier.as_bytes()))
}

pub fn new_state() -> String {
    let b: [u8; 16] = rand::random();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Процентное кодирование значения (RFC 3986: всё, кроме unreserved).
pub fn enc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn dec(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(x) => {
                        out.push(x);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Адрес страницы согласия Google.
pub fn auth_url(client_id: &str, redirect: &str, scopes: &[&str], challenge: &str, state: &str, hint: &str) -> String {
    let mut u = format!(
        "{AUTH_URL}?client_id={}&redirect_uri={}&response_type=code&scope={}&code_challenge={}\
         &code_challenge_method=S256&state={}&access_type=offline&prompt=consent&include_granted_scopes=true",
        enc(client_id), enc(redirect), enc(&scopes.join(" ")), enc(challenge), enc(state));
    if !hint.trim().is_empty() {
        u.push_str(&format!("&login_hint={}", enc(hint.trim())));
    }
    u
}

#[derive(Debug, PartialEq)]
pub enum Callback {
    Code { code: String, state: String },
    Denied { error: String, state: String },
    /// Не наш запрос (favicon и т.п.) — ждём дальше.
    Other,
}

/// Первая строка запроса браузера на петлевой адрес: «GET /?code=…&state=… HTTP/1.1».
pub fn parse_callback(request_line: &str) -> Callback {
    let mut parts = request_line.split_whitespace();
    if parts.next() != Some("GET") {
        return Callback::Other;
    }
    let target = parts.next().unwrap_or("");
    let Some((path, query)) = target.split_once('?') else { return Callback::Other };
    if path != "/" {
        return Callback::Other;
    }
    let mut code = String::new();
    let mut state = String::new();
    let mut error = String::new();
    for kv in query.split('&') {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        match k {
            "code" => code = dec(v),
            "state" => state = dec(v),
            "error" => error = dec(v),
            _ => {}
        }
    }
    if !error.is_empty() {
        Callback::Denied { error, state }
    } else if !code.is_empty() {
        Callback::Code { code, state }
    } else {
        Callback::Other
    }
}

/// Сравнение без утечки по времени — для `state`.
pub fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Страница, которую браузер покажет после входа.
pub fn callback_page(ok: bool) -> String {
    let (title, text) = if ok {
        (t2("xFloat: вход выполнен", "xFloat: signed in"),
         t2("Аккаунт Google подключён. Вкладку можно закрыть и вернуться в xFloat.",
            "The Google account is connected. You can close this tab and return to xFloat."))
    } else {
        (t2("xFloat: вход не выполнен", "xFloat: not signed in"),
         t2("Google не дал доступ. Вернитесь в xFloat — там написано, что делать.",
            "Google did not grant access. Return to xFloat — it says what to do."))
    };
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>{title}</title>\
         <body style=\"font-family:-apple-system,system-ui,sans-serif;background:#111;color:#eee;\
         display:flex;align-items:center;justify-content:center;height:90vh\"><div><h2>{title}</h2><p>{text}</p></div>");
    format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
             Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}", body.len())
}

/// Тело запроса токена по коду входа.
pub fn form_code(client_id: &str, secret: &str, code: &str, verifier: &str, redirect: &str) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "grant_type=authorization_code&code={}&client_id={}&client_secret={}&code_verifier={}&redirect_uri={}",
        enc(code), enc(client_id), enc(secret), enc(verifier), enc(redirect)))
}

/// Тело запроса нового токена доступа по refresh token.
pub fn form_refresh(client_id: &str, secret: &str, refresh: &str) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "grant_type=refresh_token&refresh_token={}&client_id={}&client_secret={}",
        enc(refresh), enc(client_id), enc(secret)))
}

pub struct Tokens {
    pub access: Zeroizing<String>,
    pub expires_in: u64,
    pub refresh: Option<Zeroizing<String>>,
    pub scopes: Vec<String>,
    pub email: Option<String>,
}

/// Адрес из id_token: подпись не проверяем — токен пришёл прямо от
/// oauth2.googleapis.com по TLS в ответ на наш код, третьих рук нет.
pub fn id_token_email(jwt: &str) -> Option<String> {
    let mid = jwt.split('.').nth(1)?;
    let v: Value = serde_json::from_slice(&b64url_decode(mid)?).ok()?;
    let e = v.get("email")?.as_str()?.trim().to_lowercase();
    (e.contains('@') && e.len() <= 254 && !e.contains(['/', '"', ' ', '\\'])).then_some(e)
}

/// Ответ конечной точки токенов. Отказ — словами.
pub fn parse_tokens(status: u16, body: &[u8]) -> Result<Tokens, String> {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    if let Some(err) = v.get("error").and_then(Value::as_str) {
        return Err(token_err(err, v.get("error_description").and_then(Value::as_str).unwrap_or("")));
    }
    if status != 200 {
        return Err(f2!("Google не выдал токен (HTTP {status})", "Google did not issue a token (HTTP {status})"));
    }
    let access = v.get("access_token").and_then(Value::as_str).unwrap_or("");
    if access.is_empty() {
        return Err(t2("в ответе Google нет токена доступа", "the Google reply has no access token").into());
    }
    Ok(Tokens {
        access: Zeroizing::new(access.to_string()),
        expires_in: v.get("expires_in").and_then(Value::as_u64).unwrap_or(3600),
        refresh: v.get("refresh_token").and_then(Value::as_str).filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.to_string())),
        scopes: v.get("scope").and_then(Value::as_str).unwrap_or("")
            .split_whitespace().map(str::to_string).collect(),
        email: v.get("id_token").and_then(Value::as_str).and_then(id_token_email),
    })
}

fn token_err(err: &str, desc: &str) -> String {
    match err {
        "invalid_grant" => t2(
            "вход в Google истёк или отозван — нажмите «Войти» у аккаунта в «Связи». \
             Приложение в режиме «Testing» держит вход 7 дней",
            "the Google sign-in expired or was revoked — press “Sign in” on the account in Communication. \
             An app in “Testing” mode keeps a sign-in for 7 days").into(),
        "invalid_client" | "unauthorized_client" => t2(
            "Google не узнал клиент OAuth: файл клиента удалён или заменён — добавьте новый в мастере",
            "Google does not know the OAuth client: the client was deleted or replaced — add a new one in the wizard").into(),
        "access_denied" => t2("вы отказали в доступе на странице Google", "access was declined on the Google page").into(),
        "invalid_request" => f2!("Google отклонил вход: {desc}", "Google rejected the sign-in: {desc}"),
        _ => f2!("Google отказал во входе: {err} {desc}", "Google refused the sign-in: {err} {desc}"),
    }
}

// ───────────────────────────── транспорт ─────────────────────────────

pub enum Body {
    None,
    /// application/x-www-form-urlencoded
    Form(Zeroizing<String>),
    Json(String),
    Bytes { ctype: String, data: Vec<u8> },
}

pub struct Req {
    pub method: &'static str,
    pub url: String,
    pub body: Body,
    pub bearer: Option<Zeroizing<String>>,
}

impl Req {
    pub fn new(method: &'static str, url: impl Into<String>, body: Body) -> Req {
        Req { method, url: url.into(), body, bearer: None }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Resp {
    pub status: u16,
    pub ctype: String,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

pub trait Transport {
    fn send(&self, r: &Req) -> Result<Resp, String>;
    /// Несколько GET одним заходом (одно соединение). По умолчанию — по одному.
    fn send_many(&self, rs: &[Req]) -> Result<Vec<Resp>, String> {
        rs.iter().map(|r| self.send(r)).collect()
    }
    fn pause(&self, ms: u64) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

/// Значение для конфига curl в кавычках (перевод строки закончил бы
/// строку конфига, и остаток стал бы новой директивой).
pub fn curl_quote(s: &str) -> Result<String, String> {
    crate::mail_ews::curl_quote(s).map_err(|e| format!("{e:#}"))
}

/// Адрес годится: только https к хостам Google.
pub fn url_ok(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    (host.ends_with(".googleapis.com") || host == "accounts.google.com")
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && u.len() <= 8192
        && !u.chars().any(|c| c.is_control() || c == '"' || c == ' ')
}

/// Конфиг curl для одного запроса (или нескольких GET с одним токеном).
/// `body_file` — тело во времянке.
pub fn curl_config(reqs: &[&Req], body_file: Option<&std::path::Path>) -> Result<Zeroizing<String>, String> {
    let first = reqs.first().ok_or("no request")?;
    let mut cfg = Zeroizing::new(String::with_capacity(512));
    for r in reqs {
        if !url_ok(&r.url) {
            return Err(f2!("адрес «{}» не годится", "address \"{}\" is not valid", r.url.chars().take(80).collect::<String>()));
        }
        cfg.push_str(&format!("url = {}\n", curl_quote(&r.url)?));
    }
    if first.method != "GET" {
        cfg.push_str(&format!("request = \"{}\"\n", first.method));
    }
    if let Some(t) = &first.bearer {
        if t.contains(['"', '\\', '\n', '\r']) {
            return Err(t2("токен доступа Google испорчен", "the Google access token is malformed").into());
        }
        cfg.push_str("header = \"Authorization: Bearer ");
        cfg.push_str(t);
        cfg.push_str("\"\n");
    }
    cfg.push_str("user-agent = \"xFloat\"\n");
    let ctype = match &first.body {
        Body::None => None,
        Body::Form(_) => Some("application/x-www-form-urlencoded".to_string()),
        Body::Json(_) => Some("application/json; charset=utf-8".to_string()),
        Body::Bytes { ctype, .. } => Some(ctype.clone()),
    };
    if let Some(c) = ctype {
        cfg.push_str(&format!("header = {}\n", curl_quote(&format!("Content-Type: {c}"))?));
    }
    match (&first.body, body_file) {
        (Body::None, _) => {
            // POST без тела: Google требует Content-Length — пустое тело его даст.
            if first.method != "GET" && first.method != "DELETE" {
                cfg.push_str("data-binary = \"\"\n");
            }
        }
        (_, Some(p)) => {
            cfg.push_str(&format!("data-binary = {}\n", curl_quote(&format!("@{}", p.display()))?));
        }
        (Body::Form(s), None) => {
            cfg.push_str("data-binary = ");
            cfg.push_str(&curl_quote(s)?);
            cfg.push('\n');
        }
        (Body::Json(s), None) => {
            cfg.push_str(&format!("data-binary = {}\n", curl_quote(s)?));
        }
        (Body::Bytes { .. }, None) => return Err("bytes body needs a file".into()),
    }
    Ok(cfg)
}

/// Нужна ли времянка: двоичное тело или длинное.
fn needs_file(b: &Body) -> bool {
    match b {
        Body::None => false,
        Body::Form(s) => s.len() > INLINE_BODY,
        Body::Json(s) => s.len() > INLINE_BODY || s.starts_with('@'),
        Body::Bytes { .. } => true,
    }
}

fn body_bytes(b: &Body) -> &[u8] {
    match b {
        Body::None => b"",
        Body::Form(s) => s.as_bytes(),
        Body::Json(s) => s.as_bytes(),
        Body::Bytes { data, .. } => data,
    }
}

/// Времянка тела: 0600 в каталоге службы, стирается в любом случае.
/// Ею же ходят большие письма в Exchange (`mail_ews`).
pub(crate) struct TmpBody(std::path::PathBuf);

impl TmpBody {
    fn write(data: &[u8]) -> Result<TmpBody, String> {
        TmpBody::write_as("google-up", data)
    }

    pub(crate) fn write_as(prefix: &str, data: &[u8]) -> Result<TmpBody, String> {
        let dir = crate::daemon::dir();
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join(format!("{prefix}-{:016x}.bin", rand::random::<u64>()));
        write_private(&p, data).map_err(|e| f2!("времянка не записалась: {e}", "the temporary file was not written: {e}"))?;
        Ok(TmpBody(p))
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.0
    }

    /// Стереть забытые времянки — при запуске службы, до первых запросов.
    pub(crate) fn sweep() {
        let Ok(rd) = std::fs::read_dir(crate::daemon::dir()) else { return };
        for f in rd.flatten() {
            let n = f.file_name().to_string_lossy().into_owned();
            let ours = ["google-up-", "ews-up-"].iter().any(|p| n.strip_prefix(p).and_then(|r| r.strip_suffix(".bin"))
                .is_some_and(|h| h.len() == 16 && h.chars().all(|c| c.is_ascii_hexdigit())));
            if ours {
                let _ = std::fs::remove_file(f.path());
            }
        }
    }
}

impl Drop for TmpBody {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Разобрать вывод curl на ответы: «тело \nXFLOAT-HTTP код тип\nXFLOAT-END\n» подряд.
pub fn split_replies(out: &[u8]) -> Vec<Resp> {
    let mut v = Vec::new();
    let mut rest = out;
    while let Some(end) = find(rest, END_MARK) {
        let chunk = &rest[..end];
        rest = &rest[end + END_MARK.len()..];
        let Some(m) = rfind(chunk, STATUS_MARK) else { continue };
        let tail = String::from_utf8_lossy(&chunk[m + STATUS_MARK.len()..]).to_string();
        let mut it = tail.split_whitespace();
        let status = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let ctype = it.next().unwrap_or("").trim_end_matches(';').to_string();
        v.push(Resp { status, ctype, body: chunk[..m].to_vec() });
    }
    v
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn rfind(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).rposition(|w| w == n)
}

/// Отказ curl по коду выхода — словами.
fn curl_exit_err(code: i32, stderr: &str) -> String {
    let why = stderr.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().trim_start_matches("curl: ").to_string();
    match code {
        6 => t2("сервер Google не находится — нет сети или DNS", "the Google server cannot be resolved — no network or DNS").into(),
        7 => f2!("нет связи с Google: {why}", "no connection to Google: {why}"),
        28 => t2("Google не ответил вовремя", "Google did not answer in time").into(),
        35 | 51 | 58 | 60 | 77 | 83 | 90 | 91 => f2!("защищённое соединение с Google не установлено: {why}",
                                                    "a secure connection to Google failed: {why}"),
        63 => t2("ответ Google слишком большой (больше 50 МБ)", "the Google reply is too large (over 50 MB)").into(),
        _ => f2!("запрос к Google не прошёл (curl {code}): {why}", "the request to Google failed (curl {code}): {why}"),
    }
}

/// Настоящий транспорт — системный curl.
pub struct Curl;

impl Curl {
    fn run(&self, reqs: &[&Req]) -> Result<Vec<Resp>, String> {
        use std::io::Write;
        let first = reqs.first().ok_or("no request")?;
        let tmp = if needs_file(&first.body) { Some(TmpBody::write(body_bytes(&first.body))?) } else { None };
        let cfg = curl_config(reqs, tmp.as_ref().map(|t| t.0.as_path()))?;
        let max_reply = MAX_REPLY.to_string();
        let w = "\nXFLOAT-HTTP %{http_code} %{content_type}\nXFLOAT-END\n";
        // -q первым: чужой ~/.curlrc не подмешает ни прокси, ни -k.
        let mut cmd = std::process::Command::new("curl")
            .args(["-q", "-sS", "--proto", "=https", "--connect-timeout", CONNECT_TIMEOUT,
                   "--max-time", &MAX_TIME.to_string(), "--max-filesize", &max_reply,
                   "-w", w, "-K", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| f2!("curl не запустился: {e}", "curl did not start: {e}"))?;
        {
            let stdin = cmd.stdin.as_mut().ok_or("stdin curl")?;
            stdin.write_all(cfg.as_bytes()).map_err(|e| e.to_string())?;
        }
        drop(cfg);
        let out = cmd.wait_with_output().map_err(|e| e.to_string())?;
        drop(tmp);
        let code = out.status.code().unwrap_or(-1);
        let replies = split_replies(&out.stdout);
        // Несколько адресов: curl идёт дальше после сбоя одного — берём что есть.
        if code != 0 && replies.len() < reqs.len() {
            return Err(curl_exit_err(code, &String::from_utf8_lossy(&out.stderr)));
        }
        Ok(replies)
    }
}

impl Transport for Curl {
    fn send(&self, r: &Req) -> Result<Resp, String> {
        self.run(&[r])?.into_iter().next().ok_or_else(|| t2("Google не ответил", "Google did not answer").into())
    }
    fn send_many(&self, rs: &[Req]) -> Result<Vec<Resp>, String> {
        if rs.is_empty() {
            return Ok(vec![]);
        }
        let refs: Vec<&Req> = rs.iter().collect();
        let v = self.run(&refs)?;
        if v.len() != rs.len() {
            return Err(t2("Google ответил не на все запросы", "Google did not answer every request").into());
        }
        Ok(v)
    }
}

// ───────────────────────────── ошибки API ─────────────────────────────

/// Отказ API Google словами: что случилось и что делать.
pub fn api_err(r: &Resp, svc: Option<Service>) -> String {
    let v = r.json();
    let e = v.get("error").cloned().unwrap_or(Value::Null);
    let msg = e.get("message").and_then(Value::as_str).unwrap_or("").chars().take(300).collect::<String>();
    let status = e.get("status").and_then(Value::as_str).unwrap_or("");
    let reasons: Vec<String> = e.get("errors").and_then(Value::as_array).map(|a| a.iter()
        .filter_map(|x| x.get("reason").and_then(Value::as_str)).map(str::to_string).collect()).unwrap_or_default();
    let details = e.get("details").and_then(Value::as_array).map(|a| a.iter()
        .filter_map(|x| x.get("reason").and_then(Value::as_str)).map(str::to_string).collect::<Vec<_>>()).unwrap_or_default();
    let has = |k: &str| reasons.iter().chain(details.iter()).any(|x| x == k) || status == k;
    let api = svc.map(|s| s.words()).unwrap_or("Google");
    if has("accessNotConfigured") || has("SERVICE_DISABLED") || msg.contains("has not been used in project") {
        return f2!("API {} не включён в проекте Google Cloud — включите его по ссылке в мастере «Связь → Google» и повторите через минуту",
                   "the {} API is not enabled in the Google Cloud project — enable it from the link in Communication → Google and retry in a minute", api);
    }
    if has("insufficientPermissions") || has("ACCESS_TOKEN_SCOPE_INSUFFICIENT") {
        return f2!("у входа нет разрешения на {} — войдите в аккаунт заново в «Связи», отметив эту службу",
                   "the sign-in has no permission for {} — sign in again in Communication with this service ticked", api);
    }
    if has("dailyLimitExceeded") || has("quotaExceeded") {
        return f2!("дневная квота {} исчерпана — завтра заработает снова", "the daily {} quota is used up — it works again tomorrow", api);
    }
    if r.status == 429 || has("rateLimitExceeded") || has("userRateLimitExceeded") || has("RESOURCE_EXHAUSTED") {
        return t2("Google ограничил частоту запросов — повторите через минуту", "Google limits the request rate — retry in a minute").into();
    }
    match r.status {
        401 => t2("Google не принял вход — нажмите «Войти» у аккаунта в «Связи»",
                  "Google did not accept the sign-in — press “Sign in” on the account in Communication").into(),
        403 => f2!("Google запретил: {msg}", "Google forbids it: {msg}"),
        404 => f2!("не найдено: {msg}", "not found: {msg}"),
        409 => f2!("конфликт: {msg}", "conflict: {msg}"),
        400 => f2!("Google отклонил запрос: {msg}", "Google rejected the request: {msg}"),
        500..=599 => t2("Google временно не отвечает — повторите позже", "Google is temporarily unavailable — retry later").into(),
        s => f2!("Google ответил HTTP {s}: {msg}", "Google answered HTTP {s}: {msg}"),
    }
}

fn retryable(r: &Resp) -> bool {
    if r.status == 429 || (500..=599).contains(&r.status) {
        return true;
    }
    if r.status == 403 {
        let v = r.json();
        let reasons = v.pointer("/error/errors").and_then(Value::as_array).cloned().unwrap_or_default();
        return reasons.iter().any(|x| matches!(x.get("reason").and_then(Value::as_str),
            Some("rateLimitExceeded" | "userRateLimitExceeded")));
    }
    false
}

// ───────────────────────────── токены и вызовы ─────────────────────────────

/// Откуда брать секреты записей Vault (client_secret, refresh token).
pub trait Secrets {
    fn secret(&self, record: &str) -> Result<Zeroizing<String>, String>;
}

type AccessMap = HashMap<String, (Zeroizing<String>, u64)>;

/// Токены доступа в памяти: адрес → (токен, до какого времени).
#[cfg(not(test))]
fn with_access<T>(f: impl FnOnce(&mut AccessMap) -> T) -> T {
    static A: std::sync::OnceLock<Mutex<AccessMap>> = std::sync::OnceLock::new();
    let mut g = A.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap_or_else(|e| e.into_inner());
    f(&mut g)
}

// В тестах — своя память у каждого потока: тесты идут параллельно, и
// токен одного не должен подменять заготовленные ответы другого.
#[cfg(test)]
thread_local! {
    static ACCESS_T: std::cell::RefCell<AccessMap> = std::cell::RefCell::new(HashMap::new());
}
#[cfg(test)]
fn with_access<T>(f: impl FnOnce(&mut AccessMap) -> T) -> T {
    ACCESS_T.with(|m| f(&mut m.borrow_mut()))
}

pub fn forget(email: &str) {
    with_access(|m| m.remove(&email.to_lowercase()));
}

/// Токен доступа, полученный при входе, — сразу в память.
pub fn remember(email: &str, access: &Zeroizing<String>, expires_in: u64) {
    let until = now() + expires_in;
    with_access(|m| m.insert(email.to_lowercase(), (access.clone(), until)));
}

/// Секреты обычных записей (client_secret, refresh token), прочитанные из
/// Vault: на замке они нужны агентам с действующей выдачей. Критичные
/// сюда не попадают — их читают каждый раз с PIN и касанием.
fn secrets() -> &'static Mutex<HashMap<String, Zeroizing<String>>> {
    static S: std::sync::OnceLock<Mutex<HashMap<String, Zeroizing<String>>>> = std::sync::OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn cache_secret(record: &str, v: &Zeroizing<String>) {
    secrets().lock().unwrap_or_else(|e| e.into_inner()).insert(record.to_string(), v.clone());
}

pub fn cached_secret(record: &str) -> Option<Zeroizing<String>> {
    secrets().lock().unwrap_or_else(|e| e.into_inner()).get(record).cloned()
}

pub fn forget_secret(record: &str) {
    secrets().lock().unwrap_or_else(|e| e.into_inner()).remove(record);
}

/// Замок Vault: токены и секреты стираем, если ИИ не работает по выдаче.
pub fn release() {
    if !crate::daemon::ai_active() {
        with_access(|m| m.clear());
        secrets().lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Вызовы API от имени одного аккаунта.
pub struct Api<'a> {
    pub t: &'a dyn Transport,
    pub keys: &'a dyn Secrets,
    pub acc: Account,
    pub client: Client,
}

impl<'a> Api<'a> {
    pub fn new(t: &'a dyn Transport, keys: &'a dyn Secrets, acc: Account, cfg: &Config) -> Result<Api<'a>, String> {
        let client = cfg.clients.iter().find(|c| c.record == acc.client).cloned().ok_or_else(|| {
            t2("клиент OAuth этого аккаунта удалён — добавьте файл клиента заново в мастере «Связь → Google»",
               "this account's OAuth client was removed — add the client file again in Communication → Google").to_string()
        })?;
        Ok(Api { t, keys, acc, client })
    }

    /// Токен доступа: из памяти или новый по refresh token.
    pub fn token(&self, fresh: bool) -> Result<Zeroizing<String>, String> {
        let key = self.acc.email.to_lowercase();
        if !fresh {
            let hit = with_access(|m| m.get(&key).filter(|(_, until)| *until > now() + 60).map(|(t, _)| t.clone()));
            if let Some(t) = hit {
                return Ok(t);
            }
        }
        let secret = self.keys.secret(&self.client.record)?;
        let refresh = self.keys.secret(&self.acc.record)?;
        let req = Req::new("POST", TOKEN_URL, Body::Form(form_refresh(&self.client.client_id, &secret, &refresh)));
        let r = self.send_retry(&req)?;
        let tok = parse_tokens(r.status, &r.body)?;
        let until = now() + tok.expires_in;
        with_access(|m| m.insert(key, (tok.access.clone(), until)));
        Ok(tok.access)
    }

    fn send_retry(&self, req: &Req) -> Result<Resp, String> {
        let mut pause = 1000;
        let mut r = self.t.send(req)?;
        for _ in 0..RETRIES {
            if !retryable(&r) {
                break;
            }
            self.t.pause(pause);
            pause *= 2;
            r = self.t.send(req)?;
        }
        Ok(r)
    }

    /// Запрос с токеном: 401 — новый токен и ещё раз; 429 и 5xx — повтор
    /// с паузой. Не 2xx — отказ словами.
    pub fn call(&self, method: &'static str, url: &str, body: Body, svc: Option<Service>) -> Result<Resp, String> {
        let mut req = Req { method, url: url.to_string(), body, bearer: Some(self.token(false)?) };
        let mut r = self.send_retry(&req)?;
        if r.status == 401 {
            req.bearer = Some(self.token(true)?);
            r = self.send_retry(&req)?;
        }
        if !r.ok() {
            return Err(api_err(&r, svc));
        }
        Ok(r)
    }

    pub fn json(&self, method: &'static str, url: &str, body: Option<Value>, svc: Service) -> Result<Value, String> {
        let b = match body {
            Some(v) => Body::Json(v.to_string()),
            None => Body::None,
        };
        let r = self.call(method, url, b, Some(svc))?;
        if r.body.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&r.body).map_err(|_| t2("Google ответил не JSON", "Google did not answer with JSON").into())
    }

    /// Несколько GET одним заходом; отказ любого — отказ всех (кроме 404:
    /// письмо могли удалить между поиском и чтением — его просто нет).
    pub fn get_many(&self, urls: &[String], svc: Service) -> Result<Vec<Value>, String> {
        if urls.is_empty() {
            return Ok(vec![]);
        }
        let mk = |tok: &Zeroizing<String>| -> Vec<Req> {
            urls.iter().map(|u| Req { method: "GET", url: u.clone(), body: Body::None, bearer: Some(tok.clone()) }).collect()
        };
        let mut rs = self.t.send_many(&mk(&self.token(false)?))?;
        if rs.iter().any(|r| r.status == 401) {
            rs = self.t.send_many(&mk(&self.token(true)?))?;
        }
        if rs.iter().any(retryable) {
            self.t.pause(1000);
            rs = self.t.send_many(&mk(&self.token(false)?))?;
        }
        let mut out = Vec::with_capacity(rs.len());
        for r in rs {
            if r.status == 404 {
                continue;
            }
            if !r.ok() {
                return Err(api_err(&r, Some(svc)));
            }
            out.push(r.json());
        }
        Ok(out)
    }
}

/// Отозвать вход у Google (кнопка «Убрать»). Сбой — не повод держать
/// аккаунт: запись и настройка всё равно уходят.
pub fn revoke(t: &dyn Transport, token: &str) -> bool {
    let req = Req::new("POST", REVOKE_URL, Body::Form(Zeroizing::new(format!("token={}", enc(token)))));
    t.send(&req).map(|r| r.ok()).unwrap_or(false)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Транспорт на заготовленных ответах: пишет запросы, паузы не ждёт.
    pub struct Fake {
        pub replies: RefCell<Vec<Resp>>,
        pub seen: RefCell<Vec<(String, String, String, String)>>,
        pub pauses: RefCell<Vec<u64>>,
    }

    impl Fake {
        pub fn new(replies: Vec<(u16, &str)>) -> Fake {
            Fake {
                replies: RefCell::new(replies.into_iter().map(|(s, b)| Resp {
                    status: s, ctype: "application/json".into(), body: b.as_bytes().to_vec() }).collect()),
                seen: RefCell::new(vec![]),
                pauses: RefCell::new(vec![]),
            }
        }
        pub fn push(&self, status: u16, ctype: &str, body: &[u8]) {
            self.replies.borrow_mut().push(Resp { status, ctype: ctype.into(), body: body.to_vec() });
        }
        pub fn urls(&self) -> Vec<String> {
            self.seen.borrow().iter().map(|x| format!("{} {}", x.0, x.1)).collect()
        }
        pub fn bodies(&self) -> Vec<String> {
            self.seen.borrow().iter().map(|x| x.2.clone()).collect()
        }
    }

    impl Transport for Fake {
        fn send(&self, r: &Req) -> Result<Resp, String> {
            let body = String::from_utf8_lossy(body_bytes(&r.body)).to_string();
            let bearer = r.bearer.as_ref().map(|b| b.to_string()).unwrap_or_default();
            self.seen.borrow_mut().push((r.method.to_string(), r.url.clone(), body, bearer));
            let mut q = self.replies.borrow_mut();
            if q.is_empty() {
                return Err("no reply".into());
            }
            Ok(q.remove(0))
        }
        fn pause(&self, ms: u64) {
            self.pauses.borrow_mut().push(ms);
        }
    }

    pub struct Keys;
    impl Secrets for Keys {
        fn secret(&self, record: &str) -> Result<Zeroizing<String>, String> {
            Ok(Zeroizing::new(match record {
                "Google OAuth · p1" => "GOCSPX-secret".into(),
                r if r.starts_with("Google · ") => "1//refresh-token".into(),
                _ => return Err(format!("нет записи {record}")),
            }))
        }
    }

    pub fn cfg() -> Config {
        Config {
            clients: vec![Client { record: "Google OAuth · p1".into(), client_id: "123-abc.apps.googleusercontent.com".into(), project: "p1".into() }],
            accounts: vec![
                Account { email: "owner@example.com".into(), record: account_record_name("owner@example.com"),
                    client: "Google OAuth · p1".into(),
                    scopes: scopes_for(&Service::ALL).iter().map(|s| s.to_string()).collect(), added: 1 },
                Account { email: "work@example.com".into(), record: account_record_name("work@example.com"),
                    client: "Google OAuth · p1".into(),
                    scopes: scopes_for(&[Service::Drive]).iter().map(|s| s.to_string()).collect(), added: 2 },
            ],
        }
    }

    pub fn b64(d: &[u8]) -> String {
        b64url(d)
    }

    pub const TOKEN_OK: &str = r#"{"access_token":"ya29.fresh","expires_in":3599,"token_type":"Bearer"}"#;

    #[test]
    fn pkce_kak_v_rfc7636() {
        // Пример из RFC 7636, приложение B.
        assert_eq!(pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                   "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let v = pkce_verifier();
        assert_eq!(v.len(), 43);
        assert!(v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_ne!(*v, *pkce_verifier());
        assert_eq!(new_state().len(), 32);
    }

    #[test]
    fn adres_soglasiya_i_otvet_brauzera() {
        let u = auth_url("123-abc.apps.googleusercontent.com", "http://127.0.0.1:53111",
            &scopes_for(&[Service::Gmail, Service::Drive]), "CH", "st4te", "owner@example.com");
        assert!(u.starts_with(AUTH_URL));
        assert!(u.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A53111"));
        assert!(u.contains("code_challenge=CH&code_challenge_method=S256"));
        assert!(u.contains("access_type=offline") && u.contains("prompt=consent"));
        assert!(u.contains("gmail.modify") && u.contains("gmail.settings.basic") && u.contains("auth%2Fdrive"));
        assert!(u.contains("scope=openid%20email%20"));
        assert!(u.contains("login_hint=owner%40example.com"));
        assert_eq!(parse_callback("GET /?state=st4te&code=4%2F0Abc-d&scope=email HTTP/1.1"),
            Callback::Code { code: "4/0Abc-d".into(), state: "st4te".into() });
        assert_eq!(parse_callback("GET /?error=access_denied&state=st4te HTTP/1.1"),
            Callback::Denied { error: "access_denied".into(), state: "st4te".into() });
        assert_eq!(parse_callback("GET /favicon.ico HTTP/1.1"), Callback::Other);
        assert_eq!(parse_callback("POST /?code=x&state=y HTTP/1.1"), Callback::Other);
        assert!(same("abc", "abc") && !same("abc", "abd") && !same("abc", "ab"));
        assert!(callback_page(true).starts_with("HTTP/1.1 200 OK\r\n"));
    }

    #[test]
    fn tokeny_i_otkazy_slovami() {
        // id_token: {"email":"Owner@example.com"} — подпись нам не нужна.
        let payload = b64url(br#"{"iss":"accounts.google.com","email":"Owner@example.com"}"#);
        let body = format!(r#"{{"access_token":"ya29.a","expires_in":3599,"refresh_token":"1//r","scope":"openid https://www.googleapis.com/auth/drive email","id_token":"h.{payload}.s"}}"#);
        let t = parse_tokens(200, body.as_bytes()).unwrap();
        assert_eq!(&*t.access, "ya29.a");
        assert_eq!(t.refresh.as_deref().map(|s| s.as_str()), Some("1//r"));
        assert_eq!(t.email.as_deref(), Some("owner@example.com"));
        assert_eq!(services_of(&t.scopes), vec![Service::Drive]);
        let e = parse_tokens(400, br#"{"error":"invalid_grant","error_description":"Token has been expired or revoked."}"#).err().unwrap();
        assert!(e.contains("7"), "{e}");
        let e = parse_tokens(401, br#"{"error":"invalid_client"}"#).err().unwrap();
        assert!(e.contains("OAuth"), "{e}");
        let f = form_code("cid", "sec ret", "4/0A", "ver", "http://127.0.0.1:1");
        assert!(f.contains("client_secret=sec%20ret") && f.contains("code=4%2F0A") && f.contains("code_verifier=ver"));
    }

    #[test]
    fn fayl_klienta() {
        let ok = r#"{"installed":{"client_id":"123-abc.apps.googleusercontent.com","project_id":"xfloat-mail","client_secret":"GOCSPX-zzz","redirect_uris":["http://localhost"]}}"#;
        let c = parse_client_json(ok).unwrap();
        assert_eq!(c.project, "xfloat-mail");
        assert_eq!(&*c.client_secret, "GOCSPX-zzz");
        assert_eq!(client_record_name(&c.project), "Google OAuth · xfloat-mail");
        assert!(parse_client_json(r#"{"web":{"client_id":"1.apps.googleusercontent.com","client_secret":"x"}}"#).err().unwrap().contains("Desktop"));
        assert!(parse_client_json("not json").is_err());
        assert!(parse_client_json(r#"{"installed":{"client_id":"evil","client_secret":"x"}}"#).is_err());
    }

    #[test]
    fn konfig_curl_tokena_net_v_argumentah() {
        let mut r = Req::new("POST", "https://gmail.googleapis.com/gmail/v1/users/me/drafts", Body::Json(r#"{"a":"b\n"}"#.into()));
        r.bearer = Some(Zeroizing::new("ya29.secret".into()));
        let c = curl_config(&[&r], None).unwrap();
        assert!(c.contains("header = \"Authorization: Bearer ya29.secret\"\n"));
        assert!(c.contains("request = \"POST\""));
        assert!(c.contains("Content-Type: application/json"));
        // Перевод строки в теле не рвёт конфиг на новую директиву.
        assert_eq!(c.lines().filter(|l| l.starts_with("data-binary")).count(), 1);
        // Чужой хост — отказ: токен Google уходит только к Google.
        let bad = Req::new("GET", "https://evil.example/x", Body::None);
        assert!(curl_config(&[&bad], None).is_err());
        assert!(!url_ok("http://gmail.googleapis.com/x"));
        assert!(!url_ok("https://gmail.googleapis.com.evil.com.example/x"));
        let p = std::path::Path::new("/tmp/x.bin");
        let up = Req::new("POST", "https://www.googleapis.com/upload/drive/v3/files", Body::Bytes { ctype: "multipart/related; boundary=b".into(), data: vec![0, 1] });
        assert!(curl_config(&[&up], Some(p)).unwrap().contains("data-binary = \"@/tmp/x.bin\""));
        // Пустой POST — с телом нулевой длины.
        let trash = Req::new("POST", "https://gmail.googleapis.com/gmail/v1/users/me/messages/1/trash", Body::None);
        assert!(curl_config(&[&trash], None).unwrap().contains("data-binary = \"\""));
    }

    #[test]
    fn vyvod_curl_na_otvety() {
        let out = b"{\"a\":1}\nXFLOAT-HTTP 200 application/json; charset=UTF-8\nXFLOAT-END\n\
{\"error\":{}}\nXFLOAT-HTTP 404 application/json\nXFLOAT-END\n";
        let v = split_replies(out);
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].status, v[0].ctype.as_str()), (200, "application/json"));
        assert_eq!(v[0].json()["a"], 1);
        assert_eq!(v[1].status, 404);
    }

    #[test]
    fn obnovlenie_tokena_i_povtory() {
        let c = cfg();
        let a = c.accounts[0].clone();
        forget(&a.email);
        // 1) токен → 2) 401 (токен отозван раньше срока) → 3) новый токен →
        // 4) 429 → пауза → 5) 200.
        let f = Fake::new(vec![(200, TOKEN_OK), (401, "{}"), (200, TOKEN_OK),
            (429, r#"{"error":{"code":429,"status":"RESOURCE_EXHAUSTED"}}"#), (200, r#"{"ok":1}"#)]);
        let api = Api::new(&f, &Keys, a.clone(), &c).unwrap();
        let v = api.json("GET", "https://gmail.googleapis.com/gmail/v1/users/me/labels", None, Service::Gmail).unwrap();
        assert_eq!(v["ok"], 1);
        let seen = f.seen.borrow();
        assert_eq!(seen[0].1, TOKEN_URL);
        assert!(seen[0].2.contains("grant_type=refresh_token") && seen[0].2.contains("refresh_token=1%2F%2Frefresh-token"));
        assert_eq!(seen[1].3, "ya29.fresh");
        assert_eq!(f.pauses.borrow().as_slice(), &[1000]);
        drop(seen);
        // Токен в памяти: следующий вызов без похода за ним.
        f.push(200, "application/json", b"{}");
        api.json("GET", "https://gmail.googleapis.com/gmail/v1/users/me/labels", None, Service::Gmail).unwrap();
        assert_eq!(f.seen.borrow().len(), 6);
        // Отказ после повторов — словами.
        for _ in 0..4 {
            f.push(503, "application/json", b"{}");
        }
        let e = api.json("GET", "https://gmail.googleapis.com/gmail/v1/users/me/labels", None, Service::Gmail).err().unwrap();
        assert!(e.contains("Google"), "{e}");
        assert_eq!(f.pauses.borrow().as_slice(), &[1000, 1000, 2000, 4000]);
        forget(&a.email);
    }

    #[test]
    fn otkazy_api_po_russki() {
        let r = |s: u16, b: &str| Resp { status: s, ctype: "application/json".into(), body: b.as_bytes().to_vec() };
        let e = api_err(&r(403, r#"{"error":{"code":403,"message":"Gmail API has not been used in project 1 before or it is disabled.","errors":[{"reason":"accessNotConfigured"}],"status":"PERMISSION_DENIED"}}"#), Some(Service::Gmail));
        assert!(e.contains("не включён") || e.contains("not enabled"), "{e}");
        let e = api_err(&r(403, r#"{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"reason":"ACCESS_TOKEN_SCOPE_INSUFFICIENT"}]}}"#), Some(Service::Drive));
        assert!(e.contains("разрешения") || e.contains("permission"), "{e}");
        let e = api_err(&r(403, r#"{"error":{"errors":[{"reason":"dailyLimitExceeded"}]}}"#), Some(Service::Sheets));
        assert!(e.contains("квота") || e.contains("quota"), "{e}");
        let e = api_err(&r(404, r#"{"error":{"message":"File not found: x."}}"#), None);
        assert!(e.contains("File not found"), "{e}");
    }

    #[test]
    fn pereimenovanie_zapisi() {
        let mut c = cfg();
        assert!(follow_rename(&mut c, "Google OAuth · p1", "Google — клиент"));
        assert_eq!(c.clients[0].record, "Google — клиент");
        assert!(c.accounts.iter().all(|a| a.client == "Google — клиент"));
        assert!(!follow_rename(&mut c, "нет такой", "x"));
    }

    #[test]
    fn akkaunt_po_klyuchu() {
        let c = cfg();
        assert_eq!(find_account(&c, "owner", None).unwrap().email, "owner@example.com");
        assert_eq!(find_account(&c, "gmail-api:OWNER@example.com", None).unwrap().email, "owner@example.com");
        // Без ключа: Gmail есть у одного — он; Диск у обоих — просим назвать.
        assert_eq!(find_account(&c, "", Some(Service::Gmail)).unwrap().email, "owner@example.com");
        assert!(find_account(&c, "", Some(Service::Drive)).err().unwrap().contains("work@example.com"));
        assert!(find_account(&c, "work", Some(Service::Gmail)).is_err());
        assert!(find_account(&c, "nobody", None).is_err());
        assert_eq!(gate_item(&c.accounts[0], "gmail#send"), "owner@example.com/gmail#send");
        assert!(c.accounts[0].has_filters() && !c.accounts[1].has_filters());
    }
}
