//! Входы службы для Google (google.rs, google_api.rs).
//!
//! Окну — мастер подключения: файл клиента «Desktop app» в Vault,
//! вход OAuth (PKCE и петлевой адрес, который слушает служба), список
//! аккаунтов, проверка, удаление. Агенту — `mcp_google`: пять
//! инструментов с полем `op` через шлюз `ai_gate(агент, "google", …)`.
//!
//! Refresh token служба получает и кладёт в Vault САМА: окно видит только
//! адрес аккаунта. client_secret окно передаёт один раз — тем же путём,
//! каким вставляют токен бота.

use super::*;
use crate::google::{self, Account, Callback, Client, Service};

/// Сколько ждать, пока человек пройдёт страницу Google.
const LOGIN_TTL: u64 = 10 * 60;
/// Один долгий опрос окна — не дольше этого.
const WAIT_SLICE: u64 = 25;

static CURL: google::Curl = google::Curl;

pub(super) struct GoogleHost<'a> {
    pub d: &'a Daemon,
    pub client: String,
}

impl crate::google_api::Host for GoogleHost<'_> {
    fn secret(&self, record: &str) -> Result<Zeroizing<String>, String> {
        self.d.google_secret(record)
    }
    fn transport(&self) -> &dyn google::Transport {
        &CURL
    }
    fn gate(&self, agent: &str, item: &str) -> Result<(), String> {
        ai_gate(agent, "google", item)
    }
    fn confirm(&self, agent: &str, text: &str) -> bool {
        ai_confirm_service(agent, text)
    }
    fn audit(&self, ev: &str, target: &str, ok: bool, detail: &str) {
        crate::audit::log_detail(ev, target, &self.client, ok, detail);
    }
}

impl google::Secrets for GoogleHost<'_> {
    fn secret(&self, record: &str) -> Result<Zeroizing<String>, String> {
        self.d.google_secret(record)
    }
}

/// Вход в процессе: страница Google открыта, служба ждёт ответа браузера.
struct Login {
    id: u64,
    verifier: Zeroizing<String>,
    redirect: String,
    client: Client,
    crit: bool,
    at: u64,
    cancel: bool,
    /// Some(Ok(code)) — браузер вернул код; Some(Err) — отказ.
    result: Option<Result<Zeroizing<String>, String>>,
}

static LOGINS: Mutex<Vec<Login>> = Mutex::new(Vec::new());
static LOGIN_CV: std::sync::Condvar = std::sync::Condvar::new();
static LOGIN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn fail(e: impl std::fmt::Display) -> Value {
    json!({"ok": false, "error": e.to_string()})
}

/// Записать итог входа и разбудить ждущих.
fn login_done(id: u64, r: Result<Zeroizing<String>, String>) {
    let mut q = LOGINS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(l) = q.iter_mut().find(|l| l.id == id) {
        if l.result.is_none() {
            l.result = Some(r);
        }
    }
    drop(q);
    LOGIN_CV.notify_all();
}

fn login_cancelled(id: u64) -> bool {
    let q = LOGINS.lock().unwrap_or_else(|e| e.into_inner());
    match q.iter().find(|l| l.id == id) {
        None => true,
        Some(l) => l.cancel || l.result.is_some(),
    }
}

/// Слушатель петлевого адреса: ждёт браузер с кодом до срока или отмены.
/// Чужие запросы (значок сайта, неверный state) — мимо, ждём дальше.
fn listen(l: std::net::TcpListener, id: u64, state: String) {
    use std::io::Read;
    let _ = l.set_nonblocking(true);
    let deadline = std::time::Instant::now() + Duration::from_secs(LOGIN_TTL);
    while std::time::Instant::now() < deadline {
        if login_cancelled(id) {
            return;
        }
        let (mut s, _) = match l.accept() {
            Ok(x) => x,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
        };
        let _ = s.set_nonblocking(false);
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        let mut buf = Vec::with_capacity(2048);
        let mut chunk = [0u8; 1024];
        while buf.len() < 8192 && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let head = String::from_utf8_lossy(&buf).to_string();
        let first = head.lines().next().unwrap_or("");
        match google::parse_callback(first) {
            Callback::Code { code, state: st } if google::same(&st, &state) => {
                let _ = s.write_all(google::callback_page(true).as_bytes());
                login_done(id, Ok(Zeroizing::new(code)));
                return;
            }
            Callback::Denied { error, state: st } if google::same(&st, &state) => {
                let _ = s.write_all(google::callback_page(false).as_bytes());
                let e = if error == "access_denied" {
                    t2("вы отказали в доступе на странице Google", "access was declined on the Google page").to_string()
                } else {
                    crate::f2!("Google не дал доступ: {}", "Google did not grant access: {}", error)
                };
                login_done(id, Err(e));
                return;
            }
            _ => {
                let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
        }
    }
    login_done(id, Err(t2("вход в Google не закончен за 10 минут — начните заново",
                          "the Google sign-in was not finished in 10 minutes — start again").into()));
}

impl Daemon {
    /// Секрет записи Google (client_secret или refresh token). Обычная
    /// запись — из открытого Vault, и в память (на замке ею живут агенты
    /// с выдачей); критичная — через `get` с PIN и касанием (или ключом
    /// выдачи «одним касанием») и в память не кладётся.
    pub(super) fn google_secret(&self, record: &str) -> Result<Zeroizing<String>, String> {
        let tier = {
            let st = self.state.lock().unwrap();
            match &*st {
                State::Unlocked { vault, .. } => {
                    let Some(r) = vault.records.iter().find(|r| r.name == record) else {
                        return Err(crate::f2!("записи «{}» нет в Vault — подключите аккаунт Google заново в «Связи»",
                            "the record “{}” is not in the vault — connect the Google account again in Communication", record));
                    };
                    let acc = r.creds.iter().find(|a| a.id == r.primary).or_else(|| r.creds.first());
                    let (tier, secret) = match acc {
                        Some(a) if r.secret.is_empty() && r.sealed.is_none() => (a.tier.clone(), a.secret.clone()),
                        _ => (r.tier.clone(), r.secret.clone()),
                    };
                    if tier != "crit" {
                        let t = Zeroizing::new(secret.trim().to_string());
                        if t.is_empty() {
                            return Err(crate::f2!("в записи «{}» нет значения", "the record “{}” has no value", record));
                        }
                        google::cache_secret(record, &t);
                        return Ok(t);
                    }
                    tier
                }
                State::Locked => String::new(),
            }
        };
        if tier.is_empty() {
            return google::cached_secret(record).ok_or_else(|| t2(
                "xFloat заблокирован — вход Google недоступен, пока владелец не разблокирует",
                "xFloat is locked — the Google sign-in is unavailable until the owner unlocks").into());
        }
        let r = self.get(record, None, true, None);
        if r.get("ok") != Some(&Value::Bool(true)) {
            return Err(r.get("error").and_then(Value::as_str).unwrap_or("").to_string());
        }
        let v = Zeroizing::new(r["value"].as_str().unwrap_or("").trim().to_string());
        if v.is_empty() {
            return Err(crate::f2!("в записи «{}» нет значения", "the record “{}” has no value", record));
        }
        Ok(v)
    }

    /// Положить секрет в запись Vault (завести или обновить значение).
    fn google_store(&self, name: &str, login: &str, desc: &str, secret: &str, crit: bool) -> Value {
        let (name, login, desc, secret) = (name.to_string(), login.to_string(), desc.to_string(), Zeroizing::new(secret.to_string()));
        self.vault_mutate(move |v, cs| {
            let idx = v.records.iter().position(|x| x.name == name);
            let mut r = match idx {
                Some(i) => v.records[i].clone(),
                None => {
                    let mut r = crate::vault::Record::default();
                    r.name = name.clone();
                    r.category = "web".into();
                    r.auth = vec!["token".into()];
                    r.addr = google::RECORD_ADDR.into();
                    r.desc = desc.clone();
                    r
                }
            };
            r.username = login.clone();
            r.tier = if crit { "crit".into() } else { "norm".into() };
            // Карточка v2 с входами: значение — у основного входа.
            if !r.creds.is_empty() {
                r.creds.clear();
                r.primary.clear();
            }
            Self::seal_secret(&mut r, &secret, cs)?;
            match idx {
                Some(i) => v.records[i] = r,
                None => v.records.push(r),
            }
            Ok(())
        })
    }

    pub(super) fn google_op(&self, action: &str, req: &Value) -> Value {
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        match action {
            "google_status" => self.google_status(),
            "google_client_add" => self.google_client_add(&s("json")),
            "google_login_start" => self.google_login_start(req),
            "google_login_wait" => self.google_login_wait(req.get("id").and_then(Value::as_u64).unwrap_or(0)),
            "google_login_cancel" => {
                let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
                let mut q = LOGINS.lock().unwrap_or_else(|e| e.into_inner());
                q.retain(|l| l.id != id);
                drop(q);
                LOGIN_CV.notify_all();
                json!({"ok": true})
            }
            "google_remove" => self.google_remove(&s("email")),
            "google_test" => {
                let cfg = google::load();
                let a = match google::find_account(&cfg, &s("email"), None) {
                    Ok(a) => a,
                    Err(e) => return fail(e),
                };
                let host = GoogleHost { d: self, client: client_label() };
                let api = match google::Api::new(&CURL, &host, a.clone(), &cfg) {
                    Ok(x) => x,
                    Err(e) => return fail(e),
                };
                match api.token(true) {
                    Ok(_) => json!({"ok": true, "email": a.email}),
                    Err(e) => fail(e),
                }
            }
            _ => fail(format!("op: {action}")),
        }
    }

    fn google_status(&self) -> Value {
        let cfg = google::load();
        let tiers: std::collections::HashMap<String, String> = match &*self.state.lock().unwrap() {
            State::Unlocked { vault, .. } => vault.records.iter().map(|r| (r.name.clone(), r.tier.clone())).collect(),
            State::Locked => Default::default(),
        };
        let accounts: Vec<Value> = cfg.accounts.iter().map(|a| json!({
            "email": a.email, "client": a.client, "record": a.record, "added": a.added,
            "services": a.services().iter().map(|s| s.code()).collect::<Vec<_>>(),
            "filters": a.has_filters(),
            "crit": tiers.get(&a.record).map(|t| t == "crit"),
        })).collect();
        let clients: Vec<Value> = cfg.clients.iter().map(|c| json!({
            "record": c.record, "project": c.project, "in_vault": tiers.contains_key(&c.record),
        })).collect();
        json!({"ok": true, "clients": clients, "accounts": accounts,
            "services": Service::ALL.iter().map(|s| json!({"code": s.code(), "api": s.api()})).collect::<Vec<_>>()})
    }

    fn google_client_add(&self, raw: &str) -> Value {
        if raw.len() > 64 * 1024 {
            return fail(t2("файл клиента слишком большой", "the client file is too large"));
        }
        let c = match google::parse_client_json(raw) {
            Ok(c) => c,
            Err(e) => return fail(e),
        };
        let name = google::client_record_name(&c.project);
        let desc = crate::f2!("Клиент OAuth Google («Desktop app») проекта {} — для входа xFloat в Gmail, Диск и Документы",
            "Google OAuth client (“Desktop app”) of project {} — for xFloat sign-in to Gmail, Drive and Docs", c.project);
        let r = self.google_store(&name, &c.client_id, &desc, &c.client_secret, false);
        if r.get("ok") != Some(&Value::Bool(true)) {
            crate::audit::log_detail("google_account", &name, &client_label(), false, "client");
            return r;
        }
        google::forget_secret(&name);
        let mut cfg = google::load();
        cfg.clients.retain(|x| x.record != name);
        cfg.clients.push(Client { record: name.clone(), client_id: c.client_id.clone(), project: c.project.clone() });
        if let Err(e) = google::save(&cfg) {
            return fail(e);
        }
        crate::audit::log_detail("google_account", &name, &client_label(), true,
            &crate::f2!("клиент OAuth проекта {}", "OAuth client of project {}", c.project));
        json!({"ok": true, "record": name, "project": c.project})
    }

    fn google_login_start(&self, req: &Value) -> Value {
        let cfg = google::load();
        let want = req.get("client").and_then(Value::as_str).unwrap_or("");
        let client = match cfg.clients.iter().rev().find(|c| want.is_empty() || c.record == want) {
            Some(c) => c.clone(),
            None => return fail(t2("сначала добавьте файл клиента OAuth (шаг «Файл клиента»)",
                                    "add the OAuth client file first (the “Client file” step)")),
        };
        let services: Vec<Service> = req.get("services").and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).filter_map(Service::parse).collect())
            .unwrap_or_default();
        if services.is_empty() {
            return fail(t2("отметьте хотя бы одну службу Google", "tick at least one Google service"));
        }
        // Секрет клиента — сейчас, а не после страницы Google: нет записи —
        // человеку незачем проходить согласие впустую.
        if let Err(e) = self.google_secret(&client.record) {
            return fail(e);
        }
        let l = match std::net::TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) => return fail(crate::f2!("не открыть порт для ответа Google: {e}", "cannot open a port for the Google reply: {e}")),
        };
        let port = l.local_addr().map(|a| a.port()).unwrap_or(0);
        let redirect = format!("http://127.0.0.1:{port}");
        let verifier = google::pkce_verifier();
        let state = google::new_state();
        let hint: String = req.get("hint").and_then(Value::as_str).unwrap_or("").chars().take(254).collect();
        let url = google::auth_url(&client.client_id, &redirect, &google::scopes_for(&services),
            &google::pkce_challenge(&verifier), &state, &hint);
        let id = LOGIN_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        {
            let mut q = LOGINS.lock().unwrap_or_else(|e| e.into_inner());
            let now = Self::now_secs();
            q.retain(|x| now < x.at + LOGIN_TTL + 60);
            q.push(Login { id, verifier, redirect, client, crit: req.get("crit").and_then(Value::as_bool) == Some(true),
                at: now, cancel: false, result: None });
        }
        std::thread::spawn(move || listen(l, id, state));
        json!({"ok": true, "id": id, "url": url})
    }

    /// Долгий опрос окна: браузер ещё не вернулся — `state: wait`; вернул
    /// код — служба меняет его на токены, кладёт refresh token в Vault и
    /// отвечает адресом аккаунта.
    fn google_login_wait(&self, id: u64) -> Value {
        let deadline = std::time::Instant::now() + Duration::from_secs(WAIT_SLICE);
        let mut q = LOGINS.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let Some(l) = q.iter().find(|l| l.id == id) else {
                return fail(t2("вход отменён или устарел — начните заново", "the sign-in was cancelled or expired — start again"));
            };
            if l.result.is_some() {
                break;
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return json!({"ok": true, "state": "wait"});
            }
            q = LOGIN_CV.wait_timeout(q, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        let pos = q.iter().position(|l| l.id == id).unwrap_or(0);
        let l = q.remove(pos);
        drop(q);
        let code = match l.result {
            Some(Ok(c)) => c,
            Some(Err(e)) => {
                crate::audit::log_detail("google_account", "", &client_label(), false, &e);
                return fail(e);
            }
            None => return fail("login"),
        };
        match self.google_finish(&l.client, &code, &l.verifier, &l.redirect, l.crit) {
            Ok(v) => v,
            Err(e) => {
                crate::audit::log_detail("google_account", "", &client_label(), false, &e);
                fail(e)
            }
        }
    }

    fn google_finish(&self, client: &Client, code: &str, verifier: &str, redirect: &str, crit: bool) -> Result<Value, String> {
        use google::Transport;
        let secret = self.google_secret(&client.record)?;
        let req = google::Req::new("POST", google::TOKEN_URL,
            google::Body::Form(google::form_code(&client.client_id, &secret, code, verifier, redirect)));
        let r = CURL.send(&req)?;
        let tok = google::parse_tokens(r.status, &r.body)?;
        let email = tok.email.clone().ok_or_else(|| t2(
            "Google не назвал адрес аккаунта — отметьте на странице согласия доступ к адресу почты",
            "Google did not name the account address — allow access to the email address on the consent page").to_string())?;
        let refresh = tok.refresh.clone().ok_or_else(|| t2(
            "Google не выдал постоянный вход: уберите xFloat в myaccount.google.com/permissions и войдите снова",
            "Google issued no lasting sign-in: remove xFloat at myaccount.google.com/permissions and sign in again").to_string())?;
        let services = google::services_of(&tok.scopes);
        let words: Vec<&str> = services.iter().map(|s| s.words()).collect();
        let name = google::account_record_name(&email);
        let desc = crate::f2!("Вход xFloat в Google ({}): {}", "xFloat sign-in to Google ({}): {}", email, words.join(", "));
        let r = self.google_store(&name, &email, &desc, &refresh, crit);
        if r.get("ok") != Some(&Value::Bool(true)) {
            return Err(r.get("error").and_then(Value::as_str).unwrap_or("").to_string());
        }
        google::forget_secret(&name);
        if !crit {
            google::cache_secret(&name, &refresh);
        }
        google::remember(&email, &tok.access, tok.expires_in);
        let mut cfg = google::load();
        cfg.accounts.retain(|a| a.email != email);
        cfg.accounts.push(Account { email: email.clone(), record: name, client: client.record.clone(),
            scopes: tok.scopes.clone(), added: Self::now_secs() });
        google::save(&cfg)?;
        crate::audit::log_detail("google_account", &email, &client_label(), true,
            &crate::f2!("вход: {}", "sign-in: {}", words.join(", ")));
        Ok(json!({"ok": true, "state": "done", "email": email,
            "services": services.iter().map(|s| s.code()).collect::<Vec<_>>(),
            "filters": tok.scopes.iter().any(|x| x == Service::Gmail.scopes()[1])}))
    }

    /// Убрать аккаунт: отозвать вход у Google (по возможности), стереть
    /// запись с refresh token и строку настройки.
    fn google_remove(&self, email: &str) -> Value {
        let mut cfg = google::load();
        let a = match google::find_account(&cfg, email, None) {
            Ok(a) => a,
            Err(e) => return fail(e),
        };
        let revoked = self.google_secret(&a.record).map(|t| google::revoke(&CURL, &t)).unwrap_or(false);
        let rec = a.record.clone();
        let r = self.vault_mutate(move |v, _| {
            // С надгробием: иначе синк привезёт запись обратно.
            v.bury(&rec, Self::now_secs());
            Ok(())
        });
        if r.get("ok") != Some(&Value::Bool(true)) {
            return r;
        }
        google::forget(&a.email);
        google::forget_secret(&a.record);
        cfg.accounts.retain(|x| x.email != a.email);
        if let Err(e) = google::save(&cfg) {
            return fail(e);
        }
        crate::audit::log_detail("google_account", &a.email, &client_label(), true,
            if revoked { t2("убран, вход отозван у Google", "removed, sign-in revoked at Google") }
            else { t2("убран (Google не подтвердил отзыв)", "removed (Google did not confirm the revocation)") });
        json!({"ok": true, "revoked": revoked})
    }

    /// Агент: xfloat_gmail / drive / docs / sheets / calendar.
    pub(super) fn google_mcp(&self, req: &Value, agent: &str) -> Value {
        let tool = req.get("tool").and_then(Value::as_str).unwrap_or("");
        let host = GoogleHost { d: self, client: format!("ai:{agent}") };
        crate::google_api::mcp_op(tool, req, agent, &host, &google::load())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn hit(port: u16, path: &str) -> String {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    /// Петлевой адрес: значок сайта и чужой state — мимо, код со своим
    /// state — принят, страница «можно закрыть вкладку».
    #[test]
    fn petlya_prinimaet_tolko_svoy_state() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let id = 900_001;
        LOGINS.lock().unwrap().push(Login { id, verifier: Zeroizing::new("v".into()), redirect: String::new(),
            client: Client::default(), crit: false, at: 0, cancel: false, result: None });
        let h = std::thread::spawn(move || listen(l, id, "goodstate".into()));
        assert!(hit(port, "/favicon.ico").starts_with("HTTP/1.1 404"));
        assert!(hit(port, "/?code=evil&state=badstate").starts_with("HTTP/1.1 404"));
        assert!(hit(port, "/?code=4%2Fok&state=goodstate").starts_with("HTTP/1.1 200 OK"));
        h.join().unwrap();
        let q = LOGINS.lock().unwrap();
        let got = q.iter().find(|l| l.id == id).and_then(|l| l.result.as_ref()).cloned();
        assert_eq!(got.map(|r| r.map(|c| c.to_string())), Some(Ok("4/ok".to_string())));
    }

    /// Отказ на странице Google — словами, вход окончен.
    #[test]
    fn otkaz_na_stranitse_google() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let id = 900_002;
        LOGINS.lock().unwrap().push(Login { id, verifier: Zeroizing::new("v".into()), redirect: String::new(),
            client: Client::default(), crit: false, at: 0, cancel: false, result: None });
        let h = std::thread::spawn(move || listen(l, id, "s1".into()));
        assert!(hit(port, "/?error=access_denied&state=s1").starts_with("HTTP/1.1 200 OK"));
        h.join().unwrap();
        let q = LOGINS.lock().unwrap();
        let got = q.iter().find(|l| l.id == id).and_then(|l| l.result.clone()).unwrap();
        assert!(got.is_err());
    }
}
