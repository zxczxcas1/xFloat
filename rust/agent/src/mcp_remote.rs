//! Веб, SMB и RDP для MCP — «иди на сервер, проверь» для любого типа
//! доступа, а не только SSH. Принцип тот же, что у `xfloat_ssh`: секрет
//! берём у службы и ИСПОЛЬЗУЕМ здесь, модель видит только результат.
//!
//! * `xfloat_web` — безоконный Chrome (помощник `mcp_web.js` на чистом Node,
//!   без npm). Модель открывает страницы, жмёт, заполняет поля; вход по
//!   записи делаем мы. Пароль вводится ТОЛЬКО на адрес самой записи:
//!   попросить ввести его на чужой сайт нельзя — откажет помощник.
//! * `xfloat_smb` — smbclient, пароль в окружении `PASSWD` (не в аргументах).
//! * `xfloat_rdp` — `check`: FreeRDP `+auth-only` (пароль на stdin);
//!   `run`: PowerShell по WinRM (pywinrm, пароль на stdin).
//!
//! Программ, которых нет, не ставим сами — говорим, чем поставить.

use super::{clean, confined, fail, ok, record_meta, report, secret, totp_code};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const WEB_JS: &str = include_str!("mcp_web.js");
const WINRM_PY: &str = r#"
import json, sys, warnings
warnings.filterwarnings("ignore")
try:
    import winrm
except ImportError:
    print(json.dumps({"ok": False, "error": "pywinrm module missing: python3 -m pip install --user pywinrm"})); sys.exit(0)
a = json.loads(sys.stdin.read())
try:
    s = winrm.Session(a["endpoint"], auth=(a["user"], a["pass"]), transport=a.get("transport", "ntlm"),
                      server_cert_validation="ignore", read_timeout_sec=a["timeout"] + 10,
                      operation_timeout_sec=a["timeout"])
    r = s.run_ps(a["command"])
    print(json.dumps({"ok": True, "code": r.status_code,
                      "out": r.std_out.decode("utf-8", "replace"), "err": r.std_err.decode("utf-8", "replace")}))
except Exception as e:
    print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}))
"#;

// ── общее ────────────────────────────────────────────────────────────────

/// Найти программу: в PATH и в обычных местах Homebrew/Linux. MCP-клиент
/// запускает нас часто с урезанным PATH — без /opt/homebrew/bin.
pub fn find_bin(names: &[&str]) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    for d in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/snap/bin"] {
        dirs.push(PathBuf::from(d));
    }
    for n in names {
        for d in &dirs {
            let p = d.join(n);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Вход из записи: адрес, логин и id доступа (для правильного пароля).
struct Way {
    addr: String,
    user: String,
    access: Option<String>,
}

/// Выбрать доступ карточки: по id, иначе первый подходящего типа, иначе
/// поля самой записи (старый формат без доступов).
fn pick(record: &str, access: Option<&str>, kinds: &[&str]) -> Result<Way, String> {
    let meta = record_meta(record)?;
    let creds = meta["creds"].as_array().cloned().unwrap_or_default();
    let found = match access {
        Some(id) => Some(
            creds
                .iter()
                .find(|c| c["id"].as_str() == Some(id))
                .cloned()
                .ok_or_else(|| "такого доступа у записи нет".to_string())?,
        ),
        None => creds
            .iter()
            .find(|c| kinds.contains(&c["kind"].as_str().unwrap_or("")))
            .cloned(),
    };
    let rec_addr = meta["addr"].as_str().unwrap_or("").to_string();
    let rec_user = meta["username"].as_str().unwrap_or("").to_string();
    Ok(match found {
        Some(c) => {
            let a = c["addr"].as_str().unwrap_or("");
            Way {
                addr: if a.is_empty() { rec_addr } else { a.to_string() },
                user: c["username"].as_str().unwrap_or("").to_string(),
                access: c["id"].as_str().map(str::to_string),
            }
        }
        None => Way { addr: rec_addr, user: rec_user, access: None },
    })
}

/// Хост и порт из адреса любого вида: схема, логин@, путь — отбрасываем.
pub fn host_port(addr: &str, default_port: u16) -> Option<(String, u16)> {
    let mut a = addr.trim().replace('\\', "/");
    if let Some(i) = a.find("://") {
        a = a[i + 3..].to_string();
    }
    let a = a.trim_start_matches('/');
    let hp = a.split('/').next().unwrap_or("");
    let hp = hp.rsplit_once('@').map(|(_, h)| h).unwrap_or(hp);
    let (h, p) = match hp.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h, p.parse().unwrap_or(default_port))
        }
        _ => (hp, default_port),
    };
    if h.is_empty() {
        None
    } else {
        Some((h.to_string(), p))
    }
}

/// Адрес из своей сети: частный/локальный IP, имя без точки, .local,
/// .lan, .home, .internal, .home.arpa. Для них допустим самоподписанный
/// сертификат (insecure_tls) при вводе пароля записи.
fn local_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local(),
            std::net::IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00
                || (v.segments()[0] & 0xffc0) == 0xfe80,
        };
    }
    !h.contains('.')
        || [".local", ".lan", ".home", ".internal", ".home.arpa", ".localhost"].iter().any(|s| h.ends_with(s))
}

/// «ДОМЕН\логин» → (домен, логин). user@realm оставляем как есть.
fn split_domain(user: &str) -> (Option<String>, String) {
    match user.split_once('\\') {
        Some((d, u)) if !d.is_empty() => (Some(d.to_string()), u.to_string()),
        _ => (None, user.to_string()),
    }
}

/// Запустить с данными на stdin, дождаться с пределом. stdin — для
/// секретов: аргументы видны всей системе в ps, окружение — тоже соседям.
fn run_stdin(mut cmd: Command, input: &[u8], timeout: u64) -> Result<(Option<i32>, String, String), String> {
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("не запустилось: {e}"))?;
    if let Some(mut si) = child.stdin.take() {
        let _ = si.write_all(input);
    }
    let mut so = child.stdout.take();
    let mut se = child.stderr.take();
    let t_out = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(s) = so.as_mut() {
            let _ = s.read_to_end(&mut b);
        }
        b
    });
    let t_err = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(s) = se.as_mut() {
            let _ = s.read_to_end(&mut b);
        }
        b
    });
    let start = Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code(),
            Ok(None) if start.elapsed() > Duration::from_secs(timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("прервано по пределу {timeout} с"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    };
    Ok((
        code,
        String::from_utf8_lossy(&t_out.join().unwrap_or_default()).into_owned(),
        String::from_utf8_lossy(&t_err.join().unwrap_or_default()).into_owned(),
    ))
}

// ── веб ──────────────────────────────────────────────────────────────────

/// Профиль Chrome этой сессии MCP: свой на процесс, удаляется на выходе.
/// Куки входа живут только пока жив сеанс Claude.
fn web_dir() -> &'static PathBuf {
    static D: OnceLock<PathBuf> = OnceLock::new();
    D.get_or_init(|| std::env::temp_dir().join(format!("xfloat-mcp-web-{}", std::process::id())))
}

fn chrome_bin() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("XFLOAT_CHROME").map(PathBuf::from).filter(|p| p.is_file()) {
        return Some(p);
    }
    let mac = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    ];
    for p in mac {
        if Path::new(p).is_file() {
            return Some(PathBuf::from(p));
        }
    }
    find_bin(&["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"])
}

fn web_call(mut input: Value, timeout: u64) -> Result<Value, String> {
    let node = find_bin(&["node", "nodejs"]).ok_or("нет Node.js (нужен 18+): brew install node / dnf install nodejs")?;
    let chrome = chrome_bin().ok_or("нет Chrome/Chromium: поставьте Google Chrome или задайте XFLOAT_CHROME")?;
    let dir = web_dir();
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let js = dir.with_extension("js");
    std::fs::write(&js, WEB_JS).map_err(|e| e.to_string())?;
    input["chrome"] = json!(chrome.to_string_lossy());
    input["profile"] = json!(dir.join("profile").to_string_lossy());
    let mut c = Command::new(node);
    c.arg(&js);
    let (_, out, err) = run_stdin(c, input.to_string().as_bytes(), timeout)?;
    serde_json::from_str(out.trim()).map_err(|_| format!("помощник браузера ответил не JSON: {}", err.trim()))
}

/// Закрыть браузер сессии (на выходе MCP и по action=close).
pub fn web_close() {
    if web_dir().exists() {
        let _ = web_call(json!({"action": "close"}), 15);
        let _ = std::fs::remove_dir_all(web_dir());
        let _ = std::fs::remove_file(web_dir().with_extension("js"));
    }
}

pub fn web(a: &Value) -> Value {
    let s = |k: &str| a.get(k).and_then(Value::as_str).map(str::to_string);
    let action = s("action").unwrap_or_else(|| "open".into());
    let timeout = a.get("timeout_sec").and_then(Value::as_u64).unwrap_or(60).clamp(5, 600);
    if action == "close" {
        web_close();
        return ok("Браузер сессии закрыт, куки и профиль удалены.".into());
    }
    let mut input = json!({
        "action": action,
        "insecure": a.get("insecure_tls").and_then(Value::as_bool) == Some(true),
    });
    for k in ["target", "value", "js"] {
        if let Some(v) = s(k) {
            input[k] = json!(v);
        }
    }
    if a.get("submit").and_then(Value::as_bool) == Some(true) {
        input["submit"] = json!(true);
    }
    let mut url = s("url");
    // Только веб-адреса: javascript:/data:/file: в Page.navigate — это
    // тот же eval в обход правил помощника.
    if let Some(u) = &url {
        let low = u.trim().to_ascii_lowercase();
        if !(low.starts_with("https://") || low.starts_with("http://") || low == "about:blank") {
            return fail("url — только http:// или https://".into());
        }
    }
    let mut secrets: Vec<(String, String)> = Vec::new();
    if let Some(rec) = s("record") {
        let way = match pick(&rec, s("access").as_deref(), &["web"]) {
            Ok(w) => w,
            Err(e) => return fail(e),
        };
        let Some((host, _)) = host_port(&way.addr, 443) else {
            return fail(format!("у записи «{rec}» нет адреса сайта"));
        };
        let pass = match secret(&rec, way.access.as_deref()) {
            Ok(p) => p,
            Err(e) => return fail(e),
        };
        // Пустой пароль — входить нечем: форма уйдёт пустой, а ответ
        // выглядел бы как успех. Говорим прямо.
        if pass.is_empty() && (action == "login" || s("value").is_some_and(|v| v == "{{password}}")) {
            return fail(crate::f2!("в записи «{rec}» нет пароля — впишите его в приложении", "record «{rec}» has no password — add it in the app"));
        }
        secrets.push((rec.clone(), pass.clone()));
        input["allow_host"] = json!(host);
        // Схема и порт — из адреса записи: https, если запись не говорит
        // http:// явно; порт сверяется, если он в записи указан.
        input["allow_scheme"] = json!(if way.addr.trim().to_ascii_lowercase().starts_with("http://") { "http" } else { "https" });
        if let Some((_, p)) = host_port(&way.addr, 0).filter(|(_, p)| *p != 0) {
            input["allow_port"] = json!(p);
        }
        // Самоподписанный сертификат — только для своего сервера в своей
        // сети. На публичном адресе это просьба отдать пароль тому, кто
        // встал посередине.
        if input["insecure"] == json!(true) && !local_host(&host) {
            return fail(crate::f2!(
                "insecure_tls с паролем записи — только для своего сервера в локальной сети, а «{host}» — публичный адрес",
                "insecure_tls with a record password is only for your own server on a local network, and “{host}” is public"));
        }
        input["user"] = json!(way.user);
        // Пароль помощнику — только там, где он вводится: login и
        // fill {{password}}. На eval/open/click его в помощнике нет вовсе.
        if action == "login" || s("value").as_deref() == Some("{{password}}") {
            input["pass"] = json!(pass);
        }
        if url.is_none() && action == "login" {
            url = Some(if way.addr.contains("://") { way.addr.clone() } else { format!("https://{}", way.addr) });
        }
        // Код 2FA: fill {{totp}} — всегда; login — если он есть в записи
        // (по метаданным: критичную не будим PIN-ом зря).
        let want_code = s("value").as_deref() == Some("{{totp}}");
        if want_code || (action == "login" && has_totp(&rec, way.access.as_deref())) {
            match totp_code(&rec, way.access.as_deref(), &host) {
                Ok(Some((code, next, left))) => {
                    input["totp"] = json!(code);
                    input["totp_next"] = json!(next);
                    input["totp_left"] = json!(left);
                    input["totp_at"] = json!(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64).unwrap_or(0));
                    secrets.push((rec.clone(), code));
                    secrets.push((rec.clone(), next));
                }
                Ok(None) if want_code => return fail(crate::f2!(
                    "у записи «{rec}» нет кода 2FA — владелец добавляет его в карточке входа",
                    "record «{rec}» has no 2FA code — the owner adds it in the login card")),
                Ok(None) => {}
                Err(e) => return fail(e),
            }
        }
    } else if action == "login" || s("value").is_some_and(|v| v.starts_with("{{")) {
        return fail("для входа нужна record — логин и пароль берутся из неё".into());
    }
    if let Some(u) = url {
        input["url"] = json!(u);
    }
    if a.get("screenshot").and_then(Value::as_bool) == Some(true) || action == "screenshot" {
        let p = std::env::temp_dir().join(format!(
            "xfloat-web-{}.png",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
        ));
        input["shot"] = json!(p.to_string_lossy());
    }
    let r = match web_call(input, timeout) {
        Ok(r) => r,
        Err(e) => return fail(format!("xfloat_web: {e}")),
    };
    if r["ok"].as_bool() != Some(true) {
        return fail(clean(&format!("xfloat_web: {}", r["error"].as_str().unwrap_or("?")), &secrets));
    }
    let mut t = String::new();
    for d in r["did"].as_array().cloned().unwrap_or_default() {
        t.push_str(&format!("✓ {}\n", d.as_str().unwrap_or("")));
    }
    t.push_str(&format!("URL: {}\nЗаголовок: {}\n", r["url"].as_str().unwrap_or(""), r["title"].as_str().unwrap_or("")));
    if let Some(p) = r["shot"].as_str() {
        t.push_str(&format!("Снимок экрана: {p}\n"));
    }
    if !r["result"].is_null() {
        t.push_str(&format!("Результат: {}\n", r["result"]));
    }
    t.push_str("--- текст страницы ---\n");
    t.push_str(r["text"].as_str().unwrap_or(""));
    let els = r["elements"].as_array().cloned().unwrap_or_default();
    if !els.is_empty() {
        t.push_str("\n--- элементы (target = номер) ---\n");
        for e in els {
            let g = |k: &str| e[k].as_str().unwrap_or("").to_string();
            let mut line = format!("[{}] {}", e["i"], g("tag"));
            if !g("text").is_empty() {
                line.push_str(&format!(" «{}»", g("text")));
            }
            if !g("label").is_empty() && g("label") != g("text") {
                line.push_str(&format!(" ({})", g("label")));
            }
            if !g("href").is_empty() {
                line.push_str(&format!(" → {}", g("href")));
            }
            t.push_str(&line);
            t.push('\n');
        }
    }
    ok(clean(&t, &secrets))
}

/// Есть ли у входа (или карточки) код 2FA — по метаданным записи.
fn has_totp(rec: &str, access: Option<&str>) -> bool {
    let Ok(meta) = record_meta(rec) else { return false };
    let acc = access.and_then(|id| meta["creds"].as_array()?.iter().find(|c| c["id"].as_str() == Some(id)).cloned());
    acc.is_some_and(|c| c["totp"].as_bool() == Some(true)) || meta["totp"].as_bool() == Some(true)
}

// ── SMB ──────────────────────────────────────────────────────────────────

/// Разобрать адрес шары: smb://host[:port]/share/path, \\host\share\path,
/// host/share. Возвращает (хост, порт, шара, путь внутри).
fn smb_target(addr: &str) -> Option<(String, u16, String, String)> {
    let mut a = addr.trim().replace('\\', "/");
    if let Some(i) = a.find("://") {
        a = a[i + 3..].to_string();
    }
    let a = a.trim_start_matches('/');
    let mut parts = a.splitn(3, '/');
    let hp = parts.next().unwrap_or("");
    let (host, port) = host_port(hp, 445)?;
    let share = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").trim_end_matches('/').to_string();
    Some((host, port, share, path))
}

pub fn smb(a: &Value) -> Value {
    let s = |k: &str| a.get(k).and_then(Value::as_str).map(str::to_string);
    let Some(rec) = s("record") else {
        return fail("нужна record".into());
    };
    let timeout = a.get("timeout_sec").and_then(Value::as_u64).unwrap_or(120).clamp(1, 1800);
    #[cfg(not(windows))]
    let Some(bin) = find_bin(&["smbclient"]) else {
        return fail("нет smbclient: brew install samba / dnf install samba-client".into());
    };
    let way = match pick(&rec, s("access").as_deref(), &["smb"]) {
        Ok(w) => w,
        Err(e) => return fail(e),
    };
    let Some((host, port, share0, path0)) = smb_target(&way.addr) else {
        return fail(format!("у записи «{rec}» нет адреса шары (smb://хост/шара)"));
    };
    let share = s("share").filter(|x| !x.is_empty()).unwrap_or(share0);
    let path = s("path").unwrap_or(path0);
    let pass = match secret(&rec, way.access.as_deref()) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let user = if way.user.is_empty() { "guest".to_string() } else { way.user.clone() };
    let cmd = s("command").unwrap_or_else(|| "ls".into());
    #[cfg(windows)]
    return smb_windows(&host, port, &share, &path, &user, rec, pass, &cmd, timeout);
    #[cfg(not(windows))]
    return smb_unix(&bin, &host, port, &share, &path, &user, rec, pass, &cmd, timeout);
}

/// Windows: smbclient там нет — SMB умеет сама система. Шару подключаем
/// на время команды (New-PSDrive с учётными данными записи, пароль — в
/// окружении, как у smbclient), команды smbclient переводим в PowerShell
/// (`smb_ps`). Локального shell (`!`) нет вовсе. Запуск — в задании
/// Windows, как всё, что пишет модель (mcp::run_raw).
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn smb_windows(host: &str, port: u16, share: &str, path: &str, user: &str, rec: String, pass: String,
               cmd: &str, timeout: u64) -> Value {
    if share.is_empty() {
        return fail(format!("укажите share: список шар сервера {host} на Windows не показываем"));
    }
    if port != 445 {
        return fail(format!("порт {port}: SMB Windows ходит только на 445"));
    }
    let script = match smb_ps(host, share, path, user, cmd) {
        Ok(x) => x,
        Err(e) => return fail(e),
    };
    let enc = match super::ps_encoded(&super::ps_script(&script)) {
        Ok(x) => x,
        Err(e) => return fail(e),
    };
    let mut c = match confined(&super::powershell_exe()) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    c.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"])
        .arg(enc)
        .env("PASSWD", &pass);
    let what = format!("SMB \\\\{host}\\{share}{} ({user}): {cmd}", if path.is_empty() { String::new() } else { format!(" в {path}") });
    report(&what, c, timeout, &[(rec, pass)])
}

#[cfg(not(windows))]
#[allow(clippy::too_many_arguments)]
fn smb_unix(bin: &Path, host: &str, port: u16, share: &str, path: &str, user: &str, rec: String, pass: String,
            cmd: &str, timeout: u64) -> Value {
    // Команды smbclient пишет модель, а у smbclient есть `!` — локальный
    // shell, и `put` читает любой локальный файл. Поэтому — в песочнице
    // (см. mcp::confined): каталог службы ей не виден.
    let mut c = match confined(&bin.to_string_lossy()) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    c.env("PASSWD", &pass).arg("-U").arg(user).arg("-p").arg(port.to_string());
    let what = if share.is_empty() {
        // Шара не указана — показываем, какие есть.
        c.arg("-L").arg(format!("//{host}"));
        format!("smbclient -L //{host} ({user})")
    } else {
        c.arg(format!("//{host}/{share}"));
        if !path.is_empty() {
            c.arg("-D").arg(path);
        }
        c.arg("-c").arg(cmd);
        format!("smbclient //{host}/{share}{} ({user}): {cmd}", if path.is_empty() { String::new() } else { format!(" в {path}") })
    };
    report(&what, c, timeout, &[(rec, pass)])
}

/// Слова команды smbclient: пробелы делят, двойные кавычки держат вместе.
#[cfg_attr(not(windows), allow(dead_code))]
fn smb_words(c: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    for ch in c.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

/// Строка PowerShell в одинарных кавычках: внутри ничего не раскрывается,
/// сама кавычка удваивается.
#[cfg_attr(not(windows), allow(dead_code))]
fn ps_q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Команды smbclient (`ls; cd x; get f C:\\tmp\\f`) → сценарий PowerShell
/// над шарой, подключённой как диск `XFSMB:`. Пути на шаре — относительно
/// текущей папки шары (косые любые), локальные — относительно папки, где
/// запущена команда. Неизвестное и `!` — отказ ДО запуска: модель не
/// получает ни локального shell, ни «почти smbclient».
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn smb_ps(host: &str, share: &str, path: &str, user: &str, cmds: &str) -> Result<String, String> {
    let bad = |x: &str| x.is_empty() || x.contains(['\\', '/', '\'', '"', '\n', '\r', '`', '$']);
    if bad(host) || bad(share) {
        return Err(format!("адрес шары «{host}/{share}» с недопустимыми символами"));
    }
    let remote = |p: &str| ps_q(&p.replace('/', "\\"));
    let local = |p: &str| format!("([System.IO.Path]::GetFullPath([System.IO.Path]::Combine($here, {})))", ps_q(p));
    let mut body = String::new();
    for raw in cmds.split(';') {
        let w = smb_words(raw.trim());
        let Some(verb) = w.first() else { continue };
        if verb.starts_with('!') {
            return Err("«!» (локальный shell) в xfloat_smb на Windows не поддерживается".into());
        }
        let arg = |i: usize| w.get(i).map(String::as_str);
        let line = match (verb.to_lowercase().as_str(), arg(1), arg(2)) {
            ("ls" | "dir", m, None) => format!(
                "Get-ChildItem -Force -Path {} | Format-Table Mode, LastWriteTime, Length, Name -AutoSize | Out-String -Width 220",
                remote(m.unwrap_or("*"))),
            ("cd", Some(d), None) => format!("Set-Location -LiteralPath {}", remote(d)),
            ("cd", None, None) => "Set-Location -LiteralPath 'XFSMB:\\'".into(),
            ("pwd", None, None) => format!(
                "'{}' + ((Get-Location).Path -replace '^XFSMB:', '')", format_args!("\\\\{host}\\{share}")),
            ("get", Some(r), l) => {
                let leaf = r.replace('/', "\\").rsplit('\\').next().unwrap_or(r).to_string();
                let dst = local(l.unwrap_or(&leaf));
                format!("Copy-Item -LiteralPath {} -Destination {dst}; 'get ' + {} + ' -> ' + {dst}",
                    remote(r), remote(r))
            }
            ("put", Some(l), r) => {
                let leaf = l.replace('/', "\\").rsplit('\\').next().unwrap_or(l).to_string();
                let dst = r.map(|x| x.to_string()).unwrap_or(leaf);
                format!("Copy-Item -LiteralPath {} -Destination {}; 'put -> ' + {}",
                    local(l), remote(&dst), remote(&dst))
            }
            ("mkdir" | "md", Some(d), None) => format!("New-Item -ItemType Directory -Path {} | Out-Null; 'mkdir ' + {}",
                remote(d), remote(d)),
            ("rm" | "del", Some(m), None) => format!("Get-ChildItem -Force -File -Path {} | Remove-Item -Force -Verbose 4>&1",
                remote(m)),
            ("rmdir" | "rd", Some(d), None) => format!("Remove-Item -LiteralPath {}; 'rmdir ' + {}",
                remote(d), remote(d)),
            _ => return Err(format!(
                "команда «{}» не поддерживается на Windows (есть: ls, cd, pwd, get, put, mkdir, rm, rmdir)",
                raw.trim())),
        };
        body.push_str("  ");
        body.push_str(&line);
        body.push('\n');
    }
    if body.is_empty() {
        body.push_str("  Get-ChildItem -Force | Format-Table Mode, LastWriteTime, Length, Name -AutoSize | Out-String -Width 220\n");
    }
    let start = if path.is_empty() { String::new() } else {
        format!("  Set-Location -LiteralPath {}\n", remote(path))
    };
    Ok(format!(
        "$ErrorActionPreference = 'Stop'\n\
         $here = (Get-Location).Path\n\
         $sec = ConvertTo-SecureString $env:PASSWD -AsPlainText -Force\n\
         Remove-Item Env:PASSWD\n\
         $cred = New-Object System.Management.Automation.PSCredential({}, $sec)\n\
         New-PSDrive -Name XFSMB -PSProvider FileSystem -Root {} -Credential $cred -Scope Script | Out-Null\n\
         try {{\n\
           Set-Location -LiteralPath 'XFSMB:\\'\n\
         {start}{body}\
         }} finally {{\n\
           Set-Location -LiteralPath $here\n\
           Remove-PSDrive -Name XFSMB -Force -ErrorAction SilentlyContinue\n\
         }}\n",
        ps_q(user), ps_q(&format!("\\\\{host}\\{share}"))))
}

// ── RDP / Windows ────────────────────────────────────────────────────────

pub fn rdp(a: &Value) -> Value {
    let s = |k: &str| a.get(k).and_then(Value::as_str).map(str::to_string);
    let Some(rec) = s("record") else {
        return fail("нужна record".into());
    };
    let action = s("action").unwrap_or_else(|| "check".into());
    let timeout = a.get("timeout_sec").and_then(Value::as_u64).unwrap_or(60).clamp(5, 1800);
    let way = match pick(&rec, s("access").as_deref(), &["rdp"]) {
        Ok(w) => w,
        Err(e) => return fail(e),
    };
    let Some((host, rdp_port)) = host_port(&way.addr, 3389) else {
        return fail(format!("у записи «{rec}» нет адреса"));
    };
    let pass = match secret(&rec, way.access.as_deref()) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let secrets = [(rec.clone(), pass.clone())];
    let (domain, user) = split_domain(&way.user);
    match action.as_str() {
        "check" => {
            let Some(bin) = find_bin(&["xfreerdp3", "xfreerdp", "sdl-freerdp3", "sdl-freerdp"]) else {
                return fail("нет FreeRDP: brew install freerdp / dnf install freerdp".into());
            };
            let mut c = Command::new(bin);
            c.arg(format!("/v:{host}:{rdp_port}"))
                .arg(format!("/u:{user}"))
                .arg("/cert:ignore")
                .arg("+auth-only")
                .arg("/from-stdin:force")
                .arg(format!("/timeout:{}", (timeout.min(60) * 1000)));
            if let Some(d) = &domain {
                c.arg(format!("/d:{d}"));
            }
            let what = format!("RDP {}@{host}:{rdp_port} — проверка входа", way.user);
            match run_stdin(c, format!("{pass}\n").as_bytes(), timeout) {
                Ok((code, out, err)) => {
                    let log = clean(&format!("{out}\n{err}"), &secrets);
                    let tail: String = log.lines().rev().take(12).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
                    if code == Some(0) {
                        ok(format!("{what}: вход ПРИНЯТ (логин и пароль верные)."))
                    } else {
                        let why = if log.contains("LOGON_FAILURE") || log.contains("ERRCONNECT_LOGON_FAILURE") {
                            "логин или пароль не подходят"
                        } else if log.contains("CONNECT_TRANSPORT_FAILED") || log.contains("connect") && log.contains("fail") {
                            "сервер недоступен отсюда (сеть, VPN, фаервол)"
                        } else {
                            "отказ — подробности ниже"
                        };
                        fail(format!("{what}: {why} (код {}).\n{tail}", code.map(|c| c.to_string()).unwrap_or("—".into())))
                    }
                }
                Err(e) => fail(format!("{what}: {e}")),
            }
        }
        "run" => {
            let Some(cmd) = s("command") else {
                return fail("для run нужна command (PowerShell)".into());
            };
            let Some(py) = find_bin(&["python3"]) else {
                return fail("нет python3".into());
            };
            let https = a.get("https").and_then(Value::as_bool) == Some(true);
            let wport = a.get("winrm_port").and_then(Value::as_u64).unwrap_or(if https { 5986 } else { 5985 });
            let endpoint = format!("{}://{host}:{wport}/wsman", if https { "https" } else { "http" });
            let input = json!({"endpoint": endpoint, "user": way.user, "pass": pass, "command": cmd,
                "transport": s("transport").unwrap_or_else(|| "ntlm".into()), "timeout": timeout});
            let mut c = Command::new(py);
            c.arg("-c").arg(WINRM_PY);
            let what = format!("PowerShell через WinRM {}@{endpoint}", way.user);
            match run_stdin(c, input.to_string().as_bytes(), timeout + 15) {
                Ok((_, out, err)) => {
                    let r: Value = serde_json::from_str(out.trim()).unwrap_or(json!({"ok": false, "error": err}));
                    if r["ok"].as_bool() != Some(true) {
                        let e = r["error"].as_str().unwrap_or("").to_string();
                        let hint = if e.contains("Connection") || e.contains("timed out") || e.contains("refused") {
                            "\nWinRM отсюда недоступен (порт 5985/5986 закрыт или сервер вне сети). Если на Windows есть OpenSSH — xfloat_ssh."
                        } else if e.contains("401") || e.contains("Unauthorized") || e.contains("InvalidCredentials") {
                            "\nЛогин или пароль не подходят для WinRM (или учётке не разрешён удалённый PowerShell)."
                        } else {
                            ""
                        };
                        return fail(clean(&format!("{what}: {e}{hint}"), &secrets));
                    }
                    let mut t = format!("{what}\nкод выхода: {}", r["code"]);
                    let o = clean(r["out"].as_str().unwrap_or(""), &secrets);
                    let e = clean(r["err"].as_str().unwrap_or(""), &secrets);
                    if !o.is_empty() {
                        t.push_str(&format!("\n--- stdout ---\n{o}"));
                    }
                    if !e.is_empty() {
                        t.push_str(&format!("\n--- stderr ---\n{e}"));
                    }
                    if r["code"].as_i64() == Some(0) { ok(t) } else { fail(t) }
                }
                Err(e) => fail(format!("{what}: {e}")),
            }
        }
        _ => fail("action: check (проверить вход) или run (PowerShell по WinRM)".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smb_slova_i_kavychki() {
        assert_eq!(smb_words(r#"get "Мои документы/a b.txt" C:\tmp\x"#),
                   vec!["get", "Мои документы/a b.txt", r"C:\tmp\x"]);
        assert_eq!(smb_words("  ls  "), vec!["ls"]);
        assert_eq!(smb_words(r#"cd """#), vec!["cd", ""]);
    }

    #[test]
    fn smb_windows_scenariy() {
        let s = smb_ps("nas.lan", "docs", "Отчёты/2026", r"DOM\it'user", "ls *.pdf; cd sub; get \"a'b.txt\"; put C:\\tmp\\x.txt; mkdir new; rm *.tmp; rmdir old; pwd").unwrap();
        // Логин и пути — в одинарных кавычках PowerShell, кавычка удвоена.
        assert!(s.contains(r"PSCredential('DOM\it''user', $sec)"), "{s}");
        assert!(s.contains(r"-Root '\\nas.lan\docs'"), "{s}");
        assert!(s.contains(r"Set-Location -LiteralPath 'Отчёты\2026'"), "{s}");
        assert!(s.contains("Get-ChildItem -Force -Path '*.pdf'"), "{s}");
        assert!(s.contains("Copy-Item -LiteralPath 'a''b.txt' -Destination ([System.IO.Path]::GetFullPath([System.IO.Path]::Combine($here, 'a''b.txt')))"), "{s}");
        assert!(s.contains(r"Combine($here, 'C:\tmp\x.txt'))) -Destination 'x.txt'"), "{s}");
        assert!(s.contains("Remove-PSDrive -Name XFSMB"), "{s}");
        // Пароль — только из окружения, и оно сразу чистится.
        assert!(s.contains("$env:PASSWD") && s.contains("Remove-Item Env:PASSWD"));
        // По умолчанию — ls.
        assert!(smb_ps("h", "s", "", "u", "").unwrap().contains("Get-ChildItem -Force |"));
    }

    #[test]
    fn smb_windows_otkazy() {
        assert!(smb_ps("h", "s", "", "u", "!whoami").is_err(), "локальный shell");
        assert!(smb_ps("h", "s", "", "u", "ls; lcd C:\\").is_err(), "неизвестная");
        assert!(smb_ps("h", "s", "", "u", "get").is_err(), "без файла");
        assert!(smb_ps("h'x", "s", "", "u", "ls").is_err());
        assert!(smb_ps("h", "s$", "", "u", "ls").is_err());
        assert!(smb_ps("h", "", "", "u", "ls").is_err());
    }

    #[test]
    fn adresa_razbirayutsya() {
        assert_eq!(host_port("203.0.113.60:9217", 3389), Some(("203.0.113.60".into(), 9217)));
        assert_eq!(host_port("rdp://adm@10.0.0.44", 3389), Some(("10.0.0.44".into(), 3389)));
        assert_eq!(host_port("https://gate.lab.example/admin", 443), Some(("gate.lab.example".into(), 443)));
        assert_eq!(host_port("", 22), None);
        assert_eq!(smb_target("smb://nas.local/Docs/2026"), Some(("nas.local".into(), 445, "Docs".into(), "2026".into())));
        assert_eq!(smb_target(r"\\192.0.2.5\share"), Some(("192.0.2.5".into(), 445, "share".into(), String::new())));
        assert_eq!(smb_target("nas.local"), Some(("nas.local".into(), 445, String::new(), String::new())));
        assert_eq!(split_domain(r"LAB\adm3"), (Some("LAB".into()), "adm3".into()));
        assert_eq!(split_domain("adm3@lab.example"), (None, "adm3@lab.example".into()));
    }

    #[test]
    fn samopodpisannyy_tolko_v_svoey_seti() {
        for h in ["10.0.0.105", "192.168.1.1", "172.16.0.9", "127.0.0.1", "nas", "pve.local",
                  "router.lan", "fd00::1", "[fe80::1]"] {
            assert!(local_host(h), "{h}");
        }
        for h in ["gate.lab.example", "8.8.8.8", "example.com", "2001:4860::1"] {
            assert!(!local_host(h), "{h}");
        }
    }
}
