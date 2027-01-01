
use crate::tg_files::TgFile;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::{c_char, c_int, CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use crate::daemon::t2;

// ───────────────────────── библиотека ─────────────────────────

type CreateFn = unsafe extern "C" fn() -> c_int;
type SendFn = unsafe extern "C" fn(c_int, *const c_char);
type ReceiveFn = unsafe extern "C" fn(f64) -> *const c_char;
type ExecuteFn = unsafe extern "C" fn(*const c_char) -> *const c_char;

struct Td {
    create: CreateFn,
    send: SendFn,
    receive: ReceiveFn,
}

#[cfg(target_os = "macos")]
const LIB_NAME: &str = "libtdjson.dylib";
#[cfg(all(unix, not(target_os = "macos")))]
const LIB_NAME: &str = "libtdjson.so";
#[cfg(windows)]
const LIB_NAME: &str = "tdjson.dll";

/// Где искать libtdjson. Переменная `XFLOAT_TDJSON` — для сборки и
/// проверок: точный путь к библиотеке.
fn lib_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    // Точный путь из окружения — только в отладочной сборке: в боевой это
    // был бы способ подсунуть службе любую библиотеку.
    #[cfg(debug_assertions)]
    if let Ok(p) = std::env::var("XFLOAT_TDJSON") {
        if !p.is_empty() {
            out.push(PathBuf::from(p));
        }
    }
    // Пакет приложения: …/xFloat.app/Contents/{MacOS|Resources|…}/agent →
    // …/Contents/Frameworks/libtdjson.dylib.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(contents) = exe.ancestors().find(|a| a.file_name().is_some_and(|n| n == "Contents")) {
            out.push(contents.join("Frameworks").join(LIB_NAME));
        }
    }
    // На маке — только своя копия из пакета: служба грузит лишь
    // библиотеки, подписанные её же сертификатом (см. codesign.rs), а
    // brew-сборка подписана не нами. На Linux — системный пакет tdlib.
    //
    // Своя копия из пакета (/opt/xfloat/lib) — первой: её собирает наш
    // конвейер под ту версию TDLib, с которой служба проверена, а
    // системный пакет tdlib есть не в каждом дистрибутиве и не той версии.
    #[cfg(all(unix, not(target_os = "macos")))]
    for d in ["/opt/xfloat/lib", "/usr/local/lib", "/usr/lib", "/usr/lib/x86_64-linux-gnu", "/usr/lib64"] {
        out.push(PathBuf::from(d).join(LIB_NAME));
    }
    // Windows: рядом с exe службы — туда кладёт установщик. Каталог
    // установки пользовательский (%LOCALAPPDATA%\Programs\xFloat); перед
    // загрузкой файл сверяется с отпечатком сборки (verify_dlls), но
    // программа того же пользователя может переписать и сам список —
    //.
    #[cfg(windows)]
    if let Some(d) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf())) {
        out.push(d.join(LIB_NAME));
    }
    out
}

fn not_installed() -> String {
    if cfg!(target_os = "macos") {
        t2("TDLib не установлен: brew install tdlib", "TDLib is not installed: brew install tdlib").into()
    } else if cfg!(windows) {
        t2("TDLib не найден: нужна tdjson.dll рядом с xfloat-agent.exe (сборка без Telegram)",
           "TDLib is not found: tdjson.dll is required next to xfloat-agent.exe (a build without Telegram)").into()
    } else {
        t2("TDLib не установлен: нужна библиотека libtdjson.so (пакет tdlib)",
           "TDLib is not installed: libtdjson.so is required (the tdlib package)").into()
    }
}

/// Библиотека грузится один раз и живёт до конца процесса: TDLib держит
/// свои потоки, выгружать её из-под них нельзя. Неудача НЕ запоминается —
/// поставил человек tdlib, и следующий вызов её найдёт без перезапуска.
static TD: Mutex<Option<&'static Td>> = Mutex::new(None);

fn td() -> Result<&'static Td, String> {
    let mut slot = TD.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(t) = *slot {
        return Ok(t);
    }
    let path = lib_candidates().into_iter().find(|p| p.exists()).ok_or_else(not_installed)?;
    // Библиотека и её соседи (OpenSSL) — только с нашей подписью: проверку
    // библиотек система для службы отключила ради TDLib, делаем её сами.
    #[cfg(target_os = "macos")]
    {
        let dir = path.parent().map(PathBuf::from).unwrap_or_default();
        let mut libs = vec![path.clone()];
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if (n.starts_with("libssl.") || n.starts_with("libcrypto.")) && n.ends_with(".dylib") {
                    libs.push(e.path());
                }
            }
        }
        for l in &libs {
            crate::codesign::same_signer_file(l)?;
        }
    }
    // Windows: подписи кода у нас нет, проверка — отпечаток sha256 из
    // `xfloat-pins.txt`, который пишет конвейер в момент сборки (см.
    // winpeer.rs). Файлы держим открытыми без права записи до конца
    // загрузки: между сверкой и LoadLibrary их не подменить.
    #[cfg(windows)]
    let _held = verify_dlls(&path)?;
    // SAFETY: грузим библиотеку TDLib по известному пути; её конструкторы
    // не трогают состояние нашего процесса.
    #[cfg(not(windows))]
    let lib = unsafe { libloading::Library::new(&path) }
        .map_err(|e| format!("{}: {e}", not_installed()))?;
    // Windows: зависимости (OpenSSL, zlib) — только из каталога самой
    // библиотеки и System32: не из текущего каталога и не из PATH.
    // SAFETY: как выше.
    #[cfg(windows)]
    let lib: libloading::Library = unsafe {
        use windows_sys::Win32::System::LibraryLoader::{
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };
        libloading::os::windows::Library::load_with_flags(
            &path, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
    }
    .map_err(|e| format!("{}: {e}", not_installed()))?
    .into();
    let lib: &'static libloading::Library = Box::leak(Box::new(lib));
    // SAFETY: сигнатуры — из td/telegram/td_json_client.h (TDLib ≥ 1.7).
    let t = unsafe {
        let create = *lib.get::<CreateFn>(b"td_create_client_id\0").map_err(|e| format!("{}: {e}", not_installed()))?;
        let send = *lib.get::<SendFn>(b"td_send\0").map_err(|e| format!("{}: {e}", not_installed()))?;
        let receive = *lib.get::<ReceiveFn>(b"td_receive\0").map_err(|e| format!("{}: {e}", not_installed()))?;
        let execute = *lib.get::<ExecuteFn>(b"td_execute\0").map_err(|e| format!("{}: {e}", not_installed()))?;
        // Журнал TDLib по умолчанию болтлив и пишет в stderr службы:
        // оставляем только ошибки.
        let q = CString::new(r#"{"@type":"setLogVerbosityLevel","new_verbosity_level":1}"#).unwrap();
        execute(q.as_ptr());
        Td { create, send, receive }
    };
    let t: &'static Td = Box::leak(Box::new(t));
    *slot = Some(t);
    Ok(t)
}

/// Windows: сверить `tdjson.dll` и соседние dll из отпечатков установки.
/// Нет файла отпечатков (сборка разработчика) — грузим с записью в
/// журнал; есть, но `tdjson.dll` в нём нет или сумма другая — отказ.
#[cfg(windows)]
fn verify_dlls(path: &std::path::Path) -> Result<Vec<std::fs::File>, String> {
    let Some(pins) = crate::winpeer::pins() else {
        eprintln!("telegram: {} без отпечатков установки (нет {}) — сборка разработчика",
                  path.display(), crate::winpeer::PINS_FILE);
        return Ok(Vec::new());
    };
    let dir = path.parent().map(PathBuf::from).unwrap_or_default();
    let mut held = Vec::new();
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let Some(want) = pins.get(&name) else {
        return Err(crate::f2!(
            "{} не из этой сборки xFloat (нет в {}) — не загружаю",
            "{} is not from this xFloat build (not in {}) — not loading", name, crate::winpeer::PINS_FILE));
    };
    held.push(crate::winpeer::open_verified(path, want).map_err(|e| crate::f2!(
        "TDLib не прошла сверку: {}", "TDLib failed the check: {}", e))?);
    // Соседи верхнего уровня (OpenSSL, zlib — если сборка динамическая).
    for (rel, h) in &pins.0 {
        if rel.ends_with(".dll") && !rel.contains('\\') && *rel != name.to_lowercase() {
            let p = dir.join(rel);
            if p.is_file() {
                held.push(crate::winpeer::open_verified(&p, h).map_err(|e| crate::f2!(
                    "TDLib не прошла сверку: {}", "TDLib failed the check: {}", e))?);
            }
        }
    }
    Ok(held)
}

pub(crate) fn installed() -> bool {
    lib_candidates().iter().any(|p| p.exists())
}

// ───────────────────────── состояние входа ─────────────────────────

/// Шаг входа, как его видит окно.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Auth {
    /// Клиента нет: не запускали, вышли или служба перезапустилась.
    Off,
    /// Клиент создан, TDLib ещё не спросил параметры.
    Starting,
    /// TDLib ждёт api_id/api_hash (setTdlibParameters).
    Params,
    NeedPhone,
    /// Код отправлен; `via` — куда (приложение, SMS, звонок…).
    NeedCode { via: String },
    NeedPassword { hint: String },
    Ready,
    /// Шаг, которого мы не проходим (регистрация нового аккаунта, вход по
    /// QR, почта): человеку — честное «войдите иначе», а не зависание.
    Other(String),
    /// Выходим или закрываемся.
    Closing,
}

impl Auth {
    fn word(&self) -> &'static str {
        match self {
            Auth::Off | Auth::Closing => "off",
            Auth::Starting | Auth::Params => "off",
            Auth::NeedPhone => "need_phone",
            Auth::NeedCode { .. } => "need_code",
            Auth::NeedPassword { .. } => "need_password",
            Auth::Ready => "ready",
            Auth::Other(_) => "error",
        }
    }
}

/// `authorizationState*` → наш шаг.
pub(crate) fn auth_of(state: &Value) -> Auth {
    let ty = state.get("@type").and_then(Value::as_str).unwrap_or("");
    match ty {
        "authorizationStateWaitTdlibParameters" => Auth::Params,
        // До 1.8.6 после параметров спрашивали ключ базы отдельно.
        "authorizationStateWaitEncryptionKey" => Auth::Params,
        "authorizationStateWaitPhoneNumber" => Auth::NeedPhone,
        "authorizationStateWaitCode" => {
            let via = state
                .pointer("/code_info/type/@type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim_start_matches("authenticationCodeType")
                .to_lowercase();
            Auth::NeedCode { via }
        }
        "authorizationStateWaitPassword" => Auth::NeedPassword {
            hint: state.get("password_hint").and_then(Value::as_str).unwrap_or("").to_string(),
        },
        "authorizationStateReady" => Auth::Ready,
        "authorizationStateLoggingOut" | "authorizationStateClosing" => Auth::Closing,
        "authorizationStateClosed" => Auth::Off,
        other => Auth::Other(other.trim_start_matches("authorizationState").to_string()),
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Me {
    pub name: String,
    pub username: String,
    pub phone_masked: String,
}

/// Номер — не целиком: окну и журналу хватает начала и хвоста.
pub(crate) fn mask_phone(p: &str) -> String {
    let d: Vec<char> = p.chars().filter(char::is_ascii_digit).collect();
    if d.len() < 6 {
        return "•".repeat(d.len());
    }
    let head: String = d[..2].iter().collect();
    let tail: String = d[d.len() - 2..].iter().collect();
    format!("+{head}{}{tail}", "•".repeat(d.len() - 4))
}

pub(crate) fn me_of(user: &Value) -> Me {
    let s = |k: &str| user.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let name = format!("{} {}", s("first_name"), s("last_name")).trim().to_string();
    // С 1.8.x имя пользователя — в usernames.active_usernames; раньше — username.
    let username = user
        .pointer("/usernames/active_usernames/0")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| s("username"));
    Me { name, username, phone_masked: mask_phone(&s("phone_number")) }
}

/// Что поток приёма должен сделать в ответ на обновление.
#[derive(Debug, PartialEq)]
pub(crate) enum Effect {
    None,
    SendParams,
    FetchMe,
    Closed,
}

struct Inner {
    /// Короткий id аккаунта: каталог базы и начало пункта выдачи агенту.
    id: String,
    title: String,
    client: Option<i32>,
    auth: Auth,
    me: Option<Me>,
    /// Последняя ошибка, которую стоит показать окну (неверный api_hash,
    /// нет библиотеки). Сбрасывается, когда вход сдвинулся дальше.
    err: Option<String>,
    creds: Option<(i64, Zeroizing<String>)>,
    /// Растёт на каждой смене шага: ожидающие смотрят, сдвинулось ли.
    gen: u64,
    /// Итоги отправок: (чат, временный id) → постоянный id или ошибка.
    sent: HashMap<(i64, i64), Result<i64, String>>,
}

impl Inner {
    fn new(id: &str) -> Self {
        Inner { id: id.to_string(), title: String::new(), client: None, auth: Auth::Off, me: None, err: None,
                creds: None, gen: 0, sent: HashMap::new() }
    }

    /// Применить обновление TDLib. Чистая функция состояния — её и
    /// проверяют тесты без библиотеки.
    fn apply(&mut self, u: &Value) -> Effect {
        match u.get("@type").and_then(Value::as_str).unwrap_or("") {
            "updateAuthorizationState" => {
                let a = auth_of(u.get("authorization_state").unwrap_or(&Value::Null));
                self.gen += 1;
                let eff = match &a {
                    Auth::Params => Effect::SendParams,
                    Auth::Ready => Effect::FetchMe,
                    Auth::Off => Effect::Closed,
                    _ => Effect::None,
                };
                if !matches!(a, Auth::Params | Auth::Off) {
                    self.err = None;
                }
                if a != Auth::Ready {
                    self.me = None;
                }
                if a == Auth::Off {
                    self.client = None;
                }
                self.auth = a;
                eff
            }
            "updateMessageSendSucceeded" => {
                let chat = u.pointer("/message/chat_id").and_then(Value::as_i64).unwrap_or(0);
                let old = u.get("old_message_id").and_then(Value::as_i64).unwrap_or(0);
                let id = u.pointer("/message/id").and_then(Value::as_i64).unwrap_or(0);
                self.note_sent((chat, old), Ok(id));
                Effect::None
            }
            "updateMessageSendFailed" => {
                let chat = u.pointer("/message/chat_id").and_then(Value::as_i64).unwrap_or(0);
                let old = u.get("old_message_id").and_then(Value::as_i64).unwrap_or(0);
                // С 1.8.x ошибка — объект error; раньше error_code/error_message.
                let msg = u
                    .pointer("/error/message")
                    .or_else(|| u.get("error_message"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                self.note_sent((chat, old), Err(human_err(&msg)));
                Effect::None
            }
            _ => Effect::None,
        }
    }

    fn note_sent(&mut self, k: (i64, i64), r: Result<i64, String>) {
        // Итоги, которых никто не ждал (отправка из другого места), не
        // копим без конца.
        if self.sent.len() > 256 {
            self.sent.clear();
        }
        self.sent.insert(k, r);
        self.gen += 1;
    }

    /// Что показать окну. `keys` — есть ли сохранённые ключи приложения
    /// (у этого аккаунта или у соседа): тогда окну не нужно их спрашивать.
    fn status_with(&self, keys: bool) -> Value {
        let mut state = self.auth.word();
        if self.err.is_some() && matches!(self.auth, Auth::Off | Auth::Params | Auth::Starting) {
            state = "error";
        }
        let mut v = json!({"ok": true, "state": state, "installed": installed(),
                           "account": self.id, "title": self.title, "kind": "user",
                           "saved": keys, "keys": keys});
        if let (Auth::Ready, Some(me)) = (&self.auth, &self.me) {
            v["me"] = json!({"name": me.name, "username": me.username, "phone_masked": me.phone_masked});
        }
        match &self.auth {
            Auth::NeedCode { via } => v["code_via"] = json!(via),
            Auth::NeedPassword { hint } => v["hint"] = json!(hint),
            Auth::Other(step) => {
                v["error"] = json!(crate::f2!(
                    "Этот шаг входа xFloat не проходит ({}): войдите в аккаунт в приложении Telegram и повторите",
                    "xFloat cannot do this login step ({}): sign in with the Telegram app and try again",
                    step
                ));
            }
            _ => {}
        }
        if let Some(e) = &self.err {
            v["error"] = json!(e);
        }
        v
    }

    #[cfg(test)]
    fn status(&self) -> Value {
        self.status_with(false)
    }
}

pub(crate) fn human_err(msg: &str) -> String {
    let m = msg.to_ascii_uppercase();
    let has = |k: &str| m.contains(k);
    if has("PHONE_NUMBER_INVALID") {
        return t2("Telegram не принял номер — проверьте код страны", "Telegram rejected the number — check the country code").into();
    }
    if has("PHONE_CODE_INVALID") {
        return t2("Код не подошёл — проверьте и введите ещё раз", "The code did not match — check it and try again").into();
    }
    if has("PHONE_CODE_EXPIRED") {
        return t2("Код устарел — начните вход заново", "The code expired — start the login again").into();
    }
    if has("PASSWORD_HASH_INVALID") {
        return t2("Пароль двухэтапной проверки не подошёл", "The two-step verification password did not match").into();
    }
    if has("API_ID_INVALID") || has("API_ID_PUBLISHED_FLOOD") {
        return t2("Telegram не принял api_id/api_hash — проверьте запись «Telegram · API MTProto»",
                  "Telegram rejected api_id/api_hash — check the “Telegram · API MTProto” record").into();
    }
    if has("WRONG DATABASE ENCRYPTION KEY") || has("DATABASE_ENCRYPTION_KEY") {
        return t2("База Telegram не открылась этим ключом — выйдите и войдите заново",
                  "The Telegram database did not open with this key — log out and sign in again").into();
    }
    if has("FLOOD_WAIT") || has("TOO MANY REQUESTS") {
        return crate::f2!("Telegram просит подождать: {}", "Telegram asks to wait: {}", msg);
    }
    if has("CHAT_WRITE_FORBIDDEN") || has("HAVE NO WRITE ACCESS") {
        return t2("В этот чат писать нельзя", "Writing to this chat is not allowed").into();
    }
    msg.to_string()
}


// ───────────────────────── аккаунты на диске ─────────────────────────

/// id аккаунта, в который переезжает старая одиночная база.
pub(crate) const MAIN_ID: &str = "main";

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Meta {
    pub id: String,
    #[serde(default)]
    pub title: String,
}

fn base_dir() -> PathBuf {
    crate::daemon::dir().join("tdlib")
}

fn acct_dir(id: &str) -> PathBuf {
    base_dir().join(id)
}

fn api_file(id: &str) -> PathBuf {
    acct_dir(id).join(".api")
}

fn metas_file(base: &Path) -> PathBuf {
    base.join("accounts.json")
}

pub(crate) fn migrate_layout(base: &Path) -> std::io::Result<bool> {
    if metas_file(base).exists() {
        return Ok(false);
    }
    let old = ["td.binlog", ".api", ".key"].iter().any(|n| base.join(n).exists());
    if !old {
        return Ok(false);
    }
    let dst = base.join(MAIN_ID);
    {
        use crate::plat::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dst)?;
    }
    for e in std::fs::read_dir(base)?.flatten() {
        let name = e.file_name();
        if name == MAIN_ID {
            continue;
        }
        std::fs::rename(e.path(), dst.join(&name))?;
    }
    save_metas_in(base, &[Meta { id: MAIN_ID.into(), title: String::new() }])?;
    Ok(true)
}

fn load_metas_in(base: &Path) -> Vec<Meta> {
    std::fs::read_to_string(metas_file(base))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<Meta>>(&s).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|m| id_ok(&m.id))
        .collect()
}

fn save_metas_in(base: &Path, list: &[Meta]) -> std::io::Result<()> {
    use crate::plat::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(base)?;
    let body = serde_json::to_string_pretty(list).unwrap_or_else(|_| "[]".into());
    std::fs::write(metas_file(base), body)
}

fn save_metas(st: &[Inner]) {
    let list: Vec<Meta> = st.iter().map(|a| Meta { id: a.id.clone(), title: a.title.clone() }).collect();
    if let Err(e) = save_metas_in(&base_dir(), &list) {
        eprintln!("telegram: список аккаунтов не записался: {e}");
    }
}

/// id годится в имя каталога и в пункт выдачи «id/чат»: латиница, цифры,
/// «-» и «_», без «/» и точек.
pub(crate) fn id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 24
        && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

pub(crate) fn slug(title: &str, taken: &[String]) -> String {
    let tr = |c: char| -> &'static str {
        match c {
            'а' => "a", 'б' => "b", 'в' => "v", 'г' => "g", 'д' => "d", 'е' | 'ё' | 'э' => "e",
            'ж' => "zh", 'з' => "z", 'и' => "i", 'й' | 'ы' => "y", 'к' => "k", 'л' => "l",
            'м' => "m", 'н' => "n", 'о' => "o", 'п' => "p", 'р' => "r", 'с' => "s", 'т' => "t",
            'у' => "u", 'ф' => "f", 'х' => "h", 'ц' => "ts", 'ч' => "ch", 'ш' => "sh",
            'щ' => "sch", 'ю' => "yu", 'я' => "ya", 'ь' | 'ъ' => "",
            _ => "-",
        }
    };
    let mut s = String::new();
    for c in title.trim().to_lowercase().chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            s.push(c);
        } else {
            s.push_str(tr(c));
        }
    }
    let mut out = String::new();
    for c in s.chars() {
        if c == '-' && (out.is_empty() || out.ends_with('-')) {
            continue;
        }
        out.push(c);
    }
    let mut base: String = out.trim_end_matches('-').chars().take(16).collect();
    base = base.trim_end_matches('-').to_string();
    if base.is_empty() {
        base = "tg".into();
    }
    // «notify» — бот уведомлений xFloat, его id агенту не достаётся никогда.
    let busy = |x: &str| x == crate::tg_bot::NOTIFY_ID || taken.iter().any(|t| t == x);
    if !busy(&base) {
        return base;
    }
    (2..).map(|n| format!("{base}{n}")).find(|x| !busy(x)).unwrap_or(base)
}

// ───────────────────────── живой клиент ─────────────────────────

struct Core {
    st: Mutex<Vec<Inner>>,
    cv: Condvar,
    waiters: Mutex<HashMap<u64, mpsc::Sender<Value>>>,
    next: AtomicU64,
}

fn core() -> &'static Core {
    static C: OnceLock<Core> = OnceLock::new();
    C.get_or_init(|| {
        let base = base_dir();
        match migrate_layout(&base) {
            Ok(true) => eprintln!("telegram: база перенесена в tdlib/{MAIN_ID}"),
            Ok(false) => {}
            Err(e) => eprintln!("telegram: перенос базы не удался: {e}"),
        }
        let list = load_metas_in(&base)
            .into_iter()
            .map(|m| {
                let mut a = Inner::new(&m.id);
                a.title = m.title;
                a
            })
            .collect();
        Core { st: Mutex::new(list), cv: Condvar::new(), waiters: Mutex::new(HashMap::new()), next: AtomicU64::new(1) }
    })
}

fn lock() -> std::sync::MutexGuard<'static, Vec<Inner>> {
    core().st.lock().unwrap_or_else(|e| e.into_inner())
}

fn find<'a>(st: &'a [Inner], id: &str) -> Option<&'a Inner> {
    st.iter().find(|a| a.id == id)
}

fn find_mut<'a>(st: &'a mut [Inner], id: &str) -> Option<&'a mut Inner> {
    st.iter_mut().find(|a| a.id == id)
}

/// id всех аккаунтов людей по порядку.
pub(crate) fn ids() -> Vec<String> {
    lock().iter().map(|a| a.id.clone()).collect()
}

/// Аккаунт по умолчанию — первый в списке. Ему же достаются старые выдачи
/// агентам вида «чат» без «аккаунт/».
pub(crate) fn default_id() -> Option<String> {
    lock().first().map(|a| a.id.clone())
}

pub(crate) fn is_user(id: &str) -> bool {
    find(&lock(), id).is_some()
}

fn no_account(id: &str) -> String {
    crate::f2!("аккаунта Telegram «{}» нет", "there is no Telegram account “{}”", id)
}

/// Аккаунт запроса: `account` или аккаунт по умолчанию.
fn acct_of(req: &Value) -> Result<String, String> {
    match req.get("account").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) if is_user(id) => Ok(id.to_string()),
        Some(id) => Err(no_account(id)),
        None => default_id().ok_or_else(not_connected),
    }
}

fn raw_send(td: &Td, client: i32, v: &Value) {
    // serde экранирует NUL как \u0000 — CString не упадёт.
    if let Ok(c) = CString::new(v.to_string()) {
        // SAFETY: client получен из td_create_client_id; строка живёт до
        // конца вызова, TDLib её копирует.
        unsafe { (td.send)(client, c.as_ptr()) };
    }
}

/// Поток приёма: единственный, кто зовёт td_receive — на ВСЕ клиенты
/// сразу (так устроен JSON-интерфейс TDLib); чей ответ — по `@client_id`.
fn ensure_receiver(td: &'static Td) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let _ = std::thread::Builder::new().name("tdlib".into()).spawn(move || loop {
            // SAFETY: td_receive зовётся из одного потока; строка
            // действительна до следующего вызова — копируем сразу.
            let p = unsafe { (td.receive)(1.0) };
            if p.is_null() {
                continue;
            }
            let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
            let Ok(v) = serde_json::from_str::<Value>(&s) else { continue };
            dispatch(td, v);
        });
    });
}

fn dispatch(td: &'static Td, v: Value) {
    if let Some(id) = v.get("@extra").and_then(Value::as_u64) {
        if let Some(tx) = core().waiters.lock().unwrap_or_else(|e| e.into_inner()).remove(&id) {
            let _ = tx.send(v);
        }
        return;
    }
    let cid = v.get("@client_id").and_then(Value::as_i64).map(|c| c as i32);
    let (eff, client, acct) = {
        let mut st = lock();
        let Some(a) = st.iter_mut().find(|a| a.client.is_some() && a.client == cid) else { return };
        let eff = a.apply(&v);
        (eff, a.client, a.id.clone())
    };
    core().cv.notify_all();
    match eff {
        Effect::SendParams => {
            let Some(client) = client else { return };
            std::thread::spawn(move || {
                let params = {
                    let st = lock();
                    let Some((id, hash)) = find(&st, &acct).and_then(|a| a.creds.as_ref()) else { return };
                    match db_key(&acct) {
                        Ok(k) => tdlib_params(*id, hash, &acct_dir(&acct), &k),
                        Err(e) => {
                            drop(st);
                            fail_params(&acct, e);
                            return;
                        }
                    }
                };
                if let Err(e) = request_on(td, client, params, Duration::from_secs(20)) {
                    fail_params(&acct, e);
                }
            });
        }
        Effect::FetchMe => {
            let Some(client) = client else { return };
            std::thread::spawn(move || {
                if let Ok(u) = request_on(td, client, json!({"@type": "getMe"}), Duration::from_secs(20)) {
                    let mut st = lock();
                    if let Some(a) = find_mut(&mut st, &acct) {
                        if a.auth == Auth::Ready {
                            a.me = Some(me_of(&u));
                            a.gen += 1;
                        }
                    }
                    drop(st);
                    core().cv.notify_all();
                }
            });
        }
        Effect::Closed | Effect::None => {}
    }
}

fn fail_params(acct: &str, e: String) {
    let mut st = lock();
    if let Some(a) = find_mut(&mut st, acct) {
        a.err = Some(e);
        a.gen += 1;
    }
    drop(st);
    core().cv.notify_all();
}

/// Запрос к TDLib с ожиданием ответа. Ошибка TDLib — Err словами.
fn request_on(td: &Td, client: i32, mut v: Value, wait: Duration) -> Result<Value, String> {
    let id = core().next.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::channel();
    core().waiters.lock().unwrap_or_else(|e| e.into_inner()).insert(id, tx);
    v["@extra"] = json!(id);
    raw_send(td, client, &v);
    let r = rx.recv_timeout(wait);
    core().waiters.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    let r = r.map_err(|_| t2("Telegram не ответил вовремя", "Telegram did not answer in time").to_string())?;
    if r.get("@type").and_then(Value::as_str) == Some("error") {
        return Err(human_err(r.get("message").and_then(Value::as_str).unwrap_or("")));
    }
    Ok(r)
}

fn not_connected() -> String {
    t2("Telegram не подключён: владелец подключает его в xFloat",
       "Telegram is not connected: the owner connects it in xFloat").into()
}

/// Запрос к подключённому клиенту аккаунта.
fn request(acct: &str, v: Value, wait: Duration) -> Result<Value, String> {
    let td = td()?;
    let client = find(&lock(), acct).and_then(|a| a.client).ok_or_else(not_connected)?;
    request_on(td, client, v, wait)
}

/// Подождать, пока шаг входа аккаунта не сдвинется (или не выйдет время).
fn wait_change(acct: &str, gen0: u64, wait: Duration, done: impl Fn(&Inner) -> bool) {
    let until = Instant::now() + wait;
    let mut st = lock();
    while let Some(a) = find(&st, acct) {
        if a.gen != gen0 && done(a) {
            break;
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        st = core().cv.wait_timeout(st, left).map(|(g, _)| g).unwrap_or_else(|e| e.into_inner().0);
    }
}

/// Запомнить ключи приложения для автоподключения после перезапуска.
/// Сбой записи не мешает входу сейчас — просто после перезапуска окно
/// попросит подключить ещё раз.
fn save_api(acct: &str, api_id: i64, hash: &str) {
    use std::io::Write;
    use crate::plat::fs::OpenOptionsExt;
    let _ = std::fs::create_dir_all(acct_dir(acct));
    let body = Zeroizing::new(json!({"api_id": api_id, "api_hash": hash}).to_string());
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).write(true).truncate(true)
        .mode(0o600).open(api_file(acct))
    {
        let _ = f.write_all(body.as_bytes());
    }
}

fn read_api(path: &Path) -> Option<(i64, Zeroizing<String>)> {
    let raw = Zeroizing::new(std::fs::read_to_string(path).ok()?);
    let v: Value = serde_json::from_str(&raw).ok()?;
    let id = v.get("api_id").and_then(Value::as_i64).filter(|n| *n > 0)?;
    let hash = v.get("api_hash").and_then(Value::as_str).filter(|h| !h.is_empty())?;
    Some((id, Zeroizing::new(hash.to_string())))
}

/// Сохранённые ключи приложения: свои, а нет — любого соседа. Ключи
/// принадлежат приложению, не аккаунту — второй аккаунт их не спрашивает.
fn saved_api(acct: &str) -> Option<(i64, Zeroizing<String>)> {
    read_api(&api_file(acct)).or_else(|| {
        let others: Vec<String> = ids();
        others.iter().filter(|x| x.as_str() != acct).find_map(|x| read_api(&api_file(x)))
    })
}

/// Запуск службы: был вход и ключи сохранены — подключаемся сами. Окну и
/// агентам Telegram доступен сразу, без листа подключения. Так — для
/// каждого аккаунта.
pub(crate) fn autostart() {
    if !installed() {
        return;
    }
    for id in ids() {
        let Some((api_id, hash)) = read_api(&api_file(&id)) else { continue };
        // Базы нет — значит, входа не было (или вышли): не будим TDLib зря.
        if !acct_dir(&id).join("td.binlog").exists() {
            continue;
        }
        let r = start(&json!({"account": id, "api_id": api_id, "api_hash": hash.as_str()}));
        eprintln!("telegram[{id}]: автоподключение → {}", r.get("state").and_then(Value::as_str).unwrap_or("?"));
    }
}

/// Ключ шифрования базы TDLib: 32 случайных байта, файл 0600.
///
/// TODO(vault): ключ должен переехать в Vault (служебная запись), чтобы
/// база Telegram открывалась только при открытом Vault. Пока он лежит
/// рядом с базой — это защита от чужого копирования каталога по частям,
/// а не от вредителя с правами пользователя.
fn db_key(acct: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    use std::io::Write as _;
    use crate::plat::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = acct_dir(acct);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| crate::f2!("каталог Telegram не создаётся: {}", "cannot create the Telegram folder: {}", e))?;
    let p = dir.join(".key");
    if let Ok(k) = std::fs::read(&p) {
        if k.len() == 32 {
            return Ok(Zeroizing::new(k));
        }
    }
    let mut k = Zeroizing::new(vec![0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut k);
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&p)
        .map_err(|e| crate::f2!("ключ базы Telegram не записался: {}", "cannot write the Telegram database key: {}", e))?;
    f.write_all(&k)
        .map_err(|e| crate::f2!("ключ базы Telegram не записался: {}", "cannot write the Telegram database key: {}", e))?;
    Ok(k)
}

/// setTdlibParameters в плоском виде (TDLib ≥ 1.8.6).
pub(crate) fn tdlib_params(api_id: i64, api_hash: &str, dir: &std::path::Path, key: &[u8]) -> Value {
    use base64::Engine;
    json!({
        "@type": "setTdlibParameters",
        "use_test_dc": false,
        "database_directory": dir.to_string_lossy(),
        "files_directory": dir.join("files").to_string_lossy(),
        "database_encryption_key": base64::engine::general_purpose::STANDARD.encode(key),
        "use_file_database": false,
        "use_chat_info_database": true,
        // Без базы сообщений getChatHistory отдаёт только то, что пришло
        // в этом сеансе.
        "use_message_database": true,
        "use_secret_chats": false,
        "api_id": api_id,
        "api_hash": api_hash,
        "system_language_code": if crate::daemon::ui_lang() == "en" { "en" } else { "ru" },
        "device_model": "xFloat",
        "system_version": std::env::consts::OS,
        "application_version": env!("CARGO_PKG_VERSION"),
    })
}

// ───────────────────────── действия окна ─────────────────────────

fn fail(e: impl Into<String>) -> Value {
    json!({"ok": false, "error": e.into()})
}

/// Ошибка шага + свежий статус аккаунта: окну нужно и то, и другое.
fn fail_with_status(acct: &str, e: String) -> Value {
    // Ключи смотрим ДО замка: saved_api сам берёт список аккаунтов.
    let k = saved_api(acct).is_some();
    let mut v = find(&lock(), acct).map(|a| a.status_with(k)).unwrap_or_else(|| json!({}));
    v["ok"] = json!(false);
    v["error"] = json!(e);
    v
}

fn status_of(acct: &str) -> Value {
    let k = saved_api(acct).is_some();
    find(&lock(), acct).map(|a| a.status_with(k)).unwrap_or_else(|| fail(no_account(acct)))
}

/// `tg_status {account?}`: шаг входа аккаунта (по умолчанию — первого).
/// Аккаунтов нет — «off», как было до списка аккаунтов.
pub(crate) fn status_json(req: &Value) -> Value {
    if !installed() {
        return json!({"ok": false, "state": "error", "installed": false, "error": not_installed()});
    }
    match acct_of(req) {
        Ok(id) => status_of(&id),
        Err(e) if req.get("account").is_some() => fail(e),
        Err(_) => json!({"ok": true, "state": "off", "installed": true, "saved": false, "keys": false}),
    }
}

/// `tg_accounts`: все аккаунты людей со статусом — для вкладки «Связь».
pub(crate) fn accounts_json() -> Value {
    let keys = lock().iter().any(|a| read_api(&api_file(&a.id)).is_some());
    let list: Vec<Value> = lock().iter().map(|a| a.status_with(keys)).collect();
    json!({"ok": true, "installed": installed(), "keys": keys, "accounts": list})
}

/// `tg_add {title?, api_id?, api_hash?}`: завести ещё один аккаунт. Ключи
/// приложения — из запроса или сохранённые у соседа; есть они — сразу
/// запускаем клиента, и окно получает «введите номер».
pub(crate) fn add(req: &Value) -> Value {
    let title: String = req.get("title").and_then(Value::as_str).unwrap_or("").trim().chars().take(40).collect();
    let id = {
        let mut st = lock();
        let mut taken: Vec<String> = st.iter().map(|a| a.id.clone()).collect();
        taken.extend(crate::tg_bot::ids());
        let id = if st.is_empty() && title.is_empty() { MAIN_ID.to_string() } else { slug(&title, &taken) };
        let mut a = Inner::new(&id);
        a.title = title;
        st.push(a);
        save_metas(&st);
        id
    };
    let mut r = req.clone();
    r["account"] = json!(id);
    let has_keys = req.get("api_id").is_some() || saved_api(&id).is_some();
    let mut v = if has_keys { start(&r) } else { status_of(&id) };
    v["account"] = json!(id);
    v
}

/// `tg_rename {account, title}`.
pub(crate) fn rename(req: &Value) -> Value {
    let Ok(id) = acct_of(req) else { return fail(no_account(req.get("account").and_then(Value::as_str).unwrap_or(""))) };
    let title: String = req.get("title").and_then(Value::as_str).unwrap_or("").trim().chars().take(40).collect();
    let mut st = lock();
    if let Some(a) = find_mut(&mut st, &id) {
        a.title = title;
    }
    save_metas(&st);
    drop(st);
    status_of(&id)
}

/// `tg_remove {account}`: выйти (сеанс закрывается и на сервере), стереть
/// базу и убрать аккаунт из списка. Выдачи агентам с этим id просто
/// перестают что-либо открывать — чатов за ними больше нет.
pub(crate) fn remove(req: &Value) -> Value {
    let Some(id) = req.get("account").and_then(Value::as_str).map(str::trim).filter(|s| is_user(s)).map(str::to_string)
    else {
        return fail(t2("нужен account — какой аккаунт убрать", "account is required — which account to remove"));
    };
    let had_client = find(&lock(), &id).and_then(|a| a.client).is_some();
    let mut warn = None;
    if had_client {
        let r = logout(&json!({"account": id}));
        if r.get("ok") != Some(&Value::Bool(true)) {
            warn = Some(t2("выйти не удалось — сеанс мог остаться в списке устройств Telegram",
                           "could not log out — the session may stay in the Telegram device list"));
            // Не вышли — хотя бы закрываем клиента, чтобы не писал в каталог.
            if let (Ok(td), Some(c)) = (td(), find(&lock(), &id).and_then(|a| a.client)) {
                raw_send(td, c, &json!({"@type": "close"}));
            }
        }
    } else if acct_dir(&id).join("td.binlog").exists() {
        warn = Some(t2("сеанс не был запущен — он может остаться в списке устройств Telegram",
                       "the session was not running — it may stay in the Telegram device list"));
    }
    {
        let mut st = lock();
        st.retain(|a| a.id != id);
        save_metas(&st);
    }
    core().cv.notify_all();
    // id проверен (id_ok при загрузке и в slug) — каталог ровно наш.
    if id_ok(&id) {
        let _ = std::fs::remove_dir_all(acct_dir(&id));
    }
    let mut v = json!({"ok": true, "account": id});
    if let Some(w) = warn {
        v["warning"] = json!(w);
    }
    v
}

/// `tg_start {account?, api_id?, api_hash?}`: создать клиента (или подать
/// новые параметры клиенту, который их ждёт) и дождаться первого шага.
/// Без ключей в запросе — сохранённые. Аккаунтов нет — заводим `main`.
pub(crate) fn start(req: &Value) -> Value {
    if lock().is_empty() && req.get("account").is_none() {
        let mut st = lock();
        if st.is_empty() {
            st.push(Inner::new(MAIN_ID));
            save_metas(&st);
        }
    }
    let acct = match acct_of(req) {
        Ok(a) => a,
        Err(e) => return fail(e),
    };
    let api_id = req
        .get("api_id")
        .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())))
        .filter(|n| *n > 0);
    let given = req.get("api_hash").and_then(Value::as_str).map(str::trim).unwrap_or("");
    let (api_id, hash) = match (api_id, saved_api(&acct)) {
        (Some(id), _) => (id, Zeroizing::new(given.to_string())),
        (None, Some(saved)) => saved,
        (None, None) => {
            let mut v = fail(t2("нужен api_id — число из my.telegram.org", "api_id is required — the number from my.telegram.org"));
            v["need_keys"] = json!(true);
            return v;
        }
    };
    let hash = hash.as_str();
    if hash.len() < 16 || !hash.chars().all(|c| c.is_ascii_alphanumeric()) {
        return fail(t2("нужен api_hash — строка из my.telegram.org", "api_hash is required — the string from my.telegram.org"));
    }
    let td = match td() {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    if let Err(e) = db_key(&acct) {
        return fail(e);
    }
    save_api(&acct, api_id, hash);
    ensure_receiver(td);
    let gen0;
    {
        let mut st = lock();
        let Some(a) = find_mut(&mut st, &acct) else { return fail(no_account(&acct)) };
        a.creds = Some((api_id, Zeroizing::new(hash.to_string())));
        a.err = None;
        gen0 = a.gen;
        let waits_params = a.auth == Auth::Params;
        match (a.client, waits_params) {
            // Клиент ждёт параметры (прошлые не подошли) — подаём новые.
            (Some(c), true) => {
                let k = match db_key(&acct) {
                    Ok(k) => k,
                    Err(e) => return fail(e),
                };
                let p = tdlib_params(api_id, hash, &acct_dir(&acct), &k);
                drop(st);
                if let Err(e) = request_on(td, c, p, Duration::from_secs(20)) {
                    fail_params(&acct, e.clone());
                    return fail_with_status(&acct, e);
                }
            }
            // Уже работает — ничего не пересоздаём.
            (Some(_), false) => return a.status_with(true),
            (None, _) => {
                // SAFETY: создание клиента TDLib; id живёт, пока не Closed.
                let c = unsafe { (td.create)() };
                a.client = Some(c);
                a.auth = Auth::Starting;
                a.gen += 1;
                drop(st);
                // Клиент оживает на первом запросе — тогда и спросит параметры.
                raw_send(td, c, &json!({"@type": "getOption", "name": "version"}));
            }
        }
    }
    wait_change(&acct, gen0, Duration::from_secs(20), |s| {
        s.err.is_some() || !matches!(s.auth, Auth::Starting | Auth::Params)
    });
    let st = lock();
    let Some(a) = find(&st, &acct) else { return fail(no_account(&acct)) };
    let mut v = a.status_with(true);
    if a.err.is_some() {
        v["ok"] = json!(false);
    }
    v
}

/// Шаг входа: отправить запрос и дождаться, пока TDLib сдвинет шаг.
fn auth_step(req: &Value, expect: fn(&Auth) -> bool, wrong: &str, q: Value) -> Value {
    let acct = match acct_of(req) {
        Ok(a) => a,
        Err(e) => return fail(e),
    };
    let gen0 = {
        let st = lock();
        let Some(a) = find(&st, &acct) else { return fail(no_account(&acct)) };
        if a.client.is_none() {
            return fail(not_connected());
        }
        if !expect(&a.auth) {
            drop(st);
            return fail_with_status(&acct, wrong.to_string());
        }
        a.gen
    };
    if let Err(e) = request(&acct, q, Duration::from_secs(30)) {
        return fail_with_status(&acct, e);
    }
    wait_change(&acct, gen0, Duration::from_secs(8), |_| true);
    // Вошли — дождёмся и «кто»: getMe отвечает следом за шагом.
    let (g, need_me) = {
        let st = lock();
        find(&st, &acct).map(|a| (a.gen, a.auth == Auth::Ready && a.me.is_none())).unwrap_or((0, false))
    };
    if need_me {
        wait_change(&acct, g, Duration::from_secs(5), |s| s.me.is_some() || s.auth != Auth::Ready);
    }
    status_of(&acct)
}

pub(crate) fn phone(req: &Value) -> Value {
    let p = req.get("phone").and_then(Value::as_str).unwrap_or("");
    let p: String = p.chars().filter(|c| c.is_ascii_digit() || *c == '+').collect();
    if p.chars().filter(char::is_ascii_digit).count() < 7 {
        return fail(t2("нужен номер телефона с кодом страны", "a phone number with the country code is required"));
    }
    auth_step(req, |a| *a == Auth::NeedPhone, t2("сейчас Telegram не ждёт номер", "Telegram is not waiting for a number now"),
        json!({"@type": "setAuthenticationPhoneNumber", "phone_number": p}))
}

pub(crate) fn code(req: &Value) -> Value {
    let c = req.get("code").and_then(Value::as_str).unwrap_or("");
    let c: String = c.chars().filter(char::is_ascii_alphanumeric).collect();
    if c.is_empty() {
        return fail(t2("нужен код из Telegram", "the code from Telegram is required"));
    }
    auth_step(req, |a| matches!(a, Auth::NeedCode { .. }), t2("сейчас Telegram не ждёт код", "Telegram is not waiting for a code now"),
        json!({"@type": "checkAuthenticationCode", "code": c}))
}

pub(crate) fn password(req: &Value, p: &str) -> Value {
    if p.is_empty() {
        return fail(t2("нужен пароль двухэтапной проверки", "the two-step verification password is required"));
    }
    let q = json!({"@type": "checkAuthenticationPassword", "password": p});
    auth_step(req, |a| matches!(a, Auth::NeedPassword { .. }), t2("сейчас Telegram не ждёт пароль", "Telegram is not waiting for a password now"), q)
}

/// Выйти: TDLib завершает сеанс на сервере и стирает свою базу. Аккаунт
/// остаётся в списке («не подключён») — подключить снова можно тем же id.
pub(crate) fn logout(req: &Value) -> Value {
    let acct = match acct_of(req) {
        Ok(a) => a,
        Err(e) => return fail(e),
    };
    let gen0 = {
        let st = lock();
        let Some(a) = find(&st, &acct) else { return fail(no_account(&acct)) };
        if a.client.is_none() {
            drop(st);
            let _ = std::fs::remove_file(api_file(&acct));
            return status_of(&acct);
        }
        a.gen
    };
    if let Err(e) = request(&acct, json!({"@type": "logOut"}), Duration::from_secs(20)) {
        return fail_with_status(&acct, e);
    }
    wait_change(&acct, gen0, Duration::from_secs(15), |s| s.client.is_none());
    // Вышли сами — и сами больше не подключаемся.
    let _ = std::fs::remove_file(api_file(&acct));
    let mut st = lock();
    if let Some(a) = find_mut(&mut st, &acct) {
        a.creds = None;
    }
    drop(st);
    status_of(&acct)
}

/// Сейчас вошли? Для журнала окна: «вход выполнен».
pub(crate) fn me_line(req: &Value) -> Option<String> {
    let acct = acct_of(req).ok()?;
    let st = lock();
    let a = find(&st, &acct)?;
    if a.auth != Auth::Ready {
        return None;
    }
    Some(a.me.as_ref().map(|m| if m.username.is_empty() { m.name.clone() } else { format!("{} @{}", m.name, m.username) })
        .unwrap_or_default())
}

/// `tg_chats {account?, limit}` для окна: чаты аккаунта человека или бота.
pub(crate) fn chats_json(req: &Value, bot_token: crate::tg_bot::TokenFn) -> Value {
    let limit = (req.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize).clamp(1, 500);
    let want = req.get("account").and_then(Value::as_str).map(str::trim).unwrap_or("");
    if !want.is_empty() && !is_user(want) {
        return match crate::tg_bot::open(want, bot_token) {
            Ok(b) => match b.chats(limit) {
                Ok(v) => json!({"ok": true, "account": want, "chats": v.iter().map(Chat::json).collect::<Vec<_>>()}),
                Err(e) => fail(e),
            },
            Err(e) => fail(e),
        };
    }
    let acct = match acct_of(req) {
        Ok(a) => a,
        Err(e) => return fail(e),
    };
    match (Live(acct.clone())).chats(limit) {
        Ok(v) => json!({"ok": true, "account": acct, "chats": v.iter().map(Chat::json).collect::<Vec<_>>()}),
        Err(e) => fail(e),
    }
}

// ───────────────────────── чаты и сообщения ─────────────────────────

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Chat {
    pub id: i64,
    pub title: String,
    pub kind: String,
    pub unread: i64,
}

impl Chat {
    fn json(&self) -> Value {
        json!({"id": self.id, "title": self.title, "kind": self.kind, "unread": self.unread})
    }
}

pub(crate) fn chat_of(c: &Value) -> Chat {
    let kind = match c.pointer("/type/@type").and_then(Value::as_str).unwrap_or("") {
        "chatTypePrivate" => "private",
        "chatTypeSecret" => "secret",
        "chatTypeBasicGroup" => "group",
        "chatTypeSupergroup" => {
            if c.pointer("/type/is_channel").and_then(Value::as_bool) == Some(true) { "channel" } else { "group" }
        }
        _ => "other",
    };
    Chat {
        id: c.get("id").and_then(Value::as_i64).unwrap_or(0),
        title: c.get("title").and_then(Value::as_str).unwrap_or("").to_string(),
        kind: kind.into(),
        unread: c.get("unread_count").and_then(Value::as_i64).unwrap_or(0),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Msg {
    pub id: i64,
    pub date: i64,
    pub from: String,
    pub out: bool,
    pub text: String,
    pub file: Option<TgFile>,
}

impl Msg {
    fn json(&self) -> Value {
        let mut v = json!({"id": self.id, "date": self.date, "from": self.from, "out": self.out, "text": self.text});
        if let Some(f) = &self.file {
            v["file"] = f.json();
        }
        v
    }
}

/// Текст сообщения для агента: у не-текста — пометка типа и подпись.
pub(crate) fn text_of(content: &Value) -> String {
    let cap = |k: &str| content.pointer(k).and_then(Value::as_str).unwrap_or("").to_string();
    let tagged = |tag: &str, body: String| if body.is_empty() { format!("[{tag}]") } else { format!("[{tag}] {body}") };
    match content.get("@type").and_then(Value::as_str).unwrap_or("") {
        "messageText" => cap("/text/text"),
        "messagePhoto" => tagged("фото", cap("/caption/text")),
        "messageVideo" => tagged("видео", cap("/caption/text")),
        "messageAnimation" => tagged("гиф", cap("/caption/text")),
        "messageAudio" => tagged("аудио", cap("/caption/text")),
        "messageDocument" => {
            let name = cap("/document/file_name");
            let c = cap("/caption/text");
            tagged("файл", [name, c].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" — "))
        }
        "messageVoiceNote" => tagged("голосовое", cap("/caption/text")),
        "messageVideoNote" => "[видеосообщение]".into(),
        "messageSticker" => tagged("стикер", cap("/sticker/emoji")),
        "messageContact" => tagged("контакт", cap("/contact/first_name")),
        "messageLocation" | "messageVenue" => "[место]".into(),
        "messagePoll" => {
            // С 1.8.x вопрос — formattedText; раньше строка.
            let q = content
                .pointer("/poll/question/text")
                .or_else(|| content.pointer("/poll/question"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            tagged("опрос", q)
        }
        "messageCall" => "[звонок]".into(),
        other => format!("[{}]", other.trim_start_matches("message")),
    }
}

/// «Сообщения с …»: unix-время числом либо относительно — «30m», «2h», «1d».
pub(crate) fn parse_since(v: Option<&Value>, now: i64) -> Result<i64, String> {
    let bad = || t2("since — unix-время или «30m», «2h», «1d»", "since is unix time or “30m”, “2h”, “1d”").to_string();
    match v {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(n)) => n.as_i64().filter(|x| *x >= 0).ok_or_else(bad),
        Some(Value::String(s)) => {
            let s = s.trim();
            if s.is_empty() {
                return Ok(0);
            }
            if let Ok(n) = s.parse::<i64>() {
                return if n >= 0 { Ok(n) } else { Err(bad()) };
            }
            let unit = s.chars().last().unwrap_or(' ');
            let mul = match unit {
                'm' => 60,
                'h' => 3600,
                'd' => 86400,
                _ => return Err(bad()),
            };
            let n: i64 = s[..s.len() - 1].trim().parse().map_err(|_| bad())?;
            Ok((now - n * mul).max(0))
        }
        _ => Err(bad()),
    }
}

/// Доступ к чатам: живой TDLib или подделка в тестах.
pub(crate) trait Backend {
    fn chats(&self, limit: usize) -> Result<Vec<Chat>, String>;
    fn chat(&self, id: i64) -> Result<Chat, String>;
    /// Сообщения чата, старые первыми; не старше `since` (0 — без границы)
    /// и раньше сообщения `before` (0 — с самого свежего).
    fn history(&self, chat: i64, limit: usize, since: i64, before: i64) -> Result<Vec<Msg>, String>;
    /// Одно сообщение чата по id.
    fn message(&self, chat: i64, id: i64) -> Result<Msg, String>;
    /// Скачать файл сообщения.
    fn fetch(&self, _f: &TgFile) -> Result<Vec<u8>, String> {
        Err(t2("этот канал не отдаёт файлы", "this channel does not give files").into())
    }
    /// Отправить текст; Ok — постоянный id сообщения.
    fn send(&self, chat: i64, text: &str) -> Result<i64, String>;
    /// Отправить файл с подписью («Поделиться»). По умолчанию — отказ:
    /// подделкам в тестах файл не нужен.
    fn send_file(&self, _chat: i64, _path: &Path, _caption: &str) -> Result<i64, String> {
        Err(t2("этот канал не умеет отправлять файлы", "this channel cannot send files").into())
    }
    /// Оформленный текст. По умолчанию — тот же текст без разметки.
    fn send_fmt(&self, chat: i64, m: &crate::tg_fmt::Fmt) -> Result<i64, String> {
        self.send(chat, &m.text)
    }
    /// Файл с оформленной подписью. По умолчанию — подпись без разметки.
    fn send_file_fmt(&self, chat: i64, path: &Path, m: &crate::tg_fmt::Fmt) -> Result<i64, String> {
        self.send_file(chat, path, &m.text)
    }
}

/// Живой аккаунт человека: id аккаунта.
pub(crate) struct Live(pub String);

impl Live {
    fn ready(&self) -> bool {
        find(&lock(), &self.0).is_some_and(|a| a.auth == Auth::Ready)
    }
}

impl Backend for Live {
    fn chats(&self, limit: usize) -> Result<Vec<Chat>, String> {
        if !self.ready() {
            return Err(not_connected());
        }
        let wait = Duration::from_secs(30);
        let r = request(&self.0, json!({"@type": "getChats", "chat_list": {"@type": "chatListMain"}, "limit": limit}), wait)?;
        let ids: Vec<i64> = r.get("chat_ids").and_then(Value::as_array).into_iter().flatten()
            .filter_map(Value::as_i64).collect();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Ok(c) = request(&self.0, json!({"@type": "getChat", "chat_id": id}), wait) {
                out.push(chat_of(&c));
            }
        }
        Ok(out)
    }

    fn chat(&self, id: i64) -> Result<Chat, String> {
        if !self.ready() {
            return Err(not_connected());
        }
        request(&self.0, json!({"@type": "getChat", "chat_id": id}), Duration::from_secs(20)).map(|c| chat_of(&c))
    }

    fn history(&self, chat: i64, limit: usize, since: i64, before: i64) -> Result<Vec<Msg>, String> {
        let wait = Duration::from_secs(30);
        let mut names: HashMap<String, String> = HashMap::new();
        let mut out: Vec<Msg> = Vec::new();
        let mut from_id = before;
        // Первый вызов getChatHistory часто отдаёт одно сообщение (TDLib
        // догружает с сервера) — добираем порциями.
        for _ in 0..12 {
            if out.len() >= limit {
                break;
            }
            let r = request(&self.0, json!({"@type": "getChatHistory", "chat_id": chat, "from_message_id": from_id,
                "offset": 0, "limit": (limit - out.len()).min(100), "only_local": false}), wait)?;
            let batch: Vec<Value> = r.get("messages").and_then(Value::as_array).cloned().unwrap_or_default();
            if batch.is_empty() {
                break;
            }
            let mut older = false;
            for m in &batch {
                let id = m.get("id").and_then(Value::as_i64).unwrap_or(0);
                let date = m.get("date").and_then(Value::as_i64).unwrap_or(0);
                from_id = id;
                // Само сообщение `before` агент уже видел.
                if before > 0 && id >= before {
                    continue;
                }
                if since > 0 && date < since {
                    older = true;
                    break;
                }
                let from = sender_name(&self.0, m.get("sender_id").unwrap_or(&Value::Null), &mut names);
                out.push(Msg {
                    id,
                    date,
                    from,
                    out: m.get("is_outgoing").and_then(Value::as_bool) == Some(true),
                    text: text_of(m.get("content").unwrap_or(&Value::Null)),
                    file: crate::tg_files::of_td(m),
                });
                if out.len() >= limit {
                    break;
                }
            }
            if older {
                break;
            }
        }
        out.reverse();
        Ok(out)
    }

    fn message(&self, chat: i64, id: i64) -> Result<Msg, String> {
        if !self.ready() {
            return Err(not_connected());
        }
        let m = request(&self.0, json!({"@type": "getMessage", "chat_id": chat, "message_id": id}), Duration::from_secs(20))
            .map_err(|e| if e.eq_ignore_ascii_case("not found") { no_message(id) } else { e })?;
        Ok(Msg {
            id,
            date: m.get("date").and_then(Value::as_i64).unwrap_or(0),
            from: sender_name(&self.0, m.get("sender_id").unwrap_or(&Value::Null), &mut HashMap::new()),
            out: m.get("is_outgoing").and_then(Value::as_bool) == Some(true),
            text: text_of(m.get("content").unwrap_or(&Value::Null)),
            file: crate::tg_files::of_td(&m),
        })
    }

    /// TDLib качает файл в свой каталог; байты забираем и копию стираем —
    /// чужие документы на диске службы не копятся.
    fn fetch(&self, f: &TgFile) -> Result<Vec<u8>, String> {
        // По одному: два запроса на один файл стёрли бы его друг у друга.
        static ONE: Mutex<()> = Mutex::new(());
        let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let id: i64 = f.handle.parse().map_err(|_| t2("файл не найден", "the file was not found").to_string())?;
        let wait = Duration::from_secs(crate::tg_files::secs_for(f.size, 60));
        let r = request(&self.0, json!({"@type": "downloadFile", "file_id": id, "priority": 32,
            "offset": 0, "limit": 0, "synchronous": true}), wait);
        let short = Duration::from_secs(10);
        let bytes = r.and_then(|v| {
            let path = v.pointer("/local/path").and_then(Value::as_str).unwrap_or("");
            // Только из каталога TDLib: у отправленного отсюда файла путь
            // может вести на исходный файл на этой машине.
            let home = acct_dir(&self.0).canonicalize().map_err(|e| e.to_string())?;
            let full = Path::new(path).canonicalize().ok().filter(|p| p.starts_with(&home));
            match full {
                Some(p) if v.pointer("/local/is_downloading_completed") == Some(&Value::Bool(true)) =>
                    std::fs::read(p).map_err(|e| e.to_string()),
                _ => Err(t2("Telegram не отдал файл — попробуй ещё раз", "Telegram did not give the file — try again").into()),
            }
        });
        if bytes.is_err() {
            let _ = request(&self.0, json!({"@type": "cancelDownloadFile", "file_id": id, "only_if_pending": false}), short);
        }
        let _ = request(&self.0, json!({"@type": "deleteFile", "file_id": id}), short);
        bytes
    }

    fn send(&self, chat: i64, text: &str) -> Result<i64, String> {
        self.send_td(chat, json!({"@type": "formattedText", "text": text}))
    }

    fn send_fmt(&self, chat: i64, m: &crate::tg_fmt::Fmt) -> Result<i64, String> {
        self.send_td(chat, m.to_td())
    }

    fn send_file(&self, chat: i64, path: &Path, caption: &str) -> Result<i64, String> {
        self.send_file_td(chat, path, json!({"@type": "formattedText", "text": caption}))
    }

    fn send_file_fmt(&self, chat: i64, path: &Path, m: &crate::tg_fmt::Fmt) -> Result<i64, String> {
        self.send_file_td(chat, path, m.to_td())
    }
}

impl Live {
    /// Текст — готовый `formattedText` (с разметкой или без). Превью
    /// ссылки выключено: карточка сайта под паролем лишняя.
    fn send_td(&self, chat: i64, text: Value) -> Result<i64, String> {
        let r = request(&self.0, json!({"@type": "sendMessage", "chat_id": chat,
            "input_message_content": {"@type": "inputMessageText", "text": text,
                "link_preview_options": {"@type": "linkPreviewOptions", "is_disabled": true}}}),
            Duration::from_secs(30))?;
        self.wait_sent(chat, r.get("id").and_then(Value::as_i64).unwrap_or(0), 30)
    }

    /// Документ из локального файла: TDLib сам загрузит его и скажет
    /// итог тем же updateMessageSendSucceeded/Failed. Срок длиннее, чем у
    /// текста: сначала загрузка.
    fn send_file_td(&self, chat: i64, path: &Path, caption: Value) -> Result<i64, String> {
        if !self.ready() {
            return Err(not_connected());
        }
        let r = request(&self.0, json!({"@type": "sendMessage", "chat_id": chat,
            "input_message_content": {"@type": "inputMessageDocument",
                "document": {"@type": "inputDocument",
                    "document": {"@type": "inputFileLocal", "path": path.to_string_lossy()},
                    "disable_content_type_detection": true},
                "caption": caption}}), Duration::from_secs(30))?;
        let tmp = r.get("id").and_then(Value::as_i64).unwrap_or(0);
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let sent = self.wait_sent(chat, tmp, crate::tg_files::secs_for(size, 90));
        if sent.is_err() {
            // Недосланное снимаем: файл сейчас сотрётся, а сообщение
            // осталось бы висеть в чате с ошибкой. Уже ушедшее это не
            // тронет — у него другой, постоянный id.
            let _ = request(&self.0, json!({"@type": "deleteMessages", "chat_id": chat, "message_ids": [tmp],
                "revoke": false}), Duration::from_secs(10));
        }
        sent
    }
}

impl Live {
    /// sendMessage отвечает ВРЕМЕННЫМ сообщением; дошло ли — скажет
    /// updateMessageSendSucceeded/Failed. «Отправлено» без него было бы
    /// оптимизмом.
    fn wait_sent(&self, chat: i64, tmp: i64, secs: u64) -> Result<i64, String> {
        let key = (chat, tmp);
        let until = Instant::now() + Duration::from_secs(secs);
        let mut st = lock();
        loop {
            if let Some(res) = find_mut(&mut st, &self.0).and_then(|a| a.sent.remove(&key)) {
                return res;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(crate::f2!("Telegram не подтвердил доставку за {} секунд — проверьте чат",
                              "Telegram did not confirm delivery within {} seconds — check the chat", secs));
            }
            st = core().cv.wait_timeout(st, left).map(|(g, _)| g).unwrap_or_else(|e| e.into_inner().0);
        }
    }
}

fn sender_name(acct: &str, sender: &Value, cache: &mut HashMap<String, String>) -> String {
    let (key, q) = match sender.get("@type").and_then(Value::as_str) {
        Some("messageSenderUser") => {
            let id = sender.get("user_id").and_then(Value::as_i64).unwrap_or(0);
            (format!("u{id}"), json!({"@type": "getUser", "user_id": id}))
        }
        Some("messageSenderChat") => {
            let id = sender.get("chat_id").and_then(Value::as_i64).unwrap_or(0);
            (format!("c{id}"), json!({"@type": "getChat", "chat_id": id}))
        }
        _ => return String::new(),
    };
    if let Some(n) = cache.get(&key) {
        return n.clone();
    }
    let name = match request(acct, q, Duration::from_secs(10)) {
        Ok(v) if key.starts_with('u') => {
            let m = me_of(&v);
            if m.username.is_empty() { m.name } else { format!("{} (@{})", m.name, m.username) }
        }
        Ok(v) => chat_of(&v).title,
        Err(_) => key.clone(),
    };
    cache.insert(key, name.clone());
    name
}

// ───────────────────────── ИИ: шлюз и журнал ─────────────────────────

pub(crate) struct Policy<'a> {
    /// Разрешён ли агенту чат (по id или точному названию).
    pub gate: &'a dyn Fn(&str) -> Result<(), String>,
    pub confirm: &'a dyn Fn(&str) -> bool,
    /// Журнал: (событие, цель, успех, подробность).
    pub log: &'a dyn Fn(&str, &str, bool, &str),
    /// Аккаунт (человека или бота): пункты выдачи — «аккаунт/чат».
    pub acct: &'a str,
    /// Аккаунт по умолчанию: выдачи до списка аккаунтов писали чат без
    /// «аккаунт/» — они остаются в силе, но только для него.
    pub bare: bool,
    pub label: &'a str,
}

impl Policy<'_> {
    /// Пункты выдачи, которые открывают чат: «аккаунт/id», «аккаунт/название»
    /// и — для аккаунта по умолчанию — старые «id», «название».
    fn items(&self, c: &Chat) -> Vec<String> {
        let mut v = vec![format!("{}/{}", self.acct, c.id)];
        if !c.title.is_empty() {
            v.push(format!("{}/{}", self.acct, c.title));
        }
        if self.bare {
            v.push(c.id.to_string());
            if !c.title.is_empty() {
                v.push(c.title.clone());
            }
        }
        v
    }

    fn allows(&self, c: &Chat) -> Result<(), String> {
        if crate::telegram::is_notify_chat(c.id) {
            return Err(t2("чат с ботом уведомлений xFloat закрыт для агентов: в нём владелец подтверждает выдачи",
                          "the chat with the xFloat notification bot is closed to agents: the owner confirms access there").into());
        }
        let mut first = None;
        for it in self.items(c) {
            match (self.gate)(&it) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        Err(first.unwrap_or_default())
    }

    /// Цель в журнале: чат, а у не-основного аккаунта — и чей он.
    fn target(&self, c: &Chat) -> String {
        if self.label.is_empty() { c.title.clone() } else { format!("{} · {}", c.title, self.label) }
    }

    fn chat_json(&self, c: &Chat) -> Value {
        let mut v = c.json();
        v["account"] = json!(self.acct);
        v
    }
}

/// Задевает ли выдача аккаунт хоть чем-то: «*», «аккаунт», «аккаунт/…»,
/// а у аккаунта по умолчанию — и старые пункты без «/». Нужна, чтобы
/// список чатов не ходил в сеть (и не брал токен бота) ради аккаунтов,
/// которые агенту не открыты вовсе.
pub(crate) fn list_touches(list: &[String], acct: &str, bare: bool) -> bool {
    let acct = acct.to_lowercase();
    list.iter().any(|x| {
        let x = x.trim().to_lowercase();
        x == "*" || x == acct || x.starts_with(&format!("{acct}/")) || (bare && !x.is_empty() && !x.contains('/'))
    })
}

/// Первые n знаков одной строкой — для журнала и подтверждения.
pub(crate) fn preview(text: &str, n: usize) -> String {
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= n {
        return flat;
    }
    let mut s: String = flat.chars().take(n).collect();
    s.push('…');
    s
}

/// Чат по id или ТОЧНОМУ названию. Похожие названия не угадываем:
/// отправить «не туда» хуже, чем переспросить.
pub(crate) fn resolve(b: &dyn Backend, spec: &Value) -> Result<Chat, String> {
    let s = match spec {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.trim().to_string(),
        _ => String::new(),
    };
    if s.is_empty() {
        return Err(t2("нужен chat — id чата или точное название", "chat is required — the chat id or its exact title").into());
    }
    if let Ok(id) = s.parse::<i64>() {
        return b.chat(id);
    }
    let all = b.chats(500)?;
    let mut hits: Vec<&Chat> = all.iter().filter(|c| c.title == s).collect();
    if hits.is_empty() {
        let low = s.to_lowercase();
        hits = all.iter().filter(|c| c.title.to_lowercase() == low).collect();
    }
    match hits.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(crate::f2!("чата «{}» нет — возьми id из xfloat_tg_chats", "no chat “{}” — take the id from xfloat_tg_chats", s)),
        many => Err(crate::f2!("чатов «{}» несколько — укажи id: {}", "several chats “{}” — give the id: {}", s,
            many.iter().map(|c| c.id.to_string()).collect::<Vec<_>>().join(", "))),
    }
}

pub(crate) fn op_chats(b: &dyn Backend, pol: &Policy, query: &str, limit: usize) -> Value {
    let limit = limit.clamp(1, 200);
    let q = query.trim().to_lowercase();
    let all = match b.chats(if q.is_empty() { limit } else { 500 }) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let mut first_err = None;
    let mut out = Vec::new();
    for c in all.iter().filter(|c| q.is_empty() || c.title.to_lowercase().contains(&q)) {
        match pol.allows(c) {
            Ok(()) => out.push(pol.chat_json(c)),
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
        if out.len() >= limit {
            break;
        }
    }
    // Ни одного разрешённого при живых чатах — это «доступа нет», а не
    // «чатов нет»: агенту надо просить, а не искать дальше.
    if out.is_empty() {
        if let Some(e) = first_err {
            return fail(e);
        }
    }
    json!({"ok": true, "chats": out})
}

fn no_message(id: i64) -> String {
    crate::f2!("сообщения {} в этом чате нет — возьми id из xfloat_tg_read", "no message {} in this chat — take the id from xfloat_tg_read", id)
}

/// Номер сообщения (`message_id`, `before`) — числом или строкой.
fn message_id_of(req: &Value, key: &str) -> Result<Option<i64>, String> {
    let bad = || crate::f2!("{} — число из xfloat_tg_read", "{} is a number from xfloat_tg_read", key);
    match req.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => s.trim().parse().map(Some).map_err(|_| bad()),
        Some(v) => v.as_i64().map(Some).ok_or_else(bad),
    }
}

/// Лента чата или одно сообщение; `with_files` — вместе с файлами.
pub(crate) fn op_read(b: &dyn Backend, pol: &Policy, req: &Value, now: i64) -> Value {
    let c = match resolve(b, req.get("chat").unwrap_or(&Value::Null)) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    if let Err(e) = pol.allows(&c) {
        (pol.log)("tg_read", &pol.target(&c), false, &crate::f2!("отказ: {}", "denied: {}", e));
        return fail(e);
    }
    let limit = req.get("limit").and_then(Value::as_u64).unwrap_or(30).clamp(1, 200) as usize;
    let since = match parse_since(req.get("since"), now) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let (one, before) = match (message_id_of(req, "message_id"), message_id_of(req, "before")) {
        (Ok(a), Ok(b)) => (a, b.unwrap_or(0)),
        (Err(e), _) | (_, Err(e)) => return fail(e),
    };
    let got = match one {
        Some(id) => b.message(c.id, id).map(|m| vec![m]),
        None => b.history(c.id, limit, since, before),
    };
    match got {
        Ok(msgs) => {
            // Только чат и счёт: тела переписки в журнал не пишем.
            let mut detail = crate::f2!("сообщений: {}", "messages: {}", msgs.len());
            let mut out = json!({"ok": true, "chat": pol.chat_json(&c), "messages": msgs.iter().map(Msg::json).collect::<Vec<_>>()});
            // Лента длиннее одного ответа: чем листать дальше назад. Пустой
            // ответ — дальше ничего нет.
            if let (None, Some(first)) = (one, msgs.first()) {
                out["next_before"] = json!(first.id);
            }
            if req.get("with_files").and_then(Value::as_bool) == Some(true) {
                use base64::Engine;
                let b64 = base64::engine::general_purpose::STANDARD;
                let list: Vec<TgFile> = msgs.iter().filter_map(|m| m.file.clone()).collect();
                let f = crate::tg_files::collect(&list, &|x| b.fetch(x));
                // Файлы ушли агенту — журнал называет каждый, как у почты.
                detail.push_str(&format!("; {} {}", t2("файлы агенту:", "files to the agent:"),
                    if f.got.is_empty() { t2("нет", "none").to_string() } else { crate::mail::files_words(&f.got, 240, false) }));
                out["files"] = f.got.iter().map(|p| json!({"name": p.name, "data_b64": b64.encode(&p.bytes)})).collect();
                out["files_skipped"] = json!(f.skipped);
            }
            (pol.log)("tg_read", &pol.target(&c), true, &detail);
            out
        }
        Err(e) => {
            (pol.log)("tg_read", &pol.target(&c), false, &e);
            fail(e)
        }
    }
}

pub(crate) fn op_send(b: &dyn Backend, pol: &Policy, req: &Value) -> Value {
    let text = req.get("text").and_then(Value::as_str).unwrap_or("");
    let files = match crate::mail::files_of(req) {
        Ok(f) => f,
        Err(e) => return fail(e),
    };
    if text.trim().is_empty() && files.is_empty() {
        return fail(t2("нужен text или attach_paths — что отправить", "text or attach_paths is required — what to send"));
    }
    if text.chars().count() > 4096 {
        return fail(t2("сообщение длиннее 4096 знаков — Telegram его не примет", "the message is over 4096 characters — Telegram will not accept it"));
    }
    let c = match resolve(b, req.get("chat").unwrap_or(&Value::Null)) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let short = match (files.is_empty(), text.trim().is_empty()) {
        (true, _) => preview(text, 80),
        (_, true) => crate::tg_files::ask_words(&files),
        _ => format!("{} · {}", crate::tg_files::ask_words(&files), preview(text, 80)),
    };
    if let Err(e) = pol.allows(&c) {
        (pol.log)("tg_send", &pol.target(&c), false, &crate::f2!("отказ: {}", "denied: {}", e));
        return fail(e);
    }
    let body = match (files.is_empty(), text.trim().is_empty()) {
        (true, _) => preview(text, 400),
        (_, true) => crate::tg_files::ask_words(&files),
        _ => format!("{}\n\n{}", crate::tg_files::ask_words(&files), preview(text, 300)),
    };
    let ask = if pol.label.is_empty() {
        crate::f2!("Отправить в Telegram «{}»:\n{}", "Send to Telegram “{}”:\n{}", c.title, body)
    } else {
        crate::f2!("Отправить в Telegram «{}» ({}):\n{}", "Send to Telegram “{}” ({}):\n{}", c.title, pol.label, body)
    };
    if !(pol.confirm)(&ask) {
        (pol.log)("tg_send", &pol.target(&c), false, &crate::f2!("владелец не подтвердил: {}", "the owner did not confirm: {}", short));
        return fail(t2("владелец не подтвердил отправку", "the owner did not confirm sending"));
    }
    if !files.is_empty() {
        return send_files(b, pol, &c, text, &files, &short);
    }
    match b.send(c.id, text) {
        Ok(id) => {
            (pol.log)("tg_send", &pol.target(&c), true, &short);
            json!({"ok": true, "chat": pol.chat_json(&c), "message_id": id})
        }
        Err(e) => {
            (pol.log)("tg_send", &pol.target(&c), false, &format!("{short} — {e}"));
            fail(e)
        }
    }
}

/// Файлы — по одному сообщению на файл; текст — подписью к первому, а
/// длинный — отдельным сообщением перед ними. Оборвалось посередине —
/// называем, что уже ушло: повторить надо только остаток.
fn send_files(b: &dyn Backend, pol: &Policy, c: &Chat, text: &str, files: &[crate::mail::FilePart], short: &str) -> Value {
    let mut caption = text.trim();
    let mut ids: Vec<i64> = Vec::new();
    let mut gone: Vec<String> = Vec::new();
    let stop = |gone: &[String], e: String| {
        let e = if gone.is_empty() { e } else {
            crate::f2!("{} · уже ушло: {}", "{} · already sent: {}", e, gone.join(", "))
        };
        (pol.log)("tg_send", &pol.target(c), false, &format!("{short} — {e}"));
        fail(e)
    };
    if !crate::tg_files::fits_caption(caption) {
        match b.send(c.id, text) {
            Ok(id) => ids.push(id),
            Err(e) => return stop(&gone, e),
        }
        gone.push(t2("текст", "the text").into());
        caption = "";
    }
    for (i, f) in files.iter().enumerate() {
        let name = crate::mcp::safe_file_name(&f.name, i + 1);
        let sent = crate::share_send::TmpFile::write_as(&crate::daemon::dir(), &name, &f.bytes)
            .and_then(|(_guard, path)| b.send_file(c.id, &path, if i == 0 { caption } else { "" }));
        match sent {
            Ok(id) => ids.push(id),
            Err(e) => return stop(&gone, format!("{} — {e}", f.name)),
        }
        gone.push(f.name.clone());
    }
    (pol.log)("tg_send", &pol.target(c), true, short);
    json!({"ok": true, "chat": pol.chat_json(c), "message_ids": ids, "files": files.len()})
}

// ───────────────────────── входы из службы (mcp_op) ─────────────────────────

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

enum Target {
    User(String),
    Bot(String),
}

impl Target {
    fn id(&self) -> &str {
        match self {
            Target::User(x) | Target::Bot(x) => x,
        }
    }
}

/// Куда смотрит запрос агента: `account` или аккаунт человека по
/// умолчанию. Бот уведомлений агенту не достаётся НИКОГДА — см. tg_bot.
fn target_of(req: &Value) -> Result<Target, String> {
    let want = req.get("account").and_then(Value::as_str).map(str::trim).unwrap_or("");
    if want.is_empty() {
        return default_id().map(Target::User).ok_or_else(not_connected);
    }
    if is_user(want) {
        return Ok(Target::User(want.to_string()));
    }
    if want.eq_ignore_ascii_case(crate::tg_bot::NOTIFY_ID) {
        return Err(crate::tg_bot::notify_refusal());
    }
    if crate::tg_bot::exists(want) {
        return Ok(Target::Bot(want.to_lowercase()));
    }
    Err(no_account(want))
}

fn label_of(t: &Target) -> String {
    match t {
        Target::Bot(id) => crate::tg_bot::label(id),
        Target::User(id) if Some(id.as_str()) == default_id().as_deref() => String::new(),
        Target::User(id) => find(&lock(), id).map(|a| if a.title.is_empty() { a.id.clone() } else { a.title.clone() })
            .unwrap_or_else(|| id.clone()),
    }
}

fn backend(t: &Target, tok: crate::tg_bot::TokenFn) -> Result<Box<dyn Backend>, String> {
    match t {
        Target::User(id) => Ok(Box::new(Live(id.clone()))),
        Target::Bot(id) => Ok(Box::new(crate::tg_bot::open(id, tok)?)),
    }
}

fn with_policy(agent: &str, t: &Target, f: impl FnOnce(&Policy) -> Value) -> Value {
    let gate = |chat: &str| crate::daemon::ai_gate(agent, "tg", chat);
    let confirm = |text: &str| crate::daemon::ai_confirm_service(agent, text);
    let who = format!("ai:{agent}");
    let log = |ev: &str, target: &str, ok: bool, detail: &str| crate::audit::log_detail(ev, target, &who, ok, detail);
    let bare = matches!(t, Target::User(id) if Some(id.as_str()) == default_id().as_deref());
    let label = label_of(t);
    f(&Policy { gate: &gate, confirm: &confirm, log: &log, acct: t.id(), bare, label: &label })
}

/// Список чатов. С `account` — одного аккаунта; без — всех, к которым
/// агенту выдано хоть что-то (у каждого чата поле `account`).
pub(crate) fn mcp_chats(req: &Value, agent: &str, tok: crate::tg_bot::TokenFn) -> Value {
    let q = req.get("query").and_then(Value::as_str).unwrap_or("");
    let limit = (req.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize).clamp(1, 200);
    let explicit = req.get("account").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty());
    let targets: Vec<Target> = if explicit || ids().len() + crate::tg_bot::ids().len() <= 1 {
        match target_of(req) {
            Ok(t) => vec![t],
            Err(e) => {
                // Ни одного аккаунта, но боты есть — смотрим их.
                if explicit || crate::tg_bot::ids().is_empty() {
                    return fail(e);
                }
                crate::tg_bot::ids().into_iter().map(Target::Bot).collect()
            }
        }
    } else {
        let granted = match crate::daemon::ai_grant_list(agent, "tg") {
            Ok(l) => l,
            Err(e) => return fail(e),
        };
        let def = default_id();
        ids().into_iter().filter(|id| Live(id.clone()).ready()).map(Target::User)
            .chain(crate::tg_bot::ids().into_iter().map(Target::Bot))
            .filter(|t| list_touches(&granted, t.id(), matches!(t, Target::User(id) if Some(id) == def.as_ref())))
            .collect()
    };
    let mut out: Vec<Value> = Vec::new();
    let mut first_err = None;
    for t in &targets {
        let r = match backend(t, tok) {
            Ok(b) => with_policy(agent, t, |p| op_chats(b.as_ref(), p, q, limit)),
            Err(e) => fail(e),
        };
        if r.get("ok") == Some(&Value::Bool(true)) {
            out.extend(r.get("chats").and_then(Value::as_array).cloned().unwrap_or_default());
        } else if let Some(e) = r.get("error").and_then(Value::as_str) {
            first_err.get_or_insert(e.to_string());
        }
    }
    if out.is_empty() {
        if let Some(e) = first_err {
            return fail(e);
        }
        if targets.is_empty() {
            return fail(crate::f2!("{}: владелец не открыл этот ресурс агенту при выдаче доступа",
                "{}: the owner did not open this resource to the agent when granting access", "Telegram"));
        }
    }
    out.truncate(limit);
    json!({"ok": true, "chats": out})
}

pub(crate) fn mcp_read(req: &Value, agent: &str, tok: crate::tg_bot::TokenFn) -> Value {
    let t = match target_of(req) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    match backend(&t, tok) {
        Ok(b) => with_policy(agent, &t, |p| op_read(b.as_ref(), p, req, now())),
        Err(e) => fail(e),
    }
}

pub(crate) fn mcp_send(req: &Value, agent: &str, tok: crate::tg_bot::TokenFn) -> Value {
    let t = match target_of(req) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    match backend(&t, tok) {
        Ok(b) => with_policy(agent, &t, |p| op_send(b.as_ref(), p, req)),
        Err(e) => fail(e),
    }
}

// ───────────────────────── «Поделиться» (share_send) ─────────────────────────

fn share_policy<T>(agent: Option<&str>, t: &Target, f: impl FnOnce(&Policy) -> T) -> T {
    let gate = |chat: &str| match agent {
        Some(a) => crate::daemon::ai_gate(a, "tg", chat),
        None => Ok(()),
    };
    let confirm = |_: &str| true;
    let log = |_: &str, _: &str, _: bool, _: &str| {};
    let bare = matches!(t, Target::User(id) if Some(id.as_str()) == default_id().as_deref());
    let label = label_of(t);
    f(&Policy { gate: &gate, confirm: &confirm, log: &log, acct: t.id(), bare, label: &label })
}

pub(crate) fn share_check(account: &str, chat: &str, agent: Option<&str>, tok: crate::tg_bot::TokenFn)
    -> Result<(Chat, String), String> {
    let t = target_of(&json!({"account": account}))?;
    let b = backend(&t, tok)?;
    let c = resolve(b.as_ref(), &json!(chat))?;
    share_policy(agent, &t, |p| p.allows(&c))?;
    Ok((c, label_of(&t)))
}

/// Отправить часть передачи: файл с подписью или просто текст. Ok —
/// название чата.
pub(crate) fn share_deliver(account: &str, chat: &str, file: Option<&Path>, text: &crate::tg_fmt::Fmt,
    agent: Option<&str>, tok: crate::tg_bot::TokenFn) -> Result<String, String> {
    let t = target_of(&json!({"account": account}))?;
    let b = backend(&t, tok)?;
    let c = resolve(b.as_ref(), &json!(chat))?;
    share_policy(agent, &t, |p| p.allows(&c))?;
    match file {
        Some(f) => b.send_file_fmt(c.id, f, text)?,
        None => b.send_fmt(c.id, text)?,
    };
    Ok(c.title)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn upd(state: Value) -> Value {
        json!({"@type": "updateAuthorizationState", "authorization_state": state})
    }

    #[test]
    fn shagi_vhoda_po_obnovleniyam() {
        let mut st = Inner::new("main");
        st.client = Some(1);
        assert_eq!(st.apply(&upd(json!({"@type": "authorizationStateWaitTdlibParameters"}))), Effect::SendParams);
        assert_eq!(st.status()["state"], "off");
        assert_eq!(st.apply(&upd(json!({"@type": "authorizationStateWaitPhoneNumber"}))), Effect::None);
        assert_eq!(st.status()["state"], "need_phone");
        st.apply(&upd(json!({"@type": "authorizationStateWaitCode",
            "code_info": {"type": {"@type": "authenticationCodeTypeTelegramMessage"}}})));
        let s = st.status();
        assert_eq!(s["state"], "need_code");
        assert_eq!(s["code_via"], "telegrammessage");
        st.apply(&upd(json!({"@type": "authorizationStateWaitPassword", "password_hint": "кот"})));
        assert_eq!(st.status()["state"], "need_password");
        assert_eq!(st.status()["hint"], "кот");
        assert_eq!(st.apply(&upd(json!({"@type": "authorizationStateReady"}))), Effect::FetchMe);
        assert_eq!(st.status()["state"], "ready");
        assert!(st.status().get("me").is_none(), "пока getMe не ответил — без «кто»");
        st.me = Some(me_of(&json!({"first_name": "Анна", "last_name": "", "phone_number": "79000000000",
            "usernames": {"active_usernames": ["serg"]}})));
        let s = st.status();
        assert_eq!(s["me"]["name"], "Анна");
        assert_eq!(s["me"]["username"], "serg");
        assert_eq!(s["me"]["phone_masked"], "+79•••••••00");
        // Выход: Closing → Closed, клиента больше нет, «кто» забыт.
        st.apply(&upd(json!({"@type": "authorizationStateLoggingOut"})));
        assert_eq!(st.status()["state"], "off");
        assert_eq!(st.apply(&upd(json!({"@type": "authorizationStateClosed"}))), Effect::Closed);
        assert_eq!(st.client, None);
        assert!(st.me.is_none());
    }

    #[test]
    fn neznakomyy_shag_i_oshibka_parametrov() {
        let mut st = Inner::new("main");
        st.apply(&upd(json!({"@type": "authorizationStateWaitRegistration"})));
        let s = st.status();
        assert_eq!(s["state"], "error");
        assert!(s["error"].as_str().unwrap().contains("WaitRegistration"));
        // Параметры не подошли: шаг тот же, но окну — «error» и текст.
        let mut st = Inner::new("main");
        st.apply(&upd(json!({"@type": "authorizationStateWaitTdlibParameters"})));
        st.err = Some("bad".into());
        assert_eq!(st.status()["state"], "error");
        // Сдвинулись дальше — ошибка забыта.
        st.apply(&upd(json!({"@type": "authorizationStateWaitPhoneNumber"})));
        assert_eq!(st.status()["state"], "need_phone");
        assert!(st.status().get("error").is_none());
    }

    #[test]
    fn itog_otpravki_iz_obnovleniy() {
        let mut st = Inner::new("main");
        st.apply(&json!({"@type": "updateMessageSendSucceeded", "old_message_id": 5,
            "message": {"id": 1048576, "chat_id": 42}}));
        assert_eq!(st.sent.get(&(42, 5)), Some(&Ok(1048576)));
        st.apply(&json!({"@type": "updateMessageSendFailed", "old_message_id": 6,
            "message": {"id": 6, "chat_id": 42}, "error": {"code": 403, "message": "CHAT_WRITE_FORBIDDEN"}}));
        assert!(matches!(st.sent.get(&(42, 6)), Some(Err(_))));
    }

    #[test]
    fn parametry_tdlib_ploskie_i_bez_lishnego() {
        let p = tdlib_params(12345, "0123456789abcdef0123456789abcdef", std::path::Path::new("/x/tdlib"), &[7u8; 32]);
        assert_eq!(p["@type"], "setTdlibParameters");
        assert!(p.get("parameters").is_none(), "с 1.8.6 параметры плоские");
        assert_eq!(p["api_id"], 12345);
        assert_eq!(p["use_file_database"], false);
        assert_eq!(p["use_message_database"], true);
        assert_eq!(p["database_directory"], "/x/tdlib");
        use base64::Engine;
        let k = base64::engine::general_purpose::STANDARD.decode(p["database_encryption_key"].as_str().unwrap()).unwrap();
        assert_eq!(k, vec![7u8; 32]);
    }

    #[test]
    fn telefon_maskiruetsya() {
        assert_eq!(mask_phone("79000000000"), "+79•••••••00");
        assert_eq!(mask_phone(""), "");
        assert!(!mask_phone("+7 916 123-45-67").contains("123"));
    }

    #[test]
    fn tipy_chatov_i_soobshcheniy() {
        let c = chat_of(&json!({"id": -100, "title": "Новости", "unread_count": 3,
            "type": {"@type": "chatTypeSupergroup", "is_channel": true}}));
        assert_eq!((c.kind.as_str(), c.unread), ("channel", 3));
        assert_eq!(chat_of(&json!({"type": {"@type": "chatTypePrivate"}})).kind, "private");
        assert_eq!(chat_of(&json!({"type": {"@type": "chatTypeBasicGroup"}})).kind, "group");
        assert_eq!(text_of(&json!({"@type": "messageText", "text": {"text": "привет"}})), "привет");
        assert_eq!(text_of(&json!({"@type": "messagePhoto", "caption": {"text": "море"}})), "[фото] море");
        assert_eq!(text_of(&json!({"@type": "messageDocument", "document": {"file_name": "a.pdf"}, "caption": {"text": ""}})), "[файл] a.pdf");
        assert_eq!(text_of(&json!({"@type": "messageDice"})), "[Dice]");
    }

    #[test]
    fn since_chislom_i_otnositelno() {
        assert_eq!(parse_since(None, 1000), Ok(0));
        assert_eq!(parse_since(Some(&json!(500)), 1000), Ok(500));
        assert_eq!(parse_since(Some(&json!("2h")), 10_000), Ok(10_000 - 7200));
        assert_eq!(parse_since(Some(&json!("30m")), 10_000), Ok(10_000 - 1800));
        assert_eq!(parse_since(Some(&json!("1d")), 100), Ok(0));
        assert!(parse_since(Some(&json!("вчера")), 100).is_err());
        assert!(parse_since(Some(&json!(-5)), 100).is_err());
    }

    #[test]
    fn oshibki_tdlib_slovami() {
        assert!(human_err("PHONE_CODE_INVALID").contains("Код"));
        assert_eq!(human_err("SOMETHING_NEW"), "SOMETHING_NEW");
    }

    #[test]
    fn prevyu_odnoy_strokoy_i_s_obrezkoy() {
        assert_eq!(preview("a\n b", 80), "a b");
        let long = "я".repeat(100);
        let p = preview(&long, 80);
        assert_eq!(p.chars().count(), 81);
        assert!(p.ends_with('…'));
    }

    // ── шлюз на подделке ──

    struct Fake {
        chats: Vec<Chat>,
        sent: RefCell<Vec<(i64, String)>>,
    }

    impl Fake {
        fn new() -> Self {
            let c = |id, t: &str| Chat { id, title: t.into(), kind: "private".into(), unread: 0 };
            Fake { chats: vec![c(1, "Мама"), c(2, "Работа"), c(3, "Дубль"), c(4, "Дубль")], sent: RefCell::new(vec![]) }
        }
    }

    impl Backend for Fake {
        fn chats(&self, limit: usize) -> Result<Vec<Chat>, String> {
            Ok(self.chats.iter().take(limit).cloned().collect())
        }
        fn chat(&self, id: i64) -> Result<Chat, String> {
            self.chats.iter().find(|c| c.id == id).cloned().ok_or_else(|| "нет".to_string())
        }
        fn history(&self, chat: i64, limit: usize, _since: i64, before: i64) -> Result<Vec<Msg>, String> {
            let end = if before > 0 { before.min(3) } else { limit.min(3) as i64 };
            Ok(((end - limit as i64).max(0)..end).map(|i| Msg { id: i, date: i, from: "x".into(), out: false,
                text: format!("секрет-{chat}-{i}"),
                file: (i == 1).then(|| TgFile { name: "договор.pdf".into(), size: 5, handle: "7".into(), locked: false }) }).collect())
        }
        fn message(&self, chat: i64, id: i64) -> Result<Msg, String> {
            self.history(chat, 3, 0, 0)?.into_iter().find(|m| m.id == id).ok_or_else(|| no_message(id))
        }
        fn fetch(&self, f: &TgFile) -> Result<Vec<u8>, String> {
            Ok(format!("файл {}", f.handle).into_bytes())
        }
        fn send_file(&self, chat: i64, path: &Path, caption: &str) -> Result<i64, String> {
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if name.contains("сбой") {
                return Err("обрыв".into());
            }
            let body = std::fs::read_to_string(path).unwrap();
            self.sent.borrow_mut().push((chat, format!("{name}={body}|{caption}")));
            Ok(100 + self.sent.borrow().len() as i64)
        }
        fn send(&self, chat: i64, text: &str) -> Result<i64, String> {
            self.sent.borrow_mut().push((chat, text.into()));
            Ok(99)
        }
    }

    type Log = RefCell<Vec<(String, String, bool, String)>>;
    /// Итог прогона: (ответ, журнал, сколько раз переспросили).
    type Ran = (Value, Vec<(String, String, bool, String)>, usize);

    fn run(allowed: &[&str], yes: bool, f: impl FnOnce(&Policy) -> Value) -> Ran {
        run_in("main", true, "", allowed, yes, f)
    }

    fn run_in(acct: &str, bare: bool, label: &str, allowed: &[&str], yes: bool, f: impl FnOnce(&Policy) -> Value)
        -> Ran {
        let allowed: Vec<String> = allowed.iter().map(|s| s.to_string()).collect();
        // Как в службе: gate_allows — «*», точное, «база/*» и «база» открывают всё внутри.
        let gate = |item: &str| {
            let it = item.to_lowercase();
            let ok = allowed.iter().any(|a| {
                let a = a.to_lowercase();
                let base = a.strip_suffix("/*").unwrap_or(&a).to_string();
                a == "*" || a == it || (!base.contains('/') && it.starts_with(&format!("{base}/")))
            });
            if ok { Ok(()) } else { Err("доступ к Telegram не выдан".to_string()) }
        };
        let asked = RefCell::new(0usize);
        let confirm = |_: &str| { *asked.borrow_mut() += 1; yes };
        let log: Log = RefCell::new(vec![]);
        let logf = |ev: &str, t: &str, ok: bool, d: &str| log.borrow_mut().push((ev.into(), t.into(), ok, d.into()));
        let v = f(&Policy { gate: &gate, confirm: &confirm, log: &logf, acct, bare, label });
        let n = *asked.borrow();
        (v, log.into_inner(), n)
    }

    #[test]
    fn spisok_tolko_razreshyonnyh_chatov() {
        let b = Fake::new();
        // По id и по названию — оба способа выдачи работают.
        let (v, log, _) = run(&["1", "Работа"], true, |p| op_chats(&b, p, "", 50));
        let titles: Vec<&str> = v["chats"].as_array().unwrap().iter().map(|c| c["title"].as_str().unwrap()).collect();
        assert_eq!(titles, ["Мама", "Работа"]);
        assert!(log.is_empty(), "список чатов — не событие журнала");
        // Ничего не выдано — отказ с причиной, а не пустой список.
        let (v, _, _) = run(&[], true, |p| op_chats(&b, p, "", 50));
        assert_eq!(v["ok"], false);
        assert!(v["error"].as_str().unwrap().contains("не выдан"));
        // Фильтр по запросу.
        let (v, _, _) = run(&["1", "2"], true, |p| op_chats(&b, p, "раб", 50));
        assert_eq!(v["chats"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn chtenie_pishet_v_zhurnal_tolko_schyot() {
        let b = Fake::new();
        let (v, log, _) = run(&["2"], true, |p| op_read(&b, p, &json!({"chat": "Работа", "limit": 2}), 0));
        assert_eq!(v["ok"], true);
        assert_eq!(v["messages"].as_array().unwrap().len(), 2);
        assert_eq!(log.len(), 1);
        let (ev, target, ok, detail) = &log[0];
        assert_eq!((ev.as_str(), target.as_str(), *ok), ("tg_read", "Работа", true));
        assert!(!detail.contains("секрет"), "тело переписки в журнал не идёт: {detail}");
        // Чужой чат: отказ и след в журнале.
        let (v, log, _) = run(&["2"], true, |p| op_read(&b, p, &json!({"chat": 1}), 0));
        assert_eq!(v["ok"], false);
        assert_eq!((log[0].0.as_str(), log[0].2), ("tg_read", false));
        // Неоднозначное название — не угадываем.
        let (v, _, _) = run(&["3", "4"], true, |p| op_read(&b, p, &json!({"chat": "Дубль"}), 0));
        assert!(v["error"].as_str().unwrap().contains("3, 4"));
    }

    #[test]
    fn lenta_listaetsya_nazad() {
        let b = Fake::new();
        let read = |req: Value| run(&["2"], true, |p| op_read(&b, p, &req, 0)).0;
        let ids = |v: &Value| v["messages"].as_array().unwrap().iter().map(|m| m["id"].as_i64().unwrap()).collect::<Vec<_>>();
        let v = read(json!({"chat": 2, "limit": 3}));
        assert_eq!((ids(&v), v["next_before"].as_i64()), (vec![0, 1, 2], Some(0)));
        // Следующая порция — строго раньше названного; id можно и строкой.
        let v = read(json!({"chat": 2, "limit": 1, "before": "2"}));
        assert_eq!((ids(&v), v["next_before"].as_i64()), (vec![1], Some(1)));
        // Одно сообщение по id — листать нечего.
        assert!(read(json!({"chat": 2, "message_id": 1})).get("next_before").is_none());
        // Мусор вместо номера — отказ, а не лента с начала.
        let v = read(json!({"chat": 2, "before": "вчера"}));
        assert!(v["ok"] == false && v["error"].as_str().unwrap().contains("before"), "{v}");
    }

    #[test]
    fn otpravka_tolko_s_podtverzhdeniem_vladeltsa() {
        let b = Fake::new();
        let long = format!("{}ХВОСТ", "а".repeat(100));
        let (v, log, asked) = run(&["1"], false, |p| op_send(&b, p, &json!({"chat": "Мама", "text": long})));
        assert_eq!(v["ok"], false);
        assert_eq!(asked, 1);
        assert!(b.sent.borrow().is_empty());
        assert_eq!((log[0].0.as_str(), log[0].2), ("tg_send", false));
        let (v, _, asked) = run(&[], true, |p| op_send(&b, p, &json!({"chat": 1, "text": "hi"})));
        assert_eq!((v["ok"].as_bool(), asked), (Some(false), 0));
        // «Да» — ушло; в журнале превью не длиннее 80 знаков.
        let (v, log, _) = run(&["1"], true, |p| op_send(&b, p, &json!({"chat": "1", "text": long})));
        assert_eq!(v["ok"], true);
        assert_eq!(v["message_id"], 99);
        assert_eq!(b.sent.borrow().len(), 1);
        let detail = &log[0].3;
        assert!(detail.chars().count() <= 81, "{detail}");
        assert!(!detail.contains("ХВОСТ"));
        let (v, _, asked) = run(&["1"], true, |p| op_send(&b, p, &json!({"chat": 1, "text": "  "})));
        assert_eq!((v["ok"].as_bool(), asked), (Some(false), 0));
    }

    #[test]
    fn fayly_chata_agentu() {
        let b = Fake::new();
        // Без просьбы — только имя и размер; внутренний id наружу не идёт.
        let (v, log, _) = run(&["2"], true, |p| op_read(&b, p, &json!({"chat": 2}), 0));
        assert_eq!(v["messages"][1]["file"], json!({"name": "договор.pdf", "size": 5}));
        assert!(v.get("files").is_none() && !log[0].3.contains("договор"));
        // С просьбой — байты, и журнал называет файл.
        let (v, log, _) = run(&["2"], true, |p| op_read(&b, p, &json!({"chat": 2, "with_files": true}), 0));
        assert_eq!(v["files"].as_array().unwrap().len(), 1);
        assert!(log[0].3.contains("договор.pdf"), "{}", log[0].3);
        // Одно сообщение — id числом и строкой; чужого и кривого нет.
        for id in [json!(1), json!("1")] {
            let (v, _, _) = run(&["2"], true, |p| op_read(&b, p, &json!({"chat": 2, "message_id": id}), 0));
            assert_eq!(v["messages"].as_array().unwrap().len(), 1);
        }
        let (v, _, _) = run(&["2"], true, |p| op_read(&b, p, &json!({"chat": 2, "message_id": 77}), 0));
        assert!(v["error"].as_str().unwrap().contains("77"));
        let (v, _, _) = run(&["2"], true, |p| op_read(&b, p, &json!({"chat": 2, "message_id": "x"}), 0));
        assert_eq!(v["ok"], false);
        // Чат не выдан — файла нет.
        let (v, _, _) = run(&["2"], true, |p| op_read(&b, p, &json!({"chat": 1, "message_id": 1, "with_files": true}), 0));
        assert!(v["ok"] == false && v.get("files").is_none());
    }

    #[test]
    fn fayly_ot_agenta_s_podtverzhdeniem() {
        use base64::Engine;
        let f = |n: &str| json!({"name": n, "data_b64": base64::engine::general_purpose::STANDARD.encode(n)});
        let b = Fake::new();
        let asked = RefCell::new(String::new());
        let go = |req: Value, yes: bool| {
            let gate = |_: &str| Ok(());
            let confirm = |t: &str| { *asked.borrow_mut() = t.to_string(); yes };
            let log: Log = RefCell::new(vec![]);
            let logf = |ev: &str, t: &str, ok: bool, d: &str| log.borrow_mut().push((ev.into(), t.into(), ok, d.into()));
            let v = op_send(&b, &Policy { gate: &gate, confirm: &confirm, log: &logf, acct: "main", bare: true, label: "" }, &req);
            (v, log.into_inner())
        };
        let (v, _) = go(json!({"chat": 1, "attachments": [f("a.pdf")]}), false);
        assert!(v["ok"] == false && b.sent.borrow().is_empty());
        assert!(asked.borrow().contains("a.pdf (5 Б)"), "{}", asked.borrow());
        // Два файла: подпись — у первого, имена — как у исходных.
        let (v, log) = go(json!({"chat": 1, "text": "держи", "attachments": [f("a.pdf"), f("б.txt")]}), true);
        assert_eq!((v["ok"].as_bool(), v["files"].as_u64()), (Some(true), Some(2)));
        let got: Vec<String> = b.sent.borrow().iter().map(|x| x.1.clone()).collect();
        assert_eq!(got, ["a.pdf=a.pdf|держи", "б.txt=б.txt|"]);
        assert!(log[0].2 && log[0].3.contains("б.txt"));
        // Длинный текст — отдельным сообщением до файлов.
        b.sent.borrow_mut().clear();
        go(json!({"chat": 1, "text": "я".repeat(1025), "attachments": [f("a.pdf")]}), true);
        assert_eq!(b.sent.borrow().len(), 2);
        assert_eq!(b.sent.borrow()[1].1, "a.pdf=a.pdf|");
        // Обрыв на втором — сказано, что первый уже ушёл.
        let (v, log) = go(json!({"chat": 1, "attachments": [f("a.pdf"), f("сбой.txt")]}), true);
        let e = v["error"].as_str().unwrap();
        assert!(e.contains("сбой.txt") && e.contains("уже ушло: a.pdf"), "{e}");
        assert!(!log[0].2);
        // Имя-путь не уводит из временной папки.
        b.sent.borrow_mut().clear();
        go(json!({"chat": 1, "attachments": [f("..")]}), true);
        assert!(b.sent.borrow()[0].1.starts_with("вложение-1="), "{:?}", b.sent.borrow());
    }

    #[test]
    fn vydacha_po_akkauntu_i_staraya_bez_akkaunta() {
        let b = Fake::new();
        // «аккаунт/*» открывает весь аккаунт; у чатов — поле account.
        let (v, _, _) = run_in("rabochiy", false, "Рабочий", &["rabochiy/*"], true, |p| op_chats(&b, p, "", 50));
        assert_eq!(v["chats"].as_array().unwrap().len(), 4);
        assert_eq!(v["chats"][0]["account"], "rabochiy");
        // Чужой аккаунт и старая выдача без «аккаунт/» не основному — мимо.
        let (v, _, _) = run_in("rabochiy", false, "Рабочий", &["main/*", "Мама"], true, |p| op_chats(&b, p, "", 50));
        assert_eq!(v["ok"], false);
        // «аккаунт/название» и «аккаунт/id».
        let (v, _, _) = run_in("rabochiy", false, "Рабочий", &["rabochiy/Мама", "rabochiy/2"], true, |p| op_chats(&b, p, "", 50));
        let titles: Vec<&str> = v["chats"].as_array().unwrap().iter().map(|c| c["title"].as_str().unwrap()).collect();
        assert_eq!(titles, ["Мама", "Работа"]);
        // Основной аккаунт: старое «Мама» по-прежнему в силе.
        let (v, _, _) = run_in("main", true, "", &["Мама"], true, |p| op_chats(&b, p, "", 50));
        assert_eq!(v["chats"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn otpravka_ne_iz_osnovnogo_nazyvaet_akkaunt() {
        let b = Fake::new();
        let asked = RefCell::new(String::new());
        let gate = |_: &str| Ok(());
        let confirm = |t: &str| { *asked.borrow_mut() = t.to_string(); true };
        let log: Log = RefCell::new(vec![]);
        let logf = |ev: &str, t: &str, ok: bool, d: &str| log.borrow_mut().push((ev.into(), t.into(), ok, d.into()));
        let p = Policy { gate: &gate, confirm: &confirm, log: &logf, acct: "helper_bot", bare: false, label: "бот @helper_bot" };
        let v = op_send(&b, &p, &json!({"chat": 1, "text": "привет"}));
        assert_eq!(v["ok"], true);
        assert!(asked.borrow().contains("бот @helper_bot"), "{}", asked.borrow());
        assert_eq!(log.borrow()[0].1, "Мама · бот @helper_bot");
    }

    #[test]
    fn otsev_akkauntov_po_vydache() {
        let l = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(list_touches(&l(&["*"]), "work", false));
        assert!(list_touches(&l(&["work/*"]), "work", false));
        assert!(list_touches(&l(&["Work/123"]), "work", false));
        assert!(!list_touches(&l(&["main/*"]), "work", false));
        assert!(list_touches(&l(&["Мама"]), "main", true));
        assert!(!list_touches(&l(&["Мама"]), "work", false));
        assert!(!list_touches(&l(&[]), "main", true));
    }

    #[test]
    fn id_iz_imeni() {
        assert_eq!(slug("Рабочий", &[]), "rabochiy");
        assert_eq!(slug("Личный 2", &[]), "lichnyy-2");
        assert_eq!(slug("", &[]), "tg");
        assert_eq!(slug("!!!", &["tg".into()]), "tg2");
        assert_eq!(slug("notify", &[]), "notify2", "служебное имя бота уведомлений занято всегда");
        assert!(id_ok(&slug("Очень длинное название аккаунта", &[])));
        assert!(!id_ok("a/b"));
        assert!(!id_ok(".."));
    }

    #[test]
    fn staraya_baza_pereezzhaet_v_main() {
        let base = std::env::temp_dir().join(format!("xf-tdlib-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("files")).unwrap();
        std::fs::write(base.join("td.binlog"), b"bin").unwrap();
        std::fs::write(base.join(".key"), [7u8; 32]).unwrap();
        std::fs::write(base.join(".api"), b"{}").unwrap();
        assert!(migrate_layout(&base).unwrap());
        assert!(base.join("main/td.binlog").exists());
        assert!(base.join("main/.key").exists());
        assert!(base.join("main/files").is_dir());
        assert!(!base.join("td.binlog").exists());
        assert_eq!(load_metas_in(&base), vec![Meta { id: "main".into(), title: String::new() }]);
        // Второй запуск ничего не трогает.
        assert!(!migrate_layout(&base).unwrap());
        let _ = std::fs::remove_dir_all(&base);
    }
}
