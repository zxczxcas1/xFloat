//! Демон: держит открытый Vault и раздаёт значения по локальному сокету.
//!
//! В памяти живёт ТОЛЬКО обычный ключ. Критичный не кэшируется никогда:
//! на каждую его выдачу идём к карте заново, и там срабатывает касание.
//! Иначе тиринг был бы декорацией.
//!
//! Замок защёлкивается сам, когда ключ вынули из порта.

use crate::provision;
use crate::vault::Vault;

// «Поделиться» и «Люди» (волна 4) — своим файлом-потомком: видит
// внутренности службы, но не толкается с ними в одном файле.
#[path = "daemon_share.rs"]
mod share_glue;
#[path = "daemon_pw.rs"]
mod pw_glue;
// Волна 5B: ключи людей на серверах и закрытые ключи входов.
#[path = "daemon_keys.rs"]
mod keys_glue;
// Google: мастер подключения, вход OAuth, шлюз агентов (google.rs).
#[path = "daemon_google.rs"]
mod google_glue;
// «Сохранить в xFloat?» из браузера: единственная запись, доступная мосту.
#[path = "daemon_ext.rs"]
mod ext_glue;
use crate::{card, codesign, peer, ssh, token};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use crate::plat::fs::PermissionsExt;
use crate::plat::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

const POLL: Duration = Duration::from_millis(1500);

/// Файл политик демона. Пока политика одна — автоблокировка по простою.
fn policy_path() -> PathBuf {
    dir().join("policy.json")
}

/// Белый список клиентов сокета по cdhash. Работает без Apple Developer
/// ID: cdhash — хеш кода, есть и у ad-hoc подписи. Формат:
/// {"mode":"off|enforce","allow":{"<cdhash>":"метка"}}.
fn trust_path() -> PathBuf {
    dir().join("trust.json")
}

/// cdhash → метка. Пусто, если файла нет.
fn trust_load() -> (bool, std::collections::BTreeMap<String, String>) {
    let v: Value = std::fs::read_to_string(trust_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(json!({}));
    let enforce = v.get("mode").and_then(Value::as_str) == Some("enforce");
    let map = v
        .get("allow")
        .and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    (enforce, map)
}

fn trust_save(enforce: bool, map: &std::collections::BTreeMap<String, String>) -> Result<()> {
    let v = json!({
        "mode": if enforce { "enforce" } else { "off" },
        "allow": map,
    });
    std::fs::write(trust_path(), serde_json::to_string_pretty(&v)?)?;
    std::fs::set_permissions(trust_path(), std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Отказ белого списка — вслух.
///
/// Одна строка JSON, потом вычитать вход и закрыть по-хорошему. Порядок
/// важен: если закрыть сокет с непрочитанным запросом внутри, ядро
/// пошлёт сброс и клиент не увидит даже того, что мы успели написать.
fn deny(
    stream: &UnixStream,
    allow: &std::collections::BTreeMap<String, String>,
    who: Option<&crate::codesign::Signed>,
) {
    // Только пара ПРО ЭТОГО клиента. Чужая сказала бы отказанному
    // «программа обновилась» про кого-то другого — и он поверил бы, что
    // это про него: окно-то его собственное.
    let mine = who.and_then(|s| s.cdhash.clone());
    let pairs: Vec<Value> = renewed(allow, &seen_clients())
        .into_iter()
        .filter(|p| mine.as_deref().is_some_and(|h| p["new"] == h))
        .collect();
    let body = json!({
        "ok": false,
        "code": "e_trust_denied",
        "error": t2("служба отклонила соединение: этот клиент не в белом списке", "the service refused the connection: this client is not on the allow-list"),
        "file": trust_path().to_string_lossy(),
        "renewed": pairs,
    });
    if let Ok(mut w) = stream.try_clone() {
        let _ = writeln!(w, "{body}");
        let _ = w.flush();
    }
    // Вычитать то, что клиент уже прислал, — иначе close даст сброс.
    if let Ok(r) = stream.try_clone() {
        let mut line = String::new();
        let _ = BufReader::new(r).read_line(&mut line);
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

/// cdhash клиентов, которых демон видел с последнего старта — сырьё для
/// «доверять виденным». (cdhash → человекочитаемая метка.)
static SEEN_CLIENTS: std::sync::OnceLock<Mutex<std::collections::BTreeMap<String, String>>> =
    std::sync::OnceLock::new();

fn note_seen(cdhash: &str, label: &str) {
    SEEN_CLIENTS
        .get_or_init(|| Mutex::new(Default::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(cdhash.to_string(), label.to_string());
}

fn renewed(
    allow: &std::collections::BTreeMap<String, String>,
    seen: &std::collections::BTreeMap<String, String>,
) -> Vec<Value> {
    let mut out = Vec::new();
    for (new_hash, label) in seen {
        if label.is_empty() || allow.contains_key(new_hash) {
            continue;
        }
        for (old_hash, old_label) in allow {
            // team:… — не отпечаток файла, у него метка своя.
            if old_hash.starts_with("team:") || old_label != label {
                continue;
            }
            out.push(json!({"old": old_hash, "new": new_hash, "label": label}));
        }
    }
    out
}

fn seen_clients() -> std::collections::BTreeMap<String, String> {
    SEEN_CLIENTS
        .get_or_init(|| Mutex::new(Default::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Один замок на ВСЕ файлы состояния демона. Соединения обслуживаются
/// каждое своим потоком, плюс сторожевой поток гоняет автосинк, а правка
/// этих файлов — «прочитать, изменить поле, записать». Без замка два
/// потока читают одно и то же и второй затирает правку первого: отметка
/// свежести резерва откатывалась бы назад, и отставший резерв показывался
/// бы свежим — то есть система лгала бы ровно там, ради чего файл заведён.
static STATE_LOCK: Mutex<()> = Mutex::new(());

/// Прочитать JSON-файл состояния. Всегда объект — на битом или пустом
/// файле начинаем с пустого, иначе запись поля паникует на индексации.
fn state_read(path: &PathBuf) -> Value {
    let v = std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_else(|| json!({}));
    if v.is_object() { v } else { json!({}) }
}

/// Записать атомарно: во временный файл рядом, затем rename. На POSIX
/// rename в пределах каталога неделим, поэтому читатель видит либо
/// прежний файл целиком, либо новый целиком — но никогда обрезанный.
/// Прежний `fs::write` сначала УСЕКАЛ файл: обрыв питания или ENOSPC
/// оставляли битый JSON, а он читается как «отметок нет» — то есть снова
/// «резерв свежий» и «ротация не нужна» там, где это неправда.
fn state_write(path: &PathBuf, v: &Value) {
    let tmp = path.with_extension("tmp");
    let ok = (|| -> Result<()> {
        use std::io::Write as _;
        use crate::plat::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(v.to_string().as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })()
    .is_ok();
    if !ok {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Прочитать → изменить → записать под общим замком. Всё, что правит
/// файлы состояния, обязано ходить только этим путём.
pub(crate) fn state_update(path: &PathBuf, f: impl FnOnce(&mut Value)) {
    let _g = STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut v = state_read(path);
    f(&mut v);
    state_write(path, &v);
}

fn policy_load() -> Value {
    let _g = STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    state_read(&policy_path())
}

/// Выводить ли приложение на передний план, когда вставили ключ.
///
/// Ключ в порту — это заявка на работу: человек воткнул его именно
/// затем, чтобы что-то открыть. Заставлять его после этого искать окно
/// (а на маке ещё и вспоминать, что программа живёт в трее) — лишний шаг
/// на ровном месте. Выключается, если мешает.
pub fn open_on_insert() -> bool {
    policy_load()
        .get("open_on_insert")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

fn app_path() -> Option<String> {
    policy_load()
        .get("app_path")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|p| std::path::Path::new(p).exists())
}

/// Показать окно приложения. Запустит его, если оно закрыто.
fn raise_app() {
    #[cfg(target_os = "macos")]
    {
        // Знаем путь — открываем ИМЕННО эту копию. Не знаем (приложение
        // ещё ни разу не запускалось) — падаем на bundle id: лучше
        // поднять хоть что-то, чем не поднять ничего.
        let _ = match app_path() {
            Some(p) => std::process::Command::new("open").args(["-a", &p]).output(),
            None => std::process::Command::new("open")
                .args(["-b", "com.code-nox.secretsYubikey"])
                .output(),
        };
    }
    #[cfg(target_os = "linux")]
    {
        let path = app_path();
        std::thread::spawn(move || {
            let child = match &path {
                Some(p) => std::process::Command::new(p).spawn(),
                None => std::process::Command::new("gtk-launch")
                    // Имя файла меню — по идентификатору компонента.
                    .arg("com.codenox.xfloat")
                    .spawn()
                    .or_else(|_| std::process::Command::new("xfloat").spawn()),
            };
            if let Ok(mut ch) = child {
                let _ = ch.wait();
            }
        });
    }
}

/// Слать ли системные уведомления. По умолчанию ДА: молчаливая система,
/// которая не сказала про отсутствующий резерв, хуже надоедливой.
/// Выключается одной настройкой (см. действие policy).
pub fn notify_enabled() -> bool {
    policy_load()
        .get("notify")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

fn load_autolock() -> bool {
    policy_load()
        .get("autolock")
        .and_then(Value::as_bool)
        .unwrap_or(true) // по умолчанию включена: «по умолчанию критично всё»
}

fn save_autolock(on: bool) {
    // Пишем ПОЛЕ, а не файл: рядом лежит выбор основного ключа, и полная
    // перезапись стирала бы его при каждом переключении автоблокировки.
    state_update(&policy_path(), |v| v["autolock"] = json!(on));
}

fn load_lock_on_removal() -> bool {
    policy_load()
        .get("lock_on_removal")
        .and_then(Value::as_bool)
        .unwrap_or(true) // по умолчанию вкл: вынул ключ — сессия гаснет
}

fn save_lock_on_removal(on: bool) {
    state_update(&policy_path(), |v| v["lock_on_removal"] = json!(on));
}

/// Основной ключ, выбранный человеком в приложении. Нужен, когда в портах
/// несколько YubiKey: крейт в open() отказывается гадать, какой из них наш.
/// Переменная AGENT_SERIAL перебивает выбор — она для скриптов и стенда.
pub fn primary_serial() -> Option<u32> {
    policy_load()
        .get("primary_serial")
        .and_then(Value::as_u64)
        .map(|n| n as u32)
}

fn save_primary(serial: Option<u32>) {
    state_update(&policy_path(), |v| match serial {
        Some(s) => v["primary_serial"] = json!(s),
        None => {
            if let Some(m) = v.as_object_mut() {
                m.remove("primary_serial");
            }
        }
    });
}

pub fn primary_device() -> crate::device::Kind {
    if let Some(k) = std::env::var("AGENT_DEVICE").ok().and_then(|s| crate::device::Kind::parse(s.trim())) {
        return k;
    }
    policy_load()
        .get("primary_device")
        .and_then(Value::as_str)
        .and_then(crate::device::Kind::parse)
        .unwrap_or(crate::device::Kind::Yubi)
}

fn save_primary_device(k: crate::device::Kind) {
    state_update(&policy_path(), |v| v["primary_device"] = json!(k.as_str()));
}

/// Какой Рутокен считать рабочим, когда их несколько: серийник (или
/// номер слота). Переменная AGENT_RT_SLOT перебивает — она для скриптов.
pub fn primary_rt() -> Option<String> {
    if let Ok(s) = std::env::var("AGENT_RT_SLOT") {
        if !s.trim().is_empty() {
            return Some(s.trim().to_string());
        }
    }
    policy_load()
        .get("primary_rt")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn save_primary_rt(serial: Option<&str>) {
    state_update(&policy_path(), |v| match serial {
        Some(s) => v["primary_rt"] = json!(s),
        None => {
            if let Some(m) = v.as_object_mut() {
                m.remove("primary_rt");
            }
        }
    });
}

fn backups_path() -> PathBuf {
    dir().join("backups.json")
}

/// Когда был перевыпуск после потери ключа. Это ЧЕРТА: всё, что не
/// менялось после неё, лежало в снимке на утраченном ключе и подлежит
/// смене на самих сервисах. Отдельного списка задач не заводим — метка
/// `changed` у записей и так двигается при каждой смене секрета, значит
/// прогресс считается сам и не может разойтись с действительностью.
fn incident_at() -> u64 {
    let _g = STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    state_read(&backups_path())
        .get("incident_at")
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

fn set_incident(at: u64) {
    state_update(&backups_path(), |v| {
        if at == 0 {
            if let Some(m) = v.as_object_mut() {
                m.remove("incident_at");
            }
        } else {
            v["incident_at"] = json!(at);
        }
    });
}

fn pass_skip_path() -> PathBuf {
    dir().join("pass-skip.json")
}

pub(crate) fn pass_skip(principal: &str, on: bool) {
    state_update(&pass_skip_path(), |v| {
        if on {
            v[principal] = json!(true);
        } else if let Some(m) = v.as_object_mut() {
            m.remove(principal);
        }
    });
}

fn pass_skipped(principal: &str) -> bool {
    let _g = STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    state_read(&pass_skip_path()).get(principal).is_some()
}

/// Команды постановки строки пропуска, выданные службой: в журнал они
/// идут своей строкой, а не как «команда агента». Сверяем целиком.
static PASS_SCRIPTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Целиком, без обрезки: команда агента с тем же началом и своим хвостом
/// обязана попасть в журнал.
fn pass_script_seen(cmd: &str) -> bool {
    PASS_SCRIPTS.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|x| x == cmd)
}

fn ssh_pubs_path() -> PathBuf {
    dir().join("ssh-pubs.json")
}

pub(crate) fn ssh_pubs_load() -> std::collections::BTreeMap<String, String> {
    let _g = STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    state_read(&ssh_pubs_path())
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn ssh_pubs_save(serial: &str, line: &str) {
    ssh_pubs_put(serial, line)
}

fn ssh_pubs_put(serial: &str, line: &str) {
    state_update(&ssh_pubs_path(), |v| {
        v[serial] = json!(line);
    });
}

/// Открытые ключи резервов, кроме железки открытой сессии: её ключ
/// раздаётся основным путём.
fn backup_ssh_lines(current: &str) -> Vec<(String, String)> {
    ssh_pubs_load().into_iter().filter(|(k, _)| k != current).collect()
}

fn backups_load() -> (u64, std::collections::BTreeMap<String, u64>) {
    let _g = STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let v = state_read(&backups_path());
    let changed = v.get("vault_changed").and_then(Value::as_u64).unwrap_or(0);
    let keys = v
        .get("keys")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, x)| x.as_u64().map(|n| (k.clone(), n)))
                .collect()
        })
        .unwrap_or_default();
    (changed, keys)
}

/// Vault изменился — с этого мига все резервы считаются отставшими.
/// Зовётся из ВСЕХ мест, где Vault переписывается: правка, перенос, git-синк.
///
/// Правка ОДНОЙ операцией под замком, а не «прочитать → записать» двумя:
/// иначе между ними успевает вклиниться другой поток, и его отметка
/// теряется — резерв, отставший на самом деле, показывался бы свежим.
fn backups_stamp_vault() {
    state_update(&backups_path(), |v| {
        v["vault_changed"] = json!(Daemon::now_secs());
    });
}

/// Резерв сведён с Vault — отметка свежести на этот ключ. Ставится
/// ПОСЛЕ записи, поэтому отметка ключа не может оказаться старше Vault.
/// То же по строковому серийнику: у Рутокена он не число (11223344 —
/// шестнадцатеричный), и приводить его к u32 значило бы терять железки.
fn backups_stamp_key_str(serial: &str) {
    state_update(&backups_path(), |v| {
        if !v["keys"].is_object() {
            v["keys"] = json!({});
        }
        v["keys"][serial] = json!(Daemon::now_secs());
    });
}

/// Забыть утраченный ключ: он больше не резерв, показывать его свежесть
/// нельзя. Тоже одной операцией под общим замком.
fn backups_forget_key(serial: &str) {
    state_update(&backups_path(), |v| {
        if let Some(m) = v["keys"].as_object_mut() {
            m.remove(serial);
        }
    });
}

pub fn idle_minutes() -> u64 {
    state_read(&policy_path())
        .get("idle_minutes")
        .and_then(Value::as_u64)
        .unwrap_or(10)
        .clamp(1, 480)
}

fn save_idle_minutes(m: u64) {
    state_update(&policy_path(), |v| v["idle_minutes"] = json!(m.clamp(1, 480)));
}

/// Порог простоя. AGENT_IDLE_SECS укорачивает его для стендовых проверок
/// и старше настройки: стенду нужны секунды, а не минуты.
fn idle_limit() -> Duration {
    std::env::var("AGENT_IDLE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(idle_minutes() * 60))
}

/// Активность считается по ЛЮБОЙ операции с секретами, включая подписи
/// ssh-agent — они идут мимо handle(), поэтому отметка глобальная.
static LAST_OP: std::sync::OnceLock<Mutex<std::time::Instant>> = std::sync::OnceLock::new();

pub(crate) fn note_activity() {
    *LAST_OP
        .get_or_init(|| Mutex::new(std::time::Instant::now()))
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = std::time::Instant::now();
}

fn idle_for() -> Duration {
    LAST_OP
        .get_or_init(|| Mutex::new(std::time::Instant::now()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .elapsed()
}

struct Pending {
    id: u64,
    reason: String,
    button: String,
    /// Кто начал запрос: app | ext | agent | other | service. Окно по
    /// нему решает, звать ли Touch ID само: на запрос, который начало НЕ
    /// окно и не браузер (агент ИИ), отпечаток сам не поднимается — палец
    /// по привычке не должен подтверждать то, чего человек не начинал.
    from: &'static str,
    /// Ответ окна: Some(Some(pin)) — ввели, Some(None) — отменили,
    /// None — ещё ждём.
    answer: Option<Option<Zeroizing<String>>>,
    /// Окно предупредило «осталась последняя попытка», и человек
    /// согласился её потратить (card::guard).
    last_try: bool,
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);

/// Ожидающий выбор при регистрации пасскея: куда сохранить и с каким
/// уровнем. По образцу `Pending`, но содержимое богатое (варианты
/// карточек), а не PIN. `req` уходит окну через статус, окно отвечает
/// `placement_answer`. Пасскей — редкая операция, одно окно за раз хватает.
struct Placement {
    id: u64,
    req: Value,
    /// Some(v) — окно ответило (v может нести cancel), None — ещё ждём.
    answer: Option<Value>,
}
static PLACEMENT: Mutex<Option<Placement>> = Mutex::new(None);
/// Идёт ли ПРЯМО СЕЙЧАС операция, требующая касания ключа. Окно
/// показывает по ней сцену касания для запросов, которые начал не оно
/// само (например, критичный вход из браузера): свои операции окно и так
/// знает, а вот про чужие узнать больше неоткуда. Счётчик, а не флаг:
/// операций может идти несколько, и гасить сцену должна ПОСЛЕДНЯЯ.
static TOUCHING: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static PENDING_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
/// Когда окно в последний раз опросило статус С ПОМЕТКОЙ ui. По ней
/// решаем, есть ли кому показать пин-пад: расширение и cron тоже
/// опрашивают статус, но пометки не ставят.
static UI_SEEN: Mutex<Option<std::time::Instant>> = Mutex::new(None);

/// Поколение разблокировки: растёт на каждом открытии Vault. Доступ для
/// ИИ привязан к поколению — запер и открыл снова, и старый доступ мёртв,
/// даже если его срок ещё не вышел.
static UNLOCK_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Какие записи видит ИИ через MCP.
#[derive(Clone, Debug)]
enum AiScope {
    All,
    Tags(Vec<String>),
    Cats(Vec<String>),
    Names(Vec<String>),
}

#[derive(Clone, Debug)]
struct AiGrant {
    /// Секунды эпохи; `u64::MAX` — до запирания Vault.
    until: u64,
    scope: AiScope,
    /// Разрешён ли показ значений (`xfloat_reveal`) — каждый раз с PIN.
    reveal: bool,
    /// Разрешена ли правка полей записей (имя, логин, адрес, категория…).
    /// Секреты ИИ не меняет никогда; каждая запись Vault — касание ключа.
    edit: bool,
    crit: Option<std::sync::Arc<CritKey>>,
    pin: Option<std::sync::Arc<HeldPin>>,
    snap: Option<std::sync::Arc<Snap>>,
    /// Имя доступа для человека («Claude Code · Project»). Служба
    /// собирает его сама: клиент из `initialize` и папка процесса MCP от
    /// ядра. Доступ по имени НЕ ищется — только по `bound`.
    who: String,
    bound: Option<crate::aibind::McpPeer>,
    /// Другие процессы MCP того же живого клиента (`Bind::Sibling`):
    /// приложение Claude держит два сервера xFloat, работают оба.
    also: Vec<crate::aibind::ProcId>,
    /// Какие чаты Telegram агенту можно читать и куда писать:
    /// `<аккаунт>/<id или название>`, `<аккаунт>/*` — весь аккаунт (или бот),
    /// `"*"` — все (кроме бота уведомлений — он агентам не даётся никогда);
    /// старое «чат» без «аккаунт/» — чат аккаунта по умолчанию; пусто —
    /// Telegram агенту закрыт.
    /// Проверяет `ai_gate(agent, "tg", чат)`.
    tg: Vec<String>,
    /// Свой подкаталог мастер-соединений ssh этого агента
    /// (`~/.ssh/xfloat-cm/<cm>`): отзыв одного агента закрывает только его
    /// соединения, а соседние агенты работают дальше. Короткий — предел
    /// длины пути unix-сокета (~104 байта).
    cm: String,
    /// То же для почты: папки/ящики; `"*"` — все; пусто — почта закрыта.
    mail: Vec<String>,
    /// Google (google.rs): `<адрес>/gmail`, `<адрес>/gmail#send`,
    /// `<адрес>/drive`, `<адрес>/drive#share`, `<адрес>/docs`,
    /// `<адрес>/sheets`, `<адрес>/calendar`, `<адрес>/*`; `"*"` — все.
    google: Vec<String>,
    auto: bool,
    /// Пропуск на время доступа (pass.rs): вход на серверы обычным ssh без
    /// касаний ключа. Только у доступа «одним касанием»; `None` — не выдан
    /// (в записях нет входов по SSH, ключа не коснулись под подпись).
    /// Временный ключ живёт в нём и стирается вместе с доступом.
    pass: Option<std::sync::Arc<crate::pass::Pass>>,
}

/// Зовут модули Telegram и почты (пишутся параллельно) — до их прихода
/// в сборке функция ни разу не вызвана.
#[allow(dead_code)]
/// Пускает ли выданный агенту доступ к ресурсу: `resource` — "tg" или
/// "mail", `item` — чат (id или название) либо папка/ящик почты.
/// Ok — доступ действует и в его списке есть `item` или `"*"`.
///
/// Зовут модули Telegram и почты перед каждым чтением и отправкой от
/// имени агента: `crate::daemon::ai_gate(agent, "tg", chat)`. Сравнение
/// без учёта регистра, пробелы по краям не считаются.
pub(crate) fn ai_gate(agent: &str, resource: &str, item: &str) -> Result<(), String> {
    // Отказ шлюза — отказ xFloat, а не сбой операции: журнал это различает.
    ai_gate_check(agent, resource, item).inspect_err(|_| crate::audit::refuse_mark())
}

fn ai_gate_check(agent: &str, resource: &str, item: &str) -> Result<(), String> {
    let now = Daemon::now_secs();
    let slot = AI_GRANT.lock().unwrap_or_else(|e| e.into_inner());
    // Доступ — того ПРОЦЕССА, что спрашивает (aibind.rs), а не того, чьим
    // именем он назвался. Имя лишь сверяем: это тот же доступ.
    let me = CUR_PROC.with(|c| c.get());
    let Some(g) = slot.iter().find(|g| holds(g, me) && g.who == agent && g.until > now) else {
        return Err(t2("доступ для ИИ не выдан: владелец выдаёт его в xFloat",
                      "AI access is not granted: the owner grants it in xFloat").to_string());
    };
    let (list, what) = match resource {
        "tg" => (&g.tg, t2("Telegram", "Telegram")),
        "mail" => (&g.mail, t2("почта", "mail")),
        "google" => (&g.google, "Google"),
        _ => return Err(format!("{} «{resource}»", t2("неизвестный ресурс", "unknown resource"))),
    };
    if gate_allows(list, item) {
        return Ok(());
    }
    Err(if list.is_empty() {
        crate::f2!("{}: владелец не открыл этот ресурс агенту при выдаче доступа",
                   "{}: the owner did not open this resource to the agent when granting access", what)
    } else {
        crate::f2!("{}: «{}» не входит в выданный список",
                   "{}: \"{}\" is not in the granted list", what, item.trim())
    })
}

/// Весь список ресурса у агента (`tg`/`mail`) — чтобы модуль не ходил
/// в сеть ради аккаунтов, которых в выдаче нет вовсе. Решает по-прежнему
/// `ai_gate` на каждом чате; это только отсев.
pub(crate) fn ai_grant_list(agent: &str, resource: &str) -> Result<Vec<String>, String> {
    let now = Daemon::now_secs();
    let slot = AI_GRANT.lock().unwrap_or_else(|e| e.into_inner());
    let me = CUR_PROC.with(|c| c.get());
    let Some(g) = slot.iter().find(|g| holds(g, me) && g.who == agent && g.until > now) else {
        crate::audit::refuse_mark();
        return Err(t2("доступ для ИИ не выдан: владелец выдаёт его в xFloat",
                      "AI access is not granted: the owner grants it in xFloat").to_string());
    };
    Ok(match resource {
        "tg" => g.tg.clone(),
        "mail" => g.mail.clone(),
        "google" => g.google.clone(),
        _ => vec![],
    })
}

/// Разрешает ли список `item`: `"*"` — всё; `"ящик/*"` или просто `"ящик"`
/// — всё внутри ящика (почта спрашивает «ящик/папка», «ящик/#send»);
/// иначе точное совпадение без учёта регистра. Пустой `item` не проходит
/// никогда (кроме `"*"`).
fn gate_allows(list: &[String], item: &str) -> bool {
    let item = item.trim().to_lowercase();
    list.iter().any(|x| {
        let x = x.trim().to_lowercase();
        if x == "*" {
            return true;
        }
        if item.is_empty() {
            return false;
        }
        if x == item {
            return true;
        }
        let base = x.strip_suffix("/*").unwrap_or(&x);
        !base.is_empty() && !base.contains('/') && item.starts_with(&format!("{base}/"))
    })
}

#[cfg(test)]
mod gate_tests {
    use super::gate_allows;
    #[test]
    fn papka_i_vsyo_vnutri() {
        let l = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(gate_allows(&l(&["gmail/*"]), "gmail/INBOX"));
        assert!(gate_allows(&l(&["gmail/*"]), "gmail/#send"));
        assert!(gate_allows(&l(&["gmail/*"]), "gmail/*"));
        assert!(gate_allows(&l(&["gmail"]), "gmail/INBOX"));
        assert!(!gate_allows(&l(&["gmail/*"]), "work/INBOX"));
        assert!(gate_allows(&l(&["gmail/INBOX"]), "gmail/inbox"));
        assert!(!gate_allows(&l(&["gmail/INBOX"]), "gmail/#send"));
        assert!(gate_allows(&l(&["*"]), "anything"));
        assert!(gate_allows(&l(&["Лена"]), "лена"));
        assert!(!gate_allows(&l(&[]), "gmail/INBOX"));
    }

    /// Google: «<адрес>/*» — всё аккаунта; служба — без отправки и без
    /// выдачи доступа к файлам: это отдельные пункты.
    #[test]
    fn google_po_akkauntam_i_sluzhbam() {
        let l = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(gate_allows(&l(&["owner@example.com/*"]), "owner@example.com/gmail#send"));
        assert!(gate_allows(&l(&["Owner@example.com"]), "owner@example.com/drive#share"));
        assert!(gate_allows(&l(&["owner@example.com/gmail"]), "owner@example.com/gmail"));
        assert!(!gate_allows(&l(&["owner@example.com/gmail"]), "owner@example.com/gmail#send"));
        assert!(!gate_allows(&l(&["owner@example.com/drive"]), "owner@example.com/drive#share"));
        assert!(!gate_allows(&l(&["owner@example.com/*"]), "work@example.com/gmail"));
    }
}

/// Просьба агента подтвердить критичное действие (удалить, перенести,
/// отправить письмо). Окно показывает её из `status.ai_confirm` и
/// отвечает `ai_confirm_answer {id, ok}`.
struct ConfirmAsk {
    id: u64,
    agent: String,
    text: String,
    at: u64,
    answer: Option<bool>,
    /// Тревога, а не обычная просьба: окно рисует её красным и кнопкой по
    /// умолчанию делает «нет» (смена ключа сервера).
    danger: bool,
}

/// «Открой экран»: агент-помощник настройки (xfloat_setup open=…) просит
/// окно перейти на вкладку. Окно берёт его из `status` и сравнивает `at`.
static UI_GOTO: Mutex<Option<(String, u64)>> = Mutex::new(None);
static AI_CONFIRM: Mutex<Vec<ConfirmAsk>> = Mutex::new(Vec::new());
static AI_CONFIRM_CV: std::sync::Condvar = std::sync::Condvar::new();
static AI_CONFIRM_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub(crate) fn ai_confirm(agent: &str, text: &str, timeout_secs: u64) -> bool {
    ai_confirm_answered(agent, text, timeout_secs) == Some(true)
}

pub(crate) fn ai_confirm_service(agent: &str, text: &str) -> bool {
    let me = CUR_PROC.with(|c| c.get());
    let now = Daemon::now_secs();
    let auto = AI_GRANT.lock().unwrap_or_else(|e| e.into_inner()).iter()
        .any(|g| holds(g, me) && g.who == agent && g.until > now && g.auto);
    if !auto {
        return ai_confirm(agent, text, 120);
    }
    let text: String = text.chars().take(600).collect();
    crate::audit::log_detail("ai_confirm", "", &format!("ai:{agent}"), true,
        &crate::f2!("без вопроса, разрешено при выдаче: {}", "without asking, allowed by the grant: {}", text));
    true
}

/// То же, но отличает «нет» (`Some(false)`) от молчания (`None`).
fn ai_confirm_answered(agent: &str, text: &str, timeout_secs: u64) -> Option<bool> {
    let text: String = text.chars().take(600).collect();
    let ans = confirm_wait_answer(agent, &text, timeout_secs.clamp(5, 900), true, false);
    if ans != Some(true) {
        crate::audit::refuse_mark();
    }
    crate::audit::log_detail("ai_confirm", "", &format!("ai:{agent}"), ans == Some(true), &text);
    ans
}

/// Очередь просьб: «да» — true, «нет» и молчание — false.
#[cfg(test)]
fn confirm_wait(agent: &str, text: &str, timeout_secs: u64, raise: bool) -> bool {
    confirm_wait_answer(agent, text, timeout_secs, raise, false) == Some(true)
}

/// Сама очередь просьб: положить, (поднять окно), ждать ответа или срока.
/// `None` — срок вышел без ответа.
fn confirm_wait_answer(agent: &str, text: &str, timeout_secs: u64, raise: bool, danger: bool) -> Option<bool> {
    let id = AI_CONFIRM_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    AI_CONFIRM.lock().unwrap_or_else(|e| e.into_inner()).push(ConfirmAsk {
        id,
        agent: agent.chars().take(80).collect(),
        text: text.to_string(),
        at: Daemon::now_secs(),
        answer: None,
        danger,
    });
    if raise {
        std::thread::spawn(raise_app);
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
    let mut q = AI_CONFIRM.lock().unwrap_or_else(|e| e.into_inner());
    let ok = loop {
        if let Some(a) = q.iter().find(|x| x.id == id).and_then(|x| x.answer) {
            break Some(a);
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break None;
        }
        q = AI_CONFIRM_CV.wait_timeout(q, left).unwrap_or_else(|e| e.into_inner()).0;
    };
    q.retain(|x| x.id != id);
    ok
}

/// Ответ окна на просьбу `ai_confirm`. `false` — такой просьбы уже нет
/// (истекла или на неё ответили).
fn ai_confirm_answer(id: u64, ok: bool) -> bool {
    let mut q = AI_CONFIRM.lock().unwrap_or_else(|e| e.into_inner());
    let Some(x) = q.iter_mut().find(|x| x.id == id && x.answer.is_none()) else {
        return false;
    };
    x.answer = Some(ok);
    drop(q);
    AI_CONFIRM_CV.notify_all();
    true
}

/// Ждущие ответа просьбы — для `status`: старшая первой.
fn ai_confirm_pending() -> Vec<Value> {
    AI_CONFIRM.lock().unwrap_or_else(|e| e.into_inner()).iter()
        .filter(|x| x.answer.is_none())
        .map(|x| json!({"id": x.id, "agent": x.agent, "text": x.text, "at": x.at, "danger": x.danger}))
        .collect()
}

/// Ключ критичного слоя и PIN доступа «одним касанием» (см. `AI_HELD`).
type HeldKeys = (std::sync::Arc<CritKey>, Option<std::sync::Arc<HeldPin>>);

thread_local! {
    /// Ключ критичного слоя и PIN доступа «одним касанием» — на время
    /// ОДНОГО запроса MCP от агента с таким доступом. Ставит и снимает
    /// только `mcp_op` (`HeldScope`); прочие пути службы его не видят:
    /// поток на соединение, и снимается он при выходе из запроса.
    /// Читают его `CritSlot::new` (критичный ключ без 9D) и `vault_mutate`
    /// (переспросить PIN у карты без окна, если её забрал чужой процесс).
    static AI_HELD: std::cell::RefCell<Option<HeldKeys>> =
        const { std::cell::RefCell::new(None) };
}

/// Держит `AI_HELD` на время запроса MCP и снимает его при выходе.
struct HeldScope;
impl HeldScope {
    fn set(g: &AiGrant) -> Option<HeldScope> {
        let k = g.crit.clone()?;
        AI_HELD.with(|h| *h.borrow_mut() = Some((k, g.pin.clone())));
        Some(HeldScope)
    }
}
impl Drop for HeldScope {
    fn drop(&mut self) {
        AI_HELD.with(|h| *h.borrow_mut() = None);
    }
}

/// Открывает ли `dek` критичное в этом Vault: пробуем первое попавшееся
/// запечатанное (у входа AAD = id, у плоской записи — имя). Критичного
/// нет вовсе — проверить нечем, считаем годным (перевыпуск ключей и так
/// снимает доступы ИИ, см. `rekey`).
fn crit_dek_fits(v: &Vault, dek: &[u8; 32]) -> bool {
    for r in &v.records {
        for a in &r.creds {
            if let Some(sl) = &a.sealed {
                return sl.open(dek, &a.id).is_ok();
            }
        }
        if r.creds.is_empty() {
            if let Some(sl) = &r.sealed {
                return sl.open(dek, &r.name).is_ok();
            }
        }
    }
    true
}

fn held_dek() -> Option<Zeroizing<[u8; 32]>> {
    AI_HELD.with(|h| h.borrow().as_ref().map(|(k, _)| Zeroizing::new(*k.0)))
}

fn held_pin() -> Option<Zeroizing<String>> {
    AI_HELD.with(|h| h.borrow().as_ref().and_then(|(_, p)| p.as_ref().map(|p| p.0.clone())))
}

pub(crate) fn ai_note_ssh(client: &str, dest: &str, pid: i32) {
    let Some(who) = client.strip_prefix("ai:") else { return };
    if ai_session_of(pid).is_some() {
        return;
    }
    let now = Daemon::now_secs();
    if AI_GRANT.lock().unwrap_or_else(|e| e.into_inner()).iter()
        .any(|g| g.who == who && g.until > now) {
        return;
    }
    let peer = ssh_peer(pid);
    {
        let mut q = AI_REQUEST.lock().unwrap_or_else(|e| e.into_inner());
        if q.as_ref().is_some_and(|a| now < a.at + 15 * 60) {
            return;
        }
        *q = Some(AiAsk::new(who.to_string(),
            crate::f2!("ходит на сервера прямым ssh ({}) — каждый вход просит касания; выдайте доступ «одним касанием»",
                       "logs into servers with plain ssh ({}) — every login asks for a touch; grant access with \"one touch\"", dest),
            now, peer));
    }
}

static AI_PW_ASK: std::sync::Mutex<Option<(String, String, String, u64)>> = std::sync::Mutex::new(None);

/// Агент представился и ждёт доступа.
#[derive(Clone)]
struct AiAsk {
    id: u64,
    who: String,
    why: String,
    at: u64,
    /// Процесс MCP, который просит (от ядра). `None` — просьба пришла
    /// через ssh-agent: процесса MCP нет.
    peer: Option<crate::aibind::McpPeer>,
}
static AI_REQUEST: std::sync::Mutex<Option<AiAsk>> = std::sync::Mutex::new(None);
static AI_ASK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl AiAsk {
    fn new(who: String, why: String, at: u64, peer: Option<crate::aibind::McpPeer>) -> AiAsk {
        AiAsk { id: AI_ASK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed), who, why, at, peer }
    }
}

/// Имя доступа, выданного приложению Claude: он один на все чаты.
fn app_grant_name() -> String {
    t2("Claude · все чаты", "Claude · all chats").to_string()
}

/// Claude, из чьего терминала идёт `ssh` (процесс `pid`), — по проверенной
/// подписи. Просьба о доступе из ssh запоминает его: без этого доступ
/// выдавался «на имя» и не работал, пока агент не вызовет инструмент.
fn ssh_peer(pid: i32) -> Option<crate::aibind::McpPeer> {
    let (root, signer) = crate::codesign::agent_over(pid)?;
    let f = crate::procinfo::facts(root)?;
    if f.start == 0 {
        return None;
    }
    let id = crate::aibind::ProcId { pid: root, start: f.start };
    Some(crate::aibind::McpPeer {
        proc: crate::aibind::NO_PROC,
        parent: (!crate::aibind::is_app(&signer)).then_some(id),
        parent_name: f.name,
        cwd: f.cwd,
        client: "Claude Code".into(),
        session: String::new(),
        root: Some(id),
        signer,
    })
}

/// Проверенное службой о процессе — для окна: папка, клиент, номер.
/// `app` — доступ получат все чаты приложения Claude.
fn peer_json(p: &crate::aibind::McpPeer) -> Value {
    let pid = if p.proc == crate::aibind::NO_PROC { p.root.map_or(0, |r| r.pid) } else { p.proc.pid };
    json!({"app": p.app(), "pid": pid, "cwd": p.cwd, "client": p.client,
           "parent": p.parent_name, "parent_pid": p.parent.map(|x| x.pid)})
}

/// Держит ли доступ `g` процесс `me`.
fn holds(g: &AiGrant, me: Option<crate::aibind::ProcId>) -> bool {
    match (&g.bound, me) {
        (Some(b), Some(p)) => b.proc == p || g.also.contains(&p),
        _ => false,
    }
}

/// Жив ли процесс — тот же номер и то же время запуска.
fn proc_alive(p: crate::aibind::ProcId) -> bool {
    crate::procinfo::facts(p.pid).is_some_and(|f| f.start == p.start)
}

/// Итог поиска доступа для процесса MCP (`Daemon::mcp_find`).
enum Found {
    /// Держит доступ с этим именем.
    Mine(String),
    Ask(String, Option<crate::aibind::McpPeer>),
    None,
}

static AI_REBIND_NO: Mutex<Vec<crate::aibind::ProcId>> = Mutex::new(Vec::new());

/// Вопрос «подключился заново» из обычного ssh остался без ответа:
/// (процесс, до какого времени из ssh не спрашиваем). Вызов инструмента
/// спросит и раньше — там агент ждёт ответа, а не стучится в цикле.
static AI_REBIND_QUIET: Mutex<Vec<(crate::aibind::ProcId, u64)>> = Mutex::new(Vec::new());
const AI_REBIND_QUIET_SECS: u64 = 30 * 60;

/// Один вопрос на процесс за раз: агент открывает несколько ssh сразу, и
/// каждый спросил бы своё. Остальные ждут ответа на первый.
type RebindLocks = Vec<(crate::aibind::ProcId, std::sync::Arc<Mutex<()>>)>;
static AI_REBIND_LOCKS: Mutex<RebindLocks> = Mutex::new(Vec::new());

fn rebind_lock(p: crate::aibind::ProcId) -> std::sync::Arc<Mutex<()>> {
    let mut l = AI_REBIND_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, m)) = l.iter().find(|(id, _)| *id == p) {
        return m.clone();
    }
    if l.len() >= 64 {
        l.remove(0);
    }
    let m = std::sync::Arc::new(Mutex::new(()));
    l.push((p, m.clone()));
    m
}

/// Поднимать ли вопрос «подключился заново» и сколько ждать ответа.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RebindAsk {
    /// Не спрашивать (журнал, отметки, первый обход посредников).
    No,
    Ssh,
    /// Вызов инструмента.
    Tool,
}

impl RebindAsk {
    fn of(action: &str, req: &Value) -> RebindAsk {
        match action {
            "mcp_route" if req.get("ask").and_then(Value::as_bool) == Some(true) => RebindAsk::Ssh,
            "mcp_log" | "mcp_route" | "mcp_route_note" | "mcp_pass_line" | "mcp_pass_done" => RebindAsk::No,
            _ => RebindAsk::Tool,
        }
    }
    fn secs(self) -> u64 {
        if self == RebindAsk::Ssh { 80 } else { 120 }
    }
}

/// Проверенный по подписи клиент процесса MCP — один раз на жизнь
/// процесса: проверка подписи приложения небесплатна, а запросов много.
type Signers = Vec<(crate::aibind::ProcId, Option<(crate::aibind::ProcId, String)>)>;
static AI_SIGNERS: Mutex<Signers> = Mutex::new(Vec::new());

fn signer_of(p: crate::aibind::ProcId) -> Option<(crate::aibind::ProcId, String)> {
    if p.start == 0 {
        return None;
    }
    let mut c = AI_SIGNERS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, s)) = c.iter().find(|(id, _)| *id == p) {
        return s.clone();
    }
    let got = crate::codesign::agent_client(p.pid)
        .and_then(|(pid, s)| Some((crate::aibind::ProcId { pid, start: proc_start(pid)? }, s)));
    if c.len() >= 64 {
        c.remove(0);
    }
    c.push((p, got.clone()));
    got
}

static AI_ROLES: std::sync::Mutex<std::collections::BTreeMap<String, String>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Снимок записей области ИИ на время замка. Без Debug-вывода значений.
struct Snap(Vec<crate::vault::Record>);
impl std::fmt::Debug for Snap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Snap({} записей)", self.0.len())
    }
}

/// Доступ ИИ выдан и не истёк (без проверки области). Для Telegram:
/// пока ИИ работает, токен бота живёт и на замке — иначе кнопку
/// «Отозвать» было бы некому услышать.
pub(crate) fn ai_active() -> bool {
    let now = Daemon::now_secs();
    AI_GRANT.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|g| g.until > now)
}

thread_local! {
    /// Агент текущего запроса MCP — по нему выбирается ЕГО доступ.
    static CUR_AGENT: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    /// Процесс MCP текущего запроса (от ядра) — по нему, а не по имени,
    /// ищется его доступ (aibind.rs).
    static CUR_PROC: std::cell::Cell<Option<crate::aibind::ProcId>> = const { std::cell::Cell::new(None) };
    /// Номер процесса на том конце соединения — ставит `serve`.
    static CONN_PID: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
}

/// Vault запирается: если доступ ИИ выдан — снять снимок его записей,
/// чтобы агенты доработали срок. Зовётся ДО замены состояния на Locked.
fn ai_freeze(st: &State) {
    let State::Unlocked { vault, .. } = st else { return };
    let mut slot = AI_GRANT.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_empty() {
        return;
    }
    let service = Daemon::service_names();
    let mut lines = Vec::new();
    for g in slot.iter_mut() {
        let recs: Vec<crate::vault::Record> = vault.records.iter()
            .filter(|r| !service.contains(&r.name) && Daemon::in_scope(&g.scope, r))
            .cloned()
            .collect();
        lines.push((g.who.clone(), recs.len(), g.until));
        g.snap = Some(std::sync::Arc::new(Snap(recs)));
    }
    drop(slot);
    std::thread::spawn(move || crate::telegram::ai_locked_notice(&lines));
}

/// PIN в памяти на срок доступа: без вывода в Debug, обнуляется сам.
struct HeldPin(Zeroizing<String>);
impl std::fmt::Debug for HeldPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HeldPin(…)")
    }
}

pub(crate) fn ai_pin_for(client_pid: i32) -> Option<Zeroizing<String>> {
    let now = Daemon::now_secs();
    let holders: Vec<(crate::aibind::ProcId, std::sync::Arc<HeldPin>)> = AI_GRANT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|g| g.until > now)
        .filter_map(|g| Some((g.bound.as_ref()?.proc, g.pin.clone()?, g.also.clone())))
        .flat_map(|(first, pin, also)| std::iter::once(first).chain(also).map(move |p| (p, pin.clone())))
        .collect();
    if holders.is_empty() {
        return None;
    }
    let ids: Vec<crate::aibind::ProcId> = holders.iter().map(|(id, _)| *id).collect();
    let i = holder_in_chain(&ids, client_pid, proc_step)?;
    Some(holders[i].1 .0.clone())
}

/// Доступ, в чьей сессии запущен процесс `pid`: среди его предков —
/// клиент MCP (Claude Code), которому доступ выдан. Имя доступа.
///
/// Шире, чем `ai_pin_for`: там потомки самого процесса MCP (ssh, который
/// запустил xFloat), здесь — всё, что запустил агент в своём терминале.
/// Поэтому PIN этим процессам не подставляем — только узнаём «свой».
pub(crate) fn ai_session_of(pid: i32) -> Option<String> {
    let now = Daemon::now_secs();
    let clients: Vec<(crate::aibind::ProcId, String)> = AI_GRANT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|g| g.until > now)
        .filter_map(|g| Some((g.bound.clone()?, g.who.clone())))
        .flat_map(|(b, who)| grant_roots(&b).into_iter().map(move |r| (r, who.clone())))
        .collect();
    if clients.is_empty() {
        return None;
    }
    let ids: Vec<crate::aibind::ProcId> = clients.iter().map(|(id, _)| *id).collect();
    holder_in_chain(&ids, pid, proc_step).map(|i| clients[i].1.clone())
}

/// Откуда растёт сессия агента: клиент процесса MCP и, если клиент —
/// пусковая обёртка (приложение Claude запускает сервер через свой
/// `disclaimer`), ещё и тот, кто её запустил: терминал чата живёт в
/// соседней ветке под самим приложением. Привязку доступа к процессу
/// (aibind) это не меняет — только «чей это ssh».
fn session_roots(parent: crate::aibind::ProcId) -> Vec<crate::aibind::ProcId> {
    session_roots_by(parent, |p| {
        let f = crate::procinfo::facts(p)?;
        let above = proc_step(f.ppid).map(|(_, s)| s).unwrap_or(0);
        Some((f.ppid, above, f.name))
    })
}

/// Чьи потомки — сессия этого доступа: клиент процесса MCP и проверенный
/// по подписи клиент над ним. У приложения Claude второе — само приложение,
/// то есть терминалы всех его чатов.
fn grant_roots(b: &crate::aibind::McpPeer) -> Vec<crate::aibind::ProcId> {
    let mut out = b.parent.map(session_roots).unwrap_or_default();
    if let Some(r) = b.root.filter(|r| !out.contains(r)) {
        out.push(r);
    }
    out
}

/// Приложение Claude перезапущено, а процессы MCP ещё не приходили: ssh из
/// нового приложения получает его доступ сразу (правило то же, что в
/// `aibind::judge`: прежнее приложение умерло, подпись та же).
fn app_came_back(pid: i32) -> bool {
    let now = Daemon::now_secs();
    let orphan = |g: &AiGrant| g.until > now
        && g.bound.as_ref().is_some_and(|b| b.app() && !b.root.is_some_and(proc_alive));
    if !AI_GRANT.lock().unwrap_or_else(|e| e.into_inner()).iter().any(orphan) {
        return false;
    }
    let Some(me) = ssh_peer(pid).filter(|p| p.app()) else { return false };
    let mut slot = AI_GRANT.lock().unwrap_or_else(|e| e.into_inner());
    let Some(g) = slot.iter_mut().filter(|g| orphan(g))
        .find(|g| g.bound.as_ref().is_some_and(|b| b.signer == me.signer)) else { return false };
    let was = g.bound.as_ref().and_then(|b| b.root).map_or(0, |r| r.pid);
    let (who, root) = (g.who.clone(), me.root.map_or(0, |r| r.pid));
    g.bound = Some(me);
    g.also.clear();
    drop(slot);
    println!("доступ ИИ «{who}»: приложение Claude перезапущено (процесс {was} → {root}), доступ сохранён");
    crate::audit::log_detail("ai_rebind", "", &who, true, &crate::f2!(
        "приложение Claude перезапущено: процесс {} → {}",
        "the Claude app was restarted: process {} → {}", was, root));
    true
}

/// `look`: родитель процесса, время запуска родителя и имя самого процесса.
fn session_roots_by(
    parent: crate::aibind::ProcId,
    look: impl Fn(i32) -> Option<(i32, u64, String)>,
) -> Vec<crate::aibind::ProcId> {
    let mut out = vec![parent];
    if let Some((above, start, name)) = look(parent.pid) {
        if crate::procinfo::is_launcher(&name) && above > 1 {
            out.push(crate::aibind::ProcId { pid: above, start });
        }
    }
    out
}

pub(crate) fn pass_for(pid: i32) -> Option<(std::sync::Arc<crate::pass::Pass>, String)> {
    pass_held(pid).or_else(|| app_came_back(pid).then(|| pass_held(pid)).flatten())
}

fn pass_held(pid: i32) -> Option<(std::sync::Arc<crate::pass::Pass>, String)> {
    let now = Daemon::now_secs();
    let held: Vec<(crate::aibind::McpPeer, std::sync::Arc<crate::pass::Pass>, String)> = AI_GRANT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|g| g.until > now)
        .filter_map(|g| Some((g.bound.clone()?, g.pass.clone()?, g.who.clone())))
        .collect();
    if held.is_empty() {
        return None;
    }
    let mut ids = Vec::new();
    let mut owner = Vec::new();
    for (i, (b, _, _)) in held.iter().enumerate() {
        let mut roots = vec![b.proc];
        roots.extend(grant_roots(b));
        for r in roots {
            ids.push(r);
            owner.push(i);
        }
    }
    let i = owner[holder_in_chain(&ids, pid, proc_step)?];
    Some((held[i].1.clone(), held[i].2.clone()))
}

/// Время запуска процесса — пара к номеру («тот же процесс или нет»).
pub(crate) fn proc_start(pid: i32) -> Option<u64> {
    proc_step(pid).map(|(_, s)| s).filter(|s| *s != 0)
}

/// Входы по SSH из записей доступа — куда пускает пропуск. Тем же
/// правилом, каким сервер ищет посредник обычного ssh (mcp_route.rs):
/// пустой адрес входа — адрес записи; запись старого вида — сервер по
/// способу «ssh» или категории «srv».
fn pass_targets(
    records: &[crate::vault::Record],
    scope: &AiScope,
    service: &std::collections::HashSet<String>,
) -> Vec<crate::pass::Target> {
    let mut out: Vec<crate::pass::Target> = Vec::new();
    let mut put = |addr: &str, user: &str| {
        if let Some((host, port, user)) = crate::mcp::target(addr, user) {
            let t = crate::pass::Target { host, port, user };
            if !out.contains(&t) {
                out.push(t);
            }
        }
    };
    for r in records.iter().filter(|r| !service.contains(&r.name) && Daemon::in_scope(scope, r)) {
        for a in r.creds.iter().filter(|a| a.kind == "ssh") {
            put(if a.addr.trim().is_empty() { &r.addr } else { &a.addr }, &a.username);
        }
        if r.creds.is_empty() && (r.auth.iter().any(|x| x == "ssh") || r.category == "srv") {
            put(&r.addr, &r.username);
        }
    }
    out
}

/// Доступ снят: закрыть ssh-процессы, вошедшие по его пропуску. Номер
/// сверяем со временем запуска и именем — чужой процесс под тем же
/// номером не тронем. ssh, ушедший в фон (ControlPersist — номер уже
/// другой), находим по самому соединению с сервером.
fn pass_close(p: &crate::pass::Pass) -> usize {
    let used = p.take_used();
    let is_ssh = |pid: i32| crate::procinfo::facts(pid).filter(|f| f.name == "ssh");
    let mut pids: Vec<i32> = used.iter()
        .filter(|u| is_ssh(u.pid).is_some_and(|f| f.start == u.start))
        .map(|u| u.pid)
        .collect();
    let conns: std::collections::HashSet<&crate::procinfo::Tcp> = used.iter().flat_map(|u| u.tcp.iter()).collect();
    if !conns.is_empty() {
        for pid in crate::procinfo::all_pids() {
            if !pids.contains(&pid) && is_ssh(pid).is_some()
                && crate::procinfo::tcp_conns(pid).iter().any(|c| conns.contains(c))
            {
                pids.push(pid);
            }
        }
    }
    for pid in &pids {
        #[cfg(unix)]
        // SAFETY: kill не трогает память; процесс — свой ssh, проверен
        // выше. Не вышло (успел завершиться) — и не надо.
        unsafe {
            libc::kill(*pid, libc::SIGTERM);
        }
        #[cfg(not(unix))]
        let _ = pid;
    }
    pids.len()
}

/// ssh-процессы агентов, для которых соединение xFloat уже открыто
/// (отметку ставит посредник, mcp_route.rs): (процесс, до какого времени).
static SSH_ROUTED: Mutex<Vec<(crate::aibind::ProcId, u64)>> = Mutex::new(Vec::new());

/// Сколько секунд живёт отметка: от ответа помощнику до подписи проходят
/// доли секунды, запас — на медленную сеть и ProxyJump.
const SSH_ROUTED_SECS: u64 = 120;

fn ssh_routed_note(id: crate::aibind::ProcId, now: u64) {
    let mut v = SSH_ROUTED.lock().unwrap_or_else(|e| e.into_inner());
    v.retain(|(p, until)| *until > now && *p != id);
    // Потолок: агент в цикле не раздует список.
    if v.len() >= 256 {
        v.remove(0);
    }
    v.push((id, now + SSH_ROUTED_SECS));
}

pub(crate) fn ssh_routed(pid: i32) -> bool {
    let now = Daemon::now_secs();
    let mut v = SSH_ROUTED.lock().unwrap_or_else(|e| e.into_inner());
    v.retain(|(_, until)| *until > now);
    if !v.iter().any(|(p, _)| p.pid == pid) {
        return false;
    }
    // Номер процесса мог достаться другому — сверяем время запуска.
    let start = proc_step(pid).map(|(_, s)| s).unwrap_or(0);
    v.iter().any(|(p, _)| p.pid == pid && (p.start == 0 || p.start == start))
}

/// Какой из `holders` — предок процесса `pid` (или он сам). Вверх по
/// родителям: ssh → (sh) → процесс MCP; глубина с запасом на обёртки
/// (sudo, sh -c, ansible), но не бесконечно. Время запуска сверяем,
/// когда оно известно: номер умершего процесса система отдаёт новым.
fn holder_in_chain(
    holders: &[crate::aibind::ProcId],
    pid: i32,
    step: impl Fn(i32) -> Option<(i32, u64)>,
) -> Option<usize> {
    let mut p = pid;
    for _ in 0..16 {
        if p <= 1 {
            break;
        }
        let (ppid, start) = step(p)?;
        if let Some(i) = holders
            .iter()
            .position(|id| id.pid == p && (id.start == 0 || id.start == start))
        {
            return Some(i);
        }
        p = ppid;
    }
    None
}

/// Родитель процесса и время его запуска (0 — система не сказала).
fn proc_step(pid: i32) -> Option<(i32, u64)> {
    #[cfg(windows)]
    {
        crate::plat::proc::parent_of(pid as u32).map(|(pp, _)| (pp as i32, 0))
    }
    #[cfg(not(windows))]
    {
        crate::procinfo::facts(pid).map(|f| (f.ppid, f.start))
    }
}

/// Ключ критичного слоя в памяти: без вывода в Debug, обнуляется сам.
struct CritKey(Zeroizing<[u8; 32]>);
impl std::fmt::Debug for CritKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CritKey(…)")
    }
}

/// Убрать доступ ИИ целиком: грант с ключом критичных и мастер-соединения
/// SSH, которые MCP держит открытыми на срок доступа (mcp.rs). Сокет
/// мастера снимаем и просим мастер выйти: иначе соединение пережило бы
/// отзыв, и вход по нему шёл бы без касания.
pub(crate) fn ai_wipe() -> usize {
    ai_drop(|_| true)
}

fn ai_drop(which: impl Fn(&AiGrant) -> bool) -> usize {
    let mut slot = AI_GRANT.lock().unwrap_or_else(|e| e.into_inner());
    let before = slot.len();
    let mut gone: Vec<String> = Vec::new();
    let mut passes = Vec::new();
    slot.retain(|g| {
        if which(g) {
            gone.push(g.cm.clone());
            passes.extend(g.pass.clone());
            false
        } else {
            true
        }
    });
    let had = slot.len() != before;
    let left = !slot.is_empty();
    let hold = slot.iter().any(|g| g.crit.is_some());
    drop(slot);
    if had && !hold {
        ssh_hold(false);
    }
    let mut closing = 0;
    if had {
        let only = if hold { Some(gone) } else { None };
        closing = crate::mcp::count_masters(only.as_deref());
        std::thread::spawn(move || {
            crate::mcp::close_masters(only.as_deref());
        });
        // Токен бота держался на замке только ради ИИ — больше незачем.
        if !left && !crate::device::verified() {
            crate::telegram::release();
        }
    }
    // Вошедшие по пропуску — закрыть: «отозвал» значит «всё оборвалось»,
    // а не «новые входы запрещены, старые живут».
    for p in &passes {
        closing += pass_close(p);
    }
    closing
}

fn unsent_notice() {
    let title = t2("Правки не отправлены", "Edits not sent");
    let text = t2("Ключ вынут, а правки с этого компьютера не ушли в синхронизацию. Вставьте ключ, когда будет сеть.",
        "The key was removed before the edits from this computer were synced. Insert it again when you are online.");
    crate::remind::show(title, text);
    crate::telegram::plain_notice(&format!("⚠️ {title}\n{text}"));
}

/// Что сторож знает про проверку PIN у открытого Vault (см. `pin_watch`).
#[derive(Default)]
struct PinWatch {
    /// В этом открытом сеансе PIN на ключе был проверен.
    was_ok: bool,
    /// Сколько тиков подряд проверки нет.
    lost_ticks: u32,
    told: bool,
}

static PIN_WATCH: Mutex<PinWatch> = Mutex::new(PinWatch { was_ok: false, lost_ticks: 0, told: false });
static AGENT_WAIT_TOLD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Автосинк уже отметил, что ждёт PIN: одна строка в журнале, а не по
/// строке каждые пять минут.
static SYNC_WAITS_PIN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn pin_watch_step(w: &mut PinWatch, open: bool, verified: bool) -> bool {
    if !open {
        *w = PinWatch::default();
        return false;
    }
    if verified {
        *w = PinWatch { was_ok: true, lost_ticks: 0, told: false };
        return false;
    }
    if !w.was_ok || w.told {
        return false;
    }
    w.lost_ticks += 1;
    if w.lost_ticks < 4 {
        return false;
    }
    w.told = true;
    true
}

fn pin_watch(d: &Daemon) {
    let open = matches!(&*d.state.lock().unwrap(), State::Unlocked { .. });
    if open {
        // Vault открыли — «агент ждёт» снова можно будет сказать.
        AGENT_WAIT_TOLD.store(false, std::sync::atomic::Ordering::Relaxed);
    }
    // Идёт касание или иная операция с ключом — он занят нами же: не
    // судим и не ждём (сторож не должен стоять на занятом ключе).
    if open && touching_now() {
        return;
    }
    let verified = if open {
        match crate::device::verified_now() {
            Some(v) => v,
            None => return,
        }
    } else {
        false
    };
    let tell = pin_watch_step(&mut PIN_WATCH.lock().unwrap_or_else(|e| e.into_inner()), open, verified);
    // В проверках уведомлений не показываем: они настоящие (экран, чат).
    if !tell || cfg!(test) {
        return;
    }
    let title = t2("Ключ просит PIN", "The key asks for the PIN");
    let text = t2(
        "Проверка PIN на ключе сбросилась: связь с ключом прерывалась. Откройте xFloat и введите PIN — до этого не работают синхронизация и вход по SSH ключом.",
        "The PIN check on the key was reset: the link to the key was interrupted. Open xFloat and enter the PIN — until then sync and SSH key login do not work.");
    println!("ключ потерял проверку PIN — владельцу сказано один раз");
    crate::remind::show(title, text);
    // В телефон — только когда это кого-то держит: работают агенты или
    // не ушли правки. Иначе хватит уведомления на компьютере.
    if ai_active() || d.vault_dirty.load(std::sync::atomic::Ordering::Relaxed) {
        crate::telegram::plain_notice(&format!("🔑 {title}\n{text}"));
    }
}

fn agent_waits_notice(agent: &str) {
    if AGENT_WAIT_TOLD.swap(true, std::sync::atomic::Ordering::Relaxed) || cfg!(test) {
        return;
    }
    let agent = if agent.is_empty() { t2("Агент", "An agent") } else { agent };
    let title = t2("Агент ждёт PIN", "An agent is waiting for the PIN");
    let text = crate::f2!(
        "«{}» не может продолжить: Vault заблокирован. Откройте xFloat и введите PIN.",
        "\"{}\" cannot continue: the vault is locked. Open xFloat and enter the PIN.", agent);
    println!("агент «{agent}» ждёт открытия Vault — владельцу сказано один раз");
    crate::remind::show(title, &text);
    crate::telegram::plain_notice(&format!("🤖 {title}\n{text}"));
}

/// Кривая обёртки на ключе — из памяти, с ключа не чаще раза в минуту.
/// Меняется она только записью заголовка или сменой ключа в порту, а
/// спрашивают её с каждым `status`, то есть раз в секунду.
fn wrap_seen(
    readers: usize,
    read: impl FnOnce() -> Option<crate::wrap::Curve>,
) -> Option<crate::wrap::Curve> {
    type Seen = (usize, u64, std::time::Instant, Option<crate::wrap::Curve>);
    static SEEN: Mutex<Option<Seen>> = Mutex::new(None);
    let gen = crate::vault::header_gen();
    if let Some((r, g, at, cur)) = &*SEEN.lock().unwrap_or_else(|e| e.into_inner()) {
        // Не прочиталось — пробуем чаще: ключ мог быть занят.
        let keep = if cur.is_some() { 60 } else { 10 };
        if *r == readers && *g == gen && at.elapsed() < Duration::from_secs(keep) {
            return *cur;
        }
    }
    let cur = read();
    *SEEN.lock().unwrap_or_else(|e| e.into_inner()) =
        Some((readers, gen, std::time::Instant::now(), cur));
    cur
}

/// Когда синк последний раз сверялся с самим ключом, unix-секунды.
/// Ноль — с запуска службы ещё ни разу.
static SYNC_FULL_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Раз в сутки фоновый синк читает хранилище с ключа, даже если менять
/// нечего; в остальное время хватает памяти открытой сессии.
fn sync_full_due(now: u64) -> bool {
    now.saturating_sub(SYNC_FULL_AT.load(std::sync::atomic::Ordering::Relaxed)) >= 86_400
}

/// Сводить ли без ключа: `Some`, если после слияния с присланным наше
/// хранилище не меняется — тогда писать на ключ нечего. Не расшифровалось —
/// `None`: причину назовёт полный путь.
#[allow(clippy::type_complexity)]
fn sync_quiet(
    ours: Vault,
    remote: Option<&[u8]>,
    dek_n: &[u8; 32],
) -> Option<(Option<crate::bundle::Bundle>, Vault, Vec<(String, crate::vault::Record)>)> {
    let Some(bytes) = remote else { return Some((None, ours, Vec::new())) };
    let b = crate::bundle::decode(bytes, dek_n).ok()?;
    let m = Vault::merge(&ours, &b.vault);
    if !m.vault.same(&ours) {
        return None;
    }
    let conflicts = m.conflicts.into_iter().map(|c| (c.name, c.theirs)).collect();
    Some((Some(b), m.vault, conflicts))
}

/// Отступ автосинка после неудач: минута, две, четыре, дальше раз в пять
/// минут. Раньше потолок был полчаса — правка, не ушедшая из-за моргнувшей
/// сети, ждала слишком долго (п. 24); каждую минуту вечно — шум в журнале,
/// когда сломано надолго (пропала запись с токеном).
fn sync_backoff(fails: u32) -> std::time::Duration {
    std::time::Duration::from_secs((60u64 << fails.min(3)).min(300))
}

/// Хранилище было открыто на прошлом тике автосинка: переход «закрыто →
/// открыто» — повод сразу забрать свежее (п. 24).
static SYNC_WAS_OPEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Когда был прошлый тик автосинка: разрыв больше минуты — компьютер спал.
static SYNC_TICK: Mutex<Option<std::time::Instant>> = Mutex::new(None);

fn cmd_log_tick() {
    use std::collections::HashMap;
    static SEEN: Mutex<Option<HashMap<std::path::PathBuf, u64>>> = Mutex::new(None);
    let grants: Vec<(String, String)> = AI_GRANT.lock().unwrap_or_else(|e| e.into_inner())
        .iter().map(|g| (g.cm.clone(), g.who.clone())).collect();
    if grants.is_empty() {
        return;
    }
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    let seen = seen.get_or_insert_with(HashMap::new);
    for (cm, who) in grants {
        let Ok(rd) = std::fs::read_dir(crate::mcp::cm_dir().join(&cm)) else { continue };
        for f in rd.flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            let Some(alias) = name.strip_prefix('.').and_then(|n| n.strip_suffix(".log")) else { continue };
            let path = f.path();
            let Ok(text) = std::fs::read(&path) else { continue };
            let from = seen.get(&path).copied().unwrap_or(0) as usize;
            // Файл пересоздан (новое соединение) — читаем с начала.
            let from = if from > text.len() { 0 } else { from };
            let fresh = String::from_utf8_lossy(&text[from..]).into_owned();
            // Последняя строка может быть недописанной — её в следующий раз.
            let done = fresh.rfind('\n').map(|i| i + 1).unwrap_or(0);
            for line in fresh[..done].lines() {
                if let Some(cmd) = mux_cmd(line) {
                    // Проверка «соединение живо после сна» (mcp_route.rs).
                    if cmd == crate::mcp::ROUTE_PROBE_CMD || pass_script_seen(&cmd) {
                        continue;
                    }
                    let what = match cmd.as_str() {
                        "" => t2("интерактивный сеанс", "interactive session").to_string(),
                        // scp и rsync идут подсистемой sftp или своей командой.
                        "sftp" => t2("передача файлов (scp/sftp)", "file transfer (scp/sftp)").to_string(),
                        _ => cmd.chars().take(500).collect(),
                    };
                    crate::audit::log_detail("ai_ssh_cmd", alias, &format!("ai:{who}"), true, &what);
                }
            }
            seen.insert(path, (from + done) as u64);
        }
    }
}

/// Команда сеанса из строки лога мастера ssh (DEBUG2):
/// `… mux_master_process_new_session: channel 1: request tty 0, … cmd "uptime", env 0`.
fn mux_cmd(line: &str) -> Option<String> {
    if !line.contains("mux_master_process_new_session") {
        return None;
    }
    let rest = line.split_once("cmd \"")?.1;
    let cmd = rest.rsplit_once("\", env").map(|(c, _)| c).unwrap_or(rest.trim_end_matches('"'));
    Some(cmd.chars().filter(|c| !c.is_control()).collect())
}

fn ai_expire_tick() {
    let now = Daemon::now_secs();
    let who: Vec<String> = AI_GRANT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|g| g.until <= now)
        .map(|g| g.who.clone())
        .collect();
    if who.is_empty() {
        return;
    }
    let closed = ai_drop(|g| g.until <= now);
    for w in &who {
        crate::audit::log_detail(
            "ai_revoke",
            w,
            t2("срок", "expiry"),
            true,
            &closed_words(t2("срок доступа истёк", "access expired"), closed),
        );
    }
    println!("доступ ИИ: срок истёк ({}) — закрыто соединений: {closed}", who.join(", "));
}

/// «доступ отозван · закрыто соединений ssh: 2».
fn closed_words(head: &str, closed: usize) -> String {
    if closed == 0 {
        head.to_string()
    } else {
        format!("{head} · {}: {closed}", t2("закрыто соединений ssh", "ssh connections closed"))
    }
}

/// Флаг удержания SSH-соединений для `~/.ssh/config` (блок xFloat, `Match
/// exec "test -e ~/.ssh/xfloat-cm/.on"`): стоит, пока у какого-либо агента
/// действует доступ «одним касанием». Снят — новые соединения снова просят
/// касание, а открытые закрывает `close_masters`.
pub(crate) fn ssh_hold(on: bool) {
    let dir = std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".ssh/xfloat-cm");
    let flag = dir.join(".on");
    if on {
        use crate::plat::fs::PermissionsExt;
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::write(&flag, b"");
    } else {
        let _ = std::fs::remove_file(&flag);
    }
}

static AI_GRANT: Mutex<Vec<AiGrant>> = Mutex::new(Vec::new());

fn note_ui() {
    *UI_SEEN.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::time::Instant::now());
}

/// Живо ли окно приложения прямо сейчас (опрашивало статус за последние
/// 20 секунд: в фоне macOS может притормаживать таймеры окна).
fn ui_alive() -> bool {
    UI_SEEN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .map(|t| t.elapsed() < Duration::from_secs(20))
        .unwrap_or(false)
}

/// Спросить PIN у окна приложения. `Ok(Some(_))` — окно ответило (ввод
/// или отмена), `Ok(None)` — окна нет или оно не ответило вовремя:
/// зовущий откатывается на системный диалог.
fn prompt_via_app(reason: &str, button: &str) -> Option<Option<Zeroizing<String>>> {
    if !ui_alive() && current_peer() != crate::gate::Peer::App {
        return None;
    }
    let id = PENDING_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    {
        let mut p = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        *p = Some(Pending {
            id,
            reason: reason.to_string(),
            button: button.to_string(),
            from: peer_word(),
            answer: None,
            last_try: false,
        });
    }
    raise_app();
    // Ждём ответа окна. Дольше минуты держать пин-пад незачем — столько
    // же даёт и системный диалог.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        std::thread::sleep(Duration::from_millis(120));
        // Сердце: пока окно спрашивает PIN — это не простой (та же
        // защита, что у системного диалога от автозамка).
        note_activity();
        let mut p = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        match p.as_mut() {
            Some(cur) if cur.id == id => {
                if let Some(ans) = cur.answer.take() {
                    // Согласие на последнюю попытку — тому потоку, что
                    // понесёт этот PIN к карте (это мы).
                    if cur.last_try {
                        crate::card::allow_last_try(true);
                    }
                    *p = None;
                    return Some(ans);
                }
            }
            // Наш запрос кто-то снял (новый встал поверх) — отступаем.
            _ => return None,
        }
        if std::time::Instant::now() > deadline {
            // Снимаем только СВОЙ запрос.
            if p.as_ref().map(|c| c.id == id).unwrap_or(false) {
                *p = None;
            }
            return None;
        }
    }
}

/// Открытая часть текущего запроса — для окна: что показать в пин-паде.
fn pending_json() -> Option<Value> {
    PENDING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .filter(|p| p.answer.is_none())
        .map(|p| json!({"id": p.id, "reason": p.reason, "button": p.button, "from": p.from}))
}

/// Ответ окна: PIN или отмена. Кладём в СВОЙ запрос по id — окно могло
/// замешкаться, а запрос за это время смениться.
fn deliver_prompt(id: u64, pin: Option<Zeroizing<String>>, last_try: bool) -> bool {
    let mut p = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    match p.as_mut() {
        Some(cur) if cur.id == id && cur.answer.is_none() => {
            cur.answer = Some(pin);
            cur.last_try = last_try;
            true
        }
        _ => false,
    }
}

/// Спросить у окна, куда сохранить пасскей и с каким уровнем. `Some(v)` —
/// окно ответило (v.cancel=true — отменили), `None` — окна нет или молчало
/// до срока (зовущий берёт умолчание). Регистрация ждёт человека, поэтому
/// срок щедрый — сайт (Google и прочие) держит вызов минуты.
fn placement_via_app(req: Value) -> Option<Value> {
    if !ui_alive() {
        return None;
    }
    let id = PENDING_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    {
        let mut p = PLACEMENT.lock().unwrap_or_else(|e| e.into_inner());
        *p = Some(Placement { id, req, answer: None });
    }
    raise_app();
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        std::thread::sleep(Duration::from_millis(120));
        // Пока окно спрашивает — это не простой (как и при PIN).
        note_activity();
        let mut p = PLACEMENT.lock().unwrap_or_else(|e| e.into_inner());
        match p.as_mut() {
            Some(cur) if cur.id == id => {
                if let Some(ans) = cur.answer.take() {
                    *p = None;
                    return Some(ans);
                }
            }
            _ => return None, // наш запрос сняли — отступаем
        }
        if std::time::Instant::now() > deadline {
            if p.as_ref().map(|c| c.id == id).unwrap_or(false) {
                *p = None;
            }
            return None;
        }
    }
}

/// Открытая часть ожидающего выбора — окну через статус.
fn placement_json() -> Option<Value> {
    PLACEMENT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .filter(|p| p.answer.is_none())
        .map(|p| json!({"id": p.id, "req": p.req}))
}

/// Ответ окна на выбор размещения пасскея — в СВОЙ запрос по id.
fn deliver_placement(id: u64, ans: Value) -> bool {
    let mut p = PLACEMENT.lock().unwrap_or_else(|e| e.into_inner());
    match p.as_mut() {
        Some(cur) if cur.id == id && cur.answer.is_none() => {
            cur.answer = Some(ans);
            true
        }
        _ => false,
    }
}

/// Пока эта метка жива — идёт операция с касанием, и окно рисует сцену.
/// На любом выходе (в том числе через `?`) счётчик падает сам.
/// Оба DEK (norm и crit) и шифроблоб Vault — то, что берётся с железки
/// одним заходом при записи (см. `deks_blob_resilient`).
type DeksAndBlob = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>, Vec<u8>);

/// Номер «эпизода» касания: подъём окна через 1,5 с относится только к
/// своему эпизоду, а не к следующему, начавшемуся следом.
static TOUCH_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(crate) struct Touching;
impl Touching {
    pub(crate) fn begin() -> Touching {
        if TOUCHING.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            let gen = TOUCH_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(1500));
                if touching_now() && TOUCH_GEN.load(std::sync::atomic::Ordering::SeqCst) == gen {
                    raise_app();
                }
            });
        }
        Touching
    }
}
impl Drop for Touching {
    fn drop(&mut self) {
        TOUCHING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn touching_now() -> bool {
    TOUCHING.load(std::sync::atomic::Ordering::SeqCst) > 0
}

thread_local! {
    /// Метка клиента текущего соединения — для аудита. Поток на
    /// соединение, поэтому thread-local честен.
    static CLIENT: std::cell::RefCell<String> =
        const { std::cell::RefCell::new(String::new()) };
}

fn set_client(label: String) {
    CLIENT.with(|c| *c.borrow_mut() = label);
}

thread_local! {
    /// Подпись клиента текущего соединения. Нужна панели доверия: она
    /// показывает «вот эта сборка» и «вот ваш TeamID» — человек не ищет
    /// свой cdhash сам, ему негде его взять.
    static CLIENT_SIG: std::cell::RefCell<Option<crate::codesign::Signed>> =
        const { std::cell::RefCell::new(None) };
}

fn set_client_sig(sig: Option<crate::codesign::Signed>) {
    CLIENT_SIG.with(|c| *c.borrow_mut() = sig);
}

/// Кто спрашивает — как есть, без оценок.
fn client_sig_json() -> Value {
    CLIENT_SIG.with(|c| match &*c.borrow() {
        Some(s) => json!({
            "cdhash": s.cdhash,
            "team": s.team,
            "valid": s.valid,
            "identifier": s.identifier,
        }),
        None => Value::Null,
    })
}

fn client_label() -> String {
    CLIENT.with(|c| c.borrow().clone())
}

thread_local! {
    /// Кто на том конце соединения — по подписи (см. gate.rs). `None` —
    /// поток самой службы (слушатель Telegram, таймеры), а не клиент.
    static PEER: std::cell::Cell<Option<crate::gate::Peer>> =
        const { std::cell::Cell::new(None) };
}

fn set_peer(p: crate::gate::Peer) {
    PEER.with(|c| c.set(Some(p)));
}

fn current_peer() -> crate::gate::Peer {
    PEER.with(|c| c.get()).unwrap_or(crate::gate::Peer::Other)
}

/// Кто начал запрос — словом для окна PIN: app | ext | agent | other |
/// service (поток самой службы).
fn peer_word() -> &'static str {
    PEER.with(|c| c.get()).map(|p| p.word()).unwrap_or("service")
}

/// Отказ шлюза — словами, что делать.
fn peer_denied(via_mcp: bool) -> Value {
    crate::audit::refuse_mark();
    if via_mcp {
        return json!({"ok": false, "code": "e_peer_denied", "error": t2(
            "запрос от имени ИИ — только из MCP-процесса xFloat",
            "AI requests are accepted only from the xFloat MCP process")});
    }
    json!({"ok": false, "code": "e_peer_denied", "error": t2(
        "это действие выполняется только в окне xFloat (агентам ИИ — через MCP и выданный доступ)",
        "this action is only available in the xFloat window (AI agents go through MCP and a granted access)")})
}

/// Секреты покидают Vault файлом (экспорт, передача записей, отправка
/// такого файла) — только по просьбе окна xFloat. Общий шлюз
/// (`gate::decide`) уже не пускает сюда чужих; проверка у самого действия
/// — на случай правки таблиц шлюза. Ставить и на новые действия того же
/// рода (`share_send`).
fn owner_window_only() -> Result<(), Value> {
    crate::gate::owner_window_only(current_peer()).map_err(|code| json!({
        "ok": false, "code": code,
        "error": t2("выгрузить секреты можно только из окна xFloat",
                    "secrets can only be exported from the xFloat window")}))
}

/// Личность клиента по подписи (macOS).
///
/// Окно — наш сертификат и id приложения. Наш бинарь — мост браузера,
/// если его запустил браузер, иначе «агент»: MCP, CLI или процесс,
/// который модель запустила через xfloat_run. Остальные — никто.
#[cfg(target_os = "macos")]
fn peer_kind(sig: Option<&codesign::Signed>) -> crate::gate::Peer {
    let Some(s) = sig else { return crate::gate::Peer::Other };
    let id = s.identifier.as_deref();
    let browser = s.ours && id == Some(crate::gate::AGENT_ID)
        && s.pid.is_some_and(codesign::browser_parent);
    crate::gate::classify(s.ours, id, browser)
}

#[cfg(target_os = "linux")]
fn peer_kind(sig: Option<&codesign::Signed>) -> crate::gate::Peer {
    let own = std::env::current_exe().ok().map(|p| p.to_string_lossy().into_owned());
    match sig {
        Some(s) if s.identifier.is_some() && s.identifier == own => {
            let argv: Vec<String> = s.pid
                .and_then(|p| std::fs::read(format!("/proc/{p}/cmdline")).ok())
                .map(|b| b.split(|c| *c == 0).filter(|a| !a.is_empty())
                    .map(|a| String::from_utf8_lossy(a).into_owned()).collect())
                .unwrap_or_default();
            let by_args = argv.len() > 1 && (crate::nmhost::spawned_by_browser(&argv[1..])
                || (argv.len() > 2 && crate::nmhost::spawned_by_browser(&argv[2..])));
            if by_args || s.pid.is_some_and(codesign::browser_parent) {
                crate::gate::Peer::Browser
            } else {
                crate::gate::Peer::Agent
            }
        }
        _ if crate::linpeer::dev_window() => crate::gate::Peer::App,
        Some(s) => {
            let f = s.pid.map(crate::linpeer::facts).unwrap_or_default();
            if crate::linpeer::is_window(&f) {
                crate::gate::Peer::App
            } else {
                if f.exe == crate::linpeer::APP_EXE {
                    eprintln!("окно xFloat (pid {}) не признано: {}",
                        s.pid.unwrap_or(0), crate::linpeer::why_not(&f));
                }
                crate::gate::Peer::Other
            }
        }
        None => crate::gate::Peer::Other,
    }
}

#[cfg(windows)]
fn peer_kind(sig: Option<&codesign::Signed>) -> crate::gate::Peer {
    let Some(s) = sig else { return crate::gate::Peer::Other };
    let Some(exe) = s.identifier.as_deref() else { return crate::gate::Peer::Other };
    let own = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let intact = crate::winpeer::install_intact();
    // Родителя смотрим только у своего бинаря: остальным он не поможет.
    let ours = crate::winpeer::norm(exe) == crate::winpeer::norm(&own);
    let browser = ours && s.pid.is_some_and(codesign::browser_parent);
    crate::winpeer::classify(exe, &own, intact, browser)
}

/// События правок, под которыми MCP может записать НЕУДАЧУ агента
/// (`mcp_log` с `ev`): те же имена, под какими служба пишет удачу.
pub(crate) const AI_FAIL_EVENTS: &[&str] = &["mcp_add", "mcp_edit", "mcp_delete", "mcp_move", "mcp_secret_set",
    "mcp_tag_rename", "key_grant", "key_revoke", "rotate"];

/// Кто совершил действие — словом для журнала: ai | ext | app | phone |
/// service | other. Расширение и MCP — один бинарь, но MCP пишется как
/// «ai:…», так что подпись агента здесь — это расширение браузера.
fn audit_who(client: &str) -> &'static str {
    if client.starts_with("ai:") { "ai" }
    else if client == "com.code-nox.xfloat.agent" { "ext" }
    else if client == "com.code-nox.secretsYubikey" { "app" }
    else if client == "telegram" { "phone" }
    else if client == "auto" || client.is_empty() { "service" }
    else { "other" }
}

fn dev_mcp() -> bool {
    std::env::var("XFLOAT_DEV_MCP").as_deref() == Ok("1")
}

/// Куда положить пасскей при регистрации. Выбор делает окно; уровень —
/// свойство карточки (наследуется), отдельного уровня пасскея нет.
enum PkPlace {
    /// В существующую карточку (принимает её уровень).
    Existing(String),
    /// Новая карточка: имя и её уровень.
    New { name: String, tier: String },
    /// Окна не было (миграция скриптом, повторный импорт) — авто-поиск
    /// дома по адресу, иначе новая обычная карточка.
    Auto,
}

enum State {
    Locked,
    Unlocked {
        serial: String,
        fw: String,
        /// PIN и management-ключ ещё заводские? Считается при разблокировке.
        factory: bool,
        /// Чем открыт Vault: ключ или токен. Держим ЗДЕСЬ, а не только в
        /// device::current(): состояние сессии и её железка обязаны
        /// меняться вместе, иначе интерфейс покажет серийник от одной
        /// железки, а операция уйдёт к другой.
        device: crate::device::Kind,
        /// Включено ли КАСАНИЕ в слоте Vault этой железки. Спрашивается
        /// один раз, при разблокировке: политику слота меняет только
        /// перевыпуск ключа, а вот `status` опрашивают раз в секунду —
        /// ходить за этим к карте на каждый опрос значит завалить её
        /// APDU на ровном месте. `None` — у породы кнопки нет вовсе либо
        /// спросить не удалось.
        touch_on: Option<bool>,
        /// ОБЫЧНЫЙ ключ Vault, снятый при разблокировке (один ECDH, одно
        /// касание). Держим в памяти сессии: обычная запись открывает и
        /// запечатывает Vault ИМ, и лезть за ним к карте на каждую правку
        /// значило бы дёргать 9D (то есть касание) там, где тиринг того не
        /// требует. Критичный ключ здесь НЕ живёт никогда — он берётся
        /// заново на каждый крит-сеал (см. `CritSlot`).
        dek_n: Zeroizing<[u8; 32]>,
        vault: Vault,
    },
}

/// Ленивый доступ к КРИТИЧНОМУ ключу Vault внутри одной транзакции записи.
///
/// Обычные (norm) правки его не касаются — значит ни 9D, ни касания, ни
/// PIN-окна: обычный ключ уже в памяти сессии. Критичная ветка (сеал или
/// переоткрытие критичного слоя) зовёт [`CritSlot::dek`]: тот ОДИН раз
/// идёт к карте за критичным DEK (ECDH на слоте 9D — PIN + одно касание) и
/// кэширует его на время этой транзакции. Второй крит в том же пакете
/// касания уже не стоит.
struct CritSlot<'a> {
    daemon: Option<&'a Daemon>,
    /// Критичный DEK этой транзакции. `None`, пока крит-ветка его не
    /// затребовала: у чистой norm-правки он так и остаётся `None`.
    dek_c: Option<Zeroizing<[u8; 32]>>,
}

impl<'a> CritSlot<'a> {
    fn new(daemon: &'a Daemon) -> Self {
        CritSlot { daemon: Some(daemon), dek_c: held_dek() }
    }

    /// Крит-ключ, засеянный напрямую — для модульных тестов `apply_op`,
    /// где сессии-железки нет, а сеал/переоткрытие крита идёт фиксированным
    /// ключом. К 9D такой слот не ходит: `dek_c` уже заполнен.
    #[cfg(test)]
    fn preseeded(dek: [u8; 32]) -> Self {
        CritSlot { daemon: None, dek_c: Some(Zeroizing::new(dek)) }
    }

    /// Критичный DEK: при ПЕРВОМ обращении — один 9D-ECDH (PIN + одно
    /// касание), дальше кэш. Звать ТОЛЬКО из крит-веток: вызов заранее
    /// «на всякий» превратил бы обычную правку в правку под касанием.
    fn dek(&mut self) -> Result<&[u8; 32], String> {
        if self.dek_c.is_none() {
            let d = self
                .daemon
                .ok_or_else(|| "нет сессии для критичного ключа".to_string())?;
            self.dek_c = Some(d.crit_dek_9d()?);
        }
        Ok(self.dek_c.as_ref().unwrap())
    }
}

/// Слова для паролей вида `words`: короткие, латиницей, без двусмыслиц —
/// их диктуют и набирают руками. Своя таблица, а не крейт со словарём.
const WORDS: &[&str] = &[
    "able", "acid", "aged", "also", "area", "army", "away", "baby", "back", "bake", "ball",
    "band", "bank", "base", "bath", "bear", "beat", "bell", "belt", "best", "bike", "bird",
    "blue", "boat", "body", "bold", "bone", "book", "boot", "born", "boss", "both", "bowl",
    "bulk", "burn", "bush", "busy", "cake", "calm", "camp", "card", "care", "cart", "case",
    "cash", "cast", "cave", "chef", "chin", "chip", "city", "clay", "clip", "club", "coal",
    "coat", "code", "coin", "cold", "cook", "cool", "copy", "corn", "cost", "crew", "crop",
    "cube", "cure", "dark", "data", "dawn", "deal", "deep", "deer", "desk", "dial", "dice",
    "disk", "dock", "dome", "door", "dose", "dove", "draw", "drum", "duck", "dune", "dust",
    "duty", "each", "east", "easy", "echo", "edge", "epic", "even", "exam", "exit", "face",
    "fact", "fair", "farm", "fast", "fern", "file", "film", "fine", "fire", "firm", "fish",
    "flag", "flat", "flow", "foam", "fold", "folk", "font", "food", "foot", "fork", "form",
    "fort", "fuel", "full", "fund", "gain", "game", "gate", "gear", "gift", "glow", "goal",
    "gold", "golf", "good", "gown", "grid", "grow", "gulf", "half", "hall", "hand", "hard",
    "harp", "hawk", "heat", "herb", "hero", "high", "hill", "hint", "hive", "hold", "home",
    "hood", "hook", "hope", "horn", "host", "hour", "huge", "idea", "inch", "iron", "item",
    "jazz", "jeep", "join", "joke", "jump", "jury", "keen", "kept", "kick", "kind", "king",
    "kite", "knee", "knot", "lady", "lake", "lamp", "land", "lane", "last", "lava", "lawn",
    "lead", "leaf", "lens", "life", "lift", "lime", "line", "link", "lion", "list", "load",
    "loan", "lock", "loft", "long", "loop", "lord", "lute", "mail", "main", "malt", "many",
    "maps", "mark", "mask", "mast", "meal", "melt", "menu", "mild", "milk", "mill", "mind",
    "mint", "mist", "mode", "mole", "moon", "moss", "moth", "much", "mule", "navy", "neat",
    "neck", "nest", "news", "next", "nice", "node", "noon", "nose", "note", "oak", "oasis",
    "oath", "okay", "olive", "open", "oval", "oven", "owl", "pace", "pack", "page", "palm",
    "park", "part", "path", "peak", "pear", "pine", "pink", "pipe", "plan", "plum", "poem",
    "pole", "pond", "pony", "pool", "port", "pure", "quiz", "race", "rack", "raft", "rail",
    "rain", "ramp", "rice", "ride", "ring", "road", "rock", "roof", "room", "rope", "rose",
    "ruby", "rule", "safe", "sage", "sail", "salt", "sand", "save", "seal", "seed", "ship",
    "shoe", "silk", "sing", "site", "size", "skip", "slow", "snow", "soap", "sock", "sofa",
    "soft", "soil", "song", "soup", "star", "stem", "step", "suit", "sun", "swan", "tale",
    "tank", "team", "tent", "term", "tide", "tile", "time", "tool", "tour", "town", "tree",
    "trip", "tube", "tune", "unit", "vase", "vest", "view", "vine", "void", "volt", "vote",
    "wave", "wax", "well", "west", "wheat", "wind", "wing", "wise", "wolf", "wood", "wool",
    "yard", "year", "yoga", "zero", "zinc", "zone",
];

/// Действия MCP, которые пишут журнал сами, с подробностью (`ai_log`).
const MCP_SELF_LOGGED: &[&str] = &[
    "mcp_add", "mcp_edit", "mcp_delete", "mcp_move", "mcp_set_secret",
    "mcp_tag_rename", "mcp_key_deploy", "mcp_pw_change",
    "mcp_key_grant", "mcp_key_revoke",
];

/// Новый вход, который заводит агент (`mcp_add`): разобран и проверен
/// ДО транзакции, внутри неё только раскладывается.
struct AiNewAccess {
    kind: String,
    username: String,
    addr: String,
    label: String,
    sudo: bool,
    crit: bool,
    jump: String,
    id: String,
    pw: String,
    secret: Zeroizing<String>,
}

/// Поля новой записи от агента (берутся, только если записи ещё нет).
struct AiNewRecord {
    name: String,
    category: String,
    tag: Option<String>,
    addr: String,
    desc: String,
}

/// Метка разбора доступа: в JSON не было ключа `jump` — значит перенести
/// прежнее «ходить через» (см. `parse_access`/`seal_creds`). На карту не
/// попадает никогда: `seal_creds` её снимает, `vault_mutate` подчищает.
const JUMP_KEEP: &str = "\u{1}keep";

/// Одна правка Vault — как значение, а не как вызов.
///
/// Нужно затем, чтобы правки можно было СОБРАТЬ в пакет и применить
/// одной транзакцией. Причина не в красоте: `vault_mutate` ходит к
/// железке на каждый вызов, а на YubiKey каждая запись в Vault идёт через
/// ECDH, то есть под касание. Разложить сто записей по категориям стоило
/// ста касаний — столько человек не нажмёт, он бросит наводить порядок.
enum Op {
    Add {
        rec: crate::vault::Record,
        secret: Zeroizing<String>,
        /// Секреты доступов (v2), выровнены с `rec.creds` по индексу.
        /// `None` в позиции — у доступа секрета нет/не прислан. Приходят
        /// ОТДЕЛЬНЫМ полем `secrets`, а не в записи — чтобы не попасть в
        /// журнал, как и плоский `secret`.
        cred_secrets: Vec<Option<Zeroizing<String>>>,
    },
    Edit {
        old_name: String,
        rec: crate::vault::Record,
        /// `None` — секрет не меняется, значение переносится как есть.
        secret: Option<Zeroizing<String>>,
        /// Семя 2FA. `None` — правка его не касалась (ключа в запросе
        /// нет), значение переносится со старой записи; `Some("")` —
        /// человек его СТЁР. Различать обязательно: иначе правка имени
        /// записи молча уносила бы семя вместе с собой.
        totp: Option<String>,
        /// Секреты доступов (v2), выровнены с `rec.creds` по индексу.
        /// `None` — не прислан: значение доступа переносится со старого
        /// доступа с тем же id (как плоский секрет при Edit).
        cred_secrets: Vec<Option<Zeroizing<String>>>,
    },
    Delete { name: String },
}

impl Op {
    /// Разобрать правку из запроса. `generate` — секрет придумывает
    /// демон: через приложение он не проходит вовсе.
    fn parse(v: &Value) -> Result<Op, String> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        match v.get("op").and_then(Value::as_str).unwrap_or("edit") {
            "delete" => match s("name") {
                Some(n) => Ok(Op::Delete { name: n }),
                None => Err("в правке нет имени записи".into()),
            },
            "add" => {
                let rec = Daemon::parse_record(v.get("record").unwrap_or(&Value::Null))?;
                let secret = if v.get("generate").and_then(Value::as_bool) == Some(true) {
                    Daemon::strong_password(20)
                } else {
                    Zeroizing::new(s("secret").unwrap_or_default())
                };
                let mut rec = rec;
                Daemon::stash_sshkeys(&mut rec, v);
                Ok(Op::Add { rec, secret, cred_secrets: Daemon::parse_cred_secrets(v) })
            }
            "edit" => {
                let old_name = s("name").ok_or("в правке нет имени записи")?;
                let mut rec = Daemon::parse_record(v.get("record").unwrap_or(&Value::Null))?;
                Daemon::stash_sshkeys(&mut rec, v);
                Ok(Op::Edit {
                    old_name,
                    rec,
                    secret: s("secret").filter(|x| !x.is_empty()).map(Zeroizing::new),
                    totp: v
                        .get("record")
                        .and_then(|r| r.get("totp"))
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    cred_secrets: Daemon::parse_cred_secrets(v),
                })
            }
            other => Err(format!("неизвестная правка: {other}")),
        }
    }

    /// Имя, под которым правка попадёт в журнал.
    fn target(&self) -> &str {
        match self {
            Op::Add { rec, .. } => &rec.name,
            Op::Edit { old_name, .. } => old_name,
            Op::Delete { name } => name,
        }
    }
}

/// Относится ли смена кредов к ключу ОТКРЫТОЙ сессии.
///
/// `target` — серийник из запроса: `None` значит «основной», то есть тот
/// самый ключ, на котором открыт Vault. Мастер резерва и мастер выдачи
/// задают ЧУЖОЙ серийник, и их успех ничего не говорит о кодах основного.
fn creds_touch_current(target: Option<u32>, current: &str) -> bool {
    match target {
        None => true,
        Some(t) => current.parse::<u32>().ok() == Some(t),
    }
}


#[cfg(test)]
pub(crate) fn test_root() -> PathBuf {
    static D: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    D.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("xfloat-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(d.join("data"));
        let _ = std::fs::create_dir_all(d.join("config"));
        d
    }).clone()
}

#[cfg(target_os = "macos")]
#[cfg_attr(test, allow(unreachable_code))]
pub fn dir() -> PathBuf {
    #[cfg(test)]
    return test_root().join("data");
    let home = std::env::var("HOME").unwrap_or_default();
    PathBuf::from(home).join("Library/Application Support/secrets-yubikey")
}

/// Windows: `%LOCALAPPDATA%\\xFloat`. Local, а не Roaming: Vault и
/// журнал между машинами возит git-синк, а не профиль домена. ACL
/// каталог наследует от профиля — это и есть здешний «0700».
#[cfg(windows)]
#[cfg_attr(test, allow(unreachable_code))]
pub fn dir() -> PathBuf {
    #[cfg(test)]
    return test_root().join("data");
    let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| {
        format!("{}\\AppData\\Local", std::env::var("USERPROFILE").unwrap_or_default())
    });
    PathBuf::from(base).join("xFloat")
}

/// На Windows настройки окна лежат там же, где служба (как на маке).
#[cfg(windows)]
#[cfg_attr(test, allow(unreachable_code))]
pub fn config_dir() -> PathBuf {
    #[cfg(test)]
    return test_root().join("config");
    dir()
}

#[cfg(target_os = "linux")]
#[cfg_attr(test, allow(unreachable_code))]
pub fn dir() -> PathBuf {
    #[cfg(test)]
    return test_root().join("data");
    let base = std::env::var("XDG_DATA_HOME").unwrap_or_else(|_| {
        format!("{}/.local/share", std::env::var("HOME").unwrap_or_default())
    });
    PathBuf::from(base).join("secrets-yubikey")
}
/// Каталог НАСТРОЕК ПРИЛОЖЕНИЯ — не тот же, что каталог службы.
///
/// На маке они совпадают, и это долго прятало ошибку: на Linux
/// приложение пишет настройки по XDG (`~/.config/secrets-yubikey`), а
/// служба искала их рядом с собой, в `~/.local/share`. Значит перенос и
/// git-синк на Linux не везли из настроек НИЧЕГО — ни серверов, ни
/// категорий, ни тегов, ни реестра «чем открывать». На маке везли, и
/// расхождение выглядело бы как «на второй машине пусто».
#[cfg(target_os = "macos")]
#[cfg_attr(test, allow(unreachable_code))]
pub fn config_dir() -> PathBuf {
    #[cfg(test)]
    return test_root().join("config");
    dir()
}

pub fn ui_lang() -> String {
    // Читаем файл НЕ на каждое слово: одна разведка готовности зовёт
    // t2 полторы сотни раз, и полторы сотни чтений с диска ради одной
    // карточки — тот сорт расточительности, за который потом ищут
    // «почему тормозит». Две секунды достаточно: язык переключают
    // руками, а не в цикле.
    static CACHE: Mutex<Option<(std::time::Instant, String)>> = Mutex::new(None);
    {
        let g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, ref l)) = *g {
            if at.elapsed() < Duration::from_secs(2) {
                return l.clone();
            }
        }
    }
    let lang = read_ui_lang();
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) =
        Some((std::time::Instant::now(), lang.clone()));
    lang
}

fn read_ui_lang() -> String {
    std::fs::read_to_string(config_dir().join("app-settings.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.get("lang").and_then(Value::as_str).map(str::to_string))
        .filter(|l| l == "en")
        .unwrap_or_else(|| "ru".into())
}

pub fn t2(ru: &'static str, en: &'static str) -> &'static str {
    if ui_lang() == "en" { en } else { ru }
}

/// То же для строк с подстановкой: `format!` требует ЛИТЕРАЛ, а не
/// переменную, поэтому обычным `t2` тут не обойтись — макрос выбирает
/// литерал до подстановки.
#[macro_export]
macro_rules! f2 {
    ($ru:literal, $en:literal $(, $a:expr)* $(,)?) => {
        if $crate::daemon::ui_lang() == "en" {
            format!($en $(, $a)*)
        } else {
            format!($ru $(, $a)*)
        }
    };
}

#[cfg(target_os = "linux")]
#[cfg_attr(test, allow(unreachable_code))]
pub fn config_dir() -> PathBuf {
    #[cfg(test)]
    return test_root().join("config");
    let base = std::env::var("XDG_CONFIG_HOME").unwrap_or_else(|_| {
        format!("{}/.config", std::env::var("HOME").unwrap_or_default())
    });
    PathBuf::from(base).join("secrets-yubikey")
}

pub fn socket_path() -> PathBuf {
    dir().join("agent.sock")
}

struct Daemon {
    state: Mutex<State>,
    autolock: std::sync::atomic::AtomicBool,
    /// Запирать волт, как только рабочий ключ пропал из порта.
    lock_on_removal: std::sync::atomic::AtomicBool,
    /// Тики сторожевого цикла — по ним раз в час проверяем напоминания.
    remind_ticks: std::sync::atomic::AtomicU64,
    has_recovery: std::sync::atomic::AtomicBool,
    /// Конфликты последней синхронизации: имя → ЧУЖОЙ вариант записи.
    /// В Vault лежит наш; человек решает sync_resolve. Живут до
    /// перезапуска демона — конфликт не должен тихо пережить сессию.
    sync_conflicts: Mutex<std::collections::BTreeMap<String, (crate::vault::Record, String)>>,
    /// Автосинк git: Vault менялся с последнего синка.
    vault_dirty: std::sync::atomic::AtomicBool,
    /// Автосинк уже идёт — второй не запускаем.
    syncing: std::sync::atomic::AtomicBool,
    /// Последняя попытка автосинка (удачная или нет) — от дребезга.
    sync_stamp: Mutex<std::time::Instant>,
    dirty_at: Mutex<std::time::Instant>,
    /// Последняя ошибка синка. Пока она здесь, окно обязано говорить
    /// «синхронизация не входит: …», а не крутить молча: автосинк,
    /// который тихо отказывает каждую минуту, снаружи неотличим от
    /// вечной загрузки. Стирается успешным синком и сменой настройки.
    sync_error: Mutex<Option<String>>,
    git_gate: Mutex<()>,
    /// Сколько попыток автосинка подряд отказало — для отступа.
    sync_fails: std::sync::atomic::AtomicU32,
    /// Когда синк последний раз прошёл (секунды эпохи; 0 — ещё не было).
    /// Для строки «синхронизировано 14:32» в трее (п. 25).
    sync_ok_at: std::sync::atomic::AtomicU64,
}


impl Daemon {
    /// Сколько секретов давно не менялось и была ли потеря ключа.
    ///
    /// Считается по ОТКРЫТОМУ Vault — знает это только демон, поэтому
    /// напоминания и берут числа отсюда, а не лезут за ними на карту.
    /// Vault заперт — считать не по чему, и напоминать не о чем.
    fn rotation_state(&self) -> (usize, bool) {
        let at = incident_at();
        match &*self.state.lock().unwrap() {
            State::Locked => (0, at != 0),
            State::Unlocked { vault, .. } => {
                let has_secret =
                    |r: &&crate::vault::Record| !r.secret.is_empty() || r.sealed.is_some();
                // После потери ключа считаем НЕ сменённое с черты инцидента:
                // ровно эти записи лежали в снимке на утраченном ключе.
                // Без инцидента — просто давно не менявшиеся (полгода).
                let n = if at != 0 {
                    vault.records.iter().filter(|r| has_secret(r) && r.changed < at).count()
                } else {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let half_year = 180 * 86400;
                    vault
                        .records
                        .iter()
                        .filter(|r| has_secret(r) && (r.changed == 0 || now.saturating_sub(r.changed) >= half_year))
                        .count()
                };
                (n, at != 0)
            }
        }
    }

    /// Токены, которым истекать в ближайшие две недели (и истёкшие), —
    /// для готовности и напоминаний. На замке — пусто: сроки в Vault.
    fn tokens_due(&self) -> Vec<crate::pwlife::TokenDue> {
        match &*self.state.lock().unwrap() {
            State::Unlocked { vault, .. } => crate::pwlife::tokens_due(vault.records.iter(), crate::pwlife::now()),
            State::Locked => Vec::new(),
        }
    }

    fn status(&self, ui: bool) -> Value {
        // Окно приложения помечает свой опрос `ui:true` — по этой метке
        // служба знает, что пин-пад есть кому показать, и уводит запрос
        // PIN из системного диалога в окно.
        if ui {
            note_ui();
        }
        let dev = match &*self.state.lock().unwrap() {
            State::Unlocked { device, .. } => *device,
            State::Locked => primary_device(),
        };
        let (present, readers) = match dev {
            crate::device::Kind::Yubi => (token::present(), token::reader_count()),
            crate::device::Kind::Rt => (token::rt_present(), token::rt_reader_count()),
        };
        // Обе железки показываем отдельно: интерфейс предлагает
        // переключиться, когда рабочей нет, а другая есть.
        let ports = json!({
            "yubikeys": token::reader_count(),
            "rutokens": token::rt_reader_count(),
        });
        // Чем доказывается присутствие человека на критичной записи:
        // касание железки или второй канал. Если ни того ни другого —
        // критичный уровень держится на одном PIN, и молчать об этом
        // нельзя (ARCHITECTURE §2, деградация при отсутствии касания).
        let touch_on = match &*self.state.lock().unwrap() {
            State::Unlocked { touch_on, .. } => *touch_on,
            State::Locked => None,
        };
        let proof = crate::presence::how(dev, touch_on);
        // Чем закрыт ключ Vault на РАБОЧЕЙ железке и её ли это потолок.
        // У токена механизм один и другого пока нет — тогда и предлагать
        // нечего, но назвать стойкость всё равно надо.
        let wrap = match dev {
            crate::device::Kind::Yubi => {
                // Пока ключ ждёт касания, сессия с картой ЗАНЯТА:
                // лезть за заголовком — значит повиснуть до касания и
                // ответить окну «занято» как раз тогда, когда оно должно
                // показать сцену касания. В этот миг стойкость обёртки
                // не меняется — отдаём «не знаю», пока карта освободится.
                let cur = if touching_now() || !present {
                    None
                } else {
                    wrap_seen(readers, || {
                        card::with(|yk| Ok(crate::vault::read_header(yk)?.curve)).ok()
                    })
                };
                let top = crate::provision::vault_curve();
                json!({
                    "curve": cur.map(|c| c.name()),
                    "bits": cur.map(|c| c.bits()),
                    "ceiling": top.name(),
                    "at_ceiling": cur.map(|c| c == top),
                })
            }
            // У токена обёрток тоже две: RSA у первых заведённых и
            // ГОСТ у нынешних. Спрашиваем заголовок, а не считаем по
            // памяти — на руках может быть токен прежней сборки.
            crate::device::Kind::Rt => {
                let h = crate::rtcard::with_verified(|x| x.read_header()).ok();
                json!({
                    "curve": h.as_ref().map(|x| x.wrap.name()),
                    "bits": h.as_ref().map(|x| x.wrap.bits()),
                    "ceiling": "ГОСТ Р 34.10-2012 (512)",
                    "at_ceiling": h.as_ref().map(|x| x.wrap.at_ceiling()),
                })
            }
        };
        // Как выглядит приложение: расширение — его форточка, и разъезд
        // тут виден сразу. Настройки местные (синком не ездят), лежат в
        // каталоге приложения, читаем только на чтение и только три поля:
        // тему, акцент и масштаб. Нет файла — пусть расширение решает по
        // системной теме, как и раньше.
        let look = std::fs::read_to_string(config_dir().join("app-settings.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .map(|v| {
                json!({
                    // Ключ в файле — «theme», а поле в Dart зовётся themeId.
                    // Читаем то, что ЗАПИСАНО, а не то, как оно названо в
                    // коде: сверено с AppSettings.save().
                    "theme": v.get("theme").and_then(Value::as_str).unwrap_or("brass"),
                    "accent": v.get("accent").and_then(Value::as_u64).unwrap_or(0),
                    "scale": v.get("textScale").and_then(Value::as_f64).unwrap_or(1.0),
                })
            });
        let presence = json!({
            // Есть ли кнопка у ПОРОДЫ и включена ли она политикой слота.
            // Выключенная кнопка — та же дыра, что у токена без кнопки,
            // и назвать её надо отдельным словом, а не прятать в `touch`.
            "touch": dev.has_touch(),
            "touch_on": touch_on,
            "second_channel": crate::presence::channel_armed(),
            // Заведён ли код присутствия. Признак читается из памяти
            // сессии, к карте не ходит — `status` опрашивают раз в
            // секунду. На замке он честно `false`: секрет лежит в Vault,
            // а Vault закрыт, и знать оттуда нечего.
            "totp": crate::presence::totp_armed(),
        });
        // Чем доказывается присутствие — ТОЛЬКО на открытом Vault.
        //
        // На запертом политику слота читать нечем: за ней надо к карте, а
        // туда пускает PIN. Прежде мы отвечали «ничем» — и это было
        // враньём: правильный ответ «не знаю». Показывать его всё равно
        // некому (на замке окно занято воротами), а ходить к карте раз в
        // секунду ради строчки, которую никто не видит, — заливать её
        // служебными командами впустую. Поэтому поля просто нет.
        let mut presence = presence;
        if !matches!(&*self.state.lock().unwrap(), State::Locked) {
            presence["proof"] = json!(proof.as_str());
            presence["degraded"] = json!(proof == crate::presence::Proof::None);
        }
        // Синк: настроен ли, авто ли и что в нём сломано. Ошибка живёт в
        // памяти демона; не отдавать её — значит оставить окну крутить
        // молча, пока автосинк тихо отказывает по кругу.
        let sync = match crate::gitsync::load() {
            Some(c) => {
                use std::sync::atomic::Ordering;
                // Что не ушло и с какого времени — для отметки на замке и
                // строки в меню трея (п. 25).
                let dirty = self.vault_dirty.load(Ordering::Relaxed);
                let since = self.dirty_at.lock().unwrap_or_else(|e| e.into_inner()).elapsed().as_secs();
                json!({"on": true, "auto": c.auto,
                    "error": self.sync_error.lock().unwrap_or_else(|e| e.into_inner()).clone(),
                    "ok_at": self.sync_ok_at.load(Ordering::Relaxed),
                    "unsent": dirty,
                    "unsent_secs": if dirty { since } else { 0 }})
            }
            None => json!({"on": false}),
        };
        match &*self.state.lock().unwrap() {
            State::Locked => {
                let mut v = json!({"ok": true, "state": "locked", "present": present,
                    "readers": readers, "device": dev.as_str(), "ports": ports,
                    "presence": presence, "wrap": wrap, "look": look, "sync": sync});
                // Ждущий запрос PIN — и на замке: ключ могли вставить,
                // и служба поднимает окно; пин-пад ворот тот же.
                if let Some(p) = pending_json() {
                    v["prompt"] = p;
                }
                v["touching"] = json!(touching_now());
                v
            }
            // `ssh` — проверен ли PIN в живом соединении с картой.
            // Именно от этого зависит, сможет ли ssh-agent подписать;
            // спрашивать «а готов ли канал» вслепую не нужно.
            State::Unlocked { serial, fw, factory, vault, device, .. } => {
                // Черта инцидента и сколько записей ещё не сменено после
                // неё: приложению этого хватает, чтобы вести человека по
                // ротации, а отдельного списка задач заводить не нужно —
                // метка `changed` двигается сама при каждой смене секрета.
                let at = incident_at();
                let unrotated = if at == 0 {
                    0
                } else {
                    vault
                        .records
                        .iter()
                        .filter(|r| {
                            (!r.secret.is_empty() || r.sealed.is_some()) && r.changed < at
                        })
                        .count()
                };
                let mut out = json!({
                    "ok": true, "state": "unlocked", "present": present,
                    "readers": readers, "device": device.as_str(), "ports": ports,
                    "presence": presence, "wrap": wrap, "look": look, "sync": sync,
                    "serial": serial, "fw": fw, "records": vault.records.len(),
                    "factory": factory,
                    "ssh": if touching_now() { true } else { crate::device::still_verified() },
                    "recovery": self.has_recovery.load(std::sync::atomic::Ordering::Relaxed),
                    "incident_at": at, "unrotated": unrotated,
                    // Отпечаток видимого содержимого Vault: окно перечитывает
                    // список, когда он меняется. Прежде смотрело только на
                    // ЧИСЛО записей — и переименования, сделанные не им (MCP,
                    // синк, другая машина), не появлялись в списке вовсе.
                    "rev": vault_rev(vault),
                    // Когда карта последний раз отвергла PIN — для Touch ID.
                    "pin_fail_at": crate::card::PIN_FAIL_AT.load(std::sync::atomic::Ordering::Relaxed),
                });
                if let Some(p) = pending_json() {
                    out["prompt"] = p;
                }
                if let Some(pl) = placement_json() {
                    out["placement"] = pl;
                }
                out["touching"] = json!(touching_now());
                out
            }
        }
    }

    /// Разблокировка. Железка — из запроса, иначе рабочая по настройке.
    /// Гадать нельзя: спросить PIN не у того устройства значит потратить
    /// его попытку, а попытки на смарт-картах конечны.
    fn unlock(&self, pin: &str, device: Option<crate::device::Kind>) -> Value {
        let kind = device.unwrap_or_else(primary_device);
        let rt = primary_rt();
        match provision::unlock_on(kind, rt.as_deref(), pin) {
            Ok((v, dek)) => {
                let (serial, fw, mgm_factory) = match kind {
                    crate::device::Kind::Yubi => card::with(|yk| {
                        // Проверка mgmt дешёвая и без счётчика попыток.
                        let f = yubikey::MgmKey::from_bytes(provision::DEFAULT_MGM)
                            .map(|k| yk.authenticate(k).is_ok())
                            .unwrap_or(false);
                        Ok((yk.serial().to_string(), yk.version().to_string(), f))
                    })
                    .unwrap_or_default(),
                    // У Рутокена нет management-ключа вовсе: правом
                    // записи распоряжается тот же PIN. Значит и «код
                    // управления ещё заводской» здесь не про что —
                    // заводским может быть только сам PIN.
                    crate::device::Kind::Rt => (
                        crate::rtcard::serial().unwrap_or_default(),
                        String::new(),
                        false,
                    ),
                };
                let factory = match kind {
                    crate::device::Kind::Yubi => pin == "123456" || mgm_factory,
                    crate::device::Kind::Rt => pin == "12345678",
                };
                let has_recovery = crate::device::with_verified(|d| Ok(d.recovery()?.is_some()))
                    .unwrap_or(false);
                self.has_recovery
                    .store(has_recovery, std::sync::atomic::Ordering::Relaxed);
                let n = v.records.len();
                // Политику касания спрашиваем ЗДЕСЬ, пока карта в руках и
                // сессия ещё не занята: замок сессии не рекурсивный.
                let touch_on = if kind.has_touch() {
                    crate::presence::touch_enabled()
                } else {
                    None
                };
                UNLOCK_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                crate::ssh::quiet_clear();
                *self.state.lock().unwrap() = State::Unlocked {
                    serial, fw, factory, device: kind, touch_on,
                    // Обычный ключ — в память сессии: он и открывает Vault,
                    // и запечатывает его обратно, без повторного 9D.
                    dek_n: dek.0.clone(),
                    vault: v,
                };
                // Секрет присутствия — с борта в память сессии, пока
                // критичный ключ Vault ещё в руках. Позже за ним не
                // сходить: проверка присутствия идёт до траты PIN.
                {
                    let st = self.state.lock().unwrap();
                    let sealed = match &*st {
                        State::Unlocked { vault, .. } => vault.presence_totp.clone(),
                        State::Locked => None,
                    };
                    drop(st);
                    crate::presence::set_secret(
                        sealed.and_then(|x| x.open(&dek.1, crate::presence::TOTP_AAD).ok()),
                    );
                }
                // Второй канал: токен бота (обычная запись) — в память,
                // на время разблокировки. Замок стирает.
                if let Some(cfg) = crate::telegram::load() {
                    if !cfg.token_record.is_empty() {
                        if let State::Unlocked { vault, .. } = &*self.state.lock().unwrap() {
                            crate::telegram::set_token(
                                vault.records.iter()
                                    .find(|r| r.name == cfg.token_record && r.tier != "crit")
                                    .map(|r| r.secret.clone()),
                            );
                        }
                    }
                }
                // Осиротевший конфиг синка: Vault пересоздали, а настройка
                // пережила его — записи с токеном в новом Vault нет, и
                // автосинк не войдёт никогда. Ждать, пока он сам споткнётся,
                // нельзя: до первой попытки окно молчит, а после — молчал
                // журнал. Говорим сразу, при разблокировке.
                if let Some(cfg) = crate::gitsync::load() {
                    if !cfg.token_record.is_empty() {
                        let missing = match &*self.state.lock().unwrap() {
                            State::Unlocked { vault, .. } =>
                                !vault.records.iter().any(|r| r.name == cfg.token_record),
                            State::Locked => false,
                        };
                        if missing {
                            let name = cfg.token_record;
                            *self.sync_error.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some(crate::f2!(
                                    "записи «{name}» с токеном нет в Vault — настройте синхронизацию заново",
                                    "the token record “{name}” is not in the vault — set up sync again"));
                        }
                    }
                }
                // Кэшированные ключи Vault не держим: операции всё равно
                // перевыводят их с карты. Меньше секрета в памяти.
                drop(dek);
                json!({"ok": true, "state": "unlocked", "records": n})
            }
            Err(e) => {
                let target = match kind {
                    crate::device::Kind::Yubi => {
                        card::with(|yk| Ok(yk.serial().to_string())).ok()
                    }
                    crate::device::Kind::Rt => crate::rtcard::serial(),
                };
                match target.filter(|t| !t.is_empty()) {
                    Some(t) => json!({"ok": false,
                        "error": format!("{e} · {} {t}", kind.noun()),
                        "serial": t}),
                    None => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
        }
    }

    fn lock(&self) -> Value {
        // Перед блокировкой — дослать неотправленное (п. 24): после замка
        // ключ шифрования из памяти уходит, и правка ждала бы следующего
        // открытия — на другой машине её бы не было.
        self.flush_unsent();
        {
            let mut st = self.state.lock().unwrap();
            ai_freeze(&st);
            *st = State::Locked;
        }
        // Гасим сессии ОБЕИХ железок: сменив устройство, человек оставил
        // бы позади живую сессию с прежним — то есть замок был бы
        // наполовину декорацией.
        crate::device::forget();
        // Соединение с картой закрываем вместе с Vault: в нём жила
        // проверка PIN, на которую опирается подпись SSH. Иначе замок
        // защёлкнулся бы только на Vault, а ssh-agent продолжил бы
        // подписывать — то есть замок был бы декорацией.
        card::forget();
        crate::telegram::release();
        // Секрет присутствия — тоже: он живёт ровно столько, сколько
        // открыт Vault.
        crate::presence::set_secret(None);
        // Материализованные файлы-секреты умирают вместе с замком.
        Self::purge_issued();
        json!({"ok": true, "state": "locked"})
    }

    /// Дослать неотправленные правки, пока хранилище открыто. Тихо: ошибка
    /// останется в sync_error, правка — в очереди.
    fn flush_unsent(&self) {
        use std::sync::atomic::Ordering;
        let open = matches!(&*self.state.lock().unwrap(), State::Unlocked { .. });
        if !open || !self.vault_dirty.load(Ordering::Relaxed) || crate::gitsync::load().is_none() {
            return;
        }
        if self.syncing.swap(true, Ordering::SeqCst) {
            return;
        }
        let r = self.git_sync(false, false);
        if r.get("ok") == Some(&Value::Bool(true)) {
            self.vault_dirty.store(false, Ordering::Relaxed);
            self.sync_ok_at.store(Self::now_secs(), Ordering::Relaxed);
            println!("перед блокировкой: правки отправлены");
        }
        self.syncing.store(false, Ordering::SeqCst);
    }

    /// Завести второй фактор кодом из аутентификатора.
    ///
    /// Два шага нарочно. Сперва `presence_totp_new` придумывает секрет и
    /// отдаёт его для показа QR — но НА БОРТ НЕ ПИШЕТ. Записывается он
    /// только вторым шагом, `presence_totp_save`, и только если человек
    /// прислал верный код. Иначе достаточно закрыть окно на середине,
    /// чтобы остаться со вторым фактором, которого ни в одном телефоне
    /// нет, — и узнать об этом в тот момент, когда нужен критичный
    /// секрет.
    ///
    /// ПЕРЕВЫПУСК требует текущего доказательства присутствия. Без этого
    /// вредонос завёл бы свой секрет поверх вашего и сам себе выдал
    /// второй фактор.
    fn presence_totp_new(&self) -> Value {
        let (dev, touch_on, had) = match &*self.state.lock().unwrap() {
            State::Locked => return locked(),
            State::Unlocked { device, touch_on, vault, .. } =>
                (*device, *touch_on, vault.presence_totp.is_some()),
        };
        if had {
            if let Err(d) = crate::presence::require(
                dev, touch_on, "Перевыпустить", "код присутствия") {
                return self.denied(d, "код присутствия");
            }
        }
        let secret = crate::totp::new_secret();
        let who = match &*self.state.lock().unwrap() {
            State::Unlocked { serial, .. } => serial.clone(),
            State::Locked => String::new(),
        };
        json!({"ok": true, "secret": &*secret,
            "uri": format!("otpauth://totp/xFloat:{who}?secret={}&issuer=xFloat&period=30&digits=6",
                           &*secret)})
    }

    /// Записать секрет на борт — только с верным кодом.
    fn presence_totp_save(&self, secret: &str, code: &str) -> Value {
        if crate::totp::parse(secret).is_err() {
            return json!({"ok": false, "error": t2("секрет не разобрался", "the secret could not be parsed")});
        }
        let now = Self::now_secs();
        let ok = [now.saturating_sub(30), now, now + 30].iter().any(|t| {
            crate::totp::code(secret, *t).map(|(c, _)| c == code.trim()).unwrap_or(false)
        });
        if !ok {
            return json!({"ok": false,
                "error": t2("код не сходится — проверьте, что секрет считан целиком", "the code does not match — check that the secret was read in full")});
        }
        let secret = Zeroizing::new(secret.to_string());
        let for_vault = secret.clone();
        let res = self.vault_mutate(move |v, crit| {
            // Секрет присутствия — критичный слой (тот же ключ, что и
            // крит-записи): за ним идём к 9D, одно касание.
            v.presence_totp = Some(
                crate::vault::Sealed::seal(crit.dek()?, &for_vault, crate::presence::TOTP_AAD)
                    .map_err(|e| e.to_string())?,
            );
            Ok(())
        });
        // Легло на борт — кладём и в память сессии: иначе второй фактор
        // заработал бы только со следующей разблокировки, а человек
        // проверяет его прямо сейчас.
        if res.get("ok") == Some(&Value::Bool(true)) {
            crate::presence::set_secret(Some(secret));
        }
        res
    }

    /// Отказ второго канала — с последствиями.    /// Отказ второго канала — с последствиями.
    ///
    /// «Отклонить» человек нажимает, глядя на выдачу, которой не
    /// запрашивал. Значит за программу нажимает кто-то другой, и
    /// единственный осмысленный ответ — закрыть Vault. Закрываем
    /// ЗДЕСЬ, до того как ответ уйдёт клиенту: между «это не я» и
    /// замком не должно поместиться ни одной операции.
    ///
    /// Черту инцидента при этом НЕ ставим. Она заставляет менять все
    /// секреты подряд, а промах пальцем по кнопке — не повод к ротации
    /// сотни записей. Событие в журнале есть, решение за человеком.
    fn denied(&self, d: crate::presence::Denied, target: &str) -> Value {
        if matches!(d, crate::presence::Denied::Declined) {
            crate::audit::log_how("declined", target, &client_label(), false, "channel");
            self.lock();
        }
        crate::presence::denied_json(d)
    }

    /// Список без значений: имена, категории, уровни. Секретов не отдаёт.
    /// Обычные токены с известным сервисом: (id, сервис, адрес API, значение).
    /// Критичные сюда не попадают — их значение без касания не открыть.
    fn norm_tokens(&self) -> Vec<(String, crate::tokcheck::Service, String, Zeroizing<String>, u64)> {
        match &*self.state.lock().unwrap() {
            State::Unlocked { vault, .. } => vault.records.iter().flat_map(|r| {
                r.creds.iter().filter(|a| a.tier != "crit" && !a.secret.is_empty())
                    .filter_map(move |a| crate::tokcheck::service(r, a)
                        .filter(|(s, _)| crate::tokcheck::shape_ok(*s, &a.secret))
                        .map(|(s, b)| (a.id.clone(), s, b, Zeroizing::new(a.secret.clone()), a.changed)))
            }).collect(),
            State::Locked => Vec::new(),
        }
    }

    /// Поднять «осиротевшие» плоские логины (см. `Record::lift_orphan_flat`):
    /// один раз за запуск службы, на открытом Vault. Сначала смотрим под
    /// чтением — правка идёт, только если есть что чинить.
    fn repair_orphan_flats(&self) {
        let need: Vec<String> = match &*self.state.lock().unwrap() {
            State::Unlocked { vault, .. } => vault.records.iter()
                .filter(|r| { let mut c = (*r).clone(); c.lift_orphan_flat() }).map(|r| r.name.clone()).collect(),
            State::Locked => return,
        };
        if need.is_empty() {
            return;
        }
        let names = need.clone();
        let res = self.vault_mutate(move |v, _crit| {
            for r in v.records.iter_mut().filter(|r| names.contains(&r.name)) {
                r.lift_orphan_flat();
            }
            Ok(())
        });
        eprintln!("починка: логин записи снова входом — {} ({})",
            need.join(", "), if res.get("ok").and_then(Value::as_bool) == Some(true) { "ок" } else { "не вышло" });
    }

    /// Проверить токены, у которых прошлая проверка старше суток.
    fn token_check_due(&self) -> usize {
        let now = crate::pwlife::now();
        let last = crate::tokcheck::load();
        let mut n = 0;
        for (id, svc, base, val, changed) in self.norm_tokens() {
            let e = last.get(&id);
            let at = e.and_then(|e| e.get("at")).and_then(Value::as_u64).unwrap_or(0);
            let tried = e.and_then(|e| e.get("tried")).and_then(Value::as_u64).unwrap_or(0);
            // Значение правили после проверки — вердикт про старое, проверяем
            // сразу. Неудачная попытка тоже считается: следующая — через сутки.
            let at_any = at.max(tried);
            if now.saturating_sub(at_any) < crate::tokcheck::EVERY && changed <= at {
                continue;
            }
            crate::tokcheck::save(&id, &crate::tokcheck::check(svc, &base, &val), now);
            n += 1;
        }
        n
    }

    /// «Проверить» из окна: один вход по id или все обычные токены.
    /// Критичный вход — с касанием, как любая выдача критичного значения.
    fn token_check(&self, id: Option<&str>) -> Value {
        let now = crate::pwlife::now();
        let Some(id) = id.filter(|s| !s.is_empty()) else {
            let list = self.norm_tokens();
            let n = list.len();
            for (id, svc, base, val, _) in list {
                crate::tokcheck::save(&id, &crate::tokcheck::check(svc, &base, &val), now);
            }
            return json!({"ok": true, "checked": n});
        };
        let found = match &*self.state.lock().unwrap() {
            State::Locked => return locked(),
            State::Unlocked { vault, .. } => vault.records.iter().find_map(|r| {
                r.creds.iter().find(|a| a.id == id)
                    .map(|a| (crate::tokcheck::service(r, a), a.tier.clone(), a.secret.clone(), a.sealed.clone()))
            }),
        };
        let Some((Some((svc, base)), tier, secret, sealed)) = found else {
            return json!({"ok": false, "error": t2("этот токен проверить нечем — сервис не известен",
                "there is no way to check this token — unknown service")});
        };
        let val: Zeroizing<String> = match (tier.as_str(), sealed) {
            ("crit", Some(sealed)) => {
                let _touch = Touching::begin();
                match self.card_9d_resilient(|d| {
                    let (_n, dek_c) = d.deks()?;
                    Ok(Zeroizing::new(sealed.open(&dek_c, id)?.to_string()))
                }) {
                    Ok(v) => v,
                    Err(e) => return self.denied_or_err(e, "проверка токена"),
                }
            }
            _ => Zeroizing::new(secret),
        };
        let v = if crate::tokcheck::shape_ok(svc, &val) {
            crate::tokcheck::check(svc, &base, &val)
        } else {
            crate::tokcheck::Verdict::Unknown(t2("значение не похоже на токен этого сервиса — не проверяю",
                "the value does not look like this service's token — not checking").into())
        };
        crate::tokcheck::save(id, &v, now);
        let (state, note) = match &v {
            crate::tokcheck::Verdict::Alive => ("ok", String::new()),
            crate::tokcheck::Verdict::Dead(n) => ("dead", n.clone()),
            crate::tokcheck::Verdict::Unknown(n) => ("unknown", n.clone()),
        };
        json!({"ok": true, "state": state, "note": note, "at": now})
    }

    fn list(&self) -> Value {
        // Когда записью пользовались в последний раз — из журнала, а не
        // из нового счётчика: тот был бы вторым местом правды об одном и
        // том же и писал бы на диск на каждую выдачу.
        let used = crate::audit::last_used();
        // Вердикты проверки токенов «жив ли» (tokcheck): секретов там нет.
        let checks = crate::tokcheck::load();
        // Служебные записи — те, на которые ссылаются конфиги (токены
        // синка, второго канала, обновлений, авторизация Claude). Флаг
        // выводится, а не хранится: ссылку ведёт конфиг, и помечать
        // запись руками значило бы завести второе место правды.
        let service: std::collections::HashSet<String> = {
            let mut set = std::collections::HashSet::new();
            if let Some(c) = crate::gitsync::load() {
                if !c.token_record.is_empty() {
                    set.insert(c.token_record);
                }
            }
            if let Some(c) = crate::telegram::load() {
                if !c.token_record.is_empty() {
                    set.insert(c.token_record);
                }
            }
            let u = crate::update::load();
            if !u.token_record.is_empty() {
                set.insert(u.token_record);
            }
            set.extend(crate::tg_bot::records());
            set.insert("claude-oauth".into());
            set
        };
        match &*self.state.lock().unwrap() {
            State::Locked => locked(),
            State::Unlocked { vault, .. } => json!({"ok": true, "records":
                vault.records.iter().map(|r| json!({
                    "name": r.name, "category": r.category,
                    "tag": r.tag, "tier": r.tier, "auth": r.auth,
                    "username": r.username, "addr": r.addr, "desc": r.desc, "note": r.note, "changed": r.changed, "verified": r.verified,
                    // Смена токена в процессе: новый вставлен, старый ещё
                    // не закопан — интерфейс показывает «подтвердить/откатить».
                    "pending": r.prev_secret.is_some() || r.prev_sealed.is_some(),
                    "set": !r.secret.is_empty() || r.sealed.is_some(),
                    // Файл-секрет (.p12): у записи есть выдаваемый файл.
                    "file": r.blob.is_some(),
                    // Заведено ли семя 2FA. Само семя наружу не отдаём
                    // никогда — только признак, чтобы интерфейс знал,
                    // показывать ли «Код 2FA».
                    "totp": !r.totp.is_empty(),
                    // Пасскей-слот: тоже только признак, ключ не выходит.
                    "passkey": !r.passkey.is_empty(),
                    // 0 — не пользовались ни разу (или журнал не помнит).
                    "used": used.get(&r.name).copied().unwrap_or(0),
                    // Служебная: интерфейс уводит её в свою группу внизу.
                    "service": service.contains(&r.name),
                    // v2: доступы карточки. Секреты/семена/ключи наружу НЕ
                    // отдаём — только метаданные и признаки, как у плоских
                    // полей выше. Пусто — запись ещё плоская (v1).
                    "primary": r.primary,
                    "creds": r.creds.iter().map(|a| crate::pwlife::with_life(json!({
                        "id": a.id, "kind": a.kind, "auth": a.auth,
                        "username": a.username, "addr": a.addr, "tier": a.tier,
                        "totp": !a.totp.is_empty(),
                        "passkey": !a.passkey.is_empty(),
                        "file": a.blob.is_some(),
                        "pending": a.prev_secret.is_some() || a.prev_sealed.is_some(),
                        "label": a.label,
                        // «Ходить через»: имя карточки промежуточного хоста.
                        "jump": a.jump,
                        // Пароль сохранён (значение наружу не идёт): форма
                        // показывает точки, а не пустое поле.
                        "set": !a.secret.is_empty() || a.sealed.is_some(),
                        // Закрытый ключ входа: только отпечаток, сам ключ
                        // наружу не выходит никогда.
                        "sshkey": a.sshkey_fp,
                        // Проверка «жив ли»: можно ли (известен сервис) и
                        // последний вердикт {at, state, note}.
                        // Критичное значение без касания не видно — судим по
                        // адресу; обычное — ещё и по виду значения.
                        "checkable": crate::tokcheck::service(r, a).is_some_and(|(s, _)|
                            a.tier == "crit" || crate::tokcheck::shape_ok(s, &a.secret)),
                        // Вердикт про прежнее значение не показываем: после
                        // правки входа он ничего не говорит о новом.
                        "check": checks.get(&a.id)
                            .filter(|e| e.get("at").and_then(Value::as_u64).unwrap_or(0) >= a.changed)
                            .cloned().unwrap_or(Value::Null),
                    }), a)).collect::<Vec<_>>(),
                })).collect::<Vec<_>>()}),
        }
    }

    /// Выдача значения. Обычное — из памяти. Критичное — только через
    /// карту, то есть с касанием: кэшированный ключ его не открывает.
    fn get(&self, name: &str, pin: Option<&str>, prompt: bool, access: Option<&str>) -> Value {
        // Эффективный доступ: заданный `access`, иначе primary карточки v2
        // (чтобы клиент без access — расширение, плоский путь — читал
        // ОСНОВНОЙ доступ, а не пустое плоское поле v2-карточки), иначе
        // плоско (v1, creds ещё нет). Дальше по коду ходим через `eff`.
        let (eff, tier): (Option<String>, String) = {
            match &*self.state.lock().unwrap() {
                State::Locked => return locked(),
                State::Unlocked { vault, .. } => {
                    let Some(r) = vault.records.iter().find(|r| r.name == name) else {
                        return json!({"ok": false, "error": "запись не найдена"});
                    };
                    let eff = match access {
                        Some(id) => Some(id.to_string()),
                        None if !r.creds.is_empty() => Some(
                            if !r.primary.is_empty() && r.creds.iter().any(|a| a.id == r.primary) {
                                r.primary.clone()
                            } else {
                                r.creds[0].id.clone()
                            },
                        ),
                        None => None,
                    };
                    let tier = match &eff {
                        Some(id) => match r.creds.iter().find(|a| a.id == *id) {
                            Some(a) => a.tier.clone(),
                            None => return json!({"ok": false,
                                "error": t2("доступ не найден", "the access was not found")}),
                        },
                        None => r.tier.clone(),
                    };
                    (eff, tier)
                }
            }
        };

        if tier != "crit" {
            let st = self.state.lock().unwrap();
            if let State::Unlocked { vault, .. } = &*st {
                if let Some(r) = vault.records.iter().find(|r| r.name == name) {
                    let (username, value) = match eff.as_deref() {
                        Some(id) => match r.creds.iter().find(|a| a.id == id) {
                            Some(a) => (a.username.clone(), a.secret.clone()),
                            None => return json!({"ok": false,
                                "error": t2("доступ исчез", "the access is gone")}),
                        },
                        None => (r.username.clone(), r.secret.clone()),
                    };
                    return json!({"ok": true, "tier": "norm",
                        "username": username, "value": value});
                }
            }
            return json!({"ok": false, "error": "запись исчезла"});
        }

        // Доказательство присутствия — до траты PIN. Чем именно
        // доказываем, решает presence.rs: у ключа с работающей кнопкой
        // это касание (карта спросит сама), у токена — код в чат.
        let (dev, touch_on) = match &*self.state.lock().unwrap() {
            State::Unlocked { device, touch_on, .. } => (*device, *touch_on),
            State::Locked => return locked(),
        };
        if let Err(d) =
            crate::presence::require(dev, touch_on, "Показать секрет", name)
        {
            return self.denied(d, name);
        }

        // Критичное: идём к карте. PIN нужен снова — в памяти мы его не держим.
        let asked;
        let pin = match pin {
            Some(p) => p,
            None if prompt => match prompt_pin(&format!("Критичная запись «{name}»: PIN")) {
                Ok(p) => {
                    asked = p;
                    &asked
                }
                Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
            },
            None => {
                return json!({"ok": false, "need": "pin",
                    "error": t2("критичная запись: нужен PIN и касание ключа", "critical record: PIN and a touch of the key are required")});
            }
        };
        // Логин — из Vault в памяти: он метаданные, PIN на него не нужен.
        // По доступу — логин доступа, иначе плоский.
        let username = match &*self.state.lock().unwrap() {
            State::Unlocked { vault, .. } => vault
                .records
                .iter()
                .find(|r| r.name == name)
                .map(|r| match eff.as_deref() {
                    Some(id) => r
                        .creds
                        .iter()
                        .find(|a| a.id == id)
                        .map(|a| a.username.clone())
                        .unwrap_or_default(),
                    None => r.username.clone(),
                })
                .unwrap_or_default(),
            State::Locked => String::new(),
        };
        // Метка касания — вокруг обращения к карте: ключ мигает и ждёт
        // пальца именно здесь, и ровно здесь окно должно показать сцену.
        let _touch = Touching::begin();
        let revealed = match eff.as_deref() {
            Some(id) => provision::reveal_crit_access(pin, name, id),
            None => provision::reveal_crit(pin, name),
        };
        match revealed {
            Ok(v) => json!({"ok": true, "tier": "crit",
                "username": username, "value": &*v}),
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    /// Скопировать значение в буфер обмена. Секрет НЕ возвращается клиенту
    /// и не пересекает сокет: pbcopy кормится прямо отсюда. Через 25 секунд
    /// буфер чистится, если там всё ещё наш секрет — сверка по SHA-256,
    /// сам секрет для сверки не хранится.
    fn copy(&self, name: &str, pin: Option<&str>, prompt: bool, access: Option<&str>) -> Value {
        let got = self.get(name, pin, prompt, access);
        if got.get("ok") != Some(&Value::Bool(true)) {
            return got;
        }
        let value = Zeroizing::new(got["value"].as_str().unwrap_or_default().to_string());

        if let Err(e) = Self::clip_for_25s(&value) {
            return json!({"ok": false, "error": e});
        }
        json!({"ok": true, "copied": true, "clears_in": 25})
    }

    /// Положить значение в буфер и через 25 секунд убрать — если там всё
    /// ещё наше. Сверка по SHA-256; сам секрет для сверки не хранится.
    ///
    /// Отдельной работой, потому что путей сюда два: обычное копирование
    /// и запасной ход автоввода, когда поле защищено Secure Input.
    fn clip_for_25s(value: &str) -> Result<(), String> {
        if let Err(e) = crate::clip::copy(value) {
            return Err(format!("буфер обмена: {e}"));
        }
        use sha2::{Digest, Sha256};
        let fingerprint: [u8; 32] = Sha256::digest(value.as_bytes()).into();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(25));
            if let Some(now) = crate::clip::paste() {
                let same: [u8; 32] = Sha256::digest(&now).into();
                if same == fingerprint {
                    let _ = crate::clip::copy("");
                }
            }
        });
        Ok(())
    }

    /// Напечатать секрет в то окно, где сейчас курсор.
    ///
    /// Секрет НЕ пересекает сокет — как и в `copy`: печатает демон. Для
    /// приложения это тем более важно: печать идёт в ЧУЖОЕ окно, и
    /// лишняя копия секрета в чужой памяти тут ни к чему.
    ///
    /// Порядок шагов не случаен:
    /// 1. можно ли вообще печатать — ДО того, как тратить PIN и касание;
    /// 2. выдача обычным путём (`get`) — она и спросит PIN, и потребует
    ///    доказательства присутствия для критичной записи;
    /// 3. отсчёт — человек в это время ставит курсор в нужное поле;
    /// 4. печать.
    ///
    /// Отсчёт держит ДЕМОН, а не окно: печатает он, и час истины должен
    /// быть у того, кто печатает. Окно рисует те же секунды рядом.
    fn autotype(&self, req: &Value, name: &str, pin: Option<&str>, prompt: bool) -> Value {
        let what = req.get("what").and_then(Value::as_str).unwrap_or("pass");
        let enter = req.get("enter").and_then(Value::as_bool) == Some(true);
        // Отсчёт: меньше двух секунд человек не успевает перевести взгляд,
        // больше десяти — забывает, чего ждёт.
        let delay = req.get("delay").and_then(Value::as_u64).unwrap_or(4).clamp(2, 10);

        // Защита ввода здесь не приговор: она включается на поле пароля
        // и снимается, стоит уйти из него, — а у нас впереди отсчёт и
        // запасной ход через буфер. Приговор — отсутствие разрешения:
        // с ним не поможет ничто, и тратить PIN и касание незачем.
        if let Err(b) = crate::autotype::check(false) {
            if !matches!(b, crate::autotype::Blocked::SecureInput) {
                return json!({"ok": false, "error": b.why()});
            }
        }

        let got = self.get(name, pin, prompt, None);
        if got.get("ok") != Some(&Value::Bool(true)) {
            return got;
        }
        let value = Zeroizing::new(got["value"].as_str().unwrap_or_default().to_string());
        let login = got["username"].as_str().unwrap_or_default().to_string();
        if what != "pass" && login.is_empty() {
            return json!({"ok": false, "error": t2(
                "у записи нет логина — впишите его правкой записи",
                "the record has no login — add it by editing the record")});
        }

        std::thread::sleep(Duration::from_secs(delay));

        // Проверяем ВТОРОЙ раз, уже после отсчёта: за эти секунды человек
        // мог отозвать разрешение. Защиту ввода снова пропускаем — ею
        // занимается шаг печати пароля, у него есть запасной ход.
        if let Err(b) = crate::autotype::check(false) {
            if !matches!(b, crate::autotype::Blocked::SecureInput) {
                return json!({"ok": false, "error": b.why()});
            }
        }

        // Логин, Tab, пароль — привычный порядок формы входа. Tab, а не
        // два вызова: между ними человек не должен ничего делать, иначе
        // это не автоввод.
        if what != "pass" {
            if let Err(e) = crate::autotype::type_text(&login) {
                return json!({"ok": false, "error": format!("{e:#}")});
            }
        }
        if what == "login_pass" {
            if let Err(e) = crate::autotype::tab() {
                return json!({"ok": false, "error": format!("{e:#}")});
            }
        }
        if what != "login" {
            // ЗДЕСЬ, а не раньше: браузер включает защиту ввода в тот
            // миг, когда фокус встаёт в поле пароля, — то есть ровно
            // после нашего же Tab. Проверка до отсчёта этого не видит.
            //
            // Найдено стендом: и Safari, и Firefox держат Secure Input
            // на поле пароля. Значит в веб-форму пароль не напечатать
            // никому, и обещать обратное нельзя.
            //
            // Но и бросать человека на полпути незачем: логин уже
            // введён, а пароль кладём в буфер — вставить его руками
            // система разрешает. Через 25 секунд буфер сам чистится.
            if let Err(crate::autotype::Blocked::SecureInput) = crate::autotype::check(false) {
                let clipped = Self::clip_for_25s(&value).is_ok();
                return json!({"ok": true, "typed": if what == "pass" { "" } else { "login" },
                    "secure_input": true, "copied": clipped, "clears_in": 25});
            }
            if let Err(e) = crate::autotype::type_text(&value) {
                return json!({"ok": false, "error": format!("{e:#}")});
            }
        }
        // Enter — отдельным шагом и только если попросили: форма может
        // быть в два экрана, и преждевременная отправка отправит половину.
        if enter {
            if let Err(e) = crate::autotype::enter() {
                return json!({"ok": false, "error": format!("{e:#}")});
            }
        }
        json!({"ok": true, "typed": what, "entered": enter})
    }

    fn playbooks_drift(&self) {
        let Ok((list, _)) = crate::playbooks::list() else { return };
        for p in list {
            let id = p["id"].as_str().unwrap_or("").to_string();
            let meta = p.get("meta");
            let watch = meta.and_then(|m| m.get("watch")).and_then(Value::as_bool) == Some(true);
            let has_targets = meta.and_then(|m| m.get("targets"))
                .and_then(Value::as_array).map(|a| !a.is_empty()).unwrap_or(false);
            if !watch || !has_targets || id.is_empty() {
                continue;
            }
            let Ok((_, m)) = crate::playbooks::get(&id) else { continue };
            let Ok(mut vars) = self.playbook_vars(&m.vars, None) else { continue };
            if let Ok(line) = crate::ssh::pub_line() {
                vars.insert("agent_ssh_pub".into(), line);
            }
            let Ok(run) = crate::playbooks::run(&id, true, &vars) else {
                // Не дозвонились, ansible не встал, сервер лежит —
                // расхождением это не считаем и молчим: тревожить надо
                // тем, что известно, а не тем, что не проверилось.
                continue;
            };
            let rec = crate::playbooks::recap(&run.tail);
            if rec.changed == 0 && rec.unreachable == 0 {
                // Сошлось — снять прежнюю отметку, если была.
                crate::playbooks::drift_store(&id, None);
                continue;
            }
            crate::playbooks::drift_store(&id, Some(json!({
                "ts": Self::now_secs(),
                "changed": rec.changed,
                "unreachable": rec.unreachable,
                "tasks": crate::playbooks::changed_tasks(&run.tail),
            })));
            // Имя плейбука, а не его id: в чат смотрят с телефона.
            let name = if m.name.is_empty() { id.clone() } else { m.name.clone() };
            // Исход `true`: сверка УДАЛАСЬ — это её результат, а не
            // отказ. В журнале красным помечают отказ, и красить им
            // успешную проверку значило бы врать в обе стороны сразу.
            // Что новость плохая, говорит сама фраза в чате.
            crate::audit::log_how(
                "playbook_drift",
                &name,
                "auto",
                true,
                &format!("changed={} unreachable={}", rec.changed, rec.unreachable),
            );
        }
    }

    fn playbooks_auto(&self) {
        use std::collections::HashMap;
        static TRIED: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);
        static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let Ok((list, _)) = crate::playbooks::list() else {
            BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
            return;
        };
        let now = Self::now_secs();
        let mut report: Vec<(bool, String)> = Vec::new();
        for p in list {
            let id = p["id"].as_str().unwrap_or("").to_string();
            let auto = p["meta"]["auto"].as_bool() == Some(true);
            if id.is_empty() || !auto || p["due"] != true || p["applied"] != true {
                continue;
            }
            {
                let mut tried = TRIED.lock().unwrap_or_else(|e| e.into_inner());
                let tried = tried.get_or_insert_with(HashMap::new);
                if tried.get(&id).is_some_and(|t| now.saturating_sub(*t) < 6 * 3600) {
                    continue;
                }
                tried.insert(id.clone(), now);
            }
            let Ok((_, m)) = crate::playbooks::get(&id) else { continue };
            let name = if m.name.is_empty() { id.clone() } else { m.name.clone() };
            let Ok(mut vars) = self.playbook_vars(&m.vars, None) else {
                // Критичные секреты в переменных: в фоне их не открыть.
                report.push((false, crate::f2!("«{}»: нужны критичные секреты — запустите вручную",
                    "«{}»: needs critical secrets — run it by hand", name)));
                continue;
            };
            if let Ok(line) = crate::ssh::pub_line() {
                vars.insert("agent_ssh_pub".into(), line);
            }
            let hosts = m.targets.len();
            let check = crate::playbooks::run(&id, true, &vars);
            let check_ok = match &check {
                Ok(r) => r.ok && crate::playbooks::recap(&r.tail).unreachable == 0,
                Err(_) => false,
            };
            if !check_ok {
                let tail = check.as_ref().map(|r| r.tail.clone()).unwrap_or_default();
                // Подпись не дождалась касания — человека нет: тихо, позже.
                if tail.contains("agent refused") || tail.contains("sign_and_send_pubkey") {
                    continue;
                }
                let why = match &check {
                    Ok(r) => {
                        let rc = crate::playbooks::recap(&r.tail);
                        crate::f2!("проверка не прошла (недоступно {}, ошибок {})",
                            "the check failed (unreachable {}, failed {})", rc.unreachable, rc.failed)
                    }
                    Err(e) => format!("{e:#}"),
                };
                report.push((false, format!("«{name}»: {why}")));
                crate::audit::log_how("playbook", &name, "auto", false, &why);
                continue;
            }
            match crate::playbooks::run(&id, false, &vars) {
                Ok(r) if r.ok => {
                    crate::playbooks::drift_store(&id, None);
                    crate::audit::log_how("playbook", &name, "auto", true, "по расписанию");
                    report.push((true, crate::f2!("«{}» на {} серв.", "«{}» on {} server(s)", name, hosts)));
                }
                Ok(r) => {
                    let rc = crate::playbooks::recap(&r.tail);
                    let why = crate::f2!("ошибка при применении (недоступно {}, ошибок {})",
                        "failed to apply (unreachable {}, failed {})", rc.unreachable, rc.failed);
                    crate::audit::log_how("playbook", &name, "auto", false, &why);
                    report.push((false, format!("«{name}»: {why}")));
                }
                Err(e) => {
                    crate::audit::log_how("playbook", &name, "auto", false, &format!("{e:#}"));
                    report.push((false, format!("«{name}»: {e:#}")));
                }
            }
        }
        BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
        if report.is_empty() {
            return;
        }
        let good = report.iter().filter(|(ok, _)| *ok).count();
        let bad = report.len() - good;
        let title = if bad == 0 {
            crate::f2!("Готово: плейбуки по расписанию ({})", "Done: scheduled playbooks ({})", good)
        } else if good == 0 {
            crate::f2!("Плейбуки по расписанию: ошибок {}", "Scheduled playbooks: {} failed", bad)
        } else {
            crate::f2!("Плейбуки по расписанию: готово {}, с ошибкой {}", "Scheduled playbooks: {} done, {} failed", good, bad)
        };
        let lines: Vec<String> = report.iter()
            .map(|(ok, t)| format!("{} {t}", if *ok { "✅" } else { "❌" })).collect();
        let body = format!("{}\n{}", lines.join("\n"),
            t2("Подробности — в xFloat, «Плейбуки» → история.", "Details: xFloat, Playbooks → history."));
        crate::remind::show(&title, &lines.join("; "));
        crate::telegram::plain_notice(&format!("{title}\n{body}"));
    }

    /// Секреты доступов из отдельного поля `secrets` (v2): массив,
    /// выровненный с `record.creds` по индексу. Строка → Some, null/пусто →
    /// None (секрета нет / не менять). Держим ОТДЕЛЬНО от записи — как
    /// плоский секрет, чтобы значения не попали в журнал.
    fn parse_cred_secrets(v: &Value) -> Vec<Option<Zeroizing<String>>> {
        v.get("secrets")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|x| {
                        x.as_str()
                            .filter(|s| !s.is_empty())
                            .map(|s| Zeroizing::new(s.to_string()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Разобрать ДОСТУП (v2) из JSON. Секрет/семя/пасскей приходят отдельно
    /// и запечатываются в `apply_op` — сюда только метаданные.
    fn parse_access(c: &Value) -> crate::vault::Access {
        let s = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let mut a = crate::vault::Access {
            id: s("id"),
            kind: s("kind"),
            auth: c
                .get("auth")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default(),
            username: s("username"),
            addr: s("addr"),
            tier: if s("tier") == "crit" { "crit".into() } else { "norm".into() },
            secret: String::new(),
            sealed: None,
            totp: s("totp"),
            passkey: String::new(),
            blob: None,
            changed: c.get("changed").and_then(Value::as_u64).unwrap_or(0),
            prev_secret: None,
            prev_sealed: None,
            prev_changed: 0,
            label: s("label").chars().take(80).collect(),
            // Ключа нет вовсе (приложение, которое про «ходить через» ещё
            // не знает) — метка «не трогать»: `seal_creds` перенесёт прежнее
            // значение по id. Пустая строка — значит «напрямую», стереть.
            jump: match c.get("jump").and_then(Value::as_str) {
                Some(j) => j.trim().chars().take(120).collect(),
                None => JUMP_KEEP.to_string(),
            },
            change_by: 0,
            rotate_days: 0,
            used_in: Vec::new(),
            // Вид смены пароля форма не правит; пусто — `seal_creds`
            // перенесёт прежний по id.
            pw_backend: s("pw_backend"),
            // Ключ приходит отдельным полем `sshkeys` (как пароли —
            // `secrets`), чтобы не попасть в журнал: см. `stash_sshkeys`.
            sshkey: String::new(),
            sshkey_sealed: None,
            sshkey_fp: String::new(),
        };
        // Сроки и «где используется» (волна 5A): ключа нет — перенести.
        crate::pwlife::parse_into(&mut a, c);
        a
    }

    /// Разобрать запись из JSON запроса. Секрет приходит отдельным полем.
    fn parse_record(v: &Value) -> Result<crate::vault::Record, String> {
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let name = s("name");
        if name.trim().is_empty() {
            return Err("имя записи пустое".into());
        }
        let tier = match s("tier").as_str() {
            "crit" => "crit",
            _ => "norm",
        };
        Ok(crate::vault::Record {
            mtime: 0,
            name,
            category: s("category"),
            tag: v.get("tag").and_then(Value::as_str).map(str::to_string),
            tier: tier.into(),
            auth: v
                .get("auth")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default(),
            secret: String::new(),
            sealed: None,
            username: s("username"),
            addr: s("addr"),
            desc: s("desc"),
            note: s("note"),
            changed: v.get("changed").and_then(Value::as_u64).unwrap_or(0),
            verified: v.get("verified").and_then(Value::as_u64).unwrap_or(0),
            prev_secret: None,
            prev_sealed: None,
            prev_changed: 0,
            totp: s("totp"),
            passkey: String::new(),
            blob: None,
            creds: v
                .get("creds")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().map(Self::parse_access).collect())
                .unwrap_or_default(),
            primary: s("primary"),
        })
    }

    fn deks_blob_resilient(&self) -> Result<DeksAndBlob, String> {
        fn grab(d: &mut dyn crate::device::Carrier) -> anyhow::Result<DeksAndBlob> {
            let (n, c) = d.deks()?;
            let b = d.blob()?;
            Ok((n, c, b))
        }
        if crate::device::preferred() == crate::device::Kind::Rt {
            if let Ok(t) = crate::device::with_verified(grab) {
                return Ok(t);
            }
        }
        // Запрос PIN — БЕЗ флага касания: пин-пад сам по себе.
        match prompt_secret(
            t2("Запись в Vault: подтвердите PIN", "Writing to the vault: confirm PIN"),
            t2("Записать", "Write"),
        ) {
            Ok(Some(pin)) => {
                let _touch = Touching::begin();
                crate::device::with_pin(&pin, grab).map_err(|e| e.to_string())
            }
            Ok(None) => Err(t2("запись отменена: нужен PIN", "the write was cancelled: a PIN is required").to_string()),
            // Окна нет вовсе (служба без приложения): остаётся попытка в
            // открытой сессии — у токена без PinPolicy::Always она проходит.
            Err(_) => {
                let _touch = Touching::begin();
                crate::device::with_verified(grab).map_err(|e| e.to_string())
            }
        }
    }

    /// Достать КРИТИЧНЫЙ DEK ровно ОДНИМ заходом к слоту 9D.
    ///
    /// Спрашиваем PIN окном и сразу же — ECDH под касанием. Холостой
    /// оптимистичной `with_verified`-попытки здесь НЕТ: под
    /// `PinPolicy::Always` карта всё равно потребует свежий VERIFY вплотную
    /// к приватной операции, и первая попытка только добавила бы второе
    /// касание (тот самый двойной морг, от которого уходим). `with_pin`
    /// передаёт PIN прямо в ECDH — одно касание, один разворот ключа.
    fn crit_dek_9d(&self) -> Result<Zeroizing<[u8; 32]>, String> {
        self.crit_dek_9d_asking(
            t2("Критичная запись: подтвердите PIN", "Writing a critical entry: confirm PIN"),
            t2("Записать", "Write"))
    }

    /// То же, со своими словами в окне PIN (например, «Проверить доступ»).
    fn crit_dek_9d_asking(&self, title: &str, button: &str) -> Result<Zeroizing<[u8; 32]>, String> {
        let pin = match prompt_secret(title, button) {
            Ok(Some(pin)) => pin,
            // Окна нет или человек отказался — крит-сеал без ключа
            // невозможен, и молча ронять его в norm нельзя.
            _ => return Err(t2(
                "критичная запись отменена: нужен PIN",
                "the critical write was cancelled: a PIN is required",
            ).to_string()),
        };
        let _touch = Touching::begin();
        crate::device::with_pin(&pin, |d| d.dek(crate::wrap::Tier::Crit))
            .map_err(|e| e.to_string())
    }

    /// Транзакция записи Vault.
    ///
    /// Обычный ключ уже в памяти сессии, поэтому norm-правка идёт БЕЗ
    /// касания и БЕЗ PIN: читаем блоб обычным GET DATA (без 9D), открываем
    /// Vault, применяем правку, пишем mgmt-ключом. Критичный ключ замыкание
    /// берёт ЛЕНИВО через `CritSlot`: только если правка реально сеалит
    /// крит — и тогда ровно одно касание. Если `crit.dek()` не вызван,
    /// к слоту 9D никто не идёт.
    fn vault_mutate(
        &self,
        f: impl FnOnce(&mut Vault, &mut CritSlot) -> Result<(), String>,
    ) -> Value {
        self.vault_mutate_opt(true, f)
    }

    /// Отпечаток записи без `mtime` — чтобы понять, правило ли её замыкание.
    fn rec_print(r: &crate::vault::Record) -> String {
        let mut c = r.clone();
        c.mtime = 0;
        serde_json::to_string(&c).unwrap_or_default()
    }

    /// `stamp` — ставить ли изменённым записям `mtime = сейчас`. Всякая
    /// правка Vault ставит; не ставит только слияние с другим ключом: там
    /// записи приходят со своими ревизиями, и «сейчас» сделало бы чужую
    /// старую версию новее всех.
    fn vault_mutate_opt(
        &self,
        stamp: bool,
        f: impl FnOnce(&mut Vault, &mut CritSlot) -> Result<(), String>,
    ) -> Value {
        // Обычный ключ — из памяти сессии (снят при разблокировке). Заодно
        // это и проверка «Vault открыт»: заперт — ключа нет.
        let dek_n = match &*self.state.lock().unwrap() {
            State::Unlocked { dek_n, .. } => dek_n.clone(),
            State::Locked => return locked(),
        };
        // Блоб — обычным чтением объекта, БЕЗ 9D и без касания. У токена
        // это чтение под открытой сессией; в запросе агента с доступом
        // «одним касанием» слетевшую проверку PIN восстанавливаем его PIN.
        let blob = match crate::device::with(|d| d.blob()) {
            Ok(b) => b,
            Err(e) => match held_pin() {
                Some(pin) => match crate::device::with_pin(&pin, |d| d.blob()) {
                    Ok(b) => b,
                    Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
                },
                None => return json!({"ok": false, "error": format!("{e:#}")}),
            },
        };
        let mut v = match Vault::open(&dek_n, &blob) {
            Ok(v) => v,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        // Критичный ключ — лениво: касание случится ТОЛЬКО если замыкание
        // дойдёт до крит-ветки и позовёт `crit.dek()`.
        let mut crit = CritSlot::new(self);
        // Ключ из выдачи ИИ сверяем с Vault: после перевыпуска ключей или
        // смены Vault он чужой, и запечатанное им не открылось бы ничем.
        // Не сошёлся — обычный путь через карту (PIN и касание).
        if crit.dek_c.as_ref().is_some_and(|k| !crit_dek_fits(&v, k)) {
            crit.dek_c = None;
        }
        let before: std::collections::HashMap<String, String> = if stamp {
            v.records.iter().map(|r| (r.name.clone(), Self::rec_print(r))).collect()
        } else {
            Default::default()
        };
        if let Err(e) = f(&mut v, &mut crit) {
            return json!({"ok": false, "error": e});
        }
        // Метка «перенести прежнее» живёт только внутри правки.
        for r in &mut v.records {
            for a in &mut r.creds {
                if a.jump == JUMP_KEEP {
                    a.jump.clear();
                }
                crate::pwlife::carry(a, None);
            }
        }
        if stamp {
            let now = Self::now_secs();
            for r in &mut v.records {
                if before.get(&r.name) != Some(&Self::rec_print(r)) {
                    r.mtime = r.mtime.max(now);
                }
            }
        }
        if let Err(e) = crate::device::with_verified(|d| d.persist(&v, &dek_n)) {
            let again = match held_pin() {
                Some(pin) => crate::device::with_pin(&pin, |d| d.persist(&v, &dek_n)),
                None => match prompt_secret(
                    t2("Связь с ключом прервалась: подтвердите PIN",
                       "The link to the key was interrupted: confirm the PIN"),
                    t2("Продолжить", "Continue"),
                ) {
                    Ok(Some(pin)) => crate::device::with_pin(&pin, |d| d.persist(&v, &dek_n)),
                    // Окна нет или человек отказался — исходная причина
                    // честнее выдуманной второй.
                    _ => Err(e),
                },
            };
            if let Err(e) = again {
                return json!({"ok": false, "error": format!("{e:#}")});
            }
        }
        let n = v.records.len();
        if let State::Unlocked { vault, .. } = &mut *self.state.lock().unwrap() {
            *vault = v;
        }
        self.vault_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
        *self.dirty_at.lock().unwrap_or_else(|e| e.into_inner()) =
            std::time::Instant::now();
        backups_stamp_vault();
        json!({"ok": true, "records": n})
    }

    /// Миграция Vault v1→v2 (карточка = хост с доступами) одним обрядом,
    /// одно касание: снять DEK-и и блоб (PIN + касание), СНАЧАЛА сохранить
    /// сырой текущий блоб в бэкап-файл (точный снимок ДО единой правки),
    /// затем лифт + пересеал критичного под новый AAD = id доступа, затем
    /// запись. Идемпотентно: `schema >= 3` → отказ «уже v2». Живой Vault
    /// без бэкапа не трогаем — снимок пишется прежде мутации.
    fn migrate_v2(&self, backup_path: &str) -> Value {
        let backup_path = if backup_path.trim().is_empty() {
            dir().join("vault-pre-v2-backup.bin").to_string_lossy().into_owned()
        } else {
            backup_path.to_string()
        };
        if matches!(&*self.state.lock().unwrap(), State::Locked) {
            return locked();
        }
        // Фаза 1 — DEK-и и блоб с карты (касание + PIN), устойчиво к сбросу.
        let (dek_n, dek_c, blob) = match self.deks_blob_resilient() {
            Ok(t) => t,
            Err(e) => return json!({"ok": false, "error": e}),
        };
        let mut v = match Vault::open(&dek_n, &blob) {
            Ok(v) => v,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        if v.schema >= 3 {
            return json!({"ok": false, "error": t2(
                "Vault уже в формате v2 — миграция не нужна",
                "the vault is already v2 — no migration needed")});
        }
        // Бэкап-до: сырой текущий блоб (точный снимок v1) в файл 0600,
        // ПРЕЖДЕ единой правки — если что, восстановление байт-в-байт.
        {
            use std::io::Write as _;
            use crate::plat::fs::OpenOptionsExt as _;
            let w = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&backup_path)
                .and_then(|mut f| f.write_all(&blob));
            if let Err(e) = w {
                return json!({"ok": false, "error": format!("бэкап не записан ({backup_path}): {e}")});
            }
        }
        let before = v.records.len();
        if let Err(e) = v.migrate_to_v2(&dek_c) {
            return json!({"ok": false, "error": format!("{e:#}")});
        }
        if let Err(e) = crate::device::with_verified(|d| d.persist(&v, &dek_n)) {
            let again = match prompt_secret(
                t2("Связь с ключом прервалась: подтвердите PIN",
                   "The link to the key was interrupted: confirm the PIN"),
                t2("Продолжить", "Continue"),
            ) {
                Ok(Some(pin)) => crate::device::with_pin(&pin, |d| d.persist(&v, &dek_n)),
                // Окна нет или человек отказался — исходная причина
                // честнее выдуманной второй.
                _ => Err(e),
            };
            if let Err(e) = again {
                return json!({"ok": false, "error": format!("{e:#}")});
            }
        }
        let n = v.records.len();
        let accesses: usize = v.records.iter().map(|r| r.creds.len()).sum();
        if let State::Unlocked { vault, .. } = &mut *self.state.lock().unwrap() {
            *vault = v;
        }
        self.vault_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
        *self.dirty_at.lock().unwrap_or_else(|e| e.into_inner()) =
            std::time::Instant::now();
        backups_stamp_vault();
        json!({"ok": true, "schema": 3, "records": n, "accesses": accesses,
               "was": before, "backup": backup_path, "backup_bytes": blob.len()})
    }

    /// Поделиться выбранными записями: шифрованный файл + фраза 12 слов.
    ///
    /// Секреты собираются тем же путём, что «Показать»: критичная запись
    /// требует PIN и доказательство присутствия НА КАЖДУЮ — распечатать
    /// пачку критичных молча нельзя. Файлы-секреты (.p12) не едут: их
    /// выдача — отдельный обряд, и в чужой Vault они передаются не так.
    fn share_export(&self, req: &Value) -> Value {
        if let Err(v) = owner_window_only() {
            return v;
        }
        let names: Vec<String> = req
            .get("names")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        let path = req.get("path").and_then(Value::as_str).unwrap_or("").to_string();
        if names.is_empty() {
            return json!({"ok": false, "error": t2("записи не выбраны", "no records selected")});
        }
        if path.is_empty() {
            return json!({"ok": false, "error": t2("нужен путь файла", "a file path is required")});
        }
        // Секреты — тем же путём, что «Показать» (daemon_share.rs): PIN и
        // присутствие на каждое критичное; карточка v2 — со всеми входами
        // (или одним — `accesses`), с 2FA и закрытыми ключами входов.
        let (recs, skipped_files) = match self.share_collect_app(&names, req) {
            Ok(v) => v,
            Err(v) => return v,
        };
        let phrase = match crate::share::new_phrase() {
            Ok(p) => p,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        let n = recs.len();
        let bytes = match crate::share::encode(recs, &phrase) {
            Ok(b) => b,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        if let Err(e) = std::fs::write(&path, &bytes) {
            return json!({"ok": false, "error": crate::f2!("запись файла: {e}", "writing the file: {e}")});
        }
        #[cfg(unix)]
        {
            use crate::plat::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        // Фраза уходит окну ОДИН раз — показать человеку. Демон её не
        // хранит: восстановить нечем, в этом и смысл.
        json!({"ok": true, "records": n, "phrase": phrase.as_str(),
            "skipped_files": skipped_files})
    }

    /// Принять переданное: файл + фраза → записи в СВОЙ Vault. Занятое
    /// имя не затирается — приехавшее получает суффикс, и об этом
    /// говорится в отчёте: молча положить чужое поверх своего нельзя.
    fn share_import(&self, req: &Value) -> Value {
        let path = req.get("path").and_then(Value::as_str).unwrap_or("");
        let data = req.get("data").and_then(Value::as_str).unwrap_or("");
        let phrase = req.get("phrase").and_then(Value::as_str).unwrap_or("");
        if (path.is_empty() && data.is_empty()) || phrase.trim().is_empty() {
            return json!({"ok": false, "error": t2("нужны файл и фраза", "a file and a phrase are required")});
        }
        let bytes = if !data.is_empty() {
            use base64::Engine as _;
            if data.len() > 64 << 20 {
                return json!({"ok": false, "error": t2("файл слишком большой", "the file is too large")});
            }
            match base64::engine::general_purpose::STANDARD.decode(data) {
                Ok(b) => b,
                Err(_) => return json!({"ok": false, "error": t2("файл повреждён при передаче", "the file was damaged in transfer")}),
            }
        } else {
            match std::fs::read(path) {
                Ok(b) => b,
                Err(e) => return json!({"ok": false, "error": crate::f2!("чтение файла: {e}", "reading the file: {e}")}),
            }
        };
        let recs = match crate::share::decode(&bytes, phrase) {
            Ok(r) => r,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        let outcome = std::sync::Arc::new(Mutex::new((0usize, Vec::<String>::new())));
        let out2 = std::sync::Arc::clone(&outcome);
        // Раскладка (и карточки v2 со входами) — daemon_share.rs.
        let res = self.vault_mutate(move |v, crit| {
            let got = Self::share_import_apply(v, crit, recs)?;
            *out2.lock().unwrap_or_else(|e| e.into_inner()) = got;
            Ok(())
        });
        if res.get("ok") != Some(&Value::Bool(true)) {
            return res;
        }
        let o = outcome.lock().unwrap_or_else(|e| e.into_inner());
        json!({"ok": true, "added": o.0, "renamed": o.1.clone()})
    }

    /// Собрать файл переноса рабочего места: Vault свежим с карты,
    /// плейбуки/журнал/настройки — с диска. Файл закрыт обычным DEK,
    /// открыть его сможет только машина с ключом той же семьи.
    /// Устойчивое обращение к 9D под `PinPolicy::Always`.
    ///
    /// Теперь карта требует свежий PIN на КАЖДЫЙ ECDH (разворот DEK). Эти
    /// операции раньше опирались на кэш-PIN (`with_verified`) и под Always
    /// упали бы. Сначала пробуем на проверенной сессии (сцена касания
    /// вокруг), а если карта запросила PIN (Always или сброс PIN-Once
    /// чужим процессом) — спрашиваем PIN окном и повторяем. Замыкание —
    /// `Fn`: при повторе оно зовётся второй раз, поэтому не должно
    /// потреблять захваченное.
    fn card_9d_resilient<T>(
        &self,
        f: impl Fn(&mut dyn crate::device::Carrier) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        self.card_9d_resilient_why(t2("Операция с Vault: подтвердите PIN", "Vault operation: confirm PIN"), f)
    }

    /// То же, но окно PIN говорит, ЧТО именно подтверждают. Безымянное
    /// «Операция с Vault» под полным экспортом было находкой №4 ревью:
    /// человек подтверждал, не зная что.
    fn card_9d_resilient_why<T>(
        &self,
        why: &str,
        f: impl Fn(&mut dyn crate::device::Carrier) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        // У YubiKey слот 9D под PinPolicy::Always: попытка без свежего PIN
        // не проходит никогда и лишь стоит касания впустую. Сразу PIN —
        // потом одно касание. У Рутокена открытая сессия проходит молча.
        if crate::device::preferred() == crate::device::Kind::Yubi {
            return match prompt_secret(why, t2("Продолжить", "Continue")) {
                Ok(Some(pin)) => {
                    let _touch = Touching::begin();
                    crate::device::with_pin(&pin, &f)
                }
                Ok(None) => Err(anyhow::anyhow!(t2("отменено: нужен PIN", "cancelled: a PIN is required"))),
                Err(_) => {
                    let _touch = Touching::begin();
                    crate::device::with_verified(&f)
                }
            };
        }
        let first = {
            let _touch = Touching::begin();
            crate::device::with_verified(&f)
        };
        match first {
            Ok(v) => Ok(v),
            Err(e0) => match prompt_secret(why, t2("Продолжить", "Continue")) {
                Ok(Some(pin)) => {
                    let _touch = Touching::begin();
                    crate::device::with_pin(&pin, &f)
                }
                // Окна нет или отказ — исходная ошибка честнее второй.
                _ => Err(e0),
            },
        }
    }

    fn export_bundle(&self, path: &str) -> Value {
        if let Err(v) = owner_window_only() {
            return v;
        }
        if matches!(&*self.state.lock().unwrap(), State::Locked) {
            return locked();
        }
        let why = crate::f2!("Файл переноса рабочего места → {path}: подтвердите PIN",
                             "Workspace transfer file → {path}: confirm PIN");
        let res = self.card_9d_resilient_why(&why, |d| {
            let dek_n = d.dek(crate::wrap::Tier::Norm)?;
            let v = Vault::open(&dek_n, &d.blob()?)?;
            let b = crate::bundle::collect(v)?;
            let bytes = crate::bundle::encode(&b, &dek_n)?;
            use std::io::Write as _;
            use crate::plat::fs::OpenOptionsExt as _;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .with_context(|| format!("создание {path}"))?;
            f.write_all(&bytes)?;
            Ok((b.vault.records.len(), b.playbooks.len(), b.runs.len(),
                b.settings.is_some(), bytes.len()))
        });
        match res {
            Ok((records, playbooks, runs, settings, size)) => json!({"ok": true,
                "records": records, "playbooks": playbooks, "runs": runs,
                "settings": settings, "bytes": size}),
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    /// Применить файл переноса. Vault сливается по записям (те же правила,
    /// что у sync); на свежей машине с ключом-«только обёртка» локального
    /// Vault ещё нет — тогда Vault из переноса берётся целиком. Работает
    /// и на замке с PIN: это и есть первый запуск на новой машине.
    fn import_bundle(&self, req: &Value) -> Value {
        let Some(path) = req.get("path").and_then(Value::as_str) else {
            return json!({"ok": false, "error": "нужен path"});
        };
        let force_settings = req.get("settings").and_then(Value::as_bool).unwrap_or(false);
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => return json!({"ok": false, "error": format!("чтение {path}: {e}")}),
        };
        let pin = req.get("pin").and_then(Value::as_str);
        let unlocked = !matches!(&*self.state.lock().unwrap(), State::Locked);
        if !unlocked && pin.is_none() {
            return json!({"ok": false, "need": "pin",
                "error": "агент заблокирован — для импорта нужен PIN"});
        }

        let work = |d: &mut dyn crate::device::Carrier| {
            let dek_n = d.dek(crate::wrap::Tier::Norm)?;
            let b = crate::bundle::decode(&bytes, &dek_n)?;
            let mirror = d.mirror()?;
            let (merged, took, conflicts) = match d.blob() {
                Ok(blob) => {
                    let ours = Vault::open(&dek_n, &blob)?;
                    let m = Vault::merge(&ours, &b.vault);
                    let conflicts: Vec<_> =
                        m.conflicts.into_iter().map(|c| (c.name, c.theirs)).collect();
                    (m.vault, m.took_theirs, conflicts)
                }
                // Железка-«только обёртка» на новой машине: копии вне
                // неё ещё нет, весь Vault приезжает переносом.
                Err(_) if !mirror => {
                    let v = Vault { schema: b.vault.schema, records: b.vault.records.to_vec(),
                        graves: b.vault.graves.to_vec(),
                        presence_totp: b.vault.presence_totp.clone() };
                    let n = v.records.len();
                    (v, n, Vec::new())
                }
                Err(e) => return Err(e),
            };
            d.persist(&merged, &dek_n)?;
            Ok((b, merged, took, conflicts))
        };
        let res = match pin {
            Some(p) if !unlocked => crate::device::with_pin(p, work),
            _ => crate::device::with_verified(work),
        };
        let (b, merged, took, conflicts) = match res {
            Ok(x) => x,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        let records = merged.records.len();
        if let State::Unlocked { vault, .. } = &mut *self.state.lock().unwrap() {
            *vault = merged;
        }
        // Как и в git-синке: Vault переписан всегда, но отставшими резервы
        // делает только реальный прирост записей.
        if took > 0 {
            backups_stamp_vault();
        }
        let applied = match crate::bundle::apply(
            &b,
            // Перенос рабочего места: с --settings берём всё целиком,
            // иначе — только общее (и то лишь если местного файла нет).
            if force_settings { crate::bundle::Settings::Full } else { crate::bundle::Settings::Shared },
        ) {
            Ok(a) => a,
            Err(e) => return json!({"ok": false,
                "error": format!("Vault сведён, но остальное не применилось: {e}")}),
        };
        let names: Vec<String> = conflicts.iter().map(|(n, _)| n.clone()).collect();
        if !conflicts.is_empty() {
            let from = format!("file:{}", b.host);
            self.sync_conflicts.lock().unwrap()
                .extend(conflicts.into_iter().map(|(n, r)| (n, (r, from.clone()))));
        }
        json!({"ok": true, "records": records, "took_theirs": took,
            "conflicts": names, "from_host": b.host, "created": b.created,
            "playbooks_added": applied.playbooks_added,
            "playbooks_updated": applied.playbooks_updated,
            "runs_added": applied.runs_added,
            "settings_written": applied.settings_written})
    }

    fn update_check(&self) -> Value {
        let mut cfg = crate::update::load();
        if cfg.repo.is_empty() {
            return json!({"ok": false, "error": t2("адрес репозитория не задан", "the repository address is not set")});
        }
        let got = match self.updates_token(&cfg) {
            Ok(token) => crate::update::fetch(&cfg.repo, token.as_ref().map(|z| z.as_str()))
                .map_err(|e| format!("{e:#}")),
            Err(e) => Err(e.get("error").and_then(Value::as_str).unwrap_or("").to_string()),
        };
        match got {
            Ok(l) => {
                cfg.last = Some(l);
                cfg.error.clear();
                cfg.checked = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                if let Err(e) = crate::update::save(&cfg) {
                    return json!({"ok": false, "error": format!("{e:#}")});
                }
                json!({"ok": true, "update": update_json(&cfg)})
            }
            // Неудачу ЗАПОМИНАЕМ и пишем в журнал: готовность покажет
            // её вместо «ещё не проверяли». Пишем только смену текста —
            // фоновая проверка повторяется каждые десять минут.
            Err(e) => {
                if cfg.error != e {
                    eprintln!("проверка обновлений не удалась: {e}");
                    cfg.error = e.clone();
                    let _ = crate::update::save(&cfg);
                }
                json!({"ok": false, "error": e})
            }
        }
    }

    /// Токен для похода к серверу релизов.
    ///
    /// Два источника, и порядок между ними не случаен. ЛИЧНАЯ запись
    /// Vault сильнее: её завёл человек, и права у неё могут быть шире
    /// общего токена. ОБЩИЙ токен из пакета — для машин, где такой
    /// записи нет и не будет: канал обновлений один на всех, а волты у
    /// людей разные, со своими ключами и своим содержимым.
    ///
    /// Общий заодно чинит то, чего запись не может: он читается и на
    /// ЗАПЕРТОМ волте. Иначе запертая машина про обновления не узнаёт
    /// вовсе — а запертой она бывает большую часть времени.
    fn updates_token(&self, cfg: &crate::update::Config)
        -> std::result::Result<Option<Zeroizing<String>>, Value>
    {
        // Открытые релизы GitHub — без токена, и на замке тоже.
        if crate::update::public_repo(&cfg.repo) {
            return Ok(None);
        }
        let mut trouble = None;
        if !cfg.token_record.is_empty() {
            match &*self.state.lock().unwrap() {
                State::Unlocked { vault, .. } => {
                    match vault.records.iter().find(|r| r.name == cfg.token_record) {
                        Some(r) if r.tier != "crit" && !r.secret.is_empty() => {
                            return Ok(Some(Zeroizing::new(r.secret.clone())));
                        }
                        // Запись есть, но негодная: крит потребовал бы
                        // касания посреди фоновой проверки, пустая не
                        // годится вовсе. Про это надо сказать вслух, а
                        // не молча уйти на общий токен — её заводили
                        // руками и ждут, что она работает.
                        Some(_) => return Err(json!({"ok": false,
                            "error": t2("токен обновлений должен быть ОБЫЧНОЙ записью с секретом", "the updates token must be an ORDINARY record with a secret")})),
                        None => trouble = Some(json!({"ok": false,
                            "error": crate::f2!("записи «{}» нет в Vault",
                                "there is no record «{}» in the Vault", cfg.token_record)})),
                    }
                }
                // На замке за записью не лезем, но и не сдаёмся: ниже
                // может найтись общий токен — тогда проверка пройдёт.
                State::Locked => trouble = Some(locked()),
            }
        }
        if let Some(t) = crate::update::fallback_token() {
            return Ok(Some(t));
        }
        match trouble {
            Some(e) => Err(e),
            // Ни записи не задано, ни общего токена — значит
            // репозиторий считаем открытым и идём без токена.
            None => Ok(None),
        }
    }

    /// Скачать пакет новой версии и отдать окну путь.
    ///
    /// Ставит ОКНО, а не мы: установка требует root, и просить его
    /// должен тот, кто на виду у человека. У службы для этого нет ни
    /// прав, ни права их добывать. Наше дело — токен, которого у окна
    /// нет, и проверка, что скачался настоящий пакет.
    fn update_download(&self) -> Value {
        let cfg = crate::update::load();
        let Some(l) = crate::update::pending(&cfg) else {
            return json!({"ok": false,
                "error": t2("новой версии нет — сначала проверьте", "there is no new version — check first")});
        };
        let Some(inst) = crate::update::installed() else {
            return json!({"ok": false,
                "error": t2("программа поставлена не из пакета — ставить нечем", "the program was not installed from a package — there is nothing to install with")});
        };
        let Some(a) = crate::update::pick(&l.assets, &inst) else {
            return json!({"ok": false, "error": crate::f2!(
                "в релизе {} нет файла для «{}» ({})",
                "release {} has no file for «{}» ({})", l.tag, inst.pkg, inst.fmt)});
        };
        let token = match self.updates_token(&cfg) {
            Ok(t) => t,
            Err(e) => return e,
        };
        let tok = token.as_ref().map(|z| z.as_str());
        let (man, body, sig) = match crate::update::signed_manifest(l, tok) {
            Ok(x) => x,
            Err(e) => return json!({"ok": false, "unsigned": true, "url": l.url,
                                    "error": format!("{e:#}")}),
        };
        let p = match crate::update::download(a, tok) {
            Ok(p) => p,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        let sum = match crate::release_sig::check_file(&man, &a.name, &p) {
            Ok(s) => s,
            Err(e) => {
                let _ = std::fs::remove_file(&p);
                return json!({"ok": false, "error": format!("{e:#}")});
            }
        };
        if let Err(e) = crate::update::keep_proof(&p, &body, &sig) {
            return json!({"ok": false, "error": format!("{e:#}")});
        }
        json!({"ok": true, "path": p.to_string_lossy(), "sha256": sum,
            "name": a.name, "fmt": inst.fmt, "pkg": inst.pkg, "tag": l.tag})
    }

    /// Windows: поставить обновление самим, без кнопки.
    ///
    /// Только когда Vault заперт — перезапуск службы тогда ничего не
    /// отнимает. Установщик пользовательский (без прав администратора),
    /// сам закрывает окно и службу и поднимает их заново.
    #[cfg(windows)]
    fn update_auto_install(&self) {
        if !crate::update::load().auto_install
            || matches!(&*self.state.lock().unwrap(), State::Unlocked { .. })
        {
            return;
        }
        // Не чаще раза в шесть часов: неудача (нет сети, релиз без
        // подписи) не должна превращаться в загрузку каждые десять минут.
        static LAST: Mutex<Option<std::time::Instant>> = Mutex::new(None);
        {
            let mut g = LAST.lock().unwrap_or_else(|e| e.into_inner());
            if g.is_some_and(|t| t.elapsed() < Duration::from_secs(6 * 3600)) {
                return;
            }
            *g = Some(std::time::Instant::now());
        }
        let r = self.update_download();
        let Some(path) = r.get("path").and_then(Value::as_str) else {
            if let Some(e) = r.get("error").and_then(Value::as_str) {
                eprintln!("обновление не поставлено: {e}");
            }
            return;
        };
        use std::os::windows::process::CommandExt as _;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        match std::process::Command::new(path)
            .args(["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/AUTOUPDATE=1"])
            .creation_flags(DETACHED_PROCESS)
            .spawn()
        {
            Ok(_) => println!("обновление: запущен установщик {path}"),
            Err(e) => eprintln!("обновление: установщик не запустился: {e}"),
        }
    }

    fn git_sync(&self, reset: bool, by_hand: bool) -> Value {
        let _one = self.git_gate.lock().unwrap_or_else(|e| e.into_inner());
        self.git_sync_locked(reset, by_hand)
    }

    fn git_sync_locked(&self, reset: bool, by_hand: bool) -> Value {
        let Some(cfg) = crate::gitsync::load() else {
            return json!({"ok": false, "need": "config",
                "error": "синхронизация не настроена — задайте адрес репозитория"});
        };
        let token: Option<Zeroizing<String>> = if cfg.token_record.is_empty() {
            None
        } else {
            let st = self.state.lock().unwrap();
            let State::Unlocked { vault, .. } = &*st else { return locked() };
            let Some(r) = vault.records.iter().find(|r| r.name == cfg.token_record) else {
                return json!({"ok": false,
                    "error": format!("записи «{}» нет в Vault", cfg.token_record)});
            };
            if r.tier == "crit" || r.secret.is_empty() {
                return json!({"ok": false,
                    "error": "токен синхронизации должен быть ОБЫЧНОЙ записью с секретом"});
            }
            Some(Zeroizing::new(r.secret.clone()))
        };
        if matches!(&*self.state.lock().unwrap(), State::Locked) {
            return locked();
        }
        let tok = token.as_ref().map(|z| z.as_str());
        let remote = match crate::gitsync::fetch(&cfg, tok) {
            Ok(r) => r,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };

        let dek_session = match &*self.state.lock().unwrap() {
            State::Unlocked { dek_n, .. } => dek_n.clone(),
            State::Locked => return locked(),
        };
        // Всё, что после слияния: плейбуки, журнал, настройки и решение,
        // отправлять ли. К ключу не ходит.
        type Took = (Option<Vec<u8>>, Vault, usize, Vec<(String, crate::vault::Record)>,
            crate::bundle::Applied, String);
        let rest = |rb: Option<crate::bundle::Bundle>, merged: Vault, took: usize,
                    conflicts: Vec<(String, crate::vault::Record)>| -> anyhow::Result<Took> {
            let applied = match &rb {
                Some(b) => crate::bundle::apply(
                    b,
                    if cfg.settings {
                        crate::bundle::Settings::Shared
                    } else {
                        crate::bundle::Settings::No
                    },
                )?,
                None => crate::bundle::Applied::default(),
            };
            let fresh = crate::bundle::collect(merged.copy())?;
            let need_push = match &rb {
                Some(b) => !crate::gitsync::same_content(b, &fresh),
                None => true,
            };
            let out = if need_push {
                Some(crate::bundle::encode(&fresh, &dek_session)?)
            } else {
                None
            };
            let host = rb.as_ref().map(|b| b.host.clone()).unwrap_or_default();
            Ok((out, merged, took, conflicts, applied, host))
        };
        // Тихий путь: менять на ключе нечего — к ключу не идём вовсе.
        //
        // Раньше каждая сверка читала хранилище с ключа и тут же писала его
        // обратно, даже когда не изменилось ничего: 200–300 полных записей в
        // сутки, ключ мигал каждые пять минут, а его память изнашивается
        // именно записью. Содержимое хранилища и так лежит в памяти открытой
        // сессии — со своей правкой вместе.
        let quiet = if reset || by_hand || sync_full_due(Self::now_secs()) {
            None
        } else {
            let ours = match &*self.state.lock().unwrap() {
                State::Unlocked { vault, .. } => vault.copy(),
                State::Locked => return locked(),
            };
            sync_quiet(ours, remote.as_deref(), &dek_session)
        };
        let was_quiet = quiet.is_some();
        let work = |d: &mut dyn crate::device::Carrier| {
            let dek_n = dek_session.clone();
            // `reset` — осознанная перезапись репозитория нашим состоянием.
            // Нужна после перевыпуска ключей: в репозитории лежит файл под
            // ПРЕЖНИМ DEK, расшифровать его нечем, и без этого флага синк
            // заклинивал навсегда — чужой файл не читался, а свой не
            // выкладывался, потому что работа обрывалась до выкладки.
            // Молча перезаписывать чужое нельзя: там может быть состояние
            // другой машины, которое ещё никто сюда не привозил.
            let (rb, merged, took, conflicts) = match &remote {
                Some(_) if reset => {
                    let v = Vault::open(&dek_n, &d.blob()?)?;
                    (None, v, 0, Vec::new())
                }
                Some(bytes) => {
                    let b = crate::bundle::decode(bytes, &dek_n).context(
                        // Признак NEED_RESET приложение ловит и показывает
                        // кнопку. Раньше здесь стояла команда терминала —
                        // и это был тупик: состояние создаёт мастер потери
                        // ключа, который живёт В ПРИЛОЖЕНИИ, а чинилось оно
                        // только в терминале.
                        "NEED_RESET: в репозитории лежит файл под прежними ключами — \
                         расшифровать его нечем. Так бывает после перевыпуска при \
                         потере ключа. Нужно перезаписать репозиторий состоянием \
                         этой машины.",
                    )?;
                    let ours = Vault::open(&dek_n, &d.blob()?)?;
                    let m = Vault::merge(&ours, &b.vault);
                    let conflicts: Vec<_> =
                        m.conflicts.into_iter().map(|c| (c.name, c.theirs)).collect();
                    if !m.vault.same(&ours) {
                        d.persist(&m.vault, &dek_n)?;
                    }
                    // Отметку «Vault изменился» ставим только при реальном
                    // приросте, иначе синк объявлял бы резервы отставшими
                    // на пустом месте.
                    if m.took_theirs > 0 {
                        backups_stamp_vault();
                    }
                    (Some(b), m.vault, m.took_theirs, conflicts)
                }
                None => {
                    let v = Vault::open(&dek_n, &d.blob()?)?;
                    (None, v, 0, Vec::new())
                }
            };
            rest(rb, merged, took, conflicts)
        };
        let first = match match quiet {
            Some((rb, merged, conflicts)) => rest(rb, merged, 0, conflicts),
            None => crate::device::with_verified(work),
        } {
            Ok(x) => Ok(x),
            Err(e0) if by_hand => match prompt_secret(
                t2("Связь с ключом прервалась: подтвердите PIN",
                   "The link to the key was interrupted: confirm the PIN"),
                t2("Продолжить", "Continue"),
            ) {
                Ok(Some(pin)) => crate::device::with_pin(&pin, work),
                _ => Err(e0),
            },
            Err(e0) => Err(e0),
        };
        let (out, merged, took, conflicts, applied, from_host) = match first {
            Ok(x) => x,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        // В память сессии — сразу и СЛИЯНИЕМ, а не заменой. Отправка ниже
        // идёт секунды, и правка, сделанная за это время, раньше исчезала из
        // памяти (на ключе оставалась) и ждала следующей сверки с ключом.
        if !was_quiet {
            SYNC_FULL_AT.store(Self::now_secs(), std::sync::atomic::Ordering::Relaxed);
            if let State::Unlocked { vault, .. } = &mut *self.state.lock().unwrap() {
                let now = Vault::merge(vault, &merged).vault;
                *vault = now;
            }
        }
        let pushed = out.is_some();
        if let Some(bytes) = out {
            if let Err(e) = crate::gitsync::publish(&bytes, tok) {
                return json!({"ok": false,
                    "error": format!("слияние прошло, но пуш не удался: {e}")});
            }
            // Что отправили — на том и сошлись. База нужна СЛЕДУЮЩЕМУ
            // сведению, чтобы отличить «он правил этот ключ» от «он его
            // не трогал»: без неё правка по другому ключу пропадала.
            crate::bundle::remember_settings_base();
        }
        let records = merged.records.len();
        let names: Vec<String> = conflicts.iter().map(|(n, _)| n.clone()).collect();
        if !conflicts.is_empty() {
            let from = format!("git:{from_host}");
            self.sync_conflicts.lock().unwrap()
                .extend(conflicts.into_iter().map(|(n, r)| (n, (r, from.clone()))));
        }
        // Синк вошёл — прежняя ошибка и отступ автосинка больше не в силе.
        *self.sync_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.sync_fails.store(0, std::sync::atomic::Ordering::Relaxed);
        json!({"ok": true, "records": records, "took_theirs": took,
            "conflicts": names, "pushed": pushed,
            "playbooks_added": applied.playbooks_added,
            "playbooks_updated": applied.playbooks_updated,
            "runs_added": applied.runs_added,
            // Приехали ли общие настройки: приложение обязано перечитать
            // файл, иначе покажет старое и затрёт новое сохранением.
            "settings_written": applied.settings_written})
    }

    /// Запечатать секрет по уровню записи: критичный — вторым слоем под
    /// некэшируемым ключом, обычный — открыто внутри общего шифротекста.
    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn seal_secret(
        r: &mut crate::vault::Record,
        secret: &str,
        crit: &mut CritSlot,
    ) -> Result<(), String> {
        r.changed = Self::now_secs();
        if r.tier == "crit" {
            // Только здесь, в крит-ветке, будим 9D за критичным ключом.
            r.sealed = Some(
                crate::vault::Sealed::seal(crit.dek()?, secret, &r.name)
                    .map_err(|e| e.to_string())?,
            );
            r.secret.clear();
        } else {
            r.secret = secret.to_string();
            r.sealed = None;
        }
        Ok(())
    }

    /// Запечатать секреты доступов (v2). Каждому доступу — id (если пуст),
    /// затем секрет по индексу из `cred_secrets`: критичный вторым слоем
    /// под AAD = id доступа, обычный — в поле. Секрета в позиции нет —
    /// переносим значение со СТАРОГО доступа с тем же id (Edit); при Add
    /// `old_creds` пуст, и доступ остаётся без значения. `primary` — если
    /// не задан, первый доступ.
    ///
    /// AAD критичного слоя = id доступа (стабильный), поэтому перенос
    /// старого `sealed` при том же id корректен даже при переименовании
    /// КАРТОЧКИ. Смена УРОВНЯ доступа без нового пароля отвергается: молча
    /// перенести crit-значение в norm-поле (или наоборот) значило бы либо
    /// раскрыть секрет, либо оставить его нечитаемым.
    fn seal_creds(
        rec: &mut crate::vault::Record,
        cred_secrets: &[Option<Zeroizing<String>>],
        old_creds: &[crate::vault::Access],
        crit: &mut CritSlot,
    ) -> Result<(), String> {
        let now = Self::now_secs();
        let mut taken: Vec<String> = rec.creds.iter().filter(|a| !a.id.is_empty()).map(|a| a.id.clone()).collect();
        for (i, a) in rec.creds.iter_mut().enumerate() {
            if a.id.is_empty() {
                let cands: Vec<&crate::vault::Access> = old_creds.iter().filter(|o| {
                    !taken.contains(&o.id) && o.kind == a.kind && o.username == a.username && o.addr == a.addr
                }).collect();
                if cands.len() == 1 {
                    a.id = cands[0].id.clone();
                    taken.push(cands[0].id.clone());
                }
            }
            if a.id.is_empty() {
                a.id = crate::vault::Access::fresh_id();
            }
            // Пасскей и файл-секрет доступа форма не редактирует ВООБЩЕ —
            // как и у записи (`r.passkey = old.passkey` в apply_op). Разбор
            // из JSON их обнуляет, поэтому переносим со старого доступа по
            // id, иначе правка карточки молча уносила бы пасскей доступа.
            // AAD у обоих — `id`, он при правке не меняется, пересеал не
            // нужен.
            if let Some(old) = old_creds.iter().find(|o| o.id == a.id) {
                if a.passkey.is_empty() {
                    a.passkey = old.passkey.clone();
                }
                if a.blob.is_none() {
                    a.blob = old.blob.clone();
                }
                // Адрес доступа — по тому же правилу «пусто значит не
                // трогать». Иначе клиент, который про это поле ещё не
                // знает (вторая машина на прежней версии), стирал бы
                // адреса всей карточки одной правкой имени. Убрать адрес
                // совсем — задача отдельной правки, не побочный эффект.
                if a.addr.is_empty() {
                    a.addr = old.addr.clone();
                }
                if a.jump == JUMP_KEEP {
                    a.jump = old.jump.clone();
                }
                if a.pw_backend.is_empty() {
                    a.pw_backend = old.pw_backend.clone();
                }
            }
            // Нового доступа метка «не трогать» не касается: прежнего нет.
            if a.jump == JUMP_KEEP {
                a.jump.clear();
            }
            let old_by = old_creds.iter().find(|o| o.id == a.id).map(|o| o.change_by);
            crate::pwlife::carry(a, old_creds.iter().find(|o| o.id == a.id));
            // Закрытый ключ входа: новый, «убрать» или перенос прежнего.
            Self::sshkey_carry(a, old_creds.iter().find(|o| o.id == a.id), crit)?;
            match cred_secrets.get(i).and_then(|x| x.as_ref()) {
                Some(val) => {
                    if a.tier == "crit" {
                        // Крит-доступ — под критичным ключом (AAD = id);
                        // 9D будим только тут.
                        a.sealed = Some(
                            crate::vault::Sealed::seal(crit.dek()?, val.as_str(), &a.id)
                                .map_err(|e| e.to_string())?,
                        );
                        a.secret.clear();
                    } else {
                        a.secret = val.to_string();
                        a.sealed = None;
                    }
                    // Новый пароль закрывает разовый срок — но не тот, что
                    // поставили этой же правкой вместе с паролем.
                    let by = a.change_by;
                    a.secret_written(now);
                    if old_by.is_some_and(|o| o != by) || (old_by.is_none() && by != 0) {
                        a.change_by = by;
                    }
                }
                None => {
                    if let Some(old) = old_creds.iter().find(|o| o.id == a.id) {
                        if old.tier != a.tier {
                            let dek = crit.dek()?;
                            let plain: Zeroizing<String> = match &old.sealed {
                                Some(sl) => sl.open(dek, &old.id).map_err(|e| e.to_string())?,
                                None => Zeroizing::new(old.secret.clone()),
                            };
                            if a.tier == "crit" {
                                a.sealed = if plain.is_empty() { None } else {
                                    Some(crate::vault::Sealed::seal(dek, plain.as_str(), &a.id)
                                        .map_err(|e| e.to_string())?)
                                };
                                a.secret.clear();
                            } else {
                                a.secret = plain.to_string();
                                a.sealed = None;
                            }
                            if a.changed == 0 {
                                a.changed = old.changed;
                            }
                            continue;
                        }
                        a.secret = old.secret.clone();
                        a.sealed = old.sealed.clone();
                        if a.changed == 0 {
                            a.changed = old.changed;
                        }
                    }
                }
            }
        }
        if rec.primary.is_empty() {
            if let Some(first) = rec.creds.first() {
                rec.primary = first.id.clone();
            }
        }
        Ok(())
    }

    fn strong_password(len: usize) -> Zeroizing<String> {
        Self::gen_password(len, "full").unwrap_or_else(|_| Zeroizing::new(String::new()))
    }

    fn gen_password(len: usize, charset: &str) -> Result<Zeroizing<String>, String> {
        use rand::Rng;
        const LOWER: &[u8] = b"abcdefghijkmnpqrstuvwxyz";
        const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
        const DIGIT: &[u8] = b"23456789";
        const SYM: &[u8] = b"!#$%*+-=?@";
        let min = if charset == "digits" { 4 } else { 8 };
        if !(min..=128).contains(&len) {
            return Err(crate::f2!("длина пароля — от {} до 128, а не {}",
                                  "the password length must be {}..128, not {}", min, len));
        }
        let mut r = rand::thread_rng();
        let classes: Vec<&[u8]> = match charset {
            "" | "full" => vec![LOWER, UPPER, DIGIT, SYM],
            "alnum" => vec![LOWER, UPPER, DIGIT],
            "digits" => vec![b"0123456789"],
            "words" => {
                let mut parts: Vec<&str> = Vec::new();
                let mut total = 0usize;
                while parts.len() < 5 || total < len {
                    let w = WORDS[r.gen_range(0..WORDS.len())];
                    total += w.len() + 1;
                    parts.push(w);
                    if parts.len() >= 40 {
                        break;
                    }
                }
                let num = format!("{:02}", r.gen_range(0..100u32));
                return Ok(Zeroizing::new(format!("{}-{num}", parts.join("-"))));
            }
            x => return Err(crate::f2!("вид пароля — full | alnum | digits | words, а не «{}»",
                                       "the password kind must be full | alnum | digits | words, not \"{}\"", x)),
        };
        let all: Vec<u8> = classes.concat();
        // Перебор до пароля, где есть каждый класс: форма сервиса часто
        // требует «хотя бы одну цифру и один символ». На длине от 8 нужный
        // пароль выпадает за пару попыток.
        loop {
            let p: Vec<u8> = (0..len).map(|_| all[r.gen_range(0..all.len())]).collect();
            if classes.iter().all(|c| p.iter().any(|b| c.contains(b))) {
                return Ok(Zeroizing::new(p.into_iter().map(char::from).collect()));
            }
        }
    }

    /// Куда положить придуманный пароль новой записи. У карточки со
    /// входами (v2) — в первый вход, если ему не прислали свой: иначе
    /// «Придумать» у новой SSH-карточки молча давало вход без пароля, а
    /// значение оседало на уровне записи, которым карточка не пользуется.
    fn place_generated(has_creds: bool, pw: Zeroizing<String>,
                       mut creds: Vec<Option<Zeroizing<String>>>)
                       -> (Zeroizing<String>, Vec<Option<Zeroizing<String>>>) {
        if !has_creds {
            return (pw, creds);
        }
        if creds.is_empty() {
            creds.push(None);
        }
        if creds[0].is_none() {
            creds[0] = Some(pw);
        }
        (Zeroizing::new(String::new()), creds)
    }

    /// Параметры генератора из запроса: `length` (по умолчанию 20) и
    /// `charset` (по умолчанию full). Проверка — там же, где генерация.
    fn gen_from(v: &Value) -> Result<Zeroizing<String>, String> {
        let len = v.get("length").and_then(Value::as_u64).unwrap_or(20) as usize;
        let cs = v.get("charset").and_then(Value::as_str).unwrap_or("full");
        Self::gen_password(len, cs)
    }

    fn rotate_password(&self, name: &str, pin: Option<&str>, prompt: bool) -> Value {
        let (tier, exists) = match &*self.state.lock().unwrap() {
            State::Locked => return locked(),
            State::Unlocked { vault, .. } => match vault.records.iter().find(|r| r.name == name) {
                Some(r) => (r.tier.clone(), true),
                None => (String::new(), false),
            },
        };
        if !exists {
            return json!({"ok": false, "error": "запись не найдена"});
        }
        let _ = (tier, pin, prompt); // касание критичной сработает при ECDH записи
        let fresh = Self::strong_password(20);

        // Записать новое значение той же записи (имя не меняем).
        let name_owned = name.to_string();
        let fresh_for_write = fresh.clone();
        let res = self.vault_mutate(move |v, crit| {
            let idx = v
                .records
                .iter()
                .position(|x| x.name == name_owned)
                .ok_or_else(|| "запись исчезла".to_string())?;
            let mut r = v.records[idx].clone();
            Self::seal_secret(&mut r, &fresh_for_write, crit)?;
            v.records[idx] = r;
            Ok(())
        });
        if res.get("ok") != Some(&Value::Bool(true)) {
            return res;
        }

        // Новый пароль — в буфер, как в copy: сам сотрётся через 25 с.
        if crate::clip::copy(&fresh).is_ok() {
            use sha2::{Digest, Sha256};
            let fp: [u8; 32] = Sha256::digest(fresh.as_bytes()).into();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(25));
                if let Some(out) = crate::clip::paste() {
                    let same: [u8; 32] = Sha256::digest(&out).into();
                    if same == fp {
                        let _ = crate::clip::copy("");
                    }
                }
            });
        }
        json!({"ok": true, "rotated": true, "copied": true, "clears_in": 25})
    }

    /// `generate` — секрет придумывает ДЕМОН (стойкий, 20 знаков) и в
    /// ответ не отдаёт: клиенту достаточно имени записи. Так секрет
    /// не заходит в Dart вовсе — мастеру прогона плейбука нужен только
    /// факт «запись есть», значение возьмётся из Vault при прогоне.
    /// Код TOTP по записи: секрет достаётся как в get (критичный —
    /// PIN+касание), код кладётся демоном в буфер и возвращается —
    /// он одноразовый и живёт меньше минуты, показать его честно.
    fn totp_code(&self, name: &str, pin: Option<&str>, prompt: bool, access: Option<&str>) -> Value {
        // Семя своим полем — тогда код считаем из него, а секрет записи
        // остаётся паролем. Пустое поле — старый порядок: семенем служит
        // сам секрет (так заведены записи, созданные до этого поля).
        // По доступу (v2) — семя берём у доступа, иначе плоское.
        let seed = match &*self.state.lock().unwrap() {
            State::Locked => return locked(),
            State::Unlocked { vault, .. } => match vault.records.iter().find(|r| r.name == name) {
                None => return json!({"ok": false, "error": "запись не найдена"}),
                Some(r) => match access {
                    Some(id) => match r.creds.iter().find(|a| a.id == id) {
                        Some(a) => a.totp.clone(),
                        None => return json!({"ok": false,
                            "error": t2("доступ не найден", "the access was not found")}),
                    },
                    None => r.totp.clone(),
                },
            },
        };
        // Выдача идёт ЧЕРЕЗ get даже когда семя своё: код 2FA снимает с
        // записи ровно ту же защиту, что показ пароля, и стоить обязан
        // столько же — PIN и присутствие у критичной. Дешёвый путь в
        // обход уровня записи был бы дырой ровно там, где её не ждут.
        let got = self.get(name, pin, prompt, access);
        if got.get("ok") != Some(&Value::Bool(true)) {
            return got;
        }
        let secret = Zeroizing::new(if seed.is_empty() {
            got["value"].as_str().unwrap_or_default().to_string()
        } else {
            seed
        });
        let unix = Self::now_secs();
        match crate::totp::code(&secret, unix) {
            Ok((code, left)) => {
                // В буфер — тем же путём, что copy; короткоживущий код
                // не чистим по таймеру: через минуту он мусор сам по себе.
                let _ = crate::clip::copy(&code);
                json!({"ok": true, "code": code, "left": left})
            }
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    /// Синхронизация с другим ключом: место встречи — оба воткнуты.
    /// Слияние по записям (старшая ревизия побеждает), результат пишется
    /// на ОБА ключа; настоящие конфликты — человеку (sync_resolve).
    fn sync_key(&self, req: &Value) -> Value {
        let kind = req
            .get("device")
            .and_then(Value::as_str)
            .and_then(crate::device::Kind::parse)
            .unwrap_or(crate::device::Kind::Yubi);
        let serial = req.get("serial")
            .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string())));
        let (Some(serial), Some(pin_t)) =
            (serial, req.get("pin_target").and_then(Value::as_str))
        else {
            return json!({"ok": false, "error": "нужны serial и pin_target"});
        };
        let (main_serial, main_kind) = match &*self.state.lock().unwrap() {
            State::Unlocked { serial, device, .. } => (serial.clone(), *device),
            State::Locked => return locked(),
        };
        if serial == main_serial && kind == main_kind {
            return json!({"ok": false, "error": t2("это тот же ключ — синхронизировать не с чем", "this is the same device — there is nothing to sync with")});
        }
        let target_u32 = serial.parse::<u32>().ok();
        if kind == crate::device::Kind::Yubi && target_u32.is_none() {
            return json!({"ok": false, "error": t2("серийник ключа — число", "the key serial is a number")});
        }

        // Чужой Vault — его собственным путём. Вместе с ним берём его
        // критичный DEK: без сверки семьи слияние молча портит данные.
        let read = match kind {
            crate::device::Kind::Yubi => {
                crate::backup::read_target_vault(target_u32.unwrap_or(0), pin_t)
            }
            crate::device::Kind::Rt => crate::backup::read_rt_target_vault(&serial, pin_t),
        };
        let (theirs, their_dek_c) = match read {
            Ok(v) => v,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };

        // Слить и записать на наш ключ одной транзакцией.
        type MergeOut = (usize, usize, Vec<(String, crate::vault::Record)>);
        let mut merged_out: Option<MergeOut> = None;
        let res = self.vault_mutate_opt(false, |v, crit| {
            // Второй слой критичных записей (sealed / prev_sealed / blob)
            // ездит между ключами байт в байт и открывается критичным DEK.
            // Пока ключи одной семьи, DEK у них общий. После перевыпуска
            // (`rekey`) семьи расходятся, и слияние вписало бы записи,
            // которые не откроются НИКОГДА — ни у нас, ни на резерве.
            // Проверка до единой записи: vault_mutate на ошибке не пишет.
            // Сверка семьи — по критичному ключу, за ним идём к 9D (одно
            // касание): слияние без неё молча портит крит-слой.
            if crit.dek()?.as_slice() != their_dek_c.as_ref() {
                let noun = kind.noun();
                return Err(format!(
                    "На {noun}е {serial} ДРУГОЕ Vault — не копия этого, а \
                     самостоятельное, со своими ключами шифрования. Сличать \
                     можно только копии одного Vault: рабочий ключ и его \
                     резерв.\n\n\
                     Сложить их нельзя: критичные записи зашифрованы по-разному, \
                     и после слияния они не открылись бы уже НИГДЕ — ни здесь, \
                     ни там.\n\n\
                     Если {serial} должен стать резервом: Ключи → «Завести \
                     резервный ключ». Его нынешнее содержимое при этом будет \
                     заменено копией отсюда."
                ));
            }
            let m = Vault::merge(v, &theirs);
            let conflicts: Vec<_> =
                m.conflicts.into_iter().map(|c| (c.name, c.theirs)).collect();
            merged_out = Some((m.vault.records.len(), m.took_theirs, conflicts));
            *v = m.vault;
            Ok(())
        });
        if res.get("ok") != Some(&Value::Bool(true)) {
            return res;
        }
        let (total, took, conflicts) = merged_out.expect("слияние прошло");

        // Тот же сведённый Vault — на второй ключ (его DEK, его заголовок).
        let ours_now = match &*self.state.lock().unwrap() {
            State::Unlocked { vault, .. } => Vault {
                schema: vault.schema,
                records: vault.records.to_vec(),
                graves: vault.graves.to_vec(),
                presence_totp: vault.presence_totp.clone(),
            },
            State::Locked => return locked(),
        };
        let wrote = match kind {
            crate::device::Kind::Yubi => {
                crate::backup::write_target_vault(target_u32.unwrap_or(0), pin_t, &ours_now)
            }
            crate::device::Kind::Rt => {
                crate::backup::write_rt_target_vault(&serial, pin_t, &ours_now)
            }
        };
        if let Err(e) = wrote {
            return json!({"ok": false,
                "error": format!("наш ключ сведён, но запись на {serial} не прошла: {e}")});
        }

        // Оба ключа несут один и тот же Vault — резерв свеж. Отметка
        // ставится ПОСЛЕ записи на цель, поэтому она не может оказаться
        // старше отметки Vault, которую только что двинул vault_mutate.
        backups_stamp_key_str(&serial);

        let names: Vec<String> = conflicts.iter().map(|(n, _)| n.clone()).collect();
        // Дополняем, а не заменяем: нерешённые конфликты прошлых синков
        // (в т.ч. import_bundle/git_sync) не должны молча пропасть.
        let from = match kind {
            crate::device::Kind::Yubi => format!("key:{serial}"),
            crate::device::Kind::Rt => format!("rt:{serial}"),
        };
        self.sync_conflicts.lock().unwrap()
            .extend(conflicts.into_iter().map(|(n, r)| (n, (r, from.clone()))));
        json!({"ok": true, "records": total, "took_theirs": took, "conflicts": names})
    }

    /// Решение конфликта: выбранный вариант остаётся в Vault и получает
    /// СВЕЖЕЕ время правки. Конфликт — это две версии с одинаковым временем;
    /// без новой отметки «оставить своё» только забывало его, и ближайший
    /// синк находил тот же конфликт снова (а другая машина — зеркальный).
    /// Со свежим временем решение побеждает при слиянии везде и уезжает
    /// с ближайшим синком (правка будит его через пару секунд).
    fn sync_resolve(&self, name: &str, take: &str) -> Value {
        if take != "ours" && take != "theirs" {
            return json!({"ok": false, "error": "take — ours или theirs"});
        }
        let Some((theirs, _from)) = self.sync_conflicts.lock().unwrap().remove(name) else {
            return json!({"ok": false, "error": t2("такого конфликта нет", "there is no such conflict")});
        };
        let stale = match &*self.state.lock().unwrap() {
            State::Unlocked { vault, .. } => vault.records.iter()
                .find(|r| r.name == name)
                .is_some_and(|r| r.rev() > theirs.rev()),
            State::Locked => return locked(),
        };
        if stale {
            return json!({"ok": true, "stale": true});
        }
        let name = name.to_string();
        let take_theirs = take == "theirs";
        let now = Self::now_secs();
        // Решение получает свежую ревизию (`mtime`): побеждает при слиянии
        // везде и уезжает ближайшим синком. Дату смены пароля не трогаем.
        self.vault_mutate(move |v, _crit| {
            match v.records.iter_mut().find(|r| r.name == name) {
                Some(r) => {
                    if take_theirs {
                        *r = theirs.clone();
                    }
                    r.mtime = r.mtime.max(now);
                }
                None if take_theirs => {
                    let mut t = theirs.clone();
                    t.mtime = t.mtime.max(now);
                    v.records.push(t);
                }
                None => {}
            }
            Ok(())
        })
    }


    /// Файлы-секреты (.p12 ЭЦП): импорт в Vault, выдача на диск по PIN
    /// и касанию, отзыв. Материализованный файл живёт в каталоге issued
    /// (0700/0600) до TTL, отзыва, замка или извлечения ключа.
    /// Открывается ли контейнер этим паролем.
    ///
    /// `Some(false)` — пароль ТОЧНО неверен (MAC не сошёлся). `Some(true)` —
    /// открылся. `None` — проверить не удалось, и это НЕ повод отказывать:
    /// наши контейнеры ГОСТ-2015, а штатный OpenSSL их алгоритмов не знает
    /// (читает только Kalkan). Отвергать по такой ошибке значило бы
    /// сломать главный сценарий ради проверки.
    ///
    /// Пароль идёт в stdin, а не аргументом: аргументы видны всей системе
    /// в `ps` — тот же запрет, что для PIN и sshpass.
    fn p12_password_ok(path: &str, password: &str) -> Option<bool> {
        use std::io::Write as _;
        let mut ch = std::process::Command::new("openssl")
            .args(["pkcs12", "-in", path, "-passin", "stdin", "-noout"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .ok()?;
        ch.stdin.as_mut()?.write_all(format!("{password}\n").as_bytes()).ok()?;
        let out = ch.wait_with_output().ok()?;
        if out.status.success() {
            return Some(true);
        }
        let err = String::from_utf8_lossy(&out.stderr).to_lowercase();
        // Формулировка на неверном пароле: OpenSSL — «mac verify error»;
        // LibreSSL (macOS, /usr/bin/openssl) — «Mac verify error: invalid
        // password?» (проверено запуском на LibreSSL 3.3.6, есть оба маркера).
        if err.contains("mac verify") || err.contains("invalid password") {
            Some(false)
        } else {
            None
        }
    }

    fn p12_import(&self, name: &str, path: &str, password: &str) -> Value {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => return json!({"ok": false, "error": format!("чтение {path}: {e}")}),
        };
        if bytes.is_empty() || bytes[0] != 0x30 {
            // PKCS#12 — это ASN.1 SEQUENCE; первый байт 0x30.
            return json!({"ok": false, "error": "файл не похож на .p12 (не ASN.1)"});
        }
        // Опечатку в пароле раньше замечали через месяцы — когда ЭЦП
        // понадобится. Проверяем сразу; неоднозначный исход не считаем
        // отказом (см. p12_password_ok), но и «успехом» его не называем.
        let pass_checked = match Self::p12_password_ok(path, password) {
            Some(false) => {
                return json!({"ok": false,
                    "error": "пароль контейнера не подходит — контейнер им не открывается"})
            }
            Some(true) => true,
            None => false,
        };
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let name = name.to_string();
        let password = password.to_string();
        let fname = std::path::Path::new(path)
            .file_name().and_then(|f| f.to_str()).unwrap_or("p12").to_string();
        let res = self.vault_mutate(move |v, crit| {
            if v.records.iter().any(|x| x.name == name) {
                return Err(format!("«{name}» уже есть в Vault"));
            }
            let mut r = crate::vault::Record {
                mtime: 0,
                name: name.clone(),
                category: "biz".into(),
                tag: None,
                tier: "crit".into(), // файл-секрет всегда критичный
                auth: vec!["cert".into()],
                secret: String::new(),
                sealed: None,
                username: String::new(),
                addr: String::new(),
                desc: format!("ЭЦП · {fname}"),
                note: String::new(),
                changed: Self::now_secs(),
                verified: 0,
                prev_secret: None,
                prev_sealed: None,
                prev_changed: 0,
                totp: String::new(),
                passkey: String::new(),
                blob: Some(
                    // Файл ЭЦП — всегда под критичным ключом: тут и будим 9D.
                    crate::vault::Sealed::seal(crit.dek()?, &b64, &format!("{name}/blob"))
                        .map_err(|e| e.to_string())?,
                ),
                creds: Vec::new(), primary: String::new(),
            };
            if !password.is_empty() {
                Self::seal_secret(&mut r, &password, crit)?;
            }
            v.records.push(r);
            Ok(())
        });
        // Говорим, проверен ли пароль. Молчать нельзя: непроверенный
        // пароль выглядит для человека ровно так же, как проверенный,
        // а разница вскроется через месяцы, когда ЭЦП понадобится.
        let mut out = res;
        if out.get("ok") == Some(&Value::Bool(true)) {
            out["password_checked"] = json!(pass_checked);
        }
        out
    }

    fn issued_dir() -> PathBuf {
        dir().join("issued")
    }

    /// Убрать ВСЁ выданное: вызывается замком, извлечением ключа и отзывом.
    pub(crate) fn purge_issued() {
        let _ = std::fs::remove_dir_all(Self::issued_dir());
    }

    /// Выдать файл на диск: PIN + касание (ECDH на карте), TTL 10 минут.
    fn p12_issue(&self, name: &str, pin: &str) -> Value {
        if matches!(&*self.state.lock().unwrap(), State::Locked) {
            return locked();
        }
        let (dev, touch_on) = match &*self.state.lock().unwrap() {
            State::Unlocked { device, touch_on, .. } => (*device, *touch_on),
            State::Locked => return locked(),
        };
        if let Err(d) =
            crate::presence::require(dev, touch_on, "Выдать файл подписи", name)
        {
            return self.denied(d, name);
        }
        let res = (|| -> Result<PathBuf> {
            let b64 = crate::device::with_pin(pin, |d| {
                let (dek_n, dek_c) = d.deks()?;
                let v = Vault::open(&dek_n, &d.blob()?)?;
                let r = v.records.iter().find(|r| r.name == name)
                    .context("запись не найдена")?;
                let blob = r.blob.as_ref().context(t2("у записи нет файла", "the record has no file"))?;
                blob.open(&dek_c, &format!("{name}/blob"))
            })?;
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes()).context("blob не base64")?;

            let dir = Self::issued_dir();
            std::fs::create_dir_all(&dir)?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            let path = dir.join(format!("{name}.p12"));
            use std::io::Write as _;
            use crate::plat::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .create(true).truncate(true).write(true).mode(0o600)
                .open(&path)?;
            f.write_all(&bytes)?;

            // TTL: через 10 минут файл исчезает сам, даже если забыли.
            let p = path.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(600));
                let _ = std::fs::remove_file(&p);
            });
            Ok(path)
        })();
        match res {
            Ok(p) => json!({"ok": true, "path": p.to_string_lossy(), "ttl": 600}),
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    fn p12_retract(&self, name: &str) -> Value {
        let p = Self::issued_dir().join(format!("{name}.p12"));
        match std::fs::remove_file(&p) {
            Ok(()) => json!({"ok": true}),
            Err(_) => json!({"ok": true, "note": "файла уже не было"}),
        }
    }

    fn rotate_token(&self, name: &str, secret: &str) -> Value {
        if secret.trim().is_empty() {
            return json!({"ok": false, "error": "новое значение пустое"});
        }
        let name = name.to_string();
        let secret = secret.to_string();
        self.vault_mutate(move |v, crit| {
            let idx = v.records.iter().position(|x| x.name == name)
                .ok_or_else(|| "запись не найдена".to_string())?;
            let mut r = v.records[idx].clone();
            // Старое — в prev (шифротекст критичного переезжает как есть,
            // расшифровка для этого не нужна).
            r.prev_secret = if r.secret.is_empty() { None } else { Some(r.secret.clone()) };
            r.prev_sealed = r.sealed.clone();
            r.prev_changed = r.changed;
            Self::seal_secret(&mut r, &secret, crit)?;
            v.records[idx] = r;
            Ok(())
        })
    }

    /// Начать смену пароля ВХОДА карточки: прежний — в prev входа.
    fn rotate_access(&self, name: &str, access: &str, val: &str) -> Value {
        if val.trim().is_empty() {
            return json!({"ok": false, "error": "новое значение пустое"});
        }
        let (name, access, val) = (name.to_string(), access.to_string(), Zeroizing::new(val.to_string()));
        self.vault_mutate(move |v, crit| {
            let r = v.records.iter_mut().find(|x| x.name == name)
                .ok_or_else(|| "запись не найдена".to_string())?;
            let a = r.creds.iter_mut().find(|a| a.id == access)
                .ok_or_else(|| t2("доступ не найден", "the access was not found").to_string())?;
            if a.prev_secret.is_some() || a.prev_sealed.is_some() {
                return Err(t2("смена уже идёт — подтвердите или верните прежний",
                    "a change is already in progress — confirm it or restore the previous one").into());
            }
            a.prev_secret = if a.secret.is_empty() { None } else { Some(a.secret.clone()) };
            a.prev_sealed = a.sealed.clone();
            a.prev_changed = a.changed;
            if a.tier == "crit" {
                a.sealed = Some(crate::vault::Sealed::seal(crit.dek()?, val.as_str(), &a.id)
                    .map_err(|e| e.to_string())?);
                a.secret.clear();
            } else {
                a.secret = val.to_string();
                a.sealed = None;
            }
            a.changed = Self::now_secs();
            Ok(())
        })
    }

    /// Закончить смену пароля входа: ok — прежний закапывается, иначе
    /// прежний возвращается на место.
    fn rotate_access_end(&self, name: &str, access: &str, ok: bool) -> Value {
        let (name, access) = (name.to_string(), access.to_string());
        self.vault_mutate(move |v, _crit| {
            let r = v.records.iter_mut().find(|x| x.name == name)
                .ok_or_else(|| "запись не найдена".to_string())?;
            let a = r.creds.iter_mut().find(|a| a.id == access)
                .ok_or_else(|| t2("доступ не найден", "the access was not found").to_string())?;
            if a.prev_secret.is_none() && a.prev_sealed.is_none() {
                return Err(t2("смена не начата", "no change is in progress").into());
            }
            if !ok {
                a.secret = a.prev_secret.take().unwrap_or_default();
                a.sealed = a.prev_sealed.take();
                a.changed = a.prev_changed;
            } else {
                // Смена подтверждена — разовый «сменить до» выполнен.
                a.change_by = 0;
            }
            a.prev_secret = None;
            a.prev_sealed = None;
            a.prev_changed = 0;
            Ok(())
        })
    }

    fn rotate_copy_prev(&self, name: &str, access: Option<&str>) -> Value {
        let prev = match &*self.state.lock().unwrap() {
            State::Locked => return locked(),
            State::Unlocked { vault, .. } => {
                let Some(r) = vault.records.iter().find(|r| r.name == name) else {
                    return json!({"ok": false, "error": "запись не найдена"});
                };
                match access {
                    Some(id) => r.creds.iter().find(|a| a.id == id).and_then(|a| a.prev_secret.clone()),
                    None => r.prev_secret.clone(),
                }
            }
        };
        match prev {
            Some(p) if !p.is_empty() => match Self::clip_for_25s(&p) {
                Ok(()) => json!({"ok": true, "copied": true}),
                Err(e) => json!({"ok": false, "error": e}),
            },
            _ => json!({"ok": false, "error": t2(
                "прежнего пароля нет под рукой (смена не начата или вход критичный)",
                "the previous password is not at hand (no change in progress or the access is critical)")}),
        }
    }

    // Смена пароля на сервисе (Linux, PostgreSQL, Forgejo, Proxmox,
    // Windows) — `pw_change_server` в daemon_pw.rs.

    /// «Новый работает» — старое закапывается насовсем.
    fn rotate_commit(&self, name: &str) -> Value {
        let name = name.to_string();
        self.vault_mutate(move |v, _crit| {
            let idx = v.records.iter().position(|x| x.name == name)
                .ok_or_else(|| "запись не найдена".to_string())?;
            let r = &mut v.records[idx];
            if r.prev_secret.is_none() && r.prev_sealed.is_none() {
                return Err("смена не начата — закапывать нечего".to_string());
            }
            r.prev_secret = None;
            r.prev_sealed = None;
            r.prev_changed = 0;
            Ok(())
        })
    }

    /// Откат: прежний секрет возвращается на место, новый выбрасывается.
    fn rotate_revert(&self, name: &str) -> Value {
        let name = name.to_string();
        self.vault_mutate(move |v, _crit| {
            let idx = v.records.iter().position(|x| x.name == name)
                .ok_or_else(|| "запись не найдена".to_string())?;
            let mut r = v.records[idx].clone();
            if r.prev_secret.is_none() && r.prev_sealed.is_none() {
                return Err("смена не начата — откатывать нечего".to_string());
            }
            r.secret = r.prev_secret.take().unwrap_or_default();
            r.sealed = r.prev_sealed.take();
            r.changed = r.prev_changed;
            r.prev_changed = 0;
            v.records[idx] = r;
            Ok(())
        })
    }

    /// Реестр доверенных ключей сервера. Вход — нашим ключом, поэтому
    /// требует живой разблокированной сессии.
    fn server_keys_action(&self, req: &Value, action: &str) -> Value {
        if !crate::device::verified() {
            return json!({"ok": false, "error": "агент заблокирован — сначала разблокируйте"});
        }
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let host = s("host");
        if host.is_empty() {
            return json!({"ok": false, "error": "нужен host"});
        }
        let t = crate::harden_ssh::Target {
            host,
            user: { let u = s("user"); if u.is_empty() { "root".into() } else { u } },
            port: req.get("port").and_then(Value::as_u64).unwrap_or(22) as u16,
        };
        // Вход закрытым ключом входа записи и через «ходить через» — если
        // окно назвало вход (daemon_keys.rs); иначе ключом YubiKey.
        let _key = match self.app_key_scope(req) {
            Ok(k) => k,
            Err(v) => return v,
        };
        let login = req.get("login").and_then(Value::as_str);
        // Пароль сервера — для sudo -S, когда root нужен, а входим не
        // root-ом. Наружу не отдаётся, идёт в stdin sudo.
        let password = req.get("password").and_then(Value::as_str);
        match action {
            // Пустой login — сводка по ВСЕМ аккаунтам (кто пускается на
            // сервер вообще); имя — прицельно один файл, как раньше.
            "list" if login.is_none_or(str::is_empty) => {
                // Чьи ключи — узнаёт и сверяет учёт доступов людей
                // (daemon_keys.rs): строки с именами, а не одни отпечатки.
                match crate::authkeys::list_all(&t, password) {
                    Ok(accounts) => json!({"ok": true,
                        "accounts": self.keys_accounts_json(&t, &accounts)}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
            "list" => match crate::authkeys::list(&t, login, password) {
                Ok(keys) => {
                    let one = vec![(login.unwrap_or("").to_string(), keys)];
                    let acc = self.keys_accounts_json(&t, &one);
                    json!({"ok": true, "keys": acc.pointer("/0/keys").cloned().unwrap_or(json!([]))})
                }
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            },
            // `login` — кому: ключ ляжет аккаунту с этим именем (нет —
            // будет заведён). Пусто — прежний путь, в свой authorized_keys.
            // `admin` — завести аккаунт администратором (sudo/wheel).
            // `expiry` — временная выдача: sshd сам отзовёт по сроку.
            "grant" => match crate::authkeys::grant(
                &t, &s("pubkey"), login,
                req.get("admin").and_then(Value::as_bool) == Some(true),
                &s("expiry"), password,
            ) {
                Ok(fp) => json!({"ok": true, "fingerprint": fp}),
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            },
            // `login` — из чьего authorized_keys убрать (ручной отзыв
            // выданного коллеге), пусто — свой.
            _ => match crate::authkeys::revoke(
                &t, &s("fingerprint"), login,
                req.get("force").and_then(Value::as_bool) == Some(true),
                password,
            ) {
                Ok(()) => json!({"ok": true}),
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            },
        }
    }

    fn access_check(&self, req: &Value) -> Value {
        if !matches!(&*self.state.lock().unwrap(), State::Unlocked { .. }) {
            return json!({"ok": false, "error": t2("сначала разблокируйте xFloat", "unlock xFloat first")});
        }
        let Some(list) = req.get("servers").and_then(Value::as_array) else {
            return json!({"ok": false, "error": t2("нужен список servers", "the servers list is required")});
        };
        struct Job {
            t: crate::harden_ssh::Target,
            pw: Option<Zeroizing<String>>,
            pw_skip: &'static str,
            /// Критичный вход: запись и id входа — откроем после касания.
            crit: Option<(crate::vault::Record, String)>,
            /// Собственный закрытый ключ входа (не YubiKey): им и проверяем.
            pkey: Option<Zeroizing<String>>,
        }
        let mut jobs: Vec<Job> = {
            let st = self.state.lock().unwrap();
            let State::Unlocked { vault, .. } = &*st else { return json!({"ok": false}) };
            list.iter().filter_map(|v| {
                let g = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
                let host = g("host");
                if host.is_empty() { return None; }
                let user = if g("user").is_empty() { "root".to_string() } else { g("user") };
                let port = v.get("port").and_then(Value::as_u64).unwrap_or(22) as u16;
                let (mut pw, mut pw_skip, mut crit, mut pkey) = (None, "", None, None);
                if let Some(rec) = vault.records.iter().find(|r| r.name == g("record")) {
                    let want = g("access");
                    let acc = rec.creds.iter().find(|a| !want.is_empty() && a.id == want)
                        .or_else(|| rec.creds.iter().find(|a| a.kind == "ssh" && a.username == user
                            && (!a.secret.is_empty() || a.sealed.is_some())));
                    match acc {
                        Some(a) if a.tier == "crit" || a.sealed.is_some() => {
                            pw_skip = "crit";
                            crit = Some((rec.clone(), a.id.clone()));
                        }
                        Some(a) if crate::sshkey::looks_private(&a.secret) =>
                            pkey = Some(Zeroizing::new(a.secret.clone())),
                        Some(a) if !a.secret.is_empty() =>
                            pw = Some(Zeroizing::new(a.secret.clone())),
                        _ => {}
                    }
                }
                Some(Job { t: crate::harden_ssh::Target { host, user, port }, pw, pw_skip, crit, pkey })
            }).collect()
        };
        if jobs.is_empty() {
            return json!({"ok": false, "error": t2("проверять нечего", "nothing to check")});
        }
        if jobs.iter().any(|j| j.crit.is_some()) {
            if let Ok(dek) = self.crit_dek_9d_asking(
                t2("Проверить доступ: пароли критичных записей — PIN и одно касание",
                   "Check access: passwords of critical records — PIN and one touch"),
                t2("Проверить", "Check"))
            {
                for j in jobs.iter_mut() {
                    if let Some((rec, id)) = j.crit.take() {
                        if let Ok(Some(v)) = Self::ai_value(&rec, Some(&id), Some(&dek)) {
                            if crate::sshkey::looks_private(&v) {
                                j.pkey = Some(v);
                                j.pw_skip = "";
                            } else if !v.is_empty() {
                                j.pw = Some(v);
                                j.pw_skip = "";
                            }
                        }
                    }
                }
            }
        }
        use std::sync::atomic::{AtomicUsize, Ordering};
        let results: Vec<std::sync::Mutex<Value>> = jobs.iter().map(|_| std::sync::Mutex::new(Value::Null)).collect();
        let next = AtomicUsize::new(0);
        std::thread::scope(|sc| {
            for _ in 0..jobs.len().min(6) {
                sc.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(j) = jobs.get(i) else { break };
                    let p = crate::harden_ssh::probe(&j.t, false);
                    let pw = match (&j.pw, p.reachable) {
                        (Some(pw), true) => match crate::harden_ssh::password_login_ok(&j.t, pw) {
                            Ok(true) => "ok",
                            Ok(false) => "bad",
                            Err(_) => "error",
                        },
                        _ if !j.pw_skip.is_empty() => j.pw_skip,
                        _ => "none",
                    };
                    let mut key = match p.key_ok { Some(true) => "ok", Some(false) => "bad", None => "none" };
                    // Вход своим ключом записи: пробуем ИМ (разовый агент на
                    // две подписи, без касания — ключ не на YubiKey).
                    if let (Some(pem), true) = (&j.pkey, p.reachable) {
                        key = match crate::sshkey::serve(pem, Duration::from_secs(30), 2) {
                            Ok(one) => {
                                let mut c = std::process::Command::new("ssh");
                                c.args(["-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                                        "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=8",
                                        "-o", "PreferredAuthentications=publickey"])
                                    .args(one.ssh_opts())
                                    .args(["-p", &j.t.port.to_string(), &format!("{}@{}", j.t.user, j.t.host), "true"])
                                    .stdin(std::process::Stdio::null())
                                    .stdout(std::process::Stdio::null())
                                    .stderr(std::process::Stdio::null());
                                let ok = c.status().map(|s| s.success()).unwrap_or(false);
                                one.close();
                                if ok { "ok" } else { "bad" }
                            }
                            Err(_) => key,
                        };
                    }
                    let verdict = if !p.reachable { "down" }
                        else if pw == "bad" { "pw_bad" }
                        else if pw == "ok" || key == "ok" { "ok" }
                        else if key == "bad" { "key_bad" }
                        else { "unknown" };
                    *results[i].lock().unwrap() = json!({
                        "host": j.t.host, "user": j.t.user, "port": j.t.port,
                        "verdict": verdict, "key": key, "password": pw, "note": p.note,
                        "at": Self::now_secs(),
                    });
                });
            }
        });
        let res: Vec<Value> = results.into_iter().map(|m| m.into_inner().unwrap()).collect();
        let bad = res.iter().filter(|r| r["verdict"] != "ok").count();
        // Итог — в файл службы: «Готовность» покажет сломанный доступ
        // жёлтым пунктом, пока следующая проверка не скажет иное.
        let _ = std::fs::write(dir().join("access-check.json"),
            serde_json::to_vec(&json!({"at": Self::now_secs(), "results": res})).unwrap_or_default());
        crate::audit::log_detail("access_check", "", "app", bad == 0,
            &crate::f2!("серверов: {}, с проблемой: {}", "servers: {}, with a problem: {}", res.len(), bad));
        json!({"ok": true, "results": res})
    }

    fn server_probe(&self, req: &Value) -> Value {
        if !crate::device::verified() {
            return json!({"ok": false, "error": "агент заблокирован — сначала разблокируйте"});
        }
        let Some(list) = req.get("servers").and_then(Value::as_array) else {
            return json!({"ok": false, "error": t2("нужен список servers", "the servers list is required")});
        };
        let quiet = req.get("quiet").and_then(Value::as_bool) == Some(true);
        let targets: Vec<crate::harden_ssh::Target> = list.iter()
            .filter_map(|v| {
                let host = v.get("host").and_then(Value::as_str).unwrap_or("").trim().to_string();
                if host.is_empty() { return None; }
                Some(crate::harden_ssh::Target {
                    host,
                    user: {
                        let u = v.get("user").and_then(Value::as_str).unwrap_or("");
                        if u.is_empty() { "root".into() } else { u.into() }
                    },
                    port: v.get("port").and_then(Value::as_u64).unwrap_or(22) as u16,
                })
            })
            .collect();
        if targets.is_empty() {
            return json!({"ok": false, "error": t2("опрашивать нечего", "nothing to probe")});
        }
        use std::sync::atomic::{AtomicUsize, Ordering};
        let results: Vec<std::sync::Mutex<Value>> =
            targets.iter().map(|_| std::sync::Mutex::new(Value::Null)).collect();
        let next = AtomicUsize::new(0);
        std::thread::scope(|sc| {
            for _ in 0..targets.len().min(8) {
                sc.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(t) = targets.get(i) else { break };
                    let p = crate::harden_ssh::probe(t, !quiet);
                    *results[i].lock().unwrap() = json!({
                        "host": t.host, "user": t.user, "port": t.port,
                        "reachable": p.reachable, "key_ok": p.key_ok,
                        "password_open": p.password_open, "note": p.note,
                    });
                });
            }
        });
        json!({"ok": true, "results": results.into_iter()
            .map(|m| m.into_inner().unwrap())
            .collect::<Vec<_>>()})
    }

    fn ask_pk_place(&self, rpid: &str, user: &str) -> Result<PkPlace, Value> {
        // Карточки этого сайта (не прежние пасскей-огрызки) — варианты.
        let cards: Vec<Value> = match &*self.state.lock().unwrap() {
            State::Locked => return Err(locked()),
            State::Unlocked { vault, .. } => vault.records.iter()
                // По ХОСТУ, а не строкой: rpId порта не содержит, а у
                // карточки он в адресе бывает («portal.acme-biz.example:8443»).
                // Со строгим равенством список карточек выходил пустым, и
                // окно предлагало завести НОВУЮ вместо привязки к
                // существующей — то есть регистрация плодила бы дубли.
                // Тот же изъян ломал вход (см. pk_list).
                .filter(|r| addr_host(&r.addr) == rpid
                    && !r.auth.iter().any(|a| a == "passkey_soft"))
                .map(|r| json!({"name": r.name, "tier": r.tier,
                    "username": r.username, "has_passkey": !r.passkey.is_empty()}))
                .collect(),
        };
        let default_name = if user.is_empty() {
            rpid.to_string()
        } else {
            format!("{rpid} · {user}")
        };
        let req = json!({"rpid": rpid, "user": user,
            "cards": cards, "default_name": default_name});
        match placement_via_app(req) {
            // Окна нет — авто-размещение, регистрацию не роняем.
            None => Ok(PkPlace::Auto),
            Some(a) => {
                if a.get("cancel").and_then(Value::as_bool) == Some(true) {
                    return Err(json!({"ok": false,
                        "error": t2("регистрация пасскея отменена", "passkey registration cancelled")}));
                }
                // Явный выбор карточки — по имени; иначе новая.
                match a.get("choice").and_then(Value::as_str) {
                    Some(name) if !name.is_empty() => Ok(PkPlace::Existing(name.to_string())),
                    _ => {
                        let name = a.get("new_name").and_then(Value::as_str)
                            .filter(|n| !n.trim().is_empty())
                            .map(str::to_string)
                            .unwrap_or(default_name);
                        let tier = a.get("tier").and_then(Value::as_str)
                            .filter(|t| *t == "crit" || *t == "norm")
                            .unwrap_or("crit") // безопасно по умолчанию
                            .to_string();
                        Ok(PkPlace::New { name, tier })
                    }
                }
            }
        }
    }

    /// Положить пасскей сайта в волт. Пасскей — свойство САЙТА и живёт
    /// слотом в карточке; уровень наследуется от карточки, отдельного
    /// «уровня пасскея» нет (единообразно с паролем и 2FA).
    fn pk_store(
        &self,
        rpid: &str,
        user: &str,
        place: PkPlace,
        softkey: String,
    ) -> Result<String, Value> {
        // Куда именно кладём: явный выбор окна, либо авто-поиск дома
        // (окна не было — миграция скриптом, повторный импорт).
        let (into_existing, new_name, new_tier) = match place {
            PkPlace::Existing(name) => (Some(name), String::new(), String::new()),
            PkPlace::New { name, tier } => (None, name, tier),
            PkPlace::Auto => match &*self.state.lock().unwrap() {
                State::Locked => return Err(locked()),
                State::Unlocked { vault, .. } => (
                    passkey_home(&vault.records, rpid, user).map(|r| r.name.clone()),
                    String::new(),
                    String::new(),
                ),
            },
        };
        if let Some(hname) = into_existing {
            // Повторная регистрация на сайте заменяет слот — это и есть
            // её смысл: сайт выдал новый ключ взамен прежнего. Уровень
            // карточки НЕ трогаем: пасскей принимает её защиту.
            let h = hname.clone();
            let res = self.vault_mutate(move |v, _crit| {
                let r = v.records.iter_mut().find(|x| x.name == h)
                    .ok_or_else(|| "карточка исчезла".to_string())?;
                r.passkey = softkey;
                Ok(())
            });
            if res.get("ok") == Some(&Value::Bool(true)) {
                Ok(hname)
            } else {
                Err(res)
            }
        } else {
            let name = if new_name.trim().is_empty() {
                if user.is_empty() { rpid.to_string() } else { format!("{rpid} · {user}") }
            } else {
                new_name
            };
            let mut rec = match Self::parse_record(&json!({
                "name": name, "category": "web",
                "tier": if new_tier.is_empty() { "norm".into() } else { new_tier },
                // «passkey» в способах — у сайта есть пасскей; прежний
                // вид «passkey_soft» больше не рождается, только читается.
                "auth": ["passkey"],
                "username": user, "addr": rpid,
            })) {
                Ok(r) => r,
                Err(e) => return Err(json!({"ok": false, "error": e})),
            };
            rec.passkey = softkey;
            let n2 = name.clone();
            let res = self.vault_mutate(move |v, _crit| {
                if v.records.iter().any(|x| x.name == n2) {
                    return Err(format!("«{n2}» уже есть в Vault"));
                }
                v.unbury(&n2);
                v.records.push(rec);
                Ok(())
            });
            if res.get("ok") == Some(&Value::Bool(true)) {
                Ok(name)
            } else {
                Err(res)
            }
        }
    }

    /// Какие из правок ПОНИЖАЮТ уровень — то есть снимают с записи
    /// защиту. Считается по Vault в памяти, до всякой транзакции:
    /// доказательство присутствия спрашивается ДО того, как мы пошли к
    /// железке, а не после.
    fn demotions(&self, ops: &[Op]) -> Vec<String> {
        let st = self.state.lock().unwrap();
        let State::Unlocked { vault, .. } = &*st else { return Vec::new() };
        ops.iter()
            .filter_map(|o| match o {
                Op::Edit { old_name, rec, .. } if rec.tier != "crit" => {
                    let was_crit = vault
                        .records
                        .iter()
                        .any(|r| &r.name == old_name && r.tier == "crit");
                    was_crit.then(|| old_name.clone())
                }
                _ => None,
            })
            .collect()
    }

    /// Спросить присутствие ОДИН раз на весь набор понижений.
    ///
    /// Пакет правок на сотню записей не должен превращаться в сотню
    /// вопросов — иначе человек перестанет их читать, и второй канал
    /// станет формальностью. Свойство при этом сохраняется: человек
    /// видит поимённый список и подтверждает именно его.
    ///
    /// `None` — путь открыт. `Some(отказ)` — ответ сокета целиком.
    fn guard_demotions(&self, names: &[String]) -> Option<Value> {
        if names.is_empty() {
            return None;
        }
        let (dev, touch_on) = match &*self.state.lock().unwrap() {
            State::Unlocked { device, touch_on, .. } => (*device, *touch_on),
            State::Locked => return Some(locked()),
        };
        let action = match names {
            [_] => "Понизить запись до обычной".to_string(),
            many => format!("Понизить до обычных, записей: {}", many.len()),
        };
        match crate::presence::require(dev, touch_on, &action, &names.join(", ")) {
            Ok(p) => {
                for n in names {
                    crate::audit::log_how("tier_down", n, &client_label(), true, p.as_str());
                }
                None
            }
            Err(d) => {
                for n in names {
                    crate::audit::log_how("tier_down", n, &client_label(), false, "");
                }
                Some(self.denied(d, &names.join(", ")))
            }
        }
    }

    /// Применить одну правку ВНУТРИ транзакции.
    ///
    /// Вынесено из `add_record`/`edit_record`/`delete_record` ровно
    /// затем, чтобы пакет правок применял ТОТ ЖЕ код, а не свою копию:
    /// две копии этой логики разъедутся первой же правкой, и разъедутся
    /// они там, где лежат секреты.
    fn apply_op(v: &mut Vault, crit: &mut CritSlot, op: Op) -> Result<(), String> {
        match op {
            Op::Add { mut rec, secret, cred_secrets } => {
                if v.records.iter().any(|x| x.name == rec.name) {
                    return Err(format!("«{}» уже есть в Vault", rec.name));
                }
                if secret.is_empty() {
                    rec.changed = 0;
                } else {
                    Self::seal_secret(&mut rec, &secret, crit)?;
                }
                // Доступы v2: id + запечатывание секрета на каждый (old пуст).
                Self::seal_creds(&mut rec, &cred_secrets, &[], crit)?;
                v.unbury(&rec.name); // создана заново — надгробие снято
                v.records.push(rec);
                Ok(())
            }
            Op::Delete { name } => {
                // Надгробие: без него синк с другой копией воскресил бы запись.
                if !v.bury(&name, Self::now_secs()) {
                    return Err("запись не найдена".to_string());
                }
                Ok(())
            }
            Op::Edit { old_name, rec: new, secret, totp, cred_secrets } => {
                let idx = v
                    .records
                    .iter()
                    .position(|x| x.name == old_name)
                    .ok_or_else(|| "запись не найдена".to_string())?;
                if new.name != old_name && v.records.iter().any(|x| x.name == new.name) {
                    return Err(format!("«{}» уже есть в Vault", new.name));
                }

                // Достаём текущее значение, если новый секрет не прислан:
                // оно понадобится при смене уровня или имени (AAD критичного
                // слоя — имя записи, при переименовании пересеал обязателен).
                let current: Option<String> = match &secret {
                    Some(_) => None,
                    None => {
                        let r = &v.records[idx];
                        if r.tier == "crit" {
                            match &r.sealed {
                                Some(sl) => Some(
                                    sl.open(crit.dek()?, &r.name)
                                        .map_err(|e| e.to_string())?
                                        .to_string(),
                                ),
                                None => None,
                            }
                        } else if r.secret.is_empty() {
                            None
                        } else {
                            Some(r.secret.clone())
                        }
                    }
                };

                let prev_changed = v.records[idx].changed;
                // parse_record не знает про файл-секрет и незавершённую
                // ротацию — их поля надо перенести со старой записи, иначе
                // правка метаданных ЭЦП-записи стёрла бы .p12, а правка записи
                // в ротации — путь отката. blob привязан к имени (AAD
                // «имя/blob»): при переименовании его пересеаливаем под
                // критичным DEK, значение файла не покидает демона открытым.
                let old = v.records[idx].clone();
                let mut r = new;
                // Семя 2FA: правка, которая его не касалась, обязана его
                // сохранить — иначе переименование записи уносило бы код
                // 2FA с собой.
                r.totp = totp.unwrap_or_else(|| old.totp.clone());
                // Слот пасскея форма не редактирует ВООБЩЕ — любая правка
                // его сохраняет. Снять пасскей с карточки может только
                // отдельное действие pk_detach: так слот не сотрёшь случайно.
                r.passkey = old.passkey.clone();
                r.prev_secret = old.prev_secret.clone();
                r.prev_sealed = old.prev_sealed.clone();
                r.prev_changed = old.prev_changed;
                // Отметку «проверено» форма шлёт явно (галочка при
                // сохранении); не прислала — прежняя остаётся.
                if r.verified == 0 {
                    r.verified = old.verified;
                }
                // Доступы (v2): старое приложение шлёт плоскую правку без
                // creds — тогда сохраняем их со старой записи, иначе одна
                // правка схлопнула бы многодоступную карточку в один доступ
                // (та же защита, что у passkey). v2-приложение пришлёт creds
                // явно — и они заменят старые.
                if r.creds.is_empty() {
                    r.creds = old.creds.clone();
                    r.primary = old.primary.clone();
                }
                // Доступы v2: запечатать пришедшие секреты, непришедшие
                // перенести со старых по id (AAD критичного = id, стабилен
                // при переименовании карточки). На перенесённых со старой
                // записи creds это no-op (переносим их же в себя).
                Self::seal_creds(&mut r, &cred_secrets, &old.creds, crit)?;
                if let Some(blob) = &old.blob {
                    if r.name == old_name {
                        r.blob = Some(blob.clone());
                    } else {
                        // Файл-секрет всегда закрыт критичным ключом (AAD =
                        // «имя/blob»): переименование = пересеал под тем же
                        // ключом, потому и будим 9D.
                        let plain = blob.open(crit.dek()?, &format!("{old_name}/blob"))
                            .map_err(|e| e.to_string())?;
                        r.blob = Some(
                            crate::vault::Sealed::seal(crit.dek()?, &plain, &format!("{}/blob", r.name))
                                .map_err(|e| e.to_string())?,
                        );
                    }
                }
                let had_new_secret = secret.is_some();
                let value = secret.map(|z| z.to_string()).or(current);
                if let Some(val) = &value {
                    Self::seal_secret(&mut r, val, crit)?;
                    // Штамп времени только когда секрет ЗАДАН заново; при
                    // редактировании метаданных или переносе значения между
                    // слоями сохраняем прежнюю дату смены.
                    if !had_new_secret {
                        r.changed = prev_changed;
                    }
                } else {
                    r.changed = prev_changed;
                }
                if r.name != old_name {
                    let name = r.name.clone();
                    v.records[idx] = r;
                    v.mark_renamed(&old_name, Self::now_secs());
                    v.unbury(&name);
                } else {
                    v.records[idx] = r;
                }
                Ok(())
            }
        }
    }

    fn add_record(&self, rec: &Value, secret: &str, generate: bool,
                  cred_secrets: Vec<Option<Zeroizing<String>>>) -> Value {
        let r = match Self::parse_record(rec) {
            Ok(r) => r,
            Err(e) => return json!({"ok": false, "error": e}),
        };
        let secret = if generate {
            Self::strong_password(20)
        } else {
            Zeroizing::new(secret.to_string())
        };
        let op = Op::Add { rec: r, secret, cred_secrets };
        self.vault_mutate(move |v, crit| Self::apply_op(v, crit, op))
    }

    /// Токен Claude Code — критичной записью `claude-oauth` (upsert).
    /// Токен приходит сокетом — тот же принятый класс риска, что секрет
    /// новой записи; в браузер и логи не попадает.
    fn save_claude_token(&self, token: &str) -> Value {
        let token = token.trim().to_string();
        if !token.starts_with("sk-ant-") {
            return json!({"ok": false,
                "error": "не похоже на токен: ждали sk-ant-… (вывод `claude setup-token`)"});
        }
        self.vault_mutate(move |v, crit| {
            let idx = v.records.iter().position(|x| x.name == "claude-oauth");
            let mut r = match idx {
                Some(i) => v.records[i].clone(),
                None => crate::vault::Record {
                    mtime: 0,
                    name: "claude-oauth".into(),
                    category: "srv".into(),
                    tag: Some("code".into()),
                    tier: "crit".into(),
                    auth: vec!["token".into()],
                    secret: String::new(),
                    sealed: None,
                    username: String::new(),
                    addr: String::new(),
                    desc: "Long-lived токен Claude Code (`claude setup-token`, живёт год)".into(),
                    note: String::new(),
                    changed: 0,
                    verified: 0,
            prev_secret: None,
            prev_sealed: None,
            prev_changed: 0,
            totp: String::new(),
            passkey: String::new(),
            blob: None,
                    creds: Vec::new(), primary: String::new(),
                },
            };
            r.tier = "crit".into();
            Self::seal_secret(&mut r, &token, crit)?;
            match idx {
                Some(i) => v.records[i] = r,
                None => v.records.push(r),
            }
            Ok(())
        })
    }

    /// Правка. Секрет меняется, только если прислан; смена уровня без
    /// нового секрета переносит существующее значение между слоями.
    /// Переименование провожает ссылки. Конфиги синка, второго канала и
    /// обновлений держат ИМЯ записи с токеном; раньше переименование
    /// такой записи молча ломало их — та же болезнь, что у осиротевшего
    /// конфига после пересоздания Vault, только рукотворная.
    fn follow_rename(old: &str, new: &str) {
        if old == new {
            return;
        }
        if let Some(mut c) = crate::gitsync::load() {
            if c.token_record == old {
                c.token_record = new.to_string();
                let _ = crate::gitsync::save(&c);
            }
        }
        if let Some(mut c) = crate::telegram::load() {
            if c.token_record == old {
                c.token_record = new.to_string();
                let _ = crate::telegram::save(&c);
            }
        }
        let mut u = crate::update::load();
        if u.token_record == old {
            u.token_record = new.to_string();
            let _ = crate::update::save(&u);
        }
        // Google: клиент OAuth и входы аккаунтов — тоже по имени записи.
        let mut g = crate::google::load();
        if crate::google::follow_rename(&mut g, old, new) {
            let _ = crate::google::save(&g);
        }
    }

    fn edit_record(&self, old_name: &str, rec: &Value, secret: Option<&str>,
                   cred_secrets: Vec<Option<Zeroizing<String>>>) -> Value {
        let r = match Self::parse_record(rec) {
            Ok(r) => r,
            Err(e) => return json!({"ok": false, "error": e}),
        };
        let op = Op::Edit {
            old_name: old_name.to_string(),
            rec: r,
            secret: secret.filter(|x| !x.is_empty()).map(|x| Zeroizing::new(x.to_string())),
            totp: rec.get("totp").and_then(Value::as_str).map(str::to_string),
            cred_secrets,
        };
        // ПОНИЖЕНИЕ УРОВНЯ снимает с записи защиту так же начисто, как
        // выдача значения: после него секрет отдаётся из памяти, без PIN
        // и без подтверждения. Значит и стоить оно обязано столько же —
        // иначе второй канал обходится в два шага («понизил → прочитал»),
        // не будучи тронутым. На ключе эту дыру закрывало касание, которое
        // карта и так просит на любой записи в Vault; на токене не закрывало
        // ничто (см. presence.rs).
        let batch = [op];
        if let Some(denied) = self.guard_demotions(&self.demotions(&batch)) {
            return denied;
        }
        let [op] = batch;
        let rename: Option<(String, String)> = match &op {
            Op::Edit { old_name, rec, .. } if rec.name != *old_name =>
                Some((old_name.clone(), rec.name.clone())),
            _ => None,
        };
        let res = self.vault_mutate(move |v, crit| Self::apply_op(v, crit, op));
        if res.get("ok") == Some(&Value::Bool(true)) {
            if let Some((o, n)) = rename {
                Self::follow_rename(&o, &n);
            }
        }
        res
    }

    fn uniquify(base: String, used: &mut std::collections::HashSet<String>) -> String {
        if used.insert(base.clone()) {
            return base;
        }
        for i in 2.. {
            let cand = format!("{base} ({i})");
            if used.insert(cand.clone()) {
                return cand;
            }
        }
        unreachable!()
    }

    fn import_bw(&self, req: &Value) -> Value {
        let mut batch: Vec<Op> = Vec::new();
        // Занятые имена: то, что уже в волте, плюс всё, что добавим этой
        // пачкой. add в apply_op бьёт по совпадению имени и валит всю
        // транзакцию — поэтому имена разводим ЗАРАНЕЕ.
        let mut used: std::collections::HashSet<String> =
            match &*self.state.lock().unwrap() {
                State::Locked => return locked(),
                State::Unlocked { vault, .. } =>
                    vault.records.iter().map(|r| r.name.clone()).collect(),
            };
        // Логины. У add-ов разводим имя (два одинаково названных логина из
        // выгрузки так же валили бы пачку); у edit/delete имя лишь копим в
        // used, чтобы пасскеи с ним не столкнулись.
        if let Some(list) = req.get("ops").and_then(Value::as_array) {
            for (i, v) in list.iter().enumerate() {
                let parsed = if v.get("op").and_then(Value::as_str) == Some("add") {
                    let mut vv = v.clone();
                    if let Some(name) =
                        vv.pointer("/record/name").and_then(Value::as_str).map(str::to_string)
                    {
                        vv["record"]["name"] = json!(Self::uniquify(name, &mut used));
                    }
                    Op::parse(&vv)
                } else {
                    if let Some(name) = v.get("name").and_then(Value::as_str) {
                        used.insert(name.to_string());
                    }
                    Op::parse(v)
                };
                match parsed {
                    Ok(o) => batch.push(o),
                    Err(e) => return json!({"ok": false,
                        "error": format!("логин №{}: {e}", i + 1)}),
                }
            }
        }
        // Пасскеи: PKCS#8 (base64url) → SoftKey → add-операция.
        if let Some(list) = req.get("passkeys").and_then(Value::as_array) {
            for (i, v) in list.iter().enumerate() {
                let g = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                let key = match crate::webauthn::import_pkcs8(
                    &g("rpid"), &g("user_name"),
                    &g("user_handle"), &g("cred_id"), &g("key_pkcs8"),
                ) {
                    Ok(k) => k,
                    Err(e) => return json!({"ok": false,
                        "error": format!("пасскей №{}: {e}", i + 1)}),
                };
                let secret = match serde_json::to_string(&key) {
                    Ok(j) => j,
                    Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
                };
                let base = {
                    let n = g("name");
                    if n.trim().is_empty() {
                        format!("{} · пасскей · {}", g("rpid"), g("user_name"))
                    } else {
                        n
                    }
                };
                // Развод одинаковых имён — иначе второй пасскей аккаунта
                // валит всю пачку (см. uniquify).
                let name = Self::uniquify(base, &mut used);
                let add = json!({"op": "add", "secret": secret, "record": {
                    "name": name, "category": "web",
                    "tier": if g("tier").is_empty() { "norm".into() } else { g("tier") },
                    "auth": ["passkey_soft"],
                    "username": g("user_name"), "addr": g("rpid"),
                }});
                match Op::parse(&add) {
                    Ok(o) => batch.push(o),
                    Err(e) => return json!({"ok": false,
                        "error": format!("пасскей №{}: {e}", i + 1)}),
                }
            }
        }
        if batch.is_empty() {
            return json!({"ok": false, "error": t2("импортировать нечего", "nothing to import")});
        }
        let n = batch.len();
        let res = self.vault_mutate(move |v, crit| {
            for (i, op) in batch.into_iter().enumerate() {
                Self::apply_op(v, crit, op)
                    .map_err(|e| format!("пункт №{}: {e}", i + 1))?;
            }
            Ok(())
        });
        if res.get("ok") == Some(&Value::Bool(true)) {
            json!({"ok": true, "count": n})
        } else {
            res
        }
    }

    fn edit_batch(&self, ops: &Value) -> Value {
        let Some(list) = ops.as_array() else {
            return json!({"ok": false, "error": t2("нужен список правок", "a list of edits is required")});
        };
        if list.is_empty() {
            return json!({"ok": false, "error": t2("список правок пуст", "the list of edits is empty")});
        }
        let mut batch = Vec::with_capacity(list.len());
        for (i, v) in list.iter().enumerate() {
            match Op::parse(v) {
                Ok(o) => batch.push(o),
                // Номер правки обязателен: без него человек с сотней
                // правок не узнает, какая именно не разобралась.
                Err(e) => return json!({"ok": false,
                    "error": format!("правка №{}: {e}", i + 1)}),
            }
        }
        self.edit_ops(batch)
    }

    /// Применить разобранные правки одной транзакцией (одно касание).
    fn edit_ops(&self, batch: Vec<Op>) -> Value {
        if let Some(denied) = self.guard_demotions(&self.demotions(&batch)) {
            return denied;
        }
        let targets: Vec<String> = batch.iter().map(|o| o.target().to_string()).collect();
        let n = batch.len();
        let renames: Vec<(String, String)> = batch
            .iter()
            .filter_map(|o| match o {
                Op::Edit { old_name, rec, .. } if rec.name != *old_name =>
                    Some((old_name.clone(), rec.name.clone())),
                _ => None,
            })
            .collect();
        let res = self.vault_mutate(move |v, crit| {
            for (i, op) in batch.into_iter().enumerate() {
                Self::apply_op(v, crit, op)
                    .map_err(|e| format!("правка №{} ({}): {e}", i + 1, targets[i]))?;
            }
            Ok(())
        });
        if res.get("ok") == Some(&Value::Bool(true)) {
            for (o, nn) in renames {
                Self::follow_rename(&o, &nn);
            }
            let mut out = res;
            out["applied"] = json!(n);
            return out;
        }
        res
    }

    fn delete_record(&self, name: &str) -> Value {
        let op = Op::Delete { name: name.to_string() };
        self.vault_mutate(move |v, crit| Self::apply_op(v, crit, op))
    }

    fn first_run(&self, old_pin: &str, new_pin: &str, serial: Option<u32>) -> Value {
        if new_pin.len() < 6 || new_pin.len() > 8 {
            return json!({"ok": false, "error": "PIN — от 6 до 8 цифр"});
        }
        let run = |yk: &mut yubikey::YubiKey| -> anyhow::Result<(String, Option<String>, bool)> {
            // Неверный текущий PIN — САМОЕ опасное место мастера: каждая
            // попытка тратит одну из трёх, и три прогона запирают ключ
            // насмерть (если PUK тоже исчерпан — только полный сброс PIV).
            // Ровно так был потерян стендовый ключ 87654321: интерфейс
            // подставлял заводской PIN, не спрашивая, а он уже не был
            // заводским. Поэтому здесь — не «ошибка», а предупреждение с
            // числом оставшихся попыток и прямым «не повторяйте вслепую».
            yk.change_pin(old_pin.as_bytes(), new_pin.as_bytes())
                .map_err(|e| match e {
                    yubikey::Error::WrongPin { tries } => anyhow::anyhow!(
                        "{}",
                        crate::f2!(
                            "Текущий PIN не подошёл. ОСТАЛОСЬ ПОПЫТОК: {tries}. \
                             Когда они кончатся, ключ запрётся, и открыть его \
                             можно будет только PUK — а если и он исчерпан, то \
                             лишь полным сбросом PIV, стирающим ключи слотов. \
                             НЕ ПОДБИРАЙТЕ вслепую: вспомните PIN или \
                             остановитесь.",
                            "The current PIN was not accepted. ATTEMPTS LEFT: {tries}. \
                             When they run out the key locks, and only the PUK \
                             will open it — and if that is exhausted too, only a \
                             full PIV reset, which wipes the slot keys. \
                             DO NOT GUESS blindly: recall the PIN or stop."
                        )
                    ),
                    yubikey::Error::PinLocked => anyhow::anyhow!(
                        "{}",
                        t2(
                            "Ключ заперт: попытки PIN исчерпаны. Разблокировать \
                             можно PUK; если исчерпан и он — только полный сброс \
                             PIV, он стирает ключи из слотов. Vault при этом не \
                             теряется: он есть на резервном ключе и в копии, \
                             которую открывает резервный код.",
                            "The key is locked: the PIN attempts are exhausted. The PUK \
                             can unlock it; if that is exhausted too, only a full PIV \
                             reset will, and it wipes the slot keys. The vault is not \
                             lost by that: it lives on the backup key and in the copy \
                             the recovery code opens."
                        )
                    ),
                    other => anyhow::anyhow!("{}", crate::f2!("смена PIN: {other}", "changing the PIN: {other}")),
                })?;
            yk.verify_pin(new_pin.as_bytes())
                .map_err(|e| anyhow::anyhow!("{}", crate::f2!("новый PIN не принялся: {e}", "the new PIN was not accepted: {e}")))?;

            // PUK: случайные 8 цифр. Наружу уходит один раз, на бумагу.
            let puk: String = {
                use rand::Rng;
                let mut r = rand::thread_rng();
                (0..8).map(|_| char::from(b'0' + r.gen_range(0..10))).collect()
            };
            let puk_note = match yk.change_puk(b"12345678", puk.as_bytes()) {
                Ok(()) => None,
                Err(yubikey::Error::PinLocked) => Some(
                    "Ваш PIN сменён и работает — с ним всё в порядке. \
                     Не сменился PUK: это ДРУГОЙ код, запасной, им \
                     разблокируют ключ после трёх неверных PIN. Сейчас он \
                     заблокирован (три неверные попытки были раньше). \
                     Повторять мастер бессмысленно — ситуацию это не \
                     изменит. Ключ работает как обычно; PUK вернёт только \
                     полный сброс PIV, а он стирает ключи из слотов."
                        .to_string(),
                ),
                Err(yubikey::Error::WrongPin { tries }) => Some(format!(
                    "Ваш PIN сменён и работает — с ним всё в порядке. \
                     Не сменился PUK: это ДРУГОЙ код, запасной. Он уже был \
                     изменён раньше, а текущего мы не знаем. \
                     НЕ ЗАПУСКАЙТЕ МАСТЕР ПОВТОРНО: каждая попытка тратит \
                     одну из оставшихся ({tries}), а когда они кончатся, \
                     PUK заблокируется навсегда."
                )),
                Err(e) => Some(format!(
                    "Ваш PIN сменён и работает. PUK сменить не удалось \
                     (код ошибки: {e}). Повторять мастер не нужно — \
                     попытки PUK ограничены тремя."
                )),
            };

            // Management: случайный, в PIN-защищённый объект карты.
            // Осечка здесь тоже не должна отменять уже сменённый PIN.
            let mgm_ok = provision::mgm_key(yk)
                .and_then(|cur| {
                    yk.authenticate(cur)?;
                    yubikey::MgmKey::generate().set_protected(yk)?;
                    Ok(())
                })
                .is_ok();
            Ok((puk, puk_note, mgm_ok))
        };
        let res = match serial {
            Some(sn) => crate::backup::open_target(sn).and_then(|mut g| run(g.get())),
            None => card::with(run),
        };
        match res {
            Ok((puk, puk_note, mgm_ok)) => {
                if mgm_ok && puk_note.is_none() {
                    if let State::Unlocked { factory, serial: cur, .. } =
                        &mut *self.state.lock().unwrap()
                    {
                        if creds_touch_current(serial, cur) {
                            *factory = false;
                        }
                    }
                }
                json!({
                    "ok": true,
                    // PUK показываем ТОЛЬКО когда он реально сменён:
                    // иначе человек перепишет на бумагу число, которое
                    // ничего не открывает.
                    "puk": if puk_note.is_none() { Some(puk) } else { None },
                    "pin_changed": true,
                    "puk_changed": puk_note.is_none(),
                    "mgm_changed": mgm_ok,
                    "note": puk_note,
                })
            }
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    /// Смена PIN на УЖЕ настроенном ключе: старый → новый.
    ///
    /// Отдельно от `first_run` намеренно. Тот меняет заводскую тройку
    /// PIN+PUK+mgmt разом и выдаёт новый PUK на бумагу; здесь ключ уже
    /// настроен, PUK и mgmt у него свои — трогать их нельзя, человек
    /// просит поменять ровно PIN.
    ///
    /// Vault смена не задевает: ключи шифрования обёрнуты ECDH на
    /// слоте 9D, PIN лишь разрешает слотом пользоваться. Сессия демона
    /// остаётся живой — новый PIN проверяем тут же, на этой же карте.
    fn change_pin(
        &self,
        old_pin: &str,
        new_pin: &str,
        serial: Option<u32>,
        rt_target: Option<&str>,
    ) -> Value {
        if old_pin == new_pin {
            return json!({"ok": false, "error": t2("новый PIN совпадает со старым", "the new PIN is the same as the old one")});
        }
        // Требования к PIN у железок РАЗНЫЕ, и подгонять одну под другую
        // нельзя. PIV: 6–8 цифр — это ограничение стандарта. Рутокен:
        // 6–249 любых символов, и урезать его до восьми цифр значило бы
        // ослабить токен ради единообразия текста на экране.
        // Токен адресуется либо явно (мастер настраивает ВТОРУЮ железку),
        // либо рабочей настройкой.
        let rt = rt_target.map(str::to_string).or_else(primary_rt);
        if rt_target.is_some() || (serial.is_none() && primary_device() == crate::device::Kind::Rt) {
            if !(4..=8).contains(&new_pin.chars().count()) || !new_pin.bytes().all(|b| b.is_ascii_digit()) {
                return json!({"ok": false, "error": t2("PIN Рутокена — от 4 до 8 цифр", "the token PIN is 4 to 8 digits")});
            }
            return match crate::rtcard::set_pin(rt.as_deref(), old_pin, new_pin) {
                Ok(serial) => {
                    // Метку «коды ещё заводские» снимаем ТОЛЬКО с той
                    // железки, у которой PIN и правда сменён: успех над
                    // одним устройством ничего не говорит про другое.
                    if let State::Unlocked { factory, serial: cur, device, .. } =
                        &mut *self.state.lock().unwrap()
                    {
                        if *device == crate::device::Kind::Rt && *cur == serial {
                            *factory = false;
                        }
                    }
                    json!({"ok": true, "serial": serial})
                }
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            };
        }
        if new_pin.len() < 6 || new_pin.len() > 8 || !new_pin.bytes().all(|b| b.is_ascii_digit()) {
            return json!({"ok": false, "error": "PIN — от 6 до 8 цифр"});
        }
        let run = |yk: &mut yubikey::YubiKey| -> anyhow::Result<()> {
            // То же самое опасное место, что в мастере первого запуска:
            // неверный текущий PIN тратит одну попытку из трёх. Поэтому
            // не «ошибка», а предупреждение с числом оставшихся и прямым
            // «не подбирайте вслепую».
            yk.change_pin(old_pin.as_bytes(), new_pin.as_bytes()).map_err(|e| match e {
                yubikey::Error::WrongPin { tries } => anyhow::anyhow!(
                    "{}",
                    crate::f2!(
                        "Текущий PIN не подошёл. ОСТАЛОСЬ ПОПЫТОК: {tries}. \
                         Когда они кончатся, ключ запрётся, и открыть его можно \
                         будет только PUK. НЕ ПОДБИРАЙТЕ вслепую: вспомните PIN \
                         или остановитесь.",
                        "The current PIN was not accepted. ATTEMPTS LEFT: {tries}. \
                         When they run out the key locks, and only the PUK will \
                         open it. DO NOT GUESS blindly: recall the PIN or stop."
                    )
                ),
                yubikey::Error::PinLocked => anyhow::anyhow!(
                    "{}",
                    t2(
                        "Ключ заперт: попытки PIN исчерпаны. Разблокировать можно \
                         PUK; если исчерпан и он — только полным сбросом PIV.",
                        "The key is locked: the PIN attempts are exhausted. The PUK \
                         can unlock it; if that is exhausted too, only a full PIV reset."
                    )
                ),
                other => anyhow::anyhow!("{}", crate::f2!("смена PIN: {other}", "changing the PIN: {other}")),
            })?;
            // Проверяем новый ТУТ ЖЕ: «сменили» без проверки — обещание,
            // а человек уйдёт с ключом, который может не открыться.
            yk.verify_pin(new_pin.as_bytes())
                .map_err(|e| anyhow::anyhow!("{}", crate::f2!("новый PIN не принялся: {e}", "the new PIN was not accepted: {e}")))?;
            Ok(())
        };
        let res = match serial {
            Some(sn) => crate::backup::open_target(sn).and_then(|mut g| run(g.get())),
            None => card::with(run),
        };
        match res {
            Ok(()) => json!({"ok": true}),
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    /// Завести получателя-фразу: развернуть оба DEK картой, обернуть их
    /// ключом из фразы, дописать в заголовок v3 и сохранить копию Vault
    /// ВНЕ ключа. На вход — уже сгенерированная и проверенная фраза.
    fn add_recovery(&self, phrase: &str) -> Value {
        if crate::recovery::validate(phrase).is_err() {
            return json!({"ok": false, "error": t2("слова резервного кода не из списка", "the recovery code words are not from the list")});
        }
        if matches!(&*self.state.lock().unwrap(), State::Locked) {
            return locked();
        }
        // Разворот критичного DEK — касание: поднимаем сцену в окне.
        let _touch = Touching::begin();
        let res = self.card_9d_resilient(|d| {
            let (dek_n, dek_c) = d.deks()?;
            let (salt, rn, rnw, rc, rcw) =
                crate::recovery::wrap_deks(phrase, &dek_n, &dek_c)?;
            d.set_recovery(Some(crate::vault::Recovery {
                salt: salt.to_vec(),
                n_nonce: rn, n_wrapped: rnw, c_nonce: rc, c_wrapped: rcw,
            }))
        });
        match res {
            Ok(()) => {
                self.has_recovery.store(true, std::sync::atomic::Ordering::Relaxed);
                json!({"ok": true})
            }
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    fn vault_export_full(&self, path: &str, phrase: Option<String>) -> Value {
        // Все секреты, включая критичные, — файлом. Только окну: любой
        // локальный процесс (в том числе код, который модель запустила
        // через xfloat_run) иначе получал бы файл и фразу по сокету.
        if let Err(v) = owner_window_only() {
            return v;
        }
        let phrase: Zeroizing<String> = match phrase {
            Some(p) if !p.trim().is_empty() => {
                if crate::recovery::validate(&p).is_err() {
                    return json!({"ok": false, "error": t2("резервный код не из списка слов", "the recovery code words are not from the list")});
                }
                Zeroizing::new(p)
            }
            _ => match crate::share::new_phrase() {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
            },
        };
        let records: Vec<crate::vault::Record> = match &*self.state.lock().unwrap() {
            State::Locked => return locked(),
            State::Unlocked { vault, .. } => vault.records.clone(),
        };
        let _touch = Touching::begin();
        let why = crate::f2!("ПОЛНЫЙ экспорт всех секретов → {path}: подтвердите PIN",
                             "FULL export of every secret → {path}: confirm PIN");
        let full = self.card_9d_resilient_why(&why, |d| {
            let (_n, dek_c) = d.deks()?;
            let mut out = Vec::with_capacity(records.len());
            for r in &records {
                let secret = if r.tier == "crit" {
                    match &r.sealed {
                        Some(s) => s.open(&dek_c, &r.name)?.to_string(),
                        None => r.secret.clone(),
                    }
                } else {
                    r.secret.clone()
                };
                let blob_b64 = match &r.blob {
                    Some(b) => b.open(&dek_c, &format!("{}/blob", r.name))?.to_string(),
                    None => String::new(),
                };
                out.push(crate::share::FullRec {
                    name: r.name.clone(), category: r.category.clone(), tag: r.tag.clone(),
                    tier: r.tier.clone(), auth: r.auth.clone(), username: r.username.clone(),
                    addr: r.addr.clone(), desc: r.desc.clone(), note: r.note.clone(),
                    secret, totp: r.totp.clone(), passkey: r.passkey.clone(), blob_b64,
                });
            }
            Ok(out)
        });
        let full = match full {
            Ok(f) => f,
            Err(e) => return self.denied_or_err(e, "экспорт волта"),
        };
        let n = full.len();
        let bytes = match crate::share::encode_full(full, phrase.as_str(), Self::now_secs()) {
            Ok(b) => b,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        // Файл 0600 — в нём все секреты (под фразой, но право строгое).
        use crate::plat::fs::OpenOptionsExt as _;
        use std::io::Write as _;
        let w = std::fs::OpenOptions::new()
            .create(true).truncate(true).write(true).mode(0o600).open(path)
            .and_then(|mut f| f.write_all(&bytes));
        match w {
            // Фраза уходит окну ОДИН раз — показать и дать скопировать.
            Ok(()) => json!({"ok": true, "records": n, "phrase": phrase.as_str()}),
            Err(e) => json!({"ok": false, "error": format!("запись файла: {e}")}),
        }
    }

    /// Читаемый экспорт: логины ОТКРЫТЫМ текстом в CSV или Bitwarden JSON.
    /// Фразы не требует — файл ничем не закрыт (громкое предупреждение в
    /// окне). Одно касание разворачивает критичные секреты; наружу уходит
    /// открытый файл, поэтому право 0600, а окно советует удалить его.
    fn vault_export_open(&self, path: &str, format: &str) -> Value {
        if let Err(v) = owner_window_only() {
            return v;
        }
        let records: Vec<crate::vault::Record> = match &*self.state.lock().unwrap() {
            State::Locked => return locked(),
            State::Unlocked { vault, .. } => vault.records.clone(),
        };
        // Разворот критичного DEK — касание: поднимаем сцену в окне.
        let _touch = Touching::begin();
        // Веер: плоская запись → один логин; v2-карточка → по логину на
        // КАЖДЫЙ парольный доступ. Только логины — ssh-ключи, сертификаты,
        // файлы и пасскеи в CSV/BW-логин не ложатся и остаются в шифрованном
        // экспорте (фильтр per-record/per-access внутри fan_out).
        let why = crate::f2!("ОТКРЫТЫЙ экспорт логинов и паролей → {path}: подтвердите PIN",
                             "PLAIN-TEXT export of logins and passwords → {path}: confirm PIN");
        let recs = self.card_9d_resilient_why(&why, |d| {
            let (_n, dek_c) = d.deks()?;
            crate::openexport::fan_out(&records, &dek_c)
        });
        let recs = match recs {
            Ok(v) => v,
            Err(e) => return self.denied_or_err(e, "читаемый экспорт"),
        };
        let n = recs.len();
        let body = match format {
            "bwjson" => crate::openexport::to_bw_json(&recs),
            _ => crate::openexport::to_csv(&recs), // csv по умолчанию
        };
        use std::io::Write as _;
        use crate::plat::fs::OpenOptionsExt as _;
        let w = std::fs::OpenOptions::new()
            .create(true).truncate(true).write(true).mode(0o600).open(path)
            .and_then(|mut f| f.write_all(body.as_bytes()));
        match w {
            Ok(()) => json!({"ok": true, "records": n}),
            Err(e) => json!({"ok": false, "error": format!("запись файла: {e}")}),
        }
    }

    /// Здоровье паролей: слабые (zxcvbn), повторы (SHA-256) и, по выбору,
    /// утечки (HIBP k-анонимность). Считается на открытом волте; наружу
    /// уходят только вердикты — сами пароли службу не покидают.
    ///
    /// Касание нужно ТОЛЬКО если среди паролей есть критичные (их секрет
    /// под некэшируемым DEK). Нет критичных паролей — проверка без касания.
    fn vault_health(&self, hibp: bool) -> Value {
        let records: Vec<crate::vault::Record> = match &*self.state.lock().unwrap() {
            State::Locked => return locked(),
            State::Unlocked { vault, .. } => vault.records.clone(),
        };
        // Фильтр записей-паролей, детект критичных и сбор (имя, пароль) —
        // в pwhealth, чтобы прогонять их тестом без железа (синтетический
        // dek), а не только через живой сокет.
        let pws = if crate::pwhealth::needs_touch(&records) {
            // Есть критичные пароли — их секрет под некэшируемым DEK:
            // одно касание разворачивает, дальше всё в памяти. Флаг
            // Touching поднимает сцену касания в окне на время разворота.
            let _touch = Touching::begin();
            match self.card_9d_resilient(|d| {
                let (_n, dek_c) = d.deks()?;
                crate::pwhealth::collect_passwords(&records, Some(&dek_c))
            }) {
                Ok(v) => v,
                Err(e) => return self.denied_or_err(e, "проверка паролей"),
            }
        } else {
            match crate::pwhealth::collect_passwords(&records, None) {
                Ok(v) => v,
                Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
            }
        };
        let rep = crate::pwhealth::analyze(&pws, hibp);
        json!({ "ok": true, "report": rep })
    }

    /// Принять полный экспорт под фразой: записи → в текущий Vault.
    /// Занятое имя ПРОПУСКАЕТСЯ (не затираем существующее вслепую) —
    /// отчёт говорит, сколько добавлено и сколько пропущено.
    fn vault_import_full(&self, path: &str, phrase: &str) -> Value {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => return json!({"ok": false, "error": format!("файл экспорта не читается: {e}")}),
        };
        let recs = match crate::share::decode_full(&bytes, phrase) {
            Ok(r) => r,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        // Занятые имена считаем ДО транзакции: move-замыкание получило бы
        // свою копию счётчика, и наружу пропуски не вышли бы.
        let existing: std::collections::HashSet<String> =
            match &*self.state.lock().unwrap() {
                State::Locked => return locked(),
                State::Unlocked { vault, .. } =>
                    vault.records.iter().map(|r| r.name.clone()).collect(),
            };
        let total = recs.len();
        let fresh: Vec<crate::share::FullRec> =
            recs.into_iter().filter(|fr| !existing.contains(&fr.name)).collect();
        let added = fresh.len();
        let skipped = total - added;
        let res = self.vault_mutate(move |v, crit| {
            for fr in fresh {
                let mut r = crate::vault::Record {
                    mtime: 0,
                    name: fr.name, category: fr.category, tag: fr.tag,
                    tier: if fr.tier.is_empty() { "norm".into() } else { fr.tier },
                    auth: fr.auth, secret: String::new(), sealed: None,
                    username: fr.username, addr: fr.addr, desc: fr.desc, note: fr.note,
                    changed: Self::now_secs(),
                    verified: 0,
                    prev_secret: None, prev_sealed: None, prev_changed: 0,
                    totp: fr.totp, passkey: fr.passkey, blob: None,
                    creds: Vec::new(), primary: String::new(),
                };
                // Секрет — по уровню записи (crit → второй слой под крит-DEK).
                Self::seal_secret(&mut r, &fr.secret, crit)?;
                // Файл ЭЦП — всегда под критичным DEK.
                if !fr.blob_b64.is_empty() {
                    r.blob = Some(crate::vault::Sealed::seal(crit.dek()?, &fr.blob_b64, &format!("{}/blob", r.name))
                        .map_err(|e| e.to_string())?);
                }
                v.unbury(&r.name);
                v.records.push(r);
            }
            Ok(())
        });
        if res.get("ok") == Some(&Value::Bool(true)) {
            json!({"ok": true, "added": added, "skipped": skipped})
        } else {
            res
        }
    }

    /// Отказ присутствия → человеко-читаемо; иначе строка ошибки.
    fn denied_or_err(&self, e: anyhow::Error, _what: &str) -> Value {
        json!({"ok": false, "error": format!("{e:#}")})
    }

    fn verify_recovery(&self, phrase: &str) -> Value {
        let res = (|| -> Result<usize> {
            let backup = std::fs::read(crate::recovery::backup_path())
                .context(t2("копия Vault вне ключа не найдена", "the off-key copy of the vault was not found"))?;
            // Заголовок берём с карты (он и в копии не лежит — только чанки).
            let rec = crate::device::with(|d| {
                d.recovery()?
                    .ok_or_else(|| anyhow::anyhow!("{}", t2("у ключа нет получателя-фразы", "the device has no phrase recipient")))
            })?;
            let dek_n = crate::recovery::open_dek(
                phrase, &rec.salt, crate::wrap::Tier::Norm, &rec.n_nonce, &rec.n_wrapped)?;
            let v = Vault::open(&dek_n, &backup)?;
            Ok(v.records.len())
        })();
        match res {
            Ok(n) => json!({"ok": true, "records": n}),
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    /// Ключи в портах — кандидаты в резервные. Открытие мгновенное и с
    /// LeaveCard (см. backup.rs), PIN не нужен. Текущий ключ помечается.
    /// Токены в портах — отдельным процессом (`rutoken --json`).
    /// Библиотеки нет — пустой список, а не ошибка: остальная программа
    /// от этого не должна перестать работать.
    fn rutoken_tokens(&self) -> Vec<Value> {
        let exe = std::env::current_exe().unwrap_or_default();
        let Ok(o) = std::process::Command::new(exe).args(["rutoken", "--json"]).output() else {
            return Vec::new();
        };
        if !o.status.success() {
            static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
                let code = o.status.code().map(|c| format!("0x{:08X}", c as u32)).unwrap_or_else(|| "?".into());
                eprintln!(
                    "разведка Рутокена упала (код {code}): {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                );
            }
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&o.stdout);
        text.lines()
            .rev()
            .find(|l| l.trim_start().starts_with('{'))
            .and_then(|l| serde_json::from_str::<Value>(l).ok())
            .and_then(|v| v.get("tokens").and_then(Value::as_array).cloned())
            .unwrap_or_default()
    }

    fn backup_targets(&self) -> Value {
        let current = match &*self.state.lock().unwrap() {
            State::Unlocked { serial, .. } => serial.clone(),
            State::Locked => String::new(),
        };
        // Свежесть: когда этот резерв сводили с Vault и не отстал ли он.
        // «Отстал» = Vault менялся ПОЗЖЕ последнего слияния. Про ключ,
        // о котором отметки нет, честно молчим (synced 0), а не врём
        // «свежий»: неизвестное состояние — не то же, что хорошее.
        let (vault_changed, synced) = backups_load();
        // Известные резервы — ОТДЕЛЬНО от воткнутых: предупреждение
        // «резерв отстал» нужно видеть именно тогда, когда ключа нет
        // в порту. Список воткнутых для этого не годится.
        let known: Vec<Value> = synced
            .iter()
            .filter(|(k, _)| **k != current)
            .map(|(k, at)| json!({
                "serial": k, "synced": at, "stale": *at < vault_changed,
            }))
            .collect();
        // Серийник открытой сессии: у ЭТОГО ключа ничего, что трогает
        // состояние безопасности карты, не спрашиваем — оно сбросило бы
        // проверку PIN. Что знаем о нём сами, подставим ниже.
        let cur_serial = current.parse::<u32>().ok();
        let (cur_factory, cur_kind) = match &*self.state.lock().unwrap() {
            State::Unlocked { factory, device, .. } => (Some(*factory), *device),
            State::Locked => (None, primary_device()),
        };
        // Слоты своего ключа спрашиваем у ЖИВОЙ сессии — она уже открыта,
        // второго соединения не нужно. Спрашиваем ТОЛЬКО когда сессия и
        // правда на ключе: у токена слотов PIV нет, а card::with открыл
        // бы соединение с чужой железкой, до которой нам сейчас дела нет.
        let cur_slots = if crate::device::preferred() == crate::device::Kind::Yubi {
            card::with(|yk| {
                Ok((
                    yubikey::piv::metadata(yk, crate::token::SLOT_VAULT).is_ok(),
                    yubikey::piv::metadata(yk, crate::token::SLOT_SSH).is_ok(),
                ))
            })
            .ok()
        } else {
            None
        };
        // Токены в портах — тем же отдельным процессом, что и разведка:
        // вендорской библиотеке в демоне не место. Без библиотеки список
        // не пропадает совсем — считыватели видно и по имени, — но
        // серийник и «есть ли здесь Vault» знает только она.
        let tokens: Vec<Value> = self
            .rutoken_tokens()
            .into_iter()
            .map(|t| {
                let key = t.get("serial").and_then(Value::as_str).unwrap_or_default().to_string();
                let mine = key == current && cur_kind == crate::device::Kind::Rt;
                let at = synced.get(&key).copied().unwrap_or(0);
                json!({
                    "serial": key,
                    "device": "rutoken",
                    "model": t.get("model").cloned().unwrap_or(Value::Null),
                    "fw": t.get("fw").cloned().unwrap_or(Value::Null),
                    "slot": t.get("slot").cloned().unwrap_or(Value::Null),
                    "has_vault": t.get("has_vault").cloned().unwrap_or(json!(false)),
                    // Чем закрыт ключ Vault на этом токене — читается
                    // без PIN, как и у ключа.
                    "curve": t.get("curve").cloned().unwrap_or(Value::Null),
                    "bits": t.get("bits").cloned().unwrap_or(Value::Null),
                    "at_ceiling": t.get("at_ceiling").cloned().unwrap_or(json!(true)),
                    // Память токена: у зеркала Vault здесь потолок, и
                    // человеку полезно видеть, сколько ещё есть.
                    "mem_free": t.get("mem_free").cloned().unwrap_or(Value::Null),
                    "mem_total": t.get("mem_total").cloned().unwrap_or(Value::Null),
                    // Границы PIN — слова самого токена: окно по ним
                    // подсказывает, какой новый PIN он примет.
                    "pin_min": t.get("pin_min").cloned().unwrap_or(Value::Null),
                    "pin_max": t.get("pin_max").cloned().unwrap_or(Value::Null),
                    "current": mine,
                    "synced": at,
                    "stale": !mine && at > 0 && at < vault_changed,
                    // Про заводской PIN токена без входа сказать нечего:
                    // спросить — значит потратить попытку. Знаем только
                    // про свой, из разблокировки.
                    "factory": if mine { cur_factory } else { None },
                })
            })
            .collect();
        match crate::backup::list_cards(cur_serial) {
            Ok(cards) => json!({"ok": true, "vault_changed": vault_changed,
              "known": known,
              "tokens": tokens,
              "cards": cards.iter().map(|c| {
                let key = c.serial.to_string();
                let mine = c.serial.to_string() == current;
                let at = synced.get(&key).copied().unwrap_or(0);
                json!({
                    "serial": key, "fw": c.version,
                    "has_vault": c.has_vault,
                    "current": mine,
                    "synced": at,
                    "stale": !mine && at > 0 && at < vault_changed,
                    // Состояние железки целиком — карточке нужно всё
                    // разом, иначе она спрашивала бы это пятью запросами
                    // и каждый лез бы к карте.
                    "pin_retries": c.pin_retries,
                    // Чем закрыт ключ Vault и сколько это бит. Пусто —
                    // Vault на железке нет.
                    "curve": c.curve.map(|x| x.name()),
                    "bits": c.curve.map(|x| x.bits()),
                    "at_ceiling": c.curve.map(|x| x == crate::provision::vault_curve()),
                    // Про свой ключ отвечаем тем, что узнали при
                    // разблокировке, — лезть за этим на карту нельзя.
                    "factory": if mine { cur_factory } else { c.mgm_factory },
                    "slot_vault": if mine { cur_slots.map(|s| s.0) } else { c.slot_vault },
                    "slot_ssh": if mine { cur_slots.map(|s| s.1) } else { c.slot_ssh },
                })
            }).collect::<Vec<_>>(),
              // Считыватели, за которыми не YubiKey: прятать их нечестно —
              // человек видит железку в порту, а программа молчит.
              "others": crate::backup::other_readers()}),
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    /// Подготовить резервный ключ: развернуть оба DEK основной сессией,
    /// обернуть их под 9D второго ключа, записать Vault (зеркало) или
    /// только обёртку. Получатель-фраза копируется как есть.
    fn add_backup_key(&self, req: &Value) -> Value {
        // Резервом может быть и ключ, и токен: семья держится на общих
        // DEK, а не на породе железки (ARCHITECTURE §7). Вид берём из
        // запроса; по умолчанию — ключ, как было до Рутокена.
        let kind = req
            .get("device")
            .and_then(Value::as_str)
            .and_then(crate::device::Kind::parse)
            .unwrap_or(crate::device::Kind::Yubi);
        let target = req
            .get("serial")
            .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string())));
        let Some(target) = target else {
            return json!({"ok": false, "error": "нужен serial резервного ключа"});
        };
        let (main_serial, main_kind) = match &*self.state.lock().unwrap() {
            State::Unlocked { serial, device, .. } => (serial.clone(), *device),
            State::Locked => return locked(),
        };
        // Сам себе резервом быть нельзя — и это ловится ДО того, как мы
        // начнём писать: иначе Vault затёрся бы своей же копией.
        if kind == main_kind && target == main_serial {
            return json!({"ok": false,
                "error": format!("это тот же ключ {main_serial} — резервным должен быть другой")});
        }
        let main_u32 = main_serial.parse::<u32>().unwrap_or(0);
        let target_u32 = target.parse::<u32>().ok();
        if kind == crate::device::Kind::Yubi && target_u32.is_none() {
            return json!({"ok": false, "error": t2("серийник ключа — число", "the key serial is a number")});
        }
        let mirror = req.get("mirror").and_then(Value::as_bool).unwrap_or(true);
        let touch = req.get("touch").and_then(Value::as_bool).unwrap_or(false);
        let force = req.get("force").and_then(Value::as_bool).unwrap_or(false);
        let pin_target = req.get("pin_target").and_then(Value::as_str).map(str::to_string);

        let res = self.card_9d_resilient(|d| {
            let (dek_n, dek_c) = d.deks()?;
            let recovery = d.recovery()?;
            let blob = d.blob()?;
            let plan = crate::backup::Plan {
                dek_n: &dek_n,
                dek_c: &dek_c,
                recovery,
                blob: if mirror { Some(&blob) } else { None },
                touch,
                force,
                pin: pin_target.as_deref(),
            };
            match kind {
                crate::device::Kind::Yubi => {
                    let (sn, chunks) =
                        crate::backup::provision_target(main_u32, target_u32.unwrap_or(0), &plan)?;
                    Ok((sn.to_string(), chunks))
                }
                crate::device::Kind::Rt => crate::backup::provision_rt_target(&target, &plan),
            }
        });
        match res {
            Ok((serial, chunks)) => {
                // Резерв только что получил текущий Vault — он свежий.
                backups_stamp_key_str(&serial);
                json!({"ok": true, "serial": serial, "device": kind.as_str(),
                    "mirror": mirror, "chunks": chunks})
            }
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    /// Перевыпуск ключей шифрования Vault — ответ на потерю ключа.
    ///
    /// Что делает: новые DEK, весь Vault перешифрован под них (включая
    /// второй слой критичных записей, откаты ротации и файлы ЭЦП), обёртки
    /// заведены заново под 9D нашего ключа и под резервный код. Слот 9D
    /// НЕ пересоздаётся — иначе рассыпались бы и уцелевшие резервы;
    /// достаточно того, что утраченный ключ несёт обёртки СТАРЫХ DEK и к
    /// новому шифротексту они не подходят.
    ///
    /// Чего это НЕ делает, и врать об этом нельзя: снимок Vault, лежащий
    /// на потерянном ключе, читается его PIN'ом навсегда — чужую железку
    /// мы не сотрём. Все секреты, что были в снимке, надо считать утёкшими
    /// и менять на самих сервисах. Перевыпуск закрывает будущее, не прошлое.
    fn rekey(&self, req: &Value) -> Value {
        if matches!(&*self.state.lock().unwrap(), State::Locked) {
            return locked();
        }
        let lost = req
            .get("lost")
            .and_then(|v| {
                v.as_str()
                    .map(str::to_string)
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            })
            .filter(|s| !s.is_empty());
        // Фраза — полноценный ключ от Vault. Своя копия живёт в
        // зануляемой строке: в разобранном JSON она и так лежит открытой
        // (принятый класс риска локального сокета), но плодить ещё один
        // незануляемый экземпляр незачем.
        let phrase: Option<Zeroizing<String>> = req
            .get("phrase")
            .and_then(Value::as_str)
            .map(|s| Zeroizing::new(s.to_string()));

        // Есть ли получатель-фраза — узнаём ДО тяжёлой работы: без фразы
        // её не перевыпустить, и молча её потерять нельзя.
        let has_recovery = match crate::device::with(|d| Ok(d.recovery()?.is_some())) {
            Ok(b) => b,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        if has_recovery && phrase.is_none() {
            return json!({"ok": false, "need": "phrase",
                "error": t2("у Vault есть резервный код — введите его, иначе восстановление по нему перестанет работать", "the vault has a recovery code — enter it, otherwise recovery by it stops working")});
        }
        if let Some(p) = &phrase {
            if let Err(e) = crate::recovery::validate(p) {
                return json!({"ok": false, "error": format!("{e:#}")});
            }
        }

        let res = self.card_9d_resilient(|d| {
            let (old_n, old_c) = d.deks()?;
            let cur_recovery = d.recovery()?;

            // Фраза обязана открывать ТЕКУЩИЙ Vault. Иначе человек введёт
            // не ту бумажку, мы заведём получателя под неё, и настоящая
            // фраза перестанет работать — тихая потеря восстановления.
            if let (Some(rec), Some(p)) = (&cur_recovery, &phrase) {
                let by_phrase = crate::recovery::open_dek(
                    p, &rec.salt, crate::wrap::Tier::Norm, &rec.n_nonce, &rec.n_wrapped)
                    .map_err(|_| anyhow::anyhow!("{}", t2("резервный код не подходит к этому Vault", "the recovery code does not fit this vault")))?;
                if by_phrase.as_ref() != old_n.as_ref() {
                    anyhow::bail!("{}", t2("резервный код не подходит к этому Vault", "the recovery code does not fit this vault"));
                }
            }

            let mut v = Vault::open(&old_n, &d.blob()?)?;

            let mut new_n = Zeroizing::new([0u8; 32]);
            let mut new_c = Zeroizing::new([0u8; 32]);
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), new_n.as_mut());
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), new_c.as_mut());

            // Второй слой критичных записей живёт под ОТДЕЛЬНЫМ ключом —
            // его надо перешифровать поимённо, с теми же AAD, иначе после
            // перевыпуска критичные записи и .p12 стали бы нечитаемы.
            for r in &mut v.records {
                let name = r.name.clone();
                if let Some(s) = &r.sealed {
                    let plain = s.open(&old_c, &name)?;
                    r.sealed = Some(crate::vault::Sealed::seal(&new_c, &plain, &name)?);
                }
                if let Some(s) = &r.prev_sealed {
                    let plain = s.open(&old_c, &name)?;
                    r.prev_sealed = Some(crate::vault::Sealed::seal(&new_c, &plain, &name)?);
                }
                if let Some(s) = &r.blob {
                    let aad = format!("{name}/blob");
                    let plain = s.open(&old_c, &aad)?;
                    r.blob = Some(crate::vault::Sealed::seal(&new_c, &plain, &aad)?);
                }
                // Входы карточек (v2): их критичный слой тоже под dek_c,
                // AAD = id входа. Без этого после перевыпуска критичные
                // пароли и закрытые ключи входов не открылись бы.
                for a in &mut r.creds {
                    let id = a.id.clone();
                    if let Some(s) = &a.sealed {
                        let plain = s.open(&old_c, &id)?;
                        a.sealed = Some(crate::vault::Sealed::seal(&new_c, &plain, &id)?);
                    }
                    if let Some(s) = &a.prev_sealed {
                        let plain = s.open(&old_c, &id)?;
                        a.prev_sealed = Some(crate::vault::Sealed::seal(&new_c, &plain, &id)?);
                    }
                    if let Some(s) = &a.sshkey_sealed {
                        let aad = format!("{id}/sshkey");
                        let plain = s.open(&old_c, &aad)?;
                        a.sshkey_sealed = Some(crate::vault::Sealed::seal(&new_c, &plain, &aad)?);
                    }
                }
            }

            let recovery = match (&cur_recovery, &phrase) {
                (Some(_), Some(p)) => {
                    let (salt, nn, nw, cn, cw) =
                        crate::recovery::wrap_deks(p, &new_n, &new_c)?;
                    Some(crate::vault::Recovery {
                        salt: salt.to_vec(),
                        n_nonce: nn,
                        n_wrapped: nw,
                        c_nonce: cn,
                        c_wrapped: cw,
                    })
                }
                _ => None,
            };

            d.rewrap(&v, &new_n, &new_c, recovery)?;
            Ok(v.records.len())
        });

        match res {
            Ok(n) => {
                // Утраченный ключ забываем: он больше не резерв, и его
                // «свежесть» показывать нельзя — он мёртв для нас.
                if let Some(s) = &lost {
                    backups_forget_key(s);
                }
                // Vault изменился целиком — уцелевшие резервы отстали и
                // требуют повторного слияния СВОИМИ ключами.
                backups_stamp_vault();
                // Черта инцидента: всё, что не менялось до этого мига,
                // лежало в снимке на утраченном ключе.
                set_incident(Self::now_secs());
                // Нерешённые конфликты держат ЧУЖИЕ записи со вторым слоем
                // под ПРЕЖНИМ критичным DEK. Принять такой конфликт после
                // перевыпуска значило бы вписать в Vault значение, которое
                // уже нечем открыть. Забываем — конфликты вернутся при
                // следующем слиянии, уже в новой семье ключей.
                self.sync_conflicts.lock().unwrap().clear();
                self.vault_dirty
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                ai_wipe();
                // Отчёт в журнал. Перевыпуск — самая тяжёлая операция над
                // Vault, и главное в ней не «сделано», а сколько
                // секретов ОСТАЛОСЬ сменить руками на самих сервисах:
                // снимок на утраченном ключе не отзывается ничем. Через
                // неделю это единственное место, где можно свериться.
                let (unrot, _) = self.rotation_state();
                crate::audit::log(
                    "rekey_report",
                    &format!("перешифровано {n} · сменить на сервисах {unrot}"),
                    &client_label(),
                    true,
                );
                json!({"ok": true, "records": n, "unrotated": unrot,
                    "lost": lost.unwrap_or_default()})
            }
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    /// Проверить резервный ключ его собственным путём — основная сессия
    /// не участвует. Непроверенный бэкап бэкапом не считается.
    fn verify_backup(&self, req: &Value) -> Value {
        let kind = req
            .get("device")
            .and_then(Value::as_str)
            .and_then(crate::device::Kind::parse)
            .unwrap_or(crate::device::Kind::Yubi);
        let serial = req
            .get("serial")
            .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string())));
        let (Some(serial), Some(pin)) = (serial, req.get("pin").and_then(Value::as_str)) else {
            return json!({"ok": false, "error": "нужны serial и pin резервного ключа"});
        };
        let res = match kind {
            crate::device::Kind::Yubi => match serial.parse::<u32>() {
                Ok(sn) => crate::backup::verify_target(sn, pin),
                Err(_) => return json!({"ok": false, "error": t2("серийник ключа — число", "the key serial is a number")}),
            },
            crate::device::Kind::Rt => crate::backup::verify_rt_target(&serial, pin),
        };
        match res {
            Ok((records, mirror)) => json!({"ok": true,
                "records": records, "mirror": mirror, "device": kind.as_str()}),
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    /// Переменные плейбука из Vault. Обычная запись — из памяти;
    /// критичная — только с PIN: каждая разворачивается через карту,
    /// то есть с касанием на боевом ключе. Без PIN — честный отказ
    /// с меткой need=pin, чтобы интерфейс знал, что спросить.
    fn playbook_vars(
        &self,
        meta_vars: &std::collections::BTreeMap<String, String>,
        pin: Option<&str>,
    ) -> Result<std::collections::BTreeMap<String, String>, Value> {
        let mut out = std::collections::BTreeMap::new();
        // Сначала обычные — под замком состояния; критичные потом,
        // отдельными походами к карте (замок к тому времени отпущен).
        let mut crits: Vec<(String, String)> = Vec::new();
        {
            let st = self.state.lock().unwrap();
            let State::Unlocked { vault, .. } = &*st else {
                return Err(locked());
            };
            for (var, rec_name) in meta_vars {
                // Не привязанная переменная НЕ передаётся вовсе: пустая
                // строка затёрла бы честный дефолт из YAML (proxy: caddy).
                if rec_name.is_empty() {
                    continue;
                }
                let Some(r) = vault.records.iter().find(|r| &r.name == rec_name) else {
                    return Err(json!({"ok": false,
                        "error": format!("переменная {var}: записи «{rec_name}» нет в Vault")}));
                };
                if r.tier == "crit" {
                    crits.push((var.clone(), rec_name.clone()));
                } else {
                    out.insert(var.clone(), r.secret.clone());
                }
            }
        }
        if !crits.is_empty() {
            let Some(pin) = pin else {
                return Err(json!({"ok": false, "need": "pin",
                    "error": t2("критичные записи в переменных: нужен PIN (и касание ключа)", "critical records among the variables: a PIN (and a touch of the key) is required")}));
            };
            for (var, rec_name) in crits {
                match provision::reveal_crit(pin, &rec_name) {
                    Ok(v) => {
                        out.insert(var, v.to_string());
                    }
                    Err(e) => {
                        return Err(json!({"ok": false,
                            "error": format!("переменная {var}: {e}")}));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Прогон плейбука. Замок Vault проверяется на разрешении переменных;
    /// сам прогон идёт без блокировок — он может занять минуты.
    /// `extra` — ответы мастера (plain-значения), `extra_records` —
    /// ответы-записи Vault; и то и другое поверх меты.
    fn playbook_run(&self, req: &Value) -> Value {
        let Some(id) = req.get("id").and_then(Value::as_str) else {
            return json!({"ok": false, "error": "нужен id"});
        };
        let check = req.get("check").and_then(Value::as_bool).unwrap_or(true);
        let meta = match crate::playbooks::get(id) {
            Ok((_, m)) => m,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        let mut wanted = meta.vars.clone();
        if let Some(extra_rec) = req.get("extra_records").and_then(Value::as_object) {
            for (k, v) in extra_rec {
                if let Some(name) = v.as_str() {
                    wanted.insert(k.clone(), name.to_string());
                }
            }
        }
        let pin = req.get("pin").and_then(Value::as_str);
        let mut vars = match self.playbook_vars(&wanted, pin) {
            Ok(v) => v,
            Err(e) => return e,
        };
        // Ответы мастера — plain-значения (не секреты): выбор прокси,
        // имя пользователя, путь. Секреты ходят только записями Vault.
        if let Some(extra) = req.get("extra").and_then(Value::as_object) {
            for (k, v) in extra {
                if let Some(s) = v.as_str() {
                    if !s.is_empty() {
                        vars.insert(k.clone(), s.to_string());
                    }
                }
            }
        }
        // Открытый ключ 9A — всегда доступен плейбукам: authorized_keys
        // новых пользователей заполняется им, вход остаётся аппаратным.
        if let Ok(line) = crate::ssh::pub_line() {
            vars.insert("agent_ssh_pub".into(), line);
        }
        // Cert из 9A для pam_pkcs11 — зарезервированная переменная, как
        // agent_ssh_pub: подставляем PEM с карты всегда (открытый cert,
        // PIN не нужен). Нет карты — просто не кладём, плейбук сам решит.
        if let Ok(pem) = crate::os_login::read_cert_pem() {
            vars.insert("card_cert".into(), pem);
        }
        match crate::playbooks::run(id, check, &vars) {
            Ok(r) => {
                // Удачное «Применить» приводит сервер к описанному —
                // жёлтая метка дрейфа обязана сняться сразу, а не ждать
                // следующей суточной сверки.
                if !check && r.ok {
                    crate::playbooks::drift_store(id, None);
                }
                json!({"ok": true, "run_ok": r.ok, "rc": r.rc,
                    "check": r.check, "tail": r.tail})
            }
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    /// Источник для пустого доступа: по id; иначе — ЕДИНСТВЕННЫЙ доступ
    /// того же вида, логина и адреса со значением.
    fn recover_pick<'a>(o: &'a crate::vault::Record, a: &crate::vault::Access) -> Option<&'a crate::vault::Access> {
        let has = |x: &crate::vault::Access| !(x.secret.is_empty() && x.sealed.is_none());
        if let Some(x) = o.creds.iter().find(|x| x.id == a.id && has(x)) {
            return Some(x);
        }
        let c: Vec<&crate::vault::Access> = o.creds.iter()
            .filter(|x| has(x) && x.kind == a.kind && x.username == a.username && x.addr == a.addr).collect();
        if c.len() == 1 { Some(c[0]) } else { None }
    }

    /// Пустые пароли доступов — из старой копии Vault. Только там, где
    /// сейчас пусто: живые значения не трогаем никогда.
    fn recover_secrets(&self, req: &Value) -> Value {
        let apply = req.get("apply").and_then(Value::as_bool) == Some(true);
        // Источник «git»: вся история синка. Для каждого пустого доступа
        // берём САМУЮ СВЕЖУЮ версию, где у него ещё был пароль, — собираем
        // из них одну «старую копию» и дальше идём общим путём.
        let (theirs, their_dek_c): (Vault, Option<Zeroizing<[u8; 32]>>) =
            if req.get("git").and_then(Value::as_bool) == Some(true) {
                let Some(cfg) = crate::gitsync::load() else {
                    return json!({"ok": false, "error": t2("синхронизация через git не настроена", "git sync is not set up")});
                };
                let token: Option<Zeroizing<String>> = if cfg.token_record.is_empty() {
                    None
                } else {
                    let st = self.state.lock().unwrap();
                    let State::Unlocked { vault, .. } = &*st else { return locked() };
                    vault.records.iter().find(|r| r.name == cfg.token_record && r.tier != "crit")
                        .map(|r| Zeroizing::new(r.secret.clone()))
                };
                let hist = match crate::gitsync::history(&cfg, token.as_ref().map(|z| z.as_str())) {
                    Ok(h) => h,
                    Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
                };
                let (n, c, _) = match self.deks_blob_resilient() {
                    Ok(x) => x,
                    Err(e) => return json!({"ok": false, "error": e}),
                };
                let mut acc = Vault { schema: 0, records: Vec::new(), graves: Vec::new(), presence_totp: None };
                for (_, bytes) in &hist {
                    let Ok(b) = crate::bundle::decode(bytes, &n) else { continue };
                    for r in b.vault.records.iter() {
                        let has = |x: &crate::vault::Access| !(x.secret.is_empty() && x.sealed.is_none());
                        let Some(pos) = acc.records.iter().position(|x| x.name == r.name) else {
                            acc.records.push(r.clone());
                            continue;
                        };
                        // Доступ без пароля в более новой версии — добираем
                        // из этой (более старой).
                        for a in r.creds.iter().filter(|a| has(a)) {
                            let have = &mut acc.records[pos];
                            let idx = have.creds.iter().position(|x| (x.id == a.id
                                || (x.kind == a.kind && x.username == a.username)) && !has(x));
                            if let Some(i) = idx {
                                have.creds[i] = a.clone();
                            } else if !have.creds.iter().any(|x| x.id == a.id) {
                                have.creds.push(a.clone());
                            }
                        }
                    }
                }
                (acc, Some(c))
            } else if req.get("file").and_then(Value::as_bool) == Some(true) {
                let blob = match std::fs::read(crate::recovery::backup_path()) {
                    Ok(b) => b,
                    Err(e) => return json!({"ok": false, "error": format!("копия вне ключа: {e}")}),
                };
                let (n, c, _) = match self.deks_blob_resilient() {
                    Ok(x) => x,
                    Err(e) => return json!({"ok": false, "error": e}),
                };
                match Vault::open(&n, &blob) {
                    Ok(v) => (v, Some(c)),
                    Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
                }
            } else {
                let serial = req.get("serial").and_then(|v| v.as_str().map(str::to_string)
                    .or_else(|| v.as_u64().map(|n| n.to_string())));
                let (Some(serial), Some(pin)) = (serial, req.get("pin").and_then(Value::as_str)) else {
                    return json!({"ok": false, "error": t2("нужны serial и pin резервного ключа или file: true",
                        "serial and pin of the backup key, or file: true, are required")});
                };
                let Ok(sn) = serial.parse::<u32>() else {
                    return json!({"ok": false, "error": t2("серийник ключа — число", "the key serial is a number")});
                };
                match crate::backup::read_target_vault(sn, pin) {
                    Ok((v, c)) => (v, Some(c)),
                    Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
                }
            };
        let empty = |a: &crate::vault::Access| a.secret.is_empty() && a.sealed.is_none();
        let mut found: Vec<Value> = Vec::new();
        let mut missing: Vec<Value> = Vec::new();
        {
            let st = self.state.lock().unwrap();
            let State::Unlocked { vault, .. } = &*st else { return locked() };
            for r in vault.records.iter() {
                for a in r.creds.iter().filter(|a| empty(a) && a.kind != "token") {
                    let src = theirs.records.iter().find(|o| o.name == r.name)
                        .and_then(|o| Self::recover_pick(o, a))
                        // Критичное значение в обычный доступ не кладём:
                        // оно стало бы читаемым без PIN.
                        .filter(|x| !(x.tier == "crit" && a.tier != "crit"));
                    let item = json!({"record": r.name, "kind": a.kind, "username": a.username});
                    if src.is_some() { found.push(item) } else { missing.push(item) }
                }
            }
        }
        if !apply || found.is_empty() {
            return json!({"ok": true, "applied": false, "found": found, "missing": missing});
        }
        let theirs_c = their_dek_c;
        let mut restored = 0usize;
        let res = self.vault_mutate(|v, crit| {
            if let Some(tc) = &theirs_c {
                if crit.dek()?.as_slice() != tc.as_ref() {
                    return Err(t2("копия из другой семьи ключей — восстановить нельзя",
                        "the copy belongs to another key family — cannot restore").to_string());
                }
            }
            for r in v.records.iter_mut() {
                let Some(o) = theirs.records.iter().find(|o| o.name == r.name) else { continue };
                for a in r.creds.iter_mut().filter(|a| a.secret.is_empty() && a.sealed.is_none() && a.kind != "token") {
                    let Some(x) = Self::recover_pick(o, a).filter(|x| !(x.tier == "crit" && a.tier != "crit"))
                    else { continue };
                    let plain: Zeroizing<String> = match &x.sealed {
                        Some(sl) => sl.open(crit.dek()?, &x.id).map_err(|e| e.to_string())?,
                        None => Zeroizing::new(x.secret.clone()),
                    };
                    if a.tier == "crit" {
                        a.sealed = Some(crate::vault::Sealed::seal(crit.dek()?, plain.as_str(), &a.id)
                            .map_err(|e| e.to_string())?);
                        a.secret.clear();
                    } else {
                        a.secret = plain.to_string();
                        a.sealed = None;
                    }
                    if a.changed == 0 {
                        a.changed = x.changed;
                    }
                    restored += 1;
                }
            }
            Ok(())
        });
        if res.get("ok") != Some(&Value::Bool(true)) {
            return res;
        }
        json!({"ok": true, "applied": true, "restored": restored, "found": found, "missing": missing})
    }

    /// Завести ключ SSH в 9A резервного YubiKey его собственным PIN.
    fn ssh_init_backup(&self, req: &Value) -> Value {
        let current = match &*self.state.lock().unwrap() {
            State::Unlocked { serial, .. } => serial.clone(),
            State::Locked => return locked(),
        };
        let serial = req
            .get("serial")
            .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string())));
        let (Some(serial), Some(pin)) = (serial, req.get("pin").and_then(Value::as_str)) else {
            return json!({"ok": false, "error": t2("нужны serial и pin резервного ключа", "the backup key serial and pin are required")});
        };
        if serial == current {
            return json!({"ok": false, "error": t2("это рабочий ключ — у него ключ SSH заводится обычным путём",
                "this is the working key — its SSH key is set up the usual way")});
        }
        let Ok(sn) = serial.parse::<u32>() else {
            return json!({"ok": false, "error": t2("серийник ключа — число", "the key serial is a number")});
        };
        // Касание — как у основного: Cached (раз в 15 с).
        let touch = req.get("touch").and_then(Value::as_bool).unwrap_or(true);
        let res = (|| -> Result<String> {
            let mut g = crate::backup::open_target(sn)?;
            let yk = g.get();
            yk.verify_pin(pin.as_bytes())
                .context(t2("PIN резервного ключа не принят", "the backup key PIN was not accepted"))?;
            crate::provision::ssh_init_on(yk, touch, false)
        })();
        match res {
            Ok(line) => {
                ssh_pubs_put(&serial, &line);
                json!({"ok": true, "pub": line})
            }
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    /// Раздать открытые ключи резервов на список серверов. Вход — ключом
    /// основного (подпись агентом, касание кэшируется на пачку), запись —
    /// в authorized_keys того, кем вошли; уже есть — не дублируем.
    fn ssh_spread(&self, req: &Value) -> Value {
        let current = match &*self.state.lock().unwrap() {
            State::Unlocked { serial, .. } => serial.clone(),
            State::Locked => return locked(),
        };
        let lines = backup_ssh_lines(&current);
        if lines.is_empty() {
            return json!({"ok": false, "error": t2("у резервных ключей ещё нет ключа SSH — сначала заведите его",
                "the backup keys have no SSH key yet — set one up first")});
        }
        let Some(list) = req.get("servers").and_then(Value::as_array) else {
            return json!({"ok": false, "error": t2("нужен список servers", "the servers list is required")});
        };
        let targets: Vec<crate::harden_ssh::Target> = list
            .iter()
            .filter_map(|v| {
                let host = v.get("host").and_then(Value::as_str)?.to_string();
                Some(crate::harden_ssh::Target {
                    host,
                    user: v.get("user").and_then(Value::as_str).filter(|u| !u.is_empty()).unwrap_or("root").to_string(),
                    port: v.get("port").and_then(Value::as_u64).unwrap_or(22) as u16,
                })
            })
            .collect();
        use std::sync::atomic::{AtomicUsize, Ordering};
        let results: Vec<std::sync::Mutex<Value>> =
            targets.iter().map(|_| std::sync::Mutex::new(Value::Null)).collect();
        let next = AtomicUsize::new(0);
        std::thread::scope(|sc| {
            for _ in 0..targets.len().min(6) {
                sc.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(t) = targets.get(i) else { break };
                    let mut err: Option<String> = None;
                    for (_, line) in &lines {
                        if let Err(e) = crate::authkeys::grant(t, line, None, false, "", None) {
                            err = Some(e.to_string());
                            break;
                        }
                    }
                    *results[i].lock().unwrap() = json!({
                        "host": t.host, "user": t.user, "port": t.port,
                        "ok": err.is_none(), "error": err,
                    });
                });
            }
        });
        json!({"ok": true, "keys": lines.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            "results": results.into_iter().map(|m| m.into_inner().unwrap()).collect::<Vec<_>>()})
    }

    /// Укрепление SSH сервера по сокету. Пароль приходит от приложения,
    /// наружу не отдаётся, идёт в env sshpass внутри harden_ssh.
    /// Требует разблокированной сессии (подпись ключом 9A в шаге 2).
    fn harden_ssh(&self, req: &Value, mode: &str) -> Value {
        if !crate::device::verified() {
            return json!({"ok": false, "error": "агент заблокирован — сначала разблокируйте"});
        }
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let host = s("host");
        if host.trim().is_empty() {
            return json!({"ok": false, "error": "нужен host"});
        }
        let t = crate::harden_ssh::Target {
            host,
            user: {
                let u = s("user");
                if u.is_empty() { "root".into() } else { u }
            },
            port: req.get("port").and_then(Value::as_u64).unwrap_or(22) as u16,
        };
        let pw = s("password");
        let pubkey = match crate::ssh::pub_line() {
            Ok(p) => p,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        // «deploy» — развернуть ключ, пароль не трогая; «harden» — полное
        // укрепление с закрытием пароля; «preview» — сухой прогон.
        let res = match mode {
            "preview" => crate::harden_ssh::preview(&t, &pw),
            "deploy" => crate::harden_ssh::deploy_key(&t, &pw, &pubkey),
            _ => crate::harden_ssh::harden(&t, &pw, &pubkey),
        };
        match res {
            Ok(mut rep) => {
                if mode != "preview" {
                    pass_skip(&crate::pass::principal(&t.user, &t.host, t.port), false);
                }
                // Ключ поставлен — вместе с ним ставим ключи резервов:
                // потеряв основной, человек не должен остаться без входа.
                // Входим уже ключом (пароль больше не нужен).
                if mode != "preview" {
                    let current = match &*self.state.lock().unwrap() {
                        State::Unlocked { serial, .. } => serial.clone(),
                        State::Locked => String::new(),
                    };
                    for (sn, line) in backup_ssh_lines(&current) {
                        rep.steps.push(match crate::authkeys::grant(&t, &line, None, false, "", None) {
                            Ok(_) => crate::f2!("✓ ключ резервного {sn} добавлен", "✓ backup key {sn} added"),
                            Err(e) => crate::f2!("✗ ключ резервного {sn}: {e:#}", "✗ backup key {sn}: {e:#}"),
                        });
                    }
                }
                json!({"ok": true, "steps": rep.steps})
            }
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        }
    }

    /// Обёртка аудита: настоящая работа в handle_inner, здесь — журнал.
    /// Внутренние return не проскочат мимо записи.
    fn handle(&self, req: &Value) -> Value {
        let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("").to_string();
        // Отметка отказа (audit::refuse_mark) — на один запрос.
        crate::audit::refuse_reset();
        let mut resp = self.handle_inner(req);
        if resp.get("ok") == Some(&Value::Bool(false)) && crate::audit::refuse_seen() {
            resp["denied"] = json!(true);
        }
        // «От ИИ» — то, что прошло шлюзом ИИ, а не то, что так подписано
        // в запросе: бинарь агента идёт шлюзом и без метки.
        let via_mcp = crate::gate::decide(
            current_peer(), &action,
            req.get("via").and_then(Value::as_str) == Some("mcp"), dev_mcp(),
        ) == crate::gate::Verdict::Mcp;
        // Правки агента служба пишет в журнал САМА, с подробностью «что
        // изменилось» (см. `ai_log`): здесь второй, безликой строки не надо.
        if via_mcp && MCP_SELF_LOGGED.contains(&action.as_str()) {
            return resp;
        }
        if let Some(ev) = crate::audit::event_for(&action) {
            let target = ["name", "id", "serial", "host", "path", "rpid"]
                .iter()
                .find_map(|k| req.get(*k).and_then(Value::as_str))
                // add_record/edit_record несут имя внутри record.
                .or_else(|| req.get("record").and_then(|r| r.get("name")).and_then(Value::as_str))
                .unwrap_or("");
            // От ИИ — под его именем: «ai:Claude Code · Project».
            // Имя — то, что служба привязала к процессу в mcp_op
            // (aibind.rs), а не то, каким процесс назвался в запросе.
            let who = if via_mcp {
                format!("ai:{}", CUR_AGENT.with(|c| c.borrow().clone()))
            } else {
                client_label()
            };
            let ok = resp.get("ok") == Some(&Value::Bool(true));
            match action.as_str() {
                // Выдача и отзыв доступа ИИ: цель — агент, подробность —
                // что именно выдано (реестр доступов читает это отсюда).
                "ai_grant" | "ai_revoke" => {
                    // Имя доступа — каким его записала служба (у приложения
                    // Claude оно общее), иначе выдача и отзыв в журнале —
                    // будто у разных агентов.
                    let agent = resp.get("who").or_else(|| req.get("who")).and_then(Value::as_str).unwrap_or("").trim();
                    let mut detail = Self::grant_detail(&action, req);
                    if action == "ai_revoke" {
                        let n = resp.get("closed").and_then(Value::as_u64).unwrap_or(0) as usize;
                        detail = closed_words(&detail, n);
                    }
                    crate::audit::log_detail(ev, agent, &who, ok, &detail);
                }
                _ => crate::audit::log(ev, target, &who, ok),
            }
        }
        resp
    }

    /// Подробность выдачи/отзыва доступа ИИ для журнала — словами.
    fn grant_detail(action: &str, req: &Value) -> String {
        if action == "ai_revoke" {
            return if req.get("who").and_then(Value::as_str).is_some_and(|w| !w.is_empty()) {
                t2("доступ отозван", "access revoked").to_string()
            } else {
                t2("отозваны все доступы", "all access revoked").to_string()
            };
        }
        let flag = |k: &str| req.get(k).and_then(Value::as_bool) == Some(true);
        let minutes = req.get("minutes").and_then(Value::as_u64).unwrap_or(120);
        let mut parts = vec![if minutes == 0 {
            t2("пока не отзовут", "until revoked").to_string()
        } else {
            format!("{minutes} {}", t2("мин", "min"))
        }];
        let kind = req.pointer("/scope/kind").and_then(Value::as_str).unwrap_or("all");
        let values: Vec<&str> = req.pointer("/scope/values").and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
        parts.push(match kind {
            "all" => t2("все записи", "all records").to_string(),
            // Тег в окне — папка (волна 3): журнал говорит тем же словом.
            "tags" => format!("{}: {}", t2("папки", "folders"), values.join(", ")),
            "cats" => format!("{}: {}", t2("категории", "categories"), values.join(", ")),
            _ => format!("{}: {}", t2("записи", "records"), values.join(", ")),
        });
        if flag("reveal") { parts.push(t2("показ значений", "values shown").into()); }
        if flag("edit") { parts.push(t2("правка", "editing").into()); }
        if flag("crit") { parts.push(t2("одно касание", "one touch").into()); }
        let tg = Self::grant_list(req, "tg");
        if !tg.is_empty() { parts.push(format!("Telegram: {}", Self::list_words(&tg))); }
        let mail = Self::grant_list(req, "mail");
        if !mail.is_empty() { parts.push(format!("{}: {}", t2("почта", "mail"), Self::list_words(&mail))); }
        let google = Self::grant_list(req, "google");
        if !google.is_empty() { parts.push(format!("Google: {}", Self::list_words(&google))); }
        if flag("auto") && !(tg.is_empty() && mail.is_empty() && google.is_empty()) {
            parts.push(t2("почта, Google и Telegram — без вопроса", "mail, Google and Telegram without asking").into());
        }
        parts.join("; ").chars().take(400).collect()
    }

    fn handle_inner(&self, req: &Value) -> Value {
        let s = |k: &str| req.get(k).and_then(|v| v.as_str()).map(str::to_string);
        let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("");
        // Статусные опросы простоем не считаются — иначе автоблокировка
        // не сработала бы никогда: приложение и мосты опрашивают вечно.
        if action != "status" && action != "mcp_status" {
            note_activity();
        }
        let via_mcp = req.get("via").and_then(Value::as_str) == Some("mcp");
        let peer = current_peer();
        // PIN в теле запроса — только от окна (gate::pin_field_allowed):
        // каждый неверный жжёт попытку PIV, а мост браузера и прочие
        // клиенты могли слать их подряд. Им — `prompt: true`: PIN спросит
        // окно (или Touch ID) у человека.
        if req.get("pin").is_some() && !crate::gate::pin_field_allowed(peer) {
            return json!({"ok": false, "code": "e_pin_window_only", "error": t2(
                "PIN принимает только окно xFloat: попросите разблокировку без PIN (prompt) — окно спросит его само",
                "only the xFloat window may send a PIN: ask for unlocking without a PIN (prompt) — the window will ask for it")});
        }
        // Процесс MCP прошлого запроса этого соединения — не наш.
        CUR_PROC.with(|c| c.set(None));
        crate::audit::set_chat("");
        // Согласие на ПОСЛЕДНЮЮ попытку PIN (card::guard) — только от окна
        // и только на этот запрос.
        crate::card::allow_last_try(
            peer == crate::gate::Peer::App && req.get("last_try").and_then(Value::as_bool) == Some(true));
        match crate::gate::decide(peer, action, via_mcp, dev_mcp()) {
            crate::gate::Verdict::Mcp => {
                let r = self.mcp_op(action, req);
                // Без выданного доступа любая неудача агента — отказ.
                if r.get("ok") != Some(&Value::Bool(true)) && self.ai_current().is_none() {
                    crate::audit::refuse_mark();
                }
                if r.get("state").and_then(Value::as_str) == Some("locked") && self.ai_current().is_some() {
                    agent_waits_notice(&CUR_AGENT.with(|c| c.borrow().clone()));
                }
                return r;
            }
            crate::gate::Verdict::Deny => return peer_denied(via_mcp),
            crate::gate::Verdict::Serve => {}
        }
        match action {
            "status" => {
                // Расширение называет свою версию при каждом опросе:
                // иначе её неоткуда взять — его обновляет браузер сам.
                crate::update::note_ext(req.get("ext").and_then(Value::as_str).unwrap_or(""));
                let mut v = self.status(req.get("ui").and_then(Value::as_bool) == Some(true));
                v["ai"] = self.ai_json();
                // Осталась одна попытка PIN: окно предупреждает, Touch ID
                // само не зовёт и несёт PIN только с согласия (card::guard).
                v["pin_last_try"] = json!(crate::card::any_last_try());
                if let Some((rec, a, what, at)) = AI_PW_ASK.lock().unwrap_or_else(|e| e.into_inner()).clone() {
                    v["ai_pw_ask"] = json!({"record": rec, "agent": a, "what": what, "at": at});
                }
                // Просьбы агентов подтвердить критичное (удалить, перенести,
                // отправить): старшая — в `ai_confirm`, все — в `ai_confirms`.
                if let Some((tab, at)) = UI_GOTO.lock().unwrap_or_else(|e| e.into_inner()).clone() {
                    if Self::now_secs().saturating_sub(at) < 60 {
                        v["ui_goto"] = json!({"tab": tab, "at": at});
                    }
                }
                let asks = ai_confirm_pending();
                if let Some(first) = asks.first() {
                    v["ai_confirm"] = first.clone();
                    v["ai_confirms"] = json!(asks);
                }
                // Запрос агента живёт 15 минут: дольше он про другую задачу.
                if let Some(q) = AI_REQUEST.lock().unwrap_or_else(|e| e.into_inner()).clone() {
                    if Self::now_secs() < q.at + 15 * 60 {
                        let role = AI_ROLES.lock().unwrap_or_else(|e| e.into_inner()).get(&q.who).cloned();
                        // `peer` — что служба проверила сама (папка, клиент,
                        // номер процесса): окно показывает это рядом с
                        // именем, которое агент назвал о себе.
                        v["ai_request"] = json!({"agent": q.who, "reason": q.why, "at": q.at,
                            "role": role, "id": q.id, "peer": q.peer.as_ref().map(peer_json)});
                    }
                }
                v
            }
            // Доступ для ИИ: выдать (PIN + касание) и отозвать.
            "ai_grant" => self.ai_grant(req),
            "ai_revoke" => {
                let closed = match req.get("who").and_then(Value::as_str).filter(|w| !w.is_empty()) {
                    Some(w) => { let w = w.to_string(); ai_drop(move |g| g.who == w) }
                    None => ai_wipe(),
                };
                json!({"ok": true, "closed": closed})
            }
            "ai_pw_ask_done" => {
                *AI_PW_ASK.lock().unwrap_or_else(|e| e.into_inner()) = None;
                json!({"ok": true})
            }
            "ai_request_dismiss" => {
                *AI_REQUEST.lock().unwrap_or_else(|e| e.into_inner()) = None;
                json!({"ok": true})
            }
            // Ответ окна на просьбу агента подтвердить критичное действие
            // (`ai_confirm`). На маке — только от самого приложения: иначе
            // агент, у которого под рукой наш же бинарь, подтвердил бы
            // себе удаление сам.
            "ai_confirm_answer" => {
                if cfg!(target_os = "macos") && current_peer() != crate::gate::Peer::App
                    && !dev_mcp() {
                    return json!({"ok": false, "error": t2(
                        "подтверждать просьбы агентов можно только в окне xFloat",
                        "agent requests can only be confirmed in the xFloat window")});
                }
                let Some(id) = req.get("id").and_then(Value::as_u64) else {
                    return json!({"ok": false, "error": t2("нужен id", "id is required")});
                };
                let ok = req.get("ok").and_then(Value::as_bool) == Some(true);
                if ai_confirm_answer(id, ok) {
                    json!({"ok": true})
                } else {
                    json!({"ok": false, "error": t2("просьба уже закрыта", "the request is already closed")})
                }
            }
            "access_registry" => self.access_registry(req),
            "tg_status" => crate::tg_user::status_json(req),
            "tg_start" => crate::tg_user::start(req),
            "tg_phone" => crate::tg_user::phone(req),
            "tg_code" | "tg_password" => {
                let r = if action == "tg_code" {
                    crate::tg_user::code(req)
                } else {
                    let pw = Zeroizing::new(s("password").unwrap_or_default());
                    crate::tg_user::password(req, &pw)
                };
                // Вход в аккаунт — событие доверия: в журнал и успех, и
                // отказ (неверный код или пароль — тоже след).
                if r.get("ok") != Some(&Value::Bool(true)) {
                    crate::audit::log("tg_login", "", &client_label(), false);
                } else if r.get("state").and_then(Value::as_str) == Some("ready") {
                    let me = crate::tg_user::me_line(req).unwrap_or_default();
                    crate::audit::log("tg_login", &me, &client_label(), true);
                }
                r
            }
            "tg_logout" => crate::tg_user::logout(req),
            // Несколько аккаунтов: список (люди, боты агентов и бот
            // уведомлений — последний только для показа), завести, убрать.
            "tg_accounts" => {
                let mut v = crate::tg_user::accounts_json();
                let mut bots = crate::tg_bot::list_json();
                if let Some(cfg) = crate::telegram::load().filter(|c| !c.token_record.is_empty()) {
                    let user = match &*self.state.lock().unwrap() {
                        State::Unlocked { vault, .. } => vault.records.iter()
                            .find(|r| r.name == cfg.token_record).map(|r| r.username.clone()).unwrap_or_default(),
                        State::Locked => String::new(),
                    };
                    bots.insert(0, crate::tg_bot::notify_json(&cfg.token_record, &user));
                }
                v["bots"] = json!(bots);
                v
            }
            "tg_add" => crate::tg_user::add(req),
            "tg_rename" => crate::tg_user::rename(req),
            "tg_remove" => {
                let r = crate::tg_user::remove(req);
                if r.get("ok") == Some(&Value::Bool(true)) {
                    crate::audit::log("tg_logout", s("account").as_deref().unwrap_or(""), &client_label(), true);
                }
                r
            }
            "tg_chats" => crate::tg_user::chats_json(req, &|rec: &str| self.bot_token(rec)),
            // Боты для агентов (tg_bot.rs): токен окно кладёт в Vault само,
            // сюда — только имя записи; probe — узнать @имя до записи.
            "tg_bot_probe" => {
                let t = Zeroizing::new(s("token").unwrap_or_default());
                crate::tg_bot::probe(&t)
            }
            "tg_bot_add" => {
                let rec = s("record").unwrap_or_default();
                let r = crate::tg_bot::add(&rec, &|rec: &str| self.bot_token(rec));
                let ok = r.get("ok") == Some(&Value::Bool(true));
                let who = r.get("username").and_then(Value::as_str).map(|u| format!("@{u}")).unwrap_or(rec);
                crate::audit::log("tg_bot", &who, &client_label(), ok);
                r
            }
            "tg_bot_remove" => {
                let id = s("account").unwrap_or_default();
                let r = crate::tg_bot::remove(&id);
                if r.get("ok") == Some(&Value::Bool(true)) {
                    crate::audit::log_detail("tg_bot", &id, &client_label(), true,
                        t2("бот убран из «Связи»", "bot removed from Communication"));
                }
                r
            }
            "google_status" | "google_client_add" | "google_login_start" | "google_login_wait"
            | "google_login_cancel" | "google_remove" | "google_test" => self.google_op(action, req),
            "mail_accounts" | "mail_account_save" | "mail_account_delete" | "mail_test"
            | "mail_folders" | "mail_search" | "mail_read" | "mail_draft" | "mail_send"
            // Уборка (mail_org.rs): папки, «переложить», «в корзину», правила.
            | "mail_folder_create" | "mail_move" | "mail_delete" | "mail_rules"
            | "mail_rule_save" | "mail_rule_delete" | "mail_rules_run" => {
                let r = crate::mail::app_op(action, req, &MailHost { d: self, client: client_label(), background: false });
                // Ящик или правило сохранены — правила этого ящика служба
                // выполнит сейчас же, фоном (сторож подхватит на ближайшем
                // тике), не дожидаясь получаса.
                if matches!(action, "mail_account_save" | "mail_rule_save") && r.get("ok") == Some(&Value::Bool(true)) {
                    let id = req.get("id").and_then(Value::as_str)
                        .or_else(|| r.get("id").and_then(Value::as_str)).unwrap_or("");
                    crate::mail_org::kick(id);
                }
                r
            }
            "wake" => { raise_app(); json!({"ok": true}) }
            // Готовность рабочего места. Тот же расчёт, что у CLI, но с
            // нашим знанием про заводской mgmt: у разблокированной сессии
            // оно уже есть, и лезть за ним на карту мимо живой сессии не
            // надо. Приложение спрашивает демона, когда он жив, и
            // запускает бинарь подпроцессом, когда его ещё нет.
            "readiness" => {
                let known = match &*self.state.lock().unwrap() {
                    State::Unlocked { factory, .. } => Some(*factory),
                    State::Locked => None,
                };
                let se = self.sync_error.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let mut rep = crate::readiness::scan(known, se);
                // Сроки токенов знает только открытый Vault — дописываем здесь.
                // Агенту (`mcp_setup`) не дописываем: имена записей вне его
                // выдачи ему не положены.
                rep.steps.extend(crate::readiness::token_steps(&self.tokens_due(), crate::pwlife::now()));
                let dead = match &*self.state.lock().unwrap() {
                    State::Unlocked { vault, .. } => crate::tokcheck::dead(vault.records.iter()),
                    State::Locked => Vec::new(),
                };
                rep.steps.extend(crate::readiness::dead_token_steps(&dead));
                rep.to_json()
            }
            "lock" => self.lock(),
            "list" => self.list(),
            "token_check" => self.token_check(req.get("id").and_then(Value::as_str)),
            "unlock" => {
                // Железка запросом — для мастеров, которые точно знают,
                // с чем работают. Без неё берётся рабочая по настройке.
                let dev = s("device").as_deref().and_then(crate::device::Kind::parse);
                match s("pin") {
                Some(p) => self.unlock(&p, dev),
                // prompt: PIN спрашивает демон нативным диалогом, клиент
                // его не видит. Единственный путь для расширения.
                None if req.get("prompt").and_then(Value::as_bool) == Some(true) => {
                    // Ключ НАЗЫВАЕМ. Диалог демона — доверенный путь ввода
                    // PIN, и он обязан говорить, для какой карты спрашивает:
                    // выбор основного ключа меняется действием `policy`,
                    // которое не требует разблокировки, поэтому иначе
                    // локальный процесс мог бы переключить демон на СВОЮ
                    // карту и собрать PIN пользователя чужими руками.
                    let kind = dev.unwrap_or_else(primary_device);
                    let title = match kind {
                        crate::device::Kind::Yubi => match primary_serial() {
                            Some(s) => format!("Открыть Vault · ключ {s}"),
                            None => "Открыть Vault".to_string(),
                        },
                        crate::device::Kind::Rt => match primary_rt() {
                            Some(s) => format!("Открыть Vault · токен {s}"),
                            None => "Открыть Vault · Рутокен".to_string(),
                        },
                    };
                    match prompt_pin(&title) {
                        Ok(pin) => self.unlock(&pin, dev),
                        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    }
                }
                None => json!({"ok": false, "error": "нужен pin"}),
            }},
            "new_phrase" => match crate::recovery::new_phrase() {
                Ok(p) => json!({"ok": true, "phrase": &*p}),
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            },
            "add_recovery" => match s("phrase") {
                Some(p) => self.add_recovery(&p),
                None => json!({"ok": false, "error": t2("нужна phrase", "phrase is required")}),
            },
            "verify_recovery" => match s("phrase") {
                Some(p) => self.verify_recovery(&p),
                None => json!({"ok": false, "error": t2("нужна phrase", "phrase is required")}),
            },
            // Полный экспорт волта под 24-словной фразой (все секреты) и
            // приём его на другой машине/ключе. Экспорт требует открытый
            // волт (касание для критичных); импорт — тоже (пишет в волт).
            // Фразу окно НЕ передаёт — демон генерит 24 слова сам и вернёт
            // их (см. vault_export_full). path обязателен.
            "vault_export_full" => match s("path") {
                Some(p) => self.vault_export_full(&p, s("phrase")),
                None => json!({"ok": false, "error": t2("нужен path", "path is required")}),
            },
            "vault_import_full" => match (s("path"), s("phrase")) {
                (Some(p), Some(ph)) => self.vault_import_full(&p, &ph),
                _ => json!({"ok": false, "error": t2("нужны path и phrase", "path and phrase are required")}),
            },
            // Миграция Vault v1→v2 (карточка = хост с доступами). Бэкап-до +
            // пересеал критичного под новый AAD. path — путь бэкапа (по
            // умолчанию vault-pre-v2-backup.bin в каталоге службы).
            "migrate_v2" => self.migrate_v2(&s("path").unwrap_or_default()),
            // Читаемый экспорт логинов ОТКРЫТЫМ текстом (CSV | Bitwarden
            // JSON). Фразы не требует; касание — для критичных секретов.
            "vault_export_open" => match s("path") {
                Some(p) => {
                    let fmt = s("format").unwrap_or_else(|| "csv".into());
                    self.vault_export_open(&p, &fmt)
                }
                None => json!({"ok": false, "error": t2("нужен path", "path is required")}),
            },
            // Здоровье паролей: слабые/повторы всегда офлайн; hibp=true
            // добавляет сетевую проверку утечек по k-анонимности (по
            // умолчанию выключена — наружу ничего не уходит без спроса).
            "vault_health" => {
                let hibp = req.get("hibp").and_then(Value::as_bool).unwrap_or(false);
                self.vault_health(hibp)
            }
            // Плейбуки: библиотека и журнал — метаданные, замка не требуют;
            // прогон разрешает переменные из Vault и требует разблокировки.
            "playbooks" => match crate::playbooks::list() {
                // added/updated непусты ровно один раз — сразу после
                // выхода новой версии; интерфейс сообщает об этом и
                // больше не повторяется.
                Ok((items, sync)) => json!({"ok": true, "playbooks": items,
                    "added": sync.added, "updated": sync.updated,
                    "edited": sync.edited}),
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            },
            "playbook_take_builtin" => match s("id") {
                Some(id) => match crate::playbooks::take_builtin(&id) {
                    Ok(()) => json!({"ok": true}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                },
                None => json!({"ok": false, "error": "нужен id"}),
            },
            // Встроенная версия плейбука — чтобы показать отличия.
            "playbook_builtin" => match s("id") {
                Some(id) => match crate::playbooks::builtin_yaml(&id) {
                    Some(yaml) => json!({"ok": true, "yaml": yaml}),
                    None => json!({"ok": false, "error": "не встроенный плейбук"}),
                },
                None => json!({"ok": false, "error": "нужен id"}),
            },
            "playbook_get" => match s("id").as_deref().map(crate::playbooks::get) {
                Some(Ok((yaml, meta))) => json!({"ok": true, "yaml": yaml,
                    "meta": serde_json::to_value(&meta).unwrap_or(Value::Null)}),
                Some(Err(e)) => json!({"ok": false, "error": format!("{e:#}")}),
                None => json!({"ok": false, "error": "нужен id"}),
            },
            "playbook_save" => {
                let Some(id) = s("id") else {
                    return json!({"ok": false, "error": "нужен id"});
                };
                let meta = req
                    .get("meta")
                    .map(|m| serde_json::from_value::<crate::playbooks::Meta>(m.clone()));
                let meta = match meta {
                    Some(Ok(m)) => Some(m),
                    Some(Err(e)) => return json!({"ok": false, "error": format!("meta: {e}")}),
                    None => None,
                };
                match crate::playbooks::save(&id, s("yaml").as_deref(), meta) {
                    Ok(()) => json!({"ok": true}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
            "playbook_delete" => match s("id") {
                Some(id) => match crate::playbooks::delete(&id) {
                    Ok(()) => json!({"ok": true}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                },
                None => json!({"ok": false, "error": "нужен id"}),
            },
            "playbook_runs" => match crate::playbooks::read_runs(s("id").as_deref()) {
                Ok(runs) => json!({"ok": true, "runs": runs.iter().rev().take(30).map(|r|
                    json!({"ts": r.ts, "id": r.id, "check": r.check, "ok": r.ok,
                           "rc": r.rc, "hosts": r.hosts, "tail": r.tail})).collect::<Vec<_>>()}),
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            },
            "playbook_run" => self.playbook_run(req),
            "totp" => match s("name") {
                Some(n) => {
                    let prompt = req.get("prompt").and_then(Value::as_bool) == Some(true);
                    self.totp_code(&n, s("pin").as_deref(), prompt, s("access").as_deref())
                }
                None => json!({"ok": false, "error": "нужно name"}),
            },
            "sync_key" => self.sync_key(req),
            // Перевыпуск ключей шифрования: ответ на потерю ключа.
            "rekey" => self.rekey(req),
            "sync_resolve" => match (s("name"), s("take")) {
                (Some(n), Some(t)) => self.sync_resolve(&n, &t),
                _ => json!({"ok": false, "error": "нужны name и take (ours|theirs)"}),
            },
            "sync_conflicts" => {
                // Устаревшие (запись правили после конфликта) — не показываем
                // и забываем: решать там уже нечего.
                let cur: std::collections::HashMap<String, u64> = match &*self.state.lock().unwrap() {
                    State::Unlocked { vault, .. } =>
                        vault.records.iter().map(|r| (r.name.clone(), r.rev())).collect(),
                    State::Locked => return locked(),
                };
                let m = {
                    let mut g = self.sync_conflicts.lock().unwrap();
                    g.retain(|n, (t, _)| cur.get(n).is_none_or(|&r| r <= t.rev()));
                    // Копия — чтобы не держать замок конфликтов, беря замок
                    // состояния ниже (порядок замков нигде больше не задан).
                    g.clone()
                };
                let from: serde_json::Map<String, Value> = m.iter()
                    .map(|(n, (_, f))| (n.clone(), Value::String(f.clone()))).collect();
                let details: serde_json::Map<String, Value> = match &*self.state.lock().unwrap() {
                    State::Unlocked { vault, .. } => m.iter().map(|(n, (t, _))| {
                        let here = vault.records.iter().find(|r| &r.name == n);
                        let diff: Vec<Value> = here
                            .map(|h| crate::vault::diff_lines(h, t).into_iter()
                                .map(|(w, a, b)| json!([w, a, b])).collect())
                            .unwrap_or_default();
                        (n.clone(), json!({
                            "here_at": here.map(|h| h.rev()).unwrap_or(0),
                            "there_at": t.rev(),
                            "diff": diff,
                        }))
                    }).collect(),
                    State::Locked => return locked(),
                };
                json!({"ok": true, "conflicts": m.keys().cloned().collect::<Vec<_>>(),
                    "from": from, "details": details})
            }
            "share_export" => self.share_export(req),
            "share_import" => self.share_import(req),
            // Поделиться с человеком каналами (файл и фраза — разными) и
            // справочник людей: daemon_share.rs.
            "share_send" => self.share_send(req),
            "people_list" | "people_save" | "people_delete" => self.people_op(action, req),
            "export_bundle" => match s("path") {
                Some(p) => self.export_bundle(&p),
                None => json!({"ok": false, "error": "нужен path"}),
            },
            "import_bundle" => self.import_bundle(req),
            "git_sync" => {
                let r = self.git_sync(req.get("reset").and_then(Value::as_bool) == Some(true), true);
                if r.get("ok") == Some(&Value::Bool(true)) {
                    use std::sync::atomic::Ordering;
                    self.vault_dirty.store(false, Ordering::Relaxed);
                    self.sync_ok_at.store(Self::now_secs(), Ordering::Relaxed);
                    *self.sync_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
                }
                r
            }
            // Обновления: состояние, ручная проверка, настройка и
            // «эту версию не предлагать».
            "update" => json!({"ok": true, "update": update_json(&crate::update::load())}),
            "update_check" => self.update_check(),
            "update_download" => self.update_download(),
            "update_config" => {
                let mut cfg = crate::update::load();
                // Источник обновлений и токен к нему: подставной репозиторий
                // получил бы секрет записи заголовком и раздал бы свою
                // сборку. Смена — только с PIN и касанием.
                {
                    let mut weak = Vec::new();
                    if let Some(v) = s("repo").map(|v| v.trim().to_string()) {
                        if !v.is_empty() && v != cfg.repo {
                            weak.push(crate::f2!("брать обновления из {v}", "take updates from {v}"));
                        }
                    }
                    if let Some(v) = s("token_record").map(|v| v.trim().to_string()) {
                        if !v.is_empty() && v != cfg.token_record {
                            weak.push(crate::f2!("отдавать источнику обновлений токен из «{v}»",
                                                 "send the token from “{v}” to the update source"));
                        }
                    }
                    if !weak.is_empty() {
                        if let Some(v) = self.weaken_guard(&weak.join("; ")) {
                            return v;
                        }
                    }
                }
                if let Some(v) = s("repo") {
                    if !v.trim().is_empty() {
                        if let Err(e) = crate::gitsync::check_url(v.trim()) {
                            return json!({"ok": false, "error": format!("{e:#}")});
                        }
                    }
                    cfg.repo = v.trim().to_string();
                }
                if let Some(v) = s("token_record") {
                    cfg.token_record = v.trim().to_string();
                }
                if let Some(v) = req.get("auto").and_then(Value::as_bool) {
                    cfg.auto = v;
                }
                if let Some(v) = req.get("auto_install").and_then(Value::as_bool) {
                    cfg.auto_install = v;
                }
                // «Эту версию не предлагать»: молчим про неё, но следующую
                // покажем — это не то же самое, что выключить проверку.
                if req.get("skip").and_then(Value::as_bool) == Some(true) {
                    cfg.skip = cfg.last.as_ref().map(|l| l.tag.clone()).unwrap_or_default();
                }
                match crate::update::save(&cfg) {
                    Ok(()) => json!({"ok": true, "update": update_json(&cfg)}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
            // Открытая часть ключа SSH. Не секрет: её и надо положить
            // на сервер. Без неё заведённый ключ применить некуда, а
            // единственный путь лежал через терминал.
            "ssh_pub" => match crate::ssh::pub_line() {
                Ok(line) => json!({"ok": true, "pub": line}),
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            },
            "recover_secrets" => self.recover_secrets(req),
            "ssh_init_backup" => self.ssh_init_backup(req),
            // Раздать открытые ключи резервов на серверы: входим ключом
            // основного, дописываем в свой authorized_keys (идемпотентно).
            "ssh_spread" => self.ssh_spread(req),
            "ssh_pubs" => json!({"ok": true, "pubs": ssh_pubs_load()}),
            "ssh_init" => {
                if !crate::device::verified() {
                    locked()
                } else {
                    // Касание по умолчанию ДА: ключ SSH подписывает вход
                    // на серверы, и подпись без подтверждения человека —
                    // это то же, что ключ без пароля на диске.
                    let touch = req.get("touch").and_then(Value::as_bool).unwrap_or(true);
                    let force = req.get("force").and_then(Value::as_bool) == Some(true);
                    let r = match crate::device::preferred() {
                        crate::device::Kind::Yubi => crate::card::with_verified(|yk| {
                            crate::provision::ssh_init_on(yk, touch, force)
                        }),
                        // У токена касания нет вовсе, и слот там один —
                        // параметры не при чём.
                        crate::device::Kind::Rt => crate::rtcard::with_verified(
                            crate::provision::ssh_init_rt_on,
                        ),
                    };
                    match r {
                        Ok(line) => json!({"ok": true, "pub": line}),
                        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    }
                }
            },
            "passkeys_info" => {
                let exe = std::env::current_exe().unwrap_or_default();
                match std::process::Command::new(&exe).arg("passkeys-probe").output() {
                    Ok(out) if out.status.success() => {
                        serde_json::from_slice::<Value>(&out.stdout).unwrap_or_else(|_| {
                            json!({"ok": false, "devices": 0,
                                "error": t2("разведчик passkey дал непонятный ответ",
                                            "the passkey prober returned an unreadable answer")})
                        })
                    }
                    // Ненулевой код или трап — разведчик умер; служба жива.
                    _ => json!({"ok": false, "devices": 0,
                        "error": t2("инвентарь passkey недоступен на этой машине (сбой драйвера HID)",
                                    "the passkey inventory is unavailable on this machine (HID driver fault)")}),
                }
            },
            // Аудит: чтение — только на разблокированной сессии (имена
            // записей — тоже сведения о Vault). Запись идёт всегда.
            "audit" => match &*self.state.lock().unwrap() {
                State::Locked => locked(),
                _ => {
                    let n = req.get("n").and_then(Value::as_u64).unwrap_or(50) as usize;
                    json!({"ok": true, "events": crate::audit::tail(n).iter().map(|e| json!({
                        // `ev` — наше имя события, оно нужно интерфейсу для
                        // значка и разбора. `said` — то же человеческими
                        // словами: без него окно показывало в журнале
                        // `unlock` и `wipe_key`, то есть нашу внутреннюю
                        // речь. Слова уже существовали для второго канала,
                        // просто не доезжали сюда.
                        "ts": e.ts, "ev": e.ev, "said": crate::telegram::said_of(&e.ev, e.ok),
                        "target": e.target, "detail": e.detail,
                        "who": audit_who(&e.client),
                        "res": crate::audit::outcome(e),
                        "client": e.client, "ok": e.ok})).collect::<Vec<_>>()})
                }
            },
            // Второй канал: настройка (get/set) и проверочное сообщение.
            "telegram_config" => match s("chat_id") {
                Some(chat_id) => {
                    // Что ослабляется против текущей настройки. Первичная
                    // настройка (её ещё нет) — не ослабление.
                    if let Some(old) = crate::telegram::load() {
                        let mut weak = Vec::new();
                        let confirm_new = req.get("confirm_crit").and_then(Value::as_bool).unwrap_or(false);
                        if old.confirm_crit && !confirm_new {
                            weak.push(t2("выключить подтверждение критичного в Telegram",
                                         "turn off Telegram confirmation of critical records").to_string());
                        }
                        if old.chat_id != chat_id {
                            weak.push(crate::f2!("сменить чат Telegram на {chat_id}",
                                                 "switch the Telegram chat to {chat_id}"));
                        }
                        let tr = s("token_record").unwrap_or_default();
                        if old.token_record != tr && !tr.is_empty() {
                            weak.push(crate::f2!("сменить бота Telegram на запись «{tr}»",
                                                 "switch the Telegram bot to the record “{tr}”"));
                        }
                        if !weak.is_empty() {
                            if let Some(v) = self.weaken_guard(&weak.join("; ")) {
                                return v;
                            }
                        }
                    }
                    let cfg = crate::telegram::Config {
                        chat_id,
                        token_record: s("token_record").unwrap_or_default(),
                        notify: s("notify").unwrap_or_else(|| "crit".into()),
                        families: req.get("families").and_then(Value::as_array)
                            .map(|a| a.iter().filter_map(Value::as_str)
                                .map(str::to_string).collect())
                            .unwrap_or_default(),
                        confirm_crit: req.get("confirm_crit")
                            .and_then(Value::as_bool).unwrap_or(false),
                    };
                    match crate::telegram::save(&cfg) {
                        Ok(()) => {
                            // Токен подхватить сразу, если Vault открыт.
                            if let State::Unlocked { vault, .. } =
                                &*self.state.lock().unwrap()
                            {
                                crate::telegram::set_token(vault.records.iter()
                                    .find(|r| r.name == cfg.token_record && r.tier != "crit")
                                    .map(|r| r.secret.clone()));
                            }
                            json!({"ok": true})
                        }
                        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    }
                }
                None => match crate::telegram::load() {
                    Some(c) => json!({"ok": true, "chat_id": c.chat_id,
                        "token_record": c.token_record, "notify": c.notify,
                        "families": c.families, "confirm_crit": c.confirm_crit}),
                    None => json!({"ok": true, "chat_id": "", "token_record": "",
                        "notify": "", "families": [], "confirm_crit": false}),
                },
            },
            // ── Мастер бота: четыре шага ──
            //
            // Токен вводится ЗДЕСЬ, нативным окном, и в приложение не
            // заходит ни на одном шаге. Печатать его в поле приложения
            // значило бы завести ему вторую жизнь в чужой памяти.
            "telegram_bot_token" => {
                match prompt_secret(
                    "Токен бота от @BotFather — вставьте строкой",
                    "Проверить",
                ) {
                    Ok(None) => json!({"ok": false, "error": t2("ввод отменён", "input cancelled")}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    Ok(Some(tok)) => {
                        let tok = Zeroizing::new(tok.trim().to_string());
                        match crate::telegram::probe(&tok) {
                            // Проверяем ДО того, как положить: неверный
                            // токен, лёгший в память мастера, всплыл бы
                            // отказом на шаге связки, где причину уже не
                            // видно.
                            Ok(username) => {
                                crate::telegram::set_pending(Some(tok));
                                json!({"ok": true, "username": username})
                            }
                            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                        }
                    }
                }
            }
            "telegram_pair_start" => match crate::telegram::pair_start() {
                Ok(code) => json!({"ok": true, "code": code}),
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            },
            // Ждём коротким окном и отвечаем «пока нет», а не держим
            // соединение до победного: приложение должно оставаться
            // живым и уметь показать, сколько ещё ждём.
            "telegram_pair_wait" => {
                let secs = req.get("seconds").and_then(Value::as_u64).unwrap_or(20).min(60);
                match crate::telegram::pair_wait(secs) {
                    Ok(Some(chat)) => json!({"ok": true, "chat_id": chat}),
                    Ok(None) => json!({"ok": true, "chat_id": ""}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
            // Последний шаг: токен уезжает в Vault обычной записью, а из
            // памяти мастера уходит. Настройку пишем ТОЛЬКО после того,
            // как запись легла: иначе канал считался бы настроенным, а
            // токена под рукой не было бы.
            "telegram_bot_save" => {
                let record = s("record").unwrap_or_else(|| "telegram-bot".into());
                let chat_id = s("chat_id").unwrap_or_default();
                if chat_id.is_empty() {
                    return json!({"ok": false, "error": t2("нет chat_id — не пройдена связка", "no chat_id — pairing was not completed")});
                }
                let Some(tok) = crate::telegram::take_pending() else {
                    return json!({"ok": false, "error": t2("токен ещё не введён", "the token is not entered yet")});
                };
                let name = record.clone();
                let secret = tok.to_string();
                let res = self.vault_mutate(move |v, _| {
                    let now = Self::now_secs();
                    if let Some(r) = v.records.iter_mut().find(|r| r.name == name) {
                        // Запись с таким именем уже есть — это она и
                        // есть, мастер запускают и на смену токена.
                        r.secret = secret;
                        r.changed = now;
                    } else {
                        // Запись собираем ТЕМ ЖЕ разборщиком, что и
                        // правки из приложения: второе место, где
                        // рождается запись, разъехалось бы с первым.
                        let mut r = Self::parse_record(&json!({
                            "name": name,
                            "category": "web",
                            "tier": "norm",
                            "auth": ["token"],
                            "desc": "токен бота второго канала",
                        }))?;
                        r.secret = secret;
                        r.changed = now;
                        v.records.push(r);
                    }
                    Ok(())
                });
                if res.get("ok") != Some(&Value::Bool(true)) {
                    return res;
                }
                let cfg = crate::telegram::Config {
                    chat_id,
                    token_record: record,
                    notify: s("notify").unwrap_or_else(|| "crit".into()),
                    // Мастер набор семей не спрашивает: там и так пять
                    // шагов, а разбираться, о чём писать в чат, человек
                    // будет позже и в настройках.
                    families: Vec::new(),
                    confirm_crit: req.get("confirm_crit")
                        .and_then(Value::as_bool).unwrap_or(false),
                };
                match crate::telegram::save(&cfg) {
                    Ok(()) => {
                        crate::telegram::set_token(Some(tok.to_string()));
                        json!({"ok": true, "record": cfg.token_record})
                    }
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
            "telegram_test" => {
                let Some(cfg) = crate::telegram::load() else {
                    return json!({"ok": false, "error": "Telegram не настроен"});
                };
                match crate::telegram::send_cached(&cfg.chat_id,
                    "xFloat • проверка второго канала — работает") {
                    Ok(()) => json!({"ok": true}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
            // Токен синхронизации — тем же путём, что и токен бота:
            // спрашивает СЛУЖБА своим окном, проверяет по живому адресу
            // и сама кладёт в Vault обычной записью. Через приложение он
            // не ходит; печатать секрет в поле окна значило бы завести
            // ему вторую жизнь в чужой памяти, которую мы не зануляем.
            "git_token" => {
                let Some(url) = s("url") else {
                    return json!({"ok": false, "error": t2("нужен адрес репозитория", "the repository address is required")});
                };
                if let Err(e) = crate::gitsync::check_url(url.trim()) {
                    return json!({"ok": false, "error": format!("{e:#}")});
                }
                let record = s("record")
                    .filter(|r| !r.trim().is_empty())
                    .unwrap_or_else(|| "git-sync-token".into());
                if looks_like_secret(record.trim()) {
                    return json!({"ok": false, "error": t2(
                        "это похоже на сам токен, а не на имя записи. Имя — не секрет: оно видно в списках и лежит открыто в настройке. Дайте записи обычное имя (например, git-sync-token) — токен вставите на следующем шаге, в окно службы",
                        "this looks like the token itself, not a record name. The name is not a secret: it is visible in lists and stored in plain settings. Give the record a plain name (e.g. git-sync-token) — you will paste the token at the next step, into the service window")});
                }
                // Токен из запроса — тем же путём, что новый секрет при
                // ротации (rotate_token): поле формы. Окно службы остаётся
                // запасным ходом, когда поля в запросе нет.
                let direct: Option<Zeroizing<String>> = req
                    .get("token")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(|t| Zeroizing::new(t.to_string()));
                let got = match direct {
                    Some(t) => Ok(Some(t)),
                    None => prompt_secret(
                        "Токен для синхронизации — вставьте строкой",
                        "Проверить",
                    ),
                };
                match got {
                    Ok(None) => json!({"ok": false, "error": t2("ввод отменён", "input cancelled")}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    Ok(Some(tok)) => {
                        let tok = Zeroizing::new(tok.trim().to_string());
                        // Проверяем ДО записи в Vault: токен, легший на
                        // борт непроверенным, всплыл бы отказом первого
                        // синка, где причину уже не видно за слиянием.
                        if let Err(e) = crate::gitsync::probe(url.trim(), &tok) {
                            return json!({"ok": false, "error": format!("{e:#}")});
                        }
                        let name = record.clone();
                        let secret = tok.to_string();
                        let res = self.vault_mutate(move |v, _| {
                            let now = Self::now_secs();
                            if let Some(r) = v.records.iter_mut().find(|r| r.name == name) {
                                // Запись уже есть — мастер зовут и на
                                // смену протухшего токена.
                                r.secret = secret;
                                r.changed = now;
                            } else {
                                let mut r = Self::parse_record(&json!({
                                    "name": name,
                                    "category": "web",
                                    "tier": "norm",
                                    "auth": ["token"],
                                    "desc": "токен синхронизации рабочего места",
                                }))?;
                                r.secret = secret;
                                r.changed = now;
                                v.records.push(r);
                            }
                            Ok(())
                        });
                        if res.get("ok") != Some(&Value::Bool(true)) {
                            return res;
                        }
                        json!({"ok": true, "record": record})
                    }
                }
            }
            // Токен чтения релизов — тем же путём, что токен бота и
            // токен синка: спрашивает СЛУЖБА своим окном, проверяет по
            // живому серверу и сама кладёт в Vault обычной записью.
            //
            // Проверка здесь особенно нужна: у токенов Gitea есть ОБЛАСТИ,
            // и токен, которым отлично ходит git, к API может не иметь
            // доступа вовсе. Сервер тогда отвечает «target couldn\'t be
            // found» — как будто нет репозитория, — и человек ищет
            // опечатку в адресе вместо прав у токена.
            "update_token" => {
                let Some(repo) = s("repo").filter(|r| !r.trim().is_empty()) else {
                    return json!({"ok": false, "error": t2("нужен адрес репозитория", "the repository address is required")});
                };
                let record = s("record")
                    .filter(|r| !r.trim().is_empty())
                    .unwrap_or_else(|| "update-bot".into());
                match prompt_secret(
                    crate::daemon::t2(
                        "Токен чтения релизов — вставьте строкой",
                        "Release-reading token — paste it here",
                    ),
                    crate::daemon::t2("Проверить", "Check"),
                ) {
                    Ok(None) => json!({"ok": false, "error": t2("ввод отменён", "input cancelled")}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    Ok(Some(tok)) => {
                        let tok = Zeroizing::new(tok.trim().to_string());
                        match crate::update::fetch(repo.trim(), Some(&tok)) {
                            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                            Ok(latest) => {
                                let name = record.clone();
                                let secret = tok.to_string();
                                let res = self.vault_mutate(move |v, _| {
                                    let now = Self::now_secs();
                                    if let Some(r) =
                                        v.records.iter_mut().find(|r| r.name == name)
                                    {
                                        r.secret = secret;
                                        r.changed = now;
                                    } else {
                                        let mut r = Self::parse_record(&json!({
                                            "name": name,
                                            "category": "web",
                                            "tier": "norm",
                                            "auth": ["token"],
                                            "desc": "токен чтения релизов",
                                        }))?;
                                        r.secret = secret;
                                        r.changed = now;
                                        v.records.push(r);
                                    }
                                    Ok(())
                                });
                                if res.get("ok") != Some(&Value::Bool(true)) {
                                    return res;
                                }
                                let mut cfg = crate::update::load();
                                cfg.repo = repo.trim().to_string();
                                cfg.token_record = record.clone();
                                let _ = crate::update::save(&cfg);
                                json!({"ok": true, "record": record, "tag": latest.tag})
                            }
                        }
                    }
                }
            }
            // Настройка git-синка: с url — сохранить, без — показать,
            // с off — забыть. Токен сюда не заходит — только ИМЯ записи
            // Vault с ним.
            "git_sync_config" if req.get("off").and_then(Value::as_bool) == Some(true) => {
                match crate::gitsync::forget() {
                    Ok(()) => {
                        // Синка больше нет — держать его ошибку не за что.
                        *self.sync_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
                        self.sync_fails.store(0, std::sync::atomic::Ordering::Relaxed);
                        json!({"ok": true, "off": true})
                    }
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
            "git_sync_config" => match s("url") {
                Some(url) => {
                    if let Err(e) = crate::gitsync::check_url(&url) {
                        return json!({"ok": false, "error": format!("{e:#}")});
                    }
                    // Куда уезжает Vault и кому отдаётся токен синка.
                    {
                        let old = crate::gitsync::load();
                        let tr = s("token_record").unwrap_or_default();
                        let mut weak = Vec::new();
                        if old.as_ref().map(|c| c.url.as_str()) != Some(url.as_str()) {
                            weak.push(crate::f2!("синхронизировать Vault с {url}", "sync the vault with {url}"));
                        }
                        if !tr.is_empty() && old.as_ref().map(|c| c.token_record.as_str()) != Some(tr.as_str()) {
                            weak.push(crate::f2!("отдавать синку токен из «{tr}»", "send the token from “{tr}” to the sync"));
                        }
                        if !weak.is_empty() {
                            if let Some(v) = self.weaken_guard(&weak.join("; ")) {
                                return v;
                            }
                        }
                    }
                    let cfg = crate::gitsync::Config {
                        url,
                        token_record: s("token_record").unwrap_or_default(),
                        auto: req.get("auto").and_then(Value::as_bool).unwrap_or(false),
                        // По умолчанию ДА: ради этого синк и включают.
                        settings: req.get("settings").and_then(Value::as_bool).unwrap_or(true),
                    };
                    match crate::gitsync::save(&cfg) {
                        Ok(()) => {
                            // Настройка новая — прежняя ошибка и отступ
                            // были про старую, следующая попытка с чистого.
                            *self.sync_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
                            self.sync_fails.store(0, std::sync::atomic::Ordering::Relaxed);
                            json!({"ok": true})
                        }
                        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    }
                }
                None => match crate::gitsync::load() {
                    Some(c) => json!({"ok": true, "url": c.url,
                        "token_record": c.token_record, "auto": c.auto,
                        "settings": c.settings}),
                    None => json!({"ok": true, "url": "", "token_record": "",
                        "auto": false, "settings": true}),
                },
            },
            "backup_targets" => self.backup_targets(),
            // Рутокен и прочие PKCS#11-токены: серийник, прошивка,
            // память. Считаем ОТДЕЛЬНЫМ процессом — вендорская
            // библиотека это чужой код, и грузить его туда, где живут
            // ключи шифрования Vault, мы не станем. Молчит и не падает,
            // если библиотеки нет: тогда интерфейс покажет то, что знает
            // из имени считывателя.
            "rutoken_info" => {
                let exe = std::env::current_exe().unwrap_or_default();
                match std::process::Command::new(exe).args(["rutoken", "--json"]).output() {
                    Ok(o) if o.status.success() => {
                        // Берём ПОСЛЕДНЮЮ строку: впереди может оказаться
                        // чужой вывод — хоть от вендорской библиотеки,
                        // хоть от нас самих, если однажды снова забудем,
                        // что этот stdout читает программа.
                        let text = String::from_utf8_lossy(&o.stdout);
                        let line = text.lines().rev().find(|l| l.trim_start().starts_with('{'));
                        line.and_then(|l| serde_json::from_str::<Value>(l).ok())
                            .unwrap_or_else(|| {
                                json!({"ok": false, "error": t2("разведка ответила не по-нашему", "the probe answered in an unexpected form")})
                            })
                    }
                    Ok(o) => json!({"ok": false,
                        "error": String::from_utf8_lossy(&o.stderr).trim().to_string()}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
            // Полный сброс ключа — отправная точка выдачи ключа человеку.
            // Требуем И серийник, И явное согласие: случайно стереть чужой
            // ключ, перепутав его с «текущим», недопустимо.
            // Снять НАШЕ Vault с токена. Не «сброс токена»: сбросить
            // Рутокен целиком — значит стереть и то, что на нём не наше
            // (ЭЦП удостоверяющего центра, например). Убираем ровно свои
            // объекты и говорим об этом прямо.
            "wipe_token" => {
                let Some(pin) = s("pin") else {
                    return json!({"ok": false, "need": "pin",
                        "error": t2("нужен PIN Рутокена", "the token PIN is required")});
                };
                if req.get("confirm").and_then(Value::as_bool) != Some(true) {
                    return json!({"ok": false,
                        "error": "нужно явное согласие: confirm=true (операция необратима)"});
                }
                let slot = s("serial");
                // Токен открытой сессии из-под себя не чистим.
                if let State::Unlocked { serial, device, .. } = &*self.state.lock().unwrap() {
                    if *device == crate::device::Kind::Rt
                        && slot.as_deref() == Some(serial.as_str())
                    {
                        return json!({"ok": false, "error":
                            t2("это токен открытой сессии — заприте Vault или выберите другой",
                                "this is the token of the open session — lock the vault or pick another one")});
                    }
                }
                let exe = std::env::current_exe().unwrap_or_default();
                let mut cmd = std::process::Command::new(exe);
                cmd.args(["rutoken", "wipe"]);
                if let Some(sl) = &slot {
                    cmd.arg(sl);
                }
                // PIN идёт окружением, а не аргументом: аргументы видны
                // в `ps` любому процессу пользователя.
                cmd.env("AGENT_PIN", &pin);
                match cmd.output() {
                    Ok(o) if o.status.success() => json!({"ok": true}),
                    Ok(o) => json!({"ok": false,
                        "error": String::from_utf8_lossy(&o.stderr).trim().to_string()}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
            "wipe_key" => match (
                req.get("serial")
                    .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string())))
                    .and_then(|s| s.parse::<u32>().ok()),
                req.get("confirm").and_then(Value::as_bool) == Some(true),
            ) {
                (None, _) => json!({"ok": false, "error": "нужен serial стираемого ключа"}),
                (_, false) => json!({"ok": false,
                    "error": "нужно явное согласие: confirm=true (операция необратима)"}),
                (Some(serial), true) => {
                    // Ключ, на котором открыт Vault, из-под себя не стираем.
                    if let State::Unlocked { serial: cur, .. } = &*self.state.lock().unwrap() {
                        if cur.parse::<u32>().ok() == Some(serial) {
                            return json!({"ok": false, "error":
                                t2("это ключ открытой сессии — заприте Vault или выберите для работы другой",
                                "this is the key of the open session — lock the vault or pick another one to work with")});
                        }
                    }
                    match crate::provision::wipe_card(serial) {
                        Ok(r) => json!({"ok": true, "serial": serial.to_string(),
                            "had_vault": r.had_vault, "had_slots": r.had_slots}),
                        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    }
                }
            },
            // Создать Vault на ключе. Идёт СРАЗУ ПОСЛЕ сброса, пока
            // PIN и management заводские: provision опирается именно на
            // них, а смена креды — следующий шаг мастера. Порядок важен,
            // поменяешь местами — провижининг не пройдёт.
            "provision" => {
                let touch = req.get("touch").and_then(Value::as_bool).unwrap_or(false);
                let force = req.get("force").and_then(Value::as_bool).unwrap_or(false);
                // Токен: Vault заводится его собственным путём —
                // ключ-обёртка на борту, обёртки DEK, пустой Vault.
                // Заводского «кода управления» здесь нет, поэтому нужен
                // PIN: у Рутокена право записи — это он и есть.
                if req.get("device").and_then(Value::as_str).and_then(crate::device::Kind::parse)
                    == Some(crate::device::Kind::Rt)
                {
                    let pin = match s("pin") {
                        Some(p) => p,
                        None => return json!({"ok": false, "need": "pin",
                            "error": t2("нужен PIN Рутокена — заводской 12345678, если его не меняли",
                                        "the token PIN is required — factory 12345678 if it was not changed")}),
                    };
                    let slot = s("serial");
                    let mirror = req.get("mirror").and_then(Value::as_bool).unwrap_or(true);
                    return match provision::provision_rt(slot.as_deref(), &pin, mirror, force) {
                        Ok(serial) => {
                            // Запираем, ТОЛЬКО если завели Vault на
                            // железке открытой сессии: Vault на ней новый,
                            // и прежняя сессия не о нём. Мастер выдачи,
                            // готовящий ВТОРОЙ токен, чужую работу
                            // прерывать не должен.
                            let ours = matches!(&*self.state.lock().unwrap(),
                                State::Unlocked { serial: cur, device, .. }
                                    if *device == crate::device::Kind::Rt && *cur == serial);
                            if ours {
                                self.lock();
                            }
                            json!({"ok": true, "serial": serial, "device": "rutoken"})
                        }
                        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    };
                }
                // Серийник задан — работаем ИМЕННО этим ключом. Мастеру
                // выдачи больше не нужно переключать «основной» туда и
                // обратно: лишний механизм, который приходилось объяснять.
                let serial = req
                    .get("serial")
                    .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string())))
                    .and_then(|s| s.parse::<u32>().ok());
                let res = match serial {
                    Some(s) => provision::provision_serial(s, touch, force),
                    None => provision::provision(touch, force),
                };
                match res {
                    Ok(()) => {
                        self.lock(); // Vault новый — прежняя сессия к нему не относится
                        json!({"ok": true})
                    }
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
            // Напоминания: что стоит сделать, с учётом отложенного.
            // Приложение сообщает, где оно лежит. Нужно, чтобы поднять
            // ИМЕННО его, а не другую копию с тем же идентификатором.
            "app_here" => match s("path") {
                Some(p) if std::path::Path::new(&p).exists() => {
                    state_update(&policy_path(), |v| v["app_path"] = json!(p));
                    json!({"ok": true})
                }
                Some(_) => json!({"ok": false, "error": t2("такого пути нет", "there is no such path")}),
                None => json!({"ok": false, "error": "нужен path"}),
            },
            // Личность для входа в ОС по карте: самоподписанный cert в 9A
            // поверх ключа SSH (плюс CHUID и CCC — без них macOS не
            // признаёт карту как PIV). Раньше это умел ТОЛЬКО CLI, и
            // «вход по карте» был выставлен наполовину: мастер ставил
            // профиль, а личности, к которой профиль привязывается, не
            // существовало. На Linux плейбук по той же причине падал на
            // проверке card_cert.
            "os_cert" => {
                if matches!(&*self.state.lock().unwrap(), State::Locked) {
                    return locked();
                }
                let del = req.get("delete").and_then(Value::as_bool) == Some(true);
                let res = if del {
                    crate::os_login::delete_cert().map(|()| String::new())
                } else {
                    crate::os_login::provision_cert()
                };
                match res {
                    Ok(subject) => json!({"ok": true, "subject": subject, "deleted": del}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
            "reminders" => {
                let (unrot, inc) = self.rotation_state();
                json!({"ok": true,
                    "notify": notify_enabled(),
                    "items": crate::remind::to_json(&crate::remind::due(unrot, inc, &self.tokens_due()))})
            }
            // Что человек отодвинул: «напомнить позже» без такого списка
            // превращается в «забыть навсегда» — повод есть, а увидеть,
            // что ты отложил, негде.
            "reminders_hidden" => {
                let (unrot, inc) = self.rotation_state();
                json!({"ok": true, "items": crate::remind::hidden(unrot, inc, &self.tokens_due())
                    .iter()
                    .map(|(r, until)| json!({
                        "id": r.id, "title": r.title, "text": r.text,
                        "until": until, "fix": r.fix,
                    }))
                    .collect::<Vec<_>>()})
            }
            // Отложить поштучно: days — на сколько суток, отсутствует —
            // убрать насовсем. Человек должен уметь и то, и другое.
            "reminder_snooze" => match s("id") {
                Some(id) => {
                    let days = req.get("days").and_then(Value::as_u64).map(|d| d as u32);
                    crate::remind::snooze(&id, days);
                    json!({"ok": true})
                }
                None => json!({"ok": false, "error": "нужен id"}),
            },
            "reminders_reset" => {
                crate::remind::unmute_all();
                json!({"ok": true})
            }
            "add_backup_key" => self.add_backup_key(req),
            "verify_backup" => self.verify_backup(req),
            "harden_ssh" => self.harden_ssh(req, "harden"),
            "harden_preview" => self.harden_ssh(req, "preview"),
            "deploy_key" => self.harden_ssh(req, "deploy"),
            // Смена PIN на настроенном ключе. Замка не требует: старый
            // PIN человек и так вводит, а до разблокировки ключ ему может
            // понадобиться именно потому, что PIN пора сменить.
            "change_pin" => match (s("pin"), s("new_pin")) {
                (Some(old), Some(new)) => {
                    let serial = req
                        .get("serial")
                        .and_then(|v| v.as_str().and_then(|x| x.parse::<u32>().ok())
                            .or_else(|| v.as_u64().map(|x| x as u32)));
                    // Для токена серийник строковый: он не число.
                    let rt = req.get("serial").and_then(Value::as_str)
                        .filter(|_| req.get("device").and_then(Value::as_str)
                            .and_then(crate::device::Kind::parse)
                            == Some(crate::device::Kind::Rt));
                    self.change_pin(&old, &new, serial, rt)
                }
                _ => json!({"ok": false, "error": "нужны pin и new_pin"}),
            },
            // Усилить обёртку ключа Vault до потолка железки. Ключи
            // Vault не меняются, значит резервы, копия вне ключа и
            // резервный код продолжают работать.
            "upgrade_wrap" => match s("pin") {
                Some(pin) => match provision::upgrade_wrap(&pin) {
                    Ok((was, now, bits)) => {
                        // Заголовок переписан — сессия читает его заново;
                        // запирать Vault незачем, ключи Vault те же.
                        json!({"ok": true, "was": was, "now": now, "bits": bits})
                    }
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                },
                None => json!({"ok": false, "need": "pin", "error": "нужен pin"}),
            },
            "first_run" => match (s("pin"), s("new_pin")) {
                (Some(old), Some(new)) => {
                    let serial = req
                        .get("serial")
                        .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string())))
                        .and_then(|x| x.parse::<u32>().ok());
                    self.first_run(&old, &new, serial)
                }
                _ => json!({"ok": false, "error": "нужны pin и new_pin"}),
            },
            "add_record" => match req.get("record") {
                // generate:true — пароль придумывает служба; окно может
                // задать `length` и `charset` (как у агента): капризным
                // формам нужны пароли без символов или PIN из цифр.
                Some(rec) if req.get("generate").and_then(Value::as_bool) == Some(true) => {
                    match Self::gen_from(req) {
                        Ok(pw) => {
                            let has_creds = rec.get("creds").and_then(Value::as_array)
                                .is_some_and(|a| !a.is_empty());
                            let (secret, creds) = Self::place_generated(
                                has_creds, pw, Self::parse_cred_secrets(req));
                            self.add_record(rec, &secret, false, creds)
                        }
                        Err(e) => json!({"ok": false, "error": e}),
                    }
                }
                Some(rec) => self.add_record(
                    rec,
                    s("secret").as_deref().unwrap_or(""),
                    false,
                    Self::parse_cred_secrets(req),
                ),
                None => json!({"ok": false, "error": "нужно record"}),
            },
            "save_claude_token" => match s("token") {
                Some(t) => self.save_claude_token(&t),
                None => json!({"ok": false, "error": "нужен token"}),
            },
            "edit_record" => match (s("name"), req.get("record")) {
                (Some(n), Some(rec)) => self.edit_record(&n, rec, s("secret").as_deref(),
                    Self::parse_cred_secrets(req)),
                _ => json!({"ok": false, "error": "нужны name и record"}),
            },
            // «Всё в записи верно» — отметка с датой, остальное не трогаем.
            // on:false снимает её («надо перепроверить»).
            "mark_verified" => match s("name") {
                Some(n) => {
                    let ts = if req.get("on").and_then(Value::as_bool) == Some(false) { 0 } else { Self::now_secs() };
                    self.vault_mutate(move |v, _| {
                        let r = v.records.iter_mut().find(|r| r.name == n)
                            .ok_or_else(|| t2("запись не найдена", "the record was not found").to_string())?;
                        r.verified = ts;
                        Ok(())
                    })
                }
                None => json!({"ok": false, "error": "нужно name"}),
            },
            "delete_record" => match s("name") {
                Some(n) => self.delete_record(&n),
                None => json!({"ok": false, "error": "нужно name"}),
            },
            // Режим правки: приложение копит правки у себя и присылает их
            // одним списком. Демон состояния черновика не держит нарочно —
            // черновик с секретами на его стороне пришлось бы где-то
            // хранить, а вынутый ключ посреди сессии превратил бы его в
            // мусор, который некому убрать.
            // Второй фактор кодом из аутентификатора. Секрет наружу
            // отдаётся РОВНО ОДИН раз — при заведении, чтобы человек его
            // считал. Прочитать его обратно нельзя ничем: в этом смысл.
            "presence_totp_new" => self.presence_totp_new(),
            "presence_totp_save" => match (s("secret"), s("code")) {
                (Some(sec), Some(c)) => self.presence_totp_save(&sec, &c),
                _ => json!({"ok": false, "error": "нужны secret и code"}),
            },
            "edit_batch" => match req.get("ops") {
                Some(ops) => self.edit_batch(ops),
                None => json!({"ok": false, "error": t2("нужен ops", "ops is required")}),
            },
            // Импорт пачкой — ОДНОЙ транзакцией (одно касание): логины
            // (add/edit) и пасскеи (перевод PKCS#8 из Bitwarden в наш
            // SoftKey) применяются вместе. Умную сверку (что заводить, что
            // дописывать, что пропустить) делает приложение; сюда приходит
            // уже готовый план.
            "import_bw" => self.import_bw(req),
            "p12_import" => match (s("name"), s("path")) {
                (Some(n), Some(pa)) =>
                    self.p12_import(&n, &pa, s("password").as_deref().unwrap_or("")),
                _ => json!({"ok": false, "error": "нужны name и path"}),
            },
            "p12_issue" => match (s("name"), s("pin")) {
                (Some(n), Some(p)) => self.p12_issue(&n, &p),
                (Some(_), None) => json!({"ok": false, "need": "pin",
                    "error": t2("выдача файла: нужен PIN (и касание ключа)", "issuing the file: a PIN (and a touch of the key) is required")}),
                _ => json!({"ok": false, "error": "нужно name"}),
            },
            "p12_retract" => match s("name") {
                Some(n) => self.p12_retract(&n),
                None => json!({"ok": false, "error": "нужно name"}),
            },
            "rotate_token" => match s("name") {
                Some(n) if req.get("access").and_then(Value::as_str).is_some() || req.get("generate").and_then(Value::as_bool) == Some(true) => {
                    let gen = req.get("generate").and_then(Value::as_bool) == Some(true);
                    let val = if gen { Self::strong_password(20) } else { Zeroizing::new(s("secret").unwrap_or_default()) };
                    let r = match req.get("access").and_then(Value::as_str) {
                        Some(a) => self.rotate_access(&n, a, &val),
                        None => self.rotate_token(&n, &val),
                    };
                    if gen && r.get("ok") == Some(&Value::Bool(true)) {
                        let _ = Self::clip_for_25s(&val);
                        return json!({"ok": true, "copied": true});
                    }
                    r
                }
                Some(n) => match s("secret") {
                    Some(sec) => self.rotate_token(&n, &sec),
                    None => json!({"ok": false, "error": "нужны name и secret"}),
                },
                None => json!({"ok": false, "error": "нужно name"}),
            },
            "rotate_commit" => match (s("name"), s("access")) {
                (Some(n), Some(a)) => self.rotate_access_end(&n, &a, true),
                (Some(n), None) => self.rotate_commit(&n),
                _ => json!({"ok": false, "error": "нужно name"}),
            },
            "rotate_revert" => match (s("name"), s("access")) {
                (Some(n), Some(a)) => self.rotate_access_end(&n, &a, false),
                (Some(n), None) => self.rotate_revert(&n),
                _ => json!({"ok": false, "error": "нужно name"}),
            },
            // Прежний пароль (на время смены) — в буфер, на 25 с: на сайте
            // в форме смены его спрашивают. Только у обычного входа.
            "rotate_copy_prev" => match s("name") {
                Some(n) => self.rotate_copy_prev(&n, s("access").as_deref()),
                None => json!({"ok": false, "error": "нужно name"}),
            },
            // Сменить пароль НА СЕРВЕРЕ: служба входит, меняет, проверяет
            // вход новым и только потом закрепляет. Не вышло — откат.
            "pw_change_server" => match s("name") {
                Some(n) => self.pw_change_server(&n, s("access").as_deref(), None, req, None),
                None => json!({"ok": false, "error": "нужно name"}),
            },
            // Где и чем менять пароль каждого входа — для окна смены.
            "pw_backend_info" => match s("name") {
                Some(n) => self.pw_backend_info(&n),
                None => json!({"ok": false, "error": "нужно name"}),
            },
            "server_keys" => self.server_keys_action(req, "list"),
            "server_probe" => self.server_probe(req),
            "access_check" => self.access_check(req),
            "server_key_grant" => self.server_keys_action(req, "grant"),
            "server_key_revoke" => self.server_keys_action(req, "revoke"),
            // Ключи людей и закрытые ключи входов: daemon_keys.rs.
            "person_key_grant" | "person_key_revoke" | "people_access" | "ssh_key_agent" =>
                self.keys_app_op(action, req),
            // Личный доступ человека к серверам (свой ключ + карточка).
            "person_access_grant" | "person_access_revoke" => {
                if !crate::device::verified() {
                    return json!({"ok": false, "error": t2("агент заблокирован — сначала разблокируйте", "the agent is locked — unlock it first")});
                }
                let by = client_label();
                if action == "person_access_grant" { self.person_access_grant(req, &by) } else { self.person_access_revoke(req, &by) }
            }
            "rotate" => match s("name") {
                Some(n) => {
                    let prompt = req.get("prompt").and_then(Value::as_bool) == Some(true);
                    self.rotate_password(&n, s("pin").as_deref(), prompt)
                }
                None => json!({"ok": false, "error": "нужно name"}),
            },
            "copy" => match s("name") {
                Some(n) => {
                    let prompt = req.get("prompt").and_then(Value::as_bool) == Some(true);
                    self.copy(&n, s("pin").as_deref(), prompt, s("access").as_deref())
                }
                None => json!({"ok": false, "error": "нужно name"}),
            },
            "autotype" => match s("name") {
                Some(n) => {
                    let prompt = req.get("prompt").and_then(Value::as_bool) == Some(true);
                    self.autotype(req, &n, s("pin").as_deref(), prompt)
                }
                None => json!({"ok": false, "error": "нужно name"}),
            },
            "ext_save" => self.ext_save(req),
            "get" => match s("name") {
                Some(n) => {
                    let prompt = req.get("prompt").and_then(Value::as_bool) == Some(true);
                    self.get(&n, s("pin").as_deref(), prompt, s("access").as_deref())
                }
                None => json!({"ok": false, "error": "нужно name"}),
            },
            // Ответ окна на запрос PIN, ушедший в приложение вместо
            // системного диалога. `pin` пуст или отсутствует — человек
            // нажал «Отмена». По id: окно могло замешкаться, а запрос
            // за это время смениться, и чужой ответ применять нельзя.
            "prompt_answer" => {
                let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
                let pin = s("pin")
                    .filter(|p| !p.is_empty())
                    .map(Zeroizing::new);
                let ok = deliver_prompt(id, pin,
                    req.get("last_try").and_then(Value::as_bool) == Some(true));
                json!({"ok": ok})
            }
            // Ответ окна на выбор карточки при регистрации пасскея:
            // {id, choice?: имя карточки, new_name?, tier?, cancel?}.
            "placement_answer" => {
                let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
                let mut ans = json!({});
                for k in ["choice", "new_name", "tier"] {
                    if let Some(v) = req.get(k) {
                        ans[k] = v.clone();
                    }
                }
                if req.get("cancel").and_then(Value::as_bool) == Some(true) {
                    ans["cancel"] = json!(true);
                }
                json!({"ok": deliver_placement(id, ans)})
            }
            "pk_create" => {
                let rpid = s("rpid").unwrap_or_default();
                let user = s("user_name").unwrap_or_default();
                let uid = s("user_id").and_then(|u| b64_any(&u));
                match crate::webauthn::create(&rpid, &user, uid.as_deref()) {
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    Ok((key, att, auth_data, spki)) => {
                        let secret = match serde_json::to_string(&key) {
                            Ok(j) => j,
                            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
                        };
                        // Куда сохранить — спрашивает окно (карточки сайта +
                        // новая, уровень = уровень карточки). Окна нет —
                        // авто (дом по адресу / новая обычная). Отмена в
                        // окне — не пишем, пусть решает платформа.
                        let place = match self.ask_pk_place(&rpid, &user) {
                            Ok(p) => p,
                            Err(r) => return r,
                        };
                        match self.pk_store(&rpid, &user, place, secret) {
                            Err(r) => r,
                            Ok(name) => {
                                use base64::Engine;
                                let b = base64::engine::general_purpose::STANDARD;
                                json!({"ok": true, "name": name,
                                    "cred_id": key.cred_id,
                                    "user_id": key.user_id,
                                    "attestation_object": b.encode(att),
                                    // Отдельно — для getAuthenticatorData /
                                    // getPublicKey / toJSON страницы (W3C L3).
                                    "auth_data": b.encode(auth_data),
                                    "public_key": b.encode(spki),
                                    "public_key_alg": -7})
                            }
                        }
                    }
                }
            }
            "pk_import" => {
                let rpid = s("rpid").unwrap_or_default();
                let user = s("user_name").unwrap_or_default();
                let key = match crate::webauthn::import_pkcs8(
                    &rpid, &user,
                    &s("user_handle").unwrap_or_default(),
                    &s("cred_id").unwrap_or_default(),
                    &s("key_pkcs8").unwrap_or_default(),
                ) {
                    Ok(k) => k,
                    Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
                };
                let secret = match serde_json::to_string(&key) {
                    Ok(j) => j,
                    Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
                };
                // Миграция скриптом — без окна: авто-размещение.
                match self.pk_store(&rpid, &user, PkPlace::Auto, secret) {
                    Err(r) => r,
                    Ok(name) => json!({"ok": true, "name": name}),
                }
            }
            // Перенести доступ (v2) из одной карточки в другую — наведение
            // порядка: один аккаунт = одна карточка. Секрет переезжает как
            // есть: AAD критичного доступа — его id, от карточки не зависит.
            // Снять один вход с карточки — из окна (карточка → «Удалить
            // вход»). Тот же код, что у агента (`drop_access`): единственный
            // вход так не снять, это удаление записи целиком.
            "cred_delete" => match (s("name"), s("access")) {
                (Some(n), Some(id)) => self.vault_mutate(move |v, _crit| Self::drop_access(v, &n, &id)),
                _ => json!({"ok": false, "error": t2("нужны name и access", "name and access are required")}),
            },
            "cred_move" => match (s("from"), s("access"), s("into")) {
                (Some(from), Some(id), Some(into)) if from != into => {
                    self.vault_mutate(move |v, _crit| Self::move_access(v, &from, &id, &into))
                }
                _ => json!({"ok": false, "error": "нужны from, access, into (разные карточки)"}),
            },
            // Честная проверка PIN — прежде чем запечатать его копию под
            // Touch ID. Именно VERIFY на карте: открытая сессия (pin_ok)
            // ничего не доказывает. Неверный PIN тратит попытку, как любой
            // неверный ввод, — поэтому окно зовёт это только по явному
            // действию человека.
            "pin_check" => match s("pin") {
                Some(pin) => {
                    let pin = Zeroizing::new(pin);
                    let r = match crate::device::preferred() {
                        crate::device::Kind::Yubi => crate::card::with(|yk| {
                            crate::card::guard(yk.serial().0)?;
                            crate::card::verify_counted(yk, pin.as_bytes()).map_err(|e| {
                                crate::card::note_pin_fail();
                                anyhow::anyhow!("PIN не принят: {e}")
                            })
                        }),
                        crate::device::Kind::Rt => crate::device::with_pin(&pin, |_| Ok(())),
                    };
                    match r {
                        Ok(()) => json!({"ok": true}),
                        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    }
                }
                None => json!({"ok": false, "error": "нужен pin"}),
            },
            // Снять пасскей с карточки. Отдельное действие, а не правка:
            // форма записи слот не трогает вовсе, случайно не сотрёшь.
            "pk_detach" => match s("name") {
                Some(n) => {
                    let n2 = n.clone();
                    self.vault_mutate(move |v, _crit| {
                        let r = v.records.iter_mut().find(|x| x.name == n2)
                            .ok_or_else(|| "запись не найдена".to_string())?;
                        if r.passkey.is_empty() {
                            return Err("у записи нет пасскея-слота".to_string());
                        }
                        r.passkey = String::new();
                        Ok(())
                    })
                }
                None => json!({"ok": false, "error": "нужно name"}),
            },
            // Переезд прежних отдельных пасскей-записей в карточки
            // сайтов. План считается заранее и целиком возвращается:
            // что переехало, что пропущено и ПОЧЕМУ — молча не пропускаем
            // ничего. Сама пересадка — одна транзакция.
            "pk_attach" => {
                let (moves, converts, skipped) = match &*self.state.lock().unwrap() {
                    State::Locked => return locked(),
                    State::Unlocked { vault, .. } => passkey_migration_plan(&vault.records),
                };
                if moves.is_empty() && converts.is_empty() {
                    return json!({"ok": true, "attached": 0,
                        "skipped": skipped.iter().map(|(n, why)|
                            json!({"name": n, "why": why})).collect::<Vec<_>>()});
                }
                let plan = moves.clone();
                let conv = converts.clone();
                let res = self.vault_mutate(move |v, crit| {
                    let now = Self::now_secs();
                    for (lname, hname) in &plan {
                        // Секрет прежней записи: обычная — из памяти,
                        // критичная — вторым слоем (за ключом идём к 9D).
                        let secret = {
                            let l = v.records.iter().find(|x| &x.name == lname)
                                .ok_or_else(|| format!("«{lname}» исчезла"))?;
                            if l.tier == "crit" {
                                match &l.sealed {
                                    Some(sl) => sl.open(crit.dek()?, lname)
                                        .map_err(|e| format!("«{lname}»: {e}"))?
                                        .to_string(),
                                    None => return Err(format!("«{lname}»: критичная без секрета")),
                                }
                            } else {
                                l.secret.clone()
                            }
                        };
                        // Битый пасскей валит ВСЮ пересадку — как в
                        // import_bw: атомарность — защита, а не каприз.
                        crate::webauthn::SoftKey::parse(&secret)
                            .map_err(|e| format!("«{lname}»: {e}"))?;
                        let h = v.records.iter_mut().find(|x| &x.name == hname)
                            .ok_or_else(|| format!("карточка «{hname}» исчезла"))?;
                        h.passkey = secret;
                        v.bury(lname, now);
                    }
                    // Сироты → своя карточка сайта: имя = хост, ключ в слот,
                    // метка старого вида снята. Старую запись закапываем и
                    // кладём новую (так синк не воскресит прежнее имя).
                    let mut used: std::collections::HashSet<String> =
                        v.records.iter().map(|r| r.name.clone()).collect();
                    for lname in &conv {
                        let idx = v.records.iter().position(|x| &x.name == lname)
                            .ok_or_else(|| format!("«{lname}» исчезла"))?;
                        let secret = v.records[idx].secret.clone();
                        crate::webauthn::SoftKey::parse(&secret)
                            .map_err(|e| format!("«{lname}»: {e}"))?;
                        used.remove(lname);
                        let mut nr = v.records[idx].clone();
                        nr.name = Self::uniquify(addr_host(&nr.addr).to_string(), &mut used);
                        nr.auth.retain(|a| a != "passkey_soft"); // больше не «старый вид»
                        nr.secret = String::new();
                        nr.sealed = None;
                        nr.passkey = secret; // ключ — в слот карточки
                        nr.changed = now;
                        nr.prev_secret = None;
                        nr.prev_sealed = None;
                        nr.prev_changed = 0;
                        v.bury(lname, now);
                        v.records.push(nr);
                    }
                    Ok(())
                });
                if res.get("ok") == Some(&Value::Bool(true)) {
                    json!({"ok": true, "attached": moves.len() + converts.len(),
                        "moves": moves.iter().map(|(l, h)|
                            json!({"from": l, "to": h})).collect::<Vec<_>>(),
                        "converted": converts,
                        "skipped": skipped.iter().map(|(n, why)|
                            json!({"name": n, "why": why})).collect::<Vec<_>>()})
                } else {
                    res
                }
            }
            // Кто может войти на этот сайт: расширению нужен выбор
            // аккаунта ДО похода за секретом. Отдаём только открытое.
            "pk_list" => {
                let rpid = s("rpid").unwrap_or_default();
                match &*self.state.lock().unwrap() {
                    State::Locked => locked(),
                    State::Unlocked { vault, .. } => json!({"ok": true,
                        "keys": vault.records.iter()
                            .filter(|r| !r.passkey.is_empty()
                                || r.auth.iter().any(|a| a == "passkey_soft"))
                            .filter(|r| rpid.is_empty() || addr_host(&r.addr) == rpid)
                            .map(|r| {
                                let raw = if r.passkey.is_empty() { &r.secret } else { &r.passkey };
                                let key = crate::webauthn::SoftKey::parse(raw).ok();
                                let cred = key
                                    .as_ref()
                                    .map(|k| crate::webauthn::cred_id_for_site(&k.cred_id))
                                    .unwrap_or_default();
                                let pk_user = key
                                    .as_ref()
                                    .map(|k| k.user_name.clone())
                                    .unwrap_or_default();
                                json!({"name": r.name,
                                    "user_name": r.username, "tier": r.tier,
                                    "pk_user": pk_user,
                                    "cred_id": cred})
                            })
                            .collect::<Vec<_>>()}),
                }
            }
            // Ассерция: подпись authData‖clientDataHash ключом записи.
            "pk_get" => {
                let (Some(name), Some(hash)) = (s("name"), s("client_hash")) else {
                    return json!({"ok": false, "error": "нужны name и client_hash"});
                };
                let Some(hash) = b64_any(&hash) else {
                    return json!({"ok": false, "error": "client_hash не base64"});
                };
                // Пасскей из слота карточки или из прежней отдельной
                // записи. Гейт В ОБОИХ случаях — тот же get, что показ и
                // копирование: подпись пасскеем снимает с записи ту же
                // защиту и стоить обязана столько же (у критичной —
                // присутствие и PIN). Как totp_code: слот читаем из
                // памяти, а get зовём ради ворот.
                let slot = match &*self.state.lock().unwrap() {
                    State::Locked => return locked(),
                    State::Unlocked { vault, .. } => match vault.records.iter()
                        .find(|r| r.name == name)
                    {
                        None => return json!({"ok": false, "error": "запись не найдена"}),
                        Some(r) => r.passkey.clone(),
                    },
                };
                let prompt = req.get("prompt").and_then(Value::as_bool) == Some(true);
                let got = self.get(&name, s("pin").as_deref(), prompt, None);
                if got.get("ok") != Some(&Value::Bool(true)) {
                    return got;
                }
                let value = got.get("value").and_then(Value::as_str).unwrap_or("");
                let key = match crate::webauthn::SoftKey::parse(
                    if slot.is_empty() { value } else { &slot },
                ) {
                    Ok(k) => k,
                    Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
                };
                match crate::webauthn::assert(&key, &hash) {
                    Ok((auth_data, sig)) => {
                        use base64::Engine;
                        json!({"ok": true,
                        // rawId сайту — нормализованный (см. cred_id_for_site):
                        // импортированный из Bitwarden UUID иначе не совпал бы
                        // с тем, что сайт хранит, и вход бы отвергался.
                        "cred_id": crate::webauthn::cred_id_for_site(&key.cred_id),
                        "user_id": key.user_id,
                        "user_name": key.user_name,
                        "auth_data": base64::engine::general_purpose::STANDARD.encode(auth_data),
                        "sig": base64::engine::general_purpose::STANDARD.encode(sig)})
                    }
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
            // Политики. Настоящие: значение живёт в демоне и переживает
            // перезапуск. Чего демон не умеет — того здесь нет.
            // Профиль «только-карта» (macOS): пишем .mobileconfig в
            // каталог демона и отдаём путь — приложение откроет его в
            // Настройках. Контент забандлен, репо рядом не нужен.
            #[cfg(target_os = "macos")]
            "os_profile" => {
                let which = s("which");
                let (name, body) = match which.as_deref() {
                    Some("only") => ("smartcard-only.mobileconfig",
                        include_str!("profiles/smartcard-only.mobileconfig")),
                    _ => ("smartcard-soft.mobileconfig",
                        include_str!("profiles/smartcard-soft.mobileconfig")),
                };
                let p = dir().join(name);
                match std::fs::write(&p, body) {
                    Ok(()) => json!({"ok": true, "path": p.to_string_lossy()}),
                    Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                }
            }
            // Белый список клиентов по cdhash. Работает без Apple Dev ID.
            "trust" => {
                let (enforce, mut allow) = trust_load();
                match s("op").as_deref() {
                    // «me» — подпись того, кто сейчас спрашивает: панель
                    // доверия показывает свою сборку и свой TeamID, а не
                    // отсылает человека искать их снаружи.
                    Some("list") => json!({"ok": true, "enforce": enforce,
                        "allow": allow, "seen": seen_clients(),
                        "renewed": renewed(&allow, &seen_clients()),
                        "me": client_sig_json(),
                        // Аварийный выход из строгого режима — удалить
                        // этот файл. Путь говорим сами: искать его негде.
                        "file": trust_path().to_string_lossy()}),
                    // Доверять ОДНОМУ виденному, по хешу. Появилось после
                    // того, как «доверять всем виденным» одной кнопкой
                    // впустило посторонний питоновский клиент, стучавшийся
                    // ради проверки: список тем самым впустил ровно того,
                    // от кого заводился.
                    Some("allow") => match s("cdhash") {
                        Some(h) if !h.trim().is_empty() => {
                            let h = h.trim().to_string();
                            let seen = seen_clients();
                            match seen.get(&h) {
                                None => json!({"ok": false,
                                    "error": t2("такого среди виденных нет — обратитесь к службе этой программой", "not among those seen — contact the service with that program")}),
                                Some(label) => {
                                    allow.insert(h, label.clone());
                                    match trust_save(enforce, &allow) {
                                        Ok(()) => json!({"ok": true, "allow": allow}),
                                        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                                    }
                                }
                            }
                        }
                        _ => json!({"ok": false, "error": "нужен cdhash"}),
                    },
                    // Обновить отпечаток: тот же файл, новая сборка.
                    //
                    // Не «добавить рядом», а ЗАМЕНИТЬ: старая сборка на
                    // диске уже не та, и держать её хеш в списке значит
                    // копить доверие к тому, чего нет. Заменяем только
                    // пару, которую сами же и предложили, — произвольный
                    // хеш этим путём не протащить.
                    Some("renew") => match (s("old"), s("new")) {
                        (Some(o), Some(n)) if !o.trim().is_empty() && !n.trim().is_empty() => {
                            let (o, n) = (o.trim().to_string(), n.trim().to_string());
                            let pairs = renewed(&allow, &seen_clients());
                            let ok = pairs.iter().any(|p| {
                                p["old"].as_str() == Some(&o) && p["new"].as_str() == Some(&n)
                            });
                            if !ok {
                                return json!({"ok": false,
                                    "error": t2("эта пара не предлагалась — обновлять нечего", "this pair was not offered — there is nothing to update")});
                            }
                            let label = allow.remove(&o).unwrap_or_default();
                            allow.insert(n, label);
                            match trust_save(enforce, &allow) {
                                Ok(()) => json!({"ok": true, "allow": allow}),
                                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                            }
                        }
                        _ => json!({"ok": false, "error": t2("нужны old и new", "old and new are required")}),
                    },
                    // Доверять всем виденным с последнего старта демона.
                    // Оставлено для случая «своя машина, только что подняли
                    // свои программы», но кнопкой в интерфейсе больше не
                    // висит: там теперь доверяют поимённо.
                    Some("trust_seen") => {
                        let seen = seen_clients();
                        if seen.is_empty() {
                            return json!({"ok": false,
                                "error": "никого не видел — сначала обратитесь к службе теми клиентами, что доверяете"});
                        }
                        for (h, l) in seen { allow.insert(h, l); }
                        match trust_save(enforce, &allow) {
                            Ok(()) => json!({"ok": true, "allow": allow}),
                            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                        }
                    }
                    // Доверие по подписи разработчика: переживает
                    // обновления бинаря (cdhash меняется каждой сборкой).
                    Some("team") => match s("team") {
                        Some(t) if !t.trim().is_empty() => {
                            allow.insert(format!("team:{}", t.trim()),
                                s("label").unwrap_or_else(|| "команда разработчика".into()));
                            match trust_save(enforce, &allow) {
                                Ok(()) => json!({"ok": true, "allow": allow}),
                                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                            }
                        }
                        _ => json!({"ok": false, "error": "нужен team (TeamID подписи)"}),
                    },
                    Some("forget") => match s("cdhash") {
                        Some(h) if !h.trim().is_empty() => {
                            if allow.remove(h.trim()).is_none() {
                                return json!({"ok": false,
                                    "error": t2("такого в списке нет", "not in the list")});
                            }
                            // Убрать САМОГО СЕБЯ при включённом строгом
                            // режиме = захлопнуть дверь изнутри: уже
                            // следующее соединение этой же программы
                            // будет отклонено, и выключать строгий будет
                            // нечем. Тот же довод, что при включении на
                            // пустом списке. Опустошение — частный случай.
                            let me = client_sig_json();
                            let mine = me.get("cdhash").and_then(Value::as_str)
                                == Some(h.trim())
                                || me.get("team").and_then(Value::as_str)
                                    .map(|t| format!("team:{t}"))
                                    .as_deref()
                                    == Some(h.trim());
                            if enforce && (mine || allow.is_empty()) {
                                return json!({"ok": false,
                                    "error": t2("строгий режим включён, а это пропуск того, кто спрашивает — сначала выключите строгий", "strict mode is on and this is the pass of the caller — turn strict mode off first")});
                            }
                            match trust_save(enforce, &allow) {
                                Ok(()) => json!({"ok": true, "allow": allow}),
                                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                            }
                        }
                        _ => json!({"ok": false, "error": "нужен cdhash"}),
                    },
                    // Включение enforce с ПУСТЫМ списком = самоблокировка:
                    // после него ни один клиент не пройдёт, даже CLI, чтобы
                    // выключить. Запрещаем.
                    Some("enforce") => {
                        // На Linux включать нечего: служба всё равно не
                        // станет по нему отказывать (см. serve). Молча
                        // сохранить mode=enforce значило бы соврать —
                        // человек считал бы, что защита стоит.
                        if cfg!(target_os = "linux") {
                            return json!({"ok": false,
                                "error": t2(
                                    "строгий режим на Linux не работает: контрольная сумма снимается с пусковой заглушки, а не с кода, и файл списка переписывает тот же пользователь — защита остаётся на касании ключа и PIN",
                                    "strict mode does not work on Linux: the fingerprint covers the launcher stub rather than the code, and the list file is writable by the very user it guards against — protection stays with the key touch and the PIN")});
                        }
                        if allow.is_empty() {
                            return json!({"ok": false,
                                "error": "список пуст — сначала trust_seen, иначе запрёте сами себя"});
                        }
                        match trust_save(true, &allow) {
                            Ok(()) => json!({"ok": true, "enforce": true}),
                            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                        }
                    }
                    Some("off") => match trust_save(false, &allow) {
                        Ok(()) => json!({"ok": true, "enforce": false}),
                        Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
                    },
                    _ => json!({"ok": false,
                        "error": "op: list|trust_seen|enforce|off|forget|team"}),
                }
            }
            "policy" => {
                // Снять автозамок, замок по извлечению ключа или удлинить
                // простой — ослабление: PIN и касание (см. weaken_guard).
                {
                    let ord = std::sync::atomic::Ordering::Relaxed;
                    let mut weak = Vec::new();
                    if req.get("autolock").and_then(Value::as_bool) == Some(false) && self.autolock.load(ord) {
                        weak.push(t2("выключить автозамок", "turn off auto-lock").to_string());
                    }
                    if req.get("lock_on_removal").and_then(Value::as_bool) == Some(false)
                        && self.lock_on_removal.load(ord) {
                        weak.push(t2("не запирать Vault, когда ключ вынут", "keep the vault open when the key is removed").to_string());
                    }
                    if let Some(m) = req.get("idle_minutes").and_then(Value::as_u64) {
                        if m.clamp(1, 480) > idle_minutes() {
                            weak.push(crate::f2!("замок после {m} мин простоя", "lock after {m} min idle"));
                        }
                    }
                    if !weak.is_empty() {
                        if let Some(v) = self.weaken_guard(&weak.join("; ")) {
                            return v;
                        }
                    }
                }
                // Смена основного ключа: пустая строка снимает выбор.
                // Меняем — ЗАПИРАЕМ: у другого ключа свой PIN и свой Vault,
                // держать открытой сессию прежнего было бы враньём о том,
                // что открыто. Соединение с картой тоже забываем, иначе
                // следующая операция ушла бы на старый ключ.
                if let Some(p) = req.get("primary") {
                    // Снять выбор — ТОЛЬКО пустой строкой. Мусор («abc»,
                    // «-1», число не влезающее в u32) раньше молча означал
                    // «снять» и запирал Vault: опечатка в скрипте теряла
                    // настройку. Теперь честный отказ.
                    let want: Option<Option<u32>> = match p {
                        Value::String(s) if s.trim().is_empty() => Some(None),
                        Value::String(s) => s.trim().parse::<u32>().ok().map(Some),
                        Value::Number(n) => n.as_u64().filter(|v| *v <= u32::MAX as u64)
                            .map(|v| Some(v as u32)),
                        Value::Null => Some(None),
                        _ => None,
                    };
                    let Some(want) = want else {
                        return json!({"ok": false,
                            "error": "primary — серийник ключа или пустая строка"});
                    };
                    if want != primary_serial() {
                        save_primary(want);
                        self.lock();
                    }
                }
                // Смена РАБОЧЕЙ ЖЕЛЕЗКИ — по той же причине с замком: у
                // ключа и токена свои PIN и свои Vault, и держать открытой
                // сессию прежней железки значило бы врать о том, что
                // открыто.
                if let Some(dev) = req.get("device").and_then(Value::as_str) {
                    let Some(k) = crate::device::Kind::parse(dev.trim()) else {
                        return json!({"ok": false,
                            "error": t2("device — «yubikey» или «rutoken»", "device is either “yubikey” or “rutoken”")});
                    };
                    if k != primary_device() {
                        save_primary_device(k);
                        self.lock();
                    }
                }
                // Какой Рутокен рабочий: серийник или номер слота; пустая
                // строка снимает выбор.
                if let Some(rt) = req.get("primary_rt").and_then(Value::as_str) {
                    let want = rt.trim();
                    let want = if want.is_empty() { None } else { Some(want) };
                    if want.map(str::to_string) != primary_rt() {
                        save_primary_rt(want);
                        self.lock();
                    }
                }
                if let Some(on) = req.get("notify").and_then(Value::as_bool) {
                    state_update(&policy_path(), |v| v["notify"] = json!(on));
                }
                if let Some(on) = req.get("open_on_insert").and_then(Value::as_bool) {
                    state_update(&policy_path(), |v| v["open_on_insert"] = json!(on));
                }
                if let Some(on) = req.get("autolock").and_then(Value::as_bool) {
                    self.autolock.store(on, std::sync::atomic::Ordering::Relaxed);
                    save_autolock(on);
                }
                if let Some(on) = req.get("lock_on_removal").and_then(Value::as_bool) {
                    self.lock_on_removal.store(on, std::sync::atomic::Ordering::Relaxed);
                    save_lock_on_removal(on);
                }
                if let Some(m) = req.get("idle_minutes").and_then(Value::as_u64) {
                    save_idle_minutes(m);
                }
                json!({"ok": true,
                    "autolock": self.autolock.load(std::sync::atomic::Ordering::Relaxed),
                    "lock_on_removal": self.lock_on_removal.load(std::sync::atomic::Ordering::Relaxed),
                    "idle_minutes": idle_minutes(),
                    "notify": notify_enabled(),
                    "open_on_insert": open_on_insert(),
                    "primary": primary_serial().map(|s| s.to_string()).unwrap_or_default(),
                    "device": primary_device().as_str(),
                    "primary_rt": primary_rt().unwrap_or_default()})
            }
            other => json!({"ok": false, "error": format!("неизвестное действие: {other}")}),
        }
    }
}

/// Нативный диалог PIN. Расширение PIN не вводит вовсе: браузер — самая
/// атакуемая часть системы, рядом чужой веб-контент, и PIN туда заходить
/// не должен. Пока приложения нет, диалог поднимает системный osascript;
/// окно приложения потом заменит его в этом же месте.
///
/// Диалоги сериализованы: два запроса подряд — два диалога по очереди,
/// а не два окна поверх друг друга.
pub(crate) fn prompt_pin(reason: &str) -> Result<Zeroizing<String>> {
    prompt_secret(reason, "Открыть")?.context(t2("ввод PIN отменён", "PIN entry cancelled"))
}

/// То же окно, но с другим словом на кнопке — и с честным ответом о том,
/// ЧТО именно произошло.
///
/// «Открыть» верно там, где вводят PIN и открывают Vault, и неверно
/// там, где подтверждают код присутствия: открывать в этот момент нечего.
/// Слово на кнопке — единственное, что человек читает перед нажатием.
///
/// `Ok(None)` — человек отказался: нажал «Отмена», оставил пусто или не
/// ответил до срока. `Err` — спросить НЕЧЕМ: в системе нет окна. Разница
/// не косметическая: отказ приезжал наверх тупиком, и приложение
/// предлагало обходной путь тому, кто просто передумал.
pub(crate) fn prompt_secret(
    reason: &str,
    button: &str,
) -> Result<Option<Zeroizing<String>>> {
    use std::sync::OnceLock;
    static ONE_AT_A_TIME: OnceLock<Mutex<()>> = OnceLock::new();
    let _g = ONE_AT_A_TIME.get_or_init(|| Mutex::new(())).lock();

    if let Some(ans) = prompt_via_app(reason, button) {
        return Ok(ans);
    }

    let beat = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    {
        let alive = beat.clone();
        std::thread::spawn(move || {
            while alive.load(std::sync::atomic::Ordering::Relaxed) {
                note_activity();
                std::thread::sleep(Duration::from_secs(5));
            }
        });
    }
    /// Остановить сердце на любом выходе — включая ранний `?`.
    struct Beat(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl Drop for Beat {
        fn drop(&mut self) {
            self.0.store(false, std::sync::atomic::Ordering::Relaxed);
            // И отметить сам ответ: человек только что был у клавиатуры.
            note_activity();
        }
    }
    let _beat = Beat(beat);

    // Linux: zenity (GNOME/Pop!_OS), откат на kdialog (KDE).
    #[cfg(target_os = "linux")]
    {
        // Слово на кнопке здесь назвать нечем: и zenity, и kdialog в
        // режиме пароля рисуют свои «OK/Отмена» и переименовать их не
        // дают. Гасим предупреждение явно, а не именем с подчёркиванием:
        // параметр НУЖЕН, просто эта система его не умеет.
        let _ = button;
        for (cmd, args) in [
            ("zenity", vec!["--entry", "--hide-text", "--title", "xFloat", "--text", reason]),
            ("kdialog", vec!["--password", reason]),
        ] {
            if let Ok(out) = std::process::Command::new(cmd).args(&args).output() {
                if out.status.success() {
                    let pin = String::from_utf8_lossy(&out.stdout).trim_end().to_string();
                    if pin.is_empty() {
                        return Ok(None);
                    }
                    return Ok(Some(Zeroizing::new(pin)));
                }
                // zenity/kdialog вернули ненулевой код — нажали «Отмена».
                return Ok(None);
            }
        }
        anyhow::bail!("{}", t2("нет диалога PIN: поставьте zenity или kdialog", "no PIN dialog: install zenity or kdialog"));
    }
    // Windows: системного диалога у службы нет (окно ввода из фонового
    // процесса без окна — отдельная работа,).
    // PIN спрашивает окно xFloat — путь выше; не ответило — честный отказ.
    #[cfg(windows)]
    {
        let _ = (reason, button);
        anyhow::bail!("{}", t2("PIN спрашивает окно xFloat — откройте его",
                               "the xFloat window asks for the PIN — open it"));
    }
    #[cfg(target_os = "macos")]
    {

    // Текст попадает в исходник AppleScript — кавычки и косые экранируем,
    // имя записи приходит из Vault и может содержать что угодно.
    // Литерал AppleScript однострочный: перевод строки в reason (имя
    // записи приезжает синком) сломал бы диалог. Управляющие символы
    // выкидываем, кавычку и слэш экранируем.
    let safe: String = reason
        .chars()
        .filter(|c| !c.is_control())
        .flat_map(|c| match c {
            '"' => vec!['\\', '"'],
            '\\' => vec!['\\', '\\'],
            c => vec![c],
        })
        .collect();
    let icon_clause = {
        let p = dir().join("xfloat-icon.png");
        if !p.exists() {
            let _ = std::fs::write(&p, include_bytes!("../assets/xfloat-icon.png"));
        }
        if p.exists() {
            format!("with icon file (POSIX file \"{}\") ", p.to_string_lossy())
        } else {
            String::new()
        }
    };
    let script = format!(
        "display dialog \"{safe}\" with title \"xFloat\" \
         default answer \"\" with hidden answer {icon_clause}buttons {{\"Отмена\", \"{button}\"}} \
         default button \"{button}\" cancel button \"Отмена\" giving up after 60"
    );
    let out = std::process::Command::new("osascript")
        .arg("-e")
        .arg(&script)
        .output()
        .context(t2("запуск osascript", "starting osascript"))?;
    // Ненулевой код osascript здесь значит «нажали Отмена»: сам запуск
    // уже удался, иначе мы бы не дошли досюда.
    if !out.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    if text.contains("gave up:true") {
        return Ok(None);
    }
    let pin = text
        .split("text returned:")
        .nth(1)
        .map(|t| t.split(", gave up").next().unwrap_or(t).trim_end())
        .unwrap_or("");
    if pin.is_empty() {
        return Ok(None);
    }
    Ok(Some(Zeroizing::new(pin.to_string())))
    }
}

/// Состояние обновлений одним куском: и в ответ на «update», и в
/// готовность. Один вид — один код, иначе экраны разъедутся.
fn update_json(c: &crate::update::Config) -> Value {
    let pending = crate::update::pending(c);
    // Чем ставить и что именно. Спрашиваем менеджер пакетов каждый раз:
    // сюда приходят только по кнопке из настроек, а не опросом, и ответ
    // должен быть свежим — иначе после установки окно будет показывать
    // старую версию и уверять, что обновление ещё ждёт.
    let inst = crate::update::installed();
    let asset = pending
        .zip(inst.as_ref())
        .and_then(|(l, i)| crate::update::pick(&l.assets, i));
    json!({
        "current": crate::update::current(),
        // Что лежит на диске по мнению менеджера пакетов. От «current»
        // отличается ровно в один момент — когда пакет уже поставлен, а
        // служба ещё старая. Это и надо показать, а не спрятать.
        "pkg": inst.as_ref().map(|i| i.pkg.clone()),
        "pkg_version": inst.as_ref().map(|i| i.version.clone()),
        "fmt": inst.as_ref().map(|i| i.fmt),
        "asset": asset.map(|a| a.name.clone()),
        "asset_size": asset.map(|a| a.size),
        "ext": crate::update::ext(),
        // Общий токен из пакета: с ним проверка работает и на замке, и
        // без записи в Vault. Окну это надо, чтобы не звать заводить
        // запись там, где она не нужна.
        "shared_token": crate::update::has_packaged_token(),
        // Ключ подписи релизов в сборке: без него «Обновить» не ставит,
        // а только ведёт на страницу релиза.
        "signing_key": crate::release_sig::have_key(),
        "auto_install": c.auto_install,
        "repo": c.repo,
        "token_record": c.token_record,
        "auto": c.auto,
        "checked": c.checked,
        "skip": c.skip,
        "available": pending.is_some(),
        "tag": pending.map(|l| l.tag.clone()),
        "name": pending.map(|l| l.name.clone()),
        "notes": pending.map(|l| l.body.clone()),
        "url": pending.map(|l| l.url.clone()),
    })
}

/// Похожа ли строка на секрет, вставленный не туда. Ловим главное:
/// длинные сплошные hex/base64-простыни без пробелов. Обычные имена
/// («git-sync-token», «почта Иванова») сюда не попадают.
fn looks_like_secret(s: &str) -> bool {
    let n = s.len();
    if n < 24 || s.contains(char::is_whitespace) {
        return false;
    }
    let hexish = s.chars().all(|c| c.is_ascii_hexdigit());
    let b64ish = n >= 32
        && s.chars().all(|c| c.is_ascii_alphanumeric() || "+/=_-".contains(c))
        && s.chars().any(|c| c.is_ascii_digit())
        && s.chars().any(|c| c.is_ascii_uppercase())
        && s.chars().any(|c| c.is_ascii_lowercase());
    hexish || b64ish
}

/// Base64 в ЛЮБОМ ходовом виде: standard или url-safe, с padding или
/// без. WebAuthn-мост считает в base64url без «=», прочие клиенты — в
/// классике; строгий декодер одного вида здесь ловил бы половину живых
/// строк (и ловил: вход пасскеем не работал вовсе).
fn b64_any(s: &str) -> Option<Vec<u8>> {
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    use base64::Engine;
    // Padding любой, хвостовые биты не проверяем: нам нужны БАЙТЫ из
    // чужой строки, а не сертификат её каноничности.
    let eng = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    eng.decode(s.trim().replace('-', "+").replace('_', "/")).ok()
}

/// Доступ для ИИ через MCP (см. mcp.rs). Политика целиком здесь, в
/// службе: MCP-процесс — только транспорт.
impl Daemon {
    /// Доступ агента ТЕКУЩЕГО запроса MCP. Запирание доступ не гасит:
    /// только срок или «Отозвать». Просроченные снимаем по ходу.
    fn ai_current(&self) -> Option<AiGrant> {
        let now = Self::now_secs();
        if AI_GRANT.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|g| g.until <= now) {
            ai_expire_tick();
        }
        // Доступ того ПРОЦЕССА, что спрашивает (aibind.rs). Имя, которым
        // процесс назвался, доступа не даёт.
        let me = CUR_PROC.with(|c| c.get())?;
        AI_GRANT.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|g| holds(g, Some(me))).cloned()
    }

    /// Процесс MCP текущего соединения — от ядра: номер из сокета, время
    /// запуска, родитель, папка. Имя клиента — из запроса (только подпись).
    fn mcp_peer(req: &Value) -> crate::aibind::McpPeer {
        use crate::aibind::{McpPeer, ProcId};
        let pid = CONN_PID.with(|c| c.get());
        let f = crate::procinfo::facts(pid).unwrap_or_default();
        let parent = crate::procinfo::facts(f.ppid).filter(|_| f.ppid > 1);
        let signed = signer_of(ProcId { pid, start: f.start });
        McpPeer {
            // Время запуска 0 — ядро не ответило: такой процесс ни с кем не
            // совпадёт (у живых оно всегда есть).
            proc: ProcId { pid, start: f.start },
            parent: parent.as_ref().map(|p| ProcId { pid: f.ppid, start: p.start }),
            parent_name: parent.map(|p| p.name).unwrap_or_default(),
            cwd: f.cwd,
            client: crate::aibind::clean_client(
                req.get("client").and_then(Value::as_str),
                req.get("agent").and_then(Value::as_str)),
            session: crate::procinfo::env_of(pid, "CLAUDE_CODE_HOST_SESSION_ID").unwrap_or_default(),
            root: signed.as_ref().map(|(r, _)| *r),
            signer: signed.map(|(_, s)| s).unwrap_or_default(),
        }
    }

    fn mcp_bind(&self, me: &crate::aibind::McpPeer, ask: RebindAsk) -> String {
        CUR_PROC.with(|c| c.set(Some(me.proc)));
        let who = me.who();
        if let Found::Mine(g) = Self::mcp_find(me) {
            return g;
        }
        if ask == RebindAsk::No || me.proc.start == 0 {
            return who;
        }
        // Кто-то из этого же процесса уже спрашивает — дождаться и
        // посмотреть заново: ответ мог всё решить.
        let lock = rebind_lock(me.proc);
        let _one = lock.lock().unwrap_or_else(|e| e.into_inner());
        let (gwho, old) = match Self::mcp_find(me) {
            Found::Mine(g) => return g,
            Found::Ask(g, old) => (g, old),
            Found::None => return who,
        };
        let now = Self::now_secs();
        if AI_REBIND_NO.lock().unwrap_or_else(|e| e.into_inner()).contains(&me.proc)
            || (ask == RebindAsk::Ssh && AI_REBIND_QUIET.lock().unwrap_or_else(|e| e.into_inner())
                .iter().any(|(p, until)| *p == me.proc && *until > now)) {
            return who;
        }
        let client = if me.parent_name.is_empty() { "?".to_string() } else { me.parent_name.clone() };
        let text = match &old {
            Some(o) => crate::f2!(
                "Агент подключился заново: новый процесс MCP (pid {}, был {}), папка {}, клиент {} (pid {}). \
                 Оставить ему выданный доступ — тот же срок и та же область?",
                "The agent reconnected: a new MCP process (pid {}, was {}), folder {}, client {} (pid {}). \
                 Keep its granted access — same term and scope?",
                me.proc.pid, o.proc.pid, me.cwd, client, me.parent.map(|p| p.pid).unwrap_or(0)),
            None => crate::f2!(
                "Агент пришёл за выданным ему доступом: процесс MCP pid {}, папка {}, клиент {} (pid {}). \
                 Это он?",
                "The agent came for the access granted to it: MCP process pid {}, folder {}, client {} (pid {}). \
                 Is this it?",
                me.proc.pid, me.cwd, client, me.parent.map(|p| p.pid).unwrap_or(0)),
        };
        match ai_confirm_answered(&gwho, &text, ask.secs()) {
            Some(true) => {
                let mut slot = AI_GRANT.lock().unwrap_or_else(|e| e.into_inner());
                // Доступ мог за это время смениться или кончиться.
                let now = Self::now_secs();
                if let Some(g) = slot.iter_mut().find(|g| g.who == gwho && g.bound == old && g.until > now) {
                    g.bound = Some(me.clone());
                    g.also.clear();
                    return gwho;
                }
                who
            }
            Some(false) => {
                let mut no = AI_REBIND_NO.lock().unwrap_or_else(|e| e.into_inner());
                if no.len() > 64 {
                    no.remove(0);
                }
                no.push(me.proc);
                who
            }
            None => {
                if ask == RebindAsk::Ssh {
                    let mut q = AI_REBIND_QUIET.lock().unwrap_or_else(|e| e.into_inner());
                    let now = Self::now_secs();
                    q.retain(|(p, until)| *until > now && *p != me.proc);
                    q.push((me.proc, now + AI_REBIND_QUIET_SECS));
                }
                who
            }
        }
    }

    fn mcp_find(me: &crate::aibind::McpPeer) -> Found {
        use crate::aibind::{judge, Bind};
        let now = Self::now_secs();
        let mut slot = AI_GRANT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(g) = slot.iter().find(|g| holds(g, Some(me.proc)) && g.until > now) {
            return Found::Mine(g.who.clone());
        }
        let verdict = |g: &AiGrant| {
            let alive = g.bound.as_ref().is_some_and(|b| proc_alive(b.proc));
            let root = g.bound.as_ref().and_then(|b| b.root).is_some_and(proc_alive);
            judge(g.bound.as_ref(), &g.who, me, alive, root)
        };
        // Тот же агент переподключился — доступ переходит молча.
        let app_name = app_grant_name();
        let named = slot.iter().any(|g| g.who == app_name);
        if let Some(g) = slot.iter_mut().filter(|g| g.until > now).find(|g| verdict(g) == Bind::Resume) {
            let was = g.bound.as_ref().map(|b| b.proc.pid).unwrap_or(0);
            let same_app = me.app() && g.bound.as_ref().is_some_and(|b| b.root == me.root);
            g.bound = Some(me.clone());
            if same_app {
                g.also.retain(|p| *p != me.proc && proc_alive(*p));
            } else {
                g.also.clear();
            }
            // Выданный по имени достался приложению — он теперь на все чаты.
            if me.app() && !named {
                g.who = app_name;
            }
            let gwho = g.who.clone();
            drop(slot);
            println!("доступ ИИ «{gwho}»: тот же агент переподключился (процесс MCP {was} → {}), доступ сохранён{}",
                me.proc.pid, if me.signer.is_empty() { String::new() } else { format!(" · клиент {}", me.signer) });
            if !same_app {
                crate::audit::log_detail("ai_rebind", &me.cwd, &gwho, true, &crate::f2!(
                    "тот же агент переподключился: процесс MCP {} → {}",
                    "the same agent reconnected: MCP process {} → {}", was, me.proc.pid));
            }
            return Found::Mine(gwho);
        }
        if let Some(g) = slot.iter_mut().filter(|g| g.until > now).find(|g| verdict(g) == Bind::Sibling) {
            g.also.retain(|p| proc_alive(*p));
            g.also.push(me.proc);
            println!("доступ ИИ «{}»: второй процесс MCP того же клиента (pid {})", g.who, me.proc.pid);
            return Found::Mine(g.who.clone());
        }
        slot.iter().filter(|g| g.until > now).find(|g| verdict(g) == Bind::Reconnect)
            .map_or(Found::None, |g| Found::Ask(g.who.clone(), g.bound.clone()))
    }

    /// Для окна: все действующие доступы, по агентам. `null` — ни одного.
    fn ai_json(&self) -> Value {
        let now = Self::now_secs();
        if AI_GRANT.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|g| g.until <= now) {
            ai_expire_tick();
        }
        let list: Vec<Value> = AI_GRANT.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|g| {
            let (kind, values) = match &g.scope {
                AiScope::All => ("all", vec![]),
                AiScope::Tags(v) => ("tags", v.clone()),
                AiScope::Cats(v) => ("cats", v.clone()),
                AiScope::Names(v) => ("names", v.clone()),
            };
            json!({"active": true,
                "until": if g.until == u64::MAX { Value::Null } else { json!(g.until) },
                "scope": {"kind": kind, "values": values},
                "reveal": g.reveal, "edit": g.edit, "crit": g.crit.is_some(), "who": g.who,
                "tg": g.tg, "mail": g.mail, "google": g.google, "auto": g.auto,
                "pass": Self::pass_json(g),
                // Какому процессу выдан — проверено службой (aibind.rs).
                "peer": g.bound.as_ref().map(peer_json)})
        }).collect();
        if list.is_empty() { Value::Null } else { json!({"grants": list}) }
    }

    /// Список ресурса из запроса выдачи (`tg`/`mail`): строки без пустых,
    /// не больше 50 по 120 знаков. `"*"` — «все».
    fn grant_list(req: &Value, key: &str) -> Vec<String> {
        req.get(key).and_then(Value::as_array).map(|a| {
            a.iter().filter_map(Value::as_str)
                .map(|x| x.trim().chars().take(120).collect::<String>())
                .filter(|x| !x.is_empty())
                .take(50)
                .collect()
        }).unwrap_or_default()
    }

    /// «все» вместо `*` — для окна подтверждения и журнала.
    fn list_words(v: &[String]) -> String {
        if v.iter().any(|x| x == "*") {
            t2("все", "all").to_string()
        } else {
            v.join(", ")
        }
    }

    fn weaken_guard(&self, what: &str) -> Option<Value> {
        if matches!(&*self.state.lock().unwrap(), State::Locked) {
            return Some(locked());
        }
        let reason = format!("{}: {what}", t2("Ослабить защиту", "Lower the protection"));
        let ok = self.ai_proof(&reason, None);
        // Цель — само ослабление: его и показывает строка в Telegram.
        crate::audit::log_detail("sec_settings", what, &client_label(), ok.is_ok(), "");
        match ok {
            Ok(_) => None,
            Err(e) => Some(json!({"ok": false, "error": e})),
        }
    }

    /// Человек здесь: свежий PIN и касание. `device::with_pin` проверяет
    /// PIN на карте заново прямо перед 9D (PinPolicy::Always), а 9D ждёт
    /// пальца — открытая сессия это не подделает.
    fn ai_proof(&self, reason: &str, pin: Option<&str>) -> Result<Zeroizing<[u8; 32]>, String> {
        self.ai_proof_pin(reason, pin).map(|(k, _)| k)
    }

    /// То же, но отдаёт и сам PIN: доступ «одним касанием» держит его до
    /// конца срока (см. `ai_pin`).
    fn ai_proof_pin(&self, reason: &str, pin: Option<&str>)
        -> Result<(Zeroizing<[u8; 32]>, Zeroizing<String>), String> {
        let pin: Zeroizing<String> = match pin {
            Some(p) => Zeroizing::new(p.to_string()),
            None => Zeroizing::new(prompt_pin(reason).map_err(|e| e.to_string())?.to_string()),
        };
        let _touch = Touching::begin();
        let k = crate::device::with_pin(&pin, |d| d.deks().map(|(_, c)| c)).map_err(|e| format!("{e:#}"))?;
        Ok((k, pin))
    }

    fn ai_grant(&self, req: &Value) -> Value {
        if let State::Locked = &*self.state.lock().unwrap() {
            return locked();
        }
        let minutes = req.get("minutes").and_then(Value::as_u64).unwrap_or(120);
        let list = |k: &str| -> Vec<String> {
            req.pointer(&format!("/scope/{k}"))
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default()
        };
        let values = list("values");
        let scope = match req.pointer("/scope/kind").and_then(Value::as_str).unwrap_or("all") {
            "all" => AiScope::All,
            "tags" if !values.is_empty() => AiScope::Tags(values),
            "cats" if !values.is_empty() => AiScope::Cats(values),
            "names" if !values.is_empty() => AiScope::Names(values),
            _ => return json!({"ok": false, "error": t2("область доступа не задана", "the access scope is empty")}),
        };
        let reveal = req.get("reveal").and_then(Value::as_bool) == Some(true);
        let edit = req.get("edit").and_then(Value::as_bool) == Some(true);
        let crit_on = req.get("crit").and_then(Value::as_bool) == Some(true);
        let (tg, mail) = (Self::grant_list(req, "tg"), Self::grant_list(req, "mail"));
        let google = Self::grant_list(req, "google");
        let auto = req.get("auto").and_then(Value::as_bool) == Some(true)
            && !(tg.is_empty() && mail.is_empty() && google.is_empty());
        let who: String = req.get("who").and_then(Value::as_str).unwrap_or("").trim().chars().take(80).collect();
        if who.is_empty() {
            return json!({"ok": false, "error": t2(
                "доступ выдаётся агенту, который представился: запрос появится здесь сам",
                "access goes to an agent that introduced itself: its request appears here by itself")});
        }
        let bound = {
            let now = Self::now_secs();
            let q = AI_REQUEST.lock().unwrap_or_else(|e| e.into_inner()).clone()
                .filter(|a| now < a.at + 15 * 60);
            let changed = || json!({"ok": false, "code": "e_ai_request_changed", "error": t2(
                "запрос агента сменился или устарел — откройте его заново и проверьте, кто просит",
                "the agent request changed or expired — open it again and check who is asking")});
            match (q, req.get("req").and_then(Value::as_u64)) {
                (Some(a), Some(id)) if a.id == id && a.who == who => a.peer,
                (_, Some(_)) => return changed(),
                (Some(a), None) if a.who == who => a.peer,
                _ => AI_GRANT.lock().unwrap_or_else(|e| e.into_inner()).iter()
                    .find(|g| g.who == who).and_then(|g| g.bound.clone()),
            }
        };
        // Приложение Claude — один агент (aibind.rs): доступ общий на чаты, и
        // называется он так же, а не именем чата, который попросил первым.
        let app = bound.as_ref().is_some_and(|b| b.app());
        let who = if app { app_grant_name() } else { who };
        let when = if minutes == 0 {
            t2("пока владелец не отзовёт", "until the owner revokes it").to_string()
        } else {
            format!("{minutes} {}", t2("мин", "min"))
        };
        let reason = format!(
            "{}: {when}{}",
            t2("Доступ для ИИ", "AI access"),
            if reveal { t2(", с показом значений", ", values may be shown") } else { "" }
        ) + if edit { t2(", с правкой записей", ", records may be edited") } else { "" }
          + if crit_on { t2(", критичные без касания до конца срока", ", critical records without a touch until it ends") } else { "" }
          + &if tg.is_empty() { String::new() } else { format!(", Telegram: {}", Self::list_words(&tg)) }
          + &if mail.is_empty() { String::new() } else { format!(", {}: {}", t2("почта", "mail"), Self::list_words(&mail)) }
          + &if google.is_empty() { String::new() } else { format!(", Google: {}", Self::list_words(&google)) }
          + if auto { t2(" — отправляет и меняет без вопроса", " — sends and changes without asking") } else { "" };
        let (dek_c, pin) = match self.ai_proof_pin(&reason, req.get("pin").and_then(Value::as_str)) {
            Ok(x) => x,
            Err(e) => return json!({"ok": false, "error": e}),
        };
        // Новый доступ агента заменяет его прежний (и мастер-соединения).
        {
            let w = who.clone();
            ai_drop(move |g| g.who == w || (app && g.bound.as_ref().is_some_and(|b| b.app())));
        }
        let until = if minutes == 0 {
            u64::MAX
        } else {
            Self::now_secs().saturating_add(minutes.min(24 * 60) * 60)
        };
        let (pass, pass_err) = if crit_on { self.pass_issue(&who, &scope, &pin, until) } else { (None, String::new()) };
        AI_GRANT.lock().unwrap_or_else(|e| e.into_inner()).push(AiGrant {
            until,
            scope,
            reveal,
            edit,
            crit: crit_on.then(|| std::sync::Arc::new(CritKey(dek_c))),
            pin: crit_on.then(|| std::sync::Arc::new(HeldPin(pin))),
            snap: None,
            who: who.clone(),
            bound,
            also: Vec::new(),
            tg,
            mail,
            google,
            auto,
            cm: {
                use rand::Rng;
                format!("{:06x}", rand::thread_rng().gen::<u32>() & 0xff_ffff)
            },
            pass,
        });
        if crit_on {
            ssh_hold(true);
        }
        *AI_REQUEST.lock().unwrap_or_else(|e| e.into_inner()) = None;
        {
            let what = reason.clone();
            let w = who.clone();
            std::thread::spawn(move || crate::telegram::ai_granted_notice(&w, &what, until));
        }
        let mut out = json!({"ok": true, "who": who, "ai": self.ai_json()});
        if !pass_err.is_empty() {
            out["pass_error"] = json!(pass_err);
        }
        out
    }

    fn pass_issue(&self, who: &str, scope: &AiScope, pin: &str, until: u64)
        -> (Option<std::sync::Arc<crate::pass::Pass>>, String) {
        let service = Self::service_names();
        let targets = match &*self.state.lock().unwrap() {
            State::Unlocked { vault, .. } => pass_targets(&vault.records, scope, &service),
            State::Locked => return (None, String::new()),
        };
        if targets.is_empty() {
            return (None, String::new());
        }
        let made = (|| -> anyhow::Result<crate::pass::Pass> {
            let ca = crate::pass::HwCa {
                key: crate::ssh::ca_key()?,
                sign: |d: &[u8]| crate::ssh::ca_sign(d, pin),
                err: std::cell::RefCell::new(None),
            };
            // Причину отказа ключа («не коснулись») несёт сам подписывающий.
            crate::pass::issue(&ca, who, targets, Self::now_secs(), until)
                .map_err(|e| ca.err.borrow_mut().take().unwrap_or(e))
        })();
        match made {
            Ok(p) => {
                println!("ai: пропуск выдан · {who} · входов по SSH в доступе: {}", p.targets_len());
                (Some(std::sync::Arc::new(p)), String::new())
            }
            Err(e) => {
                eprintln!("ai: пропуск не выдан · {who} — {e:#}");
                (None, format!("{e:#}"))
            }
        }
    }

    /// Записи поменялись — обновить, куда пускает пропуск этого доступа.
    fn pass_refresh(&self, g: &AiGrant) {
        let Some(p) = &g.pass else { return };
        if let Ok(recs) = self.ai_records(g) {
            p.set_targets(pass_targets(&recs, &g.scope, &Self::service_names()));
        }
    }

    /// Пропуск доступа — словами для окна и агента.
    fn pass_json(g: &AiGrant) -> Value {
        match &g.pass {
            Some(p) => json!({"until": p.until(), "servers": p.targets_len(), "works": p.works_len(),
                "valid": p.valid(Self::now_secs())}),
            None => Value::Null,
        }
    }

    /// Имена служебных записей (токены синка, второго канала, обновлений,
    /// Claude): ИИ их не видит никогда, при любой области.
    fn service_names() -> std::collections::HashSet<String> {
        let mut set = std::collections::HashSet::new();
        if let Some(c) = crate::gitsync::load() {
            if !c.token_record.is_empty() {
                set.insert(c.token_record);
            }
        }
        if let Some(c) = crate::telegram::load() {
            if !c.token_record.is_empty() {
                set.insert(c.token_record);
            }
        }
        let u = crate::update::load();
        if !u.token_record.is_empty() {
            set.insert(u.token_record);
        }
        // Пароли почтовых ящиков: почту ИИ получает своим шлюзом, а сам
        // пароль — ключ от всей переписки, не секрет «для работы».
        set.extend(crate::mail::secret_records());
        // Токены ботов для агентов: агент говорит ботом через xfloat_tg_*,
        // а сам токен — это бот целиком, уносить его наружу незачем.
        set.extend(crate::tg_bot::records());
        // Клиент OAuth и входы Google: агент ходит в Google через
        // xfloat_gmail/drive/…, а refresh token — это весь аккаунт.
        set.extend(crate::google::secret_records());
        set.insert("claude-oauth".into());
        set
    }

    fn in_scope(scope: &AiScope, r: &crate::vault::Record) -> bool {
        let has = |v: &[String], x: &str| v.iter().any(|s| s.eq_ignore_ascii_case(x));
        match scope {
            AiScope::All => true,
            AiScope::Tags(v) => r.tag.as_deref().is_some_and(|t| has(v, t)),
            AiScope::Cats(v) => has(v, &r.category),
            AiScope::Names(v) => v.contains(&r.name),
        }
    }

    /// Записи, которые видит ИИ: живой Vault, а на замке — снимок.
    fn ai_records(&self, g: &AiGrant) -> Result<Vec<crate::vault::Record>, String> {
        if let State::Unlocked { vault, .. } = &*self.state.lock().unwrap() {
            return Ok(vault.records.clone());
        }
        g.snap.as_ref().map(|s| s.0.clone()).ok_or_else(|| {
            t2("Vault заперт", "the vault is locked").to_string()
        })
    }

    fn ai_value(r: &crate::vault::Record, access: Option<&str>, dek: Option<&[u8; 32]>)
        -> Result<Option<Zeroizing<String>>, String> {
        let eff = match access {
            Some(id) => Some(id.to_string()),
            None if !r.creds.is_empty() => Some(
                if !r.primary.is_empty() && r.creds.iter().any(|a| a.id == r.primary) {
                    r.primary.clone()
                } else {
                    r.creds[0].id.clone()
                },
            ),
            None => None,
        };
        let (tier, plain, sealed, aad) = match &eff {
            Some(id) => {
                let a = r.creds.iter().find(|a| a.id == *id)
                    .ok_or_else(|| t2("доступ не найден", "the access was not found").to_string())?;
                (a.tier.as_str(), a.secret.as_str(), a.sealed.as_ref(), a.id.as_str())
            }
            None => (r.tier.as_str(), r.secret.as_str(), r.sealed.as_ref(), r.name.as_str()),
        };
        if tier != "crit" {
            return Ok(Some(Zeroizing::new(plain.to_string())));
        }
        let Some(dek) = dek else { return Ok(None) };
        let sealed = sealed.ok_or_else(|| t2("у записи нет значения", "the record has no value").to_string())?;
        sealed.open(dek, aad).map(Some).map_err(|e| format!("{e:#}"))
    }

    /// Запись видна ИИ: доступ выдан, запись в области и не служебная.
    fn ai_visible(&self, name: &str) -> Result<AiGrant, String> {
        self.ai_visible_check(name).inspect_err(|_| crate::audit::refuse_mark())
    }

    fn ai_visible_check(&self, name: &str) -> Result<AiGrant, String> {
        let g = self
            .ai_current()
            .ok_or_else(|| t2("доступ для ИИ не выдан: владелец выдаёт его в xFloat", "AI access is not granted: the owner grants it in xFloat").to_string())?;
        if Self::service_names().contains(name) {
            return Err(t2("служебная запись ИИ недоступна", "service records are not available to AI").into());
        }
        let recs = self.ai_records(&g)?;
        match recs.iter().find(|r| r.name == name) {
            Some(r) if Self::in_scope(&g.scope, r) => Ok(g),
            _ => Err(format!("{} «{name}»", t2("вне выданного доступа или нет записи", "outside the granted scope or missing:"))),
        }
    }

    /// Доступ агента, которому разрешена правка: иначе — `why`.
    fn ai_editor(&self, why: &str) -> Result<AiGrant, String> {
        self.ai_editor_check(why).inspect_err(|_| crate::audit::refuse_mark())
    }

    fn ai_editor_check(&self, why: &str) -> Result<AiGrant, String> {
        let g = self.ai_current().ok_or_else(|| t2(
            "доступ для ИИ не выдан: владелец выдаёт его в xFloat",
            "AI access is not granted: the owner grants it in xFloat").to_string())?;
        if !g.edit {
            return Err(why.to_string());
        }
        Ok(g)
    }

    /// Журнал правки агента: только УДАВШЕЙСЯ и не пробной, от имени
    /// «ai:агент», с подробностью — что именно поменялось (без значений).
    /// Неудачи и пробы пишет сам MCP (`mcp::journal` → `ai_use`).
    fn ai_log(agent: &str, ev: &str, target: &str, res: &Value, detail: &str) {
        if res.get("ok") != Some(&Value::Bool(true)) || res.get("dry_run") == Some(&Value::Bool(true)) {
            return;
        }
        let detail: String = detail.chars().take(800).collect();
        let target: String = target.chars().take(200).collect();
        crate::audit::log_detail(ev, &target, &format!("ai:{agent}"), true, &detail);
    }

    /// Правка сроков и «где используется» входа агентом (волна 5A):
    /// `access_change_by` (дата или 0/"" — снять), `access_rotate_days`
    /// (0 — без политики), `access_used_in` (список целиком, заменой).
    /// В `what` — что поменялось, без значений секретов (их тут нет).
    fn edit_life(a: &mut crate::vault::Access, c: &Value, what: &mut Vec<String>) -> Result<(), String> {
        let id = a.id.clone();
        let dt = |x: u64| if x == 0 { "—".to_string() } else { crate::pwlife::date(x) };
        if let Some(v) = c.get("access_change_by") {
            let by = crate::pwlife::parse_date(v)?;
            if by != a.change_by {
                what.push(format!("{id}.change_by {} → {}", dt(a.change_by), dt(by)));
                a.change_by = by;
            }
        }
        if let Some(v) = c.get("access_rotate_days") {
            let d = v.as_u64().filter(|d| *d <= 3650).ok_or_else(|| {
                t2("access_rotate_days — целое число дней от 0 до 3650", "access_rotate_days must be 0..3650 days").to_string()
            })? as u32;
            if d != a.rotate_days {
                what.push(format!("{id}.rotate_days {} → {d}", a.rotate_days));
                a.rotate_days = d;
            }
        }
        if let Some(v) = c.get("access_used_in") {
            let list = match v {
                Value::Array(l) => crate::pwlife::clean_used(l),
                Value::String(x) => crate::pwlife::clean_used(&x.lines().map(|l| json!(l)).collect::<Vec<_>>()),
                Value::Null => Vec::new(),
                _ => return Err(t2("access_used_in — список строк", "access_used_in must be a list of strings").into()),
            };
            if list != a.used_in {
                what.push(format!("{id}.used_in {:?} → {:?}", a.used_in, list));
                a.used_in = list;
            }
        }
        Ok(())
    }

    /// Вход словами: «ssh root@10.0.0.5 · сборка · sudo · через Fogejo».
    fn access_words(kind: &str, user: &str, addr: &str, label: &str, sudo: bool, jump: &str) -> String {
        let who = match (user.is_empty(), addr.is_empty()) {
            (false, false) => format!("{user}@{addr}"),
            _ => format!("{user}{addr}"),
        };
        let mut t = if who.is_empty() { kind.to_string() } else { format!("{kind} {who}") };
        if !label.is_empty() { t.push_str(&format!(" · {label}")); }
        if sudo { t.push_str(" · sudo"); }
        if !jump.is_empty() { t.push_str(&format!(" · {} {jump}", t2("через", "via"))); }
        t
    }

    fn acc_words(a: &crate::vault::Access) -> String {
        Self::access_words(&a.kind, &a.username, &a.addr, &a.label,
            a.auth.iter().any(|x| x == "admin"), &a.jump)
    }

    /// Значение входа для работы службы (смена пароля, постановка ключа).
    /// В запросе агента с «одним касанием» критичное открывается ключом из
    /// выдачи — без PIN и касания; иначе обычный `get` (критичное — с ними).
    fn secret_value(&self, name: &str, access: Option<&str>) -> Value {
        if let Some(dek) = held_dek() {
            let rec = match &*self.state.lock().unwrap() {
                State::Unlocked { vault, .. } => vault.records.iter().find(|r| r.name == name).cloned(),
                State::Locked => None,
            };
            if let Some(r) = rec {
                if let Ok(Some(v)) = Self::ai_value(&r, access, Some(&dek)) {
                    return json!({"ok": true, "value": &*v});
                }
            }
        }
        self.get(name, None, true, access)
    }

    fn ai_add_apply(v: &mut Vault, crit: &mut CritSlot, scope: &AiScope, rec: &AiNewRecord,
                    accs: &[AiNewAccess]) -> Result<bool, String> {
        let (idx, created) = match v.records.iter().position(|r| r.name == rec.name) {
            Some(i) => {
                if !Self::in_scope(scope, &v.records[i]) {
                    crate::audit::refuse_mark();
                    return Err(t2("запись вне выданного доступа", "the record is outside the granted scope").into());
                }
                (i, false)
            }
            None => {
                let mut nr = crate::vault::Record::default();
                nr.name = rec.name.clone();
                nr.category = if rec.category.is_empty() { "srv".into() } else { rec.category.clone() };
                nr.tag = rec.tag.clone();
                nr.tier = "norm".into();
                nr.addr = rec.addr.clone();
                nr.desc = rec.desc.clone();
                nr.changed = Self::now_secs();
                v.unbury(&rec.name); // заведена заново — надгробие снято
                v.records.push(nr);
                (v.records.len() - 1, true)
            }
        };
        let r = &mut v.records[idx];
        if !created && r.creds.is_empty() {
            // Совсем пустую плоскую запись поднимать незачем — тот же
            // пустой вход вышел бы.
            let has = !r.secret.is_empty() || r.sealed.is_some() || !r.username.is_empty()
                || !r.totp.is_empty() || !r.passkey.is_empty() || r.blob.is_some();
            if has {
                // Критичная плоская: её шифротекст привязан к имени,
                // перенос в вход — отдельная процедура; не рискуем.
                if r.tier == "crit" {
                    return Err(t2("критичную запись старого вида через ИИ не дополнить — откройте её в xFloat",
                        "an old-style critical record cannot be extended by AI — open it in xFloat").into());
                }
                r.lift_flat();
            }
        }
        for x in accs {
            let mut auth = vec![];
            if x.kind == "ssh" { auth.push("ssh".to_string()); }
            auth.push("pass".into());
            if x.sudo { auth.push("admin".into()); }
            let mut na = crate::vault::Access::default();
            na.id = x.id.clone();
            na.kind = x.kind.clone();
            na.username = x.username.clone();
            na.addr = x.addr.clone();
            na.label = x.label.clone();
            na.jump = x.jump.clone();
            na.tier = if x.crit { "crit".into() } else { "norm".into() };
            // Важное — критичным слоем: AAD = id входа, как у всех
            // критичных доступов карточки. Закрытый ключ SSH вместо
            // пароля — в поле ключа (по уровню).
            if x.kind == "ssh" && crate::sshkey::looks_private(&x.secret) {
                Self::sshkey_put(&mut na, crit, &x.secret)?;
                auth.retain(|t| t != "pass");
            } else if x.crit {
                na.tier = "crit".into();
                if !x.secret.is_empty() {
                    na.sealed = Some(crate::vault::Sealed::seal(crit.dek()?, x.secret.as_str(), &x.id)
                        .map_err(|e| e.to_string())?);
                }
            } else {
                na.tier = "norm".into();
                na.secret = x.secret.to_string();
            }
            na.changed = Self::now_secs();
            for t in &auth {
                if !r.auth.contains(t) {
                    r.auth.push(t.clone());
                }
            }
            na.auth = auth;
            r.creds.push(na);
        }
        if r.primary.is_empty() {
            r.primary = r.creds.first().map(|a| a.id.clone()).unwrap_or_default();
        }
        Ok(created)
    }

    /// Снять один вход с карточки (внутри транзакции). Единственный вход
    /// так не снять — это удаление записи целиком.
    fn drop_access(v: &mut Vault, name: &str, id: &str) -> Result<(), String> {
        let r = v.records.iter_mut().find(|x| x.name == name)
            .ok_or_else(|| t2("запись не найдена", "the record was not found").to_string())?;
        let i = r.creds.iter().position(|a| a.id == id)
            .ok_or_else(|| t2("такого входа у записи нет", "the record has no such login").to_string())?;
        if r.creds.len() == 1 {
            return Err(t2("это единственный вход записи — удаляется запись целиком",
                          "this is the record's only login — delete the whole record").into());
        }
        r.creds.remove(i);
        if r.primary == id {
            r.primary = r.creds.first().map(|a| a.id.clone()).unwrap_or_default();
        }
        Ok(())
    }

    /// Перенести вход из карточки `from` в `into` (внутри транзакции).
    /// Секрет едет как есть: AAD критичного входа — его id, а не имя
    /// карточки, так что `sealed` остаётся открываемым и на новом месте.
    fn move_access(v: &mut Vault, from: &str, id: &str, into: &str) -> Result<(), String> {
        let fi = v.records.iter().position(|x| x.name == from)
            .ok_or_else(|| format!("«{from}» не найдена"))?;
        let ti = v.records.iter().position(|x| x.name == into)
            .ok_or_else(|| format!("«{into}» не найдена"))?;
        let ai = v.records[fi].creds.iter().position(|a| a.id == id)
            .ok_or_else(|| "такого доступа у карточки нет".to_string())?;
        let acc = v.records[fi].creds.remove(ai);
        let src = &mut v.records[fi];
        if src.primary == acc.id {
            src.primary = src.creds.first().map(|a| a.id.clone()).unwrap_or_default();
        }
        let dst = &mut v.records[ti];
        if dst.creds.is_empty() {
            let has = !dst.secret.is_empty() || dst.sealed.is_some() || !dst.username.is_empty()
                || !dst.totp.is_empty() || !dst.passkey.is_empty() || dst.blob.is_some();
            if has {
                if dst.tier == "crit" && dst.sealed.is_some() {
                    v.records[fi].creds.insert(ai, acc);
                    return Err(t2("критичную запись старого вида так не дополнить — откройте её в xFloat",
                        "an old-style critical record cannot be extended this way — open it in xFloat").into());
                }
                dst.lift_flat();
            }
        }
        if dst.primary.is_empty() {
            dst.primary = acc.id.clone();
        }
        for t in &acc.auth {
            if !dst.auth.contains(t) {
                dst.auth.push(t.clone());
            }
        }
        dst.creds.push(acc);
        Ok(())
    }

    /// Положить значение во вход `id` (или в плоскую запись, `None`) —
    /// внутри транзакции. Критичное — вторым слоем: AAD = id входа.
    fn put_secret(v: &mut Vault, crit: &mut CritSlot, name: &str, id: Option<&str>, val: &str) -> Result<(), String> {
        let r = v.records.iter_mut().find(|x| x.name == name)
            .ok_or_else(|| t2("запись не найдена", "the record was not found").to_string())?;
        let Some(id) = id else {
            return Self::seal_secret(r, val, crit);
        };
        let a = r.creds.iter_mut().find(|a| a.id == id)
            .ok_or_else(|| t2("такого входа у записи нет", "the record has no such login").to_string())?;
        if a.tier == "crit" {
            a.sealed = Some(crate::vault::Sealed::seal(crit.dek()?, val, &a.id).map_err(|e| e.to_string())?);
            a.secret.clear();
        } else {
            a.secret = val.to_string();
            a.sealed = None;
        }
        a.secret_written(Self::now_secs());
        Ok(())
    }

    /// Новое имя тега при переименовании `from` → `to`: сам тег и всё,
    /// что под ним («Работа/Серверы/Старые» → «Работа/Demo/Прод/Старые»).
    /// `None` — тег не задет. «Работа/СерверыX» под «Работа/Серверы» не
    /// попадает: граница — только «/».
    fn tag_renamed(old: &str, from: &str, to: &str) -> Option<String> {
        if from.is_empty() {
            return None;
        }
        if old == from {
            return Some(to.to_string());
        }
        old.strip_prefix(from)
            .filter(|rest| rest.starts_with('/'))
            .map(|rest| format!("{to}{rest}"))
    }

    /// Реестр доступов — для окна «Кому что открыто» (только на открытом
    /// Vault: имена агентов и серверов — тоже сведения).
    ///
    /// * `grants` — действующие доступы ИИ: агент, срок, область, флаги,
    ///   списки Telegram/почты;
    /// * `history` — выдачи, отзывы, запросы и подтверждения из журнала
    ///   (`ai_grant`/`ai_revoke`/`ai_request`/`ai_confirm`), свежие первыми;
    ///   агент — из `target` выдачи/отзыва или из метки «ai:…»;
    /// * `ssh_keys` — куда ставили наши SSH-ключи (`key_grant`: окно,
    ///   раздача и агенты) и где закрывали вход паролем (`harden_ssh`),
    ///   с отзывами (`key_revoke`); `target` — хост или запись, `detail` —
    ///   логин@хост:порт, если известен.
    ///
    /// `n` — сколько строк истории/ключей (по умолчанию 200, до 2000).
    fn access_registry(&self, req: &Value) -> Value {
        if matches!(&*self.state.lock().unwrap(), State::Locked) {
            return locked();
        }
        let n = req.get("n").and_then(Value::as_u64).unwrap_or(200).clamp(1, 2000) as usize;
        let grants: Vec<Value> = match self.ai_json() {
            Value::Null => vec![],
            v => v["grants"].as_array().cloned().unwrap_or_default().into_iter().map(|mut g| {
                g["agent"] = g["who"].clone();
                g
            }).collect(),
        };
        let agent_of = |e: &crate::audit::Entry| -> String {
            match e.client.strip_prefix("ai:") {
                Some(a) => a.to_string(),
                None => e.target.clone(),
            }
        };
        let history: Vec<Value> = crate::audit::select(&["ai_grant", "ai_revoke", "ai_request", "ai_confirm"], n)
            .iter().map(|e| json!({
                "ts": e.ts, "ev": e.ev, "said": crate::telegram::said(&e.ev),
                "agent": agent_of(e), "detail": e.detail, "ok": e.ok,
                "who": audit_who(&e.client), "client": e.client,
            })).collect();
        let ssh_keys: Vec<Value> = crate::audit::select(&["key_grant", "key_revoke", "harden_ssh", "ssh_backup"], n)
            .iter().map(|e| json!({
                "ts": e.ts, "ev": e.ev, "said": crate::telegram::said(&e.ev),
                "target": e.target, "detail": e.detail, "ok": e.ok,
                "who": audit_who(&e.client), "client": e.client,
                "agent": e.client.strip_prefix("ai:"),
            })).collect();
        let roles = json!(AI_ROLES.lock().unwrap_or_else(|e| e.into_inner()).clone());
        json!({"ok": true, "grants": grants, "history": history, "ssh_keys": ssh_keys, "roles": roles})
    }

    fn mcp_op(&self, action: &str, req: &Value) -> Value {
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        // Кто спрашивает — от ядра, не со слов процесса (aibind.rs). Имя
        // агента — имя его доступа или собранное службой; журнал (mcp_log)
        // вопрос «подключился заново» не поднимает.
        let me = Self::mcp_peer(req);
        // Обычный ssh агента (mcp_route) спрашивает, только если доступа
        // нет ни у одного посредника, и не чаще раза в полчаса.
        let agent: String = self.mcp_bind(&me, RebindAsk::of(action, req));
        CUR_AGENT.with(|c| *c.borrow_mut() = agent.clone());
        if me.app() {
            crate::audit::set_chat(me.chat());
        }
        // Доступ «одним касанием»: на время этого запроса правки Vault
        // берут критичный ключ и PIN из выдачи, а не с карты (см. AI_HELD).
        let _held = self.ai_current().and_then(|g| HeldScope::set(&g));
        match action {
            // Действие агента — в журнал (см. mcp::journal).
            "mcp_log" => {
                let ok = req.get("ok").and_then(Value::as_bool) == Some(true);
                let who = format!("ai:{agent}");
                // Неудачу правки пишем под тем же событием, что и удачу
                // («ключ поставлен» / «не удалось поставить ключ»), а не
                // под общим «ИИ поработал»: иначе у одного действия в
                // журнале два имени. Имя — только из списка правок.
                let ev = match req.get("ev").and_then(Value::as_str) {
                    Some(e) if !ok && AI_FAIL_EVENTS.contains(&e) => e,
                    _ => "ai_use",
                };
                if ok {
                    crate::audit::log_detail(ev, &s("record"), &who, true, &s("detail"));
                } else {
                    let res = if s("res") == "deny" { "deny" } else { "err" };
                    crate::audit::log_fail(ev, &s("record"), &who, res, &s("detail"));
                }
                json!({"ok": true})
            }
            "mcp_route" => {
                let g = self.ai_current();
                // Сервер уже принимает пропуск этого доступа — ssh агента
                // идёт на него сам, удерживать соединение незачем.
                let direct = g.as_ref().and_then(|g| g.pass.as_ref()).is_some_and(|p| {
                    let port = req.get("port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).unwrap_or(0);
                    p.valid(Self::now_secs()) && p.works(&s("host"), port, &s("user"))
                });
                let grant = g.map(|g| json!({"cm": g.cm,
                    "left_secs": if g.until == u64::MAX { Value::Null }
                        else { json!(g.until.saturating_sub(Self::now_secs())) }}));
                json!({"ok": true, "grant": grant, "direct": direct})
            }
            "mcp_pass_line" => {
                let none = json!({"ok": true, "script": Value::Null});
                let Some(g) = self.ai_current() else { return none };
                let Some(p) = g.pass.as_ref().filter(|p| p.valid(Self::now_secs())) else { return none };
                let port = req.get("port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).unwrap_or(0);
                let (host, user) = (s("host"), s("user"));
                let name = crate::pass::principal(&user, &host, port);
                if !p.covers(&host, port, &user) || pass_skipped(&name) {
                    return none;
                }
                let by_key = req.get("by_key").and_then(Value::as_bool) == Some(true);
                let net = self.ai_records(&g).ok().and_then(|rs| rs.into_iter().find(|r| r.name == s("record")))
                    .is_none_or(|r| r.category == "net");
                if net && !by_key {
                    return none;
                }
                let line = match crate::ssh::pub_line() {
                    Ok(l) => l,
                    Err(_) => return none,
                };
                let script = crate::pass::auto_script(&crate::pass::ca_line(&line, &name));
                let seen = script.clone();
                let mut l = PASS_SCRIPTS.lock().unwrap_or_else(|e| e.into_inner());
                if !l.contains(&seen) {
                    l.push(seen);
                }
                json!({"ok": true, "script": script, "cert": p.cert_line()})
            }
            "mcp_pass_done" => {
                if self.ai_current().is_some() {
                    Self::ai_log(&agent, "key_grant", &s("record"), &json!({"ok": true}),
                        &format!("{}@{}:{} — {}", s("user"), s("host"), req.get("port").and_then(Value::as_u64).unwrap_or(22),
                            t2("xFloat поставил строку пропуска агентам", "xFloat added the agent pass line")));
                }
                json!({"ok": true})
            }
            "mcp_route_note" => {
                let Some(g) = self.ai_current() else {
                    return json!({"ok": false, "error": t2("доступа нет", "no access")});
                };
                let pid = req.get("pid").and_then(Value::as_i64).and_then(|p| i32::try_from(p).ok()).unwrap_or(0);
                let roots = g.bound.as_ref().map(grant_roots).unwrap_or_default();
                if roots.is_empty() {
                    return json!({"ok": false, "error": t2("у доступа нет клиента", "the access has no client")});
                }
                if pid <= 1 || holder_in_chain(&roots, pid, proc_step).is_none() {
                    return json!({"ok": false, "error": t2("процесс не из сессии этого агента", "the process is not from this agent's session")});
                }
                let start = proc_step(pid).map(|(_, s)| s).unwrap_or(0);
                ssh_routed_note(crate::aibind::ProcId { pid, start }, Self::now_secs());
                json!({"ok": true})
            }
            "mcp_request" => {
                if self.ai_current().is_some() {
                    return json!({"ok": false, "error": t2("доступ уже выдан — проверь xfloat_status", "access is already granted — check xfloat_status")});
                }
                let why: String = s("reason").chars().take(200).collect();
                let role: String = s("role").trim().chars().take(80).collect();
                if !role.is_empty() {
                    AI_ROLES.lock().unwrap_or_else(|e| e.into_inner()).insert(agent.clone(), role);
                }
                *AI_REQUEST.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(AiAsk::new(agent.clone(), why.clone(), Self::now_secs(), Some(me.clone())));
                crate::audit::log_detail("ai_request", "", &format!("ai:{agent}"), true, &why);
                std::thread::spawn(raise_app);
                std::thread::spawn(move || crate::telegram::ai_request_notice(&agent, &why));
                json!({"ok": true})
            }
            "mcp_status" => {
                let locked = matches!(&*self.state.lock().unwrap(), State::Locked);
                let grant = self.ai_current().map(|g| {
                    self.pass_refresh(&g);
                    let left = if g.until == u64::MAX {
                        t2("пока владелец не отзовёт", "until the owner revokes it").to_string()
                    } else {
                        let m = g.until.saturating_sub(Self::now_secs()).div_ceil(60);
                        format!("{} {m} {}", t2("ещё", "for"), t2("мин", "min"))
                    };
                    let scope = match &g.scope {
                        AiScope::All => t2("все записи (кроме служебных)", "all records (except service ones)").to_string(),
                        AiScope::Tags(v) => format!("{}: {}", t2("теги", "tags"), v.join(", ")),
                        AiScope::Cats(v) => format!("{}: {}", t2("категории", "categories"), v.join(", ")),
                        AiScope::Names(v) => format!("{}: {}", t2("записи", "records"), v.join(", ")),
                    };
                    let boxes = if g.mail.is_empty() { Vec::new() } else {
                        mail_boxes_for(&g.mail, &crate::mail::load(), mail_folders_known)
                    };
                    json!({"who": g.who, "left": left, "scope": scope, "reveal": g.reveal, "edit": g.edit,
                        "crit": g.crit.is_some(), "tg": g.tg, "mail": g.mail, "google": g.google, "auto": g.auto,
                        "mailboxes": boxes,
                        "pass": Self::pass_json(&g),
                        "cm": g.cm,
                        "left_secs": if g.until == u64::MAX { Value::Null }
                            else { json!(g.until.saturating_sub(Self::now_secs())) }})
                });
                json!({"ok": true, "locked": locked, "grant": grant, "agent": agent})
            }
            "mcp_list" => {
                let Some(g) = self.ai_current() else {
                    return json!({"ok": false, "error": t2("доступ для ИИ не выдан: владелец выдаёт его в xFloat", "AI access is not granted: the owner grants it in xFloat")});
                };
                // Агент узнаёт о новых серверах отсюда — пропуск вместе с ним.
                self.pass_refresh(&g);
                let service = Self::service_names();
                let q = s("query").to_lowercase();
                let exact = s("exact");
                let all = match self.ai_records(&g) {
                    Ok(v) => v,
                    Err(e) => return json!({"ok": false, "error": e}),
                };
                // Фильтры поиска (волна 5A): папка, категория, уровень, вид,
                // давность пароля и срок смены.
                let filt = match crate::pwlife::Filter::from(req) {
                    Ok(f) => f,
                    Err(e) => return json!({"ok": false, "error": e}),
                };
                let now = Self::now_secs();
                let recs: Vec<Value> = all
                    .iter()
                    .filter(|r| !service.contains(&r.name) && Self::in_scope(&g.scope, r))
                    .filter(|r| {
                        if !exact.is_empty() {
                            return r.name == exact;
                        }
                        if q.is_empty() {
                            return true;
                        }
                        let mut hay = vec![
                            r.name.to_lowercase(), r.category.to_lowercase(),
                            r.username.to_lowercase(), r.addr.to_lowercase(),
                            r.tag.clone().unwrap_or_default().to_lowercase(),
                            r.desc.to_lowercase(),
                        ];
                        for a in &r.creds {
                            hay.push(a.username.to_lowercase());
                            hay.push(a.addr.to_lowercase());
                            hay.push(a.label.to_lowercase());
                            if a.auth.iter().any(|x| x == "admin") {
                                hay.push("sudo root admin".into());
                            }
                        }
                        hay.iter().any(|h| h.contains(&q))
                    })
                    .filter_map(|r| filt.pick(r, now).map(|ids| (r, ids)))
                    .map(|(r, ids)| json!({
                        "name": r.name, "category": r.category, "tag": r.tag,
                        "tier": r.tier, "auth": r.auth, "username": r.username,
                        "addr": r.addr, "desc": r.desc, "primary": r.primary,
                        // Заметку ИИ не читает (туда кладут коды восстановления
                        // и прочее), только знает, что она есть.
                        "note_len": r.note.chars().count(),
                        "totp": !r.totp.is_empty(), "passkey": !r.passkey.is_empty(),
                        // Фильтр по доступам — в ответе только подходящие.
                        "creds": r.creds.iter().filter(|a| !filt.by_access() || ids.contains(&a.id))
                            .map(|a| crate::pwlife::with_life(json!({
                            "id": a.id, "kind": a.kind, "auth": a.auth,
                            "username": a.username, "addr": a.addr, "tier": a.tier,
                            "label": a.label, "sudo": a.auth.iter().any(|x| x == "admin"),
                            "jump": a.jump, "set": a.has_secret(),
                            // Есть ли код 2FA (семя наружу не идёт): xfloat_web
                            // вводит его после пароля сам.
                            "totp": !a.totp.is_empty(),
                            // Есть закрытый ключ: xfloat_ssh войдёт им сам.
                            "sshkey": !a.sshkey_fp.is_empty(),
                        }), a)).collect::<Vec<_>>(),
                        "creds_total": r.creds.len(),
                    }))
                    .collect();
                json!({"ok": true, "records": recs})
            }
            // Код 2FA для ввода в браузере агента (daemon_pw.rs).
            "mcp_totp" => self.mcp_totp(req, &agent),
            // Секрет для использования в MCP-процессе. Критичную запись
            // `get` всё равно откроет только с PIN и касанием.
            "mcp_secret" => {
                let name = s("name");
                let g = match self.ai_visible(&name) {
                    Ok(g) => g,
                    Err(e) => return json!({"ok": false, "error": e}),
                };
                let access = req.get("access").and_then(Value::as_str);
                let recs = match self.ai_records(&g) {
                    Ok(v) => v,
                    Err(e) => return json!({"ok": false, "error": e}),
                };
                let Some(rec) = recs.iter().find(|r| r.name == name) else {
                    return json!({"ok": false, "error": t2("запись не найдена", "the record was not found")});
                };
                match Self::ai_value(rec, access, g.crit.as_ref().map(|k| &*k.0)) {
                    Ok(Some(v)) => return json!({"ok": true, "value": &*v}),
                    Ok(None) => {} // критичная без ключа в гранте — PIN и касание
                    Err(e) => return json!({"ok": false, "error": e}),
                }
                if matches!(&*self.state.lock().unwrap(), State::Locked) {
                    return json!({"ok": false, "error": t2(
                        "критичная запись: Vault заблокирован, а доступ выдан без «одного касания» — откройте Vault или выдайте доступ заново",
                        "critical record: the vault is locked and access was granted without \"one touch\" — unlock the vault or grant access again")});
                }
                let r = self.get(&name, None, true, access);
                if r.get("ok") != Some(&Value::Bool(true)) {
                    return r;
                }
                json!({"ok": true, "value": r["value"]})
            }
            "mcp_reveal" => {
                let name = s("name");
                let g = match self.ai_visible(&name) {
                    Ok(g) => g,
                    Err(e) => return json!({"ok": false, "error": e}),
                };
                if !g.reveal {
                    return json!({"ok": false, "error": t2(
                        "показ значений не разрешён: владелец включает его при выдаче доступа",
                        "showing values is not allowed: the owner enables it when granting access")});
                }
                let access = req.get("access").and_then(Value::as_str);
                let why: String = s("reason").chars().take(160).collect();
                let tier = {
                    let st = self.state.lock().unwrap();
                    match &*st {
                        State::Unlocked { vault, .. } => vault
                            .records
                            .iter()
                            .find(|r| r.name == name)
                            .map(|r| match access {
                                Some(id) => r.creds.iter().find(|a| a.id == id).map(|a| a.tier.clone()).unwrap_or_default(),
                                None if !r.creds.is_empty() => r
                                    .creds
                                    .iter()
                                    .find(|a| a.id == r.primary)
                                    .unwrap_or(&r.creds[0])
                                    .tier
                                    .clone(),
                                None => r.tier.clone(),
                            })
                            .unwrap_or_default(),
                        State::Locked => return locked(),
                    }
                };
                if tier != "crit" {
                    let reason = format!("{} «{name}»: {why}", t2("ИИ просит показать", "AI asks to show"));
                    if let Err(e) = self.ai_proof(&reason, None) {
                        return json!({"ok": false, "error": e});
                    }
                }
                let r = self.get(&name, None, true, access);
                if r.get("ok") != Some(&Value::Bool(true)) {
                    return r;
                }
                json!({"ok": true, "value": r["value"]})
            }
            // Здоровье паролей в пределах области: только вердикты.
            "mcp_health" => {
                let Some(g) = self.ai_current() else {
                    return json!({"ok": false, "error": t2("доступ для ИИ не выдан", "AI access is not granted")});
                };
                let hibp = req.get("hibp").and_then(Value::as_bool) == Some(true);
                let visible: std::collections::HashSet<String> = {
                    let service = Self::service_names();
                    let st = self.state.lock().unwrap();
                    let State::Unlocked { vault, .. } = &*st else { return locked() };
                    vault
                        .records
                        .iter()
                        .filter(|r| !service.contains(&r.name) && Self::in_scope(&g.scope, r))
                        .map(|r| r.name.clone())
                        .collect()
                };
                let mut rep = self.vault_health(hibp);
                if rep.get("ok") != Some(&Value::Bool(true)) {
                    return rep;
                }
                let issues: Vec<Value> = rep["report"]["issues"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|i| {
                        let n = i["name"].as_str().unwrap_or("");
                        // Доступ v2 в отчёте — «карточка · доступ».
                        visible.contains(n) || visible.iter().any(|v| n.starts_with(&format!("{v} ")))
                    })
                    .collect();
                let cnt = |k: &str| issues.iter().filter(|i| match &i[k] {
                    Value::Bool(b) => *b,
                    Value::Number(n) => n.as_u64().unwrap_or(0) > 0,
                    _ => false,
                }).count();
                let (w, r_, p_) = (cnt("weak"), cnt("reused"), cnt("pwned"));
                rep["report"]["issues"] = json!(issues);
                rep["report"]["weak"] = json!(w);
                rep["report"]["reused"] = json!(r_);
                rep["report"]["pwned"] = json!(p_);
                rep["report"]["scope_records"] = json!(visible.len());
                // Сроки (волна 5A): «давно не менялся», «пора сменить» —
                // по датам, без значений.
                let dates = match self.ai_records(&g) {
                    Ok(all) => crate::pwlife::verdicts(all.iter().filter(|r| visible.contains(&r.name)), Self::now_secs()),
                    Err(_) => Vec::new(),
                };
                rep["report"]["dates"] = json!(dates);
                rep
            }
            // Свой журнал агента (волна 5A): только записи «ai:<имя>».
            // Имя агент называет САМ (clientInfo + папка) — служба его не
            // проверяет. Шире это не открывает: выдача доступа привязана к
            // тому же имени, так что назвавшийся чужим именем и так уже
            // работает под чужой выдачей. Чужих записей и записей окна не
            // отдаём; значений секретов в журнале нет вовсе.
            "mcp_journal" => {
                if self.ai_current().is_none() {
                    return json!({"ok": false, "error": t2("доступ для ИИ не выдан", "AI access is not granted")});
                }
                let since = match req.get("since") {
                    Some(v) => match crate::pwlife::parse_date(v) {
                        // Дата — с начала дня, а не с полудня хранения сроков.
                        Ok(x) if v.is_string() => x.saturating_sub(crate::pwlife::DAY / 2),
                        Ok(x) => x,
                        Err(e) => return json!({"ok": false, "error": e}),
                    },
                    None => 0,
                };
                let limit = req.get("limit").and_then(Value::as_u64).unwrap_or(50).clamp(1, 500) as usize;
                let list: Vec<Value> = crate::audit::by_client(&format!("ai:{agent}"), since, limit)
                    .iter().map(|e| json!({
                        "ts": e.ts, "ev": e.ev, "said": crate::telegram::said_of(&e.ev, e.ok),
                        "target": e.target, "detail": e.detail, "ok": e.ok,
                        "res": crate::audit::outcome(e),
                    })).collect();
                json!({"ok": true, "agent": agent, "entries": list})
            }
            "mcp_add" => {
                let g = match self.ai_editor(t2(
                    "заводить записи можно, только если владелец разрешил правку при выдаче доступа",
                    "adding records requires the owner to allow editing when granting access")) {
                    Ok(g) => g,
                    Err(e) => return json!({"ok": false, "error": e}),
                };
                let name = s("record").trim().to_string();
                if name.is_empty() || Self::service_names().contains(&name) {
                    return json!({"ok": false, "error": t2("нужно имя записи", "a record name is required")});
                }
                let Some(list) = req.get("accesses").and_then(Value::as_array).filter(|l| !l.is_empty() && l.len() <= 20) else {
                    return json!({"ok": false, "error": t2("нужен список accesses (1–20 входов)", "an accesses list (1–20) is required")});
                };
                let exists = match &*self.state.lock().unwrap() {
                    State::Unlocked { vault, .. } => vault.records.iter().any(|r| r.name == name),
                    State::Locked => return json!({"ok": false, "error": t2("Vault заблокирован — заводить записи можно при открытом", "the vault is locked — records can be added while it is open")}),
                };
                if exists {
                    if let Err(e) = self.ai_visible(&name) {
                        return json!({"ok": false, "error": e});
                    }
                }
                let dry = req.get("dry_run").and_then(Value::as_bool) == Some(true);
                let mut plan = Vec::new();
                let mut accs = Vec::new();
                for (i, a) in list.iter().enumerate() {
                    let n = i + 1;
                    let g_ = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
                    let kind = match g_("kind").as_str() {
                        k @ ("web" | "ssh" | "rdp" | "smb" | "vnc" | "winbox" | "db" | "token" | "other") => k.to_string(),
                        "" => "web".into(),
                        k => return json!({"ok": false, "error": format!("вход №{n}: неизвестный тип «{k}»")}),
                    };
                    let from = g_("secret_from");
                    let pw = match g_("password").as_str() { "" | "none" => "none", "generate" => "generate", "owner" => "owner",
                        "value" if !g_("secret").is_empty() || (dry && !from.is_empty()) => "value",
                        "value" => return json!({"ok": false, "error": format!("вход №{n}: password=value без secret")}),
                        x => return json!({"ok": false, "error": format!("вход №{n}: password — generate | owner | value | none, а не «{x}»")}) };
                    let sudo = a.get("sudo").and_then(Value::as_bool) == Some(true);
                    let is_crit = a.get("crit").and_then(Value::as_bool) == Some(true);
                    // «Ходить через» — карточка промежуточного хоста, видная агенту.
                    let jump = g_("via");
                    if !jump.is_empty() {
                        if let Err(e) = self.ai_visible(&jump) {
                            return json!({"ok": false, "error": format!("вход №{n}: via — {e}")});
                        }
                    }
                    let secret: Zeroizing<String> = match pw {
                        "generate" => match Self::gen_from(a) {
                            Ok(p) => p,
                            Err(e) => return json!({"ok": false, "error": format!("вход №{n}: {e}")}),
                        },
                        "value" => Zeroizing::new(g_("secret")),
                        _ => Zeroizing::new(String::new()),
                    };
                    let gen_words = if pw == "generate" {
                        format!(" · пароль придумает xFloat ({}, {} знаков)",
                            a.get("charset").and_then(Value::as_str).unwrap_or("full"),
                            a.get("length").and_then(Value::as_u64).unwrap_or(20))
                    } else {
                        String::new()
                    };
                    let na = AiNewAccess {
                        kind, username: g_("username"), addr: g_("addr"), label: g_("label"),
                        sudo, crit: is_crit, jump, id: crate::vault::Access::fresh_id(), pw: pw.to_string(), secret,
                    };
                    plan.push(format!("{}{}{}", Self::access_words(&na.kind, &na.username, &na.addr, &na.label, sudo, &na.jump),
                        if is_crit { " · критичный" } else { "" },
                        match pw {
                            "generate" => gen_words,
                            "owner" => " · пароль впишет владелец".into(),
                            "value" if !from.is_empty() => format!(" · пароль из {from}"),
                            "value" => " · пароль, который знает агент".into(),
                            _ => String::new(),
                        }));
                    accs.push(na);
                }
                let head = if exists { format!("дописать в «{name}»") } else { format!("завести «{name}»") };
                let plan_text = format!("{head}:\n- {}", plan.join("\n- "));
                if dry {
                    return json!({"ok": true, "dry_run": true, "plan": plan_text});
                }
                let nrec = AiNewRecord {
                    name: name.clone(),
                    category: s("category"),
                    tag: req.get("tag").and_then(Value::as_str).map(|t| t.trim().to_string()).filter(|t| !t.is_empty()),
                    addr: s("addr"),
                    desc: s("desc"),
                };
                let scope = g.scope.clone();
                let owner_asks: Vec<String> = accs.iter().filter(|x| x.pw == "owner").map(|x| format!("{} {}", x.kind, x.username)).collect();
                let made: Vec<Value> = accs.iter().map(|x| json!({"id": x.id, "kind": x.kind, "username": x.username,
                    "password": match x.pw.as_str() { "generate" | "value" => "сохранён", "owner" => "впишет владелец", _ => "нет" }})).collect();
                let res = self.vault_mutate(move |v, crit| Self::ai_add_apply(v, crit, &scope, &nrec, &accs).map(|_| ()));
                Self::ai_log(&agent, "mcp_add", &name, &res, &plan_text);
                if res.get("ok") == Some(&Value::Bool(true)) && !owner_asks.is_empty() {
                    *AI_PW_ASK.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some((name.clone(), agent.clone(), owner_asks.join(", "), Self::now_secs()));
                    std::thread::spawn(raise_app);
                }
                if res.get("ok") == Some(&Value::Bool(true)) {
                    return json!({"ok": true, "record": name, "accesses": made});
                }
                res
            }
            // Поставить наш SSH-ключ на сервер входа — как «Поставить» в
            // приложении: дописать, проверить вход ключом, пароль не трогать.
            "mcp_key_deploy" | "mcp_pw_change" => {
                let name = s("record");
                if let Err(e) = self.ai_visible(&name) {
                    return json!({"ok": false, "error": e});
                }
                if let Err(e) = self.ai_editor(t2(
                    "менять серверы можно, только если владелец разрешил правку при выдаче доступа",
                    "changing servers requires the owner to allow editing when granting access")) {
                    return json!({"ok": false, "error": e});
                }
                let access = req.get("access").and_then(Value::as_str).filter(|x| !x.is_empty()).map(str::to_string);
                if action == "mcp_pw_change" {
                    // Вид нового пароля — как у xfloat_add (length/charset).
                    let new = match Self::gen_from(req) {
                        Ok(p) => p,
                        Err(e) => return json!({"ok": false, "error": e}),
                    };
                    let res = self.pw_change_server(&name, access.as_deref(), Some(new), req, Some(&agent));
                    let what = format!("{}{} — {}: {}", t2("новый пароль на сервере", "new password on the server"),
                        access.as_deref().map(|a| format!(" ({} {a})", t2("вход", "login"))).unwrap_or_default(),
                        res["where"].as_str().unwrap_or(""),
                        if res["verified"].as_bool() == Some(true) { t2("проверен входом", "verified by login") }
                        else { res["note"].as_str().unwrap_or("") });
                    Self::ai_log(&agent, "rotate", &name, &res, &what);
                    return res;
                }
                // Адрес и логин SSH-входа записи.
                let (host, port, user, acc) = {
                    let st = self.state.lock().unwrap();
                    let State::Unlocked { vault, .. } = &*st else {
                        return json!({"ok": false, "error": t2("Vault заблокирован — ставить ключ можно при открытом", "the vault is locked — the key can be installed while it is open")});
                    };
                    let Some(r) = vault.records.iter().find(|r| r.name == name) else {
                        return json!({"ok": false, "error": "запись не найдена"});
                    };
                    let a = match &access {
                        Some(id) => r.creds.iter().find(|a| a.id == *id),
                        None => r.creds.iter().find(|a| a.kind == "ssh"),
                    };
                    let (addr, user, acc) = match a {
                        Some(a) => (if a.addr.trim().is_empty() { r.addr.clone() } else { a.addr.clone() }, a.username.clone(), Some(a.id.clone())),
                        None => (r.addr.clone(), r.username.clone(), None),
                    };
                    let mut x = addr.trim().to_string();
                    if let Some(i) = x.find("://") { x = x[i + 3..].to_string(); }
                    let x = x.split('/').next().unwrap_or("").rsplit('@').next().unwrap_or("").to_string();
                    let (h, p) = match x.rsplit_once(':') {
                        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), p.parse::<u64>().unwrap_or(22)),
                        _ => (x.clone(), 22),
                    };
                    (h, p, if user.is_empty() { "root".to_string() } else { user }, acc)
                };
                let pw = self.secret_value(&name, acc.as_deref());
                if pw.get("ok") != Some(&Value::Bool(true)) {
                    return pw;
                }
                let pw = Zeroizing::new(pw["value"].as_str().unwrap_or("").to_string());
                let res = self.harden_ssh(&json!({"host": host, "user": user, "port": port, "password": pw.as_str()}), "deploy");
                Self::ai_log(&agent, "key_grant", &name, &res,
                    &format!("{user}@{host}:{port} — {}", t2("ключ xFloat и резервных ключей", "the xFloat key and the backup keys")));
                res
            }
            "mcp_edit" => {
                if let Err(e) = self.ai_editor(t2(
                    "правка записей не разрешена: владелец включает её при выдаче доступа",
                    "editing is not allowed: the owner enables it when granting access")) {
                    return json!({"ok": false, "error": e});
                }
                let Some(list) = req.get("changes").and_then(Value::as_array).filter(|l| !l.is_empty()) else {
                    return json!({"ok": false, "error": t2("нужен непустой список changes", "a non-empty changes list is required")});
                };
                if list.len() > 200 {
                    return json!({"ok": false, "error": t2("за раз — не больше 200 правок", "at most 200 edits at once")});
                }
                let dry = req.get("dry_run").and_then(Value::as_bool) == Some(true);
                let service = Self::service_names();
                let mut ops = Vec::new();
                let mut diff = Vec::new();
                let mut lines = Vec::new();
                for (i, c) in list.iter().enumerate() {
                    let n = i + 1;
                    let name = c.get("record").and_then(Value::as_str).unwrap_or("").to_string();
                    if let Err(e) = self.ai_visible(&name) {
                        return json!({"ok": false, "error": format!("правка №{n}: {e}")});
                    }
                    // «Ходить через» — только на видимую агенту карточку.
                    if let Some(j) = c.get("access_via").and_then(Value::as_str).map(str::trim).filter(|j| !j.is_empty()) {
                        if let Err(e) = self.ai_visible(j) {
                            return json!({"ok": false, "error": format!("правка №{n}: access_via — {e}")});
                        }
                    }
                    let st = self.state.lock().unwrap();
                    let State::Unlocked { vault, .. } = &*st else { return locked() };
                    let Some(old) = vault.records.iter().find(|r| r.name == name) else {
                        return json!({"ok": false, "error": format!("правка №{n}: записи нет")});
                    };
                    let prev = ops.iter().position(|o| matches!(o, Op::Edit { old_name, .. } if *old_name == name));
                    let mut r = match prev.map(|i| &ops[i]) {
                        Some(Op::Edit { rec, .. }) => rec.clone(),
                        _ => old.clone(),
                    };
                    let mut what = Vec::new();
                    let field = |k: &str| c.get(k).and_then(Value::as_str).map(|x| x.trim().to_string());
                    if let Some(v) = field("name").filter(|v| *v != r.name) {
                        if v.is_empty() || service.contains(&v) {
                            return json!({"ok": false, "error": format!("правка №{n}: недопустимое имя")});
                        }
                        what.push(format!("имя «{}» → «{v}»", r.name));
                        r.name = v;
                    }
                    macro_rules! set {
                        ($k:literal, $f:ident) => {
                            if let Some(v) = field($k).filter(|v| *v != r.$f) {
                                what.push(change_text($k, &r.$f, &v));
                                r.$f = v;
                            }
                        };
                    }
                    set!("category", category);
                    set!("username", username);
                    set!("addr", addr);
                    set!("desc", desc);
                    if let Some(v) = field("tag") {
                        let nv = if v.is_empty() { None } else { Some(v) };
                        if nv != r.tag {
                            what.push(format!("tag «{}» → «{}»", r.tag.clone().unwrap_or_default(), nv.clone().unwrap_or_default()));
                            r.tag = nv;
                        }
                    }
                    if let Some(a) = c.get("auth").and_then(Value::as_array) {
                        let nv: Vec<String> = a.iter().filter_map(Value::as_str).map(str::to_string).collect();
                        if nv != r.auth {
                            what.push(format!("auth {:?} → {:?}", r.auth, nv));
                            r.auth = nv;
                        }
                    }
                    if let Some(id) = c.get("access").and_then(Value::as_str) {
                        let Some(a) = r.creds.iter_mut().find(|a| a.id == id) else {
                            return json!({"ok": false, "error": format!("правка №{n}: доступа {id} нет")});
                        };
                        for (k, slot) in [("access_username", &mut a.username), ("access_addr", &mut a.addr),
                                          ("access_kind", &mut a.kind), ("access_label", &mut a.label),
                                          ("access_via", &mut a.jump)] {
                            if let Some(v) = c.get(k).and_then(Value::as_str).map(|x| x.trim().to_string()) {
                                if v != *slot {
                                    what.push(change_text(&format!("{id}.{}", &k[7..]), slot, &v));
                                    *slot = v;
                                }
                            }
                        }
                        // Права администратора (sudo/root) — метка входа.
                        if let Some(on) = c.get("access_sudo").and_then(Value::as_bool) {
                            let has = a.auth.iter().any(|x| x == "admin");
                            if on != has {
                                if on { a.auth.push("admin".into()); } else { a.auth.retain(|x| x != "admin"); }
                                what.push(format!("{id}.sudo {has} → {on}"));
                            }
                        }
                        if let Err(e) = Self::edit_life(a, c, &mut what) {
                            return json!({"ok": false, "error": crate::f2!("правка №{}: {}", "edit #{}: {}", n, e)});
                        }
                    }
                    if what.is_empty() {
                        continue;
                    }
                    lines.push(format!("«{name}»: {}", what.join("; ")));
                    diff.push(json!({"record": name, "changes": what}));
                    let op = Op::Edit { old_name: name, rec: r, secret: None, totp: None, cred_secrets: vec![] };
                    match prev {
                        Some(i) => ops[i] = op,
                        None => ops.push(op),
                    }
                }
                if ops.is_empty() {
                    return json!({"ok": true, "applied": 0, "diff": diff});
                }
                if dry {
                    return json!({"ok": true, "dry_run": true, "diff": diff});
                }
                let targets: Vec<String> = diff.iter().filter_map(|d| d["record"].as_str().map(str::to_string)).collect();
                let mut out = self.edit_ops(ops);
                Self::ai_log(&agent, "mcp_edit", &targets.join(", "), &out, &lines.join("\n"));
                out["diff"] = json!(diff);
                out
            }
            "mcp_delete" => {
                if let Err(e) = self.ai_editor(t2(
                    "удалять можно, только если владелец разрешил правку при выдаче доступа",
                    "deleting requires the owner to allow editing when granting access")) {
                    return json!({"ok": false, "error": e});
                }
                let name = s("record");
                if let Err(e) = self.ai_visible(&name) {
                    return json!({"ok": false, "error": e});
                }
                let access = s("access");
                let text = {
                    let st = self.state.lock().unwrap();
                    let State::Unlocked { vault, .. } = &*st else { return locked() };
                    let Some(r) = vault.records.iter().find(|r| r.name == name) else {
                        return json!({"ok": false, "error": t2("запись не найдена", "the record was not found")});
                    };
                    if access.is_empty() {
                        let list: Vec<String> = r.creds.iter().map(Self::acc_words).collect();
                        format!("{} «{name}» {}{}", t2("Удалить запись", "Delete the record"), t2("целиком", "entirely"),
                            if list.is_empty() { String::new() } else { format!(" ({}: {})", t2("входы", "logins"), list.join("; ")) })
                    } else {
                        let Some(a) = r.creds.iter().find(|a| a.id == access) else {
                            return json!({"ok": false, "error": t2("такого входа у записи нет", "the record has no such login")});
                        };
                        if r.creds.len() == 1 {
                            return json!({"ok": false, "error": t2(
                                "это единственный вход записи — удалите запись целиком (без access)",
                                "this is the record's only login — delete the whole record (without access)")});
                        }
                        format!("{} {} {} «{name}»", t2("Удалить вход", "Delete the login"), Self::acc_words(a), t2("из записи", "from the record"))
                    }
                };
                if req.get("dry_run").and_then(Value::as_bool) == Some(true) {
                    return json!({"ok": true, "dry_run": true, "plan": text});
                }
                if !ai_confirm(&agent, &text, 120) {
                    return json!({"ok": false, "error": t2(
                        "владелец не подтвердил удаление (отказ или нет ответа за 2 минуты) — ничего не удалено",
                        "the owner did not confirm the deletion (declined or no answer in 2 minutes) — nothing was deleted")});
                }
                let res = if access.is_empty() {
                    let n2 = name.clone();
                    self.vault_mutate(move |v, crit| Self::apply_op(v, crit, Op::Delete { name: n2 }))
                } else {
                    let (n2, id) = (name.clone(), access.clone());
                    self.vault_mutate(move |v, _crit| Self::drop_access(v, &n2, &id))
                };
                Self::ai_log(&agent, "mcp_delete", &name, &res, &text);
                res
            }
            // Перенести вход из одной записи в другую. Секрет едет как есть:
            // AAD критичного входа — его id, от карточки не зависит.
            "mcp_move" => {
                if let Err(e) = self.ai_editor(t2(
                    "переносить входы можно, только если владелец разрешил правку при выдаче доступа",
                    "moving logins requires the owner to allow editing when granting access")) {
                    return json!({"ok": false, "error": e});
                }
                let (from, id, to) = (s("record"), s("access"), s("to"));
                if id.is_empty() || to.is_empty() || from == to {
                    return json!({"ok": false, "error": t2(
                        "нужны record, access и to (другая запись)",
                        "record, access and to (another record) are required")});
                }
                for n in [&from, &to] {
                    if let Err(e) = self.ai_visible(n) {
                        return json!({"ok": false, "error": e});
                    }
                }
                let text = {
                    let st = self.state.lock().unwrap();
                    let State::Unlocked { vault, .. } = &*st else { return locked() };
                    let Some(r) = vault.records.iter().find(|r| r.name == from) else {
                        return json!({"ok": false, "error": t2("запись не найдена", "the record was not found")});
                    };
                    let Some(a) = r.creds.iter().find(|a| a.id == id) else {
                        return json!({"ok": false, "error": t2("такого входа у записи нет", "the record has no such login")});
                    };
                    format!("{} {} {} «{from}» {} «{to}»{}", t2("Перенести вход", "Move the login"), Self::acc_words(a),
                        t2("из записи", "from the record"), t2("в запись", "to the record"),
                        if r.creds.len() == 1 {
                            crate::f2!(" (запись «{}» останется без входов)", " (the record \"{}\" will be left without logins)", from)
                        } else { String::new() })
                };
                if req.get("dry_run").and_then(Value::as_bool) == Some(true) {
                    return json!({"ok": true, "dry_run": true, "plan": text});
                }
                if !ai_confirm(&agent, &text, 120) {
                    return json!({"ok": false, "error": t2(
                        "владелец не подтвердил перенос (отказ или нет ответа за 2 минуты) — ничего не изменено",
                        "the owner did not confirm the move (declined or no answer in 2 minutes) — nothing was changed")});
                }
                let (f2, i2, t2_) = (from.clone(), id.clone(), to.clone());
                let res = self.vault_mutate(move |v, _crit| Self::move_access(v, &f2, &i2, &t2_));
                Self::ai_log(&agent, "mcp_move", &format!("{from} → {to}"), &res, &text);
                res
            }
            "mcp_hostkey_confirm" => {
                // Без выданного доступа агенту на серверы ходить нечем —
                // и поднимать красное окно по его просьбе незачем.
                if self.ai_current().is_none() {
                    return json!({"ok": false, "error": t2("доступа нет", "no access")});
                }
                let clip = |k: &str, n: usize| s(k).chars().filter(|c| !c.is_control()).take(n).collect::<String>();
                let host = clip("host", 120);
                let record = clip("record", 120);
                let old = clip("old", 120);
                let new = clip("new", 120);
                if host.is_empty() || new.is_empty() {
                    return json!({"ok": false, "error": "нужны host и new"});
                }
                let text = crate::f2!(
                    "Ключ сервера {} сменился (запись «{}»).\nБыл: {}\nСейчас: {}\n\nТак бывает после переустановки сервера — или если сервер подменили. Доверять новому ключу?",
                    "The key of the server {} has changed (record «{}»).\nWas: {}\nNow: {}\n\nThis happens after a server reinstall — or if the server was replaced. Trust the new key?",
                    host, record, if old.is_empty() { "?" } else { old.as_str() }, new);
                let text: String = text.chars().take(600).collect();
                let ans = confirm_wait_answer(&agent, &text, 120, true, true) == Some(true);
                crate::audit::log_detail("host_key", &host, &format!("ai:{agent}"), ans,
                    &crate::f2!("новый ключ {}: {}", "new key {}: {}", new,
                        if ans { t2("владелец доверил", "trusted by the owner") } else { t2("не подтверждён", "not confirmed") }));
                if ans {
                    json!({"ok": true})
                } else {
                    json!({"ok": false, "error": t2("владелец не доверил новому ключу сервера — команда не выполнялась",
                        "the owner did not trust the new server key — the command was not run")})
                }
            }
            "mcp_put_secret_confirm" => {
                let name = s("record");
                let server = s("server");
                let path: String = s("path").chars().take(300).collect();
                let mode: String = s("mode").chars().take(4).collect();
                if let Err(e) = self.ai_visible(&name) {
                    return json!({"ok": false, "error": e});
                }
                if let Err(e) = self.ai_visible(&server) {
                    return json!({"ok": false, "error": e});
                }
                let text = crate::f2!("Скопировать секрет «{}» на сервер «{}» в файл {} (права {})",
                    "Copy the secret of «{}» to the server «{}» into the file {} (mode {})",
                    name, server, path, mode);
                if !ai_confirm(&agent, &text, 120) {
                    let res = json!({"ok": false, "error": t2("владелец не подтвердил — ничего не записано",
                        "the owner did not confirm — nothing was written")});
                    Self::ai_log(&agent, "mcp_put_secret", &name, &res, &format!("{server}:{path}"));
                    return res;
                }
                let res = json!({"ok": true});
                Self::ai_log(&agent, "mcp_put_secret", &name, &res, &format!("{server}:{path} ({mode})"));
                res
            }
            "mcp_set_secret" => {
                if let Err(e) = self.ai_editor(t2(
                    "сохранять пароли можно, только если владелец разрешил правку при выдаче доступа",
                    "saving passwords requires the owner to allow editing when granting access")) {
                    return json!({"ok": false, "error": e});
                }
                let name = s("record");
                if let Err(e) = self.ai_visible(&name) {
                    return json!({"ok": false, "error": e});
                }
                let secret = Zeroizing::new(s("secret"));
                if secret.is_empty() || secret.len() > 64 * 1024 {
                    return json!({"ok": false, "error": t2("пустое значение или больше 64 КБ — не сохраняю", "the value is empty or over 64 KB — not saved")});
                }
                let from: String = s("from").chars().take(200).collect();
                let access = s("access");
                // Закрытый ключ SSH — в поле ключа входа, не паролем.
                if crate::sshkey::looks_private(&secret) {
                    return self.mcp_set_sshkey(&agent, &name, &access, &secret, &from);
                }
                let (eff, words, had) = {
                    let st = self.state.lock().unwrap();
                    let State::Unlocked { vault, .. } = &*st else { return locked() };
                    let Some(r) = vault.records.iter().find(|r| r.name == name) else {
                        return json!({"ok": false, "error": t2("запись не найдена", "the record was not found")});
                    };
                    let pick = if !access.is_empty() {
                        match r.creds.iter().find(|a| a.id == access) {
                            Some(a) => Some(a),
                            None => return json!({"ok": false, "error": t2("такого входа у записи нет", "the record has no such login")}),
                        }
                    } else if r.creds.len() > 1 {
                        return json!({"ok": false, "error": t2("у записи несколько входов — укажи access", "the record has several logins — give access")});
                    } else {
                        r.creds.first()
                    };
                    match pick {
                        Some(a) => (Some(a.id.clone()), Self::acc_words(a), !a.secret.is_empty() || a.sealed.is_some()),
                        None => (None, t2("пароль записи", "the record password").to_string(), !r.secret.is_empty() || r.sealed.is_some()),
                    }
                };
                let text = format!("{} {words} {} «{name}»{}", t2("Заменить пароль входа", "Replace the password of the login"),
                    t2("в записи", "in the record"),
                    if from.is_empty() { String::new() } else { format!(" — {} {from}", t2("новый из", "new one from")) });
                if had && !ai_confirm(&agent, &text, 120) {
                    return json!({"ok": false, "error": t2(
                        "у входа уже есть пароль, а владелец замену не подтвердил — ничего не изменено",
                        "the login already has a password and the owner did not confirm replacing it — nothing was changed")});
                }
                let (n2, e2, v2) = (name.clone(), eff.clone(), secret.clone());
                let res = self.vault_mutate(move |v, crit| Self::put_secret(v, crit, &n2, e2.as_deref(), &v2));
                Self::ai_log(&agent, "mcp_secret_set", &name, &res, &format!("{words}: {}{}",
                    t2("пароль сохранён", "password saved"),
                    if from.is_empty() { String::new() } else { format!(" ({} {from})", t2("из", "from")) }));
                if res.get("ok") == Some(&Value::Bool(true)) {
                    return json!({"ok": true, "record": name, "access": eff, "replaced": had});
                }
                res
            }
            // Переименовать тег: точно или по префиксу («Работа/Серверы» →
            // «Работа/Demo/Прод», вложенные следом), либо поставить тег
            // `to` выбранным записям (`records`). Одна пачка правок.
            "mcp_tag_rename" => {
                let g = match self.ai_editor(t2(
                    "менять теги можно, только если владелец разрешил правку при выдаче доступа",
                    "renaming tags requires the owner to allow editing when granting access")) {
                    Ok(g) => g,
                    Err(e) => return json!({"ok": false, "error": e}),
                };
                let from = s("from").trim().trim_end_matches('/').to_string();
                let to = s("to").trim().trim_end_matches('/').to_string();
                let picked: Option<Vec<String>> = req.get("records").and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect());
                if picked.is_none() && (from.is_empty() || to.is_empty()) {
                    return json!({"ok": false, "error": t2(
                        "нужны from и to (или records и to)", "from and to (or records and to) are required")});
                }
                if let Some(p) = &picked {
                    if p.is_empty() || p.len() > 500 {
                        return json!({"ok": false, "error": t2("records — от 1 до 500 имён", "records must list 1..500 names")});
                    }
                    for n in p {
                        if let Err(e) = self.ai_visible(n) {
                            return json!({"ok": false, "error": e});
                        }
                    }
                }
                let service = Self::service_names();
                let (ops, diff) = {
                    let st = self.state.lock().unwrap();
                    let State::Unlocked { vault, .. } = &*st else { return locked() };
                    let mut ops = Vec::new();
                    let mut diff = Vec::new();
                    for r in vault.records.iter().filter(|r| !service.contains(&r.name) && Self::in_scope(&g.scope, r)) {
                        let old = r.tag.clone().unwrap_or_default();
                        let new = match &picked {
                            Some(p) if p.contains(&r.name) => to.clone(),
                            Some(_) => continue,
                            None => match Self::tag_renamed(&old, &from, &to) {
                                Some(t) => t,
                                None => continue,
                            },
                        };
                        if new == old {
                            continue;
                        }
                        diff.push(format!("«{}»: «{old}» → «{new}»", r.name));
                        let mut nr = r.clone();
                        nr.tag = if new.is_empty() { None } else { Some(new) };
                        ops.push(Op::Edit { old_name: r.name.clone(), rec: nr, secret: None, totp: None, cred_secrets: vec![] });
                    }
                    (ops, diff)
                };
                if ops.is_empty() {
                    return json!({"ok": true, "applied": 0, "diff": diff});
                }
                if ops.len() > 500 {
                    return json!({"ok": false, "error": t2("за раз — не больше 500 записей", "at most 500 records at once")});
                }
                if req.get("dry_run").and_then(Value::as_bool) == Some(true) {
                    return json!({"ok": true, "dry_run": true, "diff": diff});
                }
                let n = ops.len();
                let mut out = self.edit_ops(ops);
                let target = if picked.is_some() { format!("→ {to}") } else { format!("{from} → {to}") };
                Self::ai_log(&agent, "mcp_tag_rename", &target, &out,
                    &format!("{}: {n}\n{}", t2("записей", "records"), diff.join("\n")));
                out["diff"] = json!(diff);
                out
            }
            "mcp_tg_chats" => crate::tg_user::mcp_chats(req, &agent, &|rec: &str| self.bot_token(rec)),
            "mcp_tg_read" => crate::tg_user::mcp_read(req, &agent, &|rec: &str| self.bot_token(rec)),
            "mcp_tg_send" => crate::tg_user::mcp_send(req, &agent, &|rec: &str| self.bot_token(rec)),
            "mcp_mail_folders" | "mcp_mail_search" | "mcp_mail_read" | "mcp_mail_draft"
            | "mcp_mail_send" | "mcp_mail_move" | "mcp_mail_delete" | "mcp_mail_rules" =>
                crate::mail::mcp_op(action, req, &agent,
                    &MailHost { d: self, client: format!("ai:{agent}"), background: false }),
            "mcp_google" => self.google_mcp(req, &agent),
            "mcp_share" => self.mcp_share(req, &agent),
            // Ключи людей на серверах и разовый агент закрытого ключа
            // входа для xfloat_ssh (daemon_keys.rs).
            // Помощник настройки: чек-лист готовности (секретов в нём нет —
            // поэтому и без выданного доступа, и до создания Vault) и
            // «открой экран» в окне. PIN, касание, вход в Google, QR
            // Telegram человек делает сам — агент только ведёт.
            "mcp_setup" => {
                const TABS: &[&str] = &["secrets", "keys", "devices", "exchange", "settings", "help", "ai", "comm", "people", "ready"];
                let open = s("open");
                if !open.is_empty() {
                    if !TABS.contains(&open.as_str()) {
                        return json!({"ok": false, "error": format!("{}: {}", t2("нет такого экрана; есть", "no such screen; there are"), TABS.join(", "))});
                    }
                    *UI_GOTO.lock().unwrap_or_else(|e| e.into_inner()) = Some((open.clone(), Self::now_secs()));
                }
                let known = match &*self.state.lock().unwrap() {
                    State::Unlocked { factory, .. } => Some(*factory),
                    State::Locked => None,
                };
                let se = self.sync_error.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let mut v = crate::readiness::scan(known, se).to_json();
                v["unlocked"] = json!(known.is_some());
                v["opened"] = json!(open);
                v
            }
            "mcp_person_key" => self.person_key_mcp(req, &agent),
            "mcp_person_access" | "mcp_person_access_revoke" => {
                if let Err(e) = self.ai_editor(t2(
                    "выдавать и отзывать доступ можно, только если владелец разрешил правку при выдаче доступа",
                    "granting and revoking access requires the owner to allow editing when granting access")) {
                    return json!({"ok": false, "error": e});
                }
                let rec = s("record");
                if !rec.is_empty() {
                    if let Err(e) = self.ai_visible(&rec) {
                        return json!({"ok": false, "error": e});
                    }
                }
                let person = s("person");
                let text = if action == "mcp_person_access" {
                    crate::f2!("Выдать {} личный доступ к серверу «{}»{}: свой ключ, карточка «Доступ к серверам»",
                        "Grant {} personal access to the server «{}»{}: own key, the «Server access» card",
                        person, rec, match s("login") { l if l.is_empty() => String::new(), l => format!(" ({l})") })
                } else if rec.is_empty() {
                    crate::f2!("Отозвать у {} доступ ко ВСЕМ серверам", "Revoke ALL server access of {}", person)
                } else {
                    crate::f2!("Отозвать у {} доступ к серверу «{}»", "Revoke {}’s access to the server «{}»", person, rec)
                };
                if !ai_confirm(&agent, &text, 120) {
                    return json!({"ok": false, "error": t2("владелец не подтвердил — ничего не изменено",
                        "the owner did not confirm — nothing was changed")});
                }
                let by = format!("ai:{agent}");
                if action == "mcp_person_access" { self.person_access_grant(req, &by) } else { self.person_access_revoke(req, &by) }
            }
            "mcp_keys_list" | "mcp_key_grant" | "mcp_key_revoke" | "mcp_ssh_agent" =>
                self.keys_mcp_op(action, req, &agent),
            _ => {
                crate::audit::refuse_mark();
                json!({"ok": false, "error": t2(
                    "через MCP эта операция недоступна", "this operation is not available over MCP")})
            }
        }
    }
}

impl Daemon {
    /// Токен бота агентов из записи Vault. Пока Vault открыт — из него (и в
    /// память `tg_bot`, на случай замка при работающем ИИ); на замке — из
    /// памяти или отказ. Критичную запись так не читаем: ей нужны PIN и
    /// касание на каждое чтение, а боту — на каждый опрос очереди.
    fn bot_token(&self, record: &str) -> Result<Zeroizing<String>, String> {
        if let State::Unlocked { vault, .. } = &*self.state.lock().unwrap() {
            let Some(r) = vault.records.iter().find(|r| r.name == record) else {
                return Err(crate::f2!("записи «{}» с токеном бота нет в Vault",
                    "the bot token record “{}” is not in the vault", record));
            };
            // Карточка v2: секрет — у основного доступа, не в плоском поле.
            let acc = r.creds.iter().find(|a| a.id == r.primary).or_else(|| r.creds.first());
            let (tier, secret) = match acc {
                Some(a) if r.secret.is_empty() => (a.tier.as_str(), a.secret.as_str()),
                _ => (r.tier.as_str(), r.secret.as_str()),
            };
            if tier == "crit" {
                return Err(t2("запись с токеном бота критичная — сделайте её обычной: боту токен нужен на каждый опрос",
                    "the bot token record is critical — make it regular: the bot needs the token on every poll").into());
            }
            let t = Zeroizing::new(secret.trim().to_string());
            if t.is_empty() {
                return Err(t2("в записи бота нет токена", "the bot record has no token").into());
            }
            crate::tg_bot::cache_token(record, &t);
            return Ok(t);
        }
        crate::tg_bot::cached_token(record).ok_or_else(|| t2(
            "xFloat заблокирован — токен бота недоступен, пока владелец не разблокирует",
            "xFloat is locked — the bot token is unavailable until the owner unlocks").into())
    }
}

/// Списки папок ящиков с прошлых обращений (час): по ним роль папки
/// (sent, drafts…) переводится в имя без лишнего входа в ящик, а статус
/// агента показывает настоящие имена. Только имена папок, в памяти службы.
type MailFolders = std::collections::HashMap<String, (std::time::Instant, Vec<crate::mail::Folder>)>;
static MAIL_FOLDERS: Mutex<Option<MailFolders>> = Mutex::new(None);
const MAIL_FOLDERS_TTL: Duration = Duration::from_secs(3600);

fn mail_folders_known(id: &str) -> Option<Vec<crate::mail::Folder>> {
    let g = MAIL_FOLDERS.lock().unwrap_or_else(|e| e.into_inner());
    let (at, list) = g.as_ref()?.get(id)?;
    (at.elapsed() < MAIL_FOLDERS_TTL).then(|| list.clone())
}

static MAIL_DRAFTS: Mutex<Vec<(String, String, String)>> = Mutex::new(Vec::new());

/// Открыт ли агенту ящик хоть в чём-то: «*», «ящик/*» или «ящик/папка».
fn mail_open_to(granted: &[String], id: &str) -> bool {
    let id = id.trim().to_lowercase();
    granted.iter().any(|x| {
        let x = x.trim().to_lowercase();
        x == "*" || x == id || x.starts_with(&format!("{id}/"))
    })
}

/// Ящики, открытые агенту, для его статуса: имя, адрес и — если список
/// папок уже знаем — роли с настоящими именами. В сеть не ходит.
fn mail_boxes_for(granted: &[String], accounts: &[crate::mail::Account],
                  known: impl Fn(&str) -> Option<Vec<crate::mail::Folder>>) -> Vec<Value> {
    accounts.iter()
        .filter(|a| mail_open_to(granted, &a.id))
        .map(|a| json!({"id": a.id, "email": a.email,
            // Роли переводим в имена папок только у ящика, открытого целиком.
            "whole": granted.iter().any(|x| { let x = x.trim(); x == "*" || x.eq_ignore_ascii_case(&format!("{}/*", a.id)) }),
            "roles": known(&a.id).map(|l| crate::mail::roles_words(&l)).unwrap_or_default()}))
        .collect()
}

/// Что почте нужно от службы: Vault, шлюз ИИ, журнал. Пароль ящика
/// достаёт `get` — тем же путём, что любую выдачу (критичная запись —
/// с PIN и касанием).
struct MailHost<'a> {
    d: &'a Daemon,
    client: String,
    /// Фоновый прогон правил уборки: никого нет у ключа, поэтому
    /// критичную запись не открываем (ни PIN, ни касания), а отвечаем
    /// «нужно касание» — окно покажет это у правила.
    background: bool,
}

impl MailHost<'_> {
    /// Уровень записи (или её доступа) — без выдачи значения.
    fn tier_of(&self, name: &str, access: Option<&str>) -> Option<String> {
        let st = self.d.state.lock().unwrap();
        let State::Unlocked { vault, .. } = &*st else { return None };
        let r = vault.records.iter().find(|r| r.name == name)?;
        let id = access.map(str::to_string).or_else(|| {
            (!r.creds.is_empty()).then(|| {
                if !r.primary.is_empty() && r.creds.iter().any(|a| a.id == r.primary) {
                    r.primary.clone()
                } else {
                    r.creds[0].id.clone()
                }
            })
        });
        match id {
            Some(id) => r.creds.iter().find(|a| a.id == id).map(|a| a.tier.clone()),
            None => Some(r.tier.clone()),
        }
    }
}

impl crate::mail::Host for MailHost<'_> {
    fn accounts(&self) -> Vec<crate::mail::Account> {
        crate::mail::load()
    }
    fn save_accounts(&self, list: &[crate::mail::Account]) -> Result<(), String> {
        crate::mail::save(list).map_err(|e| format!("{e:#}"))
    }
    fn record_ok(&self, name: &str, access: Option<&str>) -> Result<(), Value> {
        let st = self.d.state.lock().unwrap();
        let State::Unlocked { vault, .. } = &*st else { return Err(locked()) };
        let Some(r) = vault.records.iter().find(|r| r.name == name) else {
            return Err(json!({"ok": false, "error": "запись не найдена"}));
        };
        if let Some(id) = access {
            if !r.creds.iter().any(|a| a.id == id) {
                return Err(json!({"ok": false, "error": t2("доступ не найден", "the access was not found")}));
            }
        }
        Ok(())
    }
    fn creds(&self, a: &crate::mail::Account) -> Result<crate::mail::Creds, Value> {
        if self.background {
            if matches!(&*self.d.state.lock().unwrap(), State::Locked) {
                return Err(locked());
            }
            if self.tier_of(&a.secret_record, a.secret_access.as_deref()).as_deref() == Some("crit") {
                return Err(json!({"ok": false, "need": "touch", "error": t2(
                    "нужно касание: пароль ящика в критичной записи — фоном её не открываем",
                    "a touch is needed: the mailbox password is in a critical record, which is never opened in the background")}));
            }
        }
        let r = self.d.get(&a.secret_record, None, !self.background, a.secret_access.as_deref());
        if r.get("ok") != Some(&Value::Bool(true)) {
            return Err(r);
        }
        let password = Zeroizing::new(r["value"].as_str().unwrap_or("").to_string());
        if password.is_empty() {
            return Err(json!({"ok": false, "error": t2(
                "в записи ящика нет пароля", "the mailbox record has no password")}));
        }
        let login = crate::mail::login_for(a, r["username"].as_str().unwrap_or(""));
        Ok(crate::mail::Creds { login, password })
    }
    fn gate(&self, agent: &str, item: &str) -> Result<(), String> {
        ai_gate(agent, "mail", item)
    }
    fn confirm(&self, agent: &str, text: &str) -> bool {
        ai_confirm_service(agent, text)
    }
    fn audit(&self, ev: &str, target: &str, ok: bool, detail: &str) {
        crate::audit::log_detail(ev, target, &self.client, ok, detail);
    }
    fn folders_known(&self, id: &str) -> Option<Vec<crate::mail::Folder>> {
        mail_folders_known(id)
    }
    fn folders_remember(&self, id: &str, list: &[crate::mail::Folder]) {
        MAIL_FOLDERS.lock().unwrap_or_else(|e| e.into_inner())
            .get_or_insert_with(std::collections::HashMap::new)
            .insert(id.to_string(), (std::time::Instant::now(), list.to_vec()));
    }
    fn draft_remember(&self, account: &str, uid: &crate::mail::Uid, mark: &str) {
        let mut g = MAIL_DRAFTS.lock().unwrap_or_else(|e| e.into_inner());
        g.push((account.to_string(), crate::mail::uid_key(uid), mark.to_string()));
        let extra = g.len().saturating_sub(300);
        g.drain(..extra);
    }
    fn draft_forget(&self, account: &str, uid: &crate::mail::Uid) {
        let key = crate::mail::uid_key(uid);
        MAIL_DRAFTS.lock().unwrap_or_else(|e| e.into_inner()).retain(|(a, u, _)| !(a == account && u == &key));
    }
    fn draft_known(&self, account: &str, uid: &crate::mail::Uid) -> Option<String> {
        let key = crate::mail::uid_key(uid);
        MAIL_DRAFTS.lock().unwrap_or_else(|e| e.into_inner()).iter()
            .find(|(a, u, _)| a == account && u == &key).map(|(_, _, m)| m.clone())
    }
    fn whole_mailbox(&self, agent: &str, a: &crate::mail::Account) -> bool {
        // Без отметки «отказ»: это проба, а не решение.
        ai_gate_check(agent, "mail", &crate::mail::gate_item(a, crate::mail::GATE_ALL)).is_ok()
    }
}

/// Отпечаток метаданных Vault (без секретов) — для «изменилось ли».
fn vault_rev(v: &Vault) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for r in &v.records {
        (&r.name, &r.category, &r.tag, &r.tier, &r.auth, &r.username, &r.addr, &r.desc, &r.note, r.changed, &r.primary).hash(&mut h);
        r.totp.is_empty().hash(&mut h);
        r.passkey.is_empty().hash(&mut h);
        for a in &r.creds {
            (&a.id, &a.kind, &a.auth, &a.username, &a.addr, &a.tier, a.changed, a.passkey.is_empty(), a.totp.is_empty()).hash(&mut h);
        }
    }
    format!("{:x}", h.finish())
}

fn locked() -> Value {
    crate::audit::refuse_mark();
    json!({"ok": false, "state": "locked", "error": "заблокировано"})
}

fn serve(d: &Arc<Daemon>, stream: UnixStream) {
    let who = match peer::check(&stream) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("отказ: {e}");
            return;
        }
    };

    // Кем подписан тот, кто стучится. cdhash — хеш кода (есть и у ad-hoc
    // подписи, Apple Developer ID НЕ нужен). Виденных отмечаем всегда
    // (сырьё для «доверять виденным»). В режиме enforce чужой cdhash =
    // отказ на КАЖДОМ соединении, не на первом: иначе повторный коннект
    // того же pid прошёл бы мимо. Лог глушим по pid, проверку — нет.
    let (strict_in_file, allow) = trust_load();
    let enforce = !cfg!(target_os = "linux") && strict_in_file;
    let sig = codesign::of(&stream);
    let allowed = match &sig {
        Ok(s) => {
            if let Some(h) = &s.cdhash {
                note_seen(h, s.identifier.as_deref().unwrap_or("без идентификатора"));
            }
            // cdhash — точный отпечаток сборки; team:<ID> — стабильная
            // личность разработчика (Developer ID), переживает обновления.
            // team засчитывается только при ЦЕЛОЙ подписи: cdhash сам по
            // себе и есть код, а team без валидности — просто строка.
            let by_hash = s.cdhash.as_deref().map(|h| allow.contains_key(h)).unwrap_or(false);
            let by_team = s.valid
                && s.team.as_deref()
                    .map(|t| allow.contains_key(&format!("team:{t}")))
                    .unwrap_or(false);
            by_hash || by_team
        }
        Err(_) => false,
    };

    // Лог — один раз на pid (приложение/мосты опрашивают вечно).
    {
        use std::collections::HashSet;
        use std::sync::OnceLock;
        static SEEN: OnceLock<Mutex<HashSet<i32>>> = OnceLock::new();
        let first = SEEN
            .get_or_init(|| Mutex::new(HashSet::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(who.pid);
        if first {
            match &sig {
                // На Windows и Linux подпись не проверяется вовсе (сборки
                // без сертификата, codesign::of отдаёт valid: false), и
                // «НЕ ПОДТВЕРЖДЕНА» там пугала зря: это не тревога, а
                // отсутствие проверки. Там в строке путь и sha256 файла.
                Ok(s) => println!(
                    "клиент pid {} · {} · {}{}{}",
                    who.pid,
                    if cfg!(target_os = "macos") {
                        if s.valid { "подпись цела" } else { "подпись НЕ ПОДТВЕРЖДЕНА" }
                    } else {
                        "подпись не проверяется (сборка без сертификата)"
                    },
                    s.identifier.as_deref().unwrap_or("без идентификатора"),
                    s.team.clone().map(|t| format!(" · команда {t}")).unwrap_or_default(),
                    s.cdhash.as_deref().map(|h| format!(
                        " · {} {}…",
                        if cfg!(target_os = "macos") { "cdhash" } else { "sha256" },
                        &h[..h.len().min(12)]
                    )).unwrap_or_default(),
                ),
                Err(e) => println!("клиент pid {}: подпись не прочитана — {e}", who.pid),
            }
        }
    }

    if enforce && !allowed {
        // Чужой не обслужен — но отказ обязан ГОВОРИТЬ.
        //
        // Раньше здесь просто закрывали сокет. В нём оставался
        // непрочитанный запрос, и ядро отвечало клиенту СБРОСОМ, а не
        // концом потока: `call` получал ошибку чтения (ECONNRESET), а не
        // пустую строку, и заготовленное там объяснение про белый список
        // не срабатывало НИ РАЗУ. Человеку приезжало
        // «Connection reset by peer (os error 104)» — на чужом языке и
        // без единого слова о том, что делать.
        //
        // Отвечаем строкой отказа. Пару «было — стало» кладём в неё же:
        // именно она и нужна тому, кого только что заперло собственное
        // обновление, а узнать из неё нечего — сокет и так только для
        // своего пользователя, а хеш своего файла клиент сосчитает сам.
        // Само ОБНОВЛЕНИЕ отпечатка остаётся закрытым.
        deny(&stream, &allow, sig.as_ref().ok());
        return;
    }
    let kind = peer_kind(sig.as_ref().ok());
    let label = match &sig {
        Ok(s) => s.identifier.clone().unwrap_or_else(|| format!("pid {}", who.pid)),
        Err(_) => format!("pid {}", who.pid),
    };
    // Бинарь агента вне браузера — не «расширение»: журнал пишет его
    // отдельной меткой (audit_who → other), а запросы через шлюз ИИ —
    // под именем агента.
    let label = if kind == crate::gate::Peer::Agent { format!("{label} (cli)") } else { label };
    set_peer(kind);
    CONN_PID.with(|c| c.set(who.pid));
    set_client(label);
    set_client_sig(sig.ok());
    serve_lines(d, stream, &who);
}

fn serve_lines(d: &Arc<Daemon>, stream: UnixStream, who: &peer::Peer) {
    let mut w = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let reader = BufReader::new(stream);
    for line in reader.lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let mut resp = match serde_json::from_str::<Value>(&line) {
            Ok(req) => d.handle(&req),
            Err(_) => json!({"ok": false, "error": "не разобрать запрос"}),
        };
        // Код отказа — ОДНИМ местом, на выходе.
        //
        // Ошибки рождаются в сотне мест и половина приезжает сюда уже
        // строкой, через anyhow. Расставлять коды по всем этим местам
        // значило бы переписать обработку ошибок целиком; здесь же
        // достаточно одной точки, через которую проходит КАЖДЫЙ ответ.
        //
        // Окно после этого не сравнивает тексты вовсе: есть код — берёт
        // свою фразу, нет кода — показывает текст службы как есть.
        if resp.get("ok") == Some(&Value::Bool(false)) && resp.get("code").is_none() {
            if let Some(msg) = resp.get("error").and_then(Value::as_str) {
                if let Some(code) = crate::errcode::of(msg) {
                    resp["code"] = json!(code);
                }
            }
        }
        let _ = writeln!(w, "{resp}");
        let _ = w.flush();
        let _ = who; // пригодится для проверки подписи процесса
    }
}

pub fn run(allow_forwarded_sign: bool, extra_socket: Option<PathBuf>) -> Result<()> {
    // Память службы — не для чужих глаз. Именно здесь, а не в общей
    // закалке из main: флаг ставится ТОЛЬКО долгоживущей службе, в
    // которой лежит открытое Vault. CLI трогать нельзя — служба
    // читает /proc клиентов, чтобы записать в журнал, кто подключался.
    if crate::harden::hide_memory() {
        if cfg!(windows) {
            println!("память службы закрыта от других программ пользователя (список доступа процесса)");
        }
    } else if cfg!(target_os = "linux") {
        eprintln!(
            "предупреждение: не удалось закрыть память службы от чужих программ \
             (prctl PR_SET_DUMPABLE) — пока Vault открыт, его может прочитать \
             другая программа под тем же пользователем"
        );
    } else if cfg!(windows) {
        eprintln!(
            "предупреждение: не удалось закрыть память службы от чужих программ \
             (список доступа процесса) — пока Vault открыт, его может прочитать \
             другая программа под тем же пользователем"
        );
    }
    // Один контекст PC/SC на всю жизнь службы — см. token::readers.
    token::watch_readers();
    let dir = dir();
    std::fs::create_dir_all(&dir).context(t2("каталог агента", "the agent directory"))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;

    let path = socket_path();
    let _ = std::fs::remove_file(&path); // снять осиротевший сокет
    let listener = UnixListener::bind(&path).context(t2("занять сокет", "taking the socket"))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;

    let d = Arc::new(Daemon {
        state: Mutex::new(State::Locked),
        autolock: std::sync::atomic::AtomicBool::new(load_autolock()),
        lock_on_removal: std::sync::atomic::AtomicBool::new(load_lock_on_removal()),
        remind_ticks: std::sync::atomic::AtomicU64::new(0),
        has_recovery: std::sync::atomic::AtomicBool::new(false),
        sync_conflicts: Mutex::new(Default::default()),
        vault_dirty: std::sync::atomic::AtomicBool::new(false),
        sync_ok_at: std::sync::atomic::AtomicU64::new(0),
        syncing: std::sync::atomic::AtomicBool::new(false),
        sync_stamp: Mutex::new(std::time::Instant::now()),
        sync_error: Mutex::new(None),
        git_gate: Mutex::new(()),
        sync_fails: std::sync::atomic::AtomicU32::new(0),
        dirty_at: Mutex::new(std::time::Instant::now()),
    });
    // С этой секунды на вопрос «отвечает ли сокет» у нас есть ответ
    // получше, чем попытка подключиться к себе (см. readiness::SERVING).
    crate::readiness::SERVING.store(true, std::sync::atomic::Ordering::Relaxed);
    // После перезапуска доступов ИИ нет — флаг удержания SSH от прошлой
    // жизни службы снимаем, а оставшиеся соединения закрываем.
    ssh_hold(false);
    std::thread::spawn(crate::tg_user::autostart);
    // Времянки писем и файлов от прошлой жизни службы: аварийно
    // завершилась — сама за собой не стёрла.
    crate::google::TmpBody::sweep();
    crate::share_send::TmpFile::sweep(&dir);
    std::thread::spawn(|| {
        crate::mcp::close_masters(None);
        // Помощник обычного ssh агентов: ссылка на этот самый бинарь, чтобы
        // блок в ~/.ssh/config не зависел от того, где лежит приложение.
        #[cfg(unix)]
        crate::mcp::route_launcher();
    });
    println!("служба слушает {}", path.display());
    // Личность окна служба сверяет со СВОИМ сертификатом (gate.rs). Без
    // него (ad-hoc сборка) сверять не с чем — сказать об этом в лог.
    if cfg!(target_os = "macos") && !codesign::have_own_cert() {
        eprintln!("предупреждение: служба подписана без сертификата «xFloat Code Signing» — \
                   окно xFloat опознаётся только по идентификатору подписи (сборка разработчика)");
    }
    // Windows: отпечатки файлов установки читаются ОДИН раз — сейчас, до
    // первого клиента; их нет — окно узнаётся только по пути (сборка
    // разработчика), и это видно в журнале (winpeer.rs).
    #[cfg(windows)]
    if crate::winpeer::pins().is_none() {
        eprintln!("предупреждение: нет {} рядом со службой — окно xFloat опознаётся только по пути \
                   (сборка разработчика)", crate::winpeer::PINS_FILE);
    }

    // Чиним точки входа мостов браузеров, если их не стало (снесли
    // data-dir при переустановке, переехал бинарь): манифест в профиле
    // браузера уцелел и указывает на симлинк, а его нет — тогда расширение
    // не достучится и покажет «заблокировано». Только настроенные, молча.
    crate::browser::ensure_bridges();

    // Второй сокет — для песочницы Safari: appex видит только групповой
    // контейнер, наш каталог для него не существует. Тот же протокол,
    // те же проверки пира.
    if let Some(extra) = extra_socket {
        let _ = std::fs::remove_file(&extra);
        let l2 = UnixListener::bind(&extra)
            .with_context(|| format!("занять доп. сокет {}", extra.display()))?;
        std::fs::set_permissions(&extra, std::fs::Permissions::from_mode(0o600))?;
        println!("служба слушает {} (доп.)", extra.display());
        let d2 = Arc::clone(&d);
        std::thread::spawn(move || {
            for stream in l2.incoming().flatten() {
                let d = Arc::clone(&d2);
                std::thread::spawn(move || serve(&d, stream));
            }
        });
    }

    // Постоянный слушатель второго канала. Один на всю службу: Bot API
    // отдаёт обновления одному читателю, и второй `getUpdates` обрывал
    // бы первый. Пока Vault заперт, слушать нечем (токен бота лежит в
    // нём) — поток в это время спит и ждёт разблокировки.
    crate::telegram::listen();

    // Канал ssh-agent поднимаем рядом, своим сокетом: `ssh` умеет ходить
    // только штатным протоколом агента, JSON-сокет ему не объяснить.
    // Подпись опирается на PIN, введённый при разблокировке демона.
    std::thread::spawn(move || {
        if let Err(e) = ssh::serve(allow_forwarded_sign) {
            eprintln!("ssh-agent не поднялся: {e}");
        }
    });

    // Вынули ключ — замок защёлкивается сам. Тут же — автоблокировка
    // по простою: 10 минут без операций, и Vault закрывается.
    {
        let d = Arc::clone(&d);
        std::thread::spawn(move || {
            let watched = || match crate::device::preferred() {
                crate::device::Kind::Yubi => token::present(),
                crate::device::Kind::Rt => token::rt_present(),
            };
            let mut was = watched();
            loop {
                std::thread::sleep(POLL);
                let now = watched();
                if was && !now {
                    crate::device::forget();
                    Daemon::purge_issued();
                    crate::telegram::release();
                    let mut st = d.state.lock().unwrap();
                    if matches!(*st, State::Unlocked { .. }) {
                        ai_freeze(&st);
                        *st = State::Locked;
                        println!("ключ вынули — заблокировано");
                    }
                }
                // Ключ вставили — показываем окно. Именно затем его и
                // втыкают: чтобы что-то открыть. Только на переходе, а не
                // на каждом опросе, иначе окно лезло бы вперёд постоянно.
                if !was && now && open_on_insert() {
                    raise_app();
                }
                was = now;

                // Ключ потерял проверку PIN при открытом Vault — сказать раз.
                pin_watch(&d);

                // Срок доступов ИИ — раз в 30 секунд (20 тиков по 1,5 с).
                if d.remind_ticks.load(std::sync::atomic::Ordering::Relaxed) % 20 == 0 {
                    ai_expire_tick();
                }
                // Команды агентов по обычному ssh — в журнал, раз в 3 с.
                if d.remind_ticks.load(std::sync::atomic::Ordering::Relaxed) % 2 == 0 {
                    cmd_log_tick();
                }

                // Напоминания: раз в час заглядываем, не пора ли сказать
                // про непокрытый риск. Сам показ ограничен сутками и
                // одним сообщением — см. remind::notify_if_due. Считаем
                // редко: чаще незачем, а сканирование трогает карту.
                {
                    use std::sync::atomic::Ordering;
                    let ticks = d.remind_ticks.fetch_add(1, Ordering::Relaxed) + 1;
                    // POLL — полторы секунды; час это ~2400 тиков.
                    // Токены «жив ли» — раз в 10 минут (первый раз через
                    // минуту после старта) смотрим, у кого проверка
                    // старше суток (tokcheck::EVERY). Тики с перезапуском
                    // считаются заново, поэтому срок меряем по времени
                    // прошлой проверки, а не по тикам.
                    if ticks % 400 == 40
                        && matches!(&*d.state.lock().unwrap(), State::Unlocked { .. })
                    {
                        let d = Arc::clone(&d);
                        std::thread::spawn(move || {
                            static REPAIRED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
                            if !REPAIRED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                                d.repair_orphan_flats();
                            }
                            d.token_check_due();
                        });
                    }
                    if ticks % 2400 == 0 {
                        let (unrot, inc) = d.rotation_state();
                        crate::remind::notify_if_due(unrot, inc, &d.tokens_due());
                    }
                    if ticks % (2400 * 24) == 0
                        && matches!(&*d.state.lock().unwrap(), State::Unlocked { .. })
                    {
                        let d = Arc::clone(&d);
                        std::thread::spawn(move || d.playbooks_drift());
                    }
                    // Плейбуки «по расписанию сами» (п. 29) — раз в 10 минут
                    // смотрим, не подошёл ли срок; только на открытом Vault.
                    if ticks % 400 == 200
                        && matches!(&*d.state.lock().unwrap(), State::Unlocked { .. })
                    {
                        let d = Arc::clone(&d);
                        std::thread::spawn(move || d.playbooks_auto());
                    }
                }

                // Уборка почты: правила ящиков — раз в полчаса и сразу
                // после сохранения ящика или правила. Только на открытом
                // Vault: пароль ящика лежит в нём. Критичную запись фоном
                // не открываем — правило покажет «нужно касание».
                {
                    use std::sync::atomic::Ordering;
                    let ticks = d.remind_ticks.load(Ordering::Relaxed);
                    let every = crate::mail_org::RUN_EVERY_MIN * 40; // POLL — 1,5 с
                    let kicked = crate::mail_org::take_kicks();
                    let due = ticks % every == every / 2;
                    if (due || !kicked.is_empty())
                        && matches!(&*d.state.lock().unwrap(), State::Unlocked { .. })
                    {
                        let d = Arc::clone(&d);
                        std::thread::spawn(move || {
                            let host = MailHost { d: &d, client: "auto".into(), background: true };
                            if due {
                                crate::mail_org::background(&host, None);
                            } else {
                                for id in kicked {
                                    crate::mail_org::background(&host, Some(&id));
                                }
                            }
                        });
                    }
                }

                // Обновления: раз в шесть часов спрашиваем сервер, вышел
                // ли релиз. Токен лежит записью Vault, поэтому только на
                // разблокированной сессии; на замке молчим, а не врём,
                // что проверили. Ошибка сети цикл не роняет — просто
                // попробуем в следующий раз.
                {
                    use std::sync::atomic::Ordering;
                    let ticks = d.remind_ticks.load(Ordering::Relaxed);
                    // Общий токен из пакета читается и на замке — с ним
                    // проверяем и запертую машину: иначе люди, у которых
                    // она заперта почти всегда, про обновление не узнают.
                    // Открытым выпускам GitHub токен не нужен вовсе, и в
                    // сборках его нет. Тик 0 — это запуск службы: проверка сразу.
                    if ticks % 400 == 0
                        && (matches!(&*d.state.lock().unwrap(), State::Unlocked { .. })
                            || crate::update::has_packaged_token()
                            || crate::update::public_repo(&crate::update::load().repo))
                    {
                        let now_s = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|x| x.as_secs() as i64)
                            .unwrap_or(0);
                        if crate::update::due(&crate::update::load(), now_s) {
                            let _ = d.update_check();
                        }
                        #[cfg(windows)]
                        if crate::update::pending(&crate::update::load()).is_some() {
                            d.update_auto_install();
                        }
                    }
                }

                // Автосинк git: после правки Vault (не чаще раза в минуту)
                // и раз в полчаса — забрать чужие правки. Только на
                // разблокированной сессии; ошибки не роняют цикл.
                if let Some(cfg) = crate::gitsync::load() {
                    use std::sync::atomic::Ordering;
                    if matches!(&*d.state.lock().unwrap(), State::Locked) {
                        SYNC_WAS_OPEN.store(false, Ordering::Relaxed);
                    }
                    // Синк читает и пишет блоб на ключе — без проверенного PIN
                    // он не пройдёт. Пока PIN нет, не пытаемся вовсе: раньше
                    // попытка шла каждые пять минут и каждая ложилась в
                    // журнал неудачей. Одна строка с причиной — и ждём PIN.
                    let open = matches!(&*d.state.lock().unwrap(), State::Unlocked { .. });
                    // Ключ занят операцией — не ждём его и не судим.
                    let has_pin = !open || crate::device::verified_now().unwrap_or(true);
                    if cfg.auto && open && !has_pin
                        && !SYNC_WAITS_PIN.swap(true, Ordering::Relaxed)
                    {
                        {
                            let why = t2(
                                "Ждёт PIN: проверка PIN на ключе сбросилась. Введите PIN — синхронизация продолжится сама.",
                                "Waiting for the PIN: the PIN check on the key was reset. Enter the PIN — sync will resume by itself.");
                            eprintln!("автосинк git: {why}");
                            *d.sync_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(why.to_string());
                            crate::audit::log_detail("git_sync", "", "auto", false, why);
                        }
                    }
                    if cfg.auto
                        && open
                        && has_pin
                        && !d.syncing.swap(true, Ordering::SeqCst)
                    {
                        let dirty = d.vault_dirty.load(Ordering::Relaxed);
                        let since = d.sync_stamp.lock().unwrap_or_else(|e| e.into_inner()).elapsed();
                        // После отказа быстрый путь отступает (sync_backoff):
                        // без этого пропавшая токен-запись гнала бы попытку
                        // каждую минуту вечно — снаружи это «вечная загрузка».
                        let fails = d.sync_fails.load(Ordering::Relaxed);
                        let fresh_open = !SYNC_WAS_OPEN.swap(true, Ordering::Relaxed);
                        let woke = {
                            let mut last = SYNC_TICK.lock().unwrap_or_else(|e| e.into_inner());
                            let gap = last.map(|t| t.elapsed()).unwrap_or_default();
                            *last = Some(std::time::Instant::now());
                            gap > Duration::from_secs(60)
                        };
                        let retry = if fails > 0 { sync_backoff(fails - 1) } else { Duration::from_secs(2) };
                        // PIN вернули — сводим сразу, не дожидаясь пяти минут:
                        // человек только что ввёл PIN и ждёт, что «ждёт PIN»
                        // в окне погаснет.
                        let pin_back = SYNC_WAITS_PIN.swap(false, Ordering::Relaxed);
                        let go = (dirty && since > retry)
                            || since > Duration::from_secs(300)
                            || pin_back
                            || ((fresh_open || woke) && since > Duration::from_secs(2));
                        if go {
                            let d2 = Arc::clone(&d);
                            std::thread::spawn(move || {
                                let r = d2.git_sync(false, false); // автосинк чужое не перезаписывает никогда
                                let ok = r.get("ok") == Some(&Value::Bool(true));
                                if ok {
                                    d2.vault_dirty.store(false, Ordering::Relaxed);
                                    d2.sync_ok_at.store(Daemon::now_secs(), Ordering::Relaxed);
                                    println!("автосинк git: сведено, {}",
                                        if r["pushed"] == true { "отправлено" } else { "репозиторий свежий" });
                                } else {
                                    let e = r["error"].as_str().unwrap_or("не получилось").to_string();
                                    eprintln!("автосинк git: {e}");
                                    d2.sync_fails.fetch_add(1, Ordering::Relaxed);
                                    *d2.sync_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(e);
                                }
                                // Неудача — с причиной: строка «не удалось» без
                                // неё в журнале ничего не объясняла.
                                let why: String = if ok { String::new() } else {
                                    r["error"].as_str().unwrap_or("").lines().next().unwrap_or("").chars().take(200).collect()
                                };
                                crate::audit::log_detail("git_sync", "", "auto", ok, &why);
                                *d2.sync_stamp.lock().unwrap_or_else(|e| e.into_inner()) =
                                    std::time::Instant::now();
                                d2.syncing.store(false, Ordering::SeqCst);
                            });
                        } else {
                            d.syncing.store(false, Ordering::SeqCst);
                        }
                    }
                }

                if d.autolock.load(std::sync::atomic::Ordering::Relaxed) {
                    let idle = idle_for();
                    if idle >= idle_limit() {
                        d.flush_unsent();
                        let mut st = d.state.lock().unwrap();
                        if matches!(*st, State::Unlocked { .. }) {
                            ai_freeze(&st);
                            *st = State::Locked;
                            crate::device::forget();
                            crate::telegram::release();
                            Daemon::purge_issued();
                            println!("простой {} с — заблокировано", idle.as_secs());
                        }
                    }
                }

                // Ключ вынут — гасим сессию (если включено): расширение
                // следом делает autologout, веб-сессии закрываются. Внешние
                // ssh/rdp-терминалы — чужие процессы ОС, их не рвём.
                // Касание не трогаем: пока ждём палец, к карте не лезем.
                if d.lock_on_removal.load(std::sync::atomic::Ordering::Relaxed)
                    && !touching_now()
                {
                    let dev = match &*d.state.lock().unwrap() {
                        State::Unlocked { device, .. } => Some(*device),
                        State::Locked => None,
                    };
                    if let Some(dev) = dev {
                        let present = match dev {
                            crate::device::Kind::Yubi => token::present(),
                            crate::device::Kind::Rt => token::rt_present(),
                        };
                        if !present {
                            // Ключ вынули, а правки не ушли — дослать уже нечем
                            // (хранилище на ключе). Одно уведомление (п. 25).
                            if d.vault_dirty.load(std::sync::atomic::Ordering::Relaxed)
                                && crate::gitsync::load().is_some()
                            {
                                unsent_notice();
                            }
                            let mut st = d.state.lock().unwrap();
                            if matches!(*st, State::Unlocked { .. }) {
                                ai_freeze(&st);
                                *st = State::Locked;
                                crate::device::forget();
                                crate::telegram::release();
                                Daemon::purge_issued();
                                println!("ключ вынут — заблокировано");
                            }
                        }
                    }
                }
            }
        });
    }

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let d = Arc::clone(&d);
                std::thread::spawn(move || serve(&d, s));
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

/// Клиент для проверок: одна строка запроса — одна строка ответа.
pub fn call(req: Value) -> Result<Value> {
    let mut s = UnixStream::connect(socket_path()).context(t2("служба не запущена", "the service is not running"))?;
    writeln!(s, "{req}")?;
    s.flush()?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line)?;
    // Пустой ответ при живом сокете — это отказ белого списка: демон
    // молча закрывает соединение чужому. Молчание клиента здесь было
    // худшим местом самоблокировки: пересобрал бинарь — и «демон не
    // запущен», хотя он работает и ждёт. Называем вещи именами.
    if line.trim().is_empty() {
        anyhow::bail!(
            "{}",
            crate::f2!(
                "служба отклонила соединение: этот клиент не в белом списке.\n             \
                 Выключить строгий режим нечем — удалите {}",
                "the service refused the connection: this client is not on the allow-list.\n             \
                 There is nothing to turn strict mode off with — delete {}",
                trust_path().display()
            )
        );
    }
    let v: Value = serde_json::from_str(&line)?;
    // Отказ белого списка приходит строкой, а не обрывом связи, — и здесь
    // мы разворачиваем его в то, что человеку делать. Пара «было — стало»
    // отвечает на главный вопрос запертого: это не чужой стучится, это
    // ВАША программа обновилась и сменила отпечаток.
    if v["code"] == "e_trust_denied" {
        let mut msg = format!(
            "служба отклонила соединение: этот клиент не в белом списке.\n             \
             Выключить строгий режим нечем — удалите {}",
            v["file"].as_str().unwrap_or_default()
        );
        for r in v["renewed"].as_array().into_iter().flatten() {
            let short = |k: &str| {
                r[k].as_str().unwrap_or_default().chars().take(12).collect::<String>()
            };
            msg.push_str(&format!(
                "\n             тот же путь, новый отпечаток: {} · {}… → {}…",
                r["label"].as_str().unwrap_or_default(),
                short("old"),
                short("new"),
            ));
        }
        anyhow::bail!("{msg}");
    }
    Ok(v)
}

/// Прежний вид пасскея: отдельная запись «rpid · пасскей · user»,
/// SoftKey лежит в секрете, способ входа — passkey_soft.
fn legacy_passkey(r: &crate::vault::Record) -> bool {
    r.auth.iter().any(|a| a == "passkey_soft")
}

fn addr_host(addr: &str) -> &str {
    let a = addr
        .strip_prefix("https://")
        .or_else(|| addr.strip_prefix("http://"))
        .unwrap_or(addr);
    let a = a.split('/').next().unwrap_or(a); // отрезать путь
    a.split(':').next().unwrap_or(a) // отрезать порт
}

/// К какой карточке прикрепить пасскей сайта `rpid` для логина `user`.
///
/// Правила простые и предсказуемые, двусмысленность НЕ угадываем:
/// 1) точное совпадение адреса и логина;
/// 2) иначе — единственная карточка с этим адресом, и только когда
///    логины не спорят (у карточки он пуст или у пасскея не задан);
/// 3) всё остальное — None: пусть рождается новая карточка, чем пасскей
///    ляжет в чужую учётку.
fn passkey_home<'a>(
    records: &'a [crate::vault::Record],
    rpid: &str,
    user: &str,
) -> Option<&'a crate::vault::Record> {
    if rpid.is_empty() {
        return None;
    }
    let fits: Vec<&crate::vault::Record> = records
        .iter()
        .filter(|r| addr_host(&r.addr) == rpid && !legacy_passkey(r))
        .collect();
    if !user.is_empty() {
        if let Some(hit) = fits.iter().find(|r| r.username == user) {
            return Some(hit);
        }
    }
    match fits.as_slice() {
        [only] if only.username.is_empty() || user.is_empty() => Some(only),
        _ => None,
    }
}

/// Пары «имя → имя»: (кто переезжает → куда) или (кто пропущен → почему).
type NamePairs = Vec<(String, String)>;

/// План переезда прежних пасскей-записей: `moves` (в существующую карточку),
/// `converts` (сирота → СВОЯ карточка сайта) и `skipped` (нельзя, с
/// причиной). Молча не пропускаем никого.
fn passkey_migration_plan(
    records: &[crate::vault::Record],
) -> (NamePairs, Vec<String>, NamePairs) {
    let mut moves: Vec<(String, String)> = Vec::new();
    let mut converts: Vec<String> = Vec::new();
    let mut skipped: Vec<(String, String)> = Vec::new();
    let mut taken: std::collections::HashSet<String> = std::collections::HashSet::new();
    for l in records.iter().filter(|r| legacy_passkey(r)) {
        if l.addr.is_empty() {
            skipped.push((l.name.clone(), "у записи нет адреса сайта".into()));
            continue;
        }
        let Some(h) = passkey_home(records, &l.addr, &l.username) else {
            if l.tier == "crit" {
                skipped.push((l.name.clone(),
                    "критичный пасскей без карточки — своя карточка снизила бы защиту".into()));
            } else {
                converts.push(l.name.clone());
            }
            continue;
        };
        if !h.passkey.is_empty() {
            skipped.push((l.name.clone(),
                format!("у карточки «{}» уже есть пасскей", h.name)));
            continue;
        }
        if taken.contains(&h.name) {
            skipped.push((l.name.clone(),
                format!("карточка «{}» уже получает пасскей от другой записи", h.name)));
            continue;
        }
        // Критичный пасскей в обычную карточку — понижение защиты:
        // был PIN+касание, стала бы сессия. Не решаем за человека.
        if l.tier == "crit" && h.tier != "crit" {
            skipped.push((l.name.clone(),
                format!("критичный пасскей, а карточка «{}» обычная — защита понизилась бы", h.name)));
            continue;
        }
        taken.insert(h.name.clone());
        moves.push((l.name.clone(), h.name.clone()));
    }
    (moves, converts, skipped)
}

pub(crate) fn change_text(field: &str, old: &str, new: &str) -> String {
    const SHORT: usize = 80;
    const CTX: usize = 20;
    if old.chars().count() <= SHORT && new.chars().count() <= SHORT {
        return format!("{field} «{old}» → «{new}»");
    }
    let a: Vec<char> = old.chars().collect();
    let b: Vec<char> = new.chars().collect();
    let pre = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let max_suf = a.len().min(b.len()) - pre;
    let suf = a.iter().rev().zip(b.iter().rev()).take(max_suf).take_while(|(x, y)| x == y).count();
    let s = |v: &[char]| v.iter().collect::<String>();
    let from = pre.saturating_sub(CTX);
    let head = if from > 0 { "…" } else { "" };
    let tail = if suf > CTX { "…" } else { "" };
    let left = s(&a[from..pre]);
    let right = s(&a[a.len() - suf..a.len() - suf + suf.min(CTX)]);
    let gone = s(&a[pre..a.len() - suf]);
    let came = s(&b[pre..b.len() - suf]);
    let mid = match (gone.is_empty(), came.is_empty()) {
        (true, _) => format!("[+{came}]"),
        (_, true) => format!("[−{gone}]"),
        _ => format!("[−{gone}][+{came}]"),
    };
    format!("{field}: {head}{left}{mid}{right}{tail}")
}

#[cfg(test)]
mod tests {
    /// Сверка без ключа: чужого нового нет — ключ не трогаем, даже если
    /// своя правка ждёт отправки; приехало новое — только через ключ.
    #[test]
    fn sverka_bez_klyucha_poka_menyat_nechego() {
        use crate::vault::{Record, Vault};
        let dek = [7u8; 32];
        let rec = |name: &str, changed: u64| {
            let mut r = Record::default();
            (r.name, r.secret, r.changed) = (name.into(), format!("s-{name}-{changed}"), changed);
            r
        };
        let vault = |records: Vec<Record>| Vault { schema: 3, records, graves: vec![], presence_totp: None };
        let remote = |v: Vault| crate::bundle::encode(
            &crate::bundle::Bundle { vault: v, ..serde_json::from_value(serde_json::json!({
                "created": 1, "host": "other", "vault": {"records": []},
                "playbooks": [], "runs": [], "settings": null})).unwrap() }, &dek).unwrap();
        let both = || vault(vec![rec("a", 10), rec("b", 20)]);
        // Одно и то же — без ключа.
        let r = remote(both());
        let (b, m, c) = super::sync_quiet(both(), Some(&r), &dek).expect("без ключа");
        assert!(b.is_some() && m.same(&both()) && c.is_empty());
        // Наша правка новее и ещё не отправлена — тоже без ключа.
        let ours = || vault(vec![rec("a", 30), rec("b", 20), rec("c", 5)]);
        let (_, m, _) = super::sync_quiet(ours(), Some(&r), &dek).expect("без ключа");
        assert!(m.same(&ours()));
        // Приехала новая запись или свежая правка — нужна запись на ключ.
        assert!(super::sync_quiet(vault(vec![rec("a", 10)]), Some(&r), &dek).is_none());
        assert!(super::sync_quiet(vault(vec![rec("a", 10), rec("b", 19)]), Some(&r), &dek).is_none());
        // Чужое удаление — тоже изменение.
        let mut gone = both();
        assert!(gone.bury("b", now()));
        assert!(super::sync_quiet(both(), Some(&remote(gone)), &dek).is_none());
        // Равная ревизия, разное содержимое — вопрос человеку, ключ ни при чём.
        let mut other = both();
        other.records[0].secret = "иначе".into();
        let (_, m, c) = super::sync_quiet(both(), Some(&remote(other)), &dek).expect("без ключа");
        assert!(m.same(&both()) && c.len() == 1);
        // Пустой репозиторий — есть что отправить; чужой ключ — на полный путь.
        assert!(super::sync_quiet(both(), None, &dek).is_some());
        assert!(super::sync_quiet(both(), Some(&r), &[8u8; 32]).is_none());
    }

    fn now() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
    }

    /// `status` спрашивают раз в секунду — заголовок с ключа читаем раз в
    /// минуту, а после записи заголовка или смены набора ключей сразу.
    #[test]
    fn zagolovok_ne_chitaem_na_kazhdyy_status() {
        use crate::wrap::Curve;
        use std::cell::Cell;
        let n = Cell::new(0);
        let ask = |readers| super::wrap_seen(readers, || { n.set(n.get() + 1); Some(Curve::P384) });
        for _ in 0..50 {
            assert!(ask(9001) == Some(Curve::P384));
        }
        // Не «ровно раз»: соседний тест мог сбросить память о заголовке.
        let first = n.get();
        assert!((1..10).contains(&first), "{first}");
        ask(9002);
        assert_eq!(n.get(), first + 1);
        crate::vault::header_changed();
        ask(9002);
        assert_eq!(n.get(), first + 2);
    }

    /// Доступ после перезапуска клиента (aibind.rs) — на настоящем списке
    /// доступов службы: кто получает молча, кому вопрос, кому ничего.
    #[test]
    fn dostup_perezhivaet_perezapusk_klienta() {
        use super::{proc_alive, proc_start, AiGrant, AiScope, Daemon, Found, AI_GRANT};
        use crate::aibind::{McpPeer, ProcId};
        let app = |pid: i32, root: i32, signer: &str| McpPeer {
            proc: ProcId { pid, start: 1 },
            parent: Some(ProcId { pid: pid + 1_000, start: 1 }),
            parent_name: "disclaimer".into(),
            cwd: "/test-rebind".into(),
            client: "Проба".into(),
            session: String::new(),
            root: Some(ProcId { pid: root, start: 1 }),
            signer: signer.into(),
        };
        // Номеров больше предела системы не бывает: «прежний процесс умер».
        let old = app(90_000_001, 91_000_001, "T/app");
        let who = old.who();
        AI_GRANT.lock().unwrap().push(AiGrant {
            until: u64::MAX, scope: AiScope::Names(vec![]), reveal: false, edit: false, crit: None, pin: None,
            snap: None, who: who.clone(), bound: Some(old), also: vec![ProcId { pid: 90_000_009, start: 1 }],
            tg: vec![], mail: vec![], google: vec![], auto: false, cm: "test00".into(), pass: None,
        });
        let state = || {
            let g = AI_GRANT.lock().unwrap();
            let g = g.iter().find(|g| g.who == who).unwrap();
            (g.bound.as_ref().unwrap().proc.pid, g.also.iter().map(|p| p.pid).collect::<Vec<_>>())
        };
        // Без подписи — только вопрос, доступ на месте.
        assert!(matches!(Daemon::mcp_find(&app(90_000_002, 92_000_001, "")), Found::Ask(g, Some(_)) if g == who));
        assert_eq!(state(), (90_000_001, vec![90_000_009]));
        // Та же подпись — молча, а прежние соседи забыты.
        assert!(matches!(Daemon::mcp_find(&app(90_000_003, 92_000_001, "T/app")), Found::Mine(g) if g == who));
        assert_eq!(state(), (90_000_003, vec![]));
        // Держатель узнаётся и дальше; чужому имени — ничего.
        assert!(matches!(Daemon::mcp_find(&app(90_000_003, 92_000_001, "T/app")), Found::Mine(_)));
        let mut foreign = app(90_000_004, 92_000_001, "T/app");
        foreign.client = "Другой".into();
        assert!(matches!(Daemon::mcp_find(&foreign), Found::None));
        // Держатель жив (это мы сами) — второй процесс того же приложения
        // работает рядом, привязка не переезжает.
        let me = std::process::id() as i32;
        if let Some(start) = proc_start(me) {
            let mut live = app(me, 92_000_001, "T/app");
            live.proc.start = start;
            assert!(proc_alive(live.proc));
            AI_GRANT.lock().unwrap().iter_mut().find(|g| g.who == who).unwrap().bound = Some(live);
            assert!(matches!(Daemon::mcp_find(&app(90_000_005, 92_000_001, "T/app")), Found::Mine(_)));
            assert_eq!(state(), (me, vec![90_000_005]));
            // Другой экземпляр приложения при живом держателе — чужой.
            assert!(matches!(Daemon::mcp_find(&app(90_000_006, 93_000_001, "T/app")), Found::None));
        }
        AI_GRANT.lock().unwrap().retain(|g| g.who != who);
    }

    /// «Без вопроса» действует только у доступа с галочкой и только у его
    /// держателя. Ветку с вопросом не трогаем: она ждёт окна.
    #[test]
    fn bez_voprosa_tolko_s_galochkoy() {
        use super::{ai_confirm_service, AiGrant, AiScope, AI_GRANT, CUR_PROC};
        use crate::aibind::{McpPeer, ProcId};
        let me = ProcId { pid: 90_002_001, start: 1 };
        let peer = McpPeer { proc: me, parent: None, parent_name: String::new(), cwd: "/t".into(),
            client: "Авто".into(), session: String::new(), root: None, signer: String::new() };
        AI_GRANT.lock().unwrap().push(AiGrant {
            until: u64::MAX, scope: AiScope::Names(vec![]), reveal: false, edit: false, crit: None, pin: None,
            snap: None, who: "Авто · t".into(), bound: Some(peer), also: vec![],
            tg: vec!["*".into()], mail: vec![], google: vec![], auto: true, cm: "test02".into(), pass: None,
        });
        CUR_PROC.with(|c| c.set(Some(me)));
        let t = std::time::Instant::now();
        assert!(ai_confirm_service("Авто · t", "отправить"));
        assert!(t.elapsed().as_secs() < 2, "окна не ждём");
        CUR_PROC.with(|c| c.set(None));
        AI_GRANT.lock().unwrap().retain(|g| g.cm != "test02");
    }

    /// Приложение Claude — один доступ на все чаты: просьба пришла через
    /// обычный ssh, потом приходят чаты под разными именами.
    #[test]
    fn prilozhenie_claude_odin_dostup() {
        use super::{app_grant_name, grant_roots, proc_start, AiGrant, AiScope, Daemon, Found, AI_GRANT};
        use crate::aibind::{McpPeer, ProcId, NO_PROC};
        let me = std::process::id() as i32;
        let Some(start) = proc_start(me) else { return };
        // «Приложение» — живой процесс теста; подпись своя, чтобы не
        // пересечься с другими тестами в общем списке доступов.
        let app = ProcId { pid: me, start };
        let signer = "TEST-ODIN/com.anthropic.claudefordesktop";
        let chat = |pid: i32, dir: &str, root: ProcId| McpPeer {
            proc: ProcId { pid, start: 1 },
            parent: Some(ProcId { pid: pid + 1_000, start: 1 }),
            parent_name: "claude".into(),
            cwd: dir.into(),
            client: "Claude Code".into(),
            session: String::new(),
            root: Some(root),
            signer: signer.into(),
        };
        let asked = McpPeer { proc: NO_PROC, parent: None, ..chat(0, "/", app) };
        assert_eq!(grant_roots(&asked), vec![app], "терминалы всех чатов — под приложением");
        AI_GRANT.lock().unwrap().push(AiGrant {
            until: u64::MAX, scope: AiScope::Names(vec![]), reveal: false, edit: false, crit: None, pin: None,
            snap: None, who: "Claude Code · Первый".into(), bound: Some(asked), also: vec![],
            tg: vec![], mail: vec![], google: vec![], auto: false, cm: "test01".into(), pass: None,
        });
        let name = app_grant_name();
        for (pid, dir) in [(90_001_001, "/t/Первый"), (90_001_002, "/t/Второй"), (90_001_003, "/")] {
            assert!(matches!(Daemon::mcp_find(&chat(pid, dir, app)), Found::Mine(g) if g == name), "{dir}");
        }
        // Другой экземпляр при живом первом — чужой.
        let second = ProcId { pid: 91_001_000, start: 1 };
        assert!(matches!(Daemon::mcp_find(&chat(90_001_004, "/t/Первый", second)), Found::None));
        // Приложение умерло — новое той же подписи получает доступ молча.
        AI_GRANT.lock().unwrap().iter_mut().find(|g| g.cm == "test01").unwrap()
            .bound.as_mut().unwrap().root = Some(ProcId { pid: 91_001_001, start: 1 });
        assert!(matches!(Daemon::mcp_find(&chat(90_001_005, "/t/Третий", second)), Found::Mine(g) if g == name));
        AI_GRANT.lock().unwrap().retain(|g| g.cm != "test01");
    }

    #[test]
    fn vopros_pro_perepodklyuchenie_kogda() {
        use super::RebindAsk;
        let of = |a: &str, ask: bool| RebindAsk::of(a, &serde_json::json!({"ask": ask}));
        assert_eq!(of("mcp_route", false), RebindAsk::No);
        assert_eq!(of("mcp_route", true), RebindAsk::Ssh);
        assert_eq!(of("mcp_log", true), RebindAsk::No, "журнал не спрашивает никогда");
        assert_eq!(of("mcp_status", false), RebindAsk::Tool);
        assert!(RebindAsk::Ssh.secs() < 100, "помощник ssh ждёт 100 секунд (mcp_route HELPER_WAIT)");
    }

    #[test]
    fn komanda_iz_loga_mastera() {
        let l = "debug2: mux_master_process_new_session: channel 1: request tty 0, X 0, agent 0, subsys 0, term \"\", cmd \"echo hi; uname\", env 0";
        assert_eq!(super::mux_cmd(l).as_deref(), Some("echo hi; uname"));
        let l = "debug2: mux_master_process_new_session: channel 2: request tty 1, X 0, agent 0, subsys 0, term \"xterm\", cmd \"\", env 1";
        assert_eq!(super::mux_cmd(l).as_deref(), Some(""));
        assert!(super::mux_cmd("debug2: channel 1: rcvd eof").is_none());
    }

    #[test]
    fn raznica_v_dlinnom_opisanii() {
        assert_eq!(super::change_text("addr", "a", "b"), "addr «a» → «b»");
        let old = "Демо-сервер: приложение версии 15, проверка раз в сутки по расписанию, отчёт на почту.";
        let new = "Демо-сервер: приложение версии 16, проверка раз в сутки по расписанию, отчёт на почту.";
        assert_eq!(super::change_text("desc", old, new), "desc: … приложение версии 1[−5][+6], проверка раз в сут…");
        let add = format!("{old} Отвечает Пётр.");
        assert_eq!(super::change_text("desc", old, &add), "desc: …нию, отчёт на почту.[+ Отвечает Пётр.]");
    }


    /// PIN «одного касания» — только потомкам процесса MCP с доступом.
    #[test]
    fn pin_tolko_potomkam_agenta() {
        use crate::aibind::ProcId;
        // 900 (MCP, запущен в 50) → 901 (sh) → 902 (ssh); 700 — терминал.
        let tree = |p: i32| match p {
            902 => Some((901, 70)),
            901 => Some((900, 60)),
            900 => Some((1, 50)),
            700 => Some((1, 10)),
            _ => None,
        };
        let h = [ProcId { pid: 900, start: 50 }];
        assert_eq!(super::holder_in_chain(&h, 902, tree), Some(0));
        assert_eq!(super::holder_in_chain(&h, 700, tree), None, "терминал владельца — без PIN агента");
        // Тот же номер, другое время запуска — уже другой процесс.
        let old = [ProcId { pid: 900, start: 49 }];
        assert_eq!(super::holder_in_chain(&old, 902, tree), None);
    }

    /// Куда пускает пропуск: входы по SSH из записей доступа — и только они.
    /// Служебная команда в журнал не идёт, а похожая команда агента — идёт.
    #[test]
    fn sluzhebnaya_komanda_uznayotsya_tselikom() {
        use super::{mux_cmd, pass_script_seen, PASS_SCRIPTS};
        let line = format!("ssh-rsa {} secrets-yubikey 12345678 slot 9A", "A".repeat(372));
        let script = crate::pass::auto_script(&crate::pass::ca_line(&line, "xf-0123456789abcdef01234567"));
        let log = |cmd: &str| format!("debug2: mux_master_process_new_session: channel 12: request tty 0, X 0, agent 0, subsys 0, term \"xterm-256color\", cmd \"{cmd}\", env 12");
        assert!(log(&script).len() < 1000, "в журнал ssh не влезет: {}", log(&script).len());
        PASS_SCRIPTS.lock().unwrap().push(script.clone());
        assert!(pass_script_seen(&mux_cmd(&log(&script)).unwrap()));
        assert!(!pass_script_seen(&mux_cmd(&log(&format!("{script}; id"))).unwrap()));
    }

    #[test]
    fn propusk_tolko_na_vhody_iz_dostupa() {
        use crate::pass::Target;
        use crate::vault::{Access, Record};
        let acc = |kind: &str, user: &str, addr: &str| {
            let mut a = Access::default();
            a.kind = kind.into();
            a.username = user.into();
            a.addr = addr.into();
            a
        };
        let rec = |name: &str, cat: &str, addr: &str, user: &str, auth: &[&str], creds: Vec<Access>| {
            let mut r = Record::default();
            r.name = name.into();
            r.category = cat.into();
            r.addr = addr.into();
            r.username = user.into();
            r.auth = auth.iter().map(|x| x.to_string()).collect();
            r.creds = creds;
            r
        };
        let recs = vec![
            rec("Портал", "srv", "192.0.2.75", "", &[], vec![
                acc("web", "admin", "https://192.0.2.75"),
                acc("ssh", "ops", ""),
                acc("ssh", "root", "192.0.2.75:2222"),
            ]),
            rec("Старый сервер", "srv", "old.example.org:2200", "ops", &["pass"], vec![]),
            rec("Сайт", "web", "https://site.example.org", "me", &["pass"], vec![]),
            rec("Служебная", "srv", "192.0.2.9", "bot", &["ssh"], vec![]),
            rec("Чужой раздел", "other", "192.0.2.50", "", &[], vec![acc("ssh", "dev", "")]),
            // Тот же вход второй раз — один раз в списке.
            rec("Портал (дубль)", "srv", "192.0.2.75", "", &[], vec![acc("ssh", "ops", "")]),
        ];
        let service: std::collections::HashSet<String> = ["Служебная".to_string()].into();
        let t = |u: &str, h: &str, p: u16| Target { host: h.into(), port: p, user: u.into() };
        assert_eq!(super::pass_targets(&recs, &super::AiScope::All, &service), [
            t("ops", "192.0.2.75", 22), t("root", "192.0.2.75", 2222), t("ops", "old.example.org", 2200),
            t("dev", "192.0.2.50", 22),
        ]);
        // Доступ по категории: чужой раздел в пропуск не попадает.
        assert_eq!(super::pass_targets(&recs, &super::AiScope::Cats(vec!["srv".into()]), &service), [
            t("ops", "192.0.2.75", 22), t("root", "192.0.2.75", 2222), t("ops", "old.example.org", 2200),
        ]);
        assert!(super::pass_targets(&recs, &super::AiScope::Names(vec!["Сайт".into()]), &service).is_empty());
    }

    #[test]
    fn sessiya_agenta_nad_obyortkoy() {
        use crate::aibind::ProcId;
        // Claude(3782, запущен в 10) → disclaimer(3850) → MCP;
        // Claude(3782) → disclaimer(4016) → claude(4017) → zsh(9000) → ssh(9001).
        let look = |p: i32| match p {
            3850 => Some((3782, 10, "disclaimer".to_string())),
            4017 => Some((4016, 40, "claude".to_string())),
            _ => None,
        };
        let wrapped = super::session_roots_by(ProcId { pid: 3850, start: 20 }, look);
        assert_eq!(wrapped, [ProcId { pid: 3850, start: 20 }, ProcId { pid: 3782, start: 10 }]);
        // Claude Code в терминале: клиент — он сам, шире не берём.
        let plain = super::session_roots_by(ProcId { pid: 4017, start: 40 }, look);
        assert_eq!(plain, [ProcId { pid: 4017, start: 40 }]);
        // Процесса уже нет — остаётся, что знали.
        assert_eq!(super::session_roots_by(ProcId { pid: 5, start: 1 }, look).len(), 1);

        let tree = |p: i32| match p {
            9001 => Some((9000, 90)),
            9000 => Some((4017, 80)),
            4017 => Some((4016, 40)),
            4016 => Some((3782, 30)),
            3782 => Some((1, 10)),
            700 => Some((1, 5)),
            _ => None,
        };
        assert!(super::holder_in_chain(&wrapped, 9001, tree).is_some(), "ssh из чата приложения — свой");
        assert_eq!(super::holder_in_chain(&wrapped, 700, tree), None, "терминал владельца — чужой");
        assert_eq!(super::holder_in_chain(&[ProcId { pid: 3850, start: 20 }], 9001, tree), None,
            "по одной обёртке ssh из чата не находился");
    }
    use super::{creds_touch_current, passkey_home, passkey_migration_plan,
        sync_backoff, CritSlot, Daemon, Op, Vault,
        confirm_wait, ai_confirm_answer, ai_confirm_pending, crit_dek_fits, gate_allows, AiNewAccess, AiNewRecord, AiScope};
    use std::time::Duration;
    use zeroize::Zeroizing;
    use serde_json::json;

    /// Запись для проб пасскей-расселения: parse_record заполняет
    /// умолчания, слот докладываем руками.
    fn prec(name: &str, addr: &str, user: &str, auth: &[&str], tier: &str,
            slot: &str) -> crate::vault::Record {
        let mut r = Daemon::parse_record(&json!({
            "name": name, "category": "web", "tier": tier,
            "auth": auth, "username": user, "addr": addr,
        })).unwrap();
        r.passkey = slot.to_string();
        r
    }

    #[test]
    fn passkey_home_pravila() {
        let rs = vec![
            prec("Google", "google.com", "ya@x", &["pass"], "norm", ""),
            prec("Google работа", "google.com", "job@x", &["pass"], "norm", ""),
            prec("Hub", "hub.io.example", "", &["pass"], "norm", ""),
            prec("hub.io.example · пасскей · z", "hub.io.example", "z", &["passkey_soft"], "norm", ""),
        ];
        // Точное совпадение логина — среди нескольких карточек сайта.
        assert_eq!(passkey_home(&rs, "google.com", "job@x").unwrap().name, "Google работа");
        // Логин неизвестен, а карточек две — не угадываем.
        assert!(passkey_home(&rs, "google.com", "other@x").is_none());
        // Единственная карточка без логина — берём; прежний вид домом
        // не считается никогда.
        assert_eq!(passkey_home(&rs, "hub.io.example", "z").unwrap().name, "Hub");
        // Пустой rpid — некуда.
        assert!(passkey_home(&rs, "", "ya@x").is_none());
        let ported = vec![
            prec("Panel", "https://site.com.example:8443/login", "admin", &["pass"], "crit", ""),
        ];
        assert_eq!(passkey_home(&ported, "site.com.example", "admin").unwrap().name, "Panel");
        assert_eq!(super::addr_host("portal.acme-biz.example:8443"), "portal.acme-biz.example");
    }

    #[test]
    fn passkey_migration_plan_pravila() {
        let rs = vec![
            // Обычный переезд: карточка сайта с тем же логином.
            prec("GitHub", "github.com", "z", &["pass"], "norm", ""),
            prec("github.com · пасскей · z", "github.com", "z", &["passkey_soft"], "norm", ""),
            // Два пасскея одного сайта — по своим карточкам (portal).
            prec("Main админ", "main.example", "admin", &["pass"], "norm", ""),
            prec("Main я", "main.example", "owner", &["pass"], "norm", ""),
            prec("main.example · пасскей · admin", "main.example", "admin", &["passkey_soft"], "norm", ""),
            prec("main.example · пасскей · owner", "main.example", "owner", &["passkey_soft"], "norm", ""),
            // Критичный пасскей в обычную карточку — пропуск с причиной.
            prec("Bank", "bank.example", "me", &["pass"], "norm", ""),
            prec("bank.example · пасскей · me", "bank.example", "me", &["passkey_soft"], "crit", ""),
            // Карточки сайта нет вовсе.
            prec("lost.io.example · пасскей · me", "lost.io.example", "me", &["passkey_soft"], "norm", ""),
        ];
        let (moves, converts, skipped) = passkey_migration_plan(&rs);
        assert_eq!(moves, vec![
            ("github.com · пасскей · z".to_string(), "GitHub".to_string()),
            ("main.example · пасскей · admin".to_string(), "Main админ".to_string()),
            ("main.example · пасскей · owner".to_string(), "Main я".to_string()),
        ]);
        // Обычная сирота без карточки сайта — станет СВОЕЙ карточкой.
        assert_eq!(converts, vec!["lost.io.example · пасскей · me".to_string()]);
        // Пропущен только критичный: карточка обычная, перенос понизил бы
        // защиту (в открытый слот).
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].0, "bank.example · пасскей · me");
        assert!(skipped[0].1.contains("понизилась бы"));
    }

    #[test]
    fn b64_any_ponimaet_oba_vida() {
        // base64url без padding — так шлёт WebAuthn-мост (SHA-256, 43
        // символа, есть - и _). Строгий STANDARD на такой строке падал,
        // и вход пасскеем не работал вовсе.
        let url = "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq83";
        assert!(super::b64_any(url).is_some(), "base64url без padding");
        // Классика с padding — как считает сам демон.
        assert_eq!(super::b64_any("AQID").unwrap(), vec![1, 2, 3]);
        assert_eq!(super::b64_any("AQI=").unwrap(), vec![1, 2]);
        // Мусор — честный None, не паника.
        assert!(super::b64_any("не base64!").is_none());
    }

    #[test]
    fn zapros_pin_v_okno_bez_okna_otkatyvaetsya() {
        // Окна нет (ui не помечался) — запрос не встаёт вовсе, зовущий
        // падает на системный диалог. Иначе headless завис бы на минуту.
        assert!(super::prompt_via_app("PIN", "Открыть").is_none());
    }

    #[test]
    fn otvet_po_chuzhomu_id_ne_prinimaetsya() {
        use super::{Pending, PENDING};
        use zeroize::Zeroizing;
        // Ставим запрос вручную и отвечаем не на тот id.
        *PENDING.lock().unwrap() = Some(Pending {
            id: 42,
            reason: "PIN".into(),
            button: "Открыть".into(),
            from: "agent",
            answer: None,
            last_try: false,
        });
        // Открытая часть видна окну, пока ответа нет.
        assert_eq!(super::pending_json().unwrap()["id"], 42);
        // Окно знает, кто начал запрос (Touch ID само не зовёт для агента).
        assert_eq!(super::pending_json().unwrap()["from"], "agent");
        assert!(!super::deliver_prompt(7, Some(Zeroizing::new("0".into())), false),
            "чужой id не должен приниматься");
        // Правильный id — принимается, и запрос закрывается от окна.
        assert!(super::deliver_prompt(42, Some(Zeroizing::new("123456".into())), false));
        assert!(super::pending_json().is_none(),
            "с готовым ответом окну больше нечего показывать");
        *PENDING.lock().unwrap() = None;
    }

    #[test]
    fn metka_kasaniya_schitaetsya_i_gasnet() {
        assert!(!super::touching_now());
        {
            let _a = super::Touching::begin();
            assert!(super::touching_now());
            let _b = super::Touching::begin();
            assert!(super::touching_now(), "две операции — метка держится");
        } // обе сняты
        assert!(!super::touching_now(), "последняя гасит метку");
    }

    #[test]
    fn token_pasted_as_name_is_caught() {
        use super::looks_like_secret;
        assert!(looks_like_secret("0123456789abcdef0123456789abcdef01234567"));
        assert!(looks_like_secret("ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"));
        assert!(!looks_like_secret("git-sync-token"));
        assert!(!looks_like_secret("почта Иванова"));
        assert!(!looks_like_secret("токен синка рабочего места"));
        assert!(!looks_like_secret("prod-web-01"));
    }

    /// Отступ автосинка: растёт с каждой неудачей и упирается в полчаса —
    /// ровно в шаг медленного пути. Без потолка сдвиг задавил бы и его,
    /// а без роста пропавшая токен-запись долбилась бы каждую минуту.
    #[test]
    fn sync_backoff_grows_and_caps() {
        assert_eq!(sync_backoff(0).as_secs(), 60);
        assert_eq!(sync_backoff(1).as_secs(), 120);
        assert_eq!(sync_backoff(2).as_secs(), 240);
        assert_eq!(sync_backoff(3).as_secs(), 300);
        assert_eq!(sync_backoff(60).as_secs(), 300); // сдвиг не переполняется
    }

    /// Ключ критичного слоя в тестах: `apply_op` им сеалит и открывает,
    /// а какой он именно — для порядка применения безразлично.
    const DEK: [u8; 32] = [7u8; 32];

    fn empty() -> Vault {
        Vault { schema: 2, records: Vec::new(), graves: Vec::new(), presence_totp: None }
    }

    fn add(name: &str, tier: &str, secret: &str) -> Op {
        Op::parse(&json!({"op": "add", "secret": secret,
            "record": {"name": name, "tier": tier}}))
        .expect("правка разбирается")
    }

    fn apply(v: &mut Vault, ops: Vec<Op>) -> Result<(), String> {
        let mut crit = CritSlot::preseeded(DEK);
        for o in ops {
            Daemon::apply_op(v, &mut crit, o)?;
        }
        Ok(())
    }

    /// Волна 5A: сроки и «где используется» доступа. Правка без этих ключей
    /// (вторая машина на прежней версии) их не стирает; новый пароль ставит
    /// дату смены и закрывает разовый срок; срок, поставленный той же
    /// правкой, что и пароль, остаётся.
    #[test]
    fn srok_i_gde_ispolzuetsya_perezhivayut_pravku() {
        let mut v = empty();
        let card = |extra: serde_json::Value| {
            let mut c = json!({"id": "aa", "kind": "ssh", "username": "root", "tier": "norm"});
            if let (Some(o), serde_json::Value::Object(e)) = (c.as_object_mut(), extra) { o.extend(e); }
            json!({"name": "srv", "creds": [c]})
        };
        apply(&mut v, vec![Op::parse(&json!({"op": "add", "record": card(json!({
            "change_by": "2027-02-01", "rotate_days": 90, "used_in": ["служба postgres"]})),
            "secrets": ["pw1"]})).unwrap()]).unwrap();
        let a = &v.records[0].creds[0];
        assert!(a.changed > 0, "новый пароль — дата смены");
        assert_eq!(crate::pwlife::date(a.change_by), "01.02.2027", "срок той же правки остаётся");
        assert_eq!((a.rotate_days, a.used_in.len()), (90, 1));

        // Старый клиент: ключей нет — всё прежнее на месте.
        apply(&mut v, vec![Op::parse(&json!({"op": "edit", "name": "srv", "record": card(json!({}))})).unwrap()]).unwrap();
        let a = &v.records[0].creds[0];
        assert_eq!((a.rotate_days, a.used_in.clone()), (90, vec!["служба postgres".to_string()]));
        assert!(a.change_by > 0);
        assert_eq!(a.secret, "pw1");

        // Новый пароль без смены срока — разовый срок выполнен.
        apply(&mut v, vec![Op::parse(&json!({"op": "edit", "name": "srv", "record": card(json!({})),
            "secrets": ["pw2"]})).unwrap()]).unwrap();
        let a = &v.records[0].creds[0];
        assert_eq!((a.change_by, a.rotate_days, a.secret.as_str()), (0, 90, "pw2"));
        assert!(a.due_at() > a.changed, "политика отсчитывается от новой даты");
        assert!(serde_json::to_string(&v).unwrap().find("\\u0001").is_none(), "метка «перенести» не уходит на карту");
    }

    /// Порядок правок в пакете — тот, в котором их прислали. Иначе
    /// «переименовать, потом править под новым именем» разваливается, а
    /// именно так человек и наводит порядок.
    #[test]
    fn batch_applies_in_order() {
        let mut v = empty();
        apply(&mut v, vec![
            add("old.example", "norm", "s"),
            Op::parse(&json!({"op": "edit", "name": "old.example",
                "record": {"name": "new.example", "category": "web"}})).unwrap(),
            Op::parse(&json!({"op": "edit", "name": "new.example",
                "record": {"name": "new.example", "category": "почта"}})).unwrap(),
        ])
        .expect("пакет применился");
        assert_eq!(v.records.len(), 1);
        assert_eq!(v.records[0].name, "new.example");
        assert_eq!(v.records[0].category, "почта");
    }

    /// Доступы (creds) переживают плоскую правку из СТАРОГО приложения:
    /// правка без creds не должна схлопывать многодоступную карточку в один
    /// доступ (та же защита, что у слота passkey). Включая переименование.
    #[test]
    fn creds_survive_flat_edit() {
        let mut v = empty();
        apply(&mut v, vec![add("host.example", "norm", "s")]).unwrap();
        // Имитируем мигрированную карточку с одним доступом.
        v.records[0].creds = vec![crate::vault::Access {
            id: "aa".into(),
            kind: "ssh".into(),
            auth: vec!["ssh".into()],
            username: "root".into(),
            addr: String::new(),
            tier: "norm".into(),
            secret: "s".into(),
            sealed: None,
            totp: String::new(),
            passkey: String::new(),
            blob: None,
            changed: 0,
            prev_secret: None,
            prev_sealed: None,
            prev_changed: 0,
            label: String::new(),
            jump: String::new(),
            change_by: 0, rotate_days: 0, used_in: Vec::new(),
            pw_backend: String::new(),
            sshkey: String::new(),
            sshkey_sealed: None,
            sshkey_fp: String::new(),
        }];
        v.records[0].primary = "aa".into();

        // Плоская правка (старое приложение, без creds) — доступ на месте.
        apply(&mut v, vec![Op::parse(&json!({"op": "edit", "name": "host.example",
            "record": {"name": "host.example", "tag": "работа"}})).unwrap()])
        .unwrap();
        assert_eq!(v.records[0].creds.len(), 1, "creds не должны схлопнуться");
        assert_eq!(v.records[0].creds[0].id, "aa");
        assert_eq!(v.records[0].primary, "aa");
        assert_eq!(v.records[0].tag.as_deref(), Some("работа"), "плоская правка применилась");

        // Переименование — доступы тоже переживают.
        apply(&mut v, vec![Op::parse(&json!({"op": "edit", "name": "host.example",
            "record": {"name": "host2.example"}})).unwrap()])
        .unwrap();
        assert_eq!(v.records[0].creds[0].id, "aa");
        assert_eq!(v.records[0].primary, "aa");
    }

    /// Add мультидоступной карточки: секрет каждого доступа запечатывается
    /// по его уровню — обычный в поле, критичный вторым слоем под AAD = id;
    /// id присваиваются, primary = первый доступ.
    #[test]
    fn add_multiaccess_seals_per_access() {
        let mut v = empty();
        let op = Op::parse(&json!({
            "op": "add",
            "record": {
                "name": "host.example", "tier": "norm",
                "creds": [
                    {"kind": "web", "username": "admin", "tier": "norm"},
                    {"kind": "ssh", "username": "root", "tier": "crit"},
                ],
            },
            "secrets": ["webpass", "sshpass"],
        }))
        .unwrap();
        apply(&mut v, vec![op]).unwrap();
        let r = &v.records[0];
        assert_eq!(r.creds.len(), 2);
        // web (обычный): секрет в поле, второго слоя нет.
        assert_eq!(r.creds[0].secret, "webpass");
        assert!(r.creds[0].sealed.is_none());
        // ssh (критичный): поле пусто, sealed открывается под AAD = id.
        let a = &r.creds[1];
        assert!(a.secret.is_empty());
        assert_eq!(a.id.len(), 32);
        assert_eq!(&*a.sealed.as_ref().unwrap().open(&DEK, &a.id).unwrap(), "sshpass");
        // id присвоены, primary = первый.
        assert_eq!(r.primary, r.creds[0].id);
    }

    /// Edit мультидоступной карточки: правим ТОЛЬКО один доступ, второй не
    /// присылаем (null) — он сохраняется (критичный sealed под тем же id
    /// открывает прежний секрет).
    #[test]
    fn edit_multiaccess_preserves_unchanged_access() {
        let mut v = empty();
        apply(&mut v, vec![Op::parse(&json!({
            "op": "add", "record": {"name": "h", "tier": "norm", "creds": [
                {"kind": "web", "username": "u1", "tier": "norm"},
                {"kind": "ssh", "username": "root", "tier": "crit"}]},
            "secrets": ["p1", "p2"]}))
        .unwrap()])
        .unwrap();
        let id0 = v.records[0].creds[0].id.clone();
        let id1 = v.records[0].creds[1].id.clone();
        // Меняем только web-секрет; ssh присылаем без секрета (null).
        apply(&mut v, vec![Op::parse(&json!({
            "op": "edit", "name": "h", "record": {"name": "h", "tier": "norm", "creds": [
                {"id": id0, "kind": "web", "username": "u1", "tier": "norm"},
                {"id": id1, "kind": "ssh", "username": "root", "tier": "crit"}]},
            "secrets": ["p1new", null]}))
        .unwrap()])
        .unwrap();
        let r = &v.records[0];
        assert_eq!(r.creds[0].secret, "p1new"); // web обновлён
        // ssh сохранён: тот же id, sealed открывает прежний секрет.
        let a = &r.creds[1];
        assert_eq!(a.id, id1);
        assert_eq!(&*a.sealed.as_ref().unwrap().open(&DEK, &a.id).unwrap(), "p2");
    }

    #[test]
    fn edit_without_ids_keeps_access_secrets() {
        let mut v = empty();
        apply(&mut v, vec![Op::parse(&json!({
            "op": "add", "record": {"name": "h", "tier": "norm", "creds": [
                {"kind": "web", "username": "admin", "tier": "norm"},
                {"kind": "smb", "username": "files", "tier": "crit"}]},
            "secrets": ["wp", "sp"]}))
        .unwrap()])
        .unwrap();
        let ids: Vec<String> = v.records[0].creds.iter().map(|a| a.id.clone()).collect();
        // Правим описание; доступы — без id и без паролей.
        apply(&mut v, vec![Op::parse(&json!({
            "op": "edit", "name": "h", "record": {"name": "h", "tier": "norm", "desc": "x", "creds": [
                {"kind": "web", "username": "admin", "tier": "norm"},
                {"kind": "smb", "username": "files", "tier": "crit"}]},
            "secrets": ["", ""]}))
        .unwrap()])
        .unwrap();
        let r = &v.records[0];
        assert_eq!(r.creds[0].id, ids[0]);
        assert_eq!(r.creds[0].secret, "wp");
        assert_eq!(r.creds[1].id, ids[1]);
        assert_eq!(&*r.creds[1].sealed.as_ref().unwrap().open(&DEK, &r.creds[1].id).unwrap(), "sp");
    }

    /// Пасскей ищется по ХОСТУ карточки, а не по её адресу целиком.
    ///
    /// rpId в WebAuthn порта не содержит никогда, а в адресе карточки он
    /// сплошь и рядом: «portal.acme-biz.example:8443». Пока сравнивали
    /// строкой, список для такого сайта выходил пустым — расширение
    /// уступало браузеру, тот шёл к железному ключу и отвечал «Failed to
    /// read key» при живом пасскее в волте. На сайтах без порта
    /// (github.com) всё работало, и потому баг долго не был виден.
    #[test]
    fn passkey_lookup_ignores_port() {
        assert_eq!(super::addr_host("portal.acme-biz.example:8443"), "portal.acme-biz.example");
        assert_eq!(super::addr_host("https://portal.acme-biz.example:8443/auth"), "portal.acme-biz.example");
        assert_eq!(super::addr_host("github.com"), "github.com");
        // Хост без порта не должен схлопнуться в чужой.
        assert_ne!(super::addr_host("evil.com.example:443"), "github.com");
    }

    /// Пасскей ДОСТУПА переживает правку карточки. Форма его не
    /// редактирует и в JSON не шлёт, а разбор обнуляет слот, — без
    /// переноса со старого доступа по id одна правка соседнего поля
    /// молча уносила бы вход по пасскею. У записи такая защита есть
    /// давно, у доступов её не было.
    #[test]
    fn edit_preserves_access_passkey_and_addr() {
        let mut v = empty();
        apply(&mut v, vec![Op::parse(&json!({
            "op": "add", "record": {"name": "h", "tier": "norm", "creds": [
                {"kind": "web", "username": "u1", "tier": "norm",
                 "addr": "panel.example:8443"}]},
            "secrets": ["p1"]}))
        .unwrap()])
        .unwrap();
        let id0 = v.records[0].creds[0].id.clone();
        // Адрес доступа лёг в хранилище как прислан.
        assert_eq!(v.records[0].creds[0].addr, "panel.example:8443");
        // Пасскей кладёт отдельное действие (pk_*), не форма.
        v.records[0].creds[0].passkey = "PK".into();
        // Правим ИМЯ пользователя доступа. Ни пасскея, ни адреса в запросе
        // нет — ровно так шлёт правку клиент прежней версии, и оба поля
        // обязаны уцелеть.
        apply(&mut v, vec![Op::parse(&json!({
            "op": "edit", "name": "h", "record": {"name": "h", "tier": "norm", "creds": [
                {"id": id0, "kind": "web", "username": "u2", "tier": "norm"}]},
            "secrets": [null]}))
        .unwrap()])
        .unwrap();
        let a = &v.records[0].creds[0];
        assert_eq!(a.username, "u2");
        assert_eq!(a.passkey, "PK", "пасскей доступа потерян при правке");
        assert_eq!(a.addr, "panel.example:8443");
        assert_eq!(a.secret, "p1", "секрет доступа потерян при правке");
    }

    /// Семя 2FA переживает правку, которая его не касалась, — включая
    /// ПЕРЕИМЕНОВАНИЕ. Пустое поле значит «не трогать», а не «стереть»:
    /// самого семени приложение никогда не видит (служба отдаёт только
    /// признак), и трактовать пустоту как «убрать» значило бы терять код
    /// 2FA при любой правке имени или категории.
    #[test]
    fn totp_seed_survives_unrelated_edit() {
        let mut v = empty();
        apply(&mut v, vec![Op::parse(&json!({"op": "add", "secret": "пароль",
            "record": {"name": "mail.example", "tier": "norm", "totp": "СЕМЯ"}}))
        .unwrap()])
        .unwrap();
        assert_eq!(v.records[0].totp, "СЕМЯ");

        // Правка без слова о семени — семя на месте.
        apply(&mut v, vec![Op::parse(&json!({"op": "edit", "name": "mail.example",
            "record": {"name": "mail.example", "tag": "работа"}})).unwrap()])
        .unwrap();
        assert_eq!(v.records[0].totp, "СЕМЯ");

        // Переименование — тоже: раньше семя уехало бы вместе с именем.
        apply(&mut v, vec![Op::parse(&json!({"op": "edit", "name": "mail.example",
            "record": {"name": "почта.example"}})).unwrap()])
        .unwrap();
        assert_eq!(v.records[0].name, "почта.example");
        assert_eq!(v.records[0].totp, "СЕМЯ");

        // Замена — новым значением.
        apply(&mut v, vec![Op::parse(&json!({"op": "edit", "name": "почта.example",
            "record": {"name": "почта.example", "totp": "ДРУГОЕ"}})).unwrap()])
        .unwrap();
        assert_eq!(v.records[0].totp, "ДРУГОЕ");

        // Пустая строка — человек нажал «Убрать»: только так семя и
        // стирается.
        apply(&mut v, vec![Op::parse(&json!({"op": "edit", "name": "почта.example",
            "record": {"name": "почта.example", "totp": ""}})).unwrap()])
        .unwrap();
        assert!(v.records[0].totp.is_empty());
        // Пароль при этом не тронут ни разу.
        assert_eq!(v.records[0].secret, "пароль");
    }

    /// Правка метаданных НЕ трогает значение и не переставляет дату
    /// смены: разложить сотню записей по категориям не должно выглядеть
    /// как «сегодня сменил сто паролей».
    #[test]
    fn metadata_edit_keeps_secret_and_date() {
        let mut v = empty();
        apply(&mut v, vec![add("a.example", "norm", "тайна")]).unwrap();
        v.records[0].changed = 1234;
        apply(&mut v, vec![Op::parse(&json!({"op": "edit", "name": "a.example",
            "record": {"name": "a.example", "tag": "личное"}})).unwrap()])
            .unwrap();
        assert_eq!(v.records[0].secret, "тайна");
        assert_eq!(v.records[0].changed, 1234);
    }

    /// Понижение уровня переносит значение из критичного слоя в обычный.
    /// Именно поэтому оно и стоит доказательства присутствия: после него
    /// секрет отдаётся из памяти, без PIN.
    #[test]
    fn demotion_moves_value_into_the_open_layer() {
        let mut v = empty();
        apply(&mut v, vec![add("bank.example", "crit", "тайна")]).unwrap();
        assert!(v.records[0].sealed.is_some() && v.records[0].secret.is_empty());
        apply(&mut v, vec![Op::parse(&json!({"op": "edit", "name": "bank.example",
            "record": {"name": "bank.example", "tier": "norm"}})).unwrap()])
            .unwrap();
        assert_eq!(v.records[0].secret, "тайна");
        assert!(v.records[0].sealed.is_none());
    }

    /// Ошибка в середине пакета роняет его целиком — «легло шестьдесят
    /// правок из ста» это состояние, в котором человек не знает, что у
    /// него в Vault. Транзакцию держит `vault_mutate`: Vault на
    /// железку не уходит, а этот тест сторожит, что ошибка ВОЗНИКАЕТ.
    #[test]
    fn batch_fails_whole_on_bad_op() {
        let mut v = empty();
        apply(&mut v, vec![add("a.example", "norm", "s")]).unwrap();
        let err = apply(&mut v, vec![
            Op::parse(&json!({"op": "edit", "name": "a.example",
                "record": {"name": "b.example"}})).unwrap(),
            Op::parse(&json!({"op": "delete", "name": "нет такой"})).unwrap(),
        ])
        .expect_err("несуществующая запись — ошибка");
        assert!(err.contains("не найдена"), "{err}");
    }

    /// Переименование в занятое имя — отказ, а не тихое слияние двух
    /// записей в одну.
    #[test]
    fn rename_onto_existing_name_is_refused() {
        let mut v = empty();
        apply(&mut v, vec![add("a.example", "norm", "s"), add("b.example", "norm", "s")])
            .unwrap();
        let err = apply(&mut v, vec![Op::parse(&json!({"op": "edit", "name": "a.example",
            "record": {"name": "b.example"}})).unwrap()])
            .expect_err("имя занято");
        assert!(err.contains("уже есть"), "{err}");
    }

    /// Секрет, придуманный демоном, наружу не отдаётся и в правку не
    /// вписывается — он рождается прямо здесь.
    #[test]
    fn generated_secret_is_not_taken_from_the_request() {
        let Op::Add { secret, .. } = Op::parse(&json!({"op": "add", "generate": true,
            "secret": "подсунутое", "record": {"name": "a.example"}})).unwrap()
        else {
            panic!("ожидалась Add");
        };
        assert_ne!(&*secret, "подсунутое");
        assert_eq!(secret.len(), 20);
    }

    /// Метка «коды заводские» относится к ключу открытой сессии. Мастер
    /// резерва меняет креды ЧУЖОМУ ключу — и не имеет права заявлять,
    /// что основной больше не на 123456.
    #[test]
    fn foreign_serial_does_not_clear_factory_mark() {
        assert!(!creds_touch_current(Some(87654321), "12345678"));
    }

    #[test]
    fn own_serial_and_no_serial_clear_it() {
        assert!(creds_touch_current(Some(12345678), "12345678"));
        assert!(creds_touch_current(None, "12345678"));
    }

    /// Нечитаемый серийник сессии — не повод считать ключи совпавшими.
    #[test]
    fn unparsable_current_serial_is_not_a_match() {
        assert!(!creds_touch_current(Some(12345678), ""));
    }

    /// Импорт двух пасскеев одного аккаунта: имена разводятся суффиксом,
    /// иначе второй add валит всю пачку (баг test.example.com · user1).
    #[test]
    fn uniquify_disambiguates_colliding_names() {
        let mut used: std::collections::HashSet<String> =
            ["site · пасскей · u".to_string()].into_iter().collect();
        // Уже в волте → сразу (2).
        assert_eq!(Daemon::uniquify("site · пасскей · u".into(), &mut used),
                   "site · пасскей · u (2)");
        // Свободное имя — как есть.
        assert_eq!(Daemon::uniquify("free".into(), &mut used), "free");
        // Второй раз то же свободное → (2), третий → (3).
        assert_eq!(Daemon::uniquify("free".into(), &mut used), "free (2)");
        assert_eq!(Daemon::uniquify("free".into(), &mut used), "free (3)");
    }


    fn new_acc(kind: &str, user: &str, crit: bool, secret: &str) -> AiNewAccess {
        AiNewAccess {
            kind: kind.into(), username: user.into(), addr: String::new(), label: String::new(),
            sudo: false, crit, jump: String::new(), id: crate::vault::Access::fresh_id(),
            pw: "value".into(), secret: Zeroizing::new(secret.into()),
        }
    }

    fn new_rec(name: &str) -> AiNewRecord {
        AiNewRecord { name: name.into(), category: String::new(), tag: Some("Работа".into()),
                      addr: "10.0.0.5".into(), desc: String::new() }
    }

    /// Баг: новая запись от агента получала лишний пустой «(web)»-вход —
    /// `lift_flat` поднимал пустую плоскую запись. Поднимаем только
    /// существующую плоскую с содержимым.
    /// Смена уровня входа без нового пароля: пароль перекладывается сам
    /// (крит → обычный и обратно), а не «требует его пароль».
    #[test]
    fn tier_change_reseals_without_new_password() {
        let mut crit = CritSlot::preseeded(DEK);
        let mut old = crate::vault::Access::default();
        old.id = "a1".into();
        old.kind = "smb".into();
        old.tier = "crit".into();
        old.sealed = Some(crate::vault::Sealed::seal(&DEK, "s3cret", "a1").unwrap());
        let mut rec = crate::vault::Record::default();
        rec.name = "Files".into();
        let mut now = old.clone();
        now.tier = "norm".into();
        now.sealed = None;
        rec.creds = vec![now];
        Daemon::seal_creds(&mut rec, &[None], std::slice::from_ref(&old), &mut crit).unwrap();
        assert_eq!(rec.creds[0].secret, "s3cret");
        assert!(rec.creds[0].sealed.is_none());
        // И обратно — в критичный.
        let back_old = rec.creds[0].clone();
        let mut up = back_old.clone();
        up.tier = "crit".into();
        rec.creds = vec![up];
        Daemon::seal_creds(&mut rec, &[None], std::slice::from_ref(&back_old), &mut crit).unwrap();
        assert!(rec.creds[0].secret.is_empty());
        assert_eq!(rec.creds[0].sealed.as_ref().unwrap().open(&DEK, "a1").unwrap().as_str(), "s3cret");
    }

    #[test]
    fn ai_add_new_record_has_only_given_accesses() {
        let mut v = empty();
        let mut crit = CritSlot::preseeded(DEK);
        let accs = vec![new_acc("ssh", "root", false, "pw1")];
        let created = Daemon::ai_add_apply(&mut v, &mut crit, &AiScope::All, &new_rec("srv1"), &accs).unwrap();
        assert!(created);
        let r = &v.records[0];
        assert_eq!(r.creds.len(), 1, "лишний пустой вход");
        assert_eq!(r.creds[0].kind, "ssh");
        assert_eq!(r.creds[0].secret, "pw1");
        assert_eq!(r.primary, r.creds[0].id);
        assert!(r.auth.contains(&"ssh".to_string()));
    }

    #[test]
    fn token_without_account_is_accepted() {
        let r = Daemon::parse_record(&json!({"name": "Cloudflare", "creds": [
            {"kind": "token", "username": "", "auth": ["pass"], "change_by": "2027-01-10"}]})).unwrap();
        assert_eq!((r.creds[0].kind.as_str(), r.creds[0].username.as_str()), ("token", ""));
        assert_eq!(crate::pwlife::date(r.creds[0].change_by), "10.01.2027", "срок «истекает» — тот же change_by");

        let mut v = empty();
        let mut crit = CritSlot::preseeded(DEK);
        let accs = vec![new_acc("token", "", false, "cf-token")];
        Daemon::ai_add_apply(&mut v, &mut crit, &AiScope::All, &new_rec("Cloudflare"), &accs).unwrap();
        let a = &v.records[0].creds[0];
        assert_eq!((a.kind.as_str(), a.username.as_str(), a.secret.as_str()), ("token", "", "cf-token"));
        assert_eq!(Daemon::acc_words(a), "token", "без аккаунта — без «@» и пустых разделителей");
    }

    #[test]
    fn ai_add_existing_flat_record_is_lifted_first() {
        let mut v = empty();
        apply(&mut v, vec![add("flat.example", "norm", "old")]).unwrap();
        v.records[0].username = "admin".into();
        let mut crit = CritSlot::preseeded(DEK);
        let accs = vec![new_acc("ssh", "deploy", true, "s3")];
        let created = Daemon::ai_add_apply(&mut v, &mut crit, &AiScope::All, &new_rec("flat.example"), &accs).unwrap();
        assert!(!created);
        let r = &v.records[0];
        assert_eq!(r.creds.len(), 2, "плоский пароль поднят во вход, новый дописан");
        assert_eq!(r.creds[0].secret, "old");
        // Критичный вход — вторым слоем под AAD = id.
        let c = &r.creds[1];
        assert!(c.secret.is_empty());
        assert_eq!(c.sealed.as_ref().unwrap().open(&DEK, &c.id).unwrap().as_str(), "s3");
    }

    /// Статус агента называет открытые ему ящики (а закрытые — нет) и, если
    /// список папок уже знаем, роли с настоящими именами. В сеть не ходит.
    #[test]
    fn yashchiki_v_statuse_agenta() {
        let acc = |id: &str, email: &str| crate::mail::Account { id: id.into(), email: email.into(), ..Default::default() };
        let all = vec![acc("work", "me@example.com"), acc("gmail", "owner@example.org"), acc("old", "old@example.net")];
        let f = |name: &str, special: &str| crate::mail::Folder { name: name.into(), special: special.into(), noselect: false };
        let known = |id: &str| (id == "work").then(|| vec![f("INBOX", ""), f("Отправленные", "sent"), f("Черновики", "drafts")]);
        // Весь ресурс.
        let v = super::mail_boxes_for(&["*".to_string()], &all, known);
        assert_eq!(v.len(), 3);
        assert_eq!(v[0]["id"], "work");
        assert_eq!(v[0]["roles"], "sent «Отправленные», drafts «Черновики»");
        assert_eq!(v[1]["roles"], "", "список папок ещё не спрашивали");
        assert_eq!(v[1]["whole"], true);
        // Один ящик целиком и одна папка другого; третий закрыт.
        let v = super::mail_boxes_for(&["work/*".to_string(), "Gmail/INBOX".to_string()], &all, known);
        assert_eq!(v.iter().map(|b| b["id"].as_str().unwrap()).collect::<Vec<_>>(), ["work", "gmail"]);
        assert_eq!((&v[0]["whole"], &v[1]["whole"]), (&json!(true), &json!(false)));
        // Похожее имя — не тот ящик.
        assert!(super::mail_open_to(&["work/*".to_string()], "work"));
        assert!(!super::mail_open_to(&["work2/*".to_string()], "work"));
        assert!(!super::mail_open_to(&[], "work"));
    }

    #[test]
    fn pin_poteryan_govorim_odin_raz() {
        let mut w = super::PinWatch::default();
        let step = |w: &mut super::PinWatch, open, ok| super::pin_watch_step(w, open, ok);
        // Заперто — молчим.
        assert!(!step(&mut w, false, false));
        // Открыли без ключа (PIN не проверялся) — терять нечего, молчим всегда.
        for _ in 0..10 {
            assert!(!step(&mut w, true, false));
        }
        // PIN проверен, потом пропал: три тика тишины, на четвёртом — сказать.
        assert!(!step(&mut w, true, true));
        assert!(!step(&mut w, true, false));
        assert!(!step(&mut w, true, false));
        assert!(!step(&mut w, true, false));
        assert!(step(&mut w, true, false));
        // Дальше — тишина, сколько бы ни длилось.
        for _ in 0..50 {
            assert!(!step(&mut w, true, false));
        }
        // PIN ввели заново — следующая потеря снова заслуживает слова.
        assert!(!step(&mut w, true, true));
        for _ in 0..3 {
            assert!(!step(&mut w, true, false));
        }
        assert!(step(&mut w, true, false));
        // Моргнуло на пару тиков и вернулось (человек вводил PIN) — молчим.
        assert!(!step(&mut w, true, true));
        assert!(!step(&mut w, true, false));
        assert!(!step(&mut w, true, false));
        assert!(!step(&mut w, true, true));
        assert!(!step(&mut w, true, false));
        // Заперли и открыли без проверки — прошлый сеанс не в счёт.
        assert!(!step(&mut w, false, false));
        for _ in 0..10 {
            assert!(!step(&mut w, true, false));
        }
    }

    /// Отказ шлюза доступа помечает запрос: по отметке журнал пишет «отказ»,
    /// а неудачу без неё — «ошибка» (сбой сервера, сети, команды).
    #[test]
    fn otkaz_shlyuza_pomechaet_zapros() {
        crate::audit::refuse_reset();
        assert!(super::ai_gate("агента с таким именем нет", "mail", "box@example.com/INBOX").is_err());
        assert!(crate::audit::refuse_seen());
        crate::audit::refuse_reset();
        assert!(super::ai_grant_list("агента с таким именем нет", "tg").is_err());
        assert!(crate::audit::refuse_seen());
        crate::audit::refuse_reset();
        let _ = super::locked();
        assert!(crate::audit::refuse_seen());
        crate::audit::refuse_reset();
        assert_eq!(super::peer_denied(true)["ok"], false);
        assert!(crate::audit::refuse_seen());
        crate::audit::refuse_reset();
    }

    #[test]
    fn ai_add_respects_scope_for_existing() {
        let mut v = empty();
        apply(&mut v, vec![add("other", "norm", "x")]).unwrap();
        let mut crit = CritSlot::preseeded(DEK);
        let scope = AiScope::Tags(vec!["Работа".into()]);
        let r = Daemon::ai_add_apply(&mut v, &mut crit, &scope, &new_rec("other"), &[new_acc("web", "u", false, "")]);
        assert!(r.is_err());
    }

    /// Перенос входа: критичный секрет открывается и на новом месте (AAD —
    /// id входа), primary источника переезжает на оставшийся вход.
    #[test]
    fn move_access_keeps_sealed_and_fixes_primary() {
        let mut v = empty();
        let mut crit = CritSlot::preseeded(DEK);
        let a = vec![new_acc("ssh", "root", true, "top"), new_acc("web", "u", false, "w")];
        let moved = a[0].id.clone();
        Daemon::ai_add_apply(&mut v, &mut crit, &AiScope::All, &new_rec("A"), &a).unwrap();
        Daemon::ai_add_apply(&mut v, &mut crit, &AiScope::All, &new_rec("B"), &[new_acc("web", "x", false, "y")]).unwrap();
        Daemon::move_access(&mut v, "A", &moved, "B").unwrap();
        let ra = v.records.iter().find(|r| r.name == "A").unwrap();
        let rb = v.records.iter().find(|r| r.name == "B").unwrap();
        assert_eq!(ra.creds.len(), 1);
        assert_eq!(ra.primary, ra.creds[0].id);
        let m = rb.creds.iter().find(|c| c.id == moved).unwrap();
        assert_eq!(m.sealed.as_ref().unwrap().open(&DEK, &m.id).unwrap().as_str(), "top");
    }

    #[test]
    fn drop_access_refuses_the_only_one() {
        let mut v = empty();
        let mut crit = CritSlot::preseeded(DEK);
        let a = vec![new_acc("ssh", "root", false, "1"), new_acc("web", "u", false, "2")];
        let (first, second) = (a[0].id.clone(), a[1].id.clone());
        Daemon::ai_add_apply(&mut v, &mut crit, &AiScope::All, &new_rec("A"), &a).unwrap();
        Daemon::drop_access(&mut v, "A", &first).unwrap();
        assert_eq!(v.records[0].creds.len(), 1);
        assert_eq!(v.records[0].primary, second);
        assert!(Daemon::drop_access(&mut v, "A", &second).is_err());
    }

    #[test]
    fn put_secret_seals_crit_and_sets_norm() {
        let mut v = empty();
        let mut crit = CritSlot::preseeded(DEK);
        let a = vec![new_acc("ssh", "root", true, ""), new_acc("web", "u", false, "")];
        let (c, n) = (a[0].id.clone(), a[1].id.clone());
        Daemon::ai_add_apply(&mut v, &mut crit, &AiScope::All, &new_rec("A"), &a).unwrap();
        Daemon::put_secret(&mut v, &mut crit, "A", Some(&c), "from-file").unwrap();
        Daemon::put_secret(&mut v, &mut crit, "A", Some(&n), "plain").unwrap();
        let r = &v.records[0];
        let ca = r.creds.iter().find(|x| x.id == c).unwrap();
        assert!(ca.secret.is_empty());
        assert_eq!(ca.sealed.as_ref().unwrap().open(&DEK, &c).unwrap().as_str(), "from-file");
        assert_eq!(r.creds.iter().find(|x| x.id == n).unwrap().secret, "plain");
    }

    #[test]
    fn tag_rename_exact_and_by_prefix() {
        let f = "Работа/Серверы";
        let t = "Работа/Demo/Прод";
        assert_eq!(Daemon::tag_renamed("Работа/Серверы", f, t).as_deref(), Some(t));
        assert_eq!(Daemon::tag_renamed("Работа/Серверы/Старые", f, t).as_deref(), Some("Работа/Demo/Прод/Старые"));
        assert_eq!(Daemon::tag_renamed("Работа/СерверыX", f, t), None, "граница — только «/»");
        assert_eq!(Daemon::tag_renamed("Дом", f, t), None);
        assert_eq!(Daemon::tag_renamed("Дом", "", t), None);
    }

    #[test]
    fn generated_goes_to_first_login_of_a_card() {
        let pw = || Zeroizing::new("Abc-123456".to_string());
        // Плоская запись — пароль на уровне записи, входов не трогаем.
        let (s, c) = Daemon::place_generated(false, pw(), vec![]);
        assert_eq!(s.as_str(), "Abc-123456");
        assert!(c.is_empty());
        // Карточка без присланных паролей — в первый вход.
        let (s, c) = Daemon::place_generated(true, pw(), vec![]);
        assert!(s.is_empty());
        assert_eq!(c[0].as_deref().map(|x| x.as_str()), Some("Abc-123456"));
        // Свой пароль первого входа не перетираем.
        let (_, c) = Daemon::place_generated(true, pw(), vec![Some(Zeroizing::new("own".into())), None]);
        assert_eq!(c[0].as_deref().map(|x| x.as_str()), Some("own"));
    }

    #[test]
    fn generator_kinds() {
        for _ in 0..50 {
            let p = Daemon::gen_password(20, "full").unwrap();
            assert_eq!(p.chars().count(), 20);
            assert!(!p.contains(' '), "пробелов в пароле быть не должно");
            assert!(p.chars().any(|c| c.is_ascii_digit()) && p.chars().any(|c| "!#$%*+-=?@".contains(c)));
            let a = Daemon::gen_password(12, "alnum").unwrap();
            assert!(a.chars().all(|c| c.is_ascii_alphanumeric()));
            let d = Daemon::gen_password(6, "digits").unwrap();
            assert!(d.len() == 6 && d.chars().all(|c| c.is_ascii_digit()));
        }
        let w = Daemon::gen_password(20, "words").unwrap();
        assert!(w.len() >= 20 && w.split('-').count() >= 6, "{}", w.as_str());
        assert!(Daemon::gen_password(7, "full").is_err());
        assert!(Daemon::gen_password(129, "alnum").is_err());
        assert!(Daemon::gen_password(3, "digits").is_err());
        assert!(Daemon::gen_password(20, "emoji").is_err());
        assert!(!Daemon::strong_password(20).contains(' '));
    }

    /// «Ходить через»: приложение, не знающее поля, его не стирает; пустая
    /// строка — стирает; метка «не трогать» на карту не уходит.
    #[test]
    fn jump_survives_edit_without_the_key() {
        let mut v = empty();
        apply(&mut v, vec![Op::parse(&json!({"op": "add", "record": {"name": "h",
            "creds": [{"id": "aa", "kind": "ssh", "username": "root", "jump": "Fogejo"}]}})).unwrap()]).unwrap();
        assert_eq!(v.records[0].creds[0].jump, "Fogejo");
        apply(&mut v, vec![Op::parse(&json!({"op": "edit", "name": "h", "record": {"name": "h",
            "creds": [{"id": "aa", "kind": "ssh", "username": "root"}]}})).unwrap()]).unwrap();
        assert_eq!(v.records[0].creds[0].jump, "Fogejo");
        apply(&mut v, vec![Op::parse(&json!({"op": "edit", "name": "h", "record": {"name": "h",
            "creds": [{"id": "aa", "kind": "ssh", "username": "root", "jump": ""}]}})).unwrap()]).unwrap();
        assert_eq!(v.records[0].creds[0].jump, "");
        apply(&mut v, vec![Op::parse(&json!({"op": "add", "record": {"name": "n",
            "creds": [{"kind": "web", "username": "u"}]}})).unwrap()]).unwrap();
        assert_eq!(v.records[1].creds[0].jump, "", "новый вход без ключа — без метки");
    }

    #[test]
    fn gate_lists() {
        assert!(gate_allows(&["*".into()], "anything"));
        assert!(gate_allows(&["Работа".into(), "-100123".into()], " работа "));
        assert!(gate_allows(&["-100123".into()], "-100123"));
        assert!(!gate_allows(&[], "x"));
        assert!(!gate_allows(&["a".into()], ""));
        assert!(!gate_allows(&["a".into()], "b"));
    }

    /// Окно ответило — `ai_confirm` отпускает с ответом; без ответа —
    /// отказ по сроку.
    #[test]
    fn confirm_waits_for_the_answer() {
        let t = std::thread::spawn(|| confirm_wait("тест-агент", "удалить «x»", 10, false));
        let id = loop {
            if let Some(x) = ai_confirm_pending().iter().find(|x| x["agent"] == "тест-агент") {
                break x["id"].as_u64().unwrap();
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(ai_confirm_answer(id, true));
        assert!(t.join().unwrap());
        assert!(!ai_confirm_answer(id, true), "закрытая просьба второй раз не отвечается");
        assert!(!confirm_wait("тест-агент-2", "перенести", 0, false), "нет ответа — отказ");
    }

    /// Ключ из выдачи ИИ, не открывающий критичное этого Vault (перевыпуск
    /// ключей), в правки не идёт.
    #[test]
    fn held_key_is_checked_against_the_vault() {
        let mut v = empty();
        assert!(crit_dek_fits(&v, &[1u8; 32]), "критичного нет — проверить нечем");
        let mut crit = CritSlot::preseeded(DEK);
        Daemon::ai_add_apply(&mut v, &mut crit, &AiScope::All, &new_rec("A"),
            &[new_acc("ssh", "root", true, "s")]).unwrap();
        assert!(crit_dek_fits(&v, &DEK));
        assert!(!crit_dek_fits(&v, &[1u8; 32]));
    }
}
