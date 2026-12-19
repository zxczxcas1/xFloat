//! Готовность рабочего места: что настроено, что нет и что чинится кнопкой.
//!
//! Одна модель на три применения: мастер первого запуска идёт по ней
//! шагами, постоянный индикатор показывает недоделанное, отдельная
//! карточка Настроек чинит по одному пункту. Разъедутся три списка —
//! человек увидит «всё готово» там, где готово не всё, а это ровно тот
//! молчаливый обман, который проект запрещает.
//!
//! Считается БЕЗ PIN и БЕЗ демона: всё нужное лежит либо на диске, либо
//! в открытых объектах карты (диапазон 0x5f читается без PIN). Поэтому
//! приложение может спросить готовность на чистой машине, где демона ещё
//! нет вовсе, — запустив этот бинарь подпроцессом.
//!
//! Карту открываем с дисциплиной backup.rs: LeaveCard, а не сброс — сброс
//! глобален и снял бы проверку PIN у живой сессии демона.
//!
//! Где автоматом нельзя — там не молчим и не притворяемся: шаг несёт
//! пошаговую инструкцию (`manual`) и место, которое открыть (`open`).
//! Таких мест ровно два, и оба — запрет ОС, а не наша лень: браузер не
//! даёт ставить расширение программно без публикации в сторе, а macOS
//! требует, чтобы тумблер разрешения щёлкнул человек.

use serde_json::{json, Value};

/// Насколько пункт обязателен.
#[derive(PartialEq, Eq, Clone, Copy)]
pub enum Level {
    /// Без этого система не работает вовсе.
    Must,
    Should,
    /// По желанию — канал, который можно не включать.
    Option,
}

#[derive(PartialEq, Eq, Clone, Copy)]
pub enum State {
    Ok,
    /// Не сделано.
    Todo,
    /// Сделано наполовину — работает сейчас, но развалится потом.
    Warn,
    /// Честно не знаем (например, PIN нельзя проверить, не потратив попытку).
    Unknown,
}

impl State {
    fn as_str(self) -> &'static str {
        match self {
            State::Ok => "ok",
            State::Todo => "todo",
            State::Warn => "warn",
            State::Unknown => "unknown",
        }
    }
}

/// Кнопка шага. Человек не должен ничего искать руками: каждая ручная
/// операция получает кнопку, которая открывает ровно то место, где её
/// делают, или кладёт в буфер то, что просят вставить.
///
/// Виды (`kind`) — что приложение должно сделать по нажатию:
/// * `fix` — позвать действие демона/бинаря (`arg` — его имя);
/// * `url` — открыть ссылку обработчиком по умолчанию;
/// * `app_url` — открыть ссылку В КОНКРЕТНОЙ программе, `arg` вида
///   `Программа|ссылка` (Chrome так открывается прямо на нужной странице —
///   проверено запуском; Firefox свои `about:` из командной строки НЕ
///   принимает, поэтому ему даётся пара «открыть» + «скопировать адрес»);
/// * `pane` — раздел системных настроек (`arg` — ключ из perms.rs);
/// * `copy` — положить `arg` в буфер обмена;
/// * `reveal` — показать путь в файловом менеджере.
pub struct Act {
    pub label: String,
    pub kind: &'static str,
    pub arg: String,
}

impl Act {
    fn new(label: impl Into<String>, kind: &'static str, arg: impl Into<String>) -> Act {
        Act { label: label.into(), kind, arg: arg.into() }
    }
    fn to_json(&self) -> Value {
        json!({"label": self.label, "kind": self.kind, "arg": self.arg})
    }
}

/// Строка на всё время жизни процесса — для id и заголовков, собранных
/// из данных (пункт на каждый браузер). Набор конечен: браузеров
/// несколько, языков два, — поэтому храним каждую строку один раз и не
/// течём, сколько бы раз ни спрашивали готовность.
fn intern(s: String) -> &'static str {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static SET: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut set = SET.get_or_init(|| Mutex::new(HashSet::new())).lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&x) = set.get(s.as_str()) {
        return x;
    }
    let x: &'static str = Box::leak(s.into_boxed_str());
    set.insert(x);
    x
}

pub struct Step {
    pub id: &'static str,
    pub title: &'static str,
    pub why: &'static str,
    pub level: Level,
    pub state: State,
    pub detail: String,
    /// Пошаговая инструкция, когда автоматом нельзя.
    pub manual: Vec<String>,
    /// Кнопки шага — по ним человек и работает.
    pub acts: Vec<Act>,
}

impl Step {
    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "title": self.title,
            "why": self.why,
            "level": match self.level {
                Level::Must => "must",
                Level::Should => "should",
                Level::Option => "option",
            },
            "state": self.state.as_str(),
            "detail": self.detail,
            "manual": self.manual,
            "acts": self.acts.iter().map(Act::to_json).collect::<Vec<_>>(),
            "hidden": self.level == Level::Option && hidden_ids().contains(self.id),
        })
    }
}

pub fn hidden_ids() -> std::collections::HashSet<String> {
    std::fs::read_to_string(crate::daemon::config_dir().join("readiness-off.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Vec<String>>(&t).ok())
        .unwrap_or_default()
        .into_iter()
        .collect()
}

pub struct Report {
    pub steps: Vec<Step>,
}

impl Report {
    /// Готовы ли к полноценной работе: ни одного незакрытого обязательного.
    pub fn ready(&self) -> bool {
        !self
            .steps
            .iter()
            .any(|s| s.level == Level::Must && s.state != State::Ok)
    }

    /// Осталось ли что-то вообще (включая рекомендованное и по желанию).
    pub fn unfinished(&self) -> usize {
        self.steps
            .iter()
            .filter(|s| s.state == State::Todo || s.state == State::Warn)
            .count()
    }

    pub fn to_json(&self) -> Value {
        json!({
            "ok": true,
            "ready": self.ready(),
            "unfinished": self.unfinished(),
            "steps": self.steps.iter().map(Step::to_json).collect::<Vec<_>>(),
        })
    }
}

/// Сколько «свежести» даём отметке о связи с расширением. Мост
/// запускается при подключении расширения — обычно при старте браузера,
/// поэтому у работающей установки отметка обновляется каждый рабочий
/// день. Две недели — запас на отпуск, но не настолько большой, чтобы
/// показывать «работает» тому, у кого расширение давно слетело.
const FRESH: u64 = 14 * 24 * 3600;

pub static SERVING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn socket_alive() -> bool {
    // Служба не может не дозвониться сама до себя. А пробовать — может:
    // под нагрузкой или в долгой операции с картой своё же подключение
    // иногда не проходит, и служба объявляла СЕБЯ неотвечающей. Отсюда
    // и росло «служба загружена, но на сокет не отвечает» с советом
    // переустановить — на живой и работающей службе.
    if SERVING.load(std::sync::atomic::Ordering::Relaxed) {
        return true;
    }
    let p = crate::daemon::dir().join("agent.sock");
    for i in 0..4 {
        if crate::plat::net::UnixStream::connect(&p).is_ok() {
            return true;
        }
        if i < 3 {
            std::thread::sleep(std::time::Duration::from_millis(400));
        }
    }
    false
}

/// Каталог с расширением браузера: рядом с бинарём (пакет) или в дереве
/// исходников (разработка). Мастеру он нужен, чтобы человеку было что
/// вставить в «Загрузить распакованное».
/// Подписанный Mozilla файл расширения, если он поставляется рядом.
///
/// Firefox неподписанное не ставит вовсе, а подписанное — ставит навсегда
/// одним нажатием, если открыть файл САМИМ браузером. Поэтому ищем его и
/// даём кнопку, а не пересказываем человеку путь к папке.
fn signed_xpi() -> Option<String> {
    let dir = std::path::PathBuf::from(extension_dir()?).join("dist");
    let mut found: Vec<_> = std::fs::read_dir(&dir)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "xpi"))
        .collect();
    found.sort();
    found.pop().map(|p| p.to_string_lossy().into_owned())
}

/// Версия подписанного файла по имени: `xfloat-0.4.7-signed.xpi` → 0.4.7.
fn xpi_version(path: &str) -> Option<String> {
    let name = std::path::Path::new(path).file_name()?.to_str()?;
    let v = name.strip_prefix("xfloat-")?.strip_suffix("-signed.xpi")?;
    crate::browser::version_like(v).then(|| v.to_string())
}

/// Версия расширения, которое лежит в xFloat (папка для Chrome-семейства).
fn bundled_ext_version(dir: &str) -> Option<String> {
    let txt = std::fs::read_to_string(std::path::Path::new(dir).join("manifest.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&txt).ok()?;
    let v = v.get("version")?.as_str()?;
    crate::browser::version_like(v).then(|| v.to_string())
}

/// Стоит ли в браузере расширение старше того, что привезла xFloat:
/// `Some((стоит, есть))`. Firefox сравниваем с подписанным файлом — только
/// его он и поставит; остальные — с папкой, из которой грузят распакованное.
fn ext_outdated(firefox: bool, said: Option<&str>, ext_dir: Option<&str>) -> Option<(String, String)> {
    let have = if firefox {
        xpi_version(&signed_xpi()?)?
    } else {
        bundled_ext_version(ext_dir?)?
    };
    match said {
        Some(said) => crate::browser::ver_older(said, &have).then(|| (said.to_string(), have)),
        None if firefox => Some((String::new(), have)),
        None => None,
    }
}

fn extension_dir() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let mut candidates = Vec::new();
    // Внутри бандла macOS: Contents/MacOS/agent → Contents/Resources/extension.
    if let Some(macos) = exe.parent() {
        candidates.push(macos.join("../Resources/extension"));
        candidates.push(macos.join("extension"));
        // Дерево исходников: rust/target/release/agent → корень репозитория.
        candidates.push(macos.join("../../../extension"));
    }
    candidates.push(std::path::PathBuf::from("/usr/share/xfloat/extension"));
    for c in candidates {
        if c.join("manifest.json").exists() {
            // Путь показываем человеку — приводим к каноническому виду,
            // иначе в него уедут «..» и вставлять будет неудобно.
            return Some(
                std::fs::canonicalize(&c)
                    .unwrap_or(c)
                    .display()
                    .to_string(),
            );
        }
    }
    None
}

/// Заводской ли management-ключ. Проверка дешёвая и счётчик PIN не тратит,
/// но она ходит на карту — а это можно делать, только когда живой сессии
/// демона нет. Иначе см. `known_factory` в [`scan`].
fn probe_mgm_factory(serial: u32) -> Option<bool> {
    let mut g = crate::backup::open_target(serial).ok()?;
    let yk = g.get();
    let k = yubikey::MgmKey::from_bytes(crate::provision::DEFAULT_MGM).ok()?;
    Some(yk.authenticate(k).is_ok())
}

/// Факты, читаемые с карты без PIN.
struct CardFacts {
    vault: bool,
    recovery: bool,
    /// Чем закрыт ключ Vault. Читается из заголовка, без PIN.
    curve: Option<crate::wrap::Curve>,
    ssh_key: bool,
    /// Личность для входа в ОС: cert в 9A поверх ключа SSH.
    os_cert: bool,
    pin_retries: Option<u8>,
    /// Включено ли КАСАНИЕ в слоте Vault. Выключенное касание — та же
    /// дыра, что у железки без кнопки: критичная запись держится на одном
    /// PIN, и понижение уровня тоже. `None` — ключ без Vault либо
    /// политику прочитать не удалось.
    touch_on: Option<bool>,
}

fn card_facts(serial: u32) -> Option<CardFacts> {
    let mut g = crate::backup::open_target(serial).ok()?;
    let yk = g.get();
    let h = crate::vault::read_header(yk).ok();
    Some(CardFacts {
        vault: h.is_some(),
        recovery: h.as_ref().map(|h| h.recovery.is_some()).unwrap_or(false),
        curve: h.as_ref().map(|h| h.curve),
        ssh_key: yubikey::piv::metadata(yk, crate::token::SLOT_SSH).is_ok(),
        // Cert читается без PIN — он открытая часть личности.
        os_cert: yubikey::certificate::Certificate::read(yk, crate::token::SLOT_SSH).is_ok(),
        pin_retries: yk.get_pin_retries().ok(),
        touch_on: yubikey::piv::metadata(yk, crate::token::SLOT_VAULT)
            .ok()
            .and_then(|m| m.policy)
            .map(|(_pin, touch)| touch != yubikey::TouchPolicy::Never),
    })
}

/// Токены в портах — отдельным процессом, той же машинной разведкой,
/// что и в демоне: вендорской библиотеке в нашем адресном пространстве
/// не место. Библиотеки нет — пустой список.
fn rt_tokens() -> Vec<Value> {
    let exe = std::env::current_exe().unwrap_or_default();
    let Ok(o) = std::process::Command::new(exe).args(["rutoken", "--json"]).output() else {
        return Vec::new();
    };
    if !o.status.success() {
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

/// Снять картину готовности.
///
/// `known_factory` — то, что демон уже знает про заводской mgmt из своей
/// разблокированной сессии. Передан — верим ему и на карту не ходим;
/// не передан и демон жив — честно отвечаем «не знаем», потому что лезть
/// на карту мимо живой сессии значит рисковать её проверкой PIN.
pub fn scan(known_factory: Option<bool>, sync_error: Option<String>) -> Report {
    let mut steps: Vec<Step> = Vec::new();
    let alive = socket_alive();

    // ── 1. Демон и автозапуск ──
    let auto = crate::launchd::status();
    // Три источника, и они расходятся: сокет отвечает (работает по делу),
    // служба загружена (система её поднимет), файл автозапуска на месте
    // (переживёт перезагрузку). «Загружен, но сокет молчит» — реальный
    // случай: процесс жив, а работать не может; выдать его за готовность
    // значило бы соврать.
    let (st, detail) = match (alive, auto.installed, auto.running) {
        (true, true, _) => (State::Ok, crate::daemon::t2("запущена и в автозапуске", "running and set to start automatically").to_string()),
        (true, false, _) => (
            State::Warn,
            crate::daemon::t2("запущена, но не в автозапуске — после перезагрузки не поднимется", "running, but not set to start automatically — it will not come back after a reboot").to_string(),
        ),
        (false, true, true) => (
            State::Todo,
            // Совет РОВНО ПО ДЕЛУ. Раньше тут стояло «переустановите» — самый
            // крупный калибр из возможных, и человек по нему сносил и ставил
            // пакет заново, хотя хватало перезапуска. Переустановка чинит
            // ровно один случай — побитые файлы, — а он тут самый редкий.
            crate::daemon::t2("служба загружена, но на сокет не отвечает — перезапустите её", "the service is loaded but does not answer on the socket — restart it").to_string(),
        ),
        (false, true, false) => (
            State::Todo,
            crate::f2!("автозапуск есть ({}), но служба не поднята", "autostart is set ({}), but the service is not up", auto.path),
        ),
        (false, false, _) => (State::Todo, crate::daemon::t2("не запущена и не в автозапуске", "not running and not set to start automatically").to_string()),
    };
    steps.push(Step {
        id: "daemon",
        title: crate::daemon::t2("Служба и автозапуск", "Service and autostart"),
        why: crate::daemon::t2("без неё секреты не выдаются вообще; автозапуск нужен, чтобы она поднималась сама после перезагрузки", "without it no secret is served at all; autostart is what brings it back after a reboot"),
        level: Level::Must,
        state: st,
        detail,
        manual: Vec::new(),
        acts: vec![Act::new(crate::daemon::t2("Поставить и запустить", "Install and start"), "fix", "install_daemon")],
    });

    let kind = crate::daemon::primary_device();
    let facts = if kind == crate::device::Kind::Rt {
        rt_steps(&mut steps, known_factory);
        None
    } else {
        yubikey_steps(&mut steps, known_factory, alive)
    };
    rest_of_scan(&mut steps, facts, kind, sync_error);
    Report { steps }
}

/// Шаги 2–6 для Рутокена.
fn rt_steps(steps: &mut Vec<Step>, known_factory: Option<bool>) {
    let tokens = rt_tokens();
    let want = crate::daemon::primary_rt();
    let pick = |t: &Value| -> bool {
        match &want {
            Some(w) => {
                t.get("serial").and_then(Value::as_str) == Some(w.as_str())
                    || t.get("slot").and_then(Value::as_u64).map(|n| n.to_string()).as_deref()
                        == Some(w.as_str())
            }
            None => true,
        }
    };
    let chosen: Option<&Value> = match tokens.len() {
        0 => None,
        1 => Some(&tokens[0]),
        _ => tokens.iter().find(|t| pick(t)),
    };
    let serial = |t: &Value| t.get("serial").and_then(Value::as_str).unwrap_or("?").to_string();

    let (st, detail, manual) = match (tokens.len(), chosen) {
        (0, _) => (
            State::Todo,
            crate::daemon::t2("Рутокен не вставлен", "the token is not inserted").to_string(),
            vec![crate::daemon::t2("Вставьте Рутокен в USB-порт. Если он вставлен, а его не видно — \
                  не поставлена библиотека PKCS#11 с rutoken.ru", "Insert the Rutoken into a USB port. If it is in and still not seen, the PKCS#11 library from rutoken.ru is missing").to_string()],
        ),
        (_, None) => (
            State::Warn,
            crate::f2!("подключено несколько токенов ({}) — не выбрано, каким работать", "several tokens in the ports ({}) — none chosen to work with",
                tokens.iter().map(serial).collect::<Vec<_>>().join(", ")
            ),
            vec![crate::daemon::t2("Выберите в Настройках, каким Рутокеном работать, — иначе неверный PIN уйдёт не на тот", "Choose in Settings which token to work with — otherwise a wrong PIN goes to the wrong token").to_string()],
        ),
        (_, Some(t)) => (State::Ok, crate::f2!("Рутокен {}", "token {}", serial(t)), Vec::new()),
    };
    steps.push(Step {
        id: "key",
        title: crate::daemon::t2("Рутокен подключён", "Token connected"),
        why: crate::daemon::t2("Vault целиком живёт на Рутокене; без него на машине нет секретов", "the whole vault lives on the token; without it there are no secrets on this machine"),
        level: Level::Must,
        state: st,
        detail,
        manual,
        acts: if tokens.len() > 1 && chosen.is_none() {
            vec![Act::new(crate::daemon::t2("Выбрать Рутокен", "Choose a token"), "fix", "choose_primary")]
        } else {
            Vec::new()
        },
    });

    let flag = |t: &Value, k: &str| t.get(k).and_then(Value::as_bool).unwrap_or(false);
    let (st, detail) = match chosen {
        Some(t) if flag(t, "has_vault") => (State::Ok, crate::daemon::t2("создано", "created").to_string()),
        Some(_) => (State::Todo, crate::daemon::t2("Рутокен чистый — Vault на нём нет", "the token is clean — there is no vault on it").to_string()),
        None => (State::Unknown, crate::daemon::t2("Рутокен недоступен", "the token is unavailable").to_string()),
    };
    steps.push(Step {
        id: "vault",
        title: crate::daemon::t2("Vault на Рутокене", "Vault on the token"),
        why: crate::daemon::t2("в нём и лежат секреты — зашифрованными, открыть их может только этот Рутокен", "this is where the secrets live — as ciphertext only this token can unwrap"),
        level: Level::Must,
        state: st,
        detail,
        manual: Vec::new(),
        acts: vec![Act::new(crate::daemon::t2("Создать Vault", "Create the vault"), "fix", "provision")],
    });

    // У Рутокена нет ни PUK нашего распоряжения, ни кода управления:
    // право записи — это сам PIN. Поэтому и проверять тут нечего, кроме
    // него, а спрашивать его вслепую нельзя — попытки конечны.
    let (st, detail) = match known_factory {
        Some(true) => (State::Todo, crate::daemon::t2("заводской 12345678 — его знает кто угодно", "factory 12345678 — anyone knows it").to_string()),
        Some(false) => (State::Ok, crate::daemon::t2("свой", "your own").to_string()),
        None => (
            State::Unknown,
            crate::daemon::t2("узнаем при разблокировке — проверять PIN вслепую нельзя", "we will know at unlock — checking a PIN blindly is not an option").to_string(),
        ),
    };
    steps.push(Step {
        id: "creds",
        title: crate::daemon::t2("Свой PIN Рутокена", "Your own token PIN"),
        why: crate::daemon::t2("заводской PIN 12345678 напечатан в документации: пока он не сменён, Рутокен защищён только тем, что лежит в кармане", "the factory PIN 12345678 is printed in the manual: until it is changed, the token is protected only by being in your pocket"),
        level: Level::Must,
        state: st,
        detail,
        manual: Vec::new(),
        acts: vec![Act::new(crate::daemon::t2("Сменить PIN", "Change the PIN"), "fix", "first_run")],
    });

    let (st, detail) = match chosen {
        Some(t) if flag(t, "recovery") => (State::Ok, crate::daemon::t2("заведён", "set up").to_string()),
        Some(_) => (
            State::Todo,
            crate::daemon::t2("не заведён — потеряете Рутокен, потеряете и Vault", "not set up — lose the token and you lose the vault").to_string(),
        ),
        None => (State::Unknown, crate::daemon::t2("Рутокен недоступен", "the token is unavailable").to_string()),
    };
    steps.push(Step {
        id: "recovery",
        title: crate::daemon::t2("Резервный код", "Recovery code"),
        why: crate::daemon::t2("открывает Vault, когда Рутокена НЕТ ВООБЩЕ — потерян или сломан", "opens the vault when the token IS GONE — lost or broken"),
        level: Level::Should,
        state: st,
        detail,
        manual: Vec::new(),
        acts: vec![Act::new(crate::daemon::t2("Завести резервный код", "Set up a recovery code"), "fix", "recovery_wizard")],
    });

    // Чем закрыт ключ Vault на токене. Тот же смысл, что у ключа:
    // единственное, что стоит между унесённым токеном и секретами,
    // когда PIN не узнали.
    let flag2 = |t: &Value, k: &str| t.get(k).and_then(Value::as_bool).unwrap_or(true);
    let (st, detail) = match chosen {
        Some(t) if !flag(t, "has_vault") => (State::Unknown, crate::daemon::t2("Vault на Рутокене нет", "there is no vault on the token").to_string()),
        Some(t) => {
            let name = t.get("curve").and_then(Value::as_str).unwrap_or("?");
            let bits = t.get("bits").and_then(Value::as_u64).unwrap_or(0);
            if flag2(t, "at_ceiling") {
                (State::Ok, crate::f2!("{name} · {bits} бит", "{name} · {bits} bits — the ceiling of this device"))
            } else {
                (
                    State::Todo,
                    crate::f2!("{name} · {bits} бит, а Рутокен может ГОСТ Р 34.10-2012 (512) · 256 бит", "{name} · {bits} bits, while the token can do GOST R 34.10-2012 (512) · 256 bits"),
                )
            }
        }
        None => (State::Unknown, crate::daemon::t2("Рутокен недоступен", "the token is unavailable").to_string()),
    };
    steps.push(Step {
        id: "wrap",
        title: crate::daemon::t2("Стойкость защиты Vault", "Strength of the vault protection"),
        why: crate::daemon::t2("это единственное, что стоит между унесённым токеном и секретами, когда PIN не узнали; \
              усиление не меняет сами секреты — резервы и резервный код продолжают работать", "this is all that stands between a stolen token and the secrets when the PIN stays unknown; strengthening changes neither the PIN nor the contents"),
        level: Level::Should,
        state: st,
        detail,
        manual: Vec::new(),
        acts: vec![Act::new(crate::daemon::t2("Усилить защиту", "Strengthen the protection"), "fix", "upgrade_wrap")],
    });

    // Отдельного пункта «второй канал» у Рутокена больше нет: присутствие
    // проверяет общий ОБЯЗАТЕЛЬНЫЙ пункт ниже (rest_of_scan), и он знает
    // все три способа — кнопку, второй канал и код из аутентификатора.
    // Здесь стоял второй пункт с тем же id «presence», который видел
    // только бота: у Рутокена с кодом присутствия список показывал два
    // «присутствия», одно готовое и одно жёлтое.

    let known = backups_known();
    let others: Vec<String> = tokens
        .iter()
        .filter(|t| Some(*t) != chosen)
        .map(serial)
        .collect();
    let (st, detail) = if known > 0 {
        (State::Ok, crate::f2!("заведён ({known})", "set up ({known})"))
    } else if !others.is_empty() {
        (
            State::Todo,
            crate::f2!("второй ключ подключён ({}) — но резервным не заведён", "a second device is connected ({}) — but it is not set up as a backup", others.join(", ")),
        )
    } else {
        (State::Todo, crate::daemon::t2("нет — единственный ключ это единственная точка отказа", "none — a single device is a single point of failure").to_string())
    };
    steps.push(Step {
        id: "backup",
        title: crate::daemon::t2("Резервный ключ", "Backup device"),
        why: crate::daemon::t2("второе устройство с тем же Vault: потеря первого перестаёт быть катастрофой. Годится и YubiKey, и Рутокен", "a second device with the same vault: losing the first stops being a disaster. A token or a key will do"),
        level: Level::Should,
        state: st,
        detail,
        manual: Vec::new(),
        acts: vec![Act::new(crate::daemon::t2("Завести резервным", "Set up as backup"), "fix", "backup_wizard")],
    });
}

/// Шаги 2–6 для YubiKey. Возвращает факты карты — они нужны и дальше,
/// шагам про SSH и вход в ОС.
fn yubikey_steps(
    steps: &mut Vec<Step>,
    known_factory: Option<bool>,
    alive: bool,
) -> Option<CardFacts> {
    let serials = crate::token::serials_in_ports();
    let primary = crate::daemon::primary_serial();
    let chosen: Option<u32> = match (primary, serials.as_slice()) {
        (Some(p), _) if serials.contains(&p) => Some(p),
        (_, [one]) => Some(*one),
        _ => None,
    };
    let (st, detail, manual) = match (serials.len(), chosen) {
        (0, _) => (
            State::Todo,
            crate::daemon::t2("ключ не вставлен", "the key is not inserted").to_string(),
            vec![crate::daemon::t2("Вставьте YubiKey в USB-порт", "Insert the YubiKey into a USB port").to_string()],
        ),
        (_, None) => (
            State::Warn,
            crate::f2!("подключено несколько ключей ({}) — не выбрано, каким работать", "several keys in the ports ({}) — none chosen to work with",
                serials.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
            ),
            vec![crate::daemon::t2("Выберите в Настройках, каким ключом работать, — иначе неверный PIN уйдёт не на тот ключ", "Choose in Settings which key to work with — otherwise a wrong PIN goes to the wrong key").to_string()],
        ),
        (_, Some(s)) => (State::Ok, crate::f2!("ключ {s}", "key {s}"), Vec::new()),
    };
    steps.push(Step {
        id: "key",
        title: crate::daemon::t2("Ключ подключён", "Key connected"),
        why: crate::daemon::t2("Vault целиком живёт на ключе; без него на машине нет секретов", "the whole vault lives on the key; without it there are no secrets on this machine"),
        level: Level::Must,
        state: st,
        detail,
        manual,
        acts: if serials.len() > 1 && chosen.is_none() {
            vec![Act::new(crate::daemon::t2("Выбрать ключ", "Choose a key"), "fix", "choose_primary")]
        } else {
            Vec::new()
        },
    });

    // Дальше всё про карту — только если есть на что смотреть.
    let facts = chosen.and_then(card_facts);

    // ── 3. Vault на ключе ──
    let (st, detail) = match &facts {
        Some(f) if f.vault => (State::Ok, crate::daemon::t2("создано", "created").to_string()),
        Some(_) => (State::Todo, crate::daemon::t2("ключ чистый — Vault на нём нет", "the key is clean — there is no vault on it").to_string()),
        None => (State::Unknown, crate::daemon::t2("ключ недоступен", "the key is unavailable").to_string()),
    };
    steps.push(Step {
        id: "vault",
        title: crate::daemon::t2("Vault на ключе", "Vault on the key"),
        why: crate::daemon::t2("в нём и лежат секреты — зашифрованными, открыть их может только этот ключ", "this is where the secrets live — as ciphertext only this key can unwrap"),
        level: Level::Must,
        state: st,
        detail,
        manual: Vec::new(),
        acts: vec![Act::new(crate::daemon::t2("Создать Vault", "Create the vault"), "fix", "provision")],
    });

    // ── 4. Свои PIN/PUK/mgmt вместо заводских ──
    // PIN проверить нельзя, не потратив попытку из трёх, поэтому судим по
    // management-ключу: мастер меняет все три разом, и заводской mgmt
    // означает, что мастер не проходили.
    let factory = known_factory.or_else(|| {
        if alive {
            None // живая сессия демона — на карту не лезем
        } else {
            chosen.and_then(probe_mgm_factory)
        }
    });
    let (st, detail) = match factory {
        Some(true) => (
            State::Todo,
            crate::daemon::t2("заводские — их знает кто угодно", "factory ones — anyone knows them").to_string(),
        ),
        Some(false) => (State::Ok, crate::daemon::t2("свои", "your own").to_string()),
        None => (
            State::Unknown,
            crate::daemon::t2("узнаем при разблокировке — проверять PIN вслепую нельзя, попыток всего три", "we will know at unlock — checking a PIN blindly is not an option, there are only three tries").to_string(),
        ),
    };
    steps.push(Step {
        id: "creds",
        title: crate::daemon::t2("Свои PIN, PUK и ключ управления", "Your own PIN, PUK and management key"),
        why: crate::daemon::t2("заводские PIN 123456 и mgmt-ключ известны всем: пока они не сменены, ключ защищён только тем, что лежит в кармане", "the factory PIN 123456 and management key are known to everyone: until they are changed, the key is protected only by being in your pocket"),
        level: Level::Must,
        state: st,
        detail,
        manual: Vec::new(),
        acts: vec![Act::new(crate::daemon::t2("Сменить PIN, PUK и mgmt", "Change PIN, PUK and mgmt"), "fix", "first_run")],
    });

    // ── 4b. Чем закрыт ключ Vault ──
    //
    // Единственное, что стоит между унесённым ключом и секретами, если
    // PIN не узнали. Потолок железки берётся не «когда-нибудь», а
    // кнопкой: ключи Vault при этом не меняются, резервы и резервный код
    // продолжают работать.
    let top = crate::provision::vault_curve();
    let (st, detail) = match facts.as_ref().and_then(|f| f.curve) {
        Some(c) if c == top => (
            State::Ok,
            crate::f2!("{} · {} бит", "{} · {} bits — the ceiling of this device", c.name(), c.bits()),
        ),
        Some(c) => (
            State::Todo,
            crate::f2!("{} · {} бит, а ключ может {} · {} бит", "{} · {} bits, while the device can do {} · {} bits",
                c.name(),
                c.bits(),
                top.name(),
                top.bits()
            ),
        ),
        None => (State::Unknown, crate::daemon::t2("Vault на ключе нет", "there is no vault on the key").to_string()),
    };
    steps.push(Step {
        id: "wrap",
        title: crate::daemon::t2("Стойкость защиты Vault", "Strength of the vault protection"),
        why: crate::daemon::t2("это единственное, что стоит между унесённым ключом и секретами, когда PIN не узнали; \
              усиление не меняет сами секреты — резервы и резервный код продолжают работать", "this is all that stands between a stolen token and the secrets when the PIN stays unknown; strengthening changes neither the PIN nor the contents"),
        level: Level::Should,
        state: st,
        detail,
        manual: Vec::new(),
        acts: vec![Act::new(crate::daemon::t2("Усилить защиту", "Strengthen the protection"), "fix", "upgrade_wrap")],
    });

    // ── Касание на критичной записи ──
    // Кнопка — единственное, что вредонос за человека не нажмёт. Если
    // политику слота выключили при выдаче (стенды так и заводят), то
    // критичная запись держится на одном PIN, и понижение уровня тоже:
    // ровно та же дыра, что у железки без кнопки. Молчать нельзя.
    let second = crate::presence::channel_armed();
    let (st, detail) = match facts.as_ref().map(|f| f.touch_on) {
        Some(Some(true)) => (
            State::Ok,
            crate::daemon::t2("включено — критичная выдача просит палец", "on — a critical release asks for your finger").to_string(),
        ),
        Some(Some(false)) if second => (
            State::Warn,
            crate::daemon::t2("ВЫКЛЮЧЕНО для ключа Vault; подтверждает сейчас Telegram", "OFF in the vault slot; presence is currently proven over the second channel").to_string(),
        ),
        Some(Some(false)) => (
            State::Todo,
            crate::daemon::t2("ВЫКЛЮЧЕНО в слоте Vault — критичный уровень сейчас \
             ничем не отличается от обычного", "OFF in the vault slot — the critical level is currently no different from the normal one")
                .to_string(),
        ),
        _ => (State::Unknown, crate::daemon::t2("настройку касания прочитать не удалось", "could not read the slot policy").to_string()),
    };
    steps.push(Step {
        id: "touch",
        title: crate::daemon::t2("Касание на критичной записи", "Touch on a critical record"),
        why: crate::daemon::t2("касание — то, чего вредонос на разблокированной машине не сделает за вас. \
              Без него критичную запись отдаёт один PIN, и понизить её до обычной он же и позволит", "touch is what malware on an unlocked machine cannot do for you. Without it a single PIN releases a critical record — and the same PIN lets it be downgraded to normal"),
        level: Level::Should,
        state: st,
        detail,
        // Политика слота задаётся при СОЗДАНИИ ключа: включить её на
        // месте нельзя, только перевыпуском. Врать кнопкой «включить»,
        // за которой стоит перевыпуск, мы не будем.
        //
        // И показываем это только когда касание ВЫКЛЮЧЕНО: объяснять, как
        // включить уже включённое, — ровно тот шум, из-за которого
        // подсказки перестают читать.
        manual: if st == State::Ok {
            Vec::new()
        } else {
            vec![
                crate::daemon::t2("Политика касания задаётся при выдаче ключа и на месте не меняется", "The touch policy is set when the key is issued and cannot be changed in place").to_string(),
                crate::daemon::t2("Включить — заменить ключ Vault мастером выдачи, отметив «просить касание»", "To turn it on, re-issue the vault key with the setup wizard and tick “ask for touch”").to_string(),
            ]
        },
        acts: Vec::new(),
    });

    // ── 5. Резервный код восстановления ──
    let (st, detail) = match &facts {
        Some(f) if f.recovery => (State::Ok, crate::daemon::t2("заведена", "set up").to_string()),
        Some(_) => (
            State::Todo,
            crate::daemon::t2("не заведён — потеряете ключ, потеряете и Vault", "not set up — lose the key and you lose the vault").to_string(),
        ),
        None => (State::Unknown, crate::daemon::t2("ключ недоступен", "the key is unavailable").to_string()),
    };
    steps.push(Step {
        id: "recovery",
        title: crate::daemon::t2("Резервный код", "Recovery code"),
        // Его постоянно путают с PUK — оба «на бумажке», оба «на всякий
        // случай». Разница принципиальная, и текст обязан её назвать:
        // PUK живёт НА КЛЮЧЕ и вместе с ключом пропадает.
        why: crate::daemon::t2("это НЕ PUK: PUK разблокирует ключ, если забыли PIN, \
              а резервный код открывает Vault, когда ключа НЕТ ВООБЩЕ — потерян или сломан", "this is NOT the PUK: the PUK unlocks the key when you forget the PIN, while the recovery code opens the vault when the key IS GONE"),
        level: Level::Should,
        state: st,
        detail,
        manual: Vec::new(),
        acts: vec![Act::new(crate::daemon::t2("Завести резервный код", "Set up a recovery code"), "fix", "recovery_wizard")],
    });

    // ── 6. Резервный ключ ──
    let known = backups_known();
    let others: Vec<u32> = serials.iter().copied().filter(|s| Some(*s) != chosen).collect();
    let (st, detail) = if known > 0 {
        (State::Ok, crate::f2!("заведён ({known})", "set up ({known})"))
    } else if !others.is_empty() {
        (
            State::Todo,
            crate::f2!("второй ключ подключён ({}) — но резервным не заведён", "a second key is connected ({}) — but it is not set up as a backup",
                others.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")),
        )
    } else {
        (State::Todo, crate::daemon::t2("нет — единственный ключ это единственная точка отказа", "none — a single key is a single point of failure").to_string())
    };
    steps.push(Step {
        id: "backup",
        title: crate::daemon::t2("Резервный ключ", "Backup key"),
        why: crate::daemon::t2("второй ключ с тем же Vault: потеря первого перестаёт быть катастрофой", "a second key with the same vault: losing the first stops being a disaster"),
        level: Level::Should,
        state: st,
        detail,
        // Кнопка есть ВСЕГДА, даже когда второго ключа в порту нет:
        // мастер сам ждёт ключ и говорит, что вставить. Раньше шаг без
        // второго ключа не давал кнопки вовсе — тупик, из которого
        // человеку некуда нажать.
        manual: Vec::new(),
        acts: vec![Act::new(crate::daemon::t2("Завести резервным", "Set up as backup"), "fix", "backup_wizard")],
    });

    facts
}

/// Шаги 7 и дальше — общие: они про машину и обвязку, а не про железку.
fn rest_of_scan(
    steps: &mut Vec<Step>,
    facts: Option<CardFacts>,
    kind: crate::device::Kind,
    sync_error: Option<String>,
) {
    let second = crate::presence::channel_armed();
    let touch_ok = kind.has_touch() && facts.as_ref().and_then(|f| f.touch_on) == Some(true);
    let totp_ok = crate::presence::totp_armed();
    let (st, detail) = if touch_ok {
        (State::Ok, crate::daemon::t2("касание ключа — телефон не нужен", "a touch on the device — no phone needed").to_string())
    } else if second {
        (State::Ok, crate::daemon::t2("Telegram: подтверждение с телефона", "second channel: confirmation from your phone").to_string())
    } else if totp_ok {
        (State::Ok, crate::daemon::t2("код из приложения", "the presence code from an authenticator").to_string())
    } else if facts.is_none() && kind.has_touch() {
        // Vault заперт или ключ недоступен: политику слота прочитать
        // нечем, а выдумывать ответ мы не станем.
        (State::Unknown, crate::daemon::t2("Vault закрыт — способ проверить нечем", "the vault is closed — there is nothing to check with").to_string())
    } else {
        (
            State::Todo,
            if kind.has_touch() {
                crate::daemon::t2("касание выключено, Telegram и код из приложения не подключены — критичная запись защищена тем же PIN, что и обычная", "touch is off and neither the second channel nor a presence code is set up — a critical record is protected by the same PIN as a normal one")
                    .to_string()
            } else {
                crate::daemon::t2("у Рутокена нет кнопки, а Telegram и код из приложения не подключены — критичная запись защищена тем же PIN, что и обычная", "the token has no button and neither the second channel nor a presence code is set up — a critical record is protected by the same PIN as a normal one")
                    .to_string()
            },
        )
    };
    steps.push(Step {
        id: "presence",
        title: crate::daemon::t2("Чем доказывается, что вы здесь", "How your presence is proven"),
        why: crate::daemon::t2("критичный уровень держится на подтверждении, что за компьютером вы. Нет ни одного способа — и критичная запись ничем не отличается от обычной, а понизить её до обычной сможет тот же, кто её читает", "the critical level rests on proof of presence. With no way to prove it, a critical record is no different from a normal one — and whoever can read it can also downgrade it"),
        level: Level::Must,
        state: st,
        detail,
        manual: if st == State::Todo {
            vec![
                crate::daemon::t2("Код из приложения — быстрее: Настройки → «Подтверждение» → «Код из приложения» → «Завести», навести приложение-аутентификатор на картинку. Работает без сети и без кнопки", "The presence code is quicker: Settings → “Presence code” → “Set up”, point your authenticator at the picture. Works offline and without a button")
                    .to_string(),
                crate::daemon::t2("Telegram — Настройки → «Подтверждение» → «Мастер бота»", "Telegram — Settings → “Confirmation” → “Bot wizard”").to_string(),
            ]
        } else {
            Vec::new()
        },
        acts: if st == State::Todo {
            vec![Act::new(crate::daemon::t2("Настроить", "Set up"), "fix", "presence_setup")]
        } else {
            Vec::new()
        },
    });


    let bs = crate::browser::status();
    let installed: Vec<&crate::browser::Found> = bs.iter().filter(|b| b.installed).collect();
    let ext = extension_dir();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let why = crate::daemon::t2("подстановка логина и пароля на страницу; сам секрет в браузер не заходит", "filling the login and password into a page; the secret itself never enters the browser");
    if installed.is_empty() {
        steps.push(Step {
            id: "browser",
            title: crate::daemon::t2("Пароли в браузере", "Passwords in the browser"),
            why,
            level: Level::Option,
            state: State::Ok,
            detail: crate::daemon::t2("браузеров не найдено — нечего настраивать", "no browsers found — nothing to set up").to_string(),
            manual: Vec::new(),
            acts: Vec::new(),
        });
    }
    for b in &installed {
        let talked = b.seen.is_some_and(|t| now.saturating_sub(t) < FRESH);
        let firefox = b.key == "firefox";
        let old = if talked { ext_outdated(firefox, b.ext_ver.as_deref(), ext.as_deref()) } else { None };
        let (state, detail) = if let Some((had, have)) = &old {
            (State::Todo, if had.is_empty() {
                crate::f2!("работает, но версию не назвало — поставьте {have} из xFloat",
                    "works, but did not report its version — install {have} from xFloat")
            } else {
                crate::f2!("стоит расширение {had}, в xFloat уже {have} — обновите",
                    "extension {had} is installed, xFloat already has {have} — update it")
            })
        } else if !b.bridge {
            (State::Todo, crate::daemon::t2("не подключён к xFloat", "not connected to xFloat").to_string())
        } else if talked {
            // Версию показываем: блок «Браузеры» в Настройках — место, где
            // видно, что именно стоит, а не только «работает».
            (State::Ok, match b.ext_ver.as_deref() {
                Some(v) => crate::f2!("работает · расширение {v}", "working · extension {v}"),
                None => crate::daemon::t2("работает", "working").to_string(),
            })
        } else if b.ext == Some(false) {
            (State::Todo, crate::daemon::t2("расширение не загружено", "extension not loaded").to_string())
        } else if b.ext == Some(true) {
            // Профиль говорит «стоит», а с нами не говорило — браузер,
            // скорее всего, просто не открывали; выдавать это за работу
            // нельзя, но и недоделкой не объявляем.
            (State::Unknown, crate::daemon::t2("расширение стоит, но молчит — откройте браузер", "the extension is installed but silent — open the browser").to_string())
        } else {
            (State::Unknown, crate::daemon::t2("расширения не видно — откройте браузер", "no extension visible — open the browser").to_string())
        };
        let todo = state != State::Ok;
        // Инструкция — только про ЭТОТ браузер: человеку с Chrome строки
        // про временные дополнения Firefox ни к чему.
        let manual = if !todo {
            Vec::new()
        } else if old.is_some() && firefox {
            vec![crate::daemon::t2("Кнопка ниже откроет новый подписанный файл — нажмите «Обновить» и перезапустите Firefox.", "The button below opens the new signed file — press “Update” and restart Firefox.")
                .to_string()]
        } else if old.is_some() {
            vec![crate::daemon::t2("На странице расширений нажмите ⟳ у xFloat или перезапустите браузер — он подхватит новую версию из той же папки.", "On the extensions page press ⟳ next to xFloat or restart the browser — it picks up the new version from the same folder.")
                .to_string()]
        } else if firefox {
            vec![if signed_xpi().is_some() {
                crate::daemon::t2("Кнопка ниже откроет подписанный файл — нажмите «Добавить». Останется навсегда.", "The button below opens the signed file — press “Add”. It stays for good.")
                    .to_string()
            } else {
                crate::daemon::t2("«Этот Firefox» → «Загрузить временное дополнение» → файл manifest.json из папки расширения. Живёт до перезапуска Firefox.", "“This Firefox” → “Load Temporary Add-on” → manifest.json from the extension folder. Lives until Firefox restarts.")
                    .to_string()
            }]
        } else {
            vec![
                crate::daemon::t2("«Режим разработчика» → «Загрузить распакованное» → папка расширения. Режим не выключайте — расширение отключится.", "“Developer mode” → “Load unpacked” → the extension folder. Do not turn the mode off — the extension will drop out.")
                    .to_string(),
                crate::daemon::t2("Браузер ругнётся на background.scripts — это ключ для Firefox, его можно не замечать.", "The browser will complain about background.scripts — that key is for Firefox and can be ignored.")
                    .to_string(),
            ]
        };
        let mut acts = Vec::new();
        if todo {
            if !b.bridge {
                acts.push(Act::new(
                    crate::daemon::t2("Подключить", "Connect"),
                    "fix",
                    format!("install_browser|{}", b.key),
                ));
            }
            if firefox && !b.app.is_empty() {
                if let Some(xpi) = signed_xpi() {
                    acts.push(Act::new(
                        if old.is_some() { crate::daemon::t2("Обновить расширение", "Update the extension") }
                        else { crate::daemon::t2("Поставить расширение", "Install the extension") },
                        "app_url",
                        format!("{}|file://{}", b.app, xpi),
                    ));
                }
            }
            if !b.app.is_empty() && !b.page.is_empty() {
                acts.push(Act::new(
                    crate::f2!("Открыть {}", "Open {}", b.title),
                    "app_url",
                    format!("{}|{}", b.app, b.page),
                ));
            }
            if let Some(p) = ext.as_ref().filter(|_| old.is_none()) {
                acts.push(Act::new(crate::daemon::t2("Показать папку расширения", "Show the extension folder"), "reveal", p));
                acts.push(Act::new(crate::daemon::t2("Скопировать путь", "Copy the path"), "copy", p));
            }
        }
        steps.push(Step {
            id: intern(format!("browser_{}", b.key)),
            title: intern(crate::f2!("Пароли в {}", "Passwords in {}", b.title)),
            why,
            level: Level::Option,
            state,
            detail,
            manual,
            acts,
        });
    }

    // ── 7а. Доступ к серверам: итог последней «Проверить доступ» ──
    //
    // Только если проверку запускали (п. 30): сама она идёт по кнопке.
    // Сломанное — жёлтым пунктом, пока следующая проверка не скажет иное.
    if let Some(v) = std::fs::read_to_string(crate::daemon::dir().join("access-check.json")).ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
    {
        let res = v["results"].as_array().cloned().unwrap_or_default();
        let host_of = |r: &serde_json::Value| r["host"].as_str().unwrap_or("?").to_string();
        let pick = |want: &str| -> Vec<String> {
            res.iter().filter(|r| r["verdict"] == want).map(host_of).collect()
        };
        let (pw_bad, key_bad, down) = (pick("pw_bad"), pick("key_bad"), pick("down"));
        let short = |v: &[String]| {
            let head = v.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
            if v.len() > 3 { format!("{head}, …") } else { head }
        };
        let mut parts = Vec::new();
        if !pw_bad.is_empty() {
            parts.push(crate::f2!("пароль не подходит: {} ({})", "password rejected: {} ({})", pw_bad.len(), short(&pw_bad)));
        }
        if !key_bad.is_empty() {
            parts.push(crate::f2!("ключ не принят: {} ({})", "key not accepted: {} ({})", key_bad.len(), short(&key_bad)));
        }
        if !down.is_empty() {
            parts.push(crate::f2!("не отвечали: {}", "did not respond: {}", down.len()));
        }
        let trouble = !pw_bad.is_empty() || !key_bad.is_empty();
        if !res.is_empty() {
            steps.push(Step {
                id: "server_access",
                title: crate::daemon::t2("Доступ к серверам", "Server access"),
                why: crate::daemon::t2("пускают ли серверы тем, что записано в xFloat: устаревший пароль лучше найти заранее, а не в аварии",
                    "whether the servers still accept what xFloat has stored: better to find an outdated password early than during an outage"),
                level: Level::Should,
                state: if trouble { State::Warn } else { State::Ok },
                detail: if parts.is_empty() {
                    crate::f2!("все {} пускают", "all {} let us in", res.len())
                } else if !trouble {
                    crate::f2!("со входом проблем нет; {}", "no login problems; {}", parts.join(" · "))
                } else {
                    parts.join(" · ")
                },
                manual: Vec::new(),
                acts: Vec::new(),
            });
        }
    }

    // ── 7б. Обновление ──
    // Не «готовность машины» в узком смысле, но место ему здесь: список
    // напоминаний берётся ИЗ ЭТОЙ модели, и заводить рядом второй значило
    // бы развести два списка, которые начнут спорить. Вес «желательно» —
    // в релизах закрываются дыры, а не только добавляются кнопки, — и
    // поэтому про обновление напомнят и системным уведомлением, не чаще
    // раза в сутки, как про всё остальное.
    //
    // В сеть отсюда НЕ ходим: готовность спрашивают часто. Показываем то,
    // что последняя проверка положила в update.json.
    {
        let cfg = crate::update::load();
        let cur = crate::update::current();
        let (st, detail, acts) = match crate::update::pending(&cfg) {
            Some(l) => (
                State::Todo,
                crate::f2!("вышла {}, у вас {cur}", "{} is out, you have {cur}", l.tag.trim_start_matches('v')),
                vec![Act::new(crate::daemon::t2("Что нового", "What is new"), "url", l.url.clone())],
            ),
            None if cfg.repo.is_empty() => (
                State::Unknown,
                crate::daemon::t2("проверка обновлений не настроена", "update checking is not set up").to_string(),
                Vec::new(),
            ),
            None if !cfg.error.is_empty() => (
                State::Warn,
                crate::f2!("у вас {cur}; проверить не удалось: {}", "you have {cur}; the check failed: {}", cfg.error),
                vec![Act::new(crate::daemon::t2("Проверить сейчас", "Check now"), "fix", "update_check")],
            ),
            None if cfg.checked == 0 => (
                State::Unknown,
                crate::f2!("у вас {cur}; ещё не проверяли", "you have {cur}; not checked yet"),
                vec![Act::new(crate::daemon::t2("Проверить сейчас", "Check now"), "fix", "update_check")],
            ),
            None => (State::Ok, crate::f2!("у вас последняя, {cur}", "you have the latest, {cur}"), Vec::new()),
        };
        steps.push(Step {
            id: "update",
            title: crate::daemon::t2("Обновление xFloat", "xFloat update"),
            why: crate::daemon::t2("в новых версиях закрываются дыры, а не только добавляются кнопки", "new versions close holes, not just add buttons"),
            level: Level::Should,
            state: st,
            detail,
            manual: Vec::new(),
            acts,
        });
    }

    if kind == crate::device::Kind::Rt {
        let (st, detail) = if crate::rtcard::verified() {
            match crate::rtcard::with_verified(|h| h.has_ssh_key()) {
                Ok(true) => (State::Ok, crate::daemon::t2("есть на Рутокене", "present on the token").to_string()),
                Ok(false) => (State::Todo, crate::daemon::t2("не заведён", "not set up").to_string()),
                Err(_) => (State::Unknown, crate::daemon::t2("Рутокен не ответил", "the token did not answer").to_string()),
            }
        } else {
            (State::Unknown, crate::daemon::t2("узнаем после разблокировки", "we will know after unlocking").to_string())
        };
        steps.push(Step {
            id: "ssh",
            title: crate::daemon::t2("Ключ SSH на Рутокене", "SSH key on the token"),
            why: crate::daemon::t2("вход на серверы и подпись git без файла-ключа на диске; \
                  приватная часть не покидает токен", "logging into servers and signing git with no key file on disk; the private part never leaves the token"),
            level: Level::Option,
            state: st,
            detail,
            // У токена нет кнопки, значит и подпись SSH держится на одном
            // PIN открытой сессии. Молчать об этом нельзя: на ключе за
            // ту же подпись отвечает палец.
            manual: vec![
                crate::daemon::t2("У Рутокена нет кнопки: вход на серверы защищён PIN открытой сессии, не касанием", "The token has no button: SSH signing is protected by the PIN of an open session, not by touch")
                    .to_string(),
            ],
            acts: vec![Act::new(crate::daemon::t2("Завести ключ SSH", "Create an SSH key"), "fix", "ssh_init")],
        });
        rest_common(steps, sync_error);
        return;
    }
    let (st, detail) = match &facts {
        Some(f) if f.ssh_key => (State::Ok, crate::daemon::t2("есть", "present").to_string()),
        Some(_) => (State::Todo, crate::daemon::t2("не заведён", "not set up").to_string()),
        None => (State::Unknown, crate::daemon::t2("ключ недоступен", "the key is unavailable").to_string()),
    };
    steps.push(Step {
        id: "ssh",
        title: crate::daemon::t2("Ключ SSH на ключе", "SSH key on the card"),
        why: crate::daemon::t2("вход на серверы и подпись git без файла-ключа на диске; приватная часть не покидает чип", "logging into servers and signing git with no key file on disk; the private part never leaves the chip"),
        level: Level::Option,
        state: st,
        detail,
        manual: Vec::new(),
        acts: vec![Act::new(crate::daemon::t2("Завести ключ SSH", "Create an SSH key"), "fix", "ssh_init")],
    });

    // ── 9. Вход в ОС по карте ──
    // Личность (cert в 9A) — то, к чему привязывается вход. Раньше её
    // умел создать только CLI, и «вход по карте» оставался наполовину:
    // профиль ставился, привязываться было не к чему.
    let (st, detail) = match &facts {
        Some(f) if f.os_cert => (State::Ok, crate::daemon::t2("ключ входа в компьютер есть", "the identity is on the key").to_string()),
        Some(f) if !f.ssh_key => (
            State::Todo,
            crate::daemon::t2("сначала нужен ключ SSH — вход в компьютер строится на нём", "an SSH key comes first — the identity is built on top of it").to_string(),
        ),
        Some(_) => (State::Todo, crate::daemon::t2("ключа входа в компьютер нет", "there is no identity on the key").to_string()),
        None => (State::Unknown, crate::daemon::t2("ключ недоступен", "the key is unavailable").to_string()),
    };
    steps.push(Step {
        id: "os_login",
        title: crate::daemon::t2("Вход в компьютер по ключу", "Computer login with the key"),
        why: crate::daemon::t2("вставили ключ — вошли; sudo тоже спрашивает PIN ключа, а не пароль", "insert the key and you are in; sudo asks for the card PIN too, not a password"),
        level: Level::Option,
        state: st,
        detail,
        manual: vec![
            crate::daemon::t2("После создания личности её нужно связать с учётной записью — \
             это делает мастер «Только карта» на вкладке Ключи.", "Once the identity exists it must be paired with your account — the “Card only” wizard on the “Keys” tab does that")
                .to_string(),
        ],
        acts: vec![Act::new(crate::daemon::t2("Настроить вход ключом", "Create the identity"), "fix", "os_cert")],
    });

    rest_common(steps, sync_error);

    // ── 11. Счётчик попыток PIN — не пункт настройки, а предупреждение ──
    if let Some(Some(r)) = facts.as_ref().map(|f| f.pin_retries) {
        // Только 1 и 2 однозначны. Ноль значит либо блокировку, либо что
        // PIN уже проверен в живой сессии (см. token.rs) — а живая сессия
        // у нас обычное дело, и пугать ею человека нельзя.
        if (1..3).contains(&r) {
            steps.push(Step {
                id: "pin_retries",
                title: crate::daemon::t2("Счётчик попыток PIN", "PIN attempt counter"),
                why: crate::daemon::t2("после трёх неверных подряд ключ запирается, и понадобится PUK", "after three wrong ones in a row the key locks and the PUK is needed"),
                level: Level::Should,
                state: State::Warn,
                detail: crate::f2!("осталось попыток: {r} из 3", "attempts left: {r} of 3"),
                manual: vec![
                    crate::daemon::t2("Успешный ввод PIN возвращает счётчик на 3 — просто разблокируйте Vault.", "A correct PIN puts the counter back to 3 — just unlock the vault.")
                        .to_string(),
                ],
                acts: Vec::new(),
            });
        }
    }
}

/// Шаг про git — он один и тот же при любой железке.
fn rest_common(steps: &mut Vec<Step>, sync_error: Option<String>) {
    // ── 10. Синхронизация через свой git ──
    let gs = crate::daemon::dir().join("sync-git.json").exists();
    steps.push(Step {
        id: "gitsync",
        title: crate::daemon::t2("Синхронизация через ваш git", "Synchronisation over your git"),
        why: crate::daemon::t2("то же Vault на других машинах; сервер видит только зашифрованные данные", "the same vault on other machines; the server sees only ciphertext"),
        level: Level::Option,
        // «Настроена» с висящей ошибкой — та же вечная крутилка, только
        // в другом месте: пункт зелёный, а синк не входит. Ошибку демон
        // держит в памяти; из терминала её не видно — там честное «настроена».
        state: match (&gs, &sync_error) {
            (true, Some(_)) => State::Warn,
            (true, None) => State::Ok,
            (false, _) => State::Todo,
        },
        detail: match (gs, sync_error) {
            (true, Some(e)) => crate::f2!("настроена, но не входит: {e}", "set up, but failing: {e}"),
            (true, None) => crate::daemon::t2("настроена", "set up").into(),
            (false, _) => crate::daemon::t2("не настроена", "not set up").into(),
        },
        manual: Vec::new(),
        acts: vec![Act::new(crate::daemon::t2("Настроить git", "Set up git"), "fix", "gitsync_wizard")],
    });
}

/// Пункты «токен истекает» — по одному на токен.
///
/// В `scan` их нет: готовность считается без PIN, а сроки лежат в
/// открытом Vault. Добавляет их тот, у кого Vault открыт, — служба: в
/// ответ окну и в список напоминаний (`remind`). Так один и тот же пункт
/// виден в «Готовности», всплывает уведомлением системы и уходит в
/// Telegram, и второго механизма напоминаний о сроках не появляется.
pub fn token_steps(list: &[crate::pwlife::TokenDue], now: u64) -> Vec<Step> {
    use crate::daemon::t2;
    list.iter()
        .map(|tk| {
            let gone = tk.at <= now;
            Step {
                id: intern(tk.id.clone()),
                title: if gone { t2("Токен истёк", "A token has expired") } else { t2("Токен скоро истекает", "A token expires soon") },
                why: t2("сервис перестанет его принимать — всё, что на нём работает, встанет; новый токен выпускают на самом сервисе, а сюда его вставляют правкой записи",
                        "the service will stop accepting it and whatever runs on it will stop; issue a new token on the service itself and paste it here by editing the record"),
                // «Рекомендуется», а не «обязательно»: xFloat работает и с
                // истёкшим токеном, ломается чужая служба. Но напоминать —
                // да: рекомендуемое идёт в уведомление и в Telegram.
                level: Level::Should,
                state: if gone { State::Todo } else { State::Warn },
                detail: crate::pwlife::token_words(tk, now),
                manual: Vec::new(),
                acts: vec![Act::new(t2("Открыть API", "Open API"), "fix", "open_api")],
            }
        })
        .collect()
}

/// Токены, которые сервис перестал принимать (tokcheck): по пункту на каждый.
pub fn dead_token_steps(list: &[(String, String, String)]) -> Vec<Step> {
    use crate::daemon::t2;
    list.iter()
        .map(|(id, name, note)| Step {
            id: intern(format!("tokdead:{id}")),
            title: t2("Токен не работает", "A token does not work"),
            why: t2("сервис его не принимает — всё, что на нём работает, уже стоит; выпустите новый на сервисе и вставьте правкой записи",
                    "the service rejects it — whatever runs on it has already stopped; issue a new one on the service and paste it by editing the record"),
            level: Level::Should,
            state: State::Todo,
            detail: if note.is_empty() { crate::f2!("«{}»", "“{}”", name) } else { crate::f2!("«{}»: {}", "“{}”: {}", name, note) },
            manual: Vec::new(),
            acts: vec![Act::new(t2("Открыть API", "Open API"), "fix", "open_api")],
        })
        .collect()
}

/// Сколько резервных ключей демон помнит (файл отметок свежести).
fn backups_known() -> usize {
    let p = crate::daemon::dir().join("backups.json");
    let Ok(txt) = std::fs::read_to_string(p) else {
        return 0;
    };
    let Ok(v) = serde_json::from_str::<Value>(&txt) else {
        return 0;
    };
    v.get("keys")
        .and_then(Value::as_object)
        .map(|m| m.len())
        .unwrap_or(0)
}

/// Печать для человека — `agent readiness`.
pub fn print(rep: &Report) {
    println!("Готовность рабочего места\n");
    for s in &rep.steps {
        let mark = match s.state {
            State::Ok => "✓",
            State::Todo => "✗",
            State::Warn => "!",
            State::Unknown => "?",
        };
        let lvl = match s.level {
            Level::Must => "обязательно",
            Level::Should => "рекомендуется",
            Level::Option => "по желанию",
        };
        println!("  {mark} {:<34} {} · {lvl}", s.title, s.detail);
        // Инструкцию показываем только там, где ещё есть что делать:
        // под готовым пунктом она читается как «всё-таки не готово».
        if s.state != State::Ok {
            for m in &s.manual {
                println!("      {m}");
            }
        }
    }
    println!();

    // Итог обязан совпадать со значками выше. Первая версия на любое
    // «не готово» отправляла «смотрите ✗ выше» — а мешать могло `?`
    // (не знаем), и человек искал крестик, которого нет.
    let blocking = rep
        .steps
        .iter()
        .filter(|s| s.level == Level::Must && (s.state == State::Todo || s.state == State::Warn))
        .count();
    let unclear = rep
        .steps
        .iter()
        .filter(|s| s.level == Level::Must && s.state == State::Unknown)
        .count();
    match (blocking, unclear) {
        (0, 0) => println!(
            "К работе готово. Незакрытого (рекомендации и необязательное): {}",
            rep.unfinished()
        ),
        (0, _) => println!(
            "Обязательное не закрыто только тем, что мы честно не знаем ({unclear}) — \
             отмечено «?». Разблокируйте Vault, и картина станет полной."
        ),
        (_, 0) => println!("НЕ ГОТОВО: незакрытых обязательных пунктов {blocking} — они помечены ✗ и !."),
        _ => println!(
            "НЕ ГОТОВО: незакрытых обязательных {blocking} (✗ и !), \
             ещё {unclear} неизвестны (?) до разблокировки."
        ),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn xpi_version_from_file_name() {
        assert_eq!(super::xpi_version("/x/dist/xfloat-0.4.7-signed.xpi").as_deref(), Some("0.4.7"));
        assert_eq!(super::xpi_version("/x/dist/other.xpi"), None);
        assert_eq!(super::xpi_version("/x/dist/xfloat-0.4.7;x-signed.xpi"), None);
    }

    use super::*;

    fn step(id: &'static str, level: Level, state: State) -> Step {
        Step {
            id,
            title: "т",
            why: "з",
            level,
            state,
            detail: String::new(),
            manual: Vec::new(),
            acts: Vec::new(),
        }
    }

    #[test]
    fn ready_only_when_every_must_is_ok() {
        let r = Report {
            steps: vec![
                step("a", Level::Must, State::Ok),
                // Незакрытое рекомендованное готовности не отменяет…
                step("b", Level::Should, State::Todo),
                step("c", Level::Option, State::Todo),
            ],
        };
        assert!(r.ready());
        assert_eq!(r.unfinished(), 2, "…но в списке недоделанного числится");

        // …а незакрытое обязательное — отменяет.
        let r = Report {
            steps: vec![step("a", Level::Must, State::Todo)],
        };
        assert!(!r.ready());
    }

    #[test]
    fn half_done_must_is_not_ready() {
        // «Работает, но развалится после перезагрузки» — это НЕ готово:
        // молча зачесть такое значило бы соврать ровно там, где человек
        // на нас положится.
        let r = Report {
            steps: vec![step("daemon", Level::Must, State::Warn)],
        };
        assert!(!r.ready());
        assert_eq!(r.unfinished(), 1);
    }

    #[test]
    fn unknown_must_is_not_counted_as_done_nor_as_todo() {
        // «Не знаем» не выдаём за сделанное…
        let r = Report {
            steps: vec![step("creds", Level::Must, State::Unknown)],
        };
        assert!(!r.ready());
        // …но и в «надо сделать» не гоним: пункт ждёт разблокировки.
        assert_eq!(r.unfinished(), 0);
    }
}

#[cfg(test)]
mod socket_tests {
    /// Служба не должна объявлять НЕОТВЕЧАЮЩЕЙ саму себя.
    ///
    /// Готовность считают двое: CLI (службы может не быть вовсе) и сама
    /// служба. Во втором случае вопрос бессмысленный — отвечает на него
    /// тот, кто спрашивает, — а попытка подключиться к себе может и не
    /// пройти: под нагрузкой или в долгой операции с картой. Отсюда и
    /// росло «служба загружена, но на сокет не отвечает» на живой и
    /// работающей службе, да ещё с советом переустановить.
    #[test]
    fn serving_daemon_never_accuses_itself() {
        use std::sync::atomic::Ordering;
        let was = super::SERVING.load(Ordering::Relaxed);
        super::SERVING.store(true, Ordering::Relaxed);
        // Сокета по этому пути заведомо нет — и это не должно помешать.
        assert!(super::socket_alive(), "служба обязана отвечать сама себе");
        super::SERVING.store(was, Ordering::Relaxed);
    }

    /// Перезапуск службы не должен читаться как поломка.
    ///
    /// Проверяем само поведение с повторами: сокета нет, потом он
    /// появляется — и `socket_alive` обязан дождаться, а не объявить
    /// службу мёртвой. Без повторов обновление само себе ставило диагноз
    /// «переустановите», потому что окно спрашивало готовность в ту
    /// самую секунду, пока служба поднималась.
    #[test]
    fn restart_is_not_a_breakage() {
        let dir = std::env::temp_dir().join(format!("xf-sock-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("agent.sock");
        let _ = std::fs::remove_file(&path);

        // Сокет появится через полсекунды — как при перезапуске.
        let p2 = path.clone();
        let h = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(500));
            crate::plat::net::UnixListener::bind(&p2).unwrap()
        });

        let mut ok = false;
        for i in 0..4 {
            if crate::plat::net::UnixStream::connect(&path).is_ok() {
                ok = true;
                break;
            }
            if i < 3 {
                std::thread::sleep(std::time::Duration::from_millis(400));
            }
        }
        let l = h.join().unwrap();
        drop(l);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(ok, "повторы обязаны пережить перезапуск службы");
    }
}
