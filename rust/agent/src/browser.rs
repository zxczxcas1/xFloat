//! Установка моста для браузеров: манифесты native messaging.
//!
//! Манифест говорит браузеру, какой бинарь запускать для расширения и
//! какому расширению это позволено. Кладётся в каталог браузера, путь
//! у каждого свой. Safari манифестов не читает вовсе — там мост живёт
//! внутри приложения-обёртки, см. safari/README.
//!
//! Chrome и Firefox ставятся всегда (создаём каталог), остальные —
//! только если браузер реально установлен (probe-каталог существует):
//! мусорить манифестами под неустановленные браузеры не надо.
//!
//! Flatpak-браузеры живут в песочнице и чужой бинарь запускать не могут.
//! Обход штатный: манифест указывает на скрипт-обёртку ВНУТРИ песочницы,
//! а она просит хост запустить настоящий мост через flatpak-spawn.
//! Песочнице для этого нужен доступ к порталу — команда печатается.
//! Firefox из Flatpak идёт другим путём: портал WebExtensions читает
//! ОБЫЧНЫЙ хостовый ~/.mozilla — отдельного манифеста ему не нужно.

use crate::daemon::t2;
use anyhow::{bail, Context, Result};
use std::path::PathBuf;

/// Имя хоста. Дефисы в именах хостов ЗАПРЕЩЕНЫ (Chrome: [a-z0-9._]+),
/// поэтому здесь codenox и подчёркивание, а не code-nox, как в launchd.
pub const HOST: &str = "com.codenox.secrets_yubikey";

/// ID расширения в Chrome. Стабилен, потому что в manifest.json вшит
/// открытый ключ ("key"): ID — первые 16 байт SHA-256 от него в буквах
/// a…p. Приватная половина пары удалена: она нужна только для упаковки
/// .crx, которой мы не пользуемся.
pub const CHROME_ID: &str = "bpkiccmlnjdkienbohljckichccjfpnf";
/// ID в Firefox — из browser_specific_settings.gecko.id манифеста.
pub const GECKO_ID: &str = "secrets-yubikey@xfloat.example";

fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_default())
}

struct Browser {
    key: &'static str,
    title: &'static str,
    dir: &'static str,
    /// Chrome и Firefox называют поле со списком разрешённых по-разному
    /// и ждут разного формата: origin с ID против просто ID.
    chrome_style: bool,
    /// Ставить только если этот каталог существует (браузер установлен).
    /// Пусто — ставить всегда.
    probe: &'static str,
    /// Flatpak: манифест указывает на обёртку с flatpak-spawn;
    /// значение — ID песочницы для подсказки про права.
    #[cfg_attr(windows, allow(dead_code))]
    flatpak: &'static str,
}

const fn b(
    key: &'static str,
    title: &'static str,
    dir: &'static str,
    chrome_style: bool,
    probe: &'static str,
    flatpak: &'static str,
) -> Browser {
    Browser { key, title, dir, chrome_style, probe, flatpak }
}

/// Что известно про браузер: стоит ли он в системе и лежит ли наш мост.
///
/// `probe` отвечает на другой вопрос — «запускался ли браузер» (каталог
/// профиля появляется после первого запуска), поэтому для «установлен»
/// смотрим ещё и туда, где браузер живёт: бандл в /Applications на macOS,
/// бинарь в PATH на Linux. Мастеру нужно предложить ровно те браузеры,
/// которые у человека есть, а не весь известный список.
pub struct Found {
    pub key: &'static str,
    pub title: &'static str,
    pub installed: bool,
    pub bridge: bool,
    /// Чем открывать: macOS — имя программы для `open -a`, Linux — бинарь.
    pub app: &'static str,
    /// Загружено ли само расширение по данным профиля: `None` — знать
    /// неоткуда (Firefox временное дополнение нигде не записывает).
    pub ext: Option<bool>,
    /// Когда мост этого браузера запускали в последний раз (unix-время).
    /// Самое честное свидетельство: браузер запускает мост сам, только
    /// когда расширение действительно живо и вышло на связь.
    pub seen: Option<u64>,
    pub page: &'static str,
    /// Версия расширения, которую оно само назвало мосту ЭТОГО браузера
    /// при последнем опросе. `None` — с новым мостом ещё не говорило.
    pub ext_ver: Option<String>,
}

/// Установлен ли браузер НА САМОМ ДЕЛЕ.
///
/// Каталог настроек (`probe`) для этого не годится, хотя и напрашивается:
/// ПРОВЕРЕНО на живой машине — `~/Library/Application Support/BraveSoftware`
/// и `.../Microsoft Edge` лежали там, где ни Brave, ни Edge не установлены
/// (остаток удалённого браузера и каталог, заведённый чужой установкой
/// native-messaging). Мастер предлагал бы настроить то, чего у человека нет.
/// Судим по самой программе: бандл на macOS, бинарь в PATH на Linux.
#[cfg(target_os = "macos")]
fn browser_installed(key: &str, _probe: &str) -> bool {
    let app = match key {
        "chrome" => "Google Chrome",
        "firefox" => "Firefox",
        "brave" => "Brave Browser",
        "edge" => "Microsoft Edge",
        _ => return false,
    };
    [
        PathBuf::from(format!("/Applications/{app}.app")),
        home().join(format!("Applications/{app}.app")),
    ]
    .iter()
    .any(|p| p.exists())
}

#[cfg(target_os = "linux")]
fn browser_installed(key: &str, probe: &str) -> bool {
    // Flatpak: каталог песочницы заводится самой установкой — он и есть
    // признак, другого пути к нему нет.
    if key.ends_with("-flatpak") {
        return !probe.is_empty() && home().join(probe).exists();
    }
    let bin = match key {
        "chrome" => "google-chrome",
        "firefox" => "firefox",
        "brave" => "brave-browser",
        "chromium" => "chromium",
        _ => return false,
    };
    std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .any(|p| !p.is_empty() && PathBuf::from(p).join(bin).exists())
}

/// Чем открывать браузер и на какой странице он принимает расширение.
/// Страница у Chrome-семейства своя у каждого (edge:// не понимает
/// chrome://), у Firefox — адрес БЕЗ фрагмента (см. `Found::page`).
#[cfg(target_os = "macos")]
fn opener(key: &str) -> (&'static str, &'static str) {
    match key {
        "chrome" => ("Google Chrome", "chrome://extensions/"),
        "firefox" => ("Firefox", "about:debugging"),
        "brave" => ("Brave Browser", "chrome://extensions/"),
        "edge" => ("Microsoft Edge", "edge://extensions/"),
        _ => ("", ""),
    }
}

#[cfg(target_os = "linux")]
fn opener(key: &str) -> (&'static str, &'static str) {
    // Flatpak-варианты запускаются `flatpak run ID`, а не бинарём —
    // приложение различает их по точке в имени.
    match key {
        "chrome" => ("google-chrome", "chrome://extensions/"),
        "chrome-flatpak" => ("com.google.Chrome", "chrome://extensions/"),
        "firefox" => ("firefox", "about:debugging"),
        "brave" => ("brave-browser", "chrome://extensions/"),
        "brave-flatpak" => ("com.brave.Browser", "chrome://extensions/"),
        "chromium" => ("chromium", "chrome://extensions/"),
        "chromium-flatpak" => ("org.chromium.Chromium", "chrome://extensions/"),
        _ => ("", ""),
    }
}

/// Загружено ли САМО расширение (мост — это другое: он лишь позволяет
/// расширению позвать демона).
///
/// `Some(true|false)` — знаем точно, `None` — знать неоткуда.
/// Chrome-семейство держит запись о распакованном расширении в
/// `Secure Preferences` профиля: `extensions.settings.<ID>` с `path` и
/// `location` (4 = загружено распакованным). ПРОВЕРЕНО ЗАПУСКОМ на живом
/// профиле: путь совпал с нашей папкой расширения. В обычном
/// `Preferences` тот же ID встречается в `pinned_extensions` — это
/// закрепление значка на панели, а НЕ признак установки; принимать его
/// за установку значило бы показывать «готово» пустому браузеру.
///
/// Firefox временное дополнение нигде не сохраняет — оно живёт только в
/// запущенной сессии и пропадает с перезапуском. Поэтому там честное
/// «не знаем», а не выдуманное «готово».
fn extension_loaded(b: &Browser) -> Option<bool> {
    if !b.chrome_style {
        return None; // Firefox — см. выше
    }
    let root = profile_root(b)?;
    let mut seen_profile = false;
    for entry in std::fs::read_dir(&root).ok()? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name != "Default" && !name.starts_with("Profile") {
            continue;
        }
        seen_profile = true;
        for file in ["Secure Preferences", "Preferences"] {
            let Ok(txt) = std::fs::read_to_string(entry.path().join(file)) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) else {
                continue;
            };
            // Мало того, что запись есть, — нужен закешированный manifest.
            // ПРОВЕРЕНО на живом профиле: у всех действительно работающих
            // расширений он лежит, а у нашего запись была БЕЗ него —
            // Chrome помнит путь распакованного расширения, чтобы его
            // можно было загрузить снова, и после выгрузки эта память
            // остаётся. Судить по одному наличию ключа значило бы
            // показывать «расширение стоит» пустому браузеру.
            if v.pointer(&format!("/extensions/settings/{CHROME_ID}/manifest"))
                .is_some()
            {
                return Some(true);
            }
        }
    }
    // Профилей нет вовсе — браузер ни разу не запускали, судить не о чем.
    if seen_profile { Some(false) } else { None }
}

/// Файл отметок «мост запускали»: браузер → когда в последний раз.
pub fn seen_path() -> PathBuf {
    crate::daemon::dir().join("bridge-seen.json")
}

/// Каталог наших точек входа: по одной ссылке на браузер.
///
/// Зачем: браузеру в манифесте можно указать только путь, аргументов он
/// не добавляет. Дав каждому браузеру СВОЙ путь, мы получаем его имя в
/// argv[0] — документированным способом и без догадок.
#[cfg_attr(windows, allow(dead_code))]
pub fn hosts_dir() -> PathBuf {
    crate::daemon::dir().join("hosts")
}

pub fn identify(args: &[String]) -> Option<&'static str> {
    // 1. argv[0] — путь, которым нас позвали. Мы сами вписали его в
    //    манифест, поэтому имя ссылки и есть ключ браузера.
    if let Some(a0) = args.first() {
        if let Some(name) = std::path::Path::new(a0).file_name().and_then(|s| s.to_str()) {
            if let Some(b) = BROWSERS.iter().find(|b| b.key == name) {
                return Some(b.key);
            }
        }
    }
    // 2. Firefox: путь к манифесту лежит в каталоге конкретного браузера.
    for a in args {
        if !a.ends_with(".json") {
            continue;
        }
        for b in BROWSERS {
            if a.starts_with(&*home().join(b.dir).to_string_lossy()) {
                return Some(b.key);
            }
        }
    }
    None
}

/// Отметить, что мост запускали (зовётся из nmhost при старте).
/// Секретов здесь нет — только имя браузера и время.
///
/// Пишем общим путём файлов состояния: замок, временный файл, fsync,
/// rename. Мост живёт отдельным процессом, поэтому внутрипроцессный
/// замок его с демоном не разводит — но неделимый rename не даёт
/// получить битый JSON, а он читался бы как «расширение не выходило на
/// связь», то есть врал бы в ту же сторону, что и молчание.
pub fn note_seen(key: &str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let key = key.to_string();
    crate::daemon::state_update(&seen_path(), move |v| {
        if !v.is_object() {
            *v = serde_json::json!({});
        }
        v[key] = serde_json::json!(now);
    });
}

pub fn ext_path() -> PathBuf {
    crate::daemon::dir().join("bridge-ext.json")
}

/// Похоже ли на версию: только цифры и точки. Строка едет из браузера.
pub fn version_like(v: &str) -> bool {
    !v.is_empty() && v.len() <= 32 && v.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Запомнить версию расширения в браузере `key`.
pub fn note_ext(key: &str, ver: &str) {
    let ver = ver.trim();
    if !version_like(ver) {
        return;
    }
    let (key, ver) = (key.to_string(), ver.to_string());
    crate::daemon::state_update(&ext_path(), move |v| {
        if !v.is_object() {
            *v = serde_json::json!({});
        }
        v[key] = serde_json::json!(ver);
    });
}

/// Сравнить версии «0.4.5» и «0.4.7» по числам. Нечисловое — как 0.
pub fn ver_older(a: &str, b: &str) -> bool {
    let n = |s: &str| s.split('.').map(|x| x.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    let (mut x, mut y) = (n(a), n(b));
    let len = x.len().max(y.len());
    x.resize(len, 0);
    y.resize(len, 0);
    x < y
}

fn read_map(path: PathBuf) -> serde_json::Map<String, serde_json::Value> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn seen_map() -> serde_json::Map<String, serde_json::Value> {
    std::fs::read_to_string(seen_path())
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// Инвентарь браузеров для мастера и индикатора готовности. Ничего не меняет.
pub fn status() -> Vec<Found> {
    let seen = seen_map();
    let vers = read_map(ext_path());
    BROWSERS
        .iter()
        .map(|b| {
            let (app, page) = opener(b.key);
            Found {
                key: b.key,
                title: b.title,
                installed: browser_installed(b.key, b.probe),
                bridge: bridge_present(b),
                app,
                ext: extension_loaded(b),
                seen: seen.get(b.key).and_then(serde_json::Value::as_u64),
                page,
                ext_ver: vers.get(b.key).and_then(serde_json::Value::as_str)
                    .filter(|v| version_like(v)).map(str::to_string),
            }
        })
        .collect()
}

#[cfg(target_os = "macos")]
const BROWSERS: &[Browser] = &[
    b("chrome", "Chrome",
      "Library/Application Support/Google/Chrome/NativeMessagingHosts", true, "", ""),
    b("firefox", "Firefox",
      "Library/Application Support/Mozilla/NativeMessagingHosts", false, "", ""),
    b("brave", "Brave",
      "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts", true,
      "Library/Application Support/BraveSoftware", ""),
    b("edge", "Edge",
      "Library/Application Support/Microsoft Edge/NativeMessagingHosts", true,
      "Library/Application Support/Microsoft Edge", ""),
];

// Linux: те же браузеры, свои пути манифестов native messaging.
#[cfg(target_os = "linux")]
const BROWSERS: &[Browser] = &[
    b("chrome", "Chrome", ".config/google-chrome/NativeMessagingHosts", true, "", ""),
    b("firefox", "Firefox", ".mozilla/native-messaging-hosts", false, "", ""),
    b("brave", "Brave", ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts", true,
      ".config/BraveSoftware", ""),
    b("chromium", "Chromium", ".config/chromium/NativeMessagingHosts", true,
      ".config/chromium", ""),
    b("brave-flatpak", "Brave (Flatpak)",
      ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
      true, ".var/app/com.brave.Browser", "com.brave.Browser"),
    b("chrome-flatpak", "Chrome (Flatpak)",
      ".var/app/com.google.Chrome/config/google-chrome/NativeMessagingHosts",
      true, ".var/app/com.google.Chrome", "com.google.Chrome"),
    b("chromium-flatpak", "Chromium (Flatpak)",
      ".var/app/org.chromium.Chromium/config/chromium/NativeMessagingHosts",
      true, ".var/app/org.chromium.Chromium", "org.chromium.Chromium"),
];

// Windows: манифест native messaging ищут не по каталогу, а по ключу
// реестра HKCU\<dir>\<HOST>, значение по умолчанию — путь к файлу
// манифеста (документация Chrome, Edge и MDN). Поэтому `dir` здесь —
// подраздел реестра, а сами файлы лежат у службы (`nm_dir`). Brave читает
// свой раздел; Chromium — свой.
#[cfg(windows)]
const BROWSERS: &[Browser] = &[
    b("chrome", "Chrome", r"Software\Google\Chrome\NativeMessagingHosts", true, "", ""),
    b("firefox", "Firefox", r"Software\Mozilla\NativeMessagingHosts", false, "", ""),
    b("edge", "Edge", r"Software\Microsoft\Edge\NativeMessagingHosts", true, "edge", ""),
    b("brave", "Brave", r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts", true, "brave", ""),
];

/// Где лежит exe браузера: машинная установка (Program Files) и
/// установка «только для меня» (%LOCALAPPDATA%). Для «установлен» годятся
/// обе — проверка «кто запустил мост» строже (только Program Files,
/// codesign::browser_of).
#[cfg(windows)]
fn browser_exes(key: &str) -> Vec<PathBuf> {
    let env = |k: &str| std::env::var(k).ok().filter(|s| !s.is_empty()).map(PathBuf::from);
    let rel: &[&str] = match key {
        "chrome" => &[r"Google\Chrome\Application\chrome.exe"],
        "firefox" => &[r"Mozilla Firefox\firefox.exe"],
        "edge" => &[r"Microsoft\Edge\Application\msedge.exe"],
        "brave" => &[r"BraveSoftware\Brave-Browser\Application\brave.exe"],
        _ => &[],
    };
    let mut roots: Vec<PathBuf> = ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LOCALAPPDATA"]
        .iter()
        .filter_map(|k| env(k))
        .collect();
    roots.dedup();
    roots.iter().flat_map(|r| rel.iter().map(move |x| r.join(x))).collect()
}

#[cfg(windows)]
fn browser_installed(key: &str, _probe: &str) -> bool {
    browser_exes(key).iter().any(|p| p.is_file())
}

/// Windows: имя exe — окно запускает его через Start-Process, а оно
/// находит браузер по «App Paths» реестра (так же, как Win+R).
#[cfg(windows)]
fn opener(key: &str) -> (&'static str, &'static str) {
    match key {
        "chrome" => ("chrome.exe", "chrome://extensions/"),
        "firefox" => ("firefox.exe", "about:debugging"),
        "brave" => ("brave.exe", "chrome://extensions/"),
        "edge" => ("msedge.exe", "edge://extensions/"),
        _ => ("", ""),
    }
}

/// Каталог файлов-манифестов на Windows: по одному на браузер.
#[cfg(windows)]
fn nm_dir() -> PathBuf {
    crate::daemon::dir().join("nm")
}

#[cfg(windows)]
fn manifest_file(b: &Browser) -> PathBuf {
    nm_dir().join(format!("{}.json", b.key))
}

#[cfg(windows)]
fn reg_key(b: &Browser) -> String {
    format!(r"{}\{HOST}", b.dir)
}

/// Мост настроен: ключ реестра есть и ведёт на существующий файл.
#[cfg(windows)]
fn bridge_present(b: &Browser) -> bool {
    crate::plat::reg::get_default(&reg_key(b))
        .is_some_and(|p| !p.is_empty() && std::path::Path::new(&p).is_file())
}

#[cfg(unix)]
fn bridge_present(b: &Browser) -> bool {
    home().join(b.dir).join(format!("{HOST}.json")).exists()
}

/// Корень профилей Chrome-семейства (там Default/, Profile 1/…).
#[cfg(unix)]
fn profile_root(b: &Browser) -> Option<PathBuf> {
    home().join(b.dir).parent().map(PathBuf::from)
}

#[cfg(windows)]
fn profile_root(b: &Browser) -> Option<PathBuf> {
    let base = PathBuf::from(std::env::var("LOCALAPPDATA").ok()?);
    Some(base.join(match b.key {
        "chrome" => r"Google\Chrome\User Data",
        "edge" => r"Microsoft\Edge\User Data",
        "brave" => r"BraveSoftware\Brave-Browser\User Data",
        _ => return None,
    }))
}

fn manifest(exe: &str, chrome_style: bool) -> String {
    // Путь — строкой JSON: на Windows в нём обратные косые. Для путей без
    // кавычек и косых результат тот же, что и прежняя подстановка.
    let exe = serde_json::to_string(exe).unwrap_or_default();
    let exe = exe.trim_matches('"');
    let allowed = if chrome_style {
        format!(r#""allowed_origins": ["chrome-extension://{CHROME_ID}/"]"#)
    } else {
        format!(r#""allowed_extensions": ["{GECKO_ID}"]"#)
    };
    format!(
        r#"{{
    "name": "{HOST}",
    "description": "xFloat: мост к службе",
    "path": "{exe}",
    "type": "stdio",
    {allowed}
}}
"#
    )
}

/// Ремонт при старте службы: у браузеров, для которых УЖЕ есть манифест
/// native-messaging (значит, их настраивали), чиним точку входа
/// `hosts/<key>`, если её нет или она битая. Манифест указывает на неё, а
/// её могло не стать — снесли data-dir при переустановке, переехал бинарь.
/// Ничего нового НЕ заводим: только чиним настроенное, молча.
#[cfg(windows)]
pub fn ensure_bridges() {
    // Windows: точек входа-ссылок нет; чиним сам манифест — у настроенных
    // браузеров (ключ реестра есть) путь в нём должен вести на НАШ exe.
    // Переехала установка или снесли каталог службы — переписываем молча.
    let Some(exe) = std::env::current_exe().ok().and_then(|p| p.to_str().map(str::to_string)) else {
        return;
    };
    for b in BROWSERS {
        if crate::plat::reg::get_default(&reg_key(b)).is_none() {
            continue;
        }
        let file = manifest_file(b);
        let want = manifest(&exe, b.chrome_style);
        if std::fs::read_to_string(&file).ok().as_deref() == Some(want.as_str()) && bridge_present(b) {
            continue;
        }
        let _ = std::fs::create_dir_all(nm_dir());
        if std::fs::write(&file, &want).is_ok() {
            let _ = crate::plat::reg::set_default(&reg_key(b), &file.to_string_lossy());
        }
    }
}

#[cfg(unix)]
pub fn ensure_bridges() {
    let exe = match std::env::current_exe().ok().and_then(|p| p.to_str().map(str::to_string)) {
        Some(e) if !e.contains(['"', '\\']) => e,
        _ => return,
    };
    repair_links(&home(), &hosts_dir(), &exe);
}

/// Чистая часть [`ensure_bridges`] без чтения окружения — под тест.
#[cfg(unix)]
fn repair_links(home: &std::path::Path, hosts: &std::path::Path, exe: &str) {
    for b in BROWSERS {
        // Flatpak идёт через обёртку в каталоге манифеста, не через hosts/ —
        // здесь чиним обычные точки входа-симлинки (chrome, firefox, …).
        if !b.flatpak.is_empty() {
            continue;
        }
        // Только настроенные: есть манифест — есть что чинить.
        if !home.join(b.dir).join(format!("{HOST}.json")).exists() {
            continue;
        }
        let link = hosts.join(b.key);
        if link.exists() {
            continue; // симлинк на месте и резолвится
        }
        let _ = std::fs::create_dir_all(hosts);
        let _ = std::fs::remove_file(&link); // снять битый симлинк, если был
        let _ = crate::plat::fs::symlink(exe, &link);
    }
}

/// Windows: манифест — файлом у службы, путь к нему — в реестр (HKCU,
/// без прав администратора). Путь в манифесте — сам `xfloat-agent.exe`:
/// ссылок по браузерам нет, браузер мост узнаёт по родителю.
#[cfg(windows)]
pub fn install(which: &str) -> Result<()> {
    let exe = std::env::current_exe().context(t2("путь к своему бинарю", "the path to our own binary"))?;
    let exe = exe.to_str().context(t2("путь к бинарю не в UTF-8", "the path to the binary is not UTF-8"))?.to_string();
    let mut done = false;
    for b in BROWSERS {
        if which != "all" && which != b.key {
            continue;
        }
        // «all»: Chrome и Firefox — всегда (как на unix), прочие — если
        // браузер стоит.
        if which == "all" && !b.probe.is_empty() && !browser_installed(b.key, b.probe) {
            continue;
        }
        std::fs::create_dir_all(nm_dir()).context(t2("каталог манифестов", "the manifest directory"))?;
        let file = manifest_file(b);
        std::fs::write(&file, manifest(&exe, b.chrome_style))
            .with_context(|| format!("{}", file.display()))?;
        crate::plat::reg::set_default(&reg_key(b), &file.to_string_lossy())
            .with_context(|| crate::f2!("ключ реестра HKCU\\{}", "registry key HKCU\\{}", reg_key(b)))?;
        println!("{}: манифест {} → HKCU\\{}", b.title, file.display(), reg_key(b));
        done = true;
    }
    if !done {
        let known: Vec<&str> = BROWSERS.iter().map(|b| b.key).collect();
        bail!("{}", crate::f2!("не знаю браузера «{which}» — {} или all", "unknown browser “{which}” — {} or all", known.join(", ")));
    }
    println!("\nРасширение: extension/ · Chrome-семейство ждёт его с ID {CHROME_ID},");
    println!("Firefox — с ID {GECKO_ID}.");
    Ok(())
}

#[cfg(windows)]
pub fn uninstall() -> Result<()> {
    for b in BROWSERS {
        let had = crate::plat::reg::delete(&reg_key(b))
            .with_context(|| crate::f2!("ключ реестра HKCU\\{}", "registry key HKCU\\{}", reg_key(b)))?;
        let _ = std::fs::remove_file(manifest_file(b));
        println!("{}: {}", b.title, if had { "манифест удалён" } else { "и не стоял" });
    }
    Ok(())
}

#[cfg(unix)]
pub fn install(which: &str) -> Result<()> {
    let exe = std::env::current_exe().context(t2("путь к своему бинарю", "the path to our own binary"))?;
    let exe = exe.to_str().context(t2("путь к бинарю не в UTF-8", "the path to the binary is not UTF-8"))?;
    if exe.contains(['"', '\\']) {
        bail!("{}", t2("в пути к бинарю кавычка или обратная косая — JSON манифеста сломается", "the path to the binary has a quote or a backslash — the manifest JSON would break"));
    }

    let mut done = false;
    let mut flatpak_hints: Vec<&str> = Vec::new();
    for b in BROWSERS {
        if which != "all" && which != b.key {
            continue;
        }
        if which == "all" && !b.probe.is_empty() && !home().join(b.probe).exists() {
            continue;
        }
        let dir = home().join(b.dir);
        std::fs::create_dir_all(&dir).with_context(|| format!("каталог {}", dir.display()))?;

        // Своя точка входа на каждый браузер: браузер аргументов в
        // манифест не добавляет, а argv[0] — это путь, который мы сами
        // задали. Так мост узнаёт, кто его позвал, не гадая по родителю
        // (см. `identify`). Ссылка, а не копия: обновится бинарь —
        // обновится и она.
        let link = hosts_dir().join(b.key);
        let entry: String = {
            std::fs::create_dir_all(hosts_dir()).context(t2("каталог точек входа", "the entry-point directory"))?;
            // Пересоздаём: бинарь мог переехать с прошлой установки.
            let _ = std::fs::remove_file(&link);
            match crate::plat::fs::symlink(exe, &link) {
                Ok(()) => link.to_str().context(t2("путь точки входа не UTF-8", "the entry-point path is not UTF-8"))?.to_string(),
                // Не вышло — работаем прямым путём: тогда браузер просто
                // не назовётся, а мост всё равно заработает.
                Err(_) => exe.to_string(),
            }
        };

        // Flatpak: путь в манифесте — обёртка внутри песочницы, которая
        // просит хост запустить настоящий бинарь.
        let target: String = if b.flatpak.is_empty() {
            entry.clone()
        } else {
            let wrap = dir.join("xfloat-host.sh");
            std::fs::write(&wrap, format!("#!/bin/sh\nexec flatpak-spawn --host \"{exe}\" \"$@\"\n"))?;
            #[cfg(unix)]
            {
                use crate::plat::fs::PermissionsExt;
                std::fs::set_permissions(&wrap, std::fs::Permissions::from_mode(0o755))?;
            }
            flatpak_hints.push(b.flatpak);
            wrap.to_str().context(t2("путь обёртки не UTF-8", "the wrapper path is not UTF-8"))?.to_string()
        };

        let path = dir.join(format!("{HOST}.json"));
        std::fs::write(&path, manifest(&target, b.chrome_style))?;
        println!("{}: манифест записан → {}", b.title, path.display());
        done = true;
    }
    if !done {
        let known: Vec<&str> = BROWSERS.iter().map(|b| b.key).collect();
        bail!("{}", crate::f2!("не знаю браузера «{which}» — {} или all", "unknown browser “{which}” — {} or all", known.join(", ")));
    }
    for id in flatpak_hints {
        println!(
            "\n{id}: песочнице нужен доступ к порталу (один раз):\n  flatpak override --user --talk-name=org.freedesktop.Flatpak {id}"
        );
    }
    println!("\nРасширение: extension/ · Chrome-семейство ждёт его с ID {CHROME_ID},");
    println!("Firefox — с ID {GECKO_ID} (Flatpak-Firefox читает обычный ~/.mozilla через портал).");
    println!("Safari идёт мимо манифестов: safari/README.");
    Ok(())
}

#[cfg(unix)]
pub fn uninstall() -> Result<()> {
    for b in BROWSERS {
        let dir = home().join(b.dir);
        let path = dir.join(format!("{HOST}.json"));
        match std::fs::remove_file(&path) {
            Ok(()) => println!("{}: манифест удалён", b.title),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("{}: и не стоял", b.title)
            }
            Err(e) => bail!("{}: {e}", b.title),
        }
        if !b.flatpak.is_empty() {
            let _ = std::fs::remove_file(dir.join("xfloat-host.sh"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn ext_versions_compare_by_numbers() {
        use super::{ver_older, version_like};
        assert!(ver_older("0.4.5", "0.4.7"));
        assert!(ver_older("0.4.9", "0.4.10"));
        assert!(ver_older("0.4", "0.4.1"));
        assert!(!ver_older("0.4.7", "0.4.7"));
        assert!(!ver_older("0.5.0", "0.4.9"));
        assert!(version_like("0.4.7"));
        assert!(!version_like("0.4.7; rm"));
        assert!(!version_like(""));
    }

    use super::*;

    #[test]
    fn manifest_s_obratnymi_kosymi() {
        // Путь Windows уходит в JSON экранированным и читается обратно как был.
        let p = r"C:\Users\Анна\AppData\Local\Programs\xFloat\xfloat-agent.exe";
        let v: serde_json::Value = serde_json::from_str(&manifest(p, true)).unwrap();
        assert_eq!(v["path"], p);
        assert_eq!(v["allowed_origins"][0], format!("chrome-extension://{CHROME_ID}/"));
        let v: serde_json::Value = serde_json::from_str(&manifest("/usr/bin/xfloat-agent", false)).unwrap();
        assert_eq!(v["path"], "/usr/bin/xfloat-agent");
        assert_eq!(v["allowed_extensions"][0], GECKO_ID);
    }

    #[cfg(unix)]
    #[test]
    fn repair_restores_missing_bridge_only_for_configured() {
        let base = std::env::temp_dir().join("xf-bridge-repair-test");
        let _ = std::fs::remove_dir_all(&base);
        let home = base.join("home");
        let hosts = base.join("hosts");
        // Манифест ставим ТОЛЬКО для firefox — будто его настраивали.
        // Путь — из той же таблицы BROWSERS, что читает repair_links:
        // хардкод линуксового ".mozilla/…" ронял тест на маке, где
        // манифесты Firefox живут в Library/Application Support.
        let ff_dir = BROWSERS
            .iter()
            .find(|br| br.key == "firefox")
            .expect("firefox есть в таблице на каждой ОС")
            .dir;
        let ff = home.join(ff_dir);
        std::fs::create_dir_all(&ff).unwrap();
        std::fs::write(ff.join(format!("{HOST}.json")), "{}").unwrap();
        // Цель симлинка — любой существующий файл.
        std::fs::create_dir_all(&base).unwrap();
        let exe = base.join("agent-bin");
        std::fs::write(&exe, "x").unwrap();

        repair_links(&home, &hosts, exe.to_str().unwrap());

        // firefox настроен → точка входа восстановлена и указывает на бинарь.
        let link = hosts.join("firefox");
        assert!(link.exists(), "firefox-мост должен появиться");
        assert_eq!(std::fs::read_link(&link).unwrap(), exe);
        // chrome без манифеста не трогаем.
        assert!(!hosts.join("chrome").exists(), "chrome без манифеста не заводим");

        // Идемпотентность: повторный вызов не роняет и оставляет ссылку.
        repair_links(&home, &hosts, exe.to_str().unwrap());
        assert!(link.exists());

        let _ = std::fs::remove_dir_all(&base);
    }
}
