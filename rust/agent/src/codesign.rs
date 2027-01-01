//! Кто на том конце сокета — по подписи, а не по имени файла.
//!
//! Права на сокете отсекают чужих пользователей, но не отсекают программы,
//! запущенные под тобой же. Здесь спрашиваем систему: что за процесс
//! стучится и кем он подписан.
//!
//! Берём audit-токен, а не номер процесса: номер может быть переиспользован
//! после завершения процесса, и на этой гонке строится классическая подмена.
//! Токен такой гонки не допускает — так рекомендует и сама Apple.

#[cfg(target_os = "macos")]
use crate::daemon::t2;
#[cfg(target_os = "macos")]
use anyhow::{anyhow, bail, Result};
#[cfg(target_os = "macos")]
use core_foundation::base::{CFType, TCFType};
#[cfg(target_os = "macos")]
use core_foundation::data::CFData;
#[cfg(target_os = "macos")]
use core_foundation::dictionary::CFDictionary;
#[cfg(target_os = "macos")]
use core_foundation::string::CFString;
#[cfg(target_os = "macos")]
use core_foundation_sys::base::{CFTypeRef, OSStatus};
#[cfg(target_os = "macos")]
use core_foundation_sys::dictionary::CFDictionaryRef;
#[cfg(target_os = "macos")]
use std::os::unix::io::AsRawFd;
use crate::plat::net::UnixStream;

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AuditToken {
    val: [u32; 8],
}

#[cfg(target_os = "macos")]
type SecCodeRef = CFTypeRef;

#[cfg(target_os = "macos")]
#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecCodeCopyGuestWithAttributes(
        host: SecCodeRef,
        attributes: CFDictionaryRef,
        flags: u32,
        guest: *mut SecCodeRef,
    ) -> OSStatus;
    fn SecCodeCopySigningInformation(
        code: SecCodeRef,
        flags: u32,
        information: *mut CFDictionaryRef,
    ) -> OSStatus;
    fn SecCodeCheckValidity(code: SecCodeRef, flags: u32, requirement: CFTypeRef) -> OSStatus;
    static kSecGuestAttributeAudit: CFTypeRef;
    static kSecGuestAttributePid: CFTypeRef;
    static kSecCodeInfoIdentifier: CFTypeRef;
    static kSecCodeInfoTeamIdentifier: CFTypeRef;
    static kSecCodeInfoUnique: CFTypeRef;
}

#[cfg(target_os = "macos")]
const SIGNING_INFORMATION: u32 = 2;

/// Чем подписан процесс на том конце.
#[derive(Debug, Clone)]
pub struct Signed {
    /// Идентификатор программы, например com.example.agent.
    pub identifier: Option<String>,
    /// Идентификатор команды разработчика — его нельзя присвоить чужой.
    pub team: Option<String>,
    /// Подпись цела и не подделана.
    pub valid: bool,
    /// cdhash — криптографический хеш кода. Работает даже у ad-hoc
    /// подписи (Apple Developer ID НЕ нужен): подделать нельзя, это хеш
    /// самого бинаря. Меняется при пересборке — на этом строим белый
    /// список. macOS: kSecCodeInfoUnique. Linux: sha256 /proc/pid/exe.
    pub cdhash: Option<String>,
    /// Подписан ТЕМ ЖЕ сертификатом, что и сама служба (требование
    /// `certificate leaf = H"…"` проверяет система). Только это делает
    /// идентификатор доказательством: ad-hoc подпись с чужим `-i` ставит
    /// кто угодно. У службы без сертификата (сборка разработчика) сверять
    /// не с чем — тогда это «подпись цела и id наш», и только на стенде.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub ours: bool,
    /// Номер процесса пира (из audit-токена) — чтобы спросить про родителя.
    pub pid: Option<i32>,
}

#[cfg(target_os = "macos")]
/// Audit-токен пира. Ядро отдаёт его само, подделать нельзя.
fn audit_token(stream: &UnixStream) -> Result<AuditToken> {
    let mut tok = AuditToken::default();
    let mut len = std::mem::size_of::<AuditToken>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            &mut tok as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        bail!("{}", t2("ядро не отдало audit-токен пира", "the kernel did not return the peer audit token"));
    }
    Ok(tok)
}

#[cfg(target_os = "macos")]
/// Спросить у системы, кем подписан процесс на том конце сокета.
pub fn of(stream: &UnixStream) -> Result<Signed> {
    let tok = audit_token(stream)?;
    // В audit-токене пятое слово — pid (audit_token_to_pid).
    let pid = Some(tok.val[5] as i32);
    let bytes = unsafe {
        std::slice::from_raw_parts(
            &tok as *const _ as *const u8,
            std::mem::size_of::<AuditToken>(),
        )
    };

    unsafe {
        let key = CFType::wrap_under_get_rule(kSecGuestAttributeAudit);
        let data = CFData::from_buffer(bytes);
        let attrs = CFDictionary::from_CFType_pairs(&[(key, data.as_CFType())]);

        let mut code: SecCodeRef = std::ptr::null();
        let st = SecCodeCopyGuestWithAttributes(
            std::ptr::null(),
            attrs.as_concrete_TypeRef(),
            0,
            &mut code,
        );
        if st != 0 || code.is_null() {
            return Err(anyhow!("{}", crate::f2!("система не опознала процесс (код {st})", "the system did not identify the process (code {st})")));
        }
        let code_guard = CFType::wrap_under_create_rule(code);

        // Цела ли подпись. Неподписанные программы честно дадут ошибку.
        let valid = SecCodeCheckValidity(code_guard.as_CFTypeRef(), 0, std::ptr::null()) == 0;

        let mut info: CFDictionaryRef = std::ptr::null();
        let st = SecCodeCopySigningInformation(
            code_guard.as_CFTypeRef(),
            SIGNING_INFORMATION,
            &mut info,
        );
        if st != 0 || info.is_null() {
            return Ok(Signed { identifier: None, team: None, valid, cdhash: None, ours: false, pid });
        }
        let info = CFDictionary::<CFType, CFType>::wrap_under_create_rule(info);

        let pull = |k: CFTypeRef| -> Option<String> {
            let key = CFType::wrap_under_get_rule(k);
            info.find(&key)
                .and_then(|v| v.downcast::<CFString>())
                .map(|s| s.to_string())
        };
        // cdhash — CFData, переводим в hex.
        let cdhash = {
            let key = CFType::wrap_under_get_rule(kSecCodeInfoUnique);
            info.find(&key).and_then(|v| v.downcast::<CFData>()).map(|d| {
                d.bytes().iter().map(|b| format!("{b:02x}")).collect::<String>()
            })
        };

        let identifier = pull(kSecCodeInfoIdentifier);
        let mut ours = valid && match own_leaf_sha1_cached() {
            Some(sha) => satisfies(code_guard.as_CFTypeRef(), &format!("certificate leaf = H\"{sha}\"")),
            // Служба без сертификата — сборка разработчика: сверять не с
            // чем, верим идентификатору. В установленной сборке (build-mac.sh
            // с «xFloat Code Signing») этой ветки нет.
            None => identifier.as_deref().is_some_and(|i| i.starts_with("com.code-nox.")),
        };
        if ours && identifier.as_deref() == Some(crate::gate::APP_ID) {
            if let (Some(sha), Some(p)) = (own_leaf_sha1_cached(), pid) {
                if let Err(why) = app_bundle_ok(code_guard.as_CFTypeRef(), p, sha) {
                    eprintln!("окно pid {p}: бандл не прошёл строгую проверку — {why}");
                    ours = false;
                }
            }
        }

        Ok(Signed {
            identifier,
            team: pull(kSecCodeInfoTeamIdentifier),
            valid,
            cdhash,
            ours,
            pid,
        })
    }
}

// ───────── строгая проверка бандла окна ─────────
//
// Главный бинарь окна подписан нашим сертификатом, но код Dart живёт в
// App.framework, а Flutter — в FlutterMacOS.framework. Окну приходится
// держать disable-library-validation: у самоподписанного сертификата нет
// Team ID, и без этого флага dyld не грузит даже наши собственные
// фреймворки (проверено: «mapping process and mapped file (non-platform)
// have different Team IDs»). Значит, подменённый фреймворк загрузится, а
// проверка одного главного бинаря его не заметит.
//
// Поэтому служба проверяет окно сама, один раз на жизнь процесса:
// 1. статически — весь бандл строго (вложенный код, ресурсы, все
//    архитектуры, без симлинков наружу) против требования «наш
//    идентификатор и наш сертификат»;
// 2. по памяти — каждый файл бандла, отображённый в процесс, тот же
//    (устройство + inode), что сейчас лежит на диске и прошёл пункт 1.
//    Иначе можно запустить окно с подменённым фреймворком и вернуть
//    оригинал на место до первого запроса к службе.

#[cfg(target_os = "macos")]
extern "C" {
    fn SecCodeCopyStaticCode(code: SecCodeRef, flags: u32, static_code: *mut CFTypeRef) -> OSStatus;
}

/// kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate
/// | kSecCSRestrictSymlinks — то же, что `codesign --verify --deep --strict`.
#[cfg(target_os = "macos")]
const STRICT_BUNDLE: u32 = (1 << 0) | (1 << 3) | (1 << 4) | (1 << 7);

/// Итог проверки бандла — на жизнь процесса: (номер, время запуска).
/// Код процесса после запуска не меняется (все фреймворки окна грузятся
/// на старте), а замена бандла на диске (обновление) под живым окном не
/// должна отнимать у него права, — поэтому время изменения бандла в ключ
/// не входит: судим о том, ЧТО процесс загрузил.
#[cfg(target_os = "macos")]
type BundleCache = Vec<((i32, u64), Result<(), String>)>;
#[cfg(target_os = "macos")]
static BUNDLE_OK: std::sync::Mutex<BundleCache> = std::sync::Mutex::new(Vec::new());

#[cfg(target_os = "macos")]
fn app_bundle_ok(code: CFTypeRef, pid: i32, sha: &str) -> std::result::Result<(), String> {
    let Some(start) = crate::procinfo::facts(pid).map(|f| f.start) else {
        return Err("нет сведений о процессе".into());
    };
    // Под замком целиком: окно открывает несколько соединений сразу на
    // старте, а проверять бандл достаточно одному.
    let mut cache = BUNDLE_OK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, r)) = cache.iter().find(|(k, _)| *k == (pid, start)) {
        return r.clone();
    }
    let r = check_app_bundle(code, pid, sha);
    if cache.len() >= 32 {
        let _ = cache.remove(0);
    }
    cache.push(((pid, start), r.clone()));
    r
}

#[cfg(target_os = "macos")]
fn check_app_bundle(code: CFTypeRef, pid: i32, sha: &str) -> std::result::Result<(), String> {
    let exe = crate::procinfo::exe_path(pid).ok_or("путь программы не известен")?;
    let bundle = bundle_of(&exe).ok_or_else(|| format!("{exe}: не в бандле .app"))?;
    unsafe {
        let mut st: CFTypeRef = std::ptr::null();
        if SecCodeCopyStaticCode(code, 0, &mut st) != 0 || st.is_null() {
            return Err("нет статического кода".into());
        }
        let st = CFType::wrap_under_create_rule(st);
        let text = CFString::new(&format!(
            "identifier \"{}\" and certificate leaf = H\"{sha}\"", crate::gate::APP_ID));
        let mut req: CFTypeRef = std::ptr::null();
        if SecRequirementCreateWithString(text.as_CFTypeRef(), 0, &mut req) != 0 || req.is_null() {
            return Err("требование".into());
        }
        let req = CFType::wrap_under_create_rule(req);
        let rc = SecStaticCodeCheckValidity(st.as_CFTypeRef(), STRICT_BUNDLE, req.as_CFTypeRef());
        if rc != 0 {
            return Err(format!("{bundle}: подпись бандла не цела (код {rc})"));
        }
    }
    let mapped = crate::procinfo::mapped_files(pid).ok_or("карта памяти процесса не прочитана")?;
    let foreign = mapped_match(&bundle, &exe, &mapped, crate::procinfo::dev_ino)?;
    if !foreign.is_empty() {
        // Не отказ: hardened runtime не даёт подсунуть библиотеку снаружи,
        // а загрузить её может только код окна, который мы только что
        // проверили. Но странное — в журнал.
        println!("окно pid {pid}: исполняемое вне бандла и системы: {}", foreign.join(", "));
    }
    Ok(())
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
/// Бандл .app по пути главного бинаря: `/A/xFloat.app/Contents/MacOS/xFloat`
/// → `/A/xFloat.app`.
pub(crate) fn bundle_of(exe: &str) -> Option<String> {
    let (head, _) = exe.rsplit_once("/Contents/MacOS/")?;
    head.ends_with(".app").then(|| head.to_string())
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
/// Сверка памяти процесса с диском. Ok — каждый файл бандла в памяти тот же,
/// что на диске (`on_disk` — его устройство и inode сейчас), и главный
/// бинарь среди них есть; внутри Ok — исполняемые файлы вне бандла и вне
/// системных путей (для журнала). Err — какой файл разошёлся.
pub(crate) fn mapped_match(
    bundle: &str,
    exe: &str,
    mapped: &[crate::procinfo::Mapped],
    on_disk: impl Fn(&str) -> Option<(u64, u64)>,
) -> std::result::Result<Vec<String>, String> {
    const SYSTEM: &[&str] = &["/System/", "/usr/lib/", "/usr/libexec/", "/Library/Apple/",
        "/private/var/db/oah/", "/private/var/db/dyld/"];
    let inside = format!("{bundle}/");
    let mut saw_exe = false;
    let mut foreign = Vec::new();
    for m in mapped {
        if m.path.starts_with(&inside) {
            match on_disk(&m.path) {
                Some((dev, ino)) if dev == m.dev && ino == m.ino => {}
                _ => return Err(format!("{}: в памяти не тот файл, что на диске", m.path)),
            }
            saw_exe |= m.path == exe && m.exec;
        } else if m.exec && !SYSTEM.iter().any(|s| m.path.starts_with(s)) {
            foreign.push(m.path.clone());
        }
    }
    if !saw_exe {
        return Err(format!("{exe}: главного бинаря нет в памяти процесса"));
    }
    Ok(foreign)
}

/// Удовлетворяет ли живой код требованию (строка языка требований Apple).
#[cfg(target_os = "macos")]
fn satisfies(code: CFTypeRef, text: &str) -> bool {
    unsafe {
        let t = CFString::new(text);
        let mut req: CFTypeRef = std::ptr::null();
        if SecRequirementCreateWithString(t.as_CFTypeRef(), 0, &mut req) != 0 || req.is_null() {
            return false;
        }
        let req = CFType::wrap_under_create_rule(req);
        SecCodeCheckValidity(code, 0, req.as_CFTypeRef()) == 0
    }
}

/// Отпечаток своего сертификата — один раз на жизнь службы.
#[cfg(target_os = "macos")]
fn own_leaf_sha1_cached() -> Option<&'static str> {
    static ONCE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    ONCE.get_or_init(own_leaf_sha1).as_deref()
}

/// Есть ли у службы свой сертификат. Без него личность окна проверяется
/// только по идентификатору — об этом служба пишет в лог при старте.
#[cfg(target_os = "macos")]
pub fn have_own_cert() -> bool {
    own_leaf_sha1_cached().is_some()
}

#[cfg(not(target_os = "macos"))]
pub fn have_own_cert() -> bool {
    false
}

#[cfg(target_os = "macos")]
fn code_of_pid(pid: i32) -> Option<CFType> {
    use core_foundation::number::CFNumber;
    unsafe {
        let key = CFType::wrap_under_get_rule(kSecGuestAttributePid);
        let num = CFNumber::from(pid);
        let attrs = CFDictionary::from_CFType_pairs(&[(key, num.as_CFType())]);
        let mut code: SecCodeRef = std::ptr::null();
        let st = SecCodeCopyGuestWithAttributes(std::ptr::null(), attrs.as_concrete_TypeRef(), 0, &mut code);
        if st != 0 || code.is_null() {
            return None;
        }
        Some(CFType::wrap_under_create_rule(code))
    }
}

/// Идентификатор подписи живого кода (без проверки — она отдельно).
#[cfg(target_os = "macos")]
fn identifier_of(code: &CFType) -> Option<String> {
    unsafe {
        let mut info: CFDictionaryRef = std::ptr::null();
        if SecCodeCopySigningInformation(code.as_CFTypeRef(), SIGNING_INFORMATION, &mut info) != 0 || info.is_null() {
            return None;
        }
        let info = CFDictionary::<CFType, CFType>::wrap_under_create_rule(info);
        info.find(CFType::wrap_under_get_rule(kSecCodeInfoIdentifier))
            .and_then(|v| v.downcast::<CFString>())
            .map(|s| s.to_string())
    }
}

/// Родитель процесса. 1 (launchd) — родителя не стало: процесс осиротел.
#[cfg(target_os = "macos")]
fn ppid(pid: i32) -> Option<i32> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let n = unsafe {
        libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, &mut info as *mut _ as *mut libc::c_void, size)
    };
    (n == size).then_some(info.pbi_ppid as i32)
}

/// Браузеры, чьё расширение ходит к нам через мост (browser.rs, macOS):
/// идентификатор подписи и TeamID издателя. Требование `anchor apple
/// generic` + OU листа = TeamID подделать нельзя: такой сертификат выдаёт
/// только Apple и только этому издателю.
#[cfg(target_os = "macos")]
const BROWSERS: &[(&str, &str)] = &[
    ("com.google.Chrome", "EQHXZ8M8AV"),
    ("com.google.Chrome.beta", "EQHXZ8M8AV"),
    ("com.google.Chrome.dev", "EQHXZ8M8AV"),
    ("com.google.Chrome.canary", "EQHXZ8M8AV"),
    ("org.mozilla.firefox", "43AQ936H96"),
    ("org.mozilla.firefoxdeveloperedition", "43AQ936H96"),
    ("org.mozilla.nightly", "43AQ936H96"),
    ("com.brave.Browser", "KL8N8XSYF4"),
    ("com.brave.Browser.beta", "KL8N8XSYF4"),
    ("com.brave.Browser.nightly", "KL8N8XSYF4"),
    ("com.microsoft.edgemac", "UBF8T346G9"),
    ("com.microsoft.edgemac.Beta", "UBF8T346G9"),
    ("com.microsoft.edgemac.Dev", "UBF8T346G9"),
    ("com.microsoft.edgemac.Canary", "UBF8T346G9"),
];

#[cfg(target_os = "macos")]
fn is_browser(pid: i32) -> bool {
    let Some(code) = code_of_pid(pid) else { return false };
    let Some(id) = identifier_of(&code) else { return false };
    let Some((_, team)) = BROWSERS.iter().find(|(i, _)| *i == id) else { return false };
    satisfies(code.as_CFTypeRef(),
        &format!("anchor apple generic and identifier \"{id}\" and certificate leaf[subject.OU] = \"{team}\""))
}

/// Системная оболочка Apple: браузер мог бы запускать мост через неё.
#[cfg(target_os = "macos")]
fn is_apple_shell(pid: i32) -> bool {
    let Some(code) = code_of_pid(pid) else { return false };
    let Some(id) = identifier_of(&code) else { return false };
    matches!(id.as_str(), "com.apple.sh" | "com.apple.bash" | "com.apple.zsh" | "com.apple.dash")
        && satisfies(code.as_CFTypeRef(), &format!("anchor apple and identifier \"{id}\""))
}

/// Запущен ли процесс браузером: так браузер поднимает мост расширения
/// (native messaging). Модель, запустившая наш бинарь через xfloat_run,
/// сделать родителем Chrome или Firefox не может — а аргументы командной
/// строки, по которым мост узнаёт браузер сам, пишет кто угодно.
///
/// Гонка с переиспользованием номера: родство перепроверяем ПОСЛЕ
/// проверки подписи. Умерший родитель превращает процесс в сироту
/// (родитель = launchd), и вторая сверка это увидит.
#[cfg(target_os = "macos")]
pub fn browser_parent(pid: i32) -> bool {
    let Some(p) = ppid(pid).filter(|p| *p > 1) else { return false };
    if is_browser(p) {
        return ppid(pid) == Some(p);
    }
    // Один шаг через /bin/sh: на случай, если браузер запускает мост
    // оболочкой. Дальше не идём — цепочка длиннее уже не «браузер запустил».
    if is_apple_shell(p) {
        let Some(g) = ppid(p).filter(|g| *g > 1) else { return false };
        return is_browser(g) && ppid(pid) == Some(p) && ppid(p) == Some(g);
    }
    false
}

/// Издатель приложения Claude и Claude Code.
#[cfg(target_os = "macos")]
const ANTHROPIC_TEAM: &str = "Q6L2SF6YDW";

/// Клиенты ИИ, которых узнаём по подписи (aibind.rs: «Claude перезапущен»).
#[cfg(target_os = "macos")]
const AGENT_APPS: &[&str] = &["com.anthropic.claudefordesktop", "com.anthropic.claude-code"];

/// Приложение Claude: стоит над Claude Code своих чатов.
#[cfg(target_os = "macos")]
const DESKTOP_APP: &str = "com.anthropic.claudefordesktop";

/// Программа Anthropic из известных нам (или её пусковая обёртка
/// `disclaimer`) — с целой подписью издателя. Обёртку узнаём тоже только
/// по подписи: программу с таким именем может положить кто угодно.
#[cfg(target_os = "macos")]
fn anthropic_id(pid: i32) -> Option<String> {
    let code = code_of_pid(pid)?;
    let id = identifier_of(&code)?;
    if id != "disclaimer" && !AGENT_APPS.contains(&id.as_str()) {
        return None;
    }
    satisfies(code.as_CFTypeRef(), &format!(
        "anchor apple generic and identifier \"{id}\" and certificate leaf[subject.OU] = \"{ANTHROPIC_TEAM}\""))
        .then_some(id)
}

/// Клиент процесса MCP, если он подписан известным издателем: номер
/// процесса и «издатель/программа». Пусковую обёртку проходим. Claude Code,
/// запущенный приложением Claude (чат в приложении), — это приложение:
/// между ними только подписанные программы того же издателя.
///
/// Гонка с переиспользованием номера — как в `browser_parent`: родство
/// перепроверяем после проверки подписи.
#[cfg(target_os = "macos")]
pub fn agent_client(pid: i32) -> Option<(i32, String)> {
    let mut chain = vec![pid];
    // Клиент и длина цепочки до него.
    let mut found: Option<(String, usize)> = None;
    for _ in 0..6 {
        let Some(p) = ppid(chain[chain.len() - 1]).filter(|p| *p > 1) else { break };
        let Some(id) = anthropic_id(p) else { break };
        chain.push(p);
        if id == DESKTOP_APP {
            found = Some((id, chain.len()));
            break;
        }
        if id != "disclaimer" && found.is_none() {
            found = Some((id, chain.len()));
        }
    }
    let (id, n) = found?;
    chain[..n].windows(2).all(|w| ppid(w[0]) == Some(w[1]))
        .then(|| (chain[n - 1], format!("{ANTHROPIC_TEAM}/{id}")))
}

/// Чей это процесс из терминала агента (ssh): ближайший сверху Claude Code
/// или приложение Claude с целой подписью. Между ними — любые программы:
/// оболочки, git, скрипты.
#[cfg(target_os = "macos")]
pub fn agent_over(pid: i32) -> Option<(i32, String)> {
    let mut chain = vec![pid];
    for _ in 0..24 {
        let p = ppid(chain[chain.len() - 1]).filter(|p| *p > 1)?;
        chain.push(p);
        let Some(id) = anthropic_id(p).filter(|id| id != "disclaimer") else { continue };
        if !chain.windows(2).all(|w| ppid(w[0]) == Some(w[1])) {
            return None;
        }
        // Чат приложения — само приложение.
        return Some(agent_client(p).filter(|(_, s)| id != DESKTOP_APP && s.ends_with(DESKTOP_APP))
            .unwrap_or_else(|| (p, format!("{ANTHROPIC_TEAM}/{id}"))));
    }
    None
}

#[cfg(not(target_os = "macos"))]
pub fn agent_client(_pid: i32) -> Option<(i32, String)> {
    None
}
#[cfg(not(target_os = "macos"))]
pub fn agent_over(_pid: i32) -> Option<(i32, String)> {
    None
}

/// Linux: механизма подписи процессов нет — честно журналируем путь
/// исполняемого файла пира из /proc (для будущего белого списка это
/// НЕ доказательство, только ориентир; подделать путь сложнее, чем имя).
#[cfg(target_os = "linux")]
pub fn of(stream: &UnixStream) -> anyhow::Result<Signed> {
    let p = crate::peer::of(stream)?;
    let exe = std::fs::read_link(format!("/proc/{}/exe", p.pid))
        .map(|p| p.to_string_lossy().into_owned())
        .ok();
    // Аналог cdhash на Linux: sha256 самого бинаря клиента. Подделать
    // (подсунуть другой код с тем же хешем) невозможно; путь — лишь метка.
    let cdhash = std::fs::read(format!("/proc/{}/exe", p.pid)).ok().map(|bytes| {
        use sha2::{Digest, Sha256};
        let h: [u8; 32] = Sha256::digest(&bytes).into();
        h.iter().map(|b| format!("{b:02x}")).collect::<String>()
    });
    Ok(Signed { identifier: exe, team: None, valid: false, cdhash, ours: false, pid: Some(p.pid) })
}

/// Linux: подписи нет, и родителя проверить можно только по пути его
/// исполняемого файла. Это ориентир, а не доказательство (см. daemon::peer_kind).
#[cfg(target_os = "linux")]
pub fn browser_parent(pid: i32) -> bool {
    let ppid = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok().and_then(|st| {
        // Поле 4 после «(имя)»: имя может содержать пробелы и скобки.
        let rest = st.rsplit_once(')')?.1;
        rest.split_whitespace().nth(1)?.parse::<i32>().ok()
    });
    let Some(pp) = ppid.filter(|p| *p > 1) else { return false };
    let exe = std::fs::read_link(format!("/proc/{pp}/exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let base = exe.rsplit('/').next().unwrap_or("");
    matches!(base, "firefox" | "firefox-bin" | "chrome" | "chromium" | "chromium-browser" | "brave" | "msedge")
}

#[cfg(windows)]
pub fn of(stream: &UnixStream) -> anyhow::Result<Signed> {
    let p = crate::peer::of(stream)?;
    let exe = crate::plat::proc::exe_of(p.pid as u32);
    let cdhash = exe.as_deref().and_then(crate::plat::proc::exe_hash);
    Ok(Signed {
        identifier: exe.map(|p| p.to_string_lossy().into_owned()),
        team: None,
        valid: false,
        cdhash,
        ours: false,
        pid: Some(p.pid),
    })
}

/// Windows: мост браузера запускает сам браузер — Chrome и Edge через
/// `cmd.exe /d /c`, поэтому смотрим и родителя, и деда (через системный
/// `cmd.exe`, не дальше).
///
/// Имени мало: `chrome.exe` может назваться что угодно. Браузер обязан
/// лежать в Program Files (туда без UAC не пишет никто, см.
/// winpeer::browser_exe_ok), а родитель — родиться РАНЬШЕ ребёнка: номер
/// умершего процесса Windows отдаёт новым, и «родителем» мог бы оказаться
/// посторонний, получивший тот же pid.
#[cfg(windows)]
pub fn browser_parent(pid: i32) -> bool {
    browser_of(pid as u32).is_some()
}

/// Какой браузер (ключ browser.rs) запустил процесс `pid` — по тем же
/// правилам, что `browser_parent`. Мосту — чтобы отметить «расширение
/// выходило на связь» без аргументов (Chrome-семейство на Windows не
/// называет себя в них).
#[cfg(windows)]
pub fn browser_of(pid: u32) -> Option<&'static str> {
    use crate::plat::proc;
    let dirs = crate::winpeer::program_dirs();
    // Родитель старше ребёнка — иначе это чужой процесс с тем же номером.
    let elder = |parent: u32, child: u32| match (proc::created(parent), proc::created(child)) {
        (Some(a), Some(b)) => a <= b,
        _ => false,
    };
    let (pp, _) = proc::parent_of(pid)?;
    if !elder(pp, pid) {
        return None;
    }
    let pexe = proc::exe_of(pp)?.to_string_lossy().into_owned();
    if let Some(k) = crate::winpeer::browser_exe_ok(&pexe, &dirs) {
        return Some(k);
    }
    // Один шаг через системный cmd.exe — и только через него.
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let cmd = crate::winpeer::norm(&format!(r"{sysroot}\System32\cmd.exe"));
    if crate::winpeer::norm(&pexe) != cmd {
        return None;
    }
    let (gp, _) = proc::parent_of(pp)?;
    if !elder(gp, pp) {
        return None;
    }
    let gexe = proc::exe_of(gp)?.to_string_lossy().into_owned();
    crate::winpeer::browser_exe_ok(&gexe, &dirs)
}

// ───────── подпись файла библиотеки: «тем же сертификатом, что и мы» ─────────
//
// Службе пришлось разрешить загрузку библиотек не от Apple-команды
// (TDLib: у самоподписанного сертификата нет Team ID, и hardened runtime
// иначе отказывает даже нашей собственной подписи). Взамен библиотеку
// проверяем сами: она должна быть подписана ТЕМ ЖЕ сертификатом, что и
// служба. Подменить файл в пакете приложения тогда бесполезно.

#[cfg(target_os = "macos")]
#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecCodeCopySelf(flags: u32, me: *mut SecCodeRef) -> OSStatus;
    fn SecStaticCodeCreateWithPath(path: CFTypeRef, flags: u32, code: *mut CFTypeRef) -> OSStatus;
    fn SecRequirementCreateWithString(text: CFTypeRef, flags: u32, req: *mut CFTypeRef) -> OSStatus;
    fn SecStaticCodeCheckValidity(code: CFTypeRef, flags: u32, req: CFTypeRef) -> OSStatus;
    fn SecCertificateCopyData(cert: CFTypeRef) -> CFTypeRef;
    static kSecCodeInfoCertificates: CFTypeRef;
}

/// SHA-1 листового сертификата, которым подписана сама служба. Нет
/// сертификата (ad-hoc, сборка разработчика) — None.
#[cfg(target_os = "macos")]
fn own_leaf_sha1() -> Option<String> {
    use core_foundation::array::CFArray;
    use sha1::Digest;
    unsafe {
        let mut me: SecCodeRef = std::ptr::null();
        if SecCodeCopySelf(0, &mut me) != 0 || me.is_null() {
            return None;
        }
        let me = CFType::wrap_under_create_rule(me);
        let mut info: CFDictionaryRef = std::ptr::null();
        if SecCodeCopySigningInformation(me.as_CFTypeRef(), SIGNING_INFORMATION, &mut info) != 0 || info.is_null() {
            return None;
        }
        let info = CFDictionary::<CFType, CFType>::wrap_under_create_rule(info);
        let certs = info.find(CFType::wrap_under_get_rule(kSecCodeInfoCertificates))?;
        let certs: CFArray<CFType> = CFArray::wrap_under_get_rule(certs.as_CFTypeRef() as _);
        let leaf = certs.get(0)?;
        let data = SecCertificateCopyData(leaf.as_CFTypeRef());
        if data.is_null() {
            return None;
        }
        let data = CFData::wrap_under_create_rule(data as _);
        let h = sha1::Sha1::digest(data.bytes());
        Some(h.iter().map(|b| format!("{b:02X}")).collect())
    }
}

/// Подписан ли файл тем же сертификатом, что и служба. Служба без
/// сертификата (ad-hoc) — проверять не по чему: пропускаем, это сборка
/// разработчика.
#[cfg(target_os = "macos")]
pub fn same_signer_file(path: &std::path::Path) -> std::result::Result<(), String> {
    use core_foundation::url::CFURL;
    let Some(sha) = own_leaf_sha1() else { return Ok(()) };
    let fail = |what: &str| crate::f2!("{}: подпись не наша ({})", "{}: not our signature ({})",
                                       path.display(), what);
    unsafe {
        let Some(url) = CFURL::from_path(path, false) else { return Err(fail("путь")) };
        let mut code: CFTypeRef = std::ptr::null();
        if SecStaticCodeCreateWithPath(url.as_CFTypeRef(), 0, &mut code) != 0 || code.is_null() {
            return Err(fail("не подписан"));
        }
        let code = CFType::wrap_under_create_rule(code);
        let text = CFString::new(&format!("certificate leaf = H\"{sha}\""));
        let mut req: CFTypeRef = std::ptr::null();
        if SecRequirementCreateWithString(text.as_CFTypeRef(), 0, &mut req) != 0 || req.is_null() {
            return Err(fail("требование"));
        }
        let req = CFType::wrap_under_create_rule(req);
        let st = SecStaticCodeCheckValidity(code.as_CFTypeRef(), 0, req.as_CFTypeRef());
        if st != 0 {
            return Err(fail(&format!("код {st}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// Живая проверка подписи клиента: `XF_PIDS=1,2 cargo test -- --ignored podpis_klienta`.
    #[test]
    #[ignore]
    fn podpis_klienta_vzhivuyu() {
        for p in std::env::var("XF_PIDS").unwrap_or_default().split(',').filter_map(|p| p.parse::<i32>().ok()) {
            let t = std::time::Instant::now();
            eprintln!("{p}: клиент {:?} за {:?}; над процессом {:?}", super::agent_client(p), t.elapsed(), super::agent_over(p));
        }
    }

    /// Сам тест запущен не из приложения ИИ напрямую — подписи нет.
    #[test]
    fn chuzhoy_klient_bez_podpisi() {
        assert_eq!(super::agent_client(std::process::id() as i32), None);
        assert_eq!(super::agent_client(1), None);
    }

    use super::{bundle_of, mapped_match};
    use crate::procinfo::Mapped;

    fn m(path: &str, ino: u64, exec: bool) -> Mapped {
        Mapped { path: path.into(), dev: 1, ino, exec }
    }

    #[test]
    fn bandl_po_puti_binarya() {
        assert_eq!(bundle_of("/Applications/xFloat.app/Contents/MacOS/xFloat").as_deref(),
            Some("/Applications/xFloat.app"));
        assert_eq!(bundle_of("/usr/local/bin/agent"), None);
        assert_eq!(bundle_of("/x/Foo/Contents/MacOS/Foo"), None, "не .app — не бандл окна");
    }

    #[test]
    fn pamyat_sveryaetsya_s_diskom() {
        let b = "/A/xFloat.app";
        let exe = "/A/xFloat.app/Contents/MacOS/xFloat";
        let app = "/A/xFloat.app/Contents/Frameworks/App.framework/Versions/A/App";
        let disk = |p: &str| match p {
            _ if p == exe => Some((1, 10)),
            _ if p == app => Some((1, 20)),
            _ => None,
        };
        // Всё как на диске; системное и шрифты не мешают.
        let ok = [m(exe, 10, true), m(app, 20, true), m("/usr/lib/dyld", 5, true),
                  m("/System/Library/Fonts/X.ttf", 6, false)];
        assert_eq!(mapped_match(b, exe, &ok, disk), Ok(vec![]));
        // Фреймворк подменили и вернули оригинал: в памяти другой inode.
        let swapped = [m(exe, 10, true), m(app, 99, true)];
        assert!(mapped_match(b, exe, &swapped, disk).is_err());
        // Файла бандла на диске больше нет.
        let gone = [m(exe, 10, true), m("/A/xFloat.app/Contents/Frameworks/X", 3, true)];
        assert!(mapped_match(b, exe, &gone, disk).is_err());
        // Главного бинаря в памяти нет — это не то окно.
        assert!(mapped_match(b, exe, &[m(app, 20, true)], disk).is_err());
        // Исполняемое вне бандла и системы — не отказ, но в журнал.
        let odd = [m(exe, 10, true), m("/tmp/evil.dylib", 7, true), m("/tmp/data.bin", 8, false)];
        assert_eq!(mapped_match(b, exe, &odd, disk), Ok(vec!["/tmp/evil.dylib".to_string()]));
    }
}
