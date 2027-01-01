
#[path = "mcp_remote.rs"]
mod remote;
#[path = "mcp_exec.rs"]
mod exec;
// Обычный ssh агента — по соединению xFloat (помощник `ssh-route` и
// посредник в этом процессе). Только unix: на Windows нет ControlMaster.
#[cfg(unix)]
#[path = "mcp_route.rs"]
mod route;

/// `agent ssh-route <host> <port> <user>` — помощник для `Match exec` в
/// блоке xFloat в ~/.ssh/config. Код выхода 0 — соединение xFloat готово.
#[cfg(unix)]
pub fn route_cli(args: &[String]) -> i32 {
    route::cli(args)
}

/// Имя ссылки на бинарь помощника в каталоге соединений: её зовёт
/// `Match exec` из блока xFloat в ~/.ssh/config (app/lib/platform.dart).
pub(crate) const ROUTE_LAUNCHER: &str = ".ssh-route";

/// Поставить ссылку `~/.ssh/xfloat-cm/.ssh-route` на этот бинарь.
///
/// Блок в ~/.ssh/config зовёт помощника по этой ссылке, а не по пути
/// приложения: путь у мака, пакета Linux и сборки из исходников разный,
/// а приложение могли перенести. Ссылку обновляют служба при запуске и
/// каждый процесс MCP. Приложение удалили — ссылка ведёт в никуда,
/// `test -x` в блоке говорит «нет», и ssh работает как без xFloat.
#[cfg(unix)]
pub(crate) fn route_launcher() {
    use crate::plat::fs::PermissionsExt;
    let Ok(exe) = std::env::current_exe().and_then(|p| p.canonicalize()) else { return };
    let dir = cm_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    let link = dir.join(ROUTE_LAUNCHER);
    if std::fs::read_link(&link).is_ok_and(|t| t == exe) {
        return;
    }
    // Замена одним переименованием: ssh, читающий блок в эту секунду,
    // видит либо старую ссылку, либо новую.
    let tmp = dir.join(format!("{ROUTE_LAUNCHER}.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    if std::os::unix::fs::symlink(&exe, &tmp).is_ok() && std::fs::rename(&tmp, &link).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Команда проверки «соединение живо после сна» (mcp_route.rs). Служба
/// не пишет её в журнал команд агента: это не его действие.
pub(crate) const ROUTE_PROBE_CMD: &str = ": xfloat-probe";

/// Ссылки на соединения агентов в корне каталога соединений:
/// `h-user@host:port` → сокет в каталоге агента (mcp_route.rs).
pub(crate) const ROUTE_LINK_PREFIX: &str = "h-";

use anyhow::Result;
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::process::{Command, Stdio};

const PROTOCOL: &str = "2025-06-18";
/// Сколько вывода команды отдаём модели: хвост важнее, но и голова нужна.
const MAX_OUT: usize = 24_000;

const INSTRUCTIONS: &str = "xFloat — менеджер секретов владельца на аппаратном ключе. \
Правила работы — в справке: короткая памятка придёт с первым ответом любого инструмента, раздел по теме — \
с первым ответом инструмента этой темы; перечитать — xfloat_guide. Начни с xfloat_status.";

/// Справка для агентов (`xfloat_guide`, ресурс xfloat://guide): сначала
/// памятка, потом разделы по темам, каждый за строкой `<!-- topic: имя -->`.
const GUIDE: &str = include_str!("mcp_guide.md");

/// Темы справки по порядку — порядок задаёт биты «уже показано».
const TOPICS: &[&str] = &["servers", "records", "mail", "google", "share", "people", "setup", "windows"];

/// Что из справки в этом подключении уже показали: бит 0 — памятка,
/// бит n+1 — тема `TOPICS[n]`.
static GUIDE_SHOWN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn topic_mark(t: &str) -> String {
    format!("<!-- topic: {t} -->")
}

/// Памятка — справка до первой темы. Её получает каждый агент.
fn guide_core() -> &'static str {
    GUIDE.split("<!-- topic: ").next().unwrap_or(GUIDE).trim_end()
}

/// Раздел справки по теме.
fn guide_topic(t: &str) -> Option<&'static str> {
    let from = GUIDE.find(&topic_mark(t))? + topic_mark(t).len();
    let rest = &GUIDE[from..];
    Some(rest.split("<!-- topic: ").next().unwrap_or(rest).trim())
}

/// Справка целиком — без служебных строк тем.
fn guide_all() -> String {
    let mut out = guide_core().to_string();
    for t in TOPICS {
        if let Some(body) = guide_topic(t) {
            out.push_str("\n\n");
            out.push_str(body);
        }
    }
    out
}

/// К какой теме справки относится инструмент.
fn topic_of(tool: &str) -> Option<&'static str> {
    Some(match tool {
        "xfloat_ssh" | "xfloat_job" | "xfloat_copy" | "xfloat_put_secret" | "xfloat_run"
        | "xfloat_web" | "xfloat_rdp" | "xfloat_smb" | "xfloat_reveal" => "servers",
        "xfloat_add" | "xfloat_edit" | "xfloat_delete" | "xfloat_move" | "xfloat_set_secret" | "xfloat_tag_rename"
        | "xfloat_pw_change" | "xfloat_key_deploy" | "xfloat_health" => "records",
        "xfloat_share" => "share",
        "xfloat_person_access" | "xfloat_person_access_revoke" | "xfloat_person_key" | "xfloat_key_grant"
        | "xfloat_key_revoke" | "xfloat_keys_list" => "people",
        "xfloat_setup" => "setup",
        "xfloat_gmail" | "xfloat_drive" | "xfloat_docs" | "xfloat_sheets" | "xfloat_calendar" => "google",
        t if t.starts_with("xfloat_mail_") || t.starts_with("xfloat_tg_") => "mail",
        _ => return None,
    })
}

fn topic_bit(t: &str) -> u32 {
    TOPICS.iter().position(|x| *x == t).map(|i| 1u32 << (i + 1)).unwrap_or(0)
}

/// Справка к ответу инструмента — только то, чего агент ещё не видел:
/// памятка с первым ответом подключения, раздел темы — с первым ответом
/// инструмента этой темы. Всю справку разом в переписку не кладём: она
/// длинная, а агенту нужна та часть, с которой он работает.
fn with_guide(name: &str, args: &Value, out: &mut Value, shown: &std::sync::atomic::AtomicU32) {
    use std::sync::atomic::Ordering::Relaxed;
    if name == "xfloat_guide" {
        // Отмечаем то, что агент сейчас и прочёл: по теме — тему, а
        // памятка тогда придёт со следующим ответом.
        let bits = match args.get("topic").and_then(Value::as_str).map(str::trim).unwrap_or("") {
            "" => 1,
            "all" => TOPICS.iter().fold(1, |b, t| b | topic_bit(t)),
            t => topic_bit(t),
        };
        shown.fetch_or(bits, Relaxed);
        return;
    }
    let mut want = 1u32;
    if let Some(t) = topic_of(name) {
        want |= topic_bit(t);
    }
    // На Windows свои правила нужны сразу, вместе с памяткой.
    if cfg!(windows) {
        want |= topic_bit("windows");
    }
    let fresh = want & !shown.fetch_or(want, Relaxed);
    if fresh == 0 {
        return;
    }
    let mut parts: Vec<&str> = Vec::new();
    if fresh & 1 != 0 {
        parts.push(guide_core());
    }
    for t in TOPICS {
        if fresh & topic_bit(t) != 0 {
            if let Some(body) = guide_topic(t) {
                parts.push(body);
            }
        }
    }
    if let Some(list) = out.get_mut("content").and_then(Value::as_array_mut) {
        list.insert(0, json!({"type": "text", "text": format!(
            "{}\n---\nСправка выше — один раз на подключение. Ниже — ответ на твой вызов {name}.", parts.join("\n\n"))}));
    }
}

/// `xfloat_guide`: без темы — памятка, с темой — её раздел, `all` — всё.
fn guide(a: &Value) -> Value {
    use std::sync::atomic::Ordering::Relaxed;
    let topic = a.get("topic").and_then(Value::as_str).map(str::trim).unwrap_or("");
    match topic {
        "" => ok(guide_core().to_string()),
        "all" => {
            GUIDE_SHOWN.fetch_or(u32::MAX, Relaxed);
            ok(guide_all())
        }
        t => match guide_topic(t).filter(|_| TOPICS.contains(&t)) {
            Some(body) => {
                GUIDE_SHOWN.fetch_or(topic_bit(t), Relaxed);
                ok(body.to_string())
            }
            None => fail(format!("темы «{t}» в справке нет; есть: {}, all", TOPICS.join(", "))),
        },
    }
}

/// Сторож отзыва. Пока у этого процесса идут команды, раз в 10 секунд
/// сверяемся со службой; доступа больше нет (отозван, истёк срок, служба
/// перезапущена и доступы забыла) — останавливаем всё, что запущено при
/// нём: и фоновые задачи, и обычные вызовы. Раньше отзыв закрывал только
/// ssh-соединения, а запущенный `tail` или долгий скрипт жил дальше.
fn revoke_guard() {
    use std::sync::atomic::Ordering;
    let _ = std::thread::Builder::new().name("revoke-guard".into()).spawn(|| loop {
        std::thread::sleep(std::time::Duration::from_secs(10));
        if exec::RUNNING.load(Ordering::Relaxed) == 0 {
            continue;
        }
        let r = ask(json!({"action": "mcp_status"}));
        // Служба не ответила — не гасим: может, она перезапускается, и
        // тогда следующий опрос скажет правду.
        if r.get("ok") != Some(&Value::Bool(true)) {
            continue;
        }
        if r.get("grant").is_none_or(Value::is_null) {
            exec::REVOKE_EPOCH.fetch_add(1, Ordering::Relaxed);
            eprintln!("xfloat mcp: доступа больше нет — останавливаю запущенные команды");
        }
    });
}

pub fn run() -> Result<()> {
    revoke_guard();
    // Обычный ssh агента — по соединению xFloat. Свои же ssh (мастера,
    // xfloat_ssh) помощник узнаёт по этой переменной и не трогает.
    #[cfg(unix)]
    {
        std::env::set_var(route::NO_ROUTE_ENV, "1");
        route::serve();
    }
    #[cfg(unix)]
    use std::os::fd::FromRawFd;
    // Свой буфер поверх fd 0, а не std::io::stdin(): перед перезапуском в
    // новую версию (см. `reexec_if_updated`) нужно знать, что в буфере не
    // лежит недочитанный запрос — иначе он пропал бы вместе со старым
    // процессом.
    // SAFETY: fd 0 открыт всё время жизни процесса; ManuallyDrop не даёт
    // закрыть его при выходе из функции.
    #[cfg(unix)]
    let raw = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(0) });
    // Windows: тот же приём поверх описателя stdin.
    #[cfg(windows)]
    let raw = std::mem::ManuallyDrop::new(unsafe {
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        std::fs::File::from_raw_handle(std::io::stdin().as_raw_handle())
    });
    let mut rd = std::io::BufReader::new(&*raw);
    remember_exe();
    if let Some(pending) = resume() {
        // Перезапустились в новую версию посреди подключения: ответить на
        // запрос, ради которого перезапускались, и сказать клиенту, что
        // список инструментов мог измениться.
        if let Ok(msg) = serde_json::from_str::<Value>(&pending) {
            if let Some(resp) = handle(&msg) {
                send(&resp)?;
            }
        }
        send(&json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}))?;
    }
    let mut line = String::new();
    loop {
        line.clear();
        if rd.read_line(&mut line)? == 0 {
            break;
        }
        let line = line.trim_end().to_string();
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => {
                send(&json!({"jsonrpc": "2.0", "id": null,
                    "error": {"code": -32700, "message": "parse error"}}))?;
                continue;
            }
        };
        // Приложение переустановили — файл программы уже другой, а служба
        // не признаёт процесс, чей файл подписи исчез. Переходим в новую
        // версию тем же процессом (те же stdin/stdout): клиенту не нужно
        // переподключаться.
        let is_call = msg.get("method").and_then(Value::as_str) == Some("tools/call");
        // Переход в новую версию — только когда никто не ждёт ответа: иначе
        // ответы идущих вызовов пропали бы вместе со старым процессом.
        if is_call && rd.buffer().is_empty() && IN_FLIGHT.load(Ordering::SeqCst) == 0 {
            reexec_if_updated(&line);
        }
        if is_call {
            IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                if let Some(resp) = handle(&msg) {
                    let _ = send(&resp);
                }
                IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
            });
            continue;
        }
        if let Some(resp) = handle(&msg) {
            send(&resp)?;
        }
        // Сразу после рукопожатия — «список инструментов обновился»:
        // клиент, державший старый список с прошлого подключения,
        // перечитает его сам (агент не видел новых sudo/via до ручного
        // Reconnect).
        if msg.get("method").and_then(Value::as_str) == Some("notifications/initialized") {
            send(&json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}))?;
        }
    }
    // Клиент ушёл — гасим браузер сессии и стираем его профиль с куками.
    remote::web_close();
    #[cfg(unix)]
    route::stop();
    Ok(())
}

/// «0.4.53+1a2b3c4d»: номер сборки и 8 знаков sha256 от списка
/// инструментов и памятки.
fn server_version() -> String {
    use sha2::Digest;
    let h = sha2::Sha256::digest(format!("{}{INSTRUCTIONS}", tools()).as_bytes());
    let tag: String = h.iter().take(4).map(|b| format!("{b:02x}")).collect();
    format!("{}+{tag}", env!("CARGO_PKG_VERSION"))
}

fn hide_share_phrases_in(out: &mut Value) {
    if let Some(list) = out.get_mut("content").and_then(Value::as_array_mut) {
        for item in list {
            if let Some(t) = item.get("text").and_then(Value::as_str) {
                let h = hide_share_phrases(t);
                if h != t {
                    item["text"] = json!(h);
                }
            }
        }
    }
}

const HIDDEN_PHRASE: &str = "[скрыто: пароль к файлу видит только получатель]";

/// Ссылка «Скопировать пароль» несёт слова во фрагменте — режем его.
fn hide_copy_links(text: &str) -> String {
    let page = crate::share_send::COPY_PAGE;
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(page) {
        out.push_str(&rest[..i + page.len()]);
        rest = &rest[i + page.len()..];
        if rest.starts_with('#') {
            let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '#' | '%' | '+' | '=')))
                .unwrap_or(rest.len());
            out.push_str("#[скрыто]");
            rest = &rest[end..];
        }
    }
    out.push_str(rest);
    out
}

fn hide_share_phrases(text: &str) -> String {
    let text = &hide_copy_links(text);
    let marks = crate::share_send::PHRASE_MARKS;
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    // Слова, найденные за меткой: та же фраза бывает в сообщении ещё раз
    // без метки рядом — строкой «для копирования» под сеткой.
    let mut seen: Vec<Vec<String>> = Vec::new();
    loop {
        let hit = marks.iter().filter_map(|m| rest.find(m).map(|i| (i, *m))).min_by_key(|(i, _)| *i);
        let Some((i, m)) = hit else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..i + m.len()]);
        rest = &rest[i + m.len()..];
        if let Some((eaten, words)) = phrase_span(rest) {
            out.push(' ');
            out.push_str(HIDDEN_PHRASE);
            rest = &rest[eaten..];
            if words.len() >= 6 && !seen.contains(&words) {
                seen.push(words);
            }
        }
    }
    for words in &seen {
        out = hide_sequence(&out, words);
    }
    out
}

/// Спрятать каждое повторение уже найденной фразы — подряд те же слова,
/// между ними что угодно из `skip_noise` (пробелы, теги, номера).
fn hide_sequence(text: &str, words: &[String]) -> String {
    let first = words[0].as_str();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    let mut from = 0;
    while let Some(k) = text[from..].find(first) {
        let i = from + k;
        // Перед словом — не буква; «\n» и «\t» JSON-вывода — тоже граница.
        let before = &text[..i];
        let start_ok = !before.ends_with(|c: char| c.is_ascii_alphabetic())
            || ["\\n", "\\t", "\\r"].iter().any(|e| before.ends_with(e) && !before.ends_with(&format!("\\{e}")));
        let mut j = i;
        let mut ok = start_ok;
        for (n, w) in words.iter().enumerate() {
            if !ok {
                break;
            }
            if n > 0 {
                j = skip_noise(text, j).0;
            }
            let end = j + w.len();
            ok = text[j..].starts_with(w.as_str())
                && !text[end..].starts_with(|c: char| c.is_ascii_alphabetic());
            if ok {
                j = end;
            }
        }
        if ok {
            out.push_str(&text[at..i]);
            out.push_str(HIDDEN_PHRASE);
            at = j;
            from = j;
        } else {
            from = i + first.len();
        }
    }
    out.push_str(&text[at..]);
    out
}

/// Сколько байт после метки занимают слова пароля — в любом виде
/// сообщения службы: строкой («(12 слов): a b c…»), сеткой текста
/// («1. a  2. b…»), HTML-карточкой (слова в ячейках таблицы, между ними
/// теги и &nbsp;), Telegram (метка, перевод строки и слова одним куском
/// — без номеров и «(12 слов)»); в JSON-выводе переводы строк — «\n».
/// Второе — сами слова. `None` — за меткой не пароль (например, тема
/// старого письма в списке).
fn phrase_span(s: &str) -> Option<(usize, Vec<String>)> {
    let mut i = 0;
    // «(12 слов):» или номер «1» перед словом — явный признак. Без них
    // паролем считаем только ровно 12 слов подряд: так тема письма с той
    // же меткой не съест соседние поля JSON.
    let mut sure = false;
    let lead = s.len() - s.trim_start().len();
    for lit in ["(12 слов):", "(12 words):"] {
        if s[lead..].starts_with(lit) {
            i = lead + lit.len();
            sure = true;
        }
    }
    let mut words = Vec::new();
    let mut end = 0;
    while words.len() < 12 {
        let (j, digit) = skip_noise(s, i);
        sure |= digit;
        let w = s[j..].bytes().take_while(u8::is_ascii_alphabetic).count();
        if w == 0 || !s[j..j + w].bytes().all(|c| c.is_ascii_lowercase()) {
            break;
        }
        words.push(s[j..j + w].to_string());
        i = j + w;
        end = i;
    }
    (!words.is_empty() && (sure || words.len() == 12)).then_some((end, words))
}

/// Пропустить то, что стоит между словами пароля: пробелы (и
/// неразрывные), номера, знаки, теги, сущности HTML, экранирование JSON.
/// Второе — встретилась ли цифра.
fn skip_noise(s: &str, mut i: usize) -> (usize, bool) {
    let mut digit = false;
    while let Some(c) = s[i..].chars().next() {
        let next = s[i + c.len_utf8()..].chars().next();
        let step = match c {
            c if c.is_whitespace() => c.len_utf8(),
            '0'..='9' => {
                digit = true;
                1
            }
            '.' | ',' | ':' | ';' | '(' | ')' | '"' | '\'' | '|' | '-' | '·' | '—' | '–' => c.len_utf8(),
            // \n, \" и \u00a0 в JSON-выводе.
            '\\' => match next {
                Some('u') => 6.min(s.len() - i),
                Some(n) if !n.is_ascii_alphanumeric() || "nrtbf".contains(n) => 1 + n.len_utf8(),
                _ => break,
            },
            '<' if next.is_some_and(|n| n.is_ascii_alphabetic() || n == '/' || n == '!') => match s[i..].find('>') {
                Some(k) => k + 1,
                None => break,
            },
            '&' => match s[i + 1..].find(';') {
                Some(k) if (1..=8).contains(&k) && s[i + 1..i + 1 + k].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'#') => k + 2,
                _ => break,
            },
            _ => break,
        };
        i += step;
    }
    (i, digit)
}

/// Файл программы на старте: путь и (устройство, inode).
static EXE: std::sync::OnceLock<(std::path::PathBuf, u64, u64)> = std::sync::OnceLock::new();

fn remember_exe() {
    use crate::plat::fs::MetadataExt;
    if let Ok(p) = std::env::current_exe() {
        if let Ok(m) = std::fs::metadata(&p) {
            let _ = EXE.set((p, m.dev(), m.ino()));
        }
    }
}

/// Файл программы заменили (новая установка) — exec нового с тем же
/// подключением. Состояние подключения (кто агент, показана ли справка,
/// текущий запрос) едет в переменной окружения. Не вышло — работаем дальше
/// старым, как раньше.
/// Windows: запущенный exe заменить нельзя вовсе (файл занят), установщик
/// закрывает клиентов сам — перескакивать не во что.
#[cfg(windows)]
fn reexec_if_updated(_pending: &str) {}

#[cfg(unix)]
fn reexec_if_updated(pending: &str) {
    use crate::plat::fs::MetadataExt;
    use std::os::unix::process::CommandExt;
    let Some((path, dev, ino)) = EXE.get() else { return };
    let Ok(m) = std::fs::metadata(path) else { return };
    if m.dev() == *dev && m.ino() == *ino {
        return;
    }
    let state = json!({
        "agent": agent(),
        "client": CLIENT.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        "guide": GUIDE_SHOWN.load(std::sync::atomic::Ordering::Relaxed),
        "pending": pending,
    });
    remote::web_close();
    let err = std::process::Command::new(path)
        .arg("mcp")
        .env("XFLOAT_MCP_RESUME", state.to_string())
        .exec();
    eprintln!("xfloat mcp: не перешёл в новую версию: {err}");
}

/// Продолжение подключения после exec: вернуть состояние, отдать запрос.
fn resume() -> Option<String> {
    let raw = std::env::var("XFLOAT_MCP_RESUME").ok()?;
    std::env::remove_var("XFLOAT_MCP_RESUME");
    let v: Value = serde_json::from_str(&raw).ok()?;
    if let Some(a) = v.get("agent").and_then(Value::as_str) {
        *AGENT.lock().unwrap_or_else(|e| e.into_inner()) = a.to_string();
    }
    if let Some(c) = v.get("client").and_then(Value::as_str) {
        *CLIENT.lock().unwrap_or_else(|e| e.into_inner()) = c.to_string();
    }
    // Прежняя версия писала сюда true/false: «справку показали» — памятка.
    let shown = match v.get("guide") {
        Some(Value::Bool(true)) => 1,
        Some(n) => n.as_u64().unwrap_or(0) as u32,
        None => 0,
    };
    GUIDE_SHOWN.store(shown, std::sync::atomic::Ordering::Relaxed);
    v.get("pending").and_then(Value::as_str).map(str::to_string)
}

/// Сколько вызовов инструментов сейчас идёт.
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Одно сообщение — одна строка; блокировка stdout на время записи, чтобы
/// ответы параллельных вызовов не перемешались.
fn send(v: &Value) -> Result<()> {
    let line = serde_json::to_string(v)?;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}")?;
    out.flush()?;
    Ok(())
}

/// Один JSON-RPC запрос → ответ. Уведомление (без `id`) ответа не ждёт.
fn handle(msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned()?;
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let result: std::result::Result<Value, (i64, String)> = match method {
        "initialize" => {
            set_agent(msg.pointer("/params/clientInfo/name").and_then(Value::as_str).unwrap_or(""));
            let ver = msg
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(PROTOCOL);
            Ok(json!({
                "protocolVersion": ver,
                "capabilities": {"tools": {"listChanged": true}, "resources": {}},
                // Версия с отпечатком списка инструментов: клиент, что
                // хранит описания по версии сервера, увидит новые поля
                // (sudo, via, role…) даже без смены номера сборки.
                "serverInfo": {"name": "xfloat", "version": server_version()},
                "instructions": INSTRUCTIONS,
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tools()})),
        "resources/list" => Ok(json!({"resources": [{
            "uri": "xfloat://guide", "name": "xFloat: справка для агентов",
            "mimeType": "text/markdown",
        }]})),
        "resources/read" => match msg.pointer("/params/uri").and_then(Value::as_str) {
            Some("xfloat://guide") => Ok(json!({"contents": [{
                "uri": "xfloat://guide", "mimeType": "text/markdown", "text": guide_all(),
            }]})),
            _ => Err((-32602, "unknown resource".into())),
        },
        "tools/call" => {
            let name = msg.pointer("/params/name").and_then(Value::as_str).unwrap_or("");
            let args = msg.pointer("/params/arguments").cloned().unwrap_or(json!({}));
            let started = std::time::Instant::now();
            DENIED.with(|c| c.set(false));
            let mut out = call_tool(name, &args);
            hide_share_phrases_in(&mut out);
            journal(name, &args, &out, started.elapsed().as_secs());
            // Памятка — к первому ответу подключения, что бы агент ни
            // вызвал первым, раздел темы — к первому ответу её инструмента:
            // так правила гарантированно оказываются у агента, а не «если
            // догадается вызвать xfloat_guide». Процесс MCP живёт ровно
            // одно подключение — флаги на процесс.
            with_guide(name, &args, &mut out, &GUIDE_SHOWN);
            Ok(out)
        }
        _ => Err((-32601, format!("method not found: {method}"))),
    };
    Some(match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err((code, m)) => json!({"jsonrpc": "2.0", "id": id,
            "error": {"code": code, "message": m}}),
    })
}

fn tools() -> Value {
    // По json! на инструмент: один на все упирается в предел рекурсии
    // макроса.
    let mut v = Value::Array(vec![
        json!({
            "name": "xfloat_guide",
            "description": "Справка xFloat. Без topic — памятка и список тем; с topic — раздел целиком.",
            "inputSchema": {"type": "object", "properties": {
                "topic": {"type": "string", "enum": ["servers", "records", "mail", "google", "share", "people", "setup", "windows", "all"]},
            }},
        }),
        json!({
            "name": "xfloat_status",
            "description": "Состояние xFloat и твоего доступа: срок, область, что разрешено. Вызывай первым.",
            "inputSchema": {"type": "object", "properties": {}},
        }),
        json!({
            "name": "xfloat_request_access",
            "description": "Попросить у владельца доступ или недостающие права. Он подтверждает один раз на весь срок.",
            "inputSchema": {"type": "object", "properties": {
                "reason": {"type": "string", "description": "Коротко: зачем доступ, какие записи/серверы нужны"},
                "role": {"type": "string", "description": "Твоя роль в этой работе, 2–4 слова: «DevOps портала»"}
            }, "required": ["reason"]},
        }),
        json!({
            "name": "xfloat_search",
            "description": "Найти записи в пределах доступа: имена, логины, адреса, входы (id), описание, сроки паролей. Секретов в ответе нет. Пустой query — все записи.",
            "inputSchema": {"type": "object", "properties": {
                "query": {"type": "string", "description": "Часть имени, адреса, логина, тега или категории"},
                "folder": {"type": "string", "description": "Папка (тег) вместе с вложенными"},
                "category": {"type": "string", "description": "Категория записи: web, srv, net, mail, db, biz…"},
                "tier": {"type": "string", "enum": ["norm", "crit"], "description": "Уровень входа"},
                "kind": {"type": "string", "description": "Вид входа: ssh, web, rdp, smb, db, token, vnc, winbox"},
                "stale_days": {"type": "integer", "description": "Пароль не менялся N дней и дольше"},
                "due": {"type": "integer", "description": "Срок смены прошёл или наступит через N дней (0 — уже прошёл)"},
            }},
        }),
        json!({
            "name": "xfloat_ssh",
            "description": "Команда на сервере записи, когда обычный `ssh` в терминале не подходит: нет терминала, xFloat на Windows, нужен sudo с паролем записи или фон. Вход делает xFloat. Команда должна кончаться сама.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string", "description": "Точное имя записи (из xfloat_search)"},
                "command": {"type": "string", "description": "Команда для удалённого shell"},
                "access": {"type": "string", "description": "id доступа карточки (v2), если их несколько"},
                "method": {"type": "string", "enum": ["auto", "key", "password"], "description": "Как входить; по умолчанию auto"},
                "sudo": {"type": "boolean", "description": "Через sudo; пароль записи подаст xFloat"},
                "via": {"type": "string", "description": "Запись промежуточного хоста; не задан — «ходить через» у входа"},
                "timeout_sec": {"type": "integer", "description": "Секунды: по умолчанию 30; больше 120 — уйдёт в фон"},
                "background": {"type": "boolean", "description": "Фоном: ответ сразу с номером задачи, вывод — xfloat_job"},
            }, "required": ["record", "command"]},
        }),
        exec::job_schema(),
        json!({
            "name": "xfloat_setup",
            "description": "Чек-лист настройки xFloat: что готово и что сделать. Работает и без доступа. open — открыть экран в окне xFloat.",
            "inputSchema": {"type": "object", "properties": {
                "open": {"type": "string", "enum": ["secrets", "keys", "devices", "exchange", "settings", "help", "ai", "comm", "people", "ready"]},
            }},
        }),
        json!({
            "name": "xfloat_person_access",
            "description": "Выдать человеку из «Людей» личный доступ к серверу: свой ключ, свой аккаунт и карточка, которую потом отправляют через xfloat_share. Владелец подтверждает.",
            "inputSchema": {"type": "object", "properties": {
                "person": {"type": "string", "description": "id или точное ФИО из «Людей»"},
                "record": {"type": "string", "description": "Запись сервера"},
                "access": {"type": "string", "description": "id SSH-входа сервера, если их несколько"},
                "login": {"type": "string", "description": "Аккаунт человека на сервере; не root"},
            }, "required": ["person", "record"]},
        }),
        json!({
            "name": "xfloat_person_access_revoke",
            "description": "Отозвать личный доступ человека: с сервера record или, без него, со всех. Владелец подтверждает.",
            "inputSchema": {"type": "object", "properties": {
                "person": {"type": "string"},
                "record": {"type": "string", "description": "Один сервер; не задан — все"},
            }, "required": ["person"]},
        }),
        json!({
            "name": "xfloat_person_key",
            "description": "Вписать человеку из «Людей» его открытый SSH-ключ; вход на сервер потом выдаёт xfloat_key_grant. Владелец подтверждает.",
            "inputSchema": {"type": "object", "properties": {
                "person": {"type": "string", "description": "id или точное ФИО из «Людей» (xfloat_share list_people=true)"},
                "pubkey": {"type": "string", "description": "Открытый ключ одной строкой"},
            }, "required": ["person", "pubkey"]},
        }),
        json!({
            "name": "xfloat_put_secret",
            "description": "Положить пароль или токен записи в файл на сервере — мимо тебя: значение подставит xFloat. Владелец подтверждает. Только Linux и macOS.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string", "description": "Запись, ЧЕЙ секрет кладём"},
                "access": {"type": "string", "description": "id входа этой записи, если их несколько"},
                "server": {"type": "string", "description": "Запись сервера, КУДА кладём (вход — как у xfloat_ssh)"},
                "server_access": {"type": "string"},
                "method": {"type": "string", "enum": ["auto", "key", "password"], "description": "Как входить на сервер; по умолчанию auto"},
                "path": {"type": "string", "description": "Полный путь на сервере: /… или ~/…"},
                "mode": {"type": "string", "description": "Права, по умолчанию 600"},
                "sudo": {"type": "boolean", "description": "Писать через sudo"},
                "via": {"type": "string"},
                "newline": {"type": "boolean", "description": "Добавить перевод строки в конце"},
            }, "required": ["record", "server", "path"]},
        }),
        json!({
            "name": "xfloat_copy",
            "description": "Файл на сервер (upload) или с сервера (download) тем же входом, что у xfloat_ssh. sudo нет. Большое — background=true.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string", "description": "Точное имя записи сервера"},
                "direction": {"type": "string", "enum": ["upload", "download"]},
                "local": {"type": "string", "description": "Путь на этом компьютере (файл; ~ — домашняя папка)"},
                "remote": {"type": "string", "description": "Путь на сервере"},
                "access": {"type": "string"},
                "method": {"type": "string", "enum": ["auto", "key", "password"]},
                "via": {"type": "string", "description": "Промежуточный хост; не задан — «ходить через» у входа"},
                "timeout_sec": {"type": "integer", "description": "По умолчанию 30, обычный вызов не больше 120; больше — фоном"},
                "background": {"type": "boolean"},
            }, "required": ["record", "direction", "local", "remote"]},
        }),
        json!({
            "name": "xfloat_run",
            "description": run_description(),
            "inputSchema": {"type": "object", "properties": {
                "command": {"type": "string"},
                "secrets": {"type": "object", "additionalProperties": {"type": "string"}},
                "cwd": {"type": "string"},
                "timeout_sec": {"type": "integer", "description": "Предел в секундах, по умолчанию 30, не больше 600"},
            }, "required": ["command", "secrets"]},
        }),
        json!({
            "name": "xfloat_web",
            "description": "Браузер без окна для веб-панелей записей. login — войти логином, паролем и кодом 2FA записи (вводятся только на её адрес); дальше open, click, fill, text, back, eval, screenshot, close.",
            "inputSchema": {"type": "object", "properties": {
                "action": {"type": "string", "enum": ["login", "open", "click", "fill", "text", "back", "eval", "screenshot", "close"]},
                "record": {"type": "string", "description": "Запись для login и подстановок"},
                "access": {"type": "string", "description": "id доступа карточки, если веб-входов несколько"},
                "url": {"type": "string", "description": "Куда перейти перед действием; у login по умолчанию — адрес записи"},
                "target": {"type": "string", "description": "Номер элемента из ответа, текст или CSS"},
                "value": {"type": "string", "description": "Текст; {{password}}, {{username}}, {{totp}} подставит xFloat — только на адресе записи"},
                "submit": {"type": "boolean", "description": "Нажать Enter после ввода"},
                "js": {"type": "string"},
                "screenshot": {"type": "boolean", "description": "Приложить снимок после действия"},
                "insecure_tls": {"type": "boolean", "description": "Свой сервер с самоподписанным сертификатом"},
                "timeout_sec": {"type": "integer", "description": "По умолчанию 60"},
            }, "required": ["action"]},
        }),
        json!({
            "name": "xfloat_smb",
            "description": if cfg!(windows) {
                "Файловая шара (SMB) записи; нужна share. command через «;»: ls, cd, pwd, get ФАЙЛ C:\\путь, put C:\\путь ФАЙЛ, mkdir, rm, rmdir. По умолчанию ls."
            } else {
                "Файловая шара (SMB) записи. Без share — список шар. command — команды smbclient через «;»: ls, cd, get ФАЙЛ /путь, put /путь ФАЙЛ, mkdir, rm. По умолчанию ls."
            },
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string"},
                "access": {"type": "string"},
                "share": {"type": "string", "description": "Имя шары, если его нет в адресе записи"},
                "path": {"type": "string", "description": "Папка внутри шары"},
                "command": {"type": "string"},
                "timeout_sec": {"type": "integer"},
            }, "required": ["record"]},
        }),
        json!({
            "name": "xfloat_rdp",
            "description": "Windows записи: check — проверить логин и пароль по RDP; run — выполнить PowerShell по WinRM.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string"},
                "access": {"type": "string"},
                "action": {"type": "string", "enum": ["check", "run"]},
                "command": {"type": "string", "description": "PowerShell для run"},
                "https": {"type": "boolean"},
                "winrm_port": {"type": "integer"},
                "transport": {"type": "string", "enum": ["ntlm", "kerberos", "basic", "credssp"]},
                "timeout_sec": {"type": "integer"},
            }, "required": ["record"]},
        }),
        json!({
            "name": "xfloat_health",
            "description": "Проверка паролей в пределах доступа: слабые, повторы, давно не менялись; hibp=true — ещё и утечки. Только вердикты, значений нет.",
            "inputSchema": {"type": "object", "properties": {
                "hibp": {"type": "boolean", "description": "Проверять утечки через HIBP (сеть). По умолчанию нет"},
            }},
        }),
        json!({
            "name": "xfloat_edit",
            "description": "Поправить поля записей и их входов (не секреты). Указывай только меняемое. Сначала dry_run=true. Нужна разрешённая правка.",
            "inputSchema": {"type": "object", "properties": {
                "changes": {"type": "array", "items": {"type": "object", "properties": {
                    "record": {"type": "string", "description": "Текущее имя записи"},
                    "name": {"type": "string"}, "category": {"type": "string"},
                    "tag": {"type": "string", "description": "Пустая строка — снять тег"},
                    "username": {"type": "string"}, "addr": {"type": "string"},
                    "desc": {"type": "string"},
                    "auth": {"type": "array", "items": {"type": "string"}, "description": "Способы входа: pass, ssh, totp, passkey, fido, token, cert"},
                    "access": {"type": "string", "description": "id доступа карточки"},
                    "access_username": {"type": "string"}, "access_addr": {"type": "string"},
                    "access_kind": {"type": "string", "description": "web, ssh, rdp, smb, vnc, winbox, db, token или other (значение без входа)"},
                    "access_label": {"type": "string", "description": "Назначение входа, 1–3 слова"},
                    "access_sudo": {"type": "boolean", "description": "Учётка с правами администратора"},
                    "access_via": {"type": "string", "description": "Запись промежуточного хоста; пустая строка — напрямую"},
                    "access_change_by": {"type": "string", "description": "«Сменить до» (у токена — когда истекает): ГГГГ-ММ-ДД; пустая строка — снять"},
                    "access_rotate_days": {"type": "integer", "description": "Менять каждые N дней; 0 — без политики"},
                    "access_used_in": {"type": "array", "items": {"type": "string"}, "description": "Где ещё используется пароль; список заменяется целиком"},
                }, "required": ["record"]}},
                "dry_run": {"type": "boolean"},
            }, "required": ["changes"]},
        }),
        json!({
            "name": "xfloat_add",
            "description": "Завести запись или дописать входы в существующую. Пароль: generate, owner, value или none; secret_file и secret_cmd — xFloat прочтёт его сам. Сначала dry_run=true.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string", "description": "Имя записи — новой или существующей"},
                "category": {"type": "string", "description": "web, srv, net, mail, db, biz или своя"},
                "tag": {"type": "string", "description": "Тег проекта/места, например «Работа/Серверы»"},
                "addr": {"type": "string"}, "desc": {"type": "string"},
                "accesses": {"type": "array", "items": {"type": "object", "properties": {
                    "kind": {"type": "string", "enum": ["web", "ssh", "rdp", "smb", "vnc", "winbox", "db", "token", "other"]},
                    "username": {"type": "string", "description": "Логин; у токена — чей он, необязателен"},
                    "addr": {"type": "string"},
                    "label": {"type": "string", "description": "Назначение входа"},
                    "sudo": {"type": "boolean"},
                    "crit": {"type": "boolean", "description": "Критичный уровень: прод, деньги, ключи API"},
                    "password": {"type": "string", "enum": ["generate", "owner", "value", "none"]},
                    "secret": {"type": "string", "description": "Только при password=value"},
                    "length": {"type": "integer", "description": "Для generate: 8–128, по умолчанию 20"},
                    "charset": {"type": "string", "enum": ["full", "alnum", "digits", "words"], "description": "Для generate; words — слова через дефис"},
                    "via": {"type": "string", "description": "Запись промежуточного хоста"},
                    "secret_file": {"type": "object", "description": "Пароль — файл на сервере: xFloat прочтёт его входом записи record", "properties": {
                        "record": {"type": "string"}, "path": {"type": "string"},
                        "access": {"type": "string"}, "sudo": {"type": "boolean"},
                    }, "required": ["record", "path"]},
                    "secret_cmd": {"type": "string", "description": format!("Пароль — вывод локальной команды ({})", SHELL_WORD)},
                }, "required": ["kind"]}},
                "dry_run": {"type": "boolean"},
            }, "required": ["record", "accesses"]},
        }),
        json!({
            "name": "xfloat_key_deploy",
            "description": "Поставить SSH-ключ xFloat на сервер записи и проверить вход ключом. Нужна разрешённая правка.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string"},
                "access": {"type": "string", "description": "id SSH-входа, если их несколько"},
            }, "required": ["record"]},
        }),
        json!({
            "name": "xfloat_pw_change",
            "description": "Сменить пароль входа на сервисе: xFloat придумает новый, сменит, проверит вход и сохранит; при сбое — откат. backend не указан — определит по входу.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string"},
                "access": {"type": "string", "description": "id входа, чей пароль менять, если их несколько"},
                "backend": {"type": "string", "enum": ["linux", "postgres", "forgejo", "proxmox", "windows"]},
                "ssh_access": {"type": "string", "description": "postgres: id SSH-входа, через который идти"},
                "token": {"type": "string", "description": "forgejo: запись с токеном администратора — «Запись» или «Запись#id-входа»"},
                "length": {"type": "integer", "description": "Длина нового пароля 8–128, по умолчанию 20"},
                "charset": {"type": "string", "enum": ["full", "alnum", "digits", "words"]},
            }, "required": ["record"]},
        }),
        json!({
            "name": "xfloat_set_secret",
            "description": "Сохранить во вход пароль или закрытый ключ SSH из файла на сервере (secret_file) или из вывода команды (secret_cmd) — мимо тебя. Нужна разрешённая правка.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string", "description": "Запись, в чей вход сохранить"},
                "access": {"type": "string", "description": "id входа; обязателен, если входов несколько"},
                "secret_file": {"type": "object", "properties": {
                    "record": {"type": "string", "description": "Запись сервера, где лежит файл"},
                    "path": {"type": "string"}, "access": {"type": "string"}, "sudo": {"type": "boolean"},
                }, "required": ["record", "path"]},
                "secret_cmd": {"type": "string"},
                "cwd": {"type": "string", "description": "Папка для secret_cmd"},
                "timeout_sec": {"type": "integer"},
            }, "required": ["record"]},
        }),
        json!({
            "name": "xfloat_delete",
            "description": "Удалить запись или один её вход (access). Сначала dry_run=true; без него владелец подтверждает в окне.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string"},
                "access": {"type": "string", "description": "id входа; без него удаляется вся запись"},
                "dry_run": {"type": "boolean"},
            }, "required": ["record"]},
        }),
        json!({
            "name": "xfloat_move",
            "description": "Перенести вход с паролем из одной записи в другую. Сначала dry_run=true; владелец подтверждает.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string", "description": "Откуда"},
                "access": {"type": "string", "description": "id входа"},
                "to": {"type": "string", "description": "Куда — имя другой записи"},
                "dry_run": {"type": "boolean"},
            }, "required": ["record", "access", "to"]},
        }),
        json!({
            "name": "xfloat_tag_rename",
            "description": "Переименовать папку (тег) вместе с вложенными: from → to. Или records + to — разложить записи по папке. Сначала dry_run=true.",
            "inputSchema": {"type": "object", "properties": {
                "from": {"type": "string"},
                "to": {"type": "string"},
                "records": {"type": "array", "items": {"type": "string"}},
                "dry_run": {"type": "boolean"},
            }, "required": ["to"]},
        }),
        json!({
            "name": "xfloat_tg_chats",
            "description": "Чаты Telegram, к которым тебе выдан доступ: account, id, название, вид, непрочитанные.",
            "inputSchema": {"type": "object", "properties": {
                "account": {"type": "string", "description": "Аккаунт или бот; пусто — все выданные"},
                "query": {"type": "string", "description": "Часть названия; пусто — все"},
                "limit": {"type": "integer", "description": "По умолчанию 50, до 200"},
            }},
        }),
        json!({
            "name": "xfloat_tg_read",
            "description": "Сообщения чата Telegram, старые первыми; file — имя и размер файла, с save_dir — и сам файл. Прочитанными не помечаются.",
            "inputSchema": {"type": "object", "properties": {
                "account": {"type": "string", "description": "account чата; пусто — основной аккаунт"},
                "chat": {"type": "string", "description": "id чата или точное название"},
                "limit": {"type": "integer", "description": "По умолчанию 30, до 200"},
                "before": {"type": "integer", "description": "next_before из ответа — листать назад"},
                "since": {"type": "string", "description": "Не старше: unix-время или «30m», «2h», «1d»"},
                "message_id": {"type": "integer", "description": "Только это сообщение"},
                "save_dir": {"type": "string", "description": "Куда сохранить файлы (абсолютный путь)"},
            }, "required": ["chat"]},
        }),
        json!({
            "name": "xfloat_tg_send",
            "description": "Отправить текст и/или файлы в чат Telegram от имени владельца или бота. Каждую отправку владелец подтверждает.",
            "inputSchema": {"type": "object", "properties": {
                "account": {"type": "string", "description": "Как в xfloat_tg_read"},
                "chat": {"type": "string", "description": "Как в xfloat_tg_read"},
                "text": {"type": "string", "description": "До 4096 знаков; с файлами — подпись"},
                "attach_paths": {"type": "array", "items": {"type": "string"}, "description": "Как в xfloat_mail_draft"},
            }, "required": ["chat"]},
        }),
        json!({
            "name": "xfloat_reveal",
            "description": "Крайний случай: показать значение секрета. Каждый показ владелец подтверждает PIN и касанием; значение попадёт в переписку.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string"},
                "access": {"type": "string"},
                "reason": {"type": "string", "description": "Зачем нужно значение — это увидит владелец"},
            }, "required": ["record", "reason"]},
        }),
    ]);
    // Почта — отдельным списком: один json! на все инструменты упирается
    // в предел рекурсии макроса.
    if let (Some(l), Some(m)) = (v.as_array_mut(), mail_tools().as_array()) {
        l.extend(m.iter().cloned());
    }
    if let Some(l) = v.as_array_mut() {
        l.push(share_tool());
        l.push(journal_tool());
        l.extend(people_key_tools());
        l.extend(google_tools());
    }
    v
}

fn google_tools() -> Vec<Value> {
    let account = json!({"type": "string", "description": "Аккаунт Google: адрес или имя до @; один — можно не указывать"});
    let mut list = vec![
        json!({
            "name": "xfloat_gmail",
            "description": "Gmail владельца. op: search, read, labels, label_create, modify, trash, draft, send, filters, filter_create, filter_delete.",
            "inputSchema": {"type": "object", "properties": {
                "account": account.clone(),
                "op": {"type": "string", "enum": ["search", "read", "labels", "label_create", "modify", "trash", "draft", "send", "filters", "filter_create", "filter_delete"]},
                "query": {"type": "string", "description": "search: синтаксис Gmail — from:, subject:, is:unread, label:, newer_than:2d"},
                "limit": {"type": "integer", "description": "search: 1–50, по умолчанию 20"},
                "page_token": {"type": "string"},
                "id": {"type": "string", "description": "id письма (read) или фильтра (filter_delete)"},
                "ids": {"type": "array", "items": {"type": "string"}},
                "add": {"type": "array", "items": {"type": "string"}, "description": "Метки: имя или id (INBOX, UNREAD, STARRED, IMPORTANT)"},
                "remove": {"type": "array", "items": {"type": "string"}},
                "archive": {"type": "boolean", "description": "Снять INBOX"},
                "name": {"type": "string"},
                "to": {"type": "string", "description": "Адресаты через запятую"},
                "cc": {"type": "string"},
                "subject": {"type": "string"},
                "text": {"type": "string", "description": "Обычный текст"},
                "thread_id": {"type": "string", "description": "draft: в эту переписку"},
                "filter": {"type": "object", "properties": {
                    "from": {"type": "string"}, "to": {"type": "string"}, "subject": {"type": "string"},
                    "query": {"type": "string"}, "negated_query": {"type": "string"}, "has_attachment": {"type": "boolean"},
                    "add_labels": {"type": "array", "items": {"type": "string"}},
                    "remove_labels": {"type": "array", "items": {"type": "string"}},
                    "archive": {"type": "boolean"}, "mark_read": {"type": "boolean"}, "star": {"type": "boolean"},
                    "important": {"type": "boolean"}, "trash": {"type": "boolean"}}},
            }, "required": ["op"]},
        }),
        json!({
            "name": "xfloat_drive",
            "description": "Google Диск. op: list, get, export, upload, mkdir, move, permissions, share, unshare, trash. id — id или ссылка.",
            "inputSchema": {"type": "object", "properties": {
                "account": account.clone(),
                "op": {"type": "string", "enum": ["list", "get", "export", "upload", "mkdir", "move", "permissions", "share", "unshare", "trash"]},
                "query": {"type": "string", "description": "list: синтаксис Drive — name contains 'x', mimeType = '…'"},
                "folder": {"type": "string", "description": "id папки"},
                "limit": {"type": "integer", "description": "list: 1–100, по умолчанию 30"},
                "page_token": {"type": "string"},
                "id": {"type": "string"},
                "format": {"type": "string", "description": "export: txt, md, html, pdf, docx, csv, xlsx; по умолчанию Документ → текст, Таблица → CSV"},
                "save_to": {"type": "string", "description": "export: путь нового локального файла"},
                "name": {"type": "string"},
                "content": {"type": "string", "description": "upload: текст файла"},
                "path": {"type": "string", "description": "upload: локальный файл, до 25 МБ"},
                "mime": {"type": "string"},
                "as_google": {"type": "boolean", "description": "upload: текст → Документ, CSV → Таблица"},
                "to": {"type": "string", "description": "move: id папки"},
                "email": {"type": "string", "description": "share: кому"},
                "anyone": {"type": "boolean", "description": "share: всем, у кого есть ссылка"},
                "role": {"type": "string", "enum": ["reader", "commenter", "writer"]},
                "notify": {"type": "boolean"},
                "permission_id": {"type": "string"},
            }, "required": ["op"]},
        }),
        json!({
            "name": "xfloat_docs",
            "description": "Google Документы. op: read, create, append, replace. id — id или ссылка.",
            "inputSchema": {"type": "object", "properties": {
                "account": account.clone(),
                "op": {"type": "string", "enum": ["read", "create", "append", "replace"]},
                "id": {"type": "string"}, "title": {"type": "string"}, "text": {"type": "string"},
                "find": {"type": "string"}, "replace": {"type": "string"}, "match_case": {"type": "boolean"},
            }, "required": ["op"]},
        }),
        json!({
            "name": "xfloat_sheets",
            "description": "Google Таблицы. op: read (без range — список листов), append, update, create. id — id или ссылка.",
            "inputSchema": {"type": "object", "properties": {
                "account": account.clone(),
                "op": {"type": "string", "enum": ["read", "append", "update", "create"]},
                "id": {"type": "string"}, "range": {"type": "string", "description": "«Лист1!A1:C20»"}, "title": {"type": "string"},
                "rows": {"type": "array", "items": {"type": "array"}, "description": "Строки — списки ячеек"},
            }, "required": ["op"]},
        }),
        json!({
            "name": "xfloat_calendar",
            "description": "Google Календарь. op: calendars, list, create. calendar — id, по умолчанию основной.",
            "inputSchema": {"type": "object", "properties": {
                "account": account,
                "op": {"type": "string", "enum": ["calendars", "list", "create"]},
                "calendar": {"type": "string"},
                "from": {"type": "string", "description": "list: ГГГГ-ММ-ДД или с временем и смещением (+03:00); без смещения — UTC; по умолчанию с сегодня"},
                "to": {"type": "string"},
                "query": {"type": "string"}, "limit": {"type": "integer"},
                "summary": {"type": "string"}, "start": {"type": "string"}, "end": {"type": "string"},
                "description": {"type": "string"}, "location": {"type": "string"},
                "attendees": {"type": "array", "items": {"type": "string"}},
            }, "required": ["op"]},
        }),
    ];
    // Отдельно от литерала: полей у xfloat_gmail больше, чем json! берёт разом.
    let gmail = &mut list[0]["inputSchema"]["properties"];
    gmail["html"] = json!({"type": "string", "description": "draft, send: письмо с оформлением, как в xfloat_mail_draft"});
    gmail["attach_paths"] = json!({"type": "array", "items": {"type": "string"},
        "description": "draft, send: как в xfloat_mail_draft"});
    list
}

/// Локальный файл для почты и Google (вложение, загрузка, выгрузка): не
/// каталог службы и не ключи — их агенту наружу не уносить.
fn local_path_ok(p: &str, must_exist: bool) -> Result<std::path::PathBuf, String> {
    let raw = std::path::PathBuf::from(p.trim());
    if !raw.is_absolute() {
        return Err("нужен абсолютный путь".into());
    }
    let full = if must_exist {
        raw.canonicalize().map_err(|_| format!("файла {} нет", raw.display()))?
    } else {
        let parent = raw.parent().and_then(|d| d.canonicalize().ok()).ok_or_else(|| format!("папки для {} нет", raw.display()))?;
        parent.join(raw.file_name().ok_or("нужно имя файла")?)
    };
    let home = std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default());
    let data = crate::daemon::dir();
    let data = data.canonicalize().unwrap_or(data);
    for bad in [data, home.join(".ssh"), home.join(".gnupg")] {
        if full.starts_with(&bad) {
            deny_mark();
            return Err(format!("{} — закрытая папка: файлы службы xFloat и ключи наружу не передаются", bad.display()));
        }
    }
    Ok(full)
}

fn read_local(p: &str) -> Result<(String, String), String> {
    use base64::Engine;
    let path = local_path_ok(p, true)?;
    let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err(format!("{} — не файл", path.display()));
    }
    if meta.len() > crate::google_api::FILE_CAP as u64 {
        return Err("файл больше 25 МБ".into());
    }
    let data = std::fs::read(&path).map_err(|e| e.to_string())?;
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    Ok((name, base64::engine::general_purpose::STANDARD.encode(data)))
}

/// Вложения письма: `attach_paths` (список) и `attach_path` (один файл)
/// → `[{name, data_b64}]` для службы. Размеры сверяются до чтения: ради
/// отказа 25 МБ в память не берём.
fn attach_files(a: &Value) -> Result<Option<Value>, String> {
    let mut paths: Vec<String> = Vec::new();
    let mut add = |v: &Value| match v.as_str().map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => {
            paths.push(p.to_string());
            Ok(())
        }
        None => Err("attach_paths — список абсолютных путей к файлам".to_string()),
    };
    match a.get("attach_paths") {
        None | Some(Value::Null) => {}
        Some(Value::Array(l)) => {
            for v in l {
                add(v)?;
            }
        }
        Some(v) => add(v)?,
    }
    if let Some(v) = a.get("attach_path").filter(|v| v.as_str().is_some_and(|p| !p.trim().is_empty())) {
        add(v)?;
    }
    if paths.is_empty() {
        return Ok(None);
    }
    if paths.len() > crate::mail::MAX_FILES {
        return Err(format!("вложений больше {}", crate::mail::MAX_FILES));
    }
    let mut total = 0u64;
    for p in &paths {
        let full = local_path_ok(p, true)?;
        let meta = std::fs::metadata(&full).map_err(|e| format!("{}: {e}", full.display()))?;
        if !meta.is_file() {
            return Err(format!("{} — не файл", full.display()));
        }
        total += meta.len();
    }
    if total > crate::mail::ATTACH_CAP as u64 {
        return Err("вложения вместе больше 25 МБ".into());
    }
    let mut out = Vec::with_capacity(paths.len());
    for p in &paths {
        let (name, b64) = read_local(p)?;
        out.push(json!({"name": name, "data_b64": b64}));
    }
    Ok(Some(json!(out)))
}

/// xfloat_gmail / drive / docs / sheets / calendar → служба (`mcp_google`).
/// Файлы с диска читает и пишет этот процесс — с правами самого агента;
/// служба чужих путей не открывает.
fn google(name: &str, a: &Value) -> Value {
    use base64::Engine;
    let mut req = a.clone();
    req["action"] = json!("mcp_google");
    req["tool"] = json!(name.trim_start_matches("xfloat_"));
    let op = a.get("op").and_then(Value::as_str).unwrap_or("");
    let path_of = |k: &str| a.get(k).and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string);
    if name == "xfloat_gmail" && matches!(op, "send" | "draft") {
        match attach_files(a) {
            Ok(Some(list)) => req["attachments"] = list,
            Ok(None) => {}
            Err(e) => return fail(e),
        }
        if let Some(m) = req.as_object_mut() {
            m.remove("attach_path");
            m.remove("attach_paths");
        }
    }
    if name == "xfloat_drive" && op == "upload" && a.get("content").is_none() {
        if let Some(p) = path_of("path") {
            match read_local(&p) {
                Ok((n, b)) => {
                    req["data_b64"] = json!(b);
                    if a.get("name").and_then(Value::as_str).unwrap_or("").is_empty() {
                        req["name"] = json!(n);
                    }
                }
                Err(e) => return fail(e),
            }
        }
    }
    let save_to = if name == "xfloat_drive" && op == "export" { path_of("save_to") } else { None };
    if let Some(p) = &save_to {
        match local_path_ok(p, false) {
            Ok(full) if full.exists() => return fail(format!("{} уже есть — выбери новое имя", full.display())),
            Ok(_) => req["save"] = json!(true),
            Err(e) => return fail(e),
        }
    }
    let r = ask(req);
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(err_of(&r));
    }
    let mut r = r;
    if let (Some(p), Some(b)) = (&save_to, r.get("data_b64").and_then(Value::as_str)) {
        let data = match base64::engine::general_purpose::STANDARD.decode(b) {
            Ok(d) => d,
            Err(e) => return fail(e.to_string()),
        };
        if let Err(e) = std::fs::OpenOptions::new().write(true).create_new(true).open(p)
            .and_then(|mut f| std::io::Write::write_all(&mut f, &data)) {
            return fail(format!("{p}: {e}"));
        }
        r["saved_to"] = json!(p);
    }
    if let Some(m) = r.as_object_mut() {
        m.remove("ok");
        m.remove("data_b64");
        // Текст выгрузки при сохранении в файл — уже в файле.
        if save_to.is_some() {
            m.remove("text");
        }
    }
    ok(serde_json::to_string_pretty(&r).unwrap_or_default())
}

/// Свой журнал агента (волна 5A). Только механика — правила в справке.
fn journal_tool() -> Value {
    json!({
        "name": "xfloat_journal",
        "description": "Твои действия через xFloat по журналу: что, когда, с какими записями, чем кончилось. Свежие первыми.",
        "inputSchema": {"type": "object", "properties": {
            "since": {"type": "string", "description": "С какой даты: ГГГГ-ММ-ДД (или unix-секунды числом)"},
            "limit": {"type": "integer", "description": "Сколько строк, 1–500; по умолчанию 50"},
        }},
    })
}

/// Ключи людей на серверах (волна 5B): кто пускается по authorized_keys,
/// выдать и отозвать вход человеку из «Людей».
fn people_key_tools() -> Vec<Value> {
    vec![
        json!({
            "name": "xfloat_keys_list",
            "description": "Кто пускается на сервер записи: строки authorized_keys по аккаунтам с владельцем (ours, backup, person, unknown) и отпечатком.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string"},
                "access": {"type": "string", "description": "id SSH-входа, если их несколько"},
            }, "required": ["record"]},
        }),
        json!({
            "name": "xfloat_key_grant",
            "description": "Выдать человеку из «Людей» вход на сервер его собственным ключом (аккаунт login). Владелец подтверждает.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string"},
                "access": {"type": "string", "description": "id SSH-входа, если их несколько"},
                "person": {"type": "string", "description": "id или точное ФИО из «Людей»"},
                "login": {"type": "string", "description": "Аккаунт на сервере: строчные латинские, цифры, - и _"},
            }, "required": ["record", "person"]},
        }),
        json!({
            "name": "xfloat_key_revoke",
            "description": "Убрать с сервера ключи человека (person) или одну строку по отпечатку (fingerprint). Владелец подтверждает.",
            "inputSchema": {"type": "object", "properties": {
                "record": {"type": "string"},
                "access": {"type": "string", "description": "id SSH-входа, если их несколько"},
                "person": {"type": "string", "description": "id или точное ФИО из «Людей»"},
                "fingerprint": {"type": "string", "description": "SHA256:… из xfloat_keys_list"},
                "login": {"type": "string"},
            }, "required": ["record"]},
        }),
    ]
}

/// «Поделиться» записями с человеком: файл одним каналом, пароль — другим.
fn share_tool() -> Value {
    let via = json!({"description": "Канал: tg или mail (адрес и чат — из карточки человека) либо {kind, account, chat | to}",
        "oneOf": [{"type": "string", "enum": ["tg", "mail"]},
                  {"type": "object", "properties": {
                      "kind": {"type": "string", "enum": ["tg", "mail"]},
                      "account": {"type": "string", "description": "Аккаунт, бот или ящик владельца"},
                      "chat": {"type": "string", "description": "id чата или точное название"},
                      "to": {"type": "string", "description": "Адрес почты"}}}]});
    json!({
        "name": "xfloat_share",
        "description": "Передать записи человеку: шифрованный файл одним каналом, пароль к нему — другим (mode). Секретов и пароля ты не видишь. Сначала dry_run=true; владелец подтверждает. list_people=true — кому можно.",
        "inputSchema": {"type": "object", "properties": {
                "message": {"type": "string", "description": "Сообщение получателю к файлу: как подключиться; до 500 знаков, без секретов"},
            "records": {"type": "array", "items": {"type": "string"}, "description": "Имена записей из твоего доступа"},
            "person": {"type": "string", "description": "id или точное ФИО из «Людей»"},
            "new_person": {"type": "object", "description": "Если человека нет в «Людях»; заведётся после «да» владельца",
                "properties": {
                    "name": {"type": "string", "description": "ФИО"},
                    "position": {"type": "string"},
                    "telegram": {"type": "object", "properties": {
                        "account": {"type": "string"},
                        "chat": {"type": "string", "description": "id чата из xfloat_tg_chats"},
                        "title": {"type": "string"}}},
                    "email": {"type": "string"}},
                "required": ["name"]},
            "file_via": via.clone(),
            "phrase_via": via,
            "same_channel": {"type": "boolean", "description": "Без mode: разрешить один канал для файла и пароля"},
            "mode": {"type": "string", "enum": ["tg_mail", "mail_tg", "tg_two", "tg_one", "mail_two", "mail_one"],
                "description": "tg_mail (по умолчанию) — файл в Telegram, пароль почтой; mail_tg — наоборот; остальные — один канал, только по просьбе владельца"},
            "together": {"type": "boolean", "description": "Без mode: одним письмом или сообщением; нужен и same_channel=true"},
            "dry_run": {"type": "boolean", "description": "Только показать, что уйдёт"},
            "list_people": {"type": "boolean", "description": "Показать «Людей»: id, ФИО, каналы"},
        }},
    })
}

/// Передача: ответ службы словами. Пароля к файлу в ответе нет и не бывает.
fn share(a: &Value) -> Value {
    let mut req = json!({"action": "mcp_share"});
    for k in ["records", "person", "new_person", "file_via", "phrase_via", "mode", "same_channel", "together", "dry_run", "list_people", "message"] {
        if let Some(v) = a.get(k) {
            req[k] = v.clone();
        }
    }
    let r = ask(req);
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(err_of(&r));
    }
    let g = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    if let Some(list) = r.get("people").and_then(Value::as_array) {
        if list.is_empty() {
            return ok("Справочник «Люди» пуст. Нового человека передай в new_person — владелец подтвердит.".into());
        }
        let lines: Vec<String> = list.iter().map(|p| {
            let s = |k: &str| p.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            let ch: Vec<&str> = p["channels"].as_array().map(|c| c.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
            let pos = if s("position").is_empty() { String::new() } else { format!(" — {}", s("position")) };
            format!("• {} · {}{} · каналы: {}", s("id"), s("name"), pos,
                if ch.is_empty() { "нет".to_string() } else { ch.join(", ") })
        }).collect();
        return ok(lines.join("\n"));
    }
    if r["dry_run"].as_bool() == Some(true) {
        return ok(format!("Пробный прогон, ничего не отправлено. Будет:\n{}\n\
Без dry_run владелец подтвердит это в окне xFloat (ждём его ответа до 2 минут).", g("plan")));
    }
    if r["together"].as_bool() == Some(true) {
        return ok(format!("Отправлено, владелец подтвердил. Записей: {} → {}. Файл и пароль вместе: {}.",
            r["records"].as_u64().unwrap_or(0), g("to"), g("file_via")));
    }
    ok(format!("Отправлено, владелец подтвердил. Записей: {} → {}. Файл: {}. Пароль: {}.",
        r["records"].as_u64().unwrap_or(0), g("to"), g("file_via"), g("phrase_via")))
}

fn mail_tools() -> Value {
    json!([
        {
            "name": "xfloat_mail_folders",
            "description": "Папки почтового ящика владельца. Нужен доступ ко всему ящику.",
            "inputSchema": {"type": "object", "properties": {
                "account": {"type": "string", "description": "Ящик: имя (gmail), адрес или подпись; один ящик — можно не указывать"},
            }},
        },
        {
            "name": "xfloat_mail_search",
            "description": "Письма в папке: uid, от кого, кому, тема, дата; новые первыми. Без условий — последние письма.",
            "inputSchema": {"type": "object", "properties": {
                "account": {"type": "string"},
                "folder": {"type": "string", "description": "Имя папки, роль (inbox, sent, drafts, trash, junk, archive) или * — все папки; по умолчанию inbox"},
                "query": {"type": "string", "description": "Текст в письме (тема, адреса, тело)"},
                "from": {"type": "string", "description": "Отправитель: адрес или часть имени"},
                "since": {"type": "string", "description": "Не раньше даты, ГГГГ-ММ-ДД"},
                "limit": {"type": "integer", "description": "Сколько писем, по умолчанию 20, не больше 100"},
            }},
        },
        {
            "name": "xfloat_mail_read",
            "description": "Письмо по uid из поиска: заголовки, текст, список вложений; с save_dir — и сами файлы. Прочитанным не помечается.",
            "inputSchema": {"type": "object", "properties": {
                "account": {"type": "string"},
                "folder": {"type": "string", "description": "Имя или роль; по умолчанию inbox"},
                "uid": {"description": "uid из поиска как есть: число, у Exchange — строка",
                        "oneOf": [{"type": "integer"}, {"type": "string"}]},
                "save_dir": {"type": "string", "description": "Папка для вложений (абсолютный путь), до 25 МБ"},
                "attachment": {"type": "string", "description": "С save_dir: только это вложение, по имени"},
            }, "required": ["uid"]},
        },
        {
            "name": "xfloat_mail_draft",
            "description": "Положить письмо в черновики ящика: никуда не уходит, владелец решит сам.",
            "inputSchema": {"type": "object", "properties": {
                "account": {"type": "string"},
                "to": {"type": "string", "description": "Адресаты через запятую"},
                "cc": {"type": "string"},
                "subject": {"type": "string"},
                "text": {"type": "string", "description": "Текст письма (обычный текст). С html не обязателен"},
                "html": {"type": "string", "description": "Письмо с оформлением: таблицы, жирный, списки, ссылки. Без скриптов, форм, картинок и стилей по ссылке"},
                "attach_paths": {"type": "array", "items": {"type": "string"}, "description": "Локальные файлы-вложения, абсолютные пути; вместе до 25 МБ"},
                "reply_to_uid": {"description": "Ответ в цепочке: uid исходного письма; тема и адресат — от него"},
                "reply_folder": {"type": "string", "description": "Папка исходного письма; по умолчанию inbox"},
                "replace_uid": {"description": "uid своего прошлого черновика: новый его заменит"},
            }},
        },
        {
            "name": "xfloat_mail_send",
            "description": "Отправить письмо от имени владельца. Каждую отправку он подтверждает: видит адресатов, тему, вложения и начало текста.",
            "inputSchema": {"type": "object", "properties": {
                "account": {"type": "string"},
                "to": {"type": "string", "description": "Адресаты через запятую"},
                "cc": {"type": "string"},
                "subject": {"type": "string"},
                "text": {"type": "string", "description": "Обычный текст. С html не обязателен"},
                "html": {"type": "string", "description": "Как в xfloat_mail_draft"},
                "attach_paths": {"type": "array", "items": {"type": "string"}, "description": "Как в xfloat_mail_draft"},
                "reply_to_uid": {"description": "Как в xfloat_mail_draft"},
                "reply_folder": {"type": "string"},
            }},
        },
        {
            "name": "xfloat_mail_move",
            "description": "Переложить письма в другую папку: по uid из поиска или по условиям filter. Сначала dry_run=true; без него владелец подтверждает. До 500 писем за раз.",
            "inputSchema": {"type": "object", "properties": {
                "account": {"type": "string"},
                "folder": {"type": "string", "description": "Откуда: имя или роль; по умолчанию inbox"},
                "uids": {"type": "array", "items": {"oneOf": [{"type": "integer"}, {"type": "string"}]},
                         "description": "uid как в xfloat_mail_search; либо uids, либо filter"},
                "filter": {"type": "object", "description": "Условия; все заданные должны совпасть", "properties": {
                    "from": {"type": "string", "description": "Часть отправителя: адрес или имя"},
                    "subject": {"type": "string", "description": "Тема содержит"},
                    "subject_starts": {"type": "string", "description": "Тема начинается с"},
                    "older_than_hours": {"type": "integer", "description": "Пришло раньше, чем N часов назад"},
                    "since": {"type": "string", "description": "Не раньше даты, ГГГГ-ММ-ДД"},
                }},
                "to": {"type": "string", "description": "Папка назначения; новая — с create=true («INBOX/Счета» — внутри входящих)"},
                "create": {"type": "boolean", "description": "Завести папку to, если её нет"},
                "dry_run": {"type": "boolean", "description": "Только показать, что попадёт; ничего не менять"},
            }, "required": ["to"]},
        },
        {
            "name": "xfloat_mail_delete",
            "description": "Убрать письма в корзину ящика (насовсем xFloat не удаляет). Отбор как у xfloat_mail_move; владелец подтверждает.",
            "inputSchema": {"type": "object", "properties": {
                "account": {"type": "string"},
                "folder": {"type": "string", "description": "Откуда: имя или роль; по умолчанию inbox"},
                "uids": {"type": "array", "items": {"oneOf": [{"type": "integer"}, {"type": "string"}]}},
                "filter": {"type": "object", "description": "Те же условия, что у xfloat_mail_move"},
                "dry_run": {"type": "boolean"},
            }},
        },
        {
            "name": "xfloat_mail_rules",
            "description": "Правила уборки ящика, которые xFloat выполняет сам раз в полчаса: list, add, remove, run. Изменения и прогон без dry_run владелец подтверждает.",
            "inputSchema": {"type": "object", "properties": {
                "account": {"type": "string"},
                "op": {"type": "string", "enum": ["list", "add", "remove", "run"]},
                "rule": {"type": "object", "description": "Для add", "properties": {
                    "name": {"type": "string"},
                    "folder": {"type": "string", "description": "Откуда: имя или роль (как в поиске); по умолчанию inbox"},
                    "from_contains": {"type": "string"},
                    "subject_starts": {"type": "string"},
                    "subject_contains": {"type": "string"},
                    "action": {"type": "string", "description": "move_to:<папка> или delete (в корзину)"},
                    "older_than_hours": {"type": "integer", "description": "0 — сразу"},
                }, "required": ["action"]},
                "rule_id": {"type": "string", "description": "Для remove; для run — одно правило вместо всех включённых"},
                "dry_run": {"type": "boolean"},
            }, "required": ["op"]},
        },
    ])
}

fn ok(text: String) -> Value {
    json!({"content": [{"type": "text", "text": text}]})
}

fn fail(text: String) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": true})
}

/// Текст ответа инструмента.
fn text_of(v: &Value) -> &str {
    v["content"][0]["text"].as_str().unwrap_or("")
}

/// Что ssh говорит, когда у знакомого сервера сменился ключ: имя хоста
/// (как в known_hosts: `host` или `[host]:port`) и новый отпечаток.
fn hostkey_changed(out: &str) -> Option<(String, String)> {
    if !out.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") {
        return None;
    }
    // «Host key for [203.0.113.4]:2222 has changed and you have requested strict checking.»
    let host = out.lines()
        .find_map(|l| l.trim().strip_prefix("Host key for ")
            .and_then(|r| r.split(" has changed").next()))
        .map(str::to_string)?;
    // «The fingerprint for the ED25519 key sent by the remote host is\nSHA256:….»
    let fp = out.split_whitespace()
        .find(|w| w.starts_with("SHA256:"))
        .map(|w| w.trim_end_matches('.').to_string())
        .unwrap_or_default();
    Some((host, fp))
}

/// Отпечаток ключа, который сейчас записан в known_hosts для `host`.
fn known_fp(host: &str) -> String {
    Command::new("ssh-keygen").args(["-l", "-F", host]).output().ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).split_whitespace()
            .find(|w| w.starts_with("SHA256:")).unwrap_or("").to_string())
        .unwrap_or_default()
}

fn hostkey_gate(res: &Value, record: &str) -> Option<Result<(), String>> {
    if res.get("isError").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let (host, new) = hostkey_changed(text_of(res))?;
    let old = known_fp(&host);
    let r = ask(json!({"action": "mcp_hostkey_confirm", "host": host, "record": record,
        "old": old, "new": new}));
    if r["ok"] != true {
        return Some(Err(r["error"].as_str().unwrap_or("владелец не доверил новому ключу сервера").to_string()));
    }
    let _ = Command::new("ssh-keygen").args(["-R", &host]).output();
    Some(Ok(()))
}

static AGENT: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// Клиент MCP из `initialize` («Claude Code»). Служба собирает имя агента
/// сама — из этого и папки процесса, которую узнаёт у ядра; доступ она
/// ищет по самому процессу, а не по имени (aibind.rs).
static CLIENT: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

fn agent() -> String {
    let a = AGENT.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if a.is_empty() { "ИИ-агент".into() } else { a }
}

fn set_agent(client: &str) {
    let nice = match client {
        "claude-code" | "claude_code" => "Claude Code".to_string(),
        "" => "ИИ-агент".to_string(),
        c => c.to_string(),
    };
    let dir = std::env::current_dir().ok()
        .and_then(|d| d.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default();
    *CLIENT.lock().unwrap_or_else(|e| e.into_inner()) = nice.clone();
    let name: String = if dir.is_empty() { nice } else { format!("{nice} · {dir}") };
    *AGENT.lock().unwrap_or_else(|e| e.into_inner()) = name.chars().take(80).collect();
}

/// Запрос к службе через шлюз MCP.
fn ask(mut req: Value) -> Value {
    req["via"] = json!("mcp");
    req["agent"] = json!(agent());
    req["client"] = json!(CLIENT.lock().unwrap_or_else(|e| e.into_inner()).clone());
    let r = match crate::daemon::call(req) {
        Ok(v) => v,
        Err(e) => json!({"ok": false, "error": e.to_string()}),
    };
    if r.get("denied") == Some(&Value::Bool(true)) {
        deny_mark();
    }
    r
}

thread_local! {
    static DENIED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Отметить отказ xFloat в текущем вызове инструмента.
pub(crate) fn deny_mark() {
    DENIED.with(|c| c.set(true));
}

fn denied() -> bool {
    DENIED.with(|c| c.get())
}

fn err_of(r: &Value) -> String {
    r.get("error")
        .and_then(Value::as_str)
        .unwrap_or("служба ответила без пояснения")
        .to_string()
}

/// Инструменты-правки: их удачный итог служба пишет в журнал сама.
const WRITE_TOOLS: &[&str] = &["xfloat_add", "xfloat_edit", "xfloat_delete", "xfloat_move",
    "xfloat_set_secret", "xfloat_tag_rename", "xfloat_key_deploy", "xfloat_pw_change",
    "xfloat_key_grant", "xfloat_key_revoke"];

/// Действие агента — в журнал службы: что, с какой записью, куда, итог.
/// Значений секретов тут нет и быть не может: пишем аргументы ИИ, а он
/// секретов не знает. Команду — первые 160 знаков: «что делал агент»
/// без команды не ответить.
fn journal(name: &str, a: &Value, out: &Value, secs: u64) {
    if let Some(log) = journal_req(name, a, out, secs, denied()) {
        let _ = ask(log);
    }
}

fn journal_req(name: &str, a: &Value, out: &Value, secs: u64, refused: bool) -> Option<Value> {
    if matches!(name, "xfloat_guide" | "xfloat_status" | "xfloat_search" | "xfloat_request_access" | "xfloat_setup"
        | "xfloat_journal") {
        return None;
    }
    // Чтение, черновик и отправку пишет служба сама (mail_read / mail_draft
    // / mail_send) — с темой и адресатами, которых здесь не видно. Вторая
    // строка «ИИ поработал» про то же действие была бы дублем в ленте.
    if matches!(name, "xfloat_mail_read" | "xfloat_mail_draft" | "xfloat_mail_send") {
        return None;
    }
    // Уборку служба пишет сама (mail_move / mail_delete / mail_rule /
    // mail_cleanup) — со счётом и папками. Здесь — только пробы и список.
    if matches!(name, "xfloat_mail_move" | "xfloat_mail_delete" | "xfloat_mail_rules")
        && a.get("dry_run").and_then(Value::as_bool) != Some(true)
        && !(name == "xfloat_mail_rules" && a.get("op").and_then(Value::as_str).unwrap_or("list") == "list")
    {
        return None;
    }
    // Telegram журналит сама служба (tg_read / tg_send): у неё и решение
    // шлюза, и итог доставки. Вторая запись «ai_use» задвоила бы ленту.
    if name.starts_with("xfloat_tg_") {
        return None;
    }
    // Google журналит служба сама (google_read / change / send / share /
    // delete): с адресами, темами и именами файлов, но без содержимого.
    if matches!(name, "xfloat_gmail" | "xfloat_drive" | "xfloat_docs" | "xfloat_sheets" | "xfloat_calendar") {
        return None;
    }
    // Передачу служба пишет сама одним событием share_sent (кому, что,
    // какими каналами, итог) — и отказы тоже. Здесь — только пробы и
    // взгляд в справочник.
    if name == "xfloat_share" && a.get("dry_run").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    // Удавшуюся правку служба уже записала сама — с тем, ЧТО изменилось.
    // Здесь остаются пробы (dry_run) и отказы.
    let dry = a.get("dry_run").and_then(Value::as_bool) == Some(true);
    let failed = out.get("isError").and_then(Value::as_bool) == Some(true);
    if WRITE_TOOLS.contains(&name) && !dry && !failed {
        return None;
    }
    let s = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let record = match name {
        "xfloat_run" => a.get("secrets").and_then(Value::as_object)
            .map(|m| m.values().filter_map(Value::as_str)
                .map(|v| v.rsplit_once('#').map(|(n, _)| n).unwrap_or(v).to_string())
                .collect::<Vec<_>>().join(", "))
            .unwrap_or_default(),
        "xfloat_edit" => a.get("changes").and_then(Value::as_array)
            .map(|l| l.iter().filter_map(|c| c.get("record").and_then(Value::as_str))
                .collect::<Vec<_>>().join(", "))
            .unwrap_or_default(),
        _ => s("record"),
    };
    let tool = name.trim_start_matches("xfloat_");
    let what = match name {
        "xfloat_ssh" | "xfloat_run" | "xfloat_smb" => s("command"),
        "xfloat_person_key" => s("person"),
        "xfloat_person_access" | "xfloat_person_access_revoke" => format!("{} · {}", s("person"),
            if s("record").is_empty() { "все серверы".to_string() } else { s("record") }),
        "xfloat_put_secret" => format!("секрет → {}:{}", s("server"), s("path")),
        "xfloat_copy" => format!("{} {} {} {}", s("direction"), s("local"),
            if s("direction") == "upload" { "→" } else { "←" }, s("remote")),
        "xfloat_web" => [s("action"), s("url"), s("text")].into_iter()
            .filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" "),
        "xfloat_rdp" => [s("action"), s("command")].into_iter()
            .filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" "),
        "xfloat_reveal" => s("reason"),
        "xfloat_delete" => format!("{}{}", s("access"), if dry { " (проверка)" } else { "" }),
        "xfloat_move" => format!("{} → {}{}", s("access"), s("to"), if dry { " (проверка)" } else { "" }),
        "xfloat_tag_rename" => format!("«{}» → «{}»{}", s("from"), s("to"), if dry { " (проверка)" } else { "" }),
        "xfloat_set_secret" => match a.get("secret_file") {
            Some(f) if !f.is_null() => format!("из файла {} на «{}»", f["path"].as_str().unwrap_or(""),
                f["record"].as_str().unwrap_or("")),
            _ => format!("из команды {}", s("secret_cmd")),
        },
        "xfloat_add" if dry => "(проверка)".into(),
        "xfloat_share" => format!("{} → {} (проверка)",
            a.get("records").and_then(Value::as_array).map(|l| l.iter().filter_map(Value::as_str)
                .collect::<Vec<_>>().join(", ")).unwrap_or_default(),
            a.get("person").and_then(Value::as_str)
                .or_else(|| a.pointer("/new_person/name").and_then(Value::as_str)).unwrap_or("")),
        "xfloat_key_grant" | "xfloat_key_revoke" => [s("person"), s("fingerprint"), s("login")].into_iter()
            .filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" "),
        "xfloat_mail_folders" => s("account"),
        "xfloat_mail_move" | "xfloat_mail_delete" => format!("{} {} → {} (проверка)", s("account"),
            if s("folder").is_empty() { "INBOX".to_string() } else { s("folder") },
            if name == "xfloat_mail_delete" { "корзина".to_string() } else { s("to") }),
        "xfloat_mail_rules" => format!("{} {}{}", s("account"), s("op"), if dry { " (проверка)" } else { "" }),
        "xfloat_mail_search" => [s("account"), s("folder"), s("query"), s("from"), s("since")].into_iter()
            .filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" "),
        "xfloat_edit" => format!("правок: {}{}",
            a.get("changes").and_then(Value::as_array).map(|l| l.len()).unwrap_or(0),
            if a.get("dry_run").and_then(Value::as_bool) == Some(true) { " (проверка)" } else { "" }),
        _ => String::new(),
    };
    let mut detail: String = format!("{tool}: {what}").chars().take(160).collect();
    // Длительность и причина неудачи — чтобы по журналу было видно, ПОЧЕМУ
    // вызов не прошёл (предел, отказ, вход), а не только «не удалось».
    if secs >= 1 {
        detail.push_str(&format!(" · {secs} с"));
    }
    let mut log = json!({"action": "mcp_log", "record": record, "ok": !failed});
    if failed {
        detail.push_str(&format!(" · {}", fail_why(out)));
        log["res"] = json!(if refused { "deny" } else { "err" });
        // Неудача правки — под тем же событием, что и её удача.
        if !dry {
            if let Some(ev) = fail_event(name) {
                log["ev"] = json!(ev);
            }
        }
    }
    log["detail"] = json!(detail);
    Some(log)
}

/// Событие журнала, под которым служба пишет УДАЧУ этого инструмента-
/// правки: неудачу кладём под то же имя.
fn fail_event(tool: &str) -> Option<&'static str> {
    crate::audit::event_for(match tool {
        "xfloat_add" => "mcp_add",
        "xfloat_edit" => "mcp_edit",
        "xfloat_delete" => "mcp_delete",
        "xfloat_move" => "mcp_move",
        "xfloat_set_secret" => "mcp_set_secret",
        "xfloat_tag_rename" => "mcp_tag_rename",
        "xfloat_key_deploy" => "mcp_key_deploy",
        "xfloat_pw_change" => "mcp_pw_change",
        "xfloat_key_grant" => "server_key_grant",
        "xfloat_key_revoke" => "server_key_revoke",
        _ => return None,
    })
}

/// Причина неудачи одной строкой для журнала.
fn fail_why(out: &Value) -> String {
    let t = out.pointer("/content/0/text").and_then(Value::as_str).unwrap_or("");
    let pick = |needle: &str| t.lines().find(|l| l.contains(needle)).map(str::trim);
    let why = if let Some(l) = pick("Не запускаю") {
        l.split('.').next().unwrap_or(l).to_string()
    } else if t.contains("прервано по пределу") || t.contains("прервано пределом") {
        "прервано по пределу".to_string()
    } else if let Some(l) = pick("Permission denied").or_else(|| pick("не удалось войти")) {
        l.to_string()
    } else if let Some(l) = pick("код выхода") {
        l.to_string()
    } else {
        // Первая непустая строка: ответ, начатый с пустой, давал в журнале
        // неудачу без причины.
        t.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").to_string()
    };
    if why.trim().is_empty() {
        return "причина не названа".into();
    }
    why.chars().take(80).collect()
}

fn request_access(reason: &str, role: &str) -> Value {
    let r = ask(json!({"action": "mcp_request", "reason": reason, "role": role}));
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(err_of(&r));
    }
    ok(format!("Запрос отправлен владельцу от имени «{}». Он подтвердит его в xFloat PIN и касанием; \
после этого вызови xfloat_status и продолжай.", agent()))
}

fn call_tool(name: &str, a: &Value) -> Value {
    let s = |k: &str| a.get(k).and_then(Value::as_str).map(str::to_string);
    match name {
        "xfloat_guide" => guide(a),
        "xfloat_status" => status(),
        "xfloat_request_access" => request_access(&s("reason").unwrap_or_default(),
            &s("role").unwrap_or_default()),
        "xfloat_search" => search(a),
        "xfloat_journal" => journal_own(a),
        "xfloat_ssh" => match (s("record"), s("command")) {
            (Some(r), Some(c)) => ssh(&r, &c, s("access"), s("method"), timeout_of(a),
                a.get("sudo").and_then(Value::as_bool) == Some(true), s("via"),
                a.get("background").and_then(Value::as_bool) == Some(true)),
            _ => fail("нужны record и command".into()),
        },
        "xfloat_job" => exec::job_tool(a),
        "xfloat_setup" => setup(a),
        "xfloat_person_access" => person_access(a, false),
        "xfloat_person_access_revoke" => person_access(a, true),
        "xfloat_person_key" => match (s("person"), s("pubkey")) {
            (Some(pr), Some(k)) => {
                let r = ask(json!({"action": "mcp_person_key", "person": pr, "pubkey": k}));
                if r.get("ok") != Some(&Value::Bool(true)) {
                    fail(err_of(&r))
                } else if r["already"].as_bool() == Some(true) {
                    ok(format!("Этот ключ ({}) у «{}» уже есть — ничего не менял.", r["fingerprint"].as_str().unwrap_or(""), r["person"].as_str().unwrap_or("")))
                } else {
                    ok(format!("Ключ {} добавлен в карточку «{}» (владелец подтвердил). Выдать вход на сервер — xfloat_key_grant.",
                        r["fingerprint"].as_str().unwrap_or(""), r["person"].as_str().unwrap_or("")))
                }
            }
            _ => fail("нужны person и pubkey".into()),
        },
        "xfloat_put_secret" => match (s("record"), s("server"), s("path")) {
            (Some(r), Some(sv), Some(pth)) => put_secret(&r, s("access"), &sv, s("server_access"), s("method"), &pth,
                &s("mode").unwrap_or_default(), a.get("sudo").and_then(Value::as_bool) == Some(true), s("via"),
                a.get("newline").and_then(Value::as_bool) == Some(true)),
            _ => fail("нужны record, server и path".into()),
        },
        "xfloat_copy" => match (s("record"), s("direction"), s("local"), s("remote")) {
            (Some(r), Some(d), Some(l), Some(m)) => copy(&r, s("access"), s("method"), s("via"), &d, &l, &m,
                timeout_of(a), a.get("background").and_then(Value::as_bool) == Some(true)),
            _ => fail("нужны record, direction, local и remote".into()),
        },
        "xfloat_run" => match s("command") {
            Some(c) if exec::refuse(&c).is_some() => fail(exec::refuse(&c).unwrap_or_default()),
            Some(c) => run_local(&c, a.get("secrets"), s("cwd"), timeout_of(a).min(600)),
            None => fail("нужна command".into()),
        },
        "xfloat_web" => remote::web(a),
        "xfloat_smb" => remote::smb(a),
        "xfloat_rdp" => remote::rdp(a),
        "xfloat_health" => health(a.get("hibp").and_then(Value::as_bool) == Some(true)),
        "xfloat_edit" => edit(a),
        "xfloat_add" => add(a),
        "xfloat_set_secret" => set_secret(a),
        "xfloat_delete" | "xfloat_move" => {
            let action = if name == "xfloat_delete" { "mcp_delete" } else { "mcp_move" };
            let mut req = json!({"action": action, "record": s("record").unwrap_or_default(),
                "dry_run": a.get("dry_run").and_then(Value::as_bool) == Some(true)});
            for k in ["access", "to"] {
                if let Some(v) = s(k) { req[k] = json!(v); }
            }
            let r = ask(req);
            if r.get("ok") != Some(&Value::Bool(true)) {
                return fail(err_of(&r));
            }
            if r["dry_run"].as_bool() == Some(true) {
                return ok(format!("Пробный прогон, ничего не изменено. Будет: {}\n\
Без dry_run владелец подтвердит это в окне xFloat (ждём его ответа до 2 минут).",
                    r["plan"].as_str().unwrap_or("")));
            }
            ok(format!("Готово, владелец подтвердил: {}", if name == "xfloat_delete" { "удалено" } else { "перенесено" }))
        }
        "xfloat_tag_rename" => {
            let mut req = a.clone();
            req["action"] = json!("mcp_tag_rename");
            let r = ask(req);
            if r.get("ok") != Some(&Value::Bool(true)) {
                return fail(err_of(&r));
            }
            let diff: Vec<String> = r["diff"].as_array().map(|d| d.iter().filter_map(Value::as_str)
                .map(|x| format!("• {x}")).collect()).unwrap_or_default();
            let head = if r["dry_run"].as_bool() == Some(true) {
                "Пробный прогон, ничего не записано. Будет:".to_string()
            } else if diff.is_empty() {
                "Ни одна запись в пределах доступа не подошла — ничего не изменено.".to_string()
            } else {
                format!("Переименовано у записей: {}.", r["applied"].as_u64().unwrap_or(0))
            };
            ok(format!("{head}\n{}", diff.join("\n")))
        }
        "xfloat_key_deploy" | "xfloat_pw_change" => {
            let action = if name == "xfloat_key_deploy" { "mcp_key_deploy" } else { "mcp_pw_change" };
            let mut req = json!({"action": action, "record": s("record").unwrap_or_default()});
            if let Some(acc) = s("access") { req["access"] = json!(acc); }
            for k in ["length", "charset", "backend", "ssh_access", "token"] {
                if let Some(v) = a.get(k) { req[k] = v.clone(); }
            }
            let r = ask(req);
            if r.get("ok") != Some(&Value::Bool(true)) {
                return fail(err_of(&r));
            }
            ok(serde_json::to_string_pretty(&r).unwrap_or_default())
        }
        "xfloat_tg_chats" | "xfloat_tg_read" | "xfloat_tg_send" => {
            let mut req = a.clone();
            req["action"] = json!(format!("mcp_{}", name.trim_start_matches("xfloat_")));
            // Файлы читает и пишет этот процесс — правами агента; службе
            // уходят байты, а не пути.
            let save_dir = match save_dir_of(a) {
                Ok(d) if name == "xfloat_tg_read" => d,
                Ok(_) => None,
                Err(e) => return fail(e),
            };
            if let Some(m) = req.as_object_mut() {
                for k in ["save_dir", "attach_paths", "attach_path", "attachments", "attachment", "with_files"] {
                    m.remove(k);
                }
            }
            if save_dir.is_some() {
                req["with_files"] = json!(true);
            }
            if name == "xfloat_tg_send" {
                match attach_files(a) {
                    Ok(Some(list)) => req["attachments"] = list,
                    Ok(None) => {}
                    Err(e) => return fail(e),
                }
            }
            let r = ask(req);
            if r.get("ok") != Some(&Value::Bool(true)) {
                return fail(err_of(&r));
            }
            ok(tg_text(r, save_dir.as_deref()))
        }
        "xfloat_reveal" => match (s("record"), s("reason")) {
            (Some(r), Some(why)) => reveal(&r, s("access"), &why),
            _ => fail("нужны record и reason".into()),
        },
        "xfloat_mail_folders" | "xfloat_mail_search" | "xfloat_mail_read" | "xfloat_mail_draft"
        | "xfloat_mail_send" | "xfloat_mail_move" | "xfloat_mail_delete" | "xfloat_mail_rules" => mail(name, a),
        "xfloat_share" => share(a),
        "xfloat_gmail" | "xfloat_drive" | "xfloat_docs" | "xfloat_sheets" | "xfloat_calendar" => google(name, a),
        "xfloat_keys_list" | "xfloat_key_grant" | "xfloat_key_revoke" => {
            let mut req = json!({"action": format!("mcp_{}", name.trim_start_matches("xfloat_"))});
            for k in ["record", "access", "person", "fingerprint", "login"] {
                if let Some(v) = s(k).filter(|v| !v.is_empty()) { req[k] = json!(v); }
            }
            let r = ask(req);
            if r.get("ok") != Some(&Value::Bool(true)) {
                return fail(err_of(&r));
            }
            let mut r = r;
            if let Some(m) = r.as_object_mut() {
                m.remove("ok");
            }
            ok(serde_json::to_string_pretty(&r).unwrap_or_default())
        }
        _ => fail(format!("нет такого инструмента: {name}")),
    }
}

/// Итог «переложить»/«в корзину» текстом: счёт, папки, первые письма.
fn org_text(r: &Value) -> String {
    let g = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let n = r["matched"].as_u64().unwrap_or(0);
    let more = if r["more"] == json!(true) { " (и ещё есть — повтори)" } else { "" };
    let mut t = if r["dry_run"] == json!(true) {
        format!("Проба: под условия попадает писем: {n}{more}. {} → {}{}.\n", g(r, "folder"), g(r, "to"),
            if r["new_folder"] == json!(true) { " (папка будет создана)" } else { "" })
    } else if n == 0 {
        "Под условия писем нет — ничего не тронуто.\n".to_string()
    } else {
        format!("Переложено писем: {} из {n}{more}. {} → {}{}.\n", r["moved"].as_u64().unwrap_or(0),
            g(r, "folder"), g(r, "to"), if r["created"] == json!(true) { " (папка заведена)" } else { "" })
    };
    if r["dry_run"] == json!(true) {
        for m in r["messages"].as_array().into_iter().flatten() {
            let uid = m["uid"].as_str().map(str::to_string).unwrap_or_else(|| m["uid"].to_string());
            t.push_str(&format!("uid {uid} · {} · {} · {}\n", g(m, "date"), g(m, "from"), g(m, "subject")));
        }
    }
    t
}

/// Правила уборки текстом: список или итог прогона.
fn rules_text(r: &Value) -> String {
    let g = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    if let Some(list) = r["rules"].as_array() {
        let mut t = format!("Правила ящика {} (xFloat выполняет их раз в {} мин, пока Vault открыт): {}\n",
            g(r, "account"), r["every_min"], list.len());
        for x in list {
            let m = &x["match"];
            let cond: Vec<String> = [("от", "from_contains"), ("тема начинается", "subject_starts"), ("в теме", "subject_contains")]
                .iter().filter(|(_, k)| !g(m, k).is_empty()).map(|(w, k)| format!("{w} «{}»", g(m, k))).collect();
            t.push_str(&format!("{} · «{}»{} · {}: {} · старше {} ч → {}\n", g(x, "id"), g(x, "name"),
                if x["enabled"] == json!(false) { " (выключено)" } else { "" },
                g(x, "folder"), cond.join(", "), x["older_than_hours"], g(x, "action")));
            if let Some(l) = x["last"].as_object() {
                let e = l.get("error").and_then(Value::as_str).unwrap_or("");
                t.push_str(&format!("   последний прогон: переложено {}{}\n", l.get("moved").cloned().unwrap_or(json!(0)),
                    if e.is_empty() { String::new() } else { format!(", ошибка: {e}") }));
            }
        }
        if let Some(id) = r["id"].as_str() {
            t.push_str(&format!("Готово: правило {id}.\n"));
        }
        return t;
    }
    if let Some(rule) = r.get("rule") {
        return format!("Проба, ничего не изменено: {}", serde_json::to_string(rule).unwrap_or_default());
    }
    let dry = r["dry_run"] == json!(true);
    let mut t = String::from(if dry { "Проба правил, ничего не изменено:\n" } else { "Правила выполнены:\n" });
    for x in r["results"].as_array().into_iter().flatten() {
        let e = g(x, "error");
        if !e.is_empty() {
            t.push_str(&format!("«{}»: ошибка — {e}\n", g(x, "name")));
            continue;
        }
        let more = if x["more"] == json!(true) { "+" } else { "" };
        if dry {
            t.push_str(&format!("«{}»: попадает {}{more} → {}\n", g(x, "name"), x["matched"], g(x, "to")));
            for s in x["sample"].as_array().into_iter().flatten() {
                t.push_str(&format!("   — {}\n", s.as_str().unwrap_or("")));
            }
        } else {
            t.push_str(&format!("«{}»: переложено {}{more} → {}\n", g(x, "name"), x["moved"], g(x, "to")));
        }
    }
    for x in r["skipped"].as_array().into_iter().flatten() {
        t.push_str(&format!("«{}» пропущено: {}\n", g(x, "name"), g(x, "error")));
    }
    t
}

/// Почта: запрос к службе и ответ человеческим текстом. Пароль ящика
/// сюда не приходит — служба ходит на сервер сама.
fn mail(name: &str, a: &Value) -> Value {
    let action = format!("mcp_{}", name.trim_start_matches("xfloat_"));
    let mut req = json!({"action": action});
    for k in ["account", "folder", "query", "from", "since", "limit", "uid", "to", "cc", "subject", "text",
              "uids", "filter", "create", "dry_run", "op", "rule", "rule_id",
              "reply_to_uid", "reply_folder", "replace_uid"] {
        if let Some(v) = a.get(k) {
            req[k] = v.clone();
        }
    }
    // Оформление и вложения — только письму. Файлы читает этот процесс.
    if matches!(name, "xfloat_mail_draft" | "xfloat_mail_send") {
        if let Some(v) = a.get("html") {
            req["html"] = v.clone();
        }
        match attach_files(a) {
            Ok(Some(list)) => req["attachments"] = list,
            Ok(None) => {}
            Err(e) => return fail(e),
        }
    }
    // Вложения письма — в папку агента: её проверяем до похода в ящик.
    let mut save_dir = None;
    if name == "xfloat_mail_read" {
        save_dir = match save_dir_of(a) {
            Ok(d) => d,
            Err(e) => return fail(e),
        };
        if save_dir.is_some() {
            req["with_files"] = json!(true);
            if let Some(v) = a.get("attachment") {
                req["attachment"] = v.clone();
            }
        }
    }
    let r = ask(req);
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(err_of(&r));
    }
    let g = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    ok(match name {
        "xfloat_mail_folders" => r["folders"].as_array().map(|l| l.iter().map(|f| {
            let sp = g(f, "special");
            if sp.is_empty() { g(f, "name") } else { format!("{} ({sp})", g(f, "name")) }
        }).collect::<Vec<_>>().join("\n")).unwrap_or_default(),
        "xfloat_mail_search" => {
            let list = r["messages"].as_array().cloned().unwrap_or_default();
            let everywhere = g(&r, "folder") == crate::mail::ALL_FOLDERS;
            let mut t = if everywhere {
                format!("{} / все папки ({}): {}\n", g(&r, "account"), r["folders_searched"].as_u64().unwrap_or(0), list.len())
            } else {
                format!("{} / {}: {}\n", g(&r, "account"), g(&r, "folder"), list.len())
            };
            if r["local_filter"] == json!(true) {
                t.push_str("(сервер не понял поиск по-русски — искали по теме и адресам последних писем)\n");
            }
            if everywhere {
                t.push_str("(без спама и корзины; читать письмо — с его папкой и uid)\n");
                let failed: Vec<&str> = r["folders_failed"].as_array().map(|l| l.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
                if !failed.is_empty() {
                    t.push_str(&format!("(не открылись: {})\n", failed.join(", ")));
                }
                if let Some(n) = r["folders_extra"].as_u64().filter(|n| *n > 0) {
                    t.push_str(&format!("(ещё {n} папок не смотрели — назови папку)\n"));
                }
            }
            for m in &list {
                // uid Exchange — строка: без кавычек JSON, агент передаёт его как есть.
                let uid = m["uid"].as_str().map(str::to_string).unwrap_or_else(|| m["uid"].to_string());
                let folder = g(m, "folder");
                let folder = if folder.is_empty() { String::new() } else { format!(" · папка «{folder}»") };
                t.push_str(&format!("uid {}{} · {} · {} · {}{}\n", uid, folder, g(m, "date"), g(m, "from"),
                    g(m, "subject"), if m["seen"] == json!(false) { " · непрочитано" } else { "" }));
            }
            t
        }
        "xfloat_mail_read" => {
            let m = &r["message"];
            // Вложения, что просил агент, — в его папку; в чат идут только пути.
            let saved = save_dir.as_ref().map(|dir| save_files(dir, &r));
            let mut t = format!("От: {}\nКому: {}\n", g(m, "from"), g(m, "to"));
            if !g(m, "cc").is_empty() {
                t.push_str(&format!("Копия: {}\n", g(m, "cc")));
            }
            t.push_str(&format!("Дата: {}\nТема: {}\n", g(m, "date"), g(m, "subject")));
            if let Some(att) = m["attachments"].as_array().filter(|l| !l.is_empty()) {
                let names: Vec<String> = att.iter().map(|x| format!("{} ({} Б)", g(x, "name"), x["size"])).collect();
                t.push_str(&format!("Вложения: {}\n", names.join(", ")));
            }
            if let Some(lines) = &saved {
                t.push_str(&if lines.is_empty() { "Сохранять нечего: вложений нет.\n".to_string() } else { format!("{}\n", lines.join("\n")) });
            }
            t.push('\n');
            t.push_str(&g(m, "text"));
            if m["truncated"] == json!(true) {
                t.push_str("\n\n[письмо длиннее — показано начало]");
            }
            t
        }
        "xfloat_mail_draft" => {
            // uid Exchange — строка: без кавычек JSON, агент передаёт его как есть.
            let uid = match &r["uid"] {
                Value::Null => String::new(),
                Value::String(u) => format!(" uid {u}"),
                u => format!(" uid {u}"),
            };
            let mut t = format!("Черновик сохранён в папку «{}».{}", g(&r, "folder"),
                if uid.is_empty() { String::new() } else { format!("{uid} — им можно заменить черновик (replace_uid).") });
            if let Some(n) = r["attachments"].as_u64().filter(|n| *n > 0) {
                t.push_str(&format!(" Вложений: {n}."));
            }
            t.push_str(thread_words(&r));
            match r["replaced"].as_bool() {
                Some(true) => t.push_str(" Прежний черновик убран в корзину."),
                Some(false) => t.push_str(&format!(" Прежний черновик не убран: {}.", g(&r, "replace_error"))),
                None => {}
            }
            t
        }
        "xfloat_mail_move" | "xfloat_mail_delete" => org_text(&r),
        "xfloat_mail_rules" => rules_text(&r),
        _ => format!("{}{}", match &r["sent_copy"] {
            Value::String(f) => format!("Отправлено. Копия — в папке «{f}»."),
            Value::Null => "Отправлено.".to_string(),
            v => format!("Отправлено, но копия в «Отправленные» не легла: {}", g(v, "error")),
        }, thread_words(&r)),
    })
}

/// `save_dir` запроса: существующая папка, не закрытая для агента.
fn save_dir_of(a: &Value) -> Result<Option<std::path::PathBuf>, String> {
    let Some(dir) = a.get("save_dir").and_then(Value::as_str).map(str::trim).filter(|d| !d.is_empty()) else {
        return Ok(None);
    };
    match local_path_ok(dir, true) {
        Ok(full) if full.is_dir() => Ok(Some(full)),
        Ok(full) => Err(format!("{} — не папка", full.display())),
        Err(e) => Err(format!("save_dir: {e}")),
    }
}

/// Ответ Telegram-инструмента: файлы — в папку агента, в чат — только пути.
fn tg_text(mut r: Value, save_dir: Option<&std::path::Path>) -> String {
    let saved = save_dir.map(|dir| save_files(dir, &r));
    if let Some(m) = r.as_object_mut() {
        for k in ["ok", "files_skipped"] {
            m.remove(k);
        }
        if let Some(lines) = saved {
            m.remove("files");
            m.insert("saved".into(), if lines.is_empty() { json!("файлов в этих сообщениях нет") } else { json!(lines) });
        }
    }
    serde_json::to_string_pretty(&r).unwrap_or_default()
}

/// Имя файла из письма — в безопасное имя для папки агента. Имя пишет
/// отправитель письма: путь в нём («../../.zshrc», «C:\\…») не должен
/// увести файл из выбранной папки, поэтому берём только последнюю часть
/// и убираем всё, что файловые системы понимают по-своему.
pub(crate) fn safe_file_name(raw: &str, n: usize) -> String {
    let last = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let mut name: String = last
        .chars()
        .map(|c| if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') { '_' } else { c })
        .collect();
    name = name.trim().trim_start_matches('.').trim_end_matches(['.', ' ']).to_string();
    if name.is_empty() {
        return format!("вложение-{n}");
    }
    // Не длиннее 180 байт: расширение сохраняем, режем середину имени.
    if name.len() > 180 {
        let ext = match name.rfind('.') {
            Some(i) if name.len() - i <= 12 => name[i..].to_string(),
            _ => String::new(),
        };
        let mut end = 180 - ext.len();
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name = format!("{}{ext}", &name[..end]);
    }
    name
}

/// Свободное имя в папке: «отчёт.pdf», «отчёт (2).pdf», … — чужой файл
/// не перезаписываем.
fn free_path(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (2..1000)
        .map(|k| dir.join(format!("{stem} ({k}){ext}")))
        .find(|p| !p.exists())
        .unwrap_or_else(|| dir.join(format!("{stem} ({}){ext}", std::process::id())))
}

/// Сохранить вложения из ответа службы в папку агента. Строки для чата:
/// куда легло каждое и что не отдали.
fn save_files(dir: &std::path::Path, r: &Value) -> Vec<String> {
    use base64::Engine;
    let mut lines = Vec::new();
    for (i, f) in r["files"].as_array().map(Vec::as_slice).unwrap_or(&[]).iter().enumerate() {
        let shown = f["name"].as_str().unwrap_or("");
        let Ok(data) = base64::engine::general_purpose::STANDARD.decode(f["data_b64"].as_str().unwrap_or("")) else {
            lines.push(format!("Не сохранено: {shown} — содержимое не разобрать"));
            continue;
        };
        let path = free_path(dir, &safe_file_name(shown, i + 1));
        let mut open = std::fs::OpenOptions::new();
        open.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
        match open.open(&path).and_then(|mut h| std::io::Write::write_all(&mut h, &data)) {
            Ok(()) => lines.push(format!("Сохранено: {} ({})", path.display(), crate::mail::size_words(data.len()))),
            Err(e) => lines.push(format!("Не сохранено: {shown} — {e}")),
        }
    }
    for s in r["files_skipped"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        lines.push(format!("Не отдано: {}", s.as_str().unwrap_or("")));
    }
    lines
}

/// Про ответ: лёг ли он в цепочку исходного письма.
fn thread_words(r: &Value) -> &'static str {
    match r["threaded"].as_bool() {
        Some(true) => " Ответ — в цепочке исходного письма.",
        Some(false) => " В цепочку ответ не лёг: сервер не принял заголовки ответа, письмо создано отдельным.",
        None => "",
    }
}

/// Предел вызова: по умолчанию 30 с — большинству команд хватает с
/// запасом, а повисшая не держит агента минутами.
fn timeout_of(a: &Value) -> u64 {
    a.get("timeout_sec").and_then(Value::as_u64).unwrap_or(30).clamp(1, BG_MAX)
}

fn status() -> Value {
    let r = ask(json!({"action": "mcp_status"}));
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(err_of(&r));
    }
    let mut t = format!("Ты представлен владельцу как «{}»: доступ выдаётся тебе лично, действия пишутся в журнал под этим именем.\n",
        r["grant"]["who"].as_str().map(str::to_string).unwrap_or_else(agent));
    t.push_str(if r["locked"].as_bool() == Some(true) {
        "Vault заблокирован (выданный тебе доступ при этом действует).\n"
    } else {
        "Vault открыт.\n"
    });
    match r.get("grant") {
        Some(g) if !g.is_null() => {
            t.push_str(&format!(
                "Доступ для ИИ выдан: {}; область: {}; показ значений: {}.",
                g["left"].as_str().unwrap_or("?"),
                g["scope"].as_str().unwrap_or("?"),
                if g["reveal"].as_bool() == Some(true) { "разрешён (каждый раз с PIN и касанием)" } else { "запрещён" },
            ));
            t.push_str(if g["edit"].as_bool() == Some(true) {
                " Правка записей: разрешена (заводить, править, удалять и переносить — удаление и перенос владелец подтверждает в окне)."
            } else {
                " Правка записей: запрещена."
            });
            if g["crit"].as_bool() == Some(true) {
                t.push_str(" Одно касание на весь срок: критичные записи и правки идут без касания ключа.");
            }
            t.push_str(&pass_words(&g["pass"]));
            let words = |k: &str| -> String {
                let l: Vec<&str> = g[k].as_array().map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
                if l.is_empty() { "закрыт".into() } else if l.contains(&"*") { "все".into() } else { l.join(", ") }
            };
            t.push_str(&format!(" Telegram: {}. Почта: {}. Google: {}.", words("tg"), words("mail"), words("google")));
            if g["auto"].as_bool() == Some(true) {
                t.push_str(" Почта, Google и Telegram — без вопроса: отправка, перенос и корзина выполняются сразу, владелец заранее их не видит.");
            }
            t.push_str(&mailboxes_words(g));
        }
        _ => t.push_str(
            "Доступа у тебя нет. Вызови xfloat_request_access с коротким «зачем» — у владельца появится запрос с твоим именем; он подтвердит PIN и касанием ключа.",
        ),
    }
    ok(t)
}

/// Пропуск на серверы — одной фразой в статусе.
fn pass_words(p: &Value) -> String {
    if p["valid"].as_bool() != Some(true) {
        return String::new();
    }
    " Пропуск на серверы выдан: обычный `ssh логин@адрес` входит сам, без касаний ключа, пока действует доступ \
     (свои ControlPath/ControlMaster/-S не добавляй).".into()
}

/// Ящики в статусе: агенту не надо угадывать ни имя ящика, ни имена папок.
fn mailboxes_words(g: &Value) -> String {
    let list = g["mailboxes"].as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        return String::new();
    }
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let boxes: Vec<String> = list.iter().map(|b| {
        let roles = s(b, "roles");
        if roles.is_empty() { format!("{} — {}", s(b, "id"), s(b, "email")) }
        else { format!("{} — {} ({roles})", s(b, "id"), s(b, "email")) }
    }).collect();
    let roles = if list.iter().any(|b| b["whole"].as_bool() == Some(true)) {
        format!(" Папку можно назвать ролью: {}{}.", crate::mail::ROLES.join(", "),
            if list.iter().all(|b| b["whole"].as_bool() == Some(true)) { "" } else { " — только в ящике, открытом целиком" })
    } else {
        String::new()
    };
    format!("\nЯщики: {}.{}{roles}",
        boxes.join("; "),
        if list.len() == 1 { " Он один — account можно не указывать." } else { "" })
}

fn search(a: &Value) -> Value {
    let mut req = json!({"action": "mcp_list",
        "query": a.get("query").and_then(Value::as_str).unwrap_or("")});
    // Фильтры — как есть: разбирает и проверяет служба (pwlife::Filter).
    for k in ["folder", "category", "tier", "kind", "stale_days", "due"] {
        if let Some(v) = a.get(k).filter(|v| !v.is_null()) {
            req[k] = v.clone();
        }
    }
    let now = crate::pwlife::now();
    let r = ask(req);
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(err_of(&r));
    }
    let recs = r["records"].as_array().cloned().unwrap_or_default();
    if recs.is_empty() {
        return ok("Ничего не нашлось в пределах выданного доступа.".into());
    }
    let mut t = format!("Записей: {}\n", recs.len());
    for x in recs.iter().take(200) {
        let str_of = |k: &str| x.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let auth = x["auth"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))
            .unwrap_or_default();
        let mut line = format!("• {}", str_of("name"));
        let meta: Vec<String> = [str_of("category"), str_of("tag")]
            .into_iter()
            .filter(|m| !m.is_empty())
            .collect();
        if !meta.is_empty() {
            line.push_str(&format!(" [{}]", meta.join("/")));
        }
        if str_of("tier") == "crit" {
            line.push_str(" (критичная: PIN+касание)");
        }
        let who = match (str_of("username"), str_of("addr")) {
            (u, a) if !u.is_empty() && !a.is_empty() => format!("{u} @ {a}"),
            (u, a) => format!("{u}{a}"),
        };
        if !who.is_empty() {
            line.push_str(&format!(" — {who}"));
        }
        if !auth.is_empty() {
            line.push_str(&format!(" — вход: {auth}"));
        }
        let mut has = Vec::new();
        if x["totp"].as_bool() == Some(true) { has.push("2FA"); }
        if x["passkey"].as_bool() == Some(true) { has.push("пасскей"); }
        if x["note_len"].as_u64().unwrap_or(0) > 0 { has.push("заметка (закрыта для ИИ)"); }
        if !has.is_empty() {
            line.push_str(&format!(" — есть: {}", has.join(", ")));
        }
        if let Some(d) = x["desc"].as_str().filter(|d| !d.is_empty()) {
            line.push_str(&format!("\n    описание: {d}"));
        }
        if let Some(creds) = x["creds"].as_array().filter(|c| !c.is_empty()) {
            let list: Vec<String> = creds
                .iter()
                .map(|c| {
                    let g = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("");
                    let mut d = format!("{} ({})", g("id"), g("kind"));
                    let w = match (g("username"), g("addr")) {
                        (u, a) if !u.is_empty() && !a.is_empty() => format!(" {u}@{a}"),
                        (u, a) if !u.is_empty() || !a.is_empty() => format!(" {u}{a}"),
                        _ => String::new(),
                    };
                    d.push_str(&w);
                    if !g("label").is_empty() {
                        d.push_str(&format!(" · назначение: {}", g("label")));
                    }
                    if c["sudo"].as_bool() == Some(true) {
                        d.push_str(" · sudo");
                    }
                    if g("tier") == "crit" {
                        d.push_str(" · критичный");
                    }
                    if !g("jump").is_empty() {
                        d.push_str(&format!(" · ходить через «{}»", g("jump")));
                    }
                    d.push_str(&life_words(c, now));
                    d
                })
                .collect();
            line.push_str(&format!("\n    доступы: {}", list.join("; ")));
            let total = x["creds_total"].as_u64().unwrap_or(0);
            if total > creds.len() as u64 {
                line.push_str(&crate::f2!(" (подходят {} из {})", " ({} of {} match)", creds.len(), total));
            }
        }
        t.push_str(&line);
        t.push('\n');
    }
    ok(t)
}

/// Сроки входа словами для поиска (волна 5A): когда менялся пароль, до
/// какого срока сменить, политика, где ещё используется. Даты — не секрет.
fn life_words(c: &Value, now: u64) -> String {
    let n = |k: &str| c[k].as_u64().unwrap_or(0);
    let mut t = String::new();
    if c["set"].as_bool() == Some(true) {
        t.push_str(&match n("changed") {
            0 => crate::f2!(" · {}", " · {}", crate::daemon::t2("пароль: дата смены неизвестна", "password: change date unknown")),
            ch => crate::f2!(" · пароль сменён {} ({} назад)", " · password changed {} ({} ago)",
                crate::pwlife::date(ch), crate::pwlife::days_words(now.saturating_sub(ch) / crate::pwlife::DAY)),
        });
    }
    if n("rotate_days") > 0 {
        t.push_str(&crate::f2!(" · менять раз в {}", " · rotate every {}", crate::pwlife::days_words(n("rotate_days"))));
    }
    // У токена тот же срок значит «истекает»: его назначил сервис.
    let token = c["kind"].as_str() == Some("token");
    match n("due_at") {
        0 => {}
        d if token && d <= now => t.push_str(&crate::f2!(" · истёк {}", " · expired on {}", crate::pwlife::date(d))),
        d if token => t.push_str(&crate::f2!(" · истекает {}", " · expires on {}", crate::pwlife::date(d))),
        d if d <= now => t.push_str(&crate::f2!(" · сменить до {} — срок прошёл", " · change by {} — overdue", crate::pwlife::date(d))),
        d => t.push_str(&crate::f2!(" · сменить до {}", " · change by {}", crate::pwlife::date(d))),
    }
    let used: Vec<&str> = c["used_in"].as_array().map(|l| l.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
    if !used.is_empty() {
        t.push_str(&crate::f2!(" · используется: {}", " · used in: {}", used.join(", ")));
    }
    t
}

/// Свой журнал агента: что он делал через xFloat, свежее первым.
fn journal_own(a: &Value) -> Value {
    let mut req = json!({"action": "mcp_journal"});
    for k in ["since", "limit"] {
        if let Some(v) = a.get(k).filter(|v| !v.is_null()) {
            req[k] = v.clone();
        }
    }
    let r = ask(req);
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(err_of(&r));
    }
    let list = r["entries"].as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        return ok(crate::daemon::t2("В журнале нет твоих действий за этот срок.",
            "The journal has none of your actions for this period.").into());
    }
    let mut t = crate::f2!("Твои действия ({}), свежие первыми:\n", "Your actions ({}), newest first:\n", list.len());
    for e in list {
        let g = |k: &str| e[k].as_str().unwrap_or("").to_string();
        let what = if g("said").is_empty() { g("ev") } else { g("said") };
        t.push_str(&format!("• {} — {what}", crate::chrono_like(e["ts"].as_u64().unwrap_or(0))));
        if !g("target").is_empty() {
            t.push_str(&format!(" «{}»", g("target")));
        }
        if !g("detail").is_empty() {
            t.push_str(&format!(": {}", g("detail").replace('\n', "; ")));
        }
        if e["ok"].as_bool() == Some(false) {
            let how = if e["res"].as_str() == Some("err") {
                crate::daemon::t2("ошибка команды или сервера", "command or server error")
            } else {
                crate::daemon::t2("отказ xFloat", "refused by xFloat")
            };
            t.push_str(&format!(" ({how})"));
        }
        t.push('\n');
    }
    ok(t)
}

/// Метаданные одной записи (через тот же шлюз, точное имя).
fn record_meta(name: &str) -> std::result::Result<Value, String> {
    let r = ask(json!({"action": "mcp_list", "exact": name}));
    if r.get("ok") != Some(&Value::Bool(true)) {
        return Err(err_of(&r));
    }
    r["records"]
        .as_array()
        .and_then(|a| a.first().cloned())
        .ok_or_else(|| format!("записи «{name}» нет в пределах выданного доступа"))
}

/// Секрет для использования ЗДЕСЬ (в модель не уходит).
fn secret(name: &str, access: Option<&str>) -> std::result::Result<String, String> {
    let mut req = json!({"action": "mcp_secret", "name": name});
    if let Some(a) = access {
        req["access"] = json!(a);
    }
    let r = ask(req);
    if r.get("ok") != Some(&Value::Bool(true)) {
        return Err(err_of(&r));
    }
    Ok(r["value"].as_str().unwrap_or("").to_string())
}

fn totp_code(name: &str, access: Option<&str>, host: &str) -> std::result::Result<Option<(String, String, u64)>, String> {
    let mut req = json!({"action": "mcp_totp", "name": name, "host": host});
    if let Some(a) = access {
        req["access"] = json!(a);
    }
    let r = ask(req);
    if r.get("no_totp") == Some(&Value::Bool(true)) {
        return Ok(None);
    }
    if r.get("ok") != Some(&Value::Bool(true)) {
        return Err(err_of(&r));
    }
    Ok(Some((r["code"].as_str().unwrap_or("").to_string(), r["next"].as_str().unwrap_or("").to_string(),
        r["left"].as_u64().unwrap_or(0))))
}

/// Хост, порт и логин из адреса записи/доступа.
pub(crate) fn target(addr: &str, user: &str) -> Option<(String, u16, String)> {
    let mut a = addr.trim();
    if let Some(i) = a.find("://") {
        a = &a[i + 3..];
    }
    let a = a.split('/').next().unwrap_or("");
    let (u_in, hostport) = match a.rsplit_once('@') {
        Some((u, h)) => (u.to_string(), h),
        None => (String::new(), a),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (h.to_string(), p.parse().unwrap_or(22))
        }
        _ => (hostport.to_string(), 22),
    };
    if host.is_empty() {
        return None;
    }
    let user = if !u_in.is_empty() { u_in } else if !user.is_empty() { user.to_string() } else { "root".into() };
    Some((host, port, user))
}

/// Каталог мастер-соединений SSH на срок доступа ИИ. Короткий путь
/// нарочно: у unix-сокета предел ~104 байта, а Application Support
/// вместе с %C (40 знаков) в него не влезает.
pub(crate) fn cm_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".ssh/xfloat-cm")
}

fn master_persist() -> Option<(u64, std::path::PathBuf)> {
    // Win32-OpenSSH мастер-соединений (ControlMaster) не умеет: там нет
    // unix-сокетов для ControlPath. Каждое соединение — своё касание.
    if cfg!(windows) {
        return None;
    }
    let r = ask(json!({"action": "mcp_status"}));
    let g = r.get("grant").filter(|g| !g.is_null())?;
    if g["crit"].as_bool() != Some(true) {
        return None;
    }
    // Подкаталог — только из шестнадцатеричных знаков: имя приходит от
    // службы, но в путь его кладём не глядя только после проверки.
    let cm = g["cm"].as_str().filter(|c| cm_name_ok(c))?;
    let secs = g["left_secs"].as_u64().unwrap_or(12 * 3600).max(60);
    Some((secs, cm_dir().join(cm)))
}

fn cm_name_ok(c: &str) -> bool {
    !c.is_empty() && c.len() <= 12 && c.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn master_sockets(only: Option<&[String]>) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(cm_dir()) else { return out };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        // Служебные файлы — не сокеты соединений: флаг удержания `.on`
        // (им ведает служба, daemon::ssh_hold) и сокеты посредников
        // `.route-<pid>` (mcp_route.rs). Закрыть «всё» и снести посредника
        // живого агента было бы ошибкой: его ssh снова пошёл бы на ключ.
        if name.starts_with('.') {
            continue;
        }
        // Ссылка на соединение агента (`h-user@host:port`): само соединение
        // лежит в каталоге агента и закрывается там. Ссылки подметает
        // `close_masters`.
        if name.starts_with(ROUTE_LINK_PREFIX) && p.is_symlink() {
            continue;
        }
        if p.is_dir() {
            if !cm_name_ok(&name) || only.is_some_and(|o| !o.iter().any(|x| x == &name)) {
                continue;
            }
            if let Ok(sub) = std::fs::read_dir(&p) {
                // hosts.conf — имена для обычного ssh, не сокет.
                out.extend(sub.flatten().map(|x| x.path())
                    .filter(|x| x.extension().is_none_or(|e| e != "conf"))
                    .filter(|x| !x.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.'))));
            }
        } else if only.is_none() {
            out.push(p);
        }
    }
    out
}

/// Сколько соединений закроет `close_masters` — для журнала, сразу.
pub fn count_masters(only: Option<&[String]>) -> usize {
    master_sockets(only).len()
}

pub fn close_masters(only: Option<&[String]>) -> usize {
    let socks = master_sockets(only);
    for p in &socks {
        let _ = Command::new("ssh")
            .args(["-O", "exit", "-o"])
            .arg(format!("ControlPath={}", p.display()))
            .arg("xfloat-cm")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .output();
        let _ = std::fs::remove_file(p);
    }
    // Имена для обычного ssh у закрытых агентов — прочь (иначе имя вело бы
    // в мёртвый сокет), затем пустые подкаталоги.
    if let Ok(rd) = std::fs::read_dir(cm_dir()) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if e.path().is_dir() && only.is_none_or(|o| o.iter().any(|x| x == &name)) {
                let _ = std::fs::remove_file(e.path().join(HOSTS_CONF));
                // Логи соединений (.имя.log) — служба их уже разобрала.
                if let Ok(sub) = std::fs::read_dir(e.path()) {
                    for f in sub.flatten() {
                        let n = f.file_name().to_string_lossy().into_owned();
                        // .out — вывод прерванной попытки входа (spawn_master).
                        if n.ends_with(".log") || (n.starts_with(".connect-") && n.ends_with(".out")) {
                            let _ = std::fs::remove_file(f.path());
                        }
                    }
                }
            }
            if e.path().is_dir() {
                let _ = std::fs::remove_dir(e.path());
            }
        }
    }
    // Ссылки `h-…`, чьё соединение закрыто, — прочь: иначе обычный ssh
    // агента упирался бы в мёртвый путь.
    if let Ok(rd) = std::fs::read_dir(cm_dir()) {
        for e in rd.flatten() {
            let p = e.path();
            if e.file_name().to_string_lossy().starts_with(ROUTE_LINK_PREFIX) && p.is_symlink() && !p.exists() {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    socks.len()
}

/// Файл с именами хостов для обычного ssh — в каталоге агента.
const HOSTS_CONF: &str = "hosts.conf";

/// Каталог соединений агента и сколько ещё жить соединению — для ЛЮБОГО
/// доступа (в отличие от `master_persist`, которому нужен «одним касанием»).
fn grant_cm() -> Option<(u64, std::path::PathBuf)> {
    if cfg!(windows) {
        return None;
    }
    let r = ask(json!({"action": "mcp_status"}));
    let g = r.get("grant").filter(|g| !g.is_null())?;
    let cm = g["cm"].as_str().filter(|c| cm_name_ok(c))?;
    let secs = g["left_secs"].as_u64().unwrap_or(12 * 3600).max(60);
    Some((secs, cm_dir().join(cm)))
}

/// Имя хоста для агента: `xf-<логин>-<адрес>` только из букв, цифр и
/// дефиса. Одно и то же для той же записи и входа — повторный вызов
/// возвращает то же имя.
fn alias_for(user: &str, host: &str, port: u16) -> String {
    let clean = |x: &str| x.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect::<String>()
        .split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-");
    let mut a = ["xf".to_string(), clean(user), clean(host)].into_iter()
        .filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-");
    if port != 22 {
        a.push_str(&format!("-{port}"));
    }
    a.chars().take(60).collect()
}

/// Блок `Host` для обычного ssh агента: только по готовому соединению.
/// `ControlMaster no` и `ProxyCommand false`: нет соединения — нет и
/// входа, никакой новой подписи ключом мимо xFloat.
fn alias_block(alias: &str, user: &str, host: &str, port: u16, sock: &std::path::Path) -> String {
    format!("Host {alias}\n  HostName {host}\n  Port {port}\n  User {user}\n  ControlMaster no\n  ControlPath \"{}\"\n  ProxyCommand /usr/bin/false\n  IdentityAgent none\n  BatchMode yes\n",
        sock.display())
}

/// Записать (или заменить) имя в hosts.conf каталога агента.
fn write_alias(dir: &std::path::Path, alias: &str, block: &str) -> std::io::Result<()> {
    let f = dir.join(HOSTS_CONF);
    let old = std::fs::read_to_string(&f).unwrap_or_default();
    let mut blocks: Vec<String> = old.split("\n\n").map(str::trim).filter(|b| !b.is_empty())
        .filter(|b| b.lines().next() != Some(&format!("Host {alias}")))
        .map(|b| format!("{b}\n")).collect();
    blocks.push(block.to_string());
    let new = blocks.join("\n");
    if new == old {
        return Ok(());
    }
    replace_file(&f, &new)
}

fn replace_file(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use crate::plat::fs::PermissionsExt;
    // Ссылка (так держат конфиг в dotfiles) — меняем сам файл, не ссылку.
    let real = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let name = real.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = real.with_file_name(format!(".{name}.xfloat-{}", std::process::id()));
    let put = || -> std::io::Result<()> {
        std::fs::write(&tmp, text)?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&tmp, &real)
    };
    put().inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Строка `Include` в НАЧАЛЕ ~/.ssh/config: имена агентов должны быть
/// прочитаны раньше чужих `Host *` (у ssh побеждает первое значение).
fn ensure_include() -> std::io::Result<()> {
    const BEG: &str = "# >>> xFloat: соединения агентов >>>";
    let home = std::env::var("HOME").unwrap_or_default();
    let f = std::path::Path::new(&home).join(".ssh/config");
    let text = std::fs::read_to_string(&f).unwrap_or_default();
    if text.contains(BEG) {
        return Ok(());
    }
    let head = format!("{BEG}\nInclude {}/*/{HOSTS_CONF}\n# <<< xFloat: соединения агентов <<<\n\n", cm_dir().display());
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d)?;
    }
    replace_file(&f, &format!("{head}{text}"))
}

fn own_hop(opt: &str) -> Option<String> {
    const OWN: &str = "ssh -o ControlMaster=no -o ControlPath=none ";
    if let Some(rest) = opt.strip_prefix("ProxyCommand=ssh ") {
        return Some(format!("ProxyCommand={OWN}{rest}"));
    }
    let (user, addr) = opt.strip_prefix("ProxyJump=")?.split_once('@')?;
    let (host, port) = addr.rsplit_once(':')?;
    let w = |x: &str| crate::sshkey::sh_word(x);
    Some(format!("ProxyCommand={OWN}-p {} -l {} -W '[%h]:%p' {}", w(port), w(user), w(host)))
}

/// Команда входа (`ssh … user@host команда`, возможно через sshpass) →
/// фоновое мастер-соединение: `-M -N -f`, свой ControlPath и срок.
/// Прежние `Control*` из плана убираем: у ssh побеждает первое значение.
fn master_from(ssh: &Command, sock: &std::path::Path, secs: u64) -> Result<Command, String> {
    let prog = ssh.get_program().to_string_lossy().to_string();
    let mut args: Vec<String> = ssh.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
    if args.len() < 2 {
        return Err("не собрался вход на сервер".into());
    }
    args.pop(); // команда
    let dest = args.pop().unwrap_or_default();
    let mut out: Vec<String> = Vec::with_capacity(args.len() + 10);
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let control = |x: &str| ["ControlMaster=", "ControlPath=", "ControlPersist="].iter().any(|k| x.starts_with(k));
        if a == "-o" && i + 1 < args.len() && control(&args[i + 1]) {
            i += 2;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    // Подробный лог мастера: в нём строка на каждый сеанс по соединению
    // с текстом команды — служба переносит их в журнал (cmd_log_tick).
    let log = master_log(sock);
    out.extend(["-M".into(), "-N".into(), "-f".into(),
        "-E".into(), log.display().to_string(),
        "-o".into(), "LogLevel=DEBUG2".into(),
        "-o".into(), "ControlMaster=yes".into(),
        "-o".into(), format!("ControlPath={}", sock.display()),
        "-o".into(), format!("ControlPersist={secs}"),
        // Мёртвую сеть (сон компьютера, обрыв VPN) мастер замечает за
        // 45 секунд и выходит сам; раньше — за полторы минуты, и сеансы
        // агента всё это время висели.
        "-o".into(), "ServerAliveInterval=15".into(),
        "-o".into(), "ServerAliveCountMax=3".into(),
        dest]);
    if !prog.ends_with("ssh") {
        if let Some(i) = out.iter().position(|a| a == "ssh") {
            out.splice(i..=i, ["/bin/sh", "-c", "trap '' HUP; exec ssh \"$@\"", "xfloat-master"].map(String::from));
        }
        for x in out.iter_mut() {
            if let Some(own) = own_hop(x) {
                *x = own;
            }
        }
    }
    let mut c = Command::new(prog);
    c.args(&out);
    for (k, v) in ssh.get_envs() {
        if let Some(v) = v {
            c.env(k, v);
        }
    }
    Ok(c)
}

/// Подробный журнал мастера этого соединения (`ssh -E`): `.имя.log` рядом
/// с сокетом. Его же читает служба (cmd_log_tick).
fn master_log(sock: &std::path::Path) -> std::path::PathBuf {
    sock.with_file_name(format!(".{}.log",
        sock.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()))
}

fn own_log_tail(log: &std::path::Path, from: u64) -> String {
    let Ok(bytes) = std::fs::read(log) else { return String::new() };
    // Журнал короче, чем был, — его пересоздали: тогда он весь от этой попытки.
    let fresh = bytes.get(from as usize..).unwrap_or(&bytes);
    let text = String::from_utf8_lossy(fresh);
    let lines: Vec<&str> = text.lines().map(str::trim_end)
        .filter(|l| !l.trim().is_empty() && !l.starts_with("debug"))
        .collect();
    let tail = lines[lines.len().saturating_sub(12)..].join("\n");
    let n = tail.chars().count();
    if n > 1500 { tail.chars().skip(n - 1500).collect() } else { tail }
}

/// Что сказать агенту, когда ключ xFloat отказал в подписи: сам текст ssh
/// («agent refused operation») причины не называет.
fn sign_refused_hint(out: &str) -> &'static str {
    if out.contains("agent refused operation") {
        "\nКлюч xFloat отказал в подписи: Vault заперт или ключ просит PIN. Скажи владельцу открыть xFloat и ввести PIN, потом повтори."
    } else {
        ""
    }
}

/// Запустить мастер (`ssh -M -N -f`) и дождаться, пока он уйдёт в фон.
///
/// Не через `report_in`: фоновый ssh наследует выводы, и чтение «до
/// конца» ждало бы смерти соединения. Вывод — в файл, ждём только
/// первый процесс (он выходит сразу после входа). Ошибку ssh отдаём
/// текстом, секреты из неё вычищены.
fn spawn_master(mut cmd: Command, sock: &std::path::Path, secrets: &[(String, String)]) -> Result<(), String> {
    let dir = sock.parent().unwrap_or(std::path::Path::new("."));
    // Свой файл на каждый вызов: под одним доступом соединения открывают
    // несколько чатов сразу, общий файл они затирали бы друг другу. Не
    // `.log` — такие служба читает как журналы соединений.
    let log = dir.join(format!(".connect-{}-{}.out", std::process::id(),
        sock.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
    let own = master_log(sock);
    let before = std::fs::metadata(&own).map(|m| m.len()).unwrap_or(0);
    let f = std::fs::File::create(&log).map_err(|e| format!("журнал входа: {e}"))?;
    let f2 = f.try_clone().map_err(|e| e.to_string())?;
    cmd.stdin(Stdio::null()).stdout(f).stderr(f2);
    let mut ch = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&log);
            return Err(format!("ssh не запустился: {e}"));
        }
    };
    let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let st = loop {
        match ch.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if std::time::Instant::now() < until => std::thread::sleep(std::time::Duration::from_millis(100)),
            _ => {
                let _ = ch.kill();
                break None;
            }
        }
    };
    let out = clean(&std::fs::read_to_string(&log).unwrap_or_default(), secrets);
    let _ = std::fs::remove_file(&log);
    match st {
        Some(s) if s.success() => Ok(()),
        Some(s) => {
            // С -E ssh пишет причину отказа в свой лог, а не в stderr.
            let why = own_log_tail(&own, before);
            let text = clean(&format!("{}\n{why}", out.trim()), secrets);
            Err(format!("код выхода {}\n--- stderr ---\n{}{}", s.code().unwrap_or(-1),
                text.trim(), sign_refused_hint(&text)))
        }
        None => Err("вход не завершился за 60 с (касание ключа? сеть?)".into()),
    }
}

/// Фоновое соединение отвечает на проверку — ждём не дольше `limit`.
fn master_answers(sock: &std::path::Path, alias: &str, limit: std::time::Duration) -> bool {
    let until = std::time::Instant::now() + limit;
    loop {
        let ok = Command::new("ssh").args(["-O", "check", "-o"]).arg(format!("ControlPath={}", sock.display()))
            .arg(alias).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .status().map(|s| s.success()).unwrap_or(false);
        if ok {
            return true;
        }
        if std::time::Instant::now() >= until {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
}

/// Открытое соединение: сокет мастера и каким входом открыто.
struct Conn {
    sock: std::path::PathBuf,
    /// Открыто этим вызовом (а не найдено готовым с прошлого раза).
    opened: bool,
    /// Вход ключом, а не паролем записи.
    by_key: bool,
}

fn connect_open(record: &str, access: Option<String>, method: Option<String>, via: Option<String>)
    -> std::result::Result<Conn, Value> {
    if cfg!(windows) {
        return Err(fail("на Windows обычный ssh по соединению xFloat не работает (нет ControlMaster) — используй xfloat_ssh".into()));
    }
    let Some((secs, dir)) = grant_cm() else {
        return Err(fail("доступа нет — сначала xfloat_request_access".into()));
    };
    let p = match ssh_plan(record, "true", access, method, false, via) {
        Ok(p) => p,
        Err(e) => return Err(fail(e)),
    };
    // Куда идём — из готового плана: последний аргумент перед командой.
    let args: Vec<String> = p.cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
    let dest = args.len().checked_sub(2).map(|i| args[i].clone()).unwrap_or_default();
    let (user, host) = dest.rsplit_once('@').map(|(u, h)| (u.to_string(), h.to_string()))
        .unwrap_or((String::new(), dest.clone()));
    let port = args.iter().position(|a| a == "-p").and_then(|i| args.get(i + 1))
        .and_then(|x| x.parse::<u16>().ok()).unwrap_or(22);
    if host.is_empty() {
        return Err(fail(format!("у записи «{record}» нет адреса сервера")));
    }
    let alias = alias_for(&user, &host, port);
    let ok_dirs = std::fs::create_dir_all(&dir).is_ok() && {
        use crate::plat::fs::PermissionsExt;
        let perm = |d: &std::path::Path| std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).is_ok();
        perm(&cm_dir()) && perm(&dir)
    };
    if !ok_dirs {
        return Err(fail(format!("не создать каталог соединений {}", dir.display())));
    }
    let sock = dir.join(&alias);
    // Соединение уже есть — вернуть имя, не входя заново.
    let alive = Command::new("ssh").args(["-O", "check", "-o"]).arg(format!("ControlPath={}", sock.display()))
        .arg(&alias).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .status().map(|s| s.success()).unwrap_or(false);
    if !alive {
        let _ = std::fs::remove_file(&sock);
        let cmd = match master_from(&p.cmd, &sock, secs) {
            Ok(c) => c,
            Err(e) => return Err(fail(e)),
        };
        if let Err(e) = spawn_master(cmd, &sock, &p.secrets) {
            let r = fail(format!("{}\nсоединение не открылось: {e}", p.what));
            return Err(match hostkey_gate(&r, record) {
                Some(Err(e2)) => fail(format!("{}\n{e2}", p.what)),
                Some(Ok(())) => fail("новому ключу сервера доверено — повтори команду".into()),
                None => r,
            });
        }
        // Вход прошёл — но отдаём соединение, только когда оно отвечает:
        // имя, за которым никого нет, уводит ssh агента мимо xFloat.
        if !master_answers(&sock, &alias, std::time::Duration::from_secs(3)) {
            let _ = std::fs::remove_file(&sock);
            return Err(fail(format!("{}\nсоединение открылось и тут же закрылось — повтори", p.what)));
        }
    }
    if let Err(e) = write_alias(&dir, &alias, &alias_block(&alias, &user, &host, port, &sock))
        .and_then(|_| ensure_include()) {
        return Err(fail(format!("соединение открыто, но имя не записать в ~/.ssh: {e}")));
    }
    Ok(Conn { sock, opened: !alive, by_key: p.secrets.is_empty() })
}

/// Хост, порт и логин SSH-входа записи — для `via` (промежуточный хост);
/// четвёртым — id входа, если у него свой закрытый ключ.
fn ssh_target_of(record: &str) -> Result<(String, u16, String, Option<String>), String> {
    let meta = record_meta(record)?;
    let creds = meta["creds"].as_array().cloned().unwrap_or_default();
    // SSH-вход с закрытым ключом — предпочтительно (как и у службы).
    let c = creds.iter().find(|c| c["kind"].as_str() == Some("ssh") && c["sshkey"].as_bool() == Some(true))
        .or_else(|| creds.iter().find(|c| c["kind"].as_str() == Some("ssh"))).cloned();
    let key = c.as_ref().filter(|c| c["sshkey"].as_bool() == Some(true))
        .and_then(|c| c["id"].as_str()).map(str::to_string);
    let (addr, user) = match c {
        Some(c) => {
            let a = c["addr"].as_str().unwrap_or("").to_string();
            (if a.trim().is_empty() { meta["addr"].as_str().unwrap_or("").to_string() } else { a },
             c["username"].as_str().unwrap_or("").to_string())
        }
        None => (meta["addr"].as_str().unwrap_or("").to_string(),
                 meta["username"].as_str().unwrap_or("").to_string()),
    };
    target(&addr, &user).map(|(h, p, u)| (h, p, u, key))
        .ok_or_else(|| format!("у записи «{record}» нет адреса сервера"))
}

/// Флаги ssh для «через `v`»: у входа промежуточного свой закрытый ключ —
/// ProxyCommand со своим разовым агентом службы, иначе ProxyJump ключом
/// YubiKey (SSH_AUTH_SOCK — наш агент).
fn via_opts(v: &str) -> Result<Vec<String>, String> {
    let (jh, jp, ju, key) = ssh_target_of(v)?;
    let hop = crate::sshkey::Hop { host: jh, port: jp, user: ju };
    let Some(id) = key else { return Ok(crate::sshkey::hop_opts(&hop, None, false)) };
    let r = ask(json!({"action": "mcp_ssh_agent", "record": v, "access": id}));
    if r.get("ok") != Some(&Value::Bool(true)) {
        return Err(format!("закрытый ключ входа: {}", err_of(&r)));
    }
    let (sock, pubf) = (r["sock"].as_str().unwrap_or(""), r["pubfile"].as_str().unwrap_or(""));
    Ok(crate::sshkey::hop_opts(&hop, Some((sock, pubf)), false))
}

/// Готовая к запуску команда SSH: что за вход (для отчёта), секреты для
/// вычистки и stdin (пароль для `sudo -S`).
struct SshPlan {
    cmd: Command,
    what: String,
    /// Через мастер-соединение (ControlMaster): дерево процессов по
    /// пределу не убиваем — в нём мог оказаться сам мастер.
    mux: bool,
    secrets: Vec<(String, String)>,
    input: Option<String>,
}

const FG_MAX: u64 = 120;
/// Предел фоновой задачи.
const BG_MAX: u64 = 4 * 3600;

#[allow(clippy::too_many_arguments)]
fn ssh(record: &str, command: &str, access: Option<String>, method: Option<String>, timeout: u64,
       sudo: bool, via: Option<String>, background: bool) -> Value {
    if let Some(why) = exec::refuse(command) {
        return fail(why);
    }
    let background = background || timeout > FG_MAX;
    let limit = if background { timeout.clamp(FG_MAX, BG_MAX) } else { timeout.min(FG_MAX) };
    // Предел ещё и на самом сервере: убитый у нас ssh команду там не
    // останавливает, а мастер-соединение держит вывод, пока она жива.
    let wrapped = server_timeout_ok(record, &access, &method, &via);
    let (cmd_text, local) = if wrapped {
        (exec::wrap(command, limit), limit + exec::LOCAL_SLACK)
    } else {
        (command.to_string(), limit)
    };
    let (access2, method2, via2) = (access.clone(), method.clone(), via.clone());
    let p = match ssh_plan(record, &cmd_text, access, method, sudo, via) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let what = if wrapped { format!("{} (предел на сервере {limit} с)", p.what) } else { p.what };
    if background {
        let id = exec::start(what.clone(), command, p.cmd, local, p.input, !p.mux, p.secrets);
        return exec::started_text(id, &what, limit);
    }
    let res = report_in(&what, p.cmd, local, &p.secrets, p.input, !p.mux);
    match hostkey_gate(&res, record) {
        None => res,
        Some(Err(e)) => fail(format!("{what}\n{e}")),
        Some(Ok(())) => match ssh_plan(record, &cmd_text, access2, method2, sudo, via2) {
            Ok(p) => report_in(&what, p.cmd, local, &p.secrets, p.input, !p.mux),
            Err(e) => fail(e),
        },
    }
}

/// `xfloat_copy`: файл на сервер или с сервера. Вход — ровно тот, что у
/// `xfloat_ssh` (ключ или пароль записи, «ходить через», общее
/// соединение), только вместо команды — `scp`. Работает и с Windows-
/// серверами: у Win32-OpenSSH SFTP есть. sudo нет: положить в системный
/// каталог — сначала во временный, потом `xfloat_ssh sudo=true mv`.
#[allow(clippy::too_many_arguments)]
fn copy(record: &str, access: Option<String>, method: Option<String>, via: Option<String>,
        direction: &str, local: &str, remote: &str, timeout: u64, background: bool) -> Value {
    let upload = match direction {
        "upload" => true,
        "download" => false,
        _ => return fail("direction — upload (на сервер) или download (с сервера)".into()),
    };
    let local = expand_home(local.trim());
    let remote = remote.trim();
    if local.is_empty() || remote.is_empty() {
        return fail("нужны local и remote".into());
    }
    if upload && !std::path::Path::new(&local).is_file() {
        return fail(format!("локального файла {local} нет"));
    }
    if !upload {
        if let Some(dir) = std::path::Path::new(&local).parent().filter(|d| !d.as_os_str().is_empty()) {
            if !dir.is_dir() {
                return fail(format!("локальной папки {} нет", dir.display()));
            }
        }
    }
    let (access2, method2, via2) = (access.clone(), method.clone(), via.clone());
    let p = match ssh_plan(record, "true", access, method, false, via) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let cmd = match scp_from(&p.cmd, &local, remote, upload) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let background = background || timeout > FG_MAX;
    let limit = if background { timeout.clamp(FG_MAX, BG_MAX) } else { timeout.min(FG_MAX) };
    let what = format!("{} · {local} {} {remote}", p.what.replacen("ssh ", "scp ", 1),
        if upload { "→" } else { "←" });
    if background {
        let id = exec::start(what.clone(), &format!("{direction} {remote}"), cmd, limit, None, !p.mux, p.secrets);
        return exec::started_text(id, &what, limit);
    }
    let mut r = report_in(&what, cmd, limit, &p.secrets, None, !p.mux);
    match hostkey_gate(&r, record) {
        None => {}
        Some(Err(e)) => return fail(format!("{what}\n{e}")),
        Some(Ok(())) => {
            let again = ssh_plan(record, "true", access2, method2, false, via2)
                .and_then(|p2| scp_from(&p2.cmd, &local, remote, upload).map(|c| (c, p2)));
            r = match again {
                Ok((c, p2)) => report_in(&what, c, limit, &p2.secrets, None, !p2.mux),
                Err(e) => fail(e),
            };
        }
    }
    if r.get("isError").and_then(Value::as_bool) != Some(true) {
        let size = std::fs::metadata(&local).map(|m| m.len()).unwrap_or(0);
        return ok(format!("{what}\nготово: {size} байт"));
    }
    r
}

fn expand_home(p: &str) -> String {
    match p.strip_prefix("~/") {
        Some(rest) => std::env::var("HOME").map(|h| format!("{h}/{rest}")).unwrap_or_else(|_| p.to_string()),
        None => p.to_string(),
    }
}

/// Команда `ssh … user@host команда` (или `sshpass -e ssh …`) → `scp` с
/// теми же опциями: порт `-p` → `-P`, хвост — источник и приёмник.
fn scp_from(ssh: &Command, local: &str, remote: &str, upload: bool) -> Result<Command, String> {
    let prog = ssh.get_program().to_string_lossy().to_string();
    let mut args: Vec<String> = ssh.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
    if args.len() < 2 {
        return Err("не собрался вход на сервер".into());
    }
    args.pop(); // команда
    let dest = args.pop().unwrap_or_default();
    let (user, host) = dest.rsplit_once('@').map(|(u, h)| (u.to_string(), h.to_string()))
        .unwrap_or((String::new(), dest.clone()));
    let host = if host.contains(':') { format!("[{host}]") } else { host };
    let spec = if user.is_empty() { format!("{host}:{remote}") } else { format!("{user}@{host}:{remote}") };
    let sshpass = !prog.ends_with("ssh");
    let mut out: Vec<String> = Vec::with_capacity(args.len() + 4);
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if sshpass && a == "ssh" && out.last().map(String::as_str) == Some("-e") {
            out.push("scp".into());
        } else if a == "-p" && i + 1 < args.len() {
            out.push("-P".into());
            out.push(args[i + 1].clone());
            i += 1;
        } else {
            out.push(a.clone());
        }
        i += 1;
    }
    out.push("-q".into());
    out.push("--".into());
    if upload {
        out.push(local.to_string());
        out.push(spec);
    } else {
        out.push(spec);
        out.push(local.to_string());
    }
    let mut c = Command::new(if sshpass { prog } else { "scp".to_string() });
    c.args(&out);
    for (k, v) in ssh.get_envs() {
        if let Some(v) = v {
            c.env(k, v);
        }
    }
    Ok(c)
}

#[allow(clippy::too_many_arguments)]
fn put_secret(record: &str, access: Option<String>, server: &str, server_access: Option<String>,
              method: Option<String>, path: &str, mode: &str, sudo: bool, via: Option<String>, newline: bool) -> Value {
    let path = path.trim();
    if !(path.starts_with('/') || path.starts_with("~/")) || path.contains('\n') || path.len() > 300 {
        return fail("path — полный путь на сервере (/… или ~/…)".into());
    }
    let mode = if mode.is_empty() { "600" } else { mode };
    if !(3..=4).contains(&mode.len()) || !mode.chars().all(|c| ('0'..='7').contains(&c)) {
        return fail("mode — права восьмерично, например 600 или 640".into());
    }
    let r = ask(json!({"action": "mcp_put_secret_confirm", "record": record, "server": server,
        "path": path, "mode": mode}));
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(err_of(&r));
    }
    let value = match secret(record, access.as_deref()) {
        Ok(v) => v,
        Err(e) => return fail(format!("секрет «{record}»: {e}")),
    };
    // ~/ — домашняя папка на сервере: в кавычках не раскрылась бы.
    let q = if let Some(rest) = path.strip_prefix("~/") { format!("\"$HOME\"/{}", sh_quote(rest)) } else { sh_quote(path) };
    let cmd = format!("umask 077 && cat > {q} && chmod {mode} {q} && echo записано: $(wc -c < {q}) байт");
    let mut p = match ssh_plan(server, &cmd, server_access, method, sudo, via) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let mut input = p.input.take().unwrap_or_default();
    input.push_str(&value);
    if newline {
        input.push('\n');
    }
    p.secrets.push((record.to_string(), value));
    report_in(&format!("{} · секрет «{record}» → {path}", p.what), p.cmd, 60, &p.secrets, Some(input), !p.mux)
}

/// Личный доступ человека к серверам: выдать (свой ключ на сервер +
/// карточка «Доступ к серверам») или отозвать (с сервера или везде).
fn person_access(a: &Value, revoke: bool) -> Value {
    let s = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    if s("person").is_empty() || (!revoke && s("record").is_empty()) {
        return fail(if revoke { "нужен person (record — один сервер, без него — все)" } else { "нужны person и record" }.into());
    }
    let mut req = json!({"action": if revoke { "mcp_person_access_revoke" } else { "mcp_person_access" },
        "person": s("person"), "record": s("record")});
    for k in ["access", "login"] {
        if !s(k).is_empty() {
            req[k] = json!(s(k));
        }
    }
    let r = ask(req);
    if revoke {
        let removed: Vec<String> = r["removed"].as_array().map(|l| l.iter().map(|x|
            format!("{} ({})", x["server"].as_str().unwrap_or(""), x["login"].as_str().unwrap_or(""))).collect()).unwrap_or_default();
        let failed: Vec<String> = r["failed"].as_array().map(|l| l.iter().map(|x|
            format!("{}: {}", x["server"].as_str().unwrap_or(""), x["error"].as_str().unwrap_or(""))).collect()).unwrap_or_default();
        if removed.is_empty() && failed.is_empty() {
            return fail(err_of(&r));
        }
        let mut t = format!("Отозвано: {}", if removed.is_empty() { "—".into() } else { removed.join(", ") });
        if r["card_removed"].as_bool() == Some(true) {
            t.push_str("\nКарточка доступа удалена: серверов у человека не осталось.");
        }
        if !failed.is_empty() {
            t.push_str(&format!("\nНе вышло: {}", failed.join("; ")));
            return fail(t);
        }
        return ok(t);
    }
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(err_of(&r));
    }
    let g = |k: &str| r[k].as_str().unwrap_or("").to_string();
    let cards: Vec<String> = r["cards"].as_array().map(|l| l.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_else(|| vec![g("card")]);
    let via = if g("via").is_empty() { String::new() } else { format!(" через «{}» (ключ поставлен и туда)", g("via")) };
    ok(format!("Выдано: {} → {}@{}{via} (ключ {}). Отправь человеку карточки: xfloat_share records={} person=\"{}\" (сообщение — как войти). Отозвать — xfloat_person_access_revoke.",
        s("person"), g("login"), g("addr"), g("fingerprint"), serde_json::to_string(&cards).unwrap_or_default(), s("person")))
}

/// Помощник настройки: чек-лист готовности словами и «открой экран».
fn setup(a: &Value) -> Value {
    let open = a.get("open").and_then(Value::as_str).unwrap_or("");
    let r = ask(json!({"action": "mcp_setup", "open": open}));
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(err_of(&r));
    }
    let mut t = String::new();
    if !open.is_empty() {
        t.push_str(&format!("В окне xFloat открыт экран «{open}».\n\n"));
    }
    t.push_str(if r["unlocked"].as_bool() == Some(true) { "Vault открыт.\n" } else { "Vault закрыт или ещё не создан.\n" });
    let mut hidden = Vec::new();
    for st in r["steps"].as_array().cloned().unwrap_or_default() {
        let g = |k: &str| st.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        if st["hidden"].as_bool() == Some(true) {
            hidden.push(g("title"));
            continue;
        }
        let mark = match g("state").as_str() {
            "ok" => "✓",
            "warn" => "!",
            "unknown" => "?",
            _ => "✗",
        };
        let lvl = match g("level").as_str() { "must" => "нужно", "should" => "желательно", _ => "по желанию" };
        t.push_str(&format!("{mark} {} ({lvl})", g("title")));
        if !g("detail").is_empty() {
            t.push_str(&format!(" — {}", g("detail")));
        }
        t.push('\n');
        if g("state") != "ok" {
            for m in st["manual"].as_array().cloned().unwrap_or_default() {
                if let Some(m) = m.as_str() {
                    t.push_str(&format!("    · {m}\n"));
                }
            }
            let acts: Vec<String> = st["acts"].as_array().cloned().unwrap_or_default().iter()
                .filter_map(|x| x.get("label").and_then(Value::as_str).map(|l| format!("«{l}»"))).collect();
            if !acts.is_empty() {
                t.push_str(&format!("    кнопки в окне: {}\n", acts.join(", ")));
            }
        }
    }
    if !hidden.is_empty() {
        t.push_str(&format!("Скрыто владельцем (не предлагай, не считай недоделкой): {}.\n", hidden.join(", ")));
    }
    t.push_str("\nВеди по одному шагу. Обязательны только «нужно» (ключ, PIN, Vault). «Желательно» и «по желанию» (резервный ключ, git-синхронизация, расширение, Telegram…) — предложи ОДИН раз и коротко скажи зачем; ответил «не сейчас», «у меня один ключ», «гита нет» — прими и иди дальше, не уговаривай и не возвращайся сам. PIN, касание ключа, вход в Google и QR Telegram человек делает сам — скажи, где нажать (xfloat_setup open=<экран> откроет его).");
    ok(t)
}

/// Есть ли на сервере POSIX-shell и GNU/uutils `timeout`. Проверяем один
/// раз на вход и помним (см. exec::host_known). Не достучались — не
/// помним и не оборачиваем: обычный вызов скажет, что не так.
fn server_timeout_ok(record: &str, access: &Option<String>, method: &Option<String>, via: &Option<String>) -> bool {
    let key = format!("{record}|{}|{}", access.as_deref().unwrap_or(""), via.as_deref().unwrap_or(""));
    if let Some(v) = exec::host_known(&key) {
        return v;
    }
    let Ok(p) = ssh_plan(record, exec::PROBE, access.clone(), method.clone(), false, via.clone()) else {
        return false;
    };
    match exec::run_raw(p.cmd, 20, None, !p.mux) {
        Ok((Some(255), ..)) | Ok((None, ..)) | Err(_) => false,
        Ok((_, _, out, _)) => {
            let v = exec::probe_says_ok(&String::from_utf8_lossy(&out));
            exec::host_remember(&key, v);
            v
        }
    }
}

/// Собрать вход на сервер записи — общий для `xfloat_ssh` и чтения
/// секрета из файла (`secret_file`): логин, ключ или пароль, sudo, via.
fn ssh_plan(record: &str, command: &str, access: Option<String>, method: Option<String>,
            sudo: bool, via: Option<String>) -> Result<SshPlan, String> {
    let meta = record_meta(record)?;
    // Адрес/логин/способы — у доступа (v2), иначе у записи.
    let (addr, user, auth, jump, key_access) = {
        let creds = meta["creds"].as_array().cloned().unwrap_or_default();
        let pick = match access.as_deref() {
            Some(id) => creds.iter().find(|c| c["id"].as_str() == Some(id)).cloned(),
            None => creds
                .iter()
                .find(|c| c["kind"].as_str() == Some("ssh"))
                .cloned()
                .or_else(|| creds.iter().find(|c| c["id"].as_str() == meta["primary"].as_str()).cloned()),
        };
        match pick {
            Some(c) => (
                c["addr"].as_str().unwrap_or("").to_string(),
                c["username"].as_str().unwrap_or("").to_string(),
                c["auth"].as_array().cloned().unwrap_or_default(),
                c["jump"].as_str().unwrap_or("").to_string(),
                // У входа свой закрытый ключ — входим им (разовый агент службы).
                (c["sshkey"].as_bool() == Some(true)).then(|| c["id"].as_str().unwrap_or("").to_string()),
            ),
            None if access.is_some() => return Err("такого доступа у записи нет".into()),
            None => (
                meta["addr"].as_str().unwrap_or("").to_string(),
                meta["username"].as_str().unwrap_or("").to_string(),
                meta["auth"].as_array().cloned().unwrap_or_default(),
                String::new(),
                None,
            ),
        }
    };
    // Пустой адрес у доступа карточки — значит, адрес общий, записи:
    // «CRM Shop» держит crm.shop.example:3322 на карточке, а ssh-доступ
    // без своего адреса. Без этого MCP отвечал «нет адреса сервера».
    let addr = if addr.trim().is_empty() {
        meta["addr"].as_str().unwrap_or("").to_string()
    } else {
        addr
    };
    let Some((host, port, user)) = target(&addr, &user) else {
        return Err(format!("у записи «{record}» нет адреса сервера"));
    };
    // «Ходить через» у самого входа — когда агент `via` не задал.
    let via = via.filter(|v| !v.trim().is_empty())
        .or_else(|| Some(jump).filter(|j| !j.trim().is_empty()));
    let has = |m: &str| auth.iter().any(|a| a.as_str() == Some(m));
    let by_key = match method.as_deref() {
        Some("key") => true,
        Some("password") => false,
        _ => key_access.is_some() || has("ssh") || !has("pass"),
    };

    let mut base = vec![
        "-o".to_string(), "StrictHostKeyChecking=accept-new".into(),
        "-o".into(), "ConnectTimeout=10".into(),
        "-p".into(), port.to_string(),
    ];
    if let Some(v) = via.as_deref().filter(|v| !v.trim().is_empty()) {
        match via_opts(v) {
            Ok(o) => base.extend(o),
            Err(e) => return Err(format!("via «{v}»: {e}")),
        }
    }
    // sudo: xFloat сам подаёт пароль записи в `sudo -S` через stdin —
    // в команде агента пароля нет и быть не должно. root sudo не нужен.
    let mut input: Option<String> = None;
    let mut sudo_pw: Option<String> = None;
    let command: String = if sudo && user != "root" {
        let pw = match secret(record, access.as_deref()) {
            Ok(p) => p,
            Err(e) => return Err(format!("sudo: нужен пароль записи — {e}")),
        };
        input = Some(format!("{pw}\n"));
        sudo_pw = Some(pw);
        format!("sudo -S -p '' sh -c '{}'", command.replace('\'', "'\\''"))
    } else {
        command.to_string()
    };
    let command = command.as_str();
    let mut secrets: Vec<(String, String)> = Vec::new();
    let mut held = false;
    let cmd = if by_key {
        base.extend(["-o".into(), "BatchMode=yes".into()]);
        // Одно касание на сервер на весь срок доступа: первое соединение
        // становится мастером, следующие идут по нему без подписи ключом.
        if let Some((secs, dir)) = master_persist() {
            let ok = std::fs::create_dir_all(&dir).is_ok() && {
                use crate::plat::fs::PermissionsExt;
                let p = |d: &std::path::Path| std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).is_ok();
                p(&cm_dir()) && p(&dir)
            };
            if ok {
                held = true;
                base.extend([
                    "-o".into(), "ControlMaster=auto".into(),
                    "-o".into(), format!("ControlPath={}/%C", dir.display()),
                    "-o".into(), format!("ControlPersist={secs}"),
                ]);
            }
        }
        // Закрытый ключ входа: служба поднимает разовый агент с ним одним,
        // ключ сюда не приходит. SSH_AUTH_SOCK остаётся нашим — им ходит
        // промежуточный хост (via).
        if let Some(id) = &key_access {
            let r = ask(json!({"action": "mcp_ssh_agent", "record": record, "access": id}));
            if r.get("ok") != Some(&Value::Bool(true)) {
                return Err(format!("закрытый ключ входа: {}", err_of(&r)));
            }
            // Пути — в кавычках ssh: в каталоге службы пробел.
            base.extend(crate::sshkey::identity_opts(r["sock"].as_str().unwrap_or(""),
                r["pubfile"].as_str().unwrap_or("")));
        }
        let mut c = Command::new("ssh");
        c.args(&base)
            .arg(format!("{user}@{host}"))
            .arg(command)
            .env("SSH_AUTH_SOCK", crate::ssh::socket_path());
        c
    } else {
        let pw = secret(record, access.as_deref())?;
        secrets.push((record.to_string(), pw.clone()));
        base.extend([
            "-o".into(), "PubkeyAuthentication=no".into(),
            "-o".into(), "PreferredAuthentications=password,keyboard-interactive".into(),
        ]);
        let mut c = Command::new(crate::harden_ssh::sshpass_bin());
        c.arg("-e")
            .arg("ssh")
            .args(&base)
            .arg(format!("{user}@{host}"))
            .arg(command)
            .env("SSHPASS", pw);
        c
    };
    if let Some(pw) = sudo_pw {
        secrets.push((record.to_string(), pw));
    }
    let how = match (by_key, held, key_access.is_some()) {
        (true, true, true) => "закрытым ключом входа, соединение держится до конца доступа",
        (true, false, true) => "закрытым ключом входа",
        (true, true, false) => "ключом YubiKey, соединение держится до конца доступа",
        (true, false, false) => "ключом YubiKey",
        _ => "паролем записи",
    };
    let hop = via.as_deref().map(|v| format!(", через «{v}»")).unwrap_or_default();
    Ok(SshPlan {
        what: format!("ssh {user}@{host}:{port} ({how}{}{hop})", if input.is_some() { ", sudo" } else { "" }),
        cmd,
        mux: held,
        secrets,
        input,
    })
}

/// Значение секрета из файла на сервере записи или из вывода локальной
/// команды — МИМО модели: оно уходит только в службу. Хвостовой перевод
/// строки срезается (`cat` и `echo` его добавляют). Ответ — (значение,
/// откуда словами).
fn secret_from_source(a: &Value, timeout: u64) -> std::result::Result<(String, String), String> {
    let (raw, from) = if let Some(f) = a.get("secret_file").filter(|f| !f.is_null()) {
        let g = |k: &str| f.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let (rec, path) = (g("record"), g("path"));
        if rec.is_empty() || path.is_empty() {
            return Err("secret_file: нужны record и path".into());
        }
        let access = Some(g("access")).filter(|x| !x.is_empty());
        let sudo = f.get("sudo").and_then(Value::as_bool) == Some(true);
        let p = ssh_plan(&rec, &format!("cat -- {}", sh_quote(&path)), access, None, sudo, None)?;
        let out = capture(p.cmd, p.input, timeout, &p.secrets, !p.mux).map_err(|e| format!("файл {path} на «{rec}»: {e}"))?;
        (out, format!("файла {path} на «{rec}»"))
    } else if let Some(c) = a.get("secret_cmd").and_then(Value::as_str).filter(|c| !c.trim().is_empty()) {
        // Команду пишет модель — в песочнице, как и xfloat_run.
        let mut cmd = confined_shell(c)?;
        if let Some(d) = a.get("cwd").and_then(Value::as_str).filter(|d| !d.is_empty()) {
            cmd.current_dir(d);
        }
        let short: String = c.chars().take(60).collect();
        let out = capture(cmd, None, timeout, &[], true).map_err(|e| format!("команда «{short}»: {e}"))?;
        (out, format!("вывода команды «{short}»"))
    } else {
        return Err("нужен secret_file {record, path} или secret_cmd".into());
    };
    let v = raw.trim_end_matches(['\n', '\r']).to_string();
    if v.is_empty() {
        return Err(format!("из {from} пришло пустое значение — не сохраняю"));
    }
    Ok((v, from))
}

pub(crate) fn confined(program: &str) -> std::result::Result<Command, String> {
    #[cfg(target_os = "macos")]
    {
        const SBX: &str = "/usr/bin/sandbox-exec";
        if !std::path::Path::new(SBX).exists() {
            return Err("нет /usr/bin/sandbox-exec — без песочницы команды модели не запускаю".into());
        }
        let mut c = Command::new(SBX);
        c.arg("-p").arg(sandbox_profile()).arg(program);
        c.env_remove("SSH_AUTH_SOCK");
        Ok(c)
    }
    #[cfg(not(target_os = "macos"))]
    {
        // Linux — только чистка окружения. Windows — тоже, плюс задание
        // (Job Object) при запуске: см. `run_raw` и plat::job.
        let mut c = Command::new(program);
        c.env_remove("SSH_AUTH_SOCK");
        Ok(c)
    }
}

/// Чем выполняются команды модели — словом для описаний инструментов и
/// отчёта. Один источник: справка (mcp_guide.md) говорит то же.
#[cfg(not(windows))]
pub(crate) const SHELL_WORD: &str = "sh -c";
#[cfg(windows)]
pub(crate) const SHELL_WORD: &str = "Windows PowerShell 5.1";

fn run_description() -> String {
    if cfg!(windows) {
        "Локальная команда Windows PowerShell 5.1 (не sh) с секретами записей в переменных окружения ($env:DB_PASS): secrets = {DB_PASS: «Запись» или «Запись#id-входа»}. Значения в выводе вычищаются. На серверы — через xfloat_ssh.".into()
    } else {
        "Локальная команда (sh -c) с секретами записей в переменных окружения: secrets = {DB_PASS: «Запись» или «Запись#id-входа»}. Идёт в песочнице; значения в выводе вычищаются. На серверы — обычным ssh в терминале.".into()
    }
}

/// Команда модели целиком: на unix — `sh -c КОМАНДА` в песочнице
/// (`confined`), на Windows — Windows PowerShell 5.1 из System32 по
/// полному пути (не из PATH), без профиля и вопросов, текст команды —
/// через -EncodedCommand (UTF-16LE в base64): так его не исказит разбор
/// командной строки, где кавычки у powershell.exe живут по своим правилам.
pub(crate) fn confined_shell(command: &str) -> std::result::Result<Command, String> {
    #[cfg(not(windows))]
    {
        let mut c = confined("sh")?;
        c.arg("-c").arg(command);
        Ok(c)
    }
    #[cfg(windows)]
    {
        let enc = ps_encoded(&ps_script(command))?;
        let mut c = confined(&powershell_exe())?;
        c.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"])
            .arg(enc);
        Ok(c)
    }
}

/// Windows PowerShell — всегда из системного каталога.
#[cfg(windows)]
pub(crate) fn powershell_exe() -> String {
    let root = std::env::var("SystemRoot").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| r"C:\Windows".into());
    format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe")
}

/// Пролог команды PowerShell: вывод — UTF-8 (по умолчанию 5.1 пишет в
/// кодовой странице консоли, и кириллица в ответе превратилась бы в
/// мусор). Без консоли установка кодировки может не пройти — не страшно.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn ps_script(command: &str) -> String {
    format!(
        "try {{ [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) }} catch {{}}\n\
         $OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n\
         $ProgressPreference = 'SilentlyContinue'\n\
         {command}\n"
    )
}

/// Текст для -EncodedCommand: UTF-16LE в base64. Предел командной строки
/// Windows — 32767 символов; длиннее — отказ словами, а не обрезка.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn ps_encoded(script: &str) -> std::result::Result<String, String> {
    use base64::Engine;
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let enc = base64::engine::general_purpose::STANDARD.encode(bytes);
    if enc.len() > 30_000 {
        return Err(format!("команда слишком длинная для PowerShell ({} символов) — положи её в файл .ps1 и запусти файл", script.chars().count()));
    }
    Ok(enc)
}

/// Профиль песочницы (язык SBPL): всё можно, кроме перечисленного.
#[cfg(target_os = "macos")]
fn sandbox_profile() -> String {
    let home = std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default());
    sandbox_profile_for(&crate::daemon::dir(), &home)
}

#[cfg(target_os = "macos")]
fn sandbox_profile_for(data: &std::path::Path, home: &std::path::Path) -> String {
    // Строка SBPL: экранируем обратную косую и кавычку.
    let q = |p: &std::path::Path| p.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"");
    // Каталог мастер-соединений ssh (cm_dir): через открытый мастер
    // команда из песочницы вошла бы на сервер без касания — сокет мастера
    // пускает любого, кто до него дотянулся.
    let mut deny_dirs = vec![data.to_path_buf(), home.join(".ssh/xfloat-cm")];
    // Сокет для Safari — в групповом контейнере (TEAMID.com.code-nox…).
    if let Ok(rd) = std::fs::read_dir(home.join("Library/Group Containers")) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().contains("com.code-nox") {
                deny_dirs.push(e.path());
            }
        }
    }
    // Каталог мог быть ссылкой (/tmp → /private/tmp): песочница сверяет
    // настоящий путь, поэтому кладём оба.
    let mut all = Vec::new();
    for d in deny_dirs {
        if let Ok(real) = d.canonicalize() {
            if real != d {
                all.push(real);
            }
        }
        all.push(d);
    }
    let mut p = String::from("(version 1)(allow default)");
    for d in &all {
        let d = q(d);
        p.push_str(&format!("(deny network-outbound (remote unix-socket (subpath \"{d}\")))"));
        p.push_str(&format!("(deny file-read* file-write* (subpath \"{d}\"))"));
    }
    p.push_str(&format!("(deny file-write* (subpath \"{}\"))", q(&home.join("Library/LaunchAgents"))));
    let ssh = home.join(".ssh");
    let mut ssh_dirs = vec![ssh.clone()];
    if let Ok(real) = ssh.canonicalize() {
        if real != ssh {
            ssh_dirs.push(real);
        }
    }
    for d in &ssh_dirs {
        for f in ["config", "authorized_keys", "rc"] {
            p.push_str(&format!("(deny file-write* (literal \"{}\"))", q(&d.join(f))));
        }
        p.push_str(&format!("(deny file-write* (subpath \"{}\"))", q(&d.join("config.d"))));
    }
    // Пакет приложения: окно грузит App.framework без проверки библиотек
    // (disable-library-validation), и подменённый в нём код говорил бы со
    // службой как окно. Запись в пакет из песочницы закрыта.
    if let Some(app) = std::env::current_exe().ok()
        .and_then(|e| e.ancestors().find(|a| a.extension().is_some_and(|x| x == "app")).map(|a| a.to_path_buf()))
    {
        p.push_str(&format!("(deny file-write* (subpath \"{}\"))", q(&app)));
    }
    p.push_str("(deny lsopen)(deny appleevent-send)");
    p
}

/// Строка в одинарных кавычках для shell.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn run_local(command: &str, spec: Option<&Value>, cwd: Option<String>, timeout: u64) -> Value {
    let Some(map) = spec.and_then(Value::as_object) else {
        return fail("secrets — объект {ПЕРЕМЕННАЯ: \"Имя записи\"}".into());
    };
    // Песочница и без SSH_AUTH_SOCK — см. `confined`.
    let mut c = match confined_shell(command) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    if let Some(d) = cwd.filter(|d| !d.is_empty()) {
        c.current_dir(d);
    }
    let mut secrets = Vec::new();
    for (var, src) in map {
        if !var.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_') || var.is_empty() {
            return fail(format!("имя переменной «{var}»: только латиница, цифры и _"));
        }
        let Some(src) = src.as_str() else {
            return fail(format!("{var}: ждём строку «Имя записи» или «Имя записи#доступ»"));
        };
        let (name, access) = match src.rsplit_once('#') {
            Some((n, a)) if !a.is_empty() => (n, Some(a)),
            _ => (src, None),
        };
        match secret(name, access) {
            Ok(v) => {
                c.env(var, &v);
                secrets.push((name.to_string(), v));
            }
            Err(e) => return fail(format!("{var} ← «{name}»: {e}")),
        }
    }
    report(&format!("{SHELL_WORD} (секретов в окружении: {})", secrets.len()), c, timeout, &secrets)
}

fn health(hibp: bool) -> Value {
    let r = ask(json!({"action": "mcp_health", "hibp": hibp}));
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(err_of(&r));
    }
    let rep = &r["report"];
    let mut t = format!(
        "Записей в доступе: {}; паролей проверено: {}. Слабых: {}, повторов: {}, утечек: {}{}.\n",
        rep["scope_records"], rep["total"], rep["weak"], rep["reused"], rep["pwned"],
        if rep["hibp_ran"].as_bool() == Some(true) {
            if rep["hibp_error"].as_bool() == Some(true) { " (HIBP ответил не по всем)" } else { "" }
        } else {
            " (HIBP не запускали)"
        },
    );
    for i in rep["issues"].as_array().cloned().unwrap_or_default() {
        let mut flags = Vec::new();
        if i["weak"].as_bool() == Some(true) { flags.push("слабый".to_string()); }
        if i["reused"].as_bool() == Some(true) { flags.push("повтор".to_string()); }
        if i["pwned"].as_u64().unwrap_or(0) > 0 { flags.push(format!("в утечках {} раз", i["pwned"])); }
        let why = i["why"].as_array()
            .map(|w| w.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("; "))
            .unwrap_or_default();
        t.push_str(&format!("• {} — {}{}\n", i["name"].as_str().unwrap_or("?"), flags.join(", "),
            if why.is_empty() { String::new() } else { format!(" ({why})") }));
    }
    // Сроки смены: даты, без значений (волна 5A).
    let dates = rep["dates"].as_array().cloned().unwrap_or_default();
    if !dates.is_empty() {
        t.push_str(&crate::f2!("Сроки смены ({}):\n", "Change dates ({}):\n", dates.len()));
        for d in dates {
            let why = d["why"].as_array()
                .map(|w| w.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            let used: Vec<&str> = d["used_in"].as_array()
                .map(|l| l.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
            t.push_str(&format!("• {} [{}] — {why}", d["name"].as_str().unwrap_or("?"), d["access"].as_str().unwrap_or("")));
            if !used.is_empty() {
                t.push_str(&crate::f2!("; после смены поправить: {}", "; after the change update: {}", used.join(", ")));
            }
            t.push('\n');
        }
    }
    ok(t)
}

fn edit(a: &Value) -> Value {
    let mut req = json!({"action": "mcp_edit",
        "changes": a.get("changes").cloned().unwrap_or(json!([])),
        "dry_run": a.get("dry_run").and_then(Value::as_bool) == Some(true)});
    if req["changes"].as_array().map(|c| c.is_empty()).unwrap_or(true) {
        return fail("нужен непустой список changes".into());
    }
    req["via"] = json!("mcp");
    let r = ask(req);
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(err_of(&r));
    }
    let mut t = if r["dry_run"].as_bool() == Some(true) {
        "Пробный прогон, ничего не записано. Будет:\n".to_string()
    } else {
        format!("Записано правок: {}.\n", r["applied"].as_u64().unwrap_or(0))
    };
    for d in r["diff"].as_array().cloned().unwrap_or_default() {
        let ch = d["changes"].as_array()
            .map(|c| c.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("; "))
            .unwrap_or_default();
        t.push_str(&format!("• {}: {ch}\n", d["record"].as_str().unwrap_or("?")));
    }
    ok(t)
}

/// Завести запись / дописать входы. Пароль из файла на сервере или из
/// вывода команды (`secret_file`/`secret_cmd`) читаем ЗДЕСЬ и отдаём
/// службе как `value`: модели он не показывается, из ответа вычищается.
fn add(a: &Value) -> Value {
    let mut req = a.clone();
    req["action"] = json!("mcp_add");
    let dry = a.get("dry_run").and_then(Value::as_bool) == Some(true);
    let mut scrub: Vec<(String, String)> = Vec::new();
    if let Some(list) = req.get_mut("accesses").and_then(Value::as_array_mut) {
        for (i, acc) in list.iter_mut().enumerate() {
            let has_src = acc.get("secret_file").is_some_and(|f| !f.is_null())
                || acc.get("secret_cmd").and_then(Value::as_str).is_some_and(|c| !c.trim().is_empty());
            if !has_src {
                continue;
            }
            let from = if dry {
                // Пробный прогон ничего не читает и не запускает.
                match (acc.get("secret_file"), acc.get("secret_cmd").and_then(Value::as_str)) {
                    (Some(f), _) if !f.is_null() => format!("файла {} на «{}»",
                        f["path"].as_str().unwrap_or("?"), f["record"].as_str().unwrap_or("?")),
                    (_, Some(c)) => format!("вывода команды «{}»", c.chars().take(60).collect::<String>()),
                    _ => String::new(),
                }
            } else {
                match secret_from_source(acc, timeout_of(a)) {
                    Ok((v, from)) => {
                        scrub.push((format!("вход №{}", i + 1), v.clone()));
                        acc["secret"] = json!(v);
                        from
                    }
                    Err(e) => return fail(format!("вход №{}: {e}", i + 1)),
                }
            };
            acc["password"] = json!("value");
            acc["secret_from"] = json!(from);
            if let Some(o) = acc.as_object_mut() {
                o.remove("secret_file");
                o.remove("secret_cmd");
            }
        }
    }
    let r = ask(req);
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(clean(&err_of(&r), &scrub));
    }
    if dry {
        return ok(format!("Пробный прогон, ничего не записано.\n{}", r["plan"].as_str().unwrap_or("")));
    }
    ok(clean(&serde_json::to_string_pretty(&r).unwrap_or_default(), &scrub))
}

/// Положить во вход пароль из файла на сервере или из вывода локальной
/// команды. Значение идёт только служба ← этот процесс; модели — итог.
fn set_secret(a: &Value) -> Value {
    let Some(record) = a.get("record").and_then(Value::as_str).filter(|r| !r.is_empty()) else {
        return fail("нужен record".into());
    };
    let (v, from) = match secret_from_source(a, timeout_of(a)) {
        Ok(x) => x,
        Err(e) => return fail(e),
    };
    let mut req = json!({"action": "mcp_set_secret", "record": record, "secret": v, "from": from});
    if let Some(acc) = a.get("access").and_then(Value::as_str).filter(|x| !x.is_empty()) {
        req["access"] = json!(acc);
    }
    let scrub = [(record.to_string(), v)];
    let r = ask(req);
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(clean(&err_of(&r), &scrub));
    }
    let id = r["access"].as_str().unwrap_or("");
    if r["kind"].as_str() == Some("sshkey") {
        return ok(format!("Сохранено{} в «{record}»: закрытый ключ SSH из {from}, {}. Значение тебе не показано; \
xfloat_ssh войдёт им сам. Открытая половина: {}",
            if r["replaced"].as_bool() == Some(true) { " (прежний заменён с согласия владельца)" } else { "" },
            r["fingerprint"].as_str().unwrap_or(""), r["public"].as_str().unwrap_or("")));
    }
    let use_as = if id.is_empty() { record.to_string() } else { format!("{record}#{id}") };
    ok(format!("Сохранено{} в «{record}»: пароль из {from}. Значение тебе не показано; \
подставляй его через xfloat_run {{ПЕРЕМЕННАЯ: \"{use_as}\"}} или xfloat_ssh.",
        if r["replaced"].as_bool() == Some(true) { " (прежний заменён с согласия владельца)" } else { "" }))
}

fn reveal(record: &str, access: Option<String>, reason: &str) -> Value {
    let mut req = json!({"action": "mcp_reveal", "name": record, "reason": reason});
    if let Some(a) = access {
        req["access"] = json!(a);
    }
    let r = ask(req);
    if r.get("ok") != Some(&Value::Bool(true)) {
        return fail(err_of(&r));
    }
    ok(format!(
        "Значение «{record}» (владелец подтвердил показ; оно теперь в переписке): {}",
        r["value"].as_str().unwrap_or("")
    ))
}

/// Запустить, дождаться (с пределом), вычистить секреты, отдать текстом.
fn report(what: &str, cmd: Command, timeout: u64, secrets: &[(String, String)]) -> Value {
    report_in(what, cmd, timeout, secrets, None, true)
}

/// То же, но с данными в stdin команды (пароль для `sudo -S`): в
/// аргументах и окружении его нет, в `ps` не видно.
fn report_in(what: &str, cmd: Command, timeout: u64, secrets: &[(String, String)], input: Option<String>,
             group: bool) -> Value {
    let (code, timed_out, out, err) = match exec::run_raw(cmd, timeout, input, group) {
        Ok(x) => x,
        Err(e) => return fail(format!("{what}: {e}")),
    };
    let out = clean(&String::from_utf8_lossy(&out), secrets);
    let err = clean(&String::from_utf8_lossy(&err), secrets);
    let mut t = format!("{what}\nкод выхода: {}", code.map(|c| c.to_string()).unwrap_or_else(|| "—".into()));
    if timed_out {
        t.push_str(&format!(" (прервано по пределу {timeout} с; долгое запускай с background=true)"));
    } else if code == Some(124) && what.contains("предел на сервере") {
        t.push_str(" (прервано пределом на сервере; долгое запускай с background=true)");
    }
    // 255 у ssh — его собственный код: не соединился, не вошёл, оборвалась
    // связь. Агенты читали его как «команда упала» и правили команду,
    // хотя до сервера она не дошла. Обычно, а не всегда: команда на
    // сервере тоже может выйти с 255, поэтому — подсказка, а не вывод.
    if code == Some(255) && what.starts_with("ssh ") {
        t.push_str(" (255 — обычно это сам ssh: не соединился, не вошёл или оборвалась связь, \
            команда до сервера могла не дойти; смотри stderr. Повисшее соединение — \
            xfloat_job close_connections=true)");
    }
    if !out.is_empty() {
        t.push_str(&format!("\n--- stdout ---\n{out}"));
    }
    if !err.is_empty() {
        t.push_str(&format!("\n--- stderr ---\n{err}"));
    }
    if !secrets.is_empty() {
        t.push_str("\n(значения секретов в выводе заменены на «секрет:…»)");
    }
    if code == Some(0) {
        ok(t)
    } else {
        fail(t)
    }
}

/// Запустить и забрать СЫРОЙ stdout — для секрета из файла/команды. Он
/// не печатается никуда: при коде не 0 в ошибку идёт только stderr.
fn capture(cmd: Command, input: Option<String>, timeout: u64, secrets: &[(String, String)], group: bool)
    -> std::result::Result<String, String> {
    let (code, timed_out, out, err) = exec::run_raw(cmd, timeout, input, group)?;
    if timed_out {
        return Err(format!("прервано по пределу {timeout} с"));
    }
    if code != Some(0) {
        let err = clean(&String::from_utf8_lossy(&err), secrets);
        let err: String = err.chars().take(600).collect();
        return Err(format!("код выхода {}{}", code.map(|c| c.to_string()).unwrap_or_else(|| "—".into()),
            if err.is_empty() { String::new() } else { format!(": {err}") }));
    }
    String::from_utf8(out).map_err(|_| "значение не в UTF-8 — сохранить его паролем нельзя".to_string())
}

/// Вычистить значения секретов и обрезать до разумного объёма.
fn clean(s: &str, secrets: &[(String, String)]) -> String {
    let mut t = s.to_string();
    for (name, v) in secrets {
        // Слишком короткое значение вычищать опасно — съест обычный текст.
        if v.len() >= 4 {
            t = t.replace(v.as_str(), &format!("«секрет:{name}»"));
        }
    }
    if t.len() > MAX_OUT {
        let head: String = t.chars().take(MAX_OUT / 3).collect();
        let tail: String = {
            let v: Vec<char> = t.chars().collect();
            v[v.len().saturating_sub(MAX_OUT * 2 / 3)..].iter().collect()
        };
        t = format!("{head}\n… (вывод обрезан) …\n{tail}");
    }
    t.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn imya_i_master_dlya_obychnogo_ssh() {
        assert_eq!(super::alias_for("root", "198.51.100.40", 22), "xf-root-198-51-100-40");
        assert_eq!(super::alias_for("Иван", "panel.example.net", 2222), "xf-panel-example-net-2222");
        let mut c = Command::new("ssh");
        c.args(["-o", "StrictHostKeyChecking=accept-new", "-p", "2222",
                "-o", "ControlMaster=auto", "-o", "ControlPath=/x/%C", "-o", "ControlPersist=600",
                "root@h", "true"]);
        let m = super::master_from(&c, std::path::Path::new("/cm/ab12/xf-root-h"), 900).unwrap();
        let a: Vec<String> = m.get_args().map(|x| x.to_string_lossy().into_owned()).collect();
        assert!(!a.iter().any(|x| x == "ControlPath=/x/%C"), "чужой ControlPath убран");
        assert!(a.iter().any(|x| x == "ControlPath=/cm/ab12/xf-root-h"));
        assert!(a.iter().any(|x| x == "ControlPersist=900"));
        assert_eq!(a.last().map(String::as_str), Some("root@h"), "команды нет — только вход");
        assert!(a.contains(&"-M".to_string()) && a.contains(&"-N".to_string()) && a.contains(&"-f".to_string()));
        assert_eq!(m.get_program().to_string_lossy(), "ssh");
        assert!(!a.iter().any(|x| x.contains("trap")), "вход ключом — ssh как есть");
        // Вход паролем: ssh под sshpass запускается с выключенным HUP,
        // иначе фоновое соединение гибнет, когда sshpass закрывает терминал.
        let mut p = Command::new("/usr/local/bin/sshpass");
        p.args(["-e", "ssh", "-o", "PubkeyAuthentication=no", "-p", "22", "srv@h", "true"]);
        let m = super::master_from(&p, std::path::Path::new("/cm/ab12/xf-srv-h"), 900).unwrap();
        let a: Vec<String> = m.get_args().map(|x| x.to_string_lossy().into_owned()).collect();
        assert_eq!(m.get_program().to_string_lossy(), "/usr/local/bin/sshpass");
        assert_eq!(&a[..6], ["-e", "/bin/sh", "-c", "trap '' HUP; exec ssh \"$@\"", "xfloat-master", "-o"]);
        assert_eq!(a.iter().filter(|x| *x == "ssh").count(), 0, "ssh зовёт оболочка, один раз");
        assert_eq!(a.last().map(String::as_str), Some("srv@h"));
        let b = super::alias_block("xf-root-h", "root", "h", 2222, std::path::Path::new("/cm/ab12/xf-root-h"));
        assert!(b.contains("ControlMaster no") && b.contains("ProxyCommand /usr/bin/false"));
    }

    #[test]
    fn smena_klyucha_servera_uznayotsya() {
        let out = "ssh u@h:2222\nкод выхода: 255\n--- stderr ---\n\
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n\
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\n\
The fingerprint for the ED25519 key sent by the remote host is\n\
SHA256:AbCdEf0123456789abcdef0123456789ABCDEFghij.\n\
Offending ECDSA key in /Users/user/.ssh/known_hosts:12\n\
Host key for [10.0.0.5]:2222 has changed and you have requested strict checking.\n\
Host key verification failed.";
        let (host, fp) = super::hostkey_changed(out).expect("узнали");
        assert_eq!(host, "[10.0.0.5]:2222");
        assert_eq!(fp, "SHA256:AbCdEf0123456789abcdef0123456789ABCDEFghij");
        assert!(super::hostkey_changed("ssh: connect to host x port 22: Connection refused").is_none());
    }

    use super::*;

    #[test]
    fn pryzhok_pri_vhode_parolem_svoim_soedineniem() {
        assert_eq!(own_hop("ProxyJump=ops@10.0.0.5:2222").as_deref(),
            Some("ProxyCommand=ssh -o ControlMaster=no -o ControlPath=none -p 2222 -l ops -W '[%h]:%p' 10.0.0.5"));
        assert_eq!(own_hop("ProxyCommand=ssh -p 22 -W '[%h]:%p' a@h").as_deref(),
            Some("ProxyCommand=ssh -o ControlMaster=no -o ControlPath=none -p 22 -W '[%h]:%p' a@h"));
        assert_eq!(own_hop("ControlMaster=yes"), None);
    }

    #[test]
    fn powershell_encoded_command() {
        use base64::Engine;
        let enc = ps_encoded("Write-Output 'Привет'").unwrap();
        let raw = base64::engine::general_purpose::STANDARD.decode(enc).unwrap();
        let units: Vec<u16> = raw.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        assert_eq!(String::from_utf16(&units).unwrap(), "Write-Output 'Привет'");
        assert!(ps_encoded(&"x".repeat(20_000)).is_err(), "предел командной строки");
        let sc = ps_script("Get-Date");
        assert!(sc.contains("UTF8Encoding") && sc.trim_end().ends_with("Get-Date"), "{sc}");
    }

    #[test]
    fn sekret_vychishchaetsya_iz_vyvoda() {
        let s = clean("user=admin pass=Hs-xyz123 end", &[("db".into(), "Hs-xyz123".into())]);
        assert!(!s.contains("Hs-xyz123"));
        assert!(s.contains("«секрет:db»"));
    }

    #[test]
    fn korotkiy_sekret_ne_kalechit_tekst() {
        let s = clean("a b c", &[("x".into(), "a".into())]);
        assert_eq!(s, "a b c");
    }

    #[test]
    fn scp_iz_ssh() {
        let mut c = Command::new("ssh");
        c.args(["-o", "BatchMode=yes", "-p", "2222", "deploy@10.0.0.5", "true"]).env("SSH_AUTH_SOCK", "/x");
        let s = scp_from(&c, "/tmp/a b.txt", "/srv/a.txt", true).unwrap();
        let a: Vec<String> = s.get_args().map(|x| x.to_string_lossy().into_owned()).collect();
        assert_eq!(s.get_program(), "scp");
        assert_eq!(a, ["-o", "BatchMode=yes", "-P", "2222", "-q", "--", "/tmp/a b.txt", "deploy@10.0.0.5:/srv/a.txt"]);
        assert!(s.get_envs().any(|(k, _)| k == "SSH_AUTH_SOCK"));
        let mut p = Command::new("/opt/homebrew/bin/sshpass");
        p.args(["-e", "ssh", "-p", "22", "root@fe80::1", "true"]);
        let s = scp_from(&p, "/tmp/x", "C:/x", false).unwrap();
        let a: Vec<String> = s.get_args().map(|x| x.to_string_lossy().into_owned()).collect();
        assert_eq!(a, ["-e", "scp", "-P", "22", "-q", "--", "root@[fe80::1]:C:/x", "/tmp/x"]);
    }

    #[test]
    fn adres_razbiraetsya() {
        assert_eq!(target("ssh://root@10.0.0.5:2222/x", ""), Some(("10.0.0.5".into(), 2222, "root".into())));
        assert_eq!(target("host.example", "deploy"), Some(("host.example".into(), 22, "deploy".into())));
        assert_eq!(target("10.0.0.7", ""), Some(("10.0.0.7".into(), 22, "root".into())));
        assert_eq!(target("", "x"), None);
    }

    #[test]
    fn uvedomlenie_bez_otveta_i_neizvestnyy_metod() {
        assert!(handle(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).is_none());
        let r = handle(&json!({"jsonrpc": "2.0", "id": 7, "method": "nope"})).unwrap();
        assert_eq!(r["error"]["code"], -32601);
        let r = handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})).unwrap();
        let tools = r["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 47);
        assert!(!tools.iter().any(|t| t["name"] == "xfloat_connect"));
        assert!(!include_str!("mcp_guide.md").contains("xfloat_connect"));
        // Google: пять инструментов с op, у каждого — account и список op.
        for (n, ops) in [("xfloat_gmail", 11), ("xfloat_drive", 10), ("xfloat_docs", 4), ("xfloat_sheets", 4), ("xfloat_calendar", 3)] {
            let t = tools.iter().find(|t| t["name"] == n).unwrap_or_else(|| panic!("нет {n}"));
            assert!(t["inputSchema"]["properties"]["account"].is_object(), "у {n} нет account");
            let list = t["inputSchema"]["properties"]["op"]["enum"].as_array().unwrap();
            assert_eq!(list.len(), ops, "{n}");
            let tool = n.trim_start_matches("xfloat_");
            for op in list {
                assert!(crate::google_api::op_info(tool, op.as_str().unwrap()).is_some(), "{n} {op}");
            }
        }
        // Поделиться: записи, получатель, два канала, проба.
        let sh = tools.iter().find(|t| t["name"] == "xfloat_share").expect("нет xfloat_share");
        for k in ["records", "person", "new_person", "file_via", "phrase_via", "mode", "same_channel", "together", "dry_run"] {
            assert!(sh["inputSchema"]["properties"][k].is_object(), "у xfloat_share нет {k}");
        }
        // Telegram: несколько аккаунтов и боты — у всех трёх есть account.
        for n in ["xfloat_tg_chats", "xfloat_tg_read", "xfloat_tg_send"] {
            let t = tools.iter().find(|t| t["name"] == n).unwrap();
            assert!(t["inputSchema"]["properties"]["account"].is_object(), "у {n} нет account");
        }
        for n in ["xfloat_mail_folders", "xfloat_mail_search", "xfloat_mail_read",
                  "xfloat_mail_draft", "xfloat_mail_send", "xfloat_mail_move",
                  "xfloat_mail_delete", "xfloat_mail_rules"] {
            assert!(tools.iter().any(|t| t["name"] == n), "нет {n}");
        }
        // Уборка почты: проба есть у всех трёх, отбор — uids или filter.
        for n in ["xfloat_mail_move", "xfloat_mail_delete", "xfloat_mail_rules"] {
            let t = tools.iter().find(|t| t["name"] == n).unwrap();
            assert!(t["inputSchema"]["properties"]["dry_run"].is_object(), "у {n} нет dry_run");
        }
        let mv = tools.iter().find(|t| t["name"] == "xfloat_mail_move").unwrap();
        for k in ["uids", "filter", "to", "create"] {
            assert!(mv["inputSchema"]["properties"][k].is_object(), "у xfloat_mail_move нет {k}");
        }
        for t in ["xfloat_delete", "xfloat_move", "xfloat_set_secret", "xfloat_tag_rename"] {
            assert!(tools.iter().any(|x| x["name"] == t), "нет инструмента {t}");
        }
    }

    #[test]
    fn zapros_dostupa_prinimaet_rol() {
        // Роль необязательна: старый агент без неё запрашивает как раньше.
        let t = tools();
        let ra = t.as_array().unwrap().iter().find(|x| x["name"] == "xfloat_request_access").unwrap();
        assert!(ra["inputSchema"]["properties"]["role"].is_object());
        assert_eq!(ra["inputSchema"]["required"], json!(["reason"]));
    }

    #[test]
    fn parol_peredachi_agentu_ne_viden() {
        let t = "{\"text\": \"Пароль к файлу xFloat (12 слов): panic foam warfare wage early mix shoe fall modify shaft dog arrange\"}";
        let h = hide_share_phrases(t);
        assert!(!h.contains("panic") && !h.contains("arrange"), "{h}");
        assert!(h.contains("скрыто"));
        assert_eq!(hide_share_phrases("обычный текст"), "обычный текст");
        let en = hide_share_phrases("Password for the xFloat file (12 words): a b c d e f g h i j k l tail");
        assert!(en.ends_with(" tail"), "{en}");
    }

    /// Новый вид сообщения с паролем — во всех обличьях: простой текст
    /// письма (сеткой с номерами), HTML-карточка как текст, она же после
    /// перевода Exchange в текст, Telegram; и то же внутри JSON с «\n».
    #[test]
    fn ssylka_kopirovaniya_skryta() {
        let w = ["panic","foam","warfare","wage","early","mix","shoe","fall","modify","shaft","dog","arrange"];
        let link = crate::share_send::copy_link(&w);
        let h = hide_share_phrases(&format!("<a href=\"{link}\">x</a> и текстом: {link}\n"));
        let k = link.split("#k=").nth(1).expect("код вместо слов");
        assert!(!link.contains("panic") && k.len() == 22, "{}", link);
        assert!(!h.contains(k) && !h.contains("panic"), "{h}");
        assert_eq!(h.matches("#[скрыто]").count(), 2, "{h}");
    }

    #[test]
    fn parol_peredachi_skryt_v_lyubom_vide() {
        const P: &str = "panic foam warfare wage early mix shoe fall modify shaft dog arrange";
        let words: Vec<&str> = P.split(' ').collect();
        // «\n» JSON-вывода — тоже разделитель: иначе «\npanic» спрятал бы утечку.
        let leaks = |h: &str| -> Vec<String> {
            h.replace("\\n", " ").split(|c: char| !c.is_ascii_alphabetic()).filter(|t| words.contains(t))
                .map(str::to_string).collect()
        };
        let l = crate::share_send::phrase_letter(P);
        let tg = crate::share_send::phrase_tg(P, false);
        let mark = crate::share_send::PHRASE_MARKS.iter().find(|m| l.text.contains(*m)).unwrap();
        // Как текст ячеек выводит Exchange: номер, неразрывные пробелы, табы.
        let mut exch = format!("{mark}\r\n\r\n");
        for (i, w) in words.iter().enumerate() {
            exch.push_str(&format!("{}\u{a0}\u{a0}{w}{}", i + 1, if i % 3 == 2 { "\r\n" } else { "\t" }));
        }
        exch.push_str("\r\nФайл направлен отдельно.");
        // «Одним письмом» и Telegram во всех путях: текст, HTML бота,
        // formattedText TDLib; фраза там ещё и строкой «для копирования».
        let one = crate::share_send::together_letter(3, "me@x.com.example", P);
        let tg_same = crate::share_send::phrase_tg(P, true);
        let tg_one = crate::share_send::together_tg(3, P);
        let all = [l.text.clone(), l.html.html.clone(), tg.text.clone(), exch.clone(),
            one.text.clone(), one.html.html.clone(), tg.to_html().to_string(), tg_same.text.clone(),
            serde_json::to_string(&tg.to_td()).unwrap(), tg_one.text.clone(), tg_one.to_html().to_string(),
            serde_json::to_string(&tg_one.to_td()).unwrap()];
        for v in &all {
            assert!(leaks(v).len() >= 12, "в исходном виде слова есть: {v}");
            for form in [v.clone(), serde_json::to_string(&json!({"text": v})).unwrap(),
                         serde_json::to_string_pretty(&json!({"letters": [{"text": v}]})).unwrap()] {
                let h = hide_share_phrases(&form);
                assert!(leaks(&h).is_empty(), "утекло {:?} из:\n{h}", leaks(&h));
                assert!(h.contains("скрыто"));
            }
        }
        // Повтор строкой спрятан, а подпись к нему и шаги видны.
        let h = hide_share_phrases(&one.html.html);
        assert!(h.contains("Как открыть") && h.contains("</html>"));
        assert!(h.contains("скрыто"), "сетка спрятана");
        let h = hide_share_phrases(tg.to_html());
        assert!(h.contains("Нажмите на слова"), "{h}");
        // Подпись «одним сообщением»: шаги и предупреждение после слов целы.
        let h = hide_share_phrases(&tg_one.text);
        assert!(h.contains("Как открыть") && h.contains("⚠ Файл и пароль") && h.contains("Записей: 3"), "{h}");
        // Отдельная строка из тех же слов без метки рядом — тоже, если
        // метка с фразой была выше в том же выводе.
        let two = format!("Пароль к файлу xFloat\n{P}\n…\nещё раз: {P}.");
        assert!(leaks(&hide_share_phrases(&two)).is_empty());
        // Без метки ничего не трогаем: слова сами по себе — не пароль.
        assert_eq!(hide_share_phrases(P), P);
        // Хвост после слов цел: инструкция и подпись видны.
        assert!(hide_share_phrases(&exch).ends_with("Файл направлен отдельно."));
        assert!(hide_share_phrases(&l.html.html).contains("</html>"));
        assert!(hide_share_phrases(&l.text).contains(crate::share_send::SLOGAN));
        // Тема старого письма с той же меткой в списке — не пароль:
        // соседние поля JSON не трогаем.
        let list = r#"[{"subject":"Пароль к файлу xFloat","from":"me@x.com.example","uid":12},{"subject":"Password for the xFloat file","date":"d"}]"#;
        assert_eq!(hide_share_phrases(list), list);
        assert_eq!(hide_share_phrases("Пароль к файлу xFloat — 12 слов, файл отдельно"), "Пароль к файлу xFloat — 12 слов, файл отдельно");
    }

    #[test]
    fn spravka_s_pervym_otvetom() {
        use std::sync::atomic::AtomicU32;
        let text = |v: &Value, i: usize| v["content"][i]["text"].as_str().unwrap_or("").to_string();
        // Первый ответ подключения несёт памятку — не всю справку.
        let shown = AtomicU32::new(0);
        let mut first = fail("x".into());
        with_guide("xfloat_status", &json!({}), &mut first, &shown);
        let memo = text(&first, 0);
        assert!(memo.contains("## Главное") && memo.contains("## Темы справки"), "{memo}");
        assert!(!memo.contains("Оформление") && !memo.contains("xfloat_mail_folders"), "разделы тем — не в памятке");
        assert!(memo.chars().count() < 5000, "памятка короткая: {}", memo.chars().count());
        if !cfg!(windows) {
            assert!(!memo.contains("PowerShell"));
        }
        assert_eq!(first["content"][1]["text"], "x");
        let mut second = fail("y".into());
        with_guide("xfloat_status", &json!({}), &mut second, &shown);
        assert_eq!(second["content"].as_array().unwrap().len(), 1);
        // Раздел темы — с первым ответом её инструмента, один раз.
        let mut add = ok("план".into());
        with_guide("xfloat_add", &json!({}), &mut add, &shown);
        assert!(text(&add, 0).contains("Оформление") && !text(&add, 0).contains("## Главное"), "{}", text(&add, 0));
        assert_eq!(add["content"][1]["text"], "план");
        let mut edit = ok("e".into());
        with_guide("xfloat_edit", &json!({}), &mut edit, &shown);
        assert_eq!(edit["content"].as_array().unwrap().len(), 1, "та же тема второй раз не приходит");
        let mut mail = ok("m".into());
        with_guide("xfloat_mail_search", &json!({}), &mut mail, &shown);
        assert!(text(&mail, 0).contains("xfloat_mail_folders") && !text(&mail, 0).contains("Оформление"));
        let mut tg = ok("t".into());
        with_guide("xfloat_tg_read", &json!({}), &mut tg, &shown);
        assert_eq!(tg["content"].as_array().unwrap().len(), 1, "Telegram и почта — одна тема");
        // Первым вызван инструмент темы — памятка и раздел вместе.
        let cold = AtomicU32::new(0);
        let mut ssh = ok("out".into());
        with_guide("xfloat_ssh", &json!({}), &mut ssh, &cold);
        assert!(text(&ssh, 0).contains("## Главное") && text(&ssh, 0).contains("чтобы ничего не висело"));
        assert_eq!(ssh["content"].as_array().unwrap().len(), 2);
        // Сам вызов справки тоже считается показом памятки.
        let fresh = AtomicU32::new(0);
        let mut g = ok("guide".into());
        with_guide("xfloat_guide", &json!({}), &mut g, &fresh);
        let mut after = ok("z".into());
        with_guide("xfloat_search", &json!({}), &mut after, &fresh);
        // На Windows вместе с первым ответом приходит ещё и её раздел.
        assert_eq!(after["content"].as_array().unwrap().len(), if cfg!(windows) { 2 } else { 1 });
        // Просил одну тему — памятка ещё впереди, а тема второй раз не нужна.
        let one = AtomicU32::new(0);
        with_guide("xfloat_guide", &json!({"topic": "mail"}), &mut ok("m".into()), &one);
        let mut next = ok("n".into());
        with_guide("xfloat_mail_search", &json!({}), &mut next, &one);
        assert!(text(&next, 0).contains("## Главное") && !text(&next, 0).contains("xfloat_mail_folders"));
    }

    /// Журнал различает три исхода: выполнено, ошибка команды или сервера,
    /// отказ xFloat. Раньше код выхода 1 у grep писался как отказ xFloat.
    #[test]
    fn zhurnal_tri_ishoda() {
        let args = json!({"record": "Сервер", "command": "grep -c x /var/log/syslog"});
        // Команда выполнилась и вышла с кодом 1 — ошибка команды.
        let ran = fail("ssh u@h:22\nкод выхода: 1\n--- stdout ---\n0".into());
        let log = journal_req("xfloat_ssh", &args, &ran, 2, false).unwrap();
        assert_eq!(log["ok"], false);
        assert_eq!(log["res"], "err");
        assert!(log.get("ev").is_none(), "команда — не правка, событие общее");
        assert!(log["detail"].as_str().unwrap().contains("код выхода: 1"), "{log}");
        // Отказал xFloat (нет доступа, запись вне области, «не подтвердил»).
        let no = fail("вне выданного доступа или нет записи «Сервер»".into());
        let log = journal_req("xfloat_ssh", &args, &no, 0, true).unwrap();
        assert_eq!(log["res"], "deny");
        // Удача — без итога неудачи.
        let fine = ok("ssh u@h:22\nкод выхода: 0".into());
        let log = journal_req("xfloat_ssh", &args, &fine, 0, false).unwrap();
        assert_eq!(log["ok"], true);
        assert!(log.get("res").is_none() && log.get("ev").is_none());
        // «Слежение» не запускается вовсе — это отказ, и отметку ставит сама проверка.
        DENIED.with(|c| c.set(false));
        assert!(exec::refuse("tail -f /var/log/syslog").is_some());
        assert!(denied());
        DENIED.with(|c| c.set(false));
        assert!(exec::refuse("tail -n 5 /var/log/syslog").is_none());
        assert!(!denied());
    }

    #[test]
    fn oshibka_soedineniya_tolko_svoi_stroki() {
        let dir = std::env::temp_dir().join(format!("xf-cm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("xf-a-example");
        let own = master_log(&sock);
        assert_eq!(own.file_name().unwrap().to_string_lossy(), ".xf-a-example.log");
        // Чужое соединение того же каталога — с командой другого чата.
        std::fs::write(dir.join(".xf-b-example.log"),
            "debug2: mux_master_process_new_session: cmd \"cat /etc/chuzhoe\"\nmultiline chuzhaya stroka\n").unwrap();
        // Свой журнал: прошлый сеанс (до попытки) и эта попытка.
        let old = "debug1: old\nstaraya komanda iz proshlogo seansa\n";
        std::fs::write(&own, old).unwrap();
        let before = std::fs::metadata(&own).unwrap().len();
        let mut all = old.to_string();
        all.push_str("debug1: Offering public key\nsign_and_send_pubkey: signing failed for ED25519 \"k\" from agent: agent refused operation\n\nuser@198.51.100.7: Permission denied (publickey).\n");
        std::fs::write(&own, &all).unwrap();
        let t = own_log_tail(&own, before);
        assert!(t.contains("agent refused operation") && t.contains("Permission denied"), "{t}");
        assert!(!t.contains("chuzh"), "чужой журнал: {t}");
        assert!(!t.contains("staraya"), "прошлый сеанс: {t}");
        assert!(!t.contains("debug"), "{t}");
        assert_eq!(t.lines().count(), 2, "{t}");
        // Журнал пересоздан (стал короче) — он весь от этой попытки.
        std::fs::write(&own, "Connection refused\n").unwrap();
        assert_eq!(own_log_tail(&own, 10_000), "Connection refused");
        // Длинный — только хвост.
        let long: String = (0..400).map(|i| format!("stroka nomer {i} с довеском для длины и ещё немного слов\n")).collect();
        std::fs::write(&own, &long).unwrap();
        let t = own_log_tail(&own, 0);
        assert!(t.lines().count() <= 12 && t.chars().count() <= 1500, "{}", t.chars().count());
        assert!(t.contains("stroka nomer 399"));
        // Журнала нет — пусто, без ошибки.
        assert_eq!(own_log_tail(&dir.join(".net.log"), 0), "");
        // Отказ ключа в подписи — с понятной причиной.
        assert!(sign_refused_hint("x: agent refused operation").contains("ввести PIN"));
        assert_eq!(sign_refused_hint("Permission denied"), "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_nazyvaet_yashchiki() {
        let one = json!({"mailboxes": [{"id": "work", "email": "me@example.com",
            "whole": true, "roles": "sent «Отправленные», drafts «Черновики»"}]});
        let t = mailboxes_words(&one);
        assert!(t.contains("work — me@example.com (sent «Отправленные», drafts «Черновики»)"), "{t}");
        assert!(t.contains("account можно не указывать"), "{t}");
        assert!(t.contains("inbox, sent, drafts, trash, junk, archive"), "{t}");
        let two = json!({"mailboxes": [{"id": "work", "email": "me@example.com", "roles": ""},
            {"id": "gmail", "email": "owner@example.org", "roles": ""}]});
        let t = mailboxes_words(&two);
        assert!(t.contains("work — me@example.com; gmail — owner@example.org"), "{t}");
        assert!(!t.contains("можно не указывать"), "{t}");
        // Открыты отдельные папки — роль агенту не поможет, и мы её не обещаем.
        assert!(!t.contains("назвать ролью"), "{t}");
        // Почта агенту не открыта — про ящики ни слова.
        assert_eq!(mailboxes_words(&json!({"mailboxes": []})), "");
        assert_eq!(mailboxes_words(&json!({})), "");
        // Ящик в схемах почты больше не обязателен.
        for tool in tools().as_array().unwrap() {
            let name = tool["name"].as_str().unwrap();
            if name.starts_with("xfloat_mail_") {
                let req = tool["inputSchema"]["required"].as_array().cloned().unwrap_or_default();
                assert!(!req.contains(&json!("account")), "{name}: {req:?}");
            }
        }
    }

    /// Неудача правки ложится под то же событие, что и её удача: у «ключ
    /// на сервер» раньше удача была «ключ роздан», а неудача — «ИИ
    /// поработал», и по журналу их было не сложить. Причина — не пустая.
    #[test]
    fn neudacha_pravki_pod_svoim_sobytiem() {
        let args = json!({"record": "Сервер"});
        let bad = fail("\n\nssh: connect to host 192.0.2.7 port 22: Connection refused".into());
        let log = journal_req("xfloat_key_deploy", &args, &bad, 12, false).unwrap();
        assert_eq!(log["ev"], "key_grant");
        assert_eq!(log["res"], "err");
        assert!(log["detail"].as_str().unwrap().contains("Connection refused"), "{log}");
        // Пустой ответ — причина всё равно названа словами.
        let empty = fail("  \n".into());
        let log = journal_req("xfloat_pw_change", &args, &empty, 0, false).unwrap();
        assert_eq!(log["ev"], "rotate");
        assert!(log["detail"].as_str().unwrap().ends_with("причина не названа"), "{log}");
        // Проба (dry_run) — не правка: событие общее.
        let probe = fail("нет записи".into());
        let log = journal_req("xfloat_delete", &json!({"record": "X", "dry_run": true}), &probe, 0, false).unwrap();
        assert!(log.get("ev").is_none());
        // Удачу правки служба пишет сама — второй строки нет.
        assert!(journal_req("xfloat_key_deploy", &args, &ok("готово".into()), 3, false).is_none());
        // У каждой правки есть событие, и служба его примет.
        for t in WRITE_TOOLS {
            let ev = fail_event(t).unwrap_or_else(|| panic!("у {t} нет события неудачи"));
            assert!(crate::daemon::AI_FAIL_EVENTS.contains(&ev), "{t} → {ev}");
        }
        assert!(fail_event("xfloat_ssh").is_none());
    }

    /// Описания инструментов клиент кладёт в переписку каждого агента при
    /// каждом подключении — они обязаны оставаться короткими. Правила и
    /// подробности живут в справке (mcp_guide.md), а не здесь.
    #[test]
    fn opisaniya_instrumentov_korotkie() {
        let list = tools();
        let list = list.as_array().unwrap();
        let mut all = 0usize;
        for t in list {
            let name = t["name"].as_str().unwrap();
            let d = t["description"].as_str().unwrap().chars().count();
            assert!(d <= 260, "{name}: описание {d} знаков — сократи, подробности в справку");
            let whole = t.to_string().chars().count();
            assert!(whole <= 2600, "{name}: описание со схемой {whole} знаков");
            all += whole;
        }
        assert!(all <= 34_500, "все инструменты вместе: {all} знаков");
        let descs: usize = list.iter().map(|t| t["description"].as_str().unwrap().chars().count()).sum();
        eprintln!("инструментов {}, вместе {all} знаков, из них описания {descs}", list.len());
    }

    /// Справка — один файл: памятка и раздел на каждую тему; у каждого
    /// инструмента с правилами есть своя тема, и в файле нет потерянных.
    #[test]
    fn spravka_po_temam() {
        assert!(guide_core().starts_with("# xFloat для агентов"));
        assert!(!guide_core().contains("<!--"));
        for t in TOPICS {
            let body = guide_topic(t).unwrap_or_else(|| panic!("нет раздела {t}"));
            assert!(body.starts_with("## ") && body.chars().count() > 200 && !body.contains("<!--"), "{t}: {body}");
            assert!(guide_core().contains(&format!("`{t}`")), "тема {t} названа в памятке");
        }
        assert_eq!(GUIDE.matches("<!-- topic: ").count(), TOPICS.len(), "в файле нет тем мимо списка");
        let all = guide_all();
        assert!(!all.contains("<!--") && all.contains("Оформление") && all.contains("## Главное"));
        for t in tools().as_array().unwrap() {
            let name = t["name"].as_str().unwrap();
            if let Some(topic) = topic_of(name) {
                assert!(TOPICS.contains(&topic), "{name} → {topic}");
            } else {
                assert!(matches!(name, "xfloat_guide" | "xfloat_status" | "xfloat_request_access" | "xfloat_search" | "xfloat_journal"),
                    "у {name} нет темы справки");
            }
        }
        // Вызов по теме: раздел; неизвестная тема — список тем.
        assert!(text_of(&guide(&json!({"topic": "mail"}))).contains("xfloat_mail_folders"));
        assert!(text_of(&guide(&json!({}))).contains("## Темы справки"));
        let bad = guide(&json!({"topic": "нет"}));
        assert!(bad["isError"] == json!(true) && text_of(&bad).contains("servers"));
    }

    #[test]
    fn spravka_instrumentom_i_resursom() {
        // Без темы — памятка; всё целиком — topic=all и ресурс.
        let r = handle(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "xfloat_guide", "arguments": {}}})).unwrap();
        let memo = r["result"]["content"][0]["text"].as_str().unwrap();
        assert!(memo.contains("dry_run") && memo.contains("## Темы справки") && !memo.contains("Оформление"));
        let r = handle(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "xfloat_guide", "arguments": {"topic": "all"}}})).unwrap();
        let text = r["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("Оформление") && text.contains("dry_run") && text.starts_with(memo));
        let r = handle(&json!({"jsonrpc": "2.0", "id": 4, "method": "resources/read",
            "params": {"uri": "xfloat://guide"}})).unwrap();
        assert_eq!(r["result"]["contents"][0]["text"].as_str().unwrap(), text);
        let r = handle(&json!({"jsonrpc": "2.0", "id": 5, "method": "initialize",
            "params": {"clientInfo": {"name": "t"}}})).unwrap();
        assert!(r["result"]["instructions"].as_str().unwrap().contains("xfloat_guide"));
    }

    /// Песочница команд модели: сокет и файлы каталога службы недоступны,
    /// SSH_AUTH_SOCK вычищен. Каталог — времянка, не боевой.
    #[cfg(target_os = "macos")]
    #[test]
    fn pesochnitsa_ne_puskaet_k_sluzhbe() {
        use std::io::Write as _;
        let tmp = std::env::temp_dir().join(format!("xf-sbx-{}", std::process::id()));
        let data = tmp.join("data dir \"q\"");
        std::fs::create_dir_all(&data).unwrap();
        let sock = data.join("agent.sock");
        let _ = std::fs::remove_file(&sock);
        let l = crate::plat::net::UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let mut c = c;
                let _ = c.write_all(b"hello\n");
            }
        });
        std::fs::write(data.join("secret.txt"), "x").unwrap();
        let prof = super::sandbox_profile_for(&data, &tmp);
        let run = |script: &str| {
            let out = Command::new("/usr/bin/sandbox-exec").arg("-p").arg(&prof)
                .arg("sh").arg("-c").arg(script)
                .env("SOCK", &sock).env("DATA", &data)
                .stdin(Stdio::null()).output().unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        // Без песочницы сокет отвечает — проверка не пустая.
        let plain = Command::new("/usr/bin/nc").arg("-U").arg(&sock).stdin(Stdio::null()).output().unwrap();
        assert!(String::from_utf8_lossy(&plain.stdout).contains("hello"));
        assert!(!run("/usr/bin/nc -U \"$SOCK\" </dev/null").contains("hello"), "сокет службы доступен из песочницы");
        assert!(!run("cat \"$DATA/secret.txt\"").contains('x'), "файлы службы читаются из песочницы");
        assert!(run("echo ok").contains("ok"), "обычная команда должна работать");
        // Мастер-соединения ssh и ~/.ssh/config (дом — та же времянка).
        let cm = tmp.join(".ssh/xfloat-cm");
        std::fs::create_dir_all(&cm).unwrap();
        let msock = cm.join("abc");
        let ml = crate::plat::net::UnixListener::bind(&msock).unwrap();
        std::thread::spawn(move || {
            for c in ml.incoming().flatten() {
                let mut c = c;
                let _ = c.write_all(b"master\n");
            }
        });
        let prof2 = super::sandbox_profile_for(&data, &tmp);
        let run2 = |script: &str| {
            let out = Command::new("/usr/bin/sandbox-exec").arg("-p").arg(&prof2)
                .arg("sh").arg("-c").arg(script)
                .env("H", &tmp).env("MS", &msock)
                .stdin(Stdio::null()).output().unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert!(!run2("/usr/bin/nc -U \"$MS\" </dev/null").contains("master"), "мастер ssh доступен из песочницы");
        assert!(!run2("ls \"$H/.ssh/xfloat-cm\"").contains("abc"), "каталог мастеров читается из песочницы");
        run2("echo 'Host *' > \"$H/.ssh/config\"");
        assert!(!tmp.join(".ssh/config").exists(), "~/.ssh/config пишется из песочницы");
        run2("echo x > \"$H/.ssh/known_hosts\"");
        assert!(tmp.join(".ssh/known_hosts").exists(), "known_hosts писать можно");
        // Окружение: SSH_AUTH_SOCK вычищен, даже если он есть у самого MCP.
        let mut c = super::confined("sh").unwrap();
        let out = c.arg("-c").arg("echo \"[$SSH_AUTH_SOCK]\"").stdin(Stdio::null()).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "[]");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Сроки входа в выдаче поиска: даты и список мест, без значений.
    #[test]
    fn sroki_v_poiske() {
        let now = 1_800_000_000u64;
        let c = json!({"set": true, "changed": now - 400 * 86_400, "rotate_days": 90,
            "due_at": now - 86_400, "used_in": [".env портала", "служба postgres"]});
        let w = super::life_words(&c, now);
        assert!(w.contains("400"), "{w}");
        assert!(w.contains(&crate::pwlife::date(now - 86_400)), "{w}");
        assert!(w.contains("служба postgres"), "{w}");
        assert_eq!(super::life_words(&json!({"set": false}), now), "", "нет пароля и сроков — тишина");
        if crate::daemon::ui_lang() != "en" {
            let tok = super::life_words(&json!({"kind": "token", "due_at": now - 86_400}), now);
            assert!(tok.contains("истёк") && !tok.contains("сменить"), "{tok}");
        }
        let tools = super::tools();
        let j = tools.as_array().unwrap().iter().find(|t| t["name"] == "xfloat_journal").expect("нет xfloat_journal");
        assert!(j["inputSchema"]["properties"]["since"].is_object());
    }

    #[test]
    fn google_fayly_tolko_po_polnomu_puti_i_ne_klyuchi() {
        assert!(super::local_path_ok("relative.txt", true).is_err());
        assert!(super::local_path_ok("/nonexistent-dir-xf/a.txt", false).is_err());
        let ssh = std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".ssh");
        if ssh.is_dir() {
            assert!(super::local_path_ok(&ssh.join("id_new").to_string_lossy(), false).is_err());
        }
        let tmp = std::env::temp_dir().join(format!("xf-g-{}.txt", std::process::id()));
        std::fs::write(&tmp, "hi").unwrap();
        let (name, b64) = super::read_local(&tmp.to_string_lossy()).unwrap();
        assert!(name.starts_with("xf-g-") && b64 == "aGk=");
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn fayly_telegram_v_papku_agenta() {
        let dir = std::env::temp_dir().join(format!("xf-tgf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let r = json!({"ok": true, "chat": {"id": 1}, "messages": [], "files": [{"name": "../a.txt", "data_b64": "aGVsbG8="}],
            "files_skipped": ["b.zip — больше"]});
        let t = super::tg_text(r.clone(), Some(&dir));
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"hello");
        assert!(t.contains("Сохранено: ") && t.contains("Не отдано: b.zip") && !t.contains("aGVsbG8"), "{t}");
        // Отправка: `files` — счёт, его не трогаем.
        assert!(super::tg_text(json!({"ok": true, "files": 2}), None).contains("\"files\": 2"));
        assert!(super::save_dir_of(&json!({"save_dir": dir.join("a.txt").to_string_lossy()})).is_err(), "не папка");
        assert!(super::save_dir_of(&json!({"save_dir": "docs"})).is_err(), "относительный путь");
        assert_eq!(super::save_dir_of(&json!({"save_dir": " "})).unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vlozhenie_iz_pisma_tolko_v_svoyu_papku() {
        use super::{free_path, safe_file_name, save_files};
        assert_eq!(safe_file_name("отчёт.pdf", 1), "отчёт.pdf");
        assert_eq!(safe_file_name("../../.ssh/authorized_keys", 1), "authorized_keys");
        assert_eq!(safe_file_name("C:\\Users\\u\\evil.exe", 1), "evil.exe");
        assert_eq!(safe_file_name(".zshrc", 1), "zshrc", "скрытым файл не станет");
        assert_eq!(safe_file_name("..", 3), "вложение-3");
        assert_eq!(safe_file_name("", 2), "вложение-2");
        assert_eq!(safe_file_name("a\nb:c?.txt", 1), "a_b_c_.txt");
        let long = format!("{}.xlsx", "я".repeat(200));
        let cut = safe_file_name(&long, 1);
        assert!(cut.len() <= 180 && cut.ends_with(".xlsx"), "{}", cut.len());

        let dir = std::env::temp_dir().join(format!("xf-save-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("отчёт.pdf"), "старый").unwrap();
        assert_eq!(free_path(&dir, "отчёт.pdf"), dir.join("отчёт (2).pdf"));
        assert_eq!(free_path(&dir, "новый.txt"), dir.join("новый.txt"));
        let r = json!({"files": [
            {"name": "отчёт.pdf", "data_b64": "JVBERi0xLjcgZmFrZQ=="},
            {"name": "../../../вылез.txt", "data_b64": "aGk="},
            {"name": "битый.bin", "data_b64": "***"},
        ], "files_skipped": ["большой.zip — не влезло"]});
        let lines = save_files(&dir, &r);
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(lines[0].starts_with("Сохранено: ") && lines[0].contains("отчёт (2).pdf"), "{lines:?}");
        assert!(lines[2].starts_with("Не сохранено: битый.bin"));
        assert!(lines[3].starts_with("Не отдано: большой.zip"));
        assert_eq!(std::fs::read(dir.join("отчёт.pdf")).unwrap(), "старый".as_bytes(), "чужой файл цел");
        assert_eq!(std::fs::read(dir.join("отчёт (2).pdf")).unwrap(), b"%PDF-1.7 fake");
        assert_eq!(std::fs::read(dir.join("вылез.txt")).unwrap(), b"hi");
        assert!(!dir.parent().unwrap().join("вылез.txt").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join("вылез.txt")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(super::thread_words(&json!({"threaded": true})), " Ответ — в цепочке исходного письма.");
        assert!(super::thread_words(&json!({"threaded": false})).contains("не лёг"));
        assert_eq!(super::thread_words(&json!({})), "");
    }

    /// Вложения письма: список и одиночный путь вместе, размеры — до
    /// чтения, закрытые папки и относительные пути — отказ.
    #[test]
    fn vlozheniya_pisma_chitayutsya_spiskom() {
        let dir = std::env::temp_dir().join(format!("xf-att-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_string_lossy().to_string();
        std::fs::write(dir.join("a.pdf"), "hi").unwrap();
        std::fs::write(dir.join("b.csv"), "a;b").unwrap();
        assert_eq!(super::attach_files(&json!({})).unwrap(), None);
        assert_eq!(super::attach_files(&json!({"attach_paths": [], "attach_path": " "})).unwrap(), None);
        let v = super::attach_files(&json!({"attach_paths": [p("a.pdf"), p("b.csv")]})).unwrap().unwrap();
        assert_eq!(v, json!([{"name": "a.pdf", "data_b64": "aGk="}, {"name": "b.csv", "data_b64": "YTti"}]));
        // Строкой вместо списка и прежним attach_path — тоже файл.
        assert_eq!(super::attach_files(&json!({"attach_paths": p("a.pdf")})).unwrap().unwrap().as_array().unwrap().len(), 1);
        assert_eq!(super::attach_files(&json!({"attach_paths": [p("a.pdf")], "attach_path": p("b.csv")})).unwrap().unwrap()
            .as_array().unwrap().len(), 2);
        assert!(super::attach_files(&json!({"attach_paths": [p("нет.txt")]})).is_err());
        assert!(super::attach_files(&json!({"attach_paths": ["a.pdf"]})).is_err(), "относительный путь");
        assert!(super::attach_files(&json!({"attach_paths": [dir.to_string_lossy()]})).unwrap_err().contains("не файл"));
        assert!(super::attach_files(&json!({"attach_paths": [7]})).is_err());
        let many: Vec<String> = (0..crate::mail::MAX_FILES + 1).map(|_| p("a.pdf")).collect();
        assert!(super::attach_files(&json!({"attach_paths": many})).is_err());
        let ssh = std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".ssh");
        if ssh.join("config").is_file() {
            assert!(super::attach_files(&json!({"attach_paths": [ssh.join("config").to_string_lossy()]})).unwrap_err().contains("закрытая"));
        }
        // Вместе больше 25 МБ — отказ по размерам, файлы в память не берём.
        for n in ["big1.bin", "big2.bin"] {
            std::fs::File::create(dir.join(n)).unwrap().set_len(13 * 1024 * 1024).unwrap();
        }
        assert!(super::attach_files(&json!({"attach_paths": [p("big1.bin"), p("big2.bin")]})).unwrap_err().contains("25"));
        let _ = std::fs::remove_dir_all(&dir);
        // Схемы: html и attach_paths есть у черновика, отправки и Gmail; text не обязателен.
        let tools = super::tools();
        for name in ["xfloat_mail_draft", "xfloat_mail_send", "xfloat_gmail"] {
            let t = tools.as_array().unwrap().iter().find(|t| t["name"] == name).unwrap_or_else(|| panic!("нет {name}"));
            let props = &t["inputSchema"]["properties"];
            assert!(props["html"].is_object() && props["attach_paths"]["type"] == "array", "{name}");
            // У письма-ответа тема и адресат берутся от исходного — обязательных полей в схеме нет,
            // пустую тему ловит служба.
            assert!(t["inputSchema"]["required"].as_array().is_none_or(|r| !r.contains(&json!("text"))), "{name}");
        }
    }

    #[test]
    fn kavychki_dlya_shell() {
        assert_eq!(sh_quote("/etc/app/db.pass"), "'/etc/app/db.pass'");
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
    }
}
