
use super::{ask, cm_dir, connect_open, err_of, target, text_of};
use super::{ROUTE_LINK_PREFIX as ROOT_PREFIX, ROUTE_PROBE_CMD as PROBE_CMD};
use crate::plat::fs::PermissionsExt;
use crate::plat::net::{UnixListener, UnixStream};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// «Это ssh самого xFloat — не маршрутизировать»: процесс MCP ставит её
/// себе при запуске, все его ssh (мастер-соединения, xfloat_ssh, пробы)
/// наследуют. Без неё мастер, открываясь, позвал бы помощника, тот —
/// посредника, а посредник открыл бы ещё один мастер.
pub(crate) const NO_ROUTE_ENV: &str = "XFLOAT_NO_ROUTE";

/// Сокет посредника: `.route-<pid клиента>.<pid MCP>` в каталоге соединений.
const SOCK_PREFIX: &str = ".route-";

/// Имя сокета посредника → (клиент, процесс MCP). У сокета прежнего вида
/// (`.route-<pid клиента>`) процесса MCP в имени нет.
pub(crate) fn sock_ids(name: &str) -> Option<(i32, Option<i32>)> {
    let rest = name.strip_prefix(SOCK_PREFIX)?;
    match rest.split_once('.') {
        Some((c, m)) => Some((c.parse().ok()?, Some(m.parse().ok()?))),
        None => Some((rest.parse().ok()?, None)),
    }
}

/// Посредники, до которых может дойти ssh с такими предками: ближний
/// клиент первым, у одного клиента — по имени (порядок постоянный).
pub(crate) fn candidates(socks: &[String], chain: &[i32]) -> Vec<String> {
    let mut out = Vec::new();
    for p in chain {
        let mut here: Vec<&String> = socks.iter().filter(|n| sock_ids(n).is_some_and(|(c, _)| c == *p)).collect();
        here.sort();
        out.extend(here.into_iter().cloned());
    }
    out
}

// Ссылка на соединение — `h-user@host:port` (ROOT_PREFIX): то же, что
// даёт `ControlPath ~/.ssh/xfloat-cm/h-%r@%h:%p` в блоке xFloat.

/// Предел пути unix-сокета (на маке 104 байта) за вычетом хвоста
/// временного имени, которое ssh дописывает, становясь мастером.
const SOCK_PATH_MAX: usize = 104 - 18;

/// Сколько помощник ждёт ответа: первое соединение по аппаратному ключу
/// ждёт касания до минуты (spawn_master), плюс запас.
const HELPER_WAIT: Duration = Duration::from_secs(100);

const FAIL_TTL: Duration = Duration::from_secs(60);

/// Сколько жить списку записей доступа в памяти посредника.
const LIST_TTL: Duration = Duration::from_secs(20);

// ── чистые функции (под тестами) ────────────────────────────────────────

/// Задал ли агент путь общего соединения сам, в командной строке ssh
/// (`-o ControlPath=…`, `-S …`). Тогда путь из блока xFloat не действует:
/// у ssh побеждает первое значение, а командная строка читается первой.
///
/// Смотрим только опции самого ssh: до адреса и между адресом и удалённой
/// командой. `ssh host 'ssh -o ControlPath=none x'` — не про нас.
pub(crate) fn own_path(argv: &[String]) -> bool {
    own_opts(argv).0
}

/// Сам ли этот ssh — мастер-соединение (`-M`, `ControlMaster=yes/auto/…`
/// в командной строке). Так приложение Claude держит свои SSH-сессии: путь
/// и режим заданы им самим, по нашему соединению такой ssh пойти не может.
/// Его не трогаем вовсе — иначе служба отказала бы ему в подписи «у тебя
/// есть соединение», и сессия приложения не открылась бы.
pub(crate) fn own_master(argv: &[String]) -> bool {
    own_opts(argv).1
}

/// (путь соединения задан самим ssh, сам ssh — мастер).
fn own_opts(argv: &[String]) -> (bool, bool) {
    let (mut path, mut master) = (false, false);
    // Флаги ssh, у которых есть значение (ssh(1)).
    const WITH_ARG: &str = "BbcDEeFIiJLlmOoPpQRSWw";
    let mut it = argv.iter().skip(1);
    let mut seen_host = false;
    while let Some(a) = it.next() {
        if a == "--" {
            break;
        }
        let Some(flags) = a.strip_prefix('-').filter(|f| !f.is_empty()) else {
            if seen_host {
                break; // началась удалённая команда
            }
            seen_host = true;
            continue;
        };
        // Слитные флаги: -vvv, -oКлюч=значение, -Sпуть, -p22.
        for (i, c) in flags.char_indices() {
            if c == 'M' {
                master = true;
            }
            if !WITH_ARG.contains(c) {
                continue;
            }
            let rest = &flags[i + c.len_utf8()..];
            let val = if rest.is_empty() { it.next().cloned().unwrap_or_default() } else { rest.to_string() };
            match c {
                'S' => path = true,
                'o' if opt_key(&val).eq_ignore_ascii_case("controlpath") => path = true,
                'o' if opt_key(&val).eq_ignore_ascii_case("controlmaster") => {
                    let v = val.trim()[opt_key(&val).len()..].trim_start_matches(|c: char| c == '=' || c.is_whitespace());
                    // У ssh побеждает первое значение.
                    if !master {
                        master = !matches!(v.to_ascii_lowercase().as_str(), "no" | "false" | "");
                    }
                }
                _ => {}
            }
            break;
        }
    }
    (path, master)
}

/// Имя опции из `Ключ=значение` / `Ключ значение`.
fn opt_key(v: &str) -> &str {
    v.trim().split(|c: char| c == '=' || c.is_whitespace()).next().unwrap_or("")
}

/// Имя ссылки на соединение. `None` — так назвать нельзя (в имени косая
/// черта или пробел, путь длиннее предела сокета): тогда не маршрутизируем,
/// вход идёт как раньше.
pub(crate) fn root_name(user: &str, host: &str, port: u16) -> Option<String> {
    let bad = |x: &str| {
        x.is_empty() || x.starts_with('.') || x.starts_with('-')
            || x.chars().any(|c| c == '/' || c == '\\' || c.is_whitespace() || c.is_control() || c == '"' || c == '\'')
    };
    if bad(user) || bad(host) || port == 0 {
        return None;
    }
    let name = format!("{ROOT_PREFIX}{user}@{host}:{port}");
    let full = cm_dir().join(&name);
    (full.as_os_str().len() <= SOCK_PATH_MAX).then_some(name)
}

/// Что нашлось в записях доступа для `user@host:port`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Pick {
    /// Запись и вход (id входа; `None` — вход самой записи, v1).
    Found { record: String, access: Option<String> },
    /// Сервер в записях есть, но входы у него под другими логинами.
    OtherUsers(Vec<String>),
    /// Такого сервера в пределах доступа нет — не наше дело.
    None,
}

/// Найти SSH-вход по адресу. Сверяем строкой, без DNS: помощник зовётся
/// на каждый ssh этого компьютера, и разрешать имена всех записей ради
/// `git fetch` на GitHub нельзя. Вписан IP — совпадёт IP, вписано имя —
/// совпадёт имя.
pub(crate) fn pick_login(recs: &[Value], host: &str, port: u16, user: &str) -> Pick {
    let mut others: Vec<String> = Vec::new();
    let same = |h: &str, p: u16| h.eq_ignore_ascii_case(host) && p == port;
    for r in recs {
        let name = r["name"].as_str().unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let rec_addr = r["addr"].as_str().unwrap_or("");
        let creds = r["creds"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let ssh: Vec<&Value> = creds.iter().filter(|c| c["kind"].as_str() == Some("ssh")).collect();
        for c in &ssh {
            // Пустой адрес входа — адрес общий, записи (как в ssh_plan).
            let addr = c["addr"].as_str().filter(|a| !a.trim().is_empty()).unwrap_or(rec_addr);
            let Some((h, p, u)) = target(addr, c["username"].as_str().unwrap_or("")) else { continue };
            if !same(&h, p) {
                continue;
            }
            if u == user {
                return Pick::Found {
                    record: name.to_string(),
                    access: c["id"].as_str().filter(|i| !i.is_empty()).map(str::to_string),
                };
            }
            if !others.contains(&u) {
                others.push(u);
            }
        }
        // Запись старого вида: входов нет. Сервер она или сайт — тем же
        // правилом, что у службы и окна (daemon_pw.rs, flatKind): способ
        // «ssh» или категория «srv». Запись сайта с логином сюда не попадёт.
        let flat_ssh = r["auth"].as_array().is_some_and(|a| a.iter().any(|x| x.as_str() == Some("ssh")))
            || r["category"].as_str() == Some("srv");
        if creds.is_empty() && flat_ssh {
            if let Some((h, p, u)) = target(rec_addr, r["username"].as_str().unwrap_or("")) {
                if same(&h, p) {
                    if u == user {
                        return Pick::Found { record: name.to_string(), access: None };
                    }
                    if !others.contains(&u) {
                        others.push(u);
                    }
                }
            }
        }
    }
    if others.is_empty() { Pick::None } else { Pick::OtherUsers(others) }
}

/// Процесс `peer` — из сессии нашего клиента? Цепочка родителей снизу
/// вверх: встретили сам процесс MCP раньше клиента — это наш же ssh
/// (мастер, xfloat_ssh), ему посредник не нужен; встретили клиента —
/// да, это команда агента из его терминала.
pub(crate) fn in_session(chain: &[i32], me: i32, parent: i32) -> bool {
    for p in chain {
        if *p == me {
            return false;
        }
        if *p == parent {
            return true;
        }
    }
    false
}

/// Подсказка агенту о неудавшемся входе: первые содержательные строки
/// ответа, одной строкой.
fn hint_fail(dest: &str, text: &str) -> String {
    let why: String = text.lines().map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("---"))
        .take(3).collect::<Vec<_>>().join("; ")
        .chars().take(300).collect();
    format!("xFloat: соединение с {dest} не открылось — {why}. Минуту xFloat отвечает так же: не повторяй вход в цикле.")
}

// ── помощник: `agent ssh-route <host> <port> <user>` ─────────────────────

/// Код выхода для `Match exec`: 0 — соединение xFloat готово, блок
/// `ControlPath` применить; 1 — не наш случай, ssh идёт как шёл.
pub fn cli(args: &[String]) -> i32 {
    cli_inner(args).unwrap_or(1)
}

fn cli_inner(args: &[String]) -> Option<i32> {
    if std::env::var_os(NO_ROUTE_ENV).is_some() {
        return Some(1);
    }
    let host = args.first()?;
    let port: u16 = args.get(1)?.parse().ok()?;
    let user = args.get(2)?;
    root_name(user, host, port)?;
    let mine = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok());
    let dir = cm_dir();
    let mut ssh_pid = 0;
    let mut chain = Vec::new();
    let mut p = crate::procinfo::facts(std::process::id() as i32)?.ppid;
    for _ in 0..16 {
        if p <= 1 {
            break;
        }
        let f = crate::procinfo::facts(p)?;
        if ssh_pid == 0 && f.name == "ssh" {
            ssh_pid = p;
        }
        // Наш же бинарь выше по цепочке — ssh запустил сам xFloat.
        if mine.is_some() && crate::procinfo::exe_path(p).map(PathBuf::from)
            .and_then(|e| e.canonicalize().ok()) == mine {
            return Some(1);
        }
        chain.push(p);
        p = f.ppid;
    }
    if ssh_pid == 0 {
        return Some(1);
    }
    let argv = crate::procinfo::args_of(ssh_pid).unwrap_or_default();
    // Сам себе мастер (SSH-сессия приложения Claude) — не наш случай.
    if own_master(&argv) {
        return Some(1);
    }
    let socks: Vec<String> = std::fs::read_dir(&dir).ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let own = own_path(&argv);
    let req = json!({"host": host, "port": port, "user": user, "ssh": ssh_pid, "own_path": own});
    let mut said = String::new();
    for may_ask in [false, true] {
        let mut req = req.clone();
        req["ask"] = json!(may_ask);
        for name in candidates(&socks, &chain) {
            let Some(r) = ask_broker(&dir.join(name), &req) else { continue };
            let hint = r["hint"].as_str().unwrap_or("");
            if r["ok"].as_bool() == Some(true) {
                if !hint.is_empty() {
                    eprintln!("{hint}");
                }
                return Some(0);
            }
            if said.is_empty() {
                said = hint.to_string();
            }
        }
        if !said.is_empty() {
            break;
        }
    }
    if !said.is_empty() {
        eprintln!("{said}");
    }
    Some(1)
}

/// Один вопрос одному посреднику. Нет ответа (сокет остался от умершего
/// процесса) — `None`, помощник идёт к следующему.
fn ask_broker(sock: &Path, req: &Value) -> Option<Value> {
    let s = UnixStream::connect(sock).ok()?;
    let _ = s.set_read_timeout(Some(HELPER_WAIT));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    writeln!(&s, "{req}").ok()?;
    let mut line = String::new();
    BufReader::new(&s).read_line(&mut line).ok()?;
    serde_json::from_str(line.trim()).ok()
}

// ── посредник: поток в процессе MCP ──────────────────────────────────────

/// Свой сокет посредника — снять при выходе.
static OWN_SOCK: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Сколько раз компьютер просыпался (заметил сторож времени).
static WAKE: AtomicU64 = AtomicU64::new(1);

/// Когда часы сверяли в прошлый раз.
static LAST_TICK: Mutex<Option<SystemTime>> = Mutex::new(None);

/// Разрыв между сверками часов, который считаем сном: сторож сверяет
/// каждые 5 секунд, значит, полминуты тишины — компьютер спал.
const SLEEP_GAP: Duration = Duration::from_secs(30);

const WAKE_PATIENCE: Duration = Duration::from_secs(30);

/// Запустить посредника. Тихо ничего не делает, если нельзя (нет
/// родителя, не создать каталог, у этого клиента посредник уже есть).
pub fn serve() {
    let me = std::process::id() as i32;
    // Клиент — над пусковой обёрткой, если она есть: до него и дойдёт,
    // поднимаясь по родителям, ssh из терминала агента.
    let Some(parent) = crate::procinfo::client_above(me, |p| crate::procinfo::facts(p).map(|f| (f.ppid, f.name)))
        else { return };
    let dir = cm_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    super::route_launcher();
    sweep(&dir);
    let path = dir.join(format!("{SOCK_PREFIX}{parent}.{me}"));
    let _ = std::fs::remove_file(&path);
    let Ok(l) = UnixListener::bind(&path) else { return };
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    *OWN_SOCK.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
    let _ = std::thread::Builder::new().name("ssh-route".into()).spawn(move || {
        for c in l.incoming().flatten() {
            let _ = std::thread::Builder::new().name("ssh-route-req".into())
                .spawn(move || handle(c, me, parent));
        }
    });
    wake_watch();
}

/// Снять свой сокет (клиент ушёл — процесс MCP выходит).
pub fn stop() {
    if let Some(p) = OWN_SOCK.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = std::fs::remove_file(p);
    }
}

/// Сокеты посредников, чьих клиентов уже нет, — прочь.
fn sweep(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some((client, mcp)) = sock_ids(&name) else { continue };
        // Нет клиента или самого процесса MCP — сокет ничей. Сокет
        // прежнего вида без процесса в имени — если по нему никто не отвечает.
        let dead = crate::procinfo::facts(client).is_none()
            || match mcp {
                Some(m) => crate::procinfo::facts(m).is_none(),
                None => UnixStream::connect(e.path()).is_err(),
            };
        if dead {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Сон компьютера рвёт TCP, а мастер ssh узнаёт об этом не сразу: сеанс
/// по мёртвому соединению висит. Сон замечаем по скачку часов между
/// тиками; после него каждое соединение перед выдачей проверяется делом.
fn wake_watch() {
    let _ = std::thread::Builder::new().name("ssh-route-wake".into()).spawn(|| loop {
        wake_epoch();
        std::thread::sleep(Duration::from_secs(5));
    });
}

/// Номер текущего «пробуждения». Сверяет часы и сам: ssh агента может
/// прийти раньше, чем сторож проснётся после сна.
fn wake_epoch() -> u64 {
    let now = SystemTime::now();
    let mut last = LAST_TICK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(prev) = *last {
        if slept(prev, now) {
            WAKE.fetch_add(1, Ordering::Relaxed);
        }
    }
    *last = Some(now);
    WAKE.load(Ordering::Relaxed)
}

/// Между двумя сверками часов компьютер спал (или часы перевели назад —
/// тоже повод перепроверить соединения).
pub(crate) fn slept(prev: SystemTime, now: SystemTime) -> bool {
    now.duration_since(prev).map(|d| d > SLEEP_GAP).unwrap_or(true)
}

/// Цепочка процесса вверх по родителям (сам процесс — первым).
fn chain_of(pid: i32) -> Vec<i32> {
    let mut out = Vec::new();
    let mut p = pid;
    for _ in 0..16 {
        if p <= 1 {
            break;
        }
        out.push(p);
        let Some(f) = crate::procinfo::facts(p) else { break };
        p = f.ppid;
    }
    out
}

fn handle(s: UnixStream, me: i32, parent: i32) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    // Кто на том конце — от ядра. Чужой пользователь сюда не дойдёт
    // (каталог 0700), но проверка дешевле сомнений.
    let Ok(peer) = crate::peer::of(&s) else { return };
    // SAFETY: getuid не имеет условий и не падает.
    if peer.uid != unsafe { libc::getuid() } {
        return;
    }
    let chain = chain_of(peer.pid);
    if !in_session(&chain, me, parent) {
        return;
    }
    let mut line = String::new();
    if BufReader::new((&s).take(4096)).read_line(&mut line).is_err() {
        return;
    }
    let Ok(req) = serde_json::from_str::<Value>(line.trim()) else { return };
    let host = req["host"].as_str().unwrap_or("");
    let user = req["user"].as_str().unwrap_or("");
    let port = req["port"].as_u64().and_then(|p| u16::try_from(p).ok()).unwrap_or(0);
    // ssh, ради которого спрашивают, — из той же цепочки, а не чей угодно.
    let ssh = req["ssh"].as_i64().map(|p| p as i32).filter(|p| chain.contains(p)).unwrap_or(0);
    let own = req["own_path"].as_bool() == Some(true);
    let may_ask = req["ask"].as_bool() == Some(true);
    let (ok, hint) = route(host, port, user, ssh, own, may_ask);
    let _ = writeln!(&s, "{}", json!({"ok": ok, "hint": hint}));
}

/// Один открывающий на адрес: два ssh агента подряд не должны поднять
/// два мастера к одному серверу.
fn dest_lock(dest: &str) -> Arc<Mutex<()>> {
    static LOCKS: Mutex<Option<HashMap<String, Arc<Mutex<()>>>>> = Mutex::new(None);
    let mut m = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    m.get_or_insert_with(HashMap::new).entry(dest.to_string()).or_default().clone()
}

static FAILED: Mutex<Option<HashMap<String, (Instant, String)>>> = Mutex::new(None);

fn failed_recently(dest: &str) -> Option<String> {
    let mut m = FAILED.lock().unwrap_or_else(|e| e.into_inner());
    let m = m.get_or_insert_with(HashMap::new);
    m.retain(|_, (at, _)| at.elapsed() < FAIL_TTL);
    m.get(dest).map(|(_, h)| h.clone())
}

fn remember_fail(dest: &str, hint: &str) {
    FAILED.lock().unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashMap::new)
        .insert(dest.to_string(), (Instant::now(), hint.to_string()));
}

/// Записи в пределах доступа — с короткой памятью: помощник зовётся на
/// каждый ssh, а список меняется редко.
fn list() -> Result<Arc<Vec<Value>>, String> {
    static CACHE: Mutex<Option<(Instant, Arc<Vec<Value>>)>> = Mutex::new(None);
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, v)) = c.as_ref() {
        if at.elapsed() < LIST_TTL {
            return Ok(v.clone());
        }
    }
    let r = ask(json!({"action": "mcp_list", "query": ""}));
    if r.get("ok") != Some(&Value::Bool(true)) {
        *c = None;
        return Err(err_of(&r));
    }
    let v = Arc::new(r["records"].as_array().cloned().unwrap_or_default());
    *c = Some((Instant::now(), v.clone()));
    Ok(v)
}

/// Запустить ssh по готовому соединению и дождаться не дольше `limit`.
/// `ctl` — управляющие опции (`-O check`), `cmd` — команда на сервере.
/// Ответ — код выхода ssh; `None` — не запустился, не уложился в срок
/// или убит сигналом.
fn mux_run(sock: &Path, ctl: &[&str], cmd: Option<&str>, limit: Duration) -> Option<i32> {
    let mut c = Command::new("ssh");
    c.args(ctl)
        .arg("-o").arg(format!("ControlPath={}", sock.display()))
        // Имя хоста клиенту общего соединения не важно: он идёт в сокет.
        .args(["-o", "ControlMaster=no", "-o", "BatchMode=yes", "xfloat-cm"])
        .env(NO_ROUTE_ENV, "1")
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if let Some(x) = cmd {
        c.arg(x);
    }
    let mut ch = c.spawn().ok()?;
    let until = Instant::now() + limit;
    loop {
        match ch.try_wait() {
            Ok(Some(st)) => return st.code(),
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(15)),
            _ => {
                let _ = ch.kill();
                let _ = ch.wait();
                return None;
            }
        }
    }
}

/// Мастер по этому пути отвечает (сам процесс ssh жив).
fn alive(sock: &Path) -> bool {
    sock.exists() && mux_run(sock, &["-O", "check"], None, Duration::from_secs(5)) == Some(0)
}

/// После какого по счёту пробуждения соединение проверено делом.
static FRESH: Mutex<Option<HashMap<PathBuf, u64>>> = Mutex::new(None);

/// Что показала проверка соединения делом.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Health {
    /// Сервер ответил.
    Ok,
    /// ssh сам сказал, что соединения нет (код 255).
    Dead,
    /// Ответа нет: сеть ещё не поднялась или соединение зависло.
    Stalled,
}

/// Разобрать код выхода проверки. Важен сам ответ сервера, а не его код:
/// роутер или учётка с ограниченной оболочкой пустую команду отвергнут,
/// но раз ответили — соединение живо. 255 — код самого ssh.
pub(crate) fn health_of(code: Option<i32>) -> Health {
    match code {
        Some(255) => Health::Dead,
        Some(_) => Health::Ok,
        None => Health::Stalled,
    }
}

/// Проверить соединение делом: пустая команда с коротким пределом.
fn probe(sock: &Path) -> Health {
    health_of(mux_run(sock, &[], Some(PROBE_CMD), Duration::from_secs(6)))
}

/// Соединение годно: проверено после последнего сна — или проверяем
/// сейчас, давая ему время ожить. `false` — закрывать и открывать заново.
fn settle(sock: &Path) -> bool {
    let epoch = wake_epoch();
    let seen = FRESH.lock().unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashMap::new).get(sock).copied();
    seen == Some(epoch) || settle_now(sock)
}

/// То же, но что бы ни помнилось: ссылку только что перевели на другое
/// соединение.
fn settle_now(sock: &Path) -> bool {
    let until = Instant::now() + WAKE_PATIENCE;
    loop {
        match probe(sock) {
            Health::Ok => {
                mark_fresh(sock);
                return true;
            }
            Health::Dead => return false,
            Health::Stalled => {}
        }
        // Мастер сдался сам или срок вышел — открывать заново.
        if Instant::now() >= until || !alive(sock) {
            return false;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn mark_fresh(sock: &Path) {
    let epoch = wake_epoch();
    FRESH.lock().unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashMap::new)
        .insert(sock.to_path_buf(), epoch);
}

/// Закрыть соединение по ссылке и снять и ссылку, и сам сокет.
fn close(root: &Path) {
    let _ = mux_run(root, &["-O", "exit"], None, Duration::from_secs(5));
    if let Ok(t) = std::fs::read_link(root) {
        let _ = std::fs::remove_file(t);
    }
    let _ = std::fs::remove_file(root);
}

/// Поставить ссылку `root` → `sock`, заменив прежнюю одним переименованием.
fn link(sock: &Path, root: &Path) -> std::io::Result<()> {
    let tmp = root.with_file_name(format!(".{}.{}",
        root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(sock, &tmp)?;
    std::fs::rename(&tmp, root)
}

/// Открыть соединение тем входом, что записан; сервер отказал — вторым.
/// В записях часто отмечены и ключ, и пароль, а на сервере есть что-то
/// одно. Лишнего касания это не стоит: незнакомый ключ сервер отвергает
/// до подписи. Не вышло ничем — первая ошибка: она про записанный вход.
fn open_any(record: &str, access: Option<String>) -> std::result::Result<super::Conn, Value> {
    let first = match connect_open(record, access.clone(), None, None) {
        Err(e) if denied(text_of(&e)) => e,
        r => return r,
    };
    // У входа свой закрытый ключ — пароля в записи нет, второго способа тоже.
    if text_of(&first).contains("закрытым ключом входа") {
        return Err(first);
    }
    let other = if text_of(&first).contains("ключом YubiKey") { "password" } else { "key" };
    connect_open(record, access, Some(other.into()), None).map_err(|_| first)
}

fn denied(text: &str) -> bool {
    text.contains("Permission denied")
}

/// Поставить на сервер строку пропуска и убедиться, что он его принимает.
/// Отметку «принимает» ставит служба сама — по подписи пропуском, а не с
/// наших слов; без неё ssh агента остаётся на соединении.
fn pass_auto(record: &str, host: &str, port: u16, user: &str, by_key: bool, sock: &Path) {
    let r = ask(json!({"action": "mcp_pass_line", "record": record, "host": host, "port": port, "user": user, "by_key": by_key}));
    let (Some(script), Some(cert)) = (r["script"].as_str(), r["cert"].as_str()) else { return };
    match mux_run(sock, &[], Some(script), Duration::from_secs(15)) {
        Some(crate::pass::LINE_ADDED) => {
            let _ = ask(json!({"action": "mcp_pass_done", "record": record, "host": host, "port": port, "user": user}));
        }
        Some(crate::pass::LINE_THERE) => {}
        _ => return,
    }
    // Пробный вход — тем же путём, каким пойдёт ssh агента (его
    // ~/.ssh/config), но только пропуском: аппаратный ключ не предлагаем,
    // касания проба не просит.
    let file = sock.with_file_name(format!(".pass-{}-{}.pub", std::process::id(), crate::pass::principal(user, host, port)));
    if std::fs::write(&file, format!("{cert}\n")).is_err() {
        return;
    }
    let mut c = Command::new("ssh");
    c.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "ControlMaster=no", "-o", "ControlPath=none",
            "-o", "PreferredAuthentications=publickey", "-o", "StrictHostKeyChecking=yes"])
        .args(crate::sshkey::identity_opts(&crate::ssh::socket_path().to_string_lossy(), &file.to_string_lossy()))
        .args(["-p", &port.to_string(), "-l", user, host, PROBE_CMD])
        .env(NO_ROUTE_ENV, "1")
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if let Ok(mut ch) = c.spawn() {
        let until = Instant::now() + Duration::from_secs(20);
        while matches!(ch.try_wait(), Ok(None)) {
            if Instant::now() >= until {
                let _ = ch.kill();
                let _ = ch.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let _ = std::fs::remove_file(&file);
}

/// Решение по одному ssh агента: (готово ли соединение, подсказка агенту).
fn route(host: &str, port: u16, user: &str, ssh: i32, own_path: bool, may_ask: bool) -> (bool, String) {
    let quiet = (false, String::new());
    let Some(name) = root_name(user, host, port) else { return quiet };
    let dest = format!("{user}@{host}:{port}");
    if let Some(h) = failed_recently(&dest) {
        return (false, h);
    }
    // Есть ли у этого процесса MCP доступ. Вопрос «подключился заново?»
    // — только во втором обходе помощника (`may_ask`).
    let st = ask(json!({"action": "mcp_route", "host": host, "port": port, "user": user, "ask": may_ask}));
    if st.get("ok") != Some(&Value::Bool(true)) || st.get("grant").is_none_or(Value::is_null) {
        return quiet;
    }
    // Сервер принимает пропуск доступа (pass.rs): ssh войдёт сам, без
    // касания — соединение за него держать незачем, и рваться нечему.
    // Помощник при этом отвечает «да»: блок в ~/.ssh/config ставит
    // ControlMaster no, и ssh не заводит общего соединения, которое
    // пережило бы отзыв. Своя ссылка на прежнее соединение не нужна —
    // без неё ssh идёт на сервер сам; отметки «соединение есть» нет.
    if st["direct"].as_bool() == Some(true) {
        let root = cm_dir().join(&name);
        let cm = st["grant"]["cm"].as_str().unwrap_or("");
        if super::cm_name_ok(cm) && std::fs::read_link(&root).is_ok_and(|t| t.starts_with(cm_dir().join(cm))) {
            let _ = std::fs::remove_file(&root);
        }
        return (true, String::new());
    }
    let recs = match list() {
        Ok(r) => r,
        Err(_) => return quiet,
    };
    let (record, access) = match pick_login(&recs, host, port, user) {
        Pick::Found { record, access } => (record, access),
        Pick::OtherUsers(us) => {
            return (false, format!(
                "xFloat: у сервера {host}:{port} в записях входы под логинами: {} — логина «{user}» среди них нет. \
                 Укажи логин явно (ssh ЛОГИН@{host}), тогда вход пойдёт по соединению xFloat без касания ключа.",
                us.join(", ")));
        }
        Pick::None => return quiet,
    };
    // Каталог соединений ЭТОГО агента. Ссылка может вести в чужой (второй
    // агент ходит на тот же сервер): тогда ставим свою, чужое соединение
    // не трогаем — иначе команды записались бы в журнал на другого агента
    // и оборвались бы с его доступом.
    let cm = st["grant"]["cm"].as_str().unwrap_or("");
    if !super::cm_name_ok(cm) {
        return quiet;
    }
    let own_dir = cm_dir().join(cm);
    let root = cm_dir().join(&name);
    let lock = dest_lock(&dest);
    let _one = lock.lock().unwrap_or_else(|e| e.into_inner());
    let owned = std::fs::read_link(&root).is_ok_and(|t| t.starts_with(&own_dir));
    let mut by_key = false;
    let mut ready = owned && alive(&root) && settle(&root);
    let was_ready = ready;
    if !ready && owned {
        // Своё мёртвое или зависшее после сна — закрыть.
        close(&root);
    }
    // Две попытки: соединение, открытое раньше, могло
    // зависнуть после сна — тогда закрываем его и открываем новое.
    for _ in 0..2 {
        if ready {
            break;
        }
        match open_any(&record, access.clone()) {
            Ok(c) => {
                by_key = c.by_key;
                if let Err(e) = link(&c.sock, &root) {
                    let h = hint_fail(&dest, &format!("не поставить ссылку на соединение: {e}"));
                    remember_fail(&dest, &h);
                    return (false, h);
                }
                if c.opened {
                    mark_fresh(&root);
                    ready = true;
                } else if settle_now(&root) {
                    ready = true;
                } else {
                    close(&root);
                }
            }
            Err(v) => {
                let h = hint_fail(&dest, text_of(&v));
                remember_fail(&dest, &h);
                return (false, h);
            }
        }
    }
    if !ready {
        let h = hint_fail(&dest, "соединение открывается, но сервер не отвечает на команды");
        remember_fail(&dest, &h);
        return (false, h);
    }
    // Первый заход: пока команда агента идёт по этому соединению, ставим
    // по нему же строку пропуска — следующие ssh войдут сами. В фоне:
    // агент этого не ждёт, а не вышло — всё работает по-прежнему.
    if !was_ready {
        let (h, u, sock) = (host.to_string(), user.to_string(), root.clone());
        std::thread::spawn(move || pass_auto(&record, &h, port, &u, by_key, &sock));
    }
    if ssh > 0 {
        let _ = ask(json!({"action": "mcp_route_note", "pid": ssh}));
    }
    let hint = if own_path {
        format!("xFloat: соединение с {dest} уже открыто — убери из команды ssh опции ControlPath/ControlMaster (или -S) \
                 и повтори: по нему вход идёт без касания ключа. Прямой вход аппаратным ключом для этой команды отклонён.")
    } else {
        String::new()
    };
    (true, hint)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn own_path_sees_only_ssh_own_options() {
        // Так ходила сессия OpsPortal.
        assert!(own_path(&argv(&["ssh", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "BatchMode=yes",
            "app@192.0.2.75", "uptime"])));
        assert!(own_path(&argv(&["ssh", "-oControlPath=none", "host"])));
        assert!(own_path(&argv(&["ssh", "-o", "controlpath /tmp/x", "host"])));
        assert!(own_path(&argv(&["ssh", "-S", "none", "host"])));
        assert!(own_path(&argv(&["ssh", "-vS/tmp/s", "host"])));
        // Опция после адреса — тоже опция ssh.
        assert!(own_path(&argv(&["ssh", "host", "-o", "ControlPath=none", "ls"])));
        // Обычные вызовы.
        assert!(!own_path(&argv(&["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-p", "2222", "u@h", "ls"])));
        assert!(!own_path(&argv(&["ssh", "-o", "ControlMaster=no", "u@h"])));
        // scp зовёт ssh так — путь не задаёт.
        assert!(!own_path(&argv(&["/usr/bin/ssh", "-x", "-oPermitLocalCommand=no", "-oClearAllForwardings=yes",
            "-oRemoteCommand=none", "-oRequestTTY=no", "-oControlMaster=no", "-l", "deploy", "--", "192.0.2.27", "sftp"])));
        // Опция внутри удалённой команды — не наша.
        assert!(!own_path(&argv(&["ssh", "u@h", "ssh", "-o", "ControlPath=none", "x"])));
        assert!(!own_path(&argv(&["ssh", "-p", "22", "u@h", "echo -S none"])));
        assert!(!own_path(&argv(&["ssh"])));
    }

    #[test]
    fn own_master_is_left_alone() {
        assert!(own_master(&argv(&["/usr/bin/ssh", "-o", "Hostname=192.0.2.11", "-l", "deploy", "-N", "-T",
            "-o", "ControlMaster=yes", "-o", "ControlPersist=no", "-p", "22", "-o", "ProxyCommand=none",
            "-o", "ControlPath=/tmp/ccd-ssh/ctl", "srv"])));
        assert!(own_master(&argv(&["ssh", "-M", "-S", "/tmp/s", "u@h"])));
        assert!(own_master(&argv(&["ssh", "-fNM", "u@h"])));
        assert!(own_master(&argv(&["ssh", "-oControlMaster=auto", "u@h"])));
        assert!(own_master(&argv(&["ssh", "-o", "controlmaster autoask", "u@h"])));
        // Обычные вызовы агента — не мастер.
        assert!(!own_master(&argv(&["ssh", "-o", "ControlMaster=no", "-o", "ControlPath=none", "u@h", "uptime"])));
        assert!(!own_master(&argv(&["ssh", "-o", "BatchMode=yes", "u@h", "ls"])));
        // Первое значение побеждает; опция в удалённой команде — не наша.
        assert!(!own_master(&argv(&["ssh", "-o", "ControlMaster=no", "u@h", "ssh", "-M", "x"])));
        assert!(!own_master(&argv(&["ssh", "u@h", "echo -M"])));
        assert!(!own_master(&argv(&["ssh"])));
    }

    #[test]
    fn root_name_matches_config_tokens_and_refuses_bad_names() {
        assert_eq!(root_name("app", "192.0.2.75", 22).as_deref(), Some("h-app@192.0.2.75:22"));
        assert_eq!(root_name("root", "srv.example.org", 2222).as_deref(), Some("h-root@srv.example.org:2222"));
        for (u, h) in [("", "h"), ("u", ""), ("a/b", "h"), ("u", "h/../x"), ("u u", "h"), (".u", "h"), ("-u", "h"),
            ("u", "h\"x"), ("u", "h\n")] {
            assert_eq!(root_name(u, h, 22), None, "{u:?}@{h:?}");
        }
        assert_eq!(root_name("u", "h", 0), None);
        // Длинное имя не влезет в путь сокета — не маршрутизируем.
        assert_eq!(root_name("u", &"a".repeat(120), 22), None);
    }

    fn recs() -> Vec<Value> {
        vec![
            json!({"name": "Портал — прод", "addr": "192.0.2.75", "username": "", "auth": [], "creds": [
                {"id": "a1", "kind": "web", "username": "admin", "addr": "https://192.0.2.75"},
                {"id": "a2", "kind": "ssh", "username": "app", "addr": ""},
                {"id": "a3", "kind": "ssh", "username": "root", "addr": "192.0.2.75:22"},
            ]}),
            json!({"name": "Forge", "addr": "", "username": "", "auth": [], "creds": [
                {"id": "b1", "kind": "ssh", "username": "deploy", "addr": "192.0.2.27"},
                {"id": "b2", "kind": "ssh", "username": "git", "addr": "192.0.2.27:2222"},
            ]}),
            json!({"name": "Старая запись", "addr": "old.example.org:2200", "username": "ops", "auth": ["ssh"], "creds": []}),
            json!({"name": "Сайт", "addr": "https://site.example.org", "username": "me", "auth": ["pass"], "creds": []}),
            // Старая запись сервера с паролем: сервер — по категории.
            json!({"name": "Старый сервер", "category": "srv", "addr": "10.0.0.9:2201", "username": "srv",
                "auth": ["pass"], "creds": []}),
            json!({"name": "Панель", "category": "web", "addr": "10.0.0.9:2201", "username": "panel",
                "auth": ["pass"], "creds": []}),
        ]
    }

    #[test]
    fn pick_login_by_address_port_and_user() {
        let r = recs();
        assert_eq!(pick_login(&r, "192.0.2.75", 22, "app"),
            Pick::Found { record: "Портал — прод".into(), access: Some("a2".into()) });
        assert_eq!(pick_login(&r, "192.0.2.75", 22, "root"),
            Pick::Found { record: "Портал — прод".into(), access: Some("a3".into()) });
        // Порт различает входы одного сервера.
        assert_eq!(pick_login(&r, "192.0.2.27", 2222, "git"),
            Pick::Found { record: "Forge".into(), access: Some("b2".into()) });
        assert_eq!(pick_login(&r, "192.0.2.27", 22, "deploy"),
            Pick::Found { record: "Forge".into(), access: Some("b1".into()) });
        // Запись старого вида — вход самой записи.
        assert_eq!(pick_login(&r, "OLD.example.org", 2200, "ops"),
            Pick::Found { record: "Старая запись".into(), access: None });
        assert_eq!(pick_login(&r, "10.0.0.9", 2201, "srv"),
            Pick::Found { record: "Старый сервер".into(), access: None });
        // Запись панели на том же адресе — не вход по SSH: в подсказку
        // её логин не попадает.
        assert_eq!(pick_login(&r, "10.0.0.9", 2201, "panel"), Pick::OtherUsers(vec!["srv".into()]));
        // Сервер есть, логин другой — подсказка со списком.
        assert_eq!(pick_login(&r, "192.0.2.75", 22, "stranger"),
            Pick::OtherUsers(vec!["app".into(), "root".into()]));
        // Веб-вход и запись сайта — не SSH.
        assert_eq!(pick_login(&r, "192.0.2.75", 443, "admin"), Pick::None);
        assert_eq!(pick_login(&r, "site.example.org", 22, "me"), Pick::None);
        // Чужой сервер — молчим.
        assert_eq!(pick_login(&r, "github.com", 22, "git"), Pick::None);
    }

    #[test]
    fn broker_is_found_across_the_launcher() {
        // Claude(3782) → disclaimer(3850) → agent mcp(3852)
        // Claude(3782) → disclaimer(4016) → claude(4017) → zsh(9000) → ssh(9001)
        //                                   claude(4017) → agent mcp(4025)
        let tree = |p: i32| -> Option<(i32, String)> {
            Some(match p {
                3852 => (3850, "agent".to_string()),
                3850 | 4016 => (3782, "disclaimer".to_string()),
                3782 => (1, "Claude".to_string()),
                4025 => (4017, "agent".to_string()),
                4017 => (4016, "claude".to_string()),
                _ => return None,
            })
        };
        assert_eq!(crate::procinfo::client_above(3852, tree), Some(3782), "над обёрткой — приложение");
        assert_eq!(crate::procinfo::client_above(4025, tree), Some(4017), "Claude Code — сам клиент");
        assert_eq!(crate::procinfo::client_above(3782, tree), None, "выше только система");
        assert_eq!(crate::procinfo::client_above(77, tree), None);

        assert_eq!(sock_ids(".route-3782.3852"), Some((3782, Some(3852))));
        assert_eq!(sock_ids(".route-3850"), Some((3850, None)), "сокет прежнего вида");
        assert_eq!(sock_ids(".route-x.1"), None);
        assert_eq!(sock_ids(".route-1."), None);
        assert_eq!(sock_ids(".ssh-route"), None);
        assert_eq!(sock_ids("h-dev@192.0.2.5:22"), None);

        let socks: Vec<String> = [".route-3782.3852", ".route-3782.3815", ".route-4017.4025", ".route-3850", ".on", "db05d0"]
            .iter().map(|s| s.to_string()).collect();
        // ssh из чата: zsh → claude(4017) → disclaimer(4016) → Claude(3782).
        let chain = [9000, 4017, 4016, 3782];
        assert_eq!(candidates(&socks, &chain), [".route-4017.4025", ".route-3782.3815", ".route-3782.3852"],
            "ближний клиент первым; сокет под обёрткой до ssh не доходит");
        assert!(candidates(&socks, &[500, 400]).is_empty());
        // Посредник под приложением принимает ssh из чата и не принимает свой же.
        assert!(in_session(&[9001, 9000, 4017, 4016, 3782, 1], 3852, 3782));
        assert!(!in_session(&[9002, 3852, 3850, 3782, 1], 3852, 3782));
    }

    #[test]
    fn in_session_is_the_client_subtree_minus_own_children() {
        // ssh агента: ssh → zsh → claude(100).
        assert!(in_session(&[900, 800, 100, 50, 1], 200, 100));
        // ssh самого MCP: ssh → agent mcp(200) → claude(100).
        assert!(!in_session(&[901, 200, 100, 50], 200, 100));
        // Чужой процесс: до клиента не доходит.
        assert!(!in_session(&[902, 700, 50], 200, 100));
        assert!(!in_session(&[], 200, 100));
    }

    #[test]
    fn health_counts_any_server_answer() {
        assert_eq!(health_of(Some(0)), Health::Ok);
        // Роутер не понял пустую команду — но ответил.
        assert_eq!(health_of(Some(1)), Health::Ok);
        assert_eq!(health_of(Some(127)), Health::Ok);
        // ssh сам сказал: соединения нет.
        assert_eq!(health_of(Some(255)), Health::Dead);
        // Не уложились в срок — сеть ещё поднимается, ждём.
        assert_eq!(health_of(None), Health::Stalled);
    }

    #[test]
    fn sleep_is_a_gap_between_clock_checks() {
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        // Сторож сверяет каждые 5 секунд — это не сон.
        assert!(!slept(t, t + Duration::from_secs(5)));
        assert!(!slept(t, t + Duration::from_secs(29)));
        // Крышку закрыли на час.
        assert!(slept(t, t + Duration::from_secs(3600)));
        // Часы перевели назад — перепроверяем.
        assert!(slept(t, t - Duration::from_secs(10)));
    }

    #[test]
    fn hint_fail_is_one_line() {
        let h = hint_fail("u@h:22", "ssh u@h:22 (паролем записи)\nсоединение не открылось: код выхода 255\n--- stderr ---\nPermission denied");
        assert!(!h.contains('\n'));
        assert!(h.contains("Permission denied") && h.contains("u@h:22"));
    }
}
