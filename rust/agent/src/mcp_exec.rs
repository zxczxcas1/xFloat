
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Сколько ждём хвост вывода после выхода процесса. Дольше ждать нечего:
/// если трубу держит кто-то ещё (мастер ssh, фоновый внук), конца не будет.
pub const TAIL_WAIT: Duration = Duration::from_secs(3);
/// Буфер вывода одной команды — держим последние 4 МБ.
const BUF_CAP: usize = 4 * 1024 * 1024;
/// Запас локального предела над серверным: серверный `timeout` успевает
/// убить команду и отдать хвост вывода раньше, чем мы рвём соединение.
pub const LOCAL_SLACK: u64 = 10;

pub type Buf = Arc<Mutex<Vec<u8>>>;

fn reader(src: Option<impl Read + Send + 'static>, buf: Buf) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let Some(mut s) = src else { return };
        let mut b = [0u8; 8192];
        loop {
            match s.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut v = buf.lock().unwrap_or_else(|e| e.into_inner());
                    v.extend_from_slice(&b[..n]);
                    if v.len() > BUF_CAP {
                        let cut = v.len() - BUF_CAP;
                        v.drain(..cut);
                    }
                }
            }
        }
    })
}

fn take(buf: &Buf) -> Vec<u8> {
    buf.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Что запуск знает о себе снаружи: номер процесса (чтобы остановить
/// фоновую задачу) и флаг «остановить».
#[derive(Default)]
pub struct Handle {
    pub pid: Mutex<Option<u32>>,
    pub stop: AtomicBool,
    pub revoked: AtomicBool,
}

/// «Поколение» доступа: растёт, когда процесс MCP видит, что доступа
/// больше нет (`mcp::revoke_guard`). Команда, запущенная в прежнем
/// поколении, останавливается — и фоновая, и обычная.
pub static REVOKE_EPOCH: AtomicU32 = AtomicU32::new(0);
/// Сколько команд идёт прямо сейчас — сторожу отзыва незачем спрашивать
/// службу, когда гасить нечего.
pub static RUNNING: AtomicU32 = AtomicU32::new(0);

/// Счётчик идущих команд: +1 на входе, −1 на любом выходе.
struct Running;
impl Running {
    fn new() -> Self {
        RUNNING.fetch_add(1, Ordering::Relaxed);
        Running
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Запуск с ЖЁСТКИМ пределом. Вывод — в `out`/`err` по мере прихода.
/// `group`: убивать всё дерево (своя группа процессов). Для ssh через
/// мастер-соединение — нет: в группе мог оказаться сам мастер, а с ним
/// оборвались бы соседние вызовы к тому же серверу.
pub fn run_streamed(mut cmd: Command, timeout: u64, input: Option<String>, group: bool,
                    out: Buf, err: Buf, h: &Handle)
    -> Result<(Option<i32>, bool), String> {
    use std::io::Write;
    let _running = Running::new();
    let epoch = REVOKE_EPOCH.load(Ordering::Relaxed);
    cmd.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    if group {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    let _ = group;
    // Windows: в задании (plat::job) — по пределу и на выходе гибнет всё
    // дерево, а не только первый процесс; буфер обмена закрыт.
    #[cfg(windows)]
    let (mut child, job) = crate::plat::job::spawn(&mut cmd).map_err(|e| format!("не запустилось: {e}"))?;
    #[cfg(not(windows))]
    let mut child = cmd.spawn().map_err(|e| format!("не запустилось: {e}"))?;
    *h.pid.lock().unwrap_or_else(|e| e.into_inner()) = Some(child.id());
    if let (Some(data), Some(mut sin)) = (input, child.stdin.take()) {
        std::thread::spawn(move || {
            let _ = sin.write_all(data.as_bytes());
        });
    }
    let t_out = reader(child.stdout.take(), out);
    let t_err = reader(child.stderr.take(), err);
    let start = Instant::now();
    let mut timed_out = false;
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code(),
            Ok(None) => {
                if REVOKE_EPOCH.load(Ordering::Relaxed) != epoch {
                    h.revoked.store(true, Ordering::Relaxed);
                    h.stop.store(true, Ordering::Relaxed);
                }
                let stop = h.stop.load(Ordering::Relaxed);
                if stop || start.elapsed() > Duration::from_secs(timeout) {
                    #[cfg(unix)]
                    if group {
                        // SAFETY: шлём сигнал своей группе процессов.
                        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = !stop;
                    break None;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e.to_string()),
        }
    };
    #[cfg(windows)]
    drop(job);
    // Хвост вывода — не дольше TAIL_WAIT. Не дочитавший поток бросаем: он
    // кончится сам, когда трубу отпустит тот, кто её держит.
    let until = Instant::now() + TAIL_WAIT;
    while !(t_out.is_finished() && t_err.is_finished()) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok((code, timed_out))
}

/// Итог запуска: (код, прервано ли, stdout, stderr).
pub type RawRun = (Option<i32>, bool, Vec<u8>, Vec<u8>);

pub fn run_raw(cmd: Command, timeout: u64, input: Option<String>, group: bool) -> Result<RawRun, String> {
    let (out, err): (Buf, Buf) = Default::default();
    let (code, t) = run_streamed(cmd, timeout, input, group, out.clone(), err.clone(), &Handle::default())?;
    Ok((code, t, take(&out), take(&err)))
}

// ---------------------------------------------------------------------
// Бесконечные команды

/// Разбить строку shell на простые команды (по `; | & && || ( )` и
/// переводу строки) и слова. Кавычки снимаются грубо — для распознавания
/// имени программы и флагов этого хватает.
fn segments(cmd: &str) -> Vec<Vec<String>> {
    let mut segs = vec![];
    let mut cur: Vec<String> = vec![];
    let mut word = String::new();
    let mut quote: Option<char> = None;
    let flush_word = |w: &mut String, cur: &mut Vec<String>| {
        if !w.is_empty() {
            cur.push(std::mem::take(w));
        }
    };
    for c in cmd.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.push(c),
            None => match c {
                '\'' | '"' => quote = Some(c),
                ';' | '|' | '&' | '\n' | '(' | ')' | '{' | '}' | '`' => {
                    flush_word(&mut word, &mut cur);
                    if !cur.is_empty() {
                        segs.push(std::mem::take(&mut cur));
                    }
                }
                c if c.is_whitespace() => flush_word(&mut word, &mut cur),
                _ => word.push(c),
            },
        }
    }
    flush_word(&mut word, &mut cur);
    if !cur.is_empty() {
        segs.push(cur);
    }
    segs
}

/// Имя программы сегмента и её аргументы: без `sudo`, `env`, `nice`,
/// `exec`, `timeout N`, присваиваний `X=y` и пути (`/usr/bin/tail`).
fn program(seg: &[String]) -> (String, &[String]) {
    let mut i = 0;
    while i < seg.len() {
        let w = seg[i].as_str();
        let base = w.rsplit(['/', '\\']).next().unwrap_or(w);
        if w.contains('=') && !w.starts_with('-') {
            i += 1;
        } else if matches!(base, "sudo" | "env" | "nice" | "nohup" | "exec" | "command" | "stdbuf") {
            i += 1;
            while i < seg.len() && seg[i].starts_with('-') {
                i += 1;
            }
        } else if base == "timeout" {
            // timeout [-k N] [-s SIG] N prog — предел уже есть: сегмент безопасен.
            return ("timeout".into(), &seg[i + 1..]);
        } else {
            return (base.to_lowercase(), &seg[i + 1..]);
        }
    }
    (String::new(), &[])
}

/// Короткий флаг (`-f`, в связке `-fn`) или длинный (`--follow`).
fn has_flag(args: &[String], short: char, long: &str) -> bool {
    args.iter().any(|a| {
        if let Some(l) = a.strip_prefix("--") {
            !long.is_empty() && (l == long || l.starts_with(&format!("{long}=")))
        } else if let Some(s) = a.strip_prefix('-') {
            !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric()) && s.contains(short)
        } else {
            false
        }
    })
}

/// Если команда заведомо не кончится сама (следит за выводом, ждёт
/// человека) или убьёт собственную оболочку — объяснение, что вместо.
pub fn refuse(cmd: &str) -> Option<String> {
    for seg in segments(cmd) {
        let (prog, args) = program(&seg);
        let why = match prog.as_str() {
            "tail" if has_flag(args, 'f', "follow") || has_flag(args, 'F', "") =>
                "`tail -f` следит за файлом бесконечно — возьми `tail -n 50 файл`",
            "journalctl" if has_flag(args, 'f', "follow") =>
                "`journalctl -f` не кончается — возьми `journalctl -n 50 --no-pager` (или `--since \"5 min ago\"`)",
            "docker" | "podman" | "kubectl" | "docker-compose" | "nerdctl"
                if args.iter().any(|a| a == "logs") && has_flag(args, 'f', "follow") =>
                "`logs -f` не кончается — возьми `logs --tail 50` (или `--since 5m`)",
            "docker" | "podman" if args.first().map(String::as_str) == Some("events")
                && !args.iter().any(|a| a.starts_with("--until")) =>
                "`docker events` без `--until` не кончается",
            "watch" => "`watch` повторяет команду бесконечно — запусти её один раз",
            "top" | "htop" | "btop" | "atop" | "iotop" if !(prog == "top" && has_flag(args, 'b', "batch")) =>
                "интерактивный монитор не кончается — `top -b -n 1 | head -30` или `ps aux --sort=-%cpu | head`",
            "less" | "more" | "most" | "vi" | "vim" | "nvim" | "nano" | "emacs" | "mc" =>
                "программа ждёт человека за терминалом — читай `cat`/`head`/`tail -n`, правь `sed -i` или скриптом",
            // -n: на Windows ping и так кончается через 4 пакета.
            "ping" if !(has_flag(args, 'c', "count") || has_flag(args, 'w', "deadline") || has_flag(args, 'n', "")) =>
                "`ping` без `-c` не кончается — `ping -c 3 адрес`",
            "pkill" | "killall" if has_flag(args, 'f', "full") && !args.iter().any(|a| a.contains('[')) =>
                "`pkill -f шаблон` совпадает и со строкой твоей же оболочки (в ней тот же шаблон) и убьёт её — найди номер `pgrep -af шаблон` и сними `kill НОМЕР`, или пиши шаблон как `'[a]pp-stand'`",
            _ => continue,
        };
        return Some(format!("Не запускаю: {why}. Долгое — через background=true и xfloat_job."));
    }
    None
}

// ---------------------------------------------------------------------
// Серверный предел

/// ОС и `timeout` сервера: проверяем один раз и помним в файле — для
/// входа паролем проба была бы лишним входом на каждое подключение.
fn cache_file() -> std::path::PathBuf {
    super::cm_dir().with_file_name("mcp-hosts.json")
}

static HOSTS: Mutex<Option<HashMap<String, bool>>> = Mutex::new(None);

pub fn host_known(key: &str) -> Option<bool> {
    let mut g = HOSTS.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(|| {
        std::fs::read(cache_file()).ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    });
    m.get(key).copied()
}

pub fn host_remember(key: &str, posix_timeout: bool) {
    let mut g = HOSTS.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    m.insert(key.to_string(), posix_timeout);
    if let Ok(b) = serde_json::to_vec(m) {
        let _ = std::fs::write(cache_file(), b);
    }
}

/// Проба: POSIX-shell и GNU/uutils `timeout` с `-k`. На Windows `timeout`
/// — совсем другая программа (пауза), её трогать нельзя; на macOS
/// `timeout` нет вовсе.
pub const PROBE: &str = "uname -s 2>/dev/null && timeout --version 2>/dev/null | head -1";

pub fn probe_says_ok(out: &str) -> bool {
    let mut l = out.lines();
    let os = l.next().unwrap_or("").trim();
    let tv = l.next().unwrap_or("");
    !os.is_empty() && !os.contains(' ') && tv.contains("coreutils")
}

/// Обернуть команду в серверный `timeout`: сначала TERM, через 5 с KILL.
/// Команда идёт в оболочку входа пользователя (`$SHELL`), как и без
/// обёртки, — синтаксис bash/zsh не ломается.
pub fn wrap(cmd: &str, secs: u64) -> String {
    format!("timeout -k 5 {secs} \"${{SHELL:-/bin/sh}}\" -c {}", super::sh_quote(cmd))
}

// ---------------------------------------------------------------------
// Фоновые задачи

pub struct Job {
    what: String,
    command: String,
    started: Instant,
    limit: u64,
    out: Buf,
    err: Buf,
    secrets: Vec<(String, String)>,
    handle: Arc<Handle>,
    done: Mutex<Option<(Option<i32>, bool)>>,
}

static JOBS: Mutex<Vec<(u32, Arc<Job>)>> = Mutex::new(Vec::new());
static NEXT: AtomicU32 = AtomicU32::new(1);

pub fn start(what: String, command: &str, cmd: Command, limit: u64, input: Option<String>,
             group: bool, secrets: Vec<(String, String)>) -> u32 {
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let job = Arc::new(Job {
        what, command: command.chars().take(200).collect(), started: Instant::now(), limit,
        out: Default::default(), err: Default::default(), secrets,
        handle: Default::default(), done: Mutex::new(None),
    });
    JOBS.lock().unwrap_or_else(|e| e.into_inner()).push((id, job.clone()));
    std::thread::spawn(move || {
        let r = run_streamed(cmd, limit, input, group, job.out.clone(), job.err.clone(), &job.handle);
        let r = match r {
            Ok(x) => x,
            Err(e) => {
                job.err.lock().unwrap_or_else(|p| p.into_inner()).extend_from_slice(e.as_bytes());
                (None, false)
            }
        };
        *job.done.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
    });
    id
}

fn last_lines(s: &str, n: usize) -> String {
    let v: Vec<&str> = s.lines().collect();
    let from = v.len().saturating_sub(n);
    let mut t = v[from..].join("\n");
    if from > 0 {
        t = format!("… (выше ещё {from} строк)\n{t}");
    }
    t
}

fn job_text(id: u32, j: &Job, lines: usize) -> String {
    let secs = j.started.elapsed().as_secs();
    let state = match &*j.done.lock().unwrap_or_else(|e| e.into_inner()) {
        None if j.handle.stop.load(Ordering::Relaxed) => "останавливается".to_string(),
        None => format!("идёт {secs} с (предел {} с)", j.limit),
        Some((Some(c), _)) => format!("завершена, код выхода {c}"),
        Some((None, true)) => format!("прервана по пределу {} с", j.limit),
        Some((None, false)) if j.handle.revoked.load(Ordering::Relaxed) => {
            "остановлена: владелец отозвал доступ или истёк срок".to_string()
        }
        Some((None, false)) => "остановлена".to_string(),
    };
    let out = super::clean(&String::from_utf8_lossy(&take(&j.out)), &j.secrets);
    let err = super::clean(&String::from_utf8_lossy(&take(&j.err)), &j.secrets);
    let mut t = format!("задача {id}: {state}\n{}\nкоманда: {}", j.what, j.command);
    if !out.is_empty() {
        t.push_str(&format!("\n--- stdout ---\n{}", last_lines(&out, lines)));
    }
    if !err.is_empty() {
        t.push_str(&format!("\n--- stderr ---\n{}", last_lines(&err, lines)));
    }
    t
}

/// `xfloat_job`: без id — список задач; с id — состояние и хвост вывода;
/// `stop=true` — остановить.
pub fn job_tool(a: &Value) -> Value {
    if a.get("close_connections").and_then(Value::as_bool) == Some(true) {
        return super::ok(conns(true));
    }
    if a.get("connections").and_then(Value::as_bool) == Some(true) {
        return super::ok(conns(false));
    }
    let jobs = JOBS.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let lines = a.get("lines").and_then(Value::as_u64).unwrap_or(60).clamp(1, 2000) as usize;
    let Some(id) = a.get("id").and_then(Value::as_u64) else {
        if jobs.is_empty() {
            return super::ok("Фоновых задач нет.".into());
        }
        let t: Vec<String> = jobs.iter().map(|(id, j)| {
            job_text(*id, j, 0).lines().next().unwrap_or("").to_string() + " — " + &j.command
        }).collect();
        return super::ok(t.join("\n"));
    };
    let Some((_, j)) = jobs.iter().find(|(i, _)| u64::from(*i) == id) else {
        return super::fail(format!("задачи {id} нет (они живут, пока открыто это подключение)"));
    };
    if a.get("stop").and_then(Value::as_bool) == Some(true) {
        j.handle.stop.store(true, Ordering::Relaxed);
        let until = Instant::now() + Duration::from_secs(5);
        while j.done.lock().unwrap_or_else(|e| e.into_inner()).is_none() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    // Подождать конца задачи, а не опрашивать её раз за разом: агент
    // иначе вызывает xfloat_job каждые пару секунд или спит командой
    // `sleep` в терминале. Не дольше двух минут — дольше держать вызов
    // MCP открытым незачем, задача от этого не пострадает.
    let wait = a.get("wait").and_then(Value::as_u64).unwrap_or(0).min(120);
    if wait > 0 {
        let until = Instant::now() + Duration::from_secs(wait);
        while j.done.lock().unwrap_or_else(|e| e.into_inner()).is_none() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    super::ok(job_text(id as u32, j, lines))
}

/// Постоянные соединения ssh (мастера ControlMaster): сколько их и чьи
/// процессы; `close` — закрыть все. Следующий вызов к серверу откроет
/// соединение заново (с касанием ключа, если вход ключом YubiKey).
pub fn conns(close: bool) -> String {
    let mut lines = vec![];
    for path in super::master_sockets(None) {
        // Только сокеты мастеров: служебные файлы каталога (метка `.on`)
        // соединениями не считаем и тем более не удаляем.
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if !std::fs::symlink_metadata(&path).map(|m| m.file_type().is_socket()).unwrap_or(false) {
                continue;
            }
        }
        let opt = format!("ControlPath={}", path.display());
        let mut c = Command::new("ssh");
        c.args(["-o", &opt, "-O", if close { "exit" } else { "check" }, "xfloat"]);
        let (code, _, _, err) = run_raw(c, 10, None, false).unwrap_or((None, true, vec![], vec![]));
        let msg = String::from_utf8_lossy(&err).trim().to_string();
        if close {
            lines.push(if code == Some(0) { "закрыто".to_string() } else { format!("не закрылось: {msg}") });
        } else if code == Some(0) {
            lines.push(msg);
        } else {
            // Сокет от умершего мастера — просто убрать.
            let _ = std::fs::remove_file(&path);
        }
    }
    if lines.is_empty() {
        return "Постоянных соединений нет.".into();
    }
    format!("Постоянных соединений: {}\n{}", lines.len(), lines.join("\n"))
}

pub fn started_text(id: u32, what: &str, limit: u64) -> Value {
    super::ok(format!("{what}\nзапущено фоном: задача {id}, предел {limit} с. \
        Вывод и состояние — xfloat_job id={id}; остановить — xfloat_job id={id} stop=true."))
}

pub fn job_schema() -> Value {
    json!({
        "name": "xfloat_job",
        "description": "Фоновые задачи xfloat_ssh (background=true): без id — список; с id — состояние и последние строки вывода; wait=N — дождаться конца до N секунд; stop=true — остановить. Задачи живут, пока открыто подключение. connections=true — постоянные ssh-соединения, close_connections=true — закрыть их.",
        "inputSchema": {"type": "object", "properties": {
            "id": {"type": "integer"},
            "lines": {"type": "integer", "description": "Сколько последних строк вывода показать, по умолчанию 60"},
            "stop": {"type": "boolean"},
            "wait": {"type": "integer", "description": "Подождать конца задачи до N секунд (не больше 120) и только потом ответить — вместо частых опросов"},
            "connections": {"type": "boolean", "description": "Показать постоянные ssh-соединения xFloat"},
            "close_connections": {"type": "boolean", "description": "Закрыть все постоянные ssh-соединения (повисшее соединение; следующий вызов откроет заново)"},
        }},
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Тесты, что запускают команды, — по одному: тест отзыва двигает
    /// общее поколение и остановил бы чужую команду посреди проверки.
    #[cfg(unix)]
    static CMD_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn beskonechnye_komandy_otkloneny() {
        for c in ["tail -f /var/log/syslog", "sudo tail -F x", "tail -n 50 -f x", "tail --follow=name x",
                  "journalctl -fu nginx", "journalctl -u x --follow", "docker logs -f api",
                  "docker compose logs --follow", "kubectl logs -f pod", "watch df -h", "top",
                  "less /etc/hosts", "cd /x && vim a", "ping 8.8.8.8", "pkill -f 'app-stand logs'",
                  "X=1 /usr/bin/tail -f a | grep b", "echo ok; htop"] {
            assert!(refuse(c).is_some(), "должно быть отклонено: {c}");
        }
    }

    #[test]
    fn obychnye_komandy_propuskayutsya() {
        for c in ["tail -n 50 /var/log/syslog", "journalctl -n 50 --no-pager -u nginx", "docker logs --tail 50 api",
                  "top -b -n 1 | head", "ping -c 3 8.8.8.8", "pkill -f '[a]pp-stand'", "pgrep -af app-stand",
                  "grep -f patterns.txt file", "timeout 10 tail -f x", "echo 'tail -f x'", "ls -la; df -h",
                  "Get-Process | Select -First 5", "kill 1234"] {
            assert!(refuse(c).is_none(), "не должно быть отклонено: {c}");
        }
    }

    #[test]
    fn proba_servera() {
        assert!(probe_says_ok("Linux\ntimeout (GNU coreutils) 9.4\n"));
        assert!(probe_says_ok("Linux\ntimeout (uutils coreutils) 0.2.2\n"));
        assert!(!probe_says_ok("Darwin\n"));
        assert!(!probe_says_ok("Linux\nBusyBox v1.36\n"));
        assert!(!probe_says_ok("uname : The term 'uname' is not recognized as the name of a cmdlet\n"));
        assert!(!probe_says_ok(""));
    }

    #[test]
    fn obertka_sohranyaet_komandu() {
        let w = wrap("echo 'a b' && ls", 30);
        assert!(w.starts_with("timeout -k 5 30 \"${SHELL:-/bin/sh}\" -c "));
        assert!(w.contains("echo"));
    }

    #[cfg(unix)]
    #[test]
    fn predel_srabatyvaet_dazhe_esli_trubu_derzhit_vnuk() {
        let _l = CMD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Внук в фоне держит stdout открытым — раньше чтение ждало его
        // вечно. Теперь вызов возвращается по пределу + TAIL_WAIT.
        let mut c = Command::new("sh");
        c.arg("-c").arg("echo start; (sleep 30 &) ; sleep 30");
        let t0 = Instant::now();
        let (code, timed_out, out, _) = run_raw(c, 1, None, false).unwrap();
        assert!(timed_out && code.is_none());
        assert!(String::from_utf8_lossy(&out).contains("start"));
        assert!(t0.elapsed() < Duration::from_secs(8), "вернулось за {:?}", t0.elapsed());
    }

    #[cfg(unix)]
    #[test]
    fn fonovaya_zadacha_i_ostanovka() {
        let _l = CMD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut c = Command::new("sh");
        c.arg("-c").arg("echo one; sleep 30; echo two");
        let id = start("тест".into(), "sleep", c, 60, None, true, vec![]);
        std::thread::sleep(Duration::from_millis(500));
        let r = job_tool(&json!({"id": id}));
        let t = r["content"][0]["text"].as_str().unwrap_or("").to_string();
        assert!(t.contains("идёт") && t.contains("one"), "{t}");
        let r = job_tool(&json!({"id": id, "stop": true}));
        let t = r["content"][0]["text"].as_str().unwrap_or("").to_string();
        assert!(t.contains("остановлена"), "{t}");
    }

    /// Отзыв доступа гасит и фоновую задачу, и обычный вызов — и задача
    /// говорит, почему остановлена.
    #[cfg(unix)]
    #[test]
    fn otzyv_gasit_komandy() {
        let _l = CMD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut c = Command::new("sh");
        c.arg("-c").arg("echo one; sleep 30");
        let id = start("тест".into(), "sleep", c, 60, None, true, vec![]);
        let fg = std::thread::spawn(|| {
            let mut c = Command::new("sh");
            c.arg("-c").arg("sleep 30");
            let t0 = Instant::now();
            let r = run_raw(c, 60, None, true).unwrap();
            (r, t0.elapsed())
        });
        std::thread::sleep(Duration::from_millis(500));
        assert!(RUNNING.load(Ordering::Relaxed) >= 2);
        REVOKE_EPOCH.fetch_add(1, Ordering::Relaxed);
        let ((code, timed_out, _, _), took) = fg.join().unwrap();
        assert!(code.is_none() && !timed_out, "обычный вызов не остановлен");
        assert!(took < Duration::from_secs(8), "остановка заняла {took:?}");
        let until = Instant::now() + Duration::from_secs(5);
        let mut t = String::new();
        while Instant::now() < until {
            let r = job_tool(&json!({"id": id}));
            t = r["content"][0]["text"].as_str().unwrap_or("").to_string();
            if t.contains("отозвал") {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(t.contains("отозвал"), "{t}");
    }
}
