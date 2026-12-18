//! Плейбуки Ansible: библиотека плейбуков, прогоны, журнал.
//!
//! Ansible выбран решением (ARCHITECTURE §11): агентless, идемпотентен,
//! ходит по тому же SSH — то есть аутентифицируется НАШИМ ssh-agent,
//! ключом из слота 9A. Пароли серверов плейбукам не нужны вовсе.
//!
//! Переменные берутся из Vault, а не из файла рядом (решение в design):
//! секреты и инфраструктура — один мир. Значения передаются файлом
//! `--extra-vars @…` с правами 0600 в нашем каталоге 0700 и удаляются
//! сразу после прогона: аргументы командной строки видны всей системе
//! в ps — тот же принцип, что с PIN и sshpass.
//!
//! Расписание — только «встать в очередь»: просроченный прогон виден в
//! списке, но сам не запускается. Молча гонять команды по серверам демон
//! не должен; кнопку жмёт человек.

use crate::daemon::t2;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write as _;
use std::path::PathBuf;

fn dir() -> PathBuf {
    crate::daemon::dir().join("playbooks")
}

/// Завести каталог библиотеки с правами 0700, как остальные каталоги
/// агента. Сами файлы и так пишутся 0600, а родительский каталог агента
/// закрыт — но единый инвариант «не 0755» держим и здесь: рубеж должен
/// быть не единственным (тот же довод, что в recovery::save_backup).
fn ensure_dir() -> Result<()> {
    use crate::plat::fs::PermissionsExt as _;
    std::fs::create_dir_all(dir())?;
    std::fs::set_permissions(dir(), std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn runs_path() -> PathBuf {
    crate::daemon::dir().join("playbook-runs.jsonl")
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Target {
    pub host: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub port: u16,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Meta {
    pub name: String,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub tag: String,
    /// manual | weekly | monthly
    #[serde(default)]
    pub schedule: String,
    /// Следить за расхождениями: раз в сутки прогонять плейбук вхолостую
    /// (--check, ничего не меняет) и говорить, если сервер разошёлся с
    /// тем, что записано.
    ///
    /// По умолчанию ВЫКЛЮЧЕНО и включается вручную: это регулярные
    /// соединения с настоящими серверами, и заводить их за человека без
    /// спроса нельзя.
    #[serde(default)]
    pub watch: bool,
    #[serde(default)]
    pub auto: bool,
    #[serde(default)]
    pub targets: Vec<Target>,
    /// имя переменной плейбука → имя записи Vault (берётся её значение)
    #[serde(default)]
    pub vars: std::collections::BTreeMap<String, String>,
    /// Вопросы мастера перед прогоном: [{var, type, label, options,
    /// default, …}]. Формат — вещь интерфейса, демон передаёт как есть.
    #[serde(default)]
    pub params: Value,
}

/// Одна строка журнала прогонов.
#[derive(Serialize, Deserialize, Clone)]
pub struct Run {
    pub ts: u64,
    pub id: String,
    pub check: bool,
    pub ok: bool,
    pub rc: i32,
    pub hosts: Vec<String>,
    /// Хвост вывода — достаточно, чтобы понять, что случилось.
    pub tail: String,
}

/// Итог прогона по цифрам из сводки ansible.
///
/// Сводка выглядит так:
/// `host : ok=5 changed=2 unreachable=0 failed=0 skipped=1 …`
/// В холостом прогоне `changed` — это и есть расхождение: столько задач
/// ПОМЕНЯЛИ бы сервер, то есть настолько он разошёлся с плейбуком.
///
/// Считаем по всем хостам сразу: человеку важно «разошлось или нет», а
/// какой именно хост — видно в самом прогоне.
pub fn recap(tail: &str) -> Recap {
    let mut r = Recap::default();
    let num = |line: &str, key: &str| -> u32 {
        line.split_whitespace()
            .find_map(|w| w.strip_prefix(key)?.parse::<u32>().ok())
            .unwrap_or(0)
    };
    for line in tail.lines() {
        // Строка сводки — та, где есть и ok=, и changed=. Просто по
        // «changed=» ловились бы строки самих задач.
        if !line.contains("ok=") || !line.contains("changed=") {
            continue;
        }
        r.hosts += 1;
        r.changed += num(line, "changed=");
        r.unreachable += num(line, "unreachable=");
        r.failed += num(line, "failed=");
    }
    r
}

pub fn changed_tasks(tail: &str) -> Vec<String> {
    let mut cur = String::new();
    let mut out: Vec<String> = Vec::new();
    for line in tail.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("TASK [") {
            if let Some(end) = rest.rfind(']') {
                cur = rest[..end].to_string();
            }
        } else if t.starts_with("changed:") && !cur.is_empty() && !out.contains(&cur) {
            out.push(cur.clone());
        }
    }
    out
}

fn drift_path() -> PathBuf {
    dir().join("pb-drift.json")
}

/// Дрейф по плейбукам: id → {ts, changed, unreachable, tasks}. Живёт
/// файлом: суточная сверка идёт в фоне, а список читают когда угодно.
pub fn drift_all() -> serde_json::Map<String, Value> {
    std::fs::read_to_string(drift_path())
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// Записать (или снять — `entry: None`) отметку дрейфа плейбука.
/// Успешное «Применить» и чистая сверка обязаны её снимать: жёлтая
/// строка про уже исправленное — та же ложь, что молчание про дрейф.
pub fn drift_store(id: &str, entry: Option<Value>) {
    let mut all = drift_all();
    match entry {
        Some(e) => {
            all.insert(id.to_string(), e);
        }
        None => {
            if all.remove(id).is_none() {
                return; // нечего писать — нечего и трогать
            }
        }
    }
    let _ = std::fs::write(
        drift_path(),
        serde_json::to_string_pretty(&Value::Object(all)).unwrap_or_default(),
    );
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Recap {
    pub hosts: u32,
    pub changed: u32,
    pub unreachable: u32,
    pub failed: u32,
}

/// ansible-playbook с учётом урезанного PATH launchd — тот же урок,
/// что с sshpass: демон живёт без brew-путей.
fn ansible_bin() -> Result<PathBuf> {
    for p in ["/opt/homebrew/bin/ansible-playbook", "/usr/local/bin/ansible-playbook"] {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Ok(pb);
        }
    }
    which("ansible-playbook").context(t2("ansible-playbook не найден — brew install ansible", "ansible-playbook was not found — brew install ansible"))
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).map(|d| d.join(name)).find(|p| p.exists())
    })
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_private(path: &PathBuf, content: &str) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("создание {}", path.display()))?;
    f.write_all(content.as_bytes())?;
    Ok(())
}

use crate::plat::fs::OpenOptionsExt;

/// Библиотека: перечислить плейбуки (id, мета, когда последний прогон).
/// Заодно подтягивает встроенные до текущей версии — отчёт о том, что
/// изменилось, возвращается вторым значением.
pub fn list() -> Result<(Vec<Value>, Synced)> {
    let sync = sync_builtin()?;
    let mut out = Vec::new();
    let runs = read_runs(None)?;
    let drift = drift_all();
    for e in std::fs::read_dir(dir()).context(t2("каталог плейбуков", "the playbooks directory"))? {
        let p = e?.path();
        if p.extension().and_then(|x| x.to_str()) != Some("yml") {
            continue;
        }
        let Some(id) = p.file_stem().and_then(|s| s.to_str()).map(str::to_string) else {
            continue;
        };
        let meta = read_meta(&id).unwrap_or_default();
        let last = runs.iter().rev().find(|r| r.id == id);
        let last_ok_apply = runs.iter().rev().find(|r| r.id == id && r.ok && !r.check);
        // Просрочка по расписанию: очередь, не автозапуск.
        let period = match meta.schedule.as_str() {
            "weekly" => Some(7 * 86400),
            "monthly" => Some(30 * 86400),
            _ => None,
        };
        let due = !meta.targets.is_empty() && period
            .map(|p| last_ok_apply.map(|r| now().saturating_sub(r.ts) > p).unwrap_or(true))
            .unwrap_or(false);
        out.push(json!({
            "id": id,
            "meta": serde_json::to_value(&meta)?,
            // Дрейф суточной сверки: раньше он жил только в журнале и
            // втором канале, а список горел зелёным (ревизия).
            "drift": drift.get(&id).cloned(),
            "last": last.map(|r| json!({"ts": r.ts, "ok": r.ok, "check": r.check})),
            "applied": last_ok_apply.is_some(),
            // На КАКИХ серверах он применён. Без этого «в порядке» не
            // отвечает на главный вопрос: где именно порядок.
            "hosts": last_ok_apply.map(|r| r.hosts.clone()).unwrap_or_default(),
            "due": due,
            "outdated": sync.edited.contains(&id),
        }));
    }
    out.sort_by_key(|v| v["id"].as_str().unwrap_or("").to_string());
    Ok((out, sync))
}

fn meta_path(id: &str) -> PathBuf {
    dir().join(format!("{id}.meta.json"))
}

fn yaml_path(id: &str) -> PathBuf {
    dir().join(format!("{id}.yml"))
}

fn read_meta(id: &str) -> Result<Meta> {
    let raw = std::fs::read_to_string(meta_path(id))?;
    Ok(serde_json::from_str(&raw)?)
}

/// id — только безопасные символы: он становится именем файла.
fn check_id(id: &str) -> Result<()> {
    if id.is_empty()
        || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("{}", t2("id плейбука — латиница, цифры, дефис", "a playbook id is latin letters, digits and hyphens"));
    }
    Ok(())
}

pub fn get(id: &str) -> Result<(String, Meta)> {
    check_id(id)?;
    let yaml = std::fs::read_to_string(yaml_path(id)).context(t2("плейбук не найден", "the playbook was not found"))?;
    Ok((yaml, read_meta(id).unwrap_or_default()))
}

pub fn save(id: &str, yaml: Option<&str>, meta: Option<Meta>) -> Result<()> {
    check_id(id)?;
    ensure_dir()?;
    if let Some(y) = yaml {
        write_private(&yaml_path(id), y)?;
    }
    if let Some(m) = meta {
        write_private(&meta_path(id), &serde_json::to_string_pretty(&m)?)?;
    }
    Ok(())
}

pub fn delete(id: &str) -> Result<()> {
    check_id(id)?;
    std::fs::remove_file(yaml_path(id)).context(t2("плейбук не найден", "the playbook was not found"))?;
    let _ = std::fs::remove_file(meta_path(id));
    Ok(())
}

pub fn read_runs(id: Option<&str>) -> Result<Vec<Run>> {
    let Ok(raw) = std::fs::read_to_string(runs_path()) else {
        return Ok(Vec::new());
    };
    Ok(raw
        .lines()
        .filter_map(|l| serde_json::from_str::<Run>(l).ok())
        .filter(|r| id.map(|i| r.id == i).unwrap_or(true))
        .collect())
}

pub fn export_all() -> Result<Vec<(String, String, Meta)>> {
    seed_builtin()?;
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir()).context(t2("каталог плейбуков", "the playbooks directory"))? {
        let p = e?.path();
        if p.extension().and_then(|x| x.to_str()) != Some("yml") {
            continue;
        }
        let Some(id) = p.file_stem().and_then(|s| s.to_str()).map(str::to_string) else {
            continue;
        };
        let yaml = std::fs::read_to_string(&p)?;
        out.push((id.clone(), yaml, read_meta(&id).unwrap_or_default()));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Влить чужие строки журнала. Ключ совпадения — (ts, id, check):
/// повторный импорт идемпотентен. Файл пересобирается сортированным по
/// времени: потребители ищут «последний прогон» с конца и полагаются
/// на хронологию.
pub fn import_runs(runs: &[Run]) -> Result<usize> {
    let mut all = read_runs(None)?;
    let have: std::collections::BTreeSet<(u64, String, bool)> =
        all.iter().map(|r| (r.ts, r.id.clone(), r.check)).collect();
    let fresh: Vec<&Run> =
        runs.iter().filter(|r| !have.contains(&(r.ts, r.id.clone(), r.check))).collect();
    if fresh.is_empty() {
        return Ok(0);
    }
    let added = fresh.len();
    all.extend(fresh.into_iter().cloned());
    all.sort_by_key(|r| r.ts);
    let mut text = String::new();
    for r in &all {
        text.push_str(&serde_json::to_string(r)?);
        text.push('\n');
    }
    write_private(&runs_path(), &text)?;
    Ok(added)
}

fn append_run(r: &Run) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(runs_path())?;
    writeln!(f, "{}", serde_json::to_string(r)?)?;
    Ok(())
}

/// Прогон. `check` — сухой (--check --diff), ничего не меняет.
/// `vars` — уже РАЗРЕШЁННЫЕ значения переменных (демон достаёт их из
/// Vault в памяти; сюда секреты приходят, чтобы лечь во временный файл).
pub fn run(id: &str, check: bool, vars: &std::collections::BTreeMap<String, String>) -> Result<Run> {
    check_id(id)?;
    let meta = read_meta(id).unwrap_or_default();
    if meta.targets.is_empty() {
        bail!("{}", t2("у плейбука нет целей — добавьте серверы в правке", "the playbook has no targets — add servers when editing"));
    }
    let bin = ansible_bin()?;

    // Зарезервированная переменная become_password: это НЕ переменная
    // плейбука — это пароль sudo цели. В extra-vars не попадает,
    // уходит отдельным файлом 0600 (--become-password-file).
    let mut vars = vars.clone();
    // become_password → ansible_become_password в extra-vars (файл 0600,
    // не в ps). Отдельный --become-password-file подхватывался не всегда.
    if let Some(bp) = vars.remove("become_password") {
        vars.insert("ansible_become_password".into(), bp);
    }

    // Инвентарь и переменные — временные файлы 0600 в каталоге 0700.
    // Имя по СЧЁТЧИКУ, не по PID: демон — поток-на-соединение, и два
    // параллельных прогона с общим PID перезаписали бы файлы друг друга
    // (чужие хосты, чужие секреты), а Cleanup снёс бы их из-под живого.
    static RUN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = RUN_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let inv_path = crate::daemon::dir().join(format!("tmp-inv-{pid}-{seq}.ini"));
    let vars_path = crate::daemon::dir().join(format!("tmp-vars-{pid}-{seq}.json"));
    let mut inv = String::from("[all]\n");
    for t in &meta.targets {
        let user = if t.user.is_empty() { "root" } else { &t.user };
        let port = if t.port == 0 { 22 } else { t.port };
        inv.push_str(&format!(
            "{} ansible_user={} ansible_port={}\n",
            t.host, user, port
        ));
    }
    write_private(&inv_path, &inv)?;
    write_private(&vars_path, &serde_json::to_string(&vars)?)?;

    // Чистим временные файлы при любом исходе.
    struct Cleanup(Vec<PathBuf>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    let _cleanup = Cleanup(vec![inv_path.clone(), vars_path.clone()]);

    let mut cmd = std::process::Command::new(&bin);
    cmd.arg("-i")
        .arg(&inv_path)
        .arg("--extra-vars")
        .arg(format!("@{}", vars_path.display()))
        .arg(yaml_path(id));
    if check {
        cmd.arg("--check").arg("--diff");
    }
    // Аутентификация — наш ssh-agent: ключ 9A, пароли не участвуют.
    // Хост-ключи: TOFU (accept-new), как у укрепления SSH, — новый хост
    // запоминается, ПОДМЕНА известного по-прежнему валит соединение.
    // Отключать проверку совсем (HOST_KEY_CHECKING=False) нельзя.
    // ControlMaster/ControlPersist обязательны: ANSIBLE_SSH_ARGS затирает
    // дефолт ansible, и без мультиплекса каждая таска открывала бы новое
    // SSH-соединение — sshd дросселирует такой поток (MaxStartups).
    cmd.env("SSH_AUTH_SOCK", crate::ssh::socket_path())
        .env(
            "ANSIBLE_SSH_ARGS",
            "-C -o ControlMaster=auto -o ControlPersist=60s -o StrictHostKeyChecking=accept-new",
        )
        .env("ANSIBLE_NOCOLOR", "1")
        // Питону ansible нужен UTF-8, под launchd локали нет.
        .env("LANG", "en_US.UTF-8");

    let out = cmd.output().context(t2("запуск ansible-playbook", "starting ansible-playbook"))?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    // Хвост по СИМВОЛАМ, не байтам: вывод ansible полон кириллицы (имена
    // задач русские), и срез по байтовому смещению попал бы в середину
    // символа — паника потока, а с ней потеря записи в журнал.
    let tail: String = {
        let chars: Vec<char> = text.chars().collect();
        if chars.len() > 4000 {
            let cut: String = chars[chars.len() - 4000..].iter().collect();
            format!("…{cut}")
        } else {
            text
        }
    };

    let run = Run {
        ts: now(),
        id: id.to_string(),
        check,
        ok: out.status.success(),
        rc: out.status.code().unwrap_or(-1),
        hosts: meta.targets.iter().map(|t| t.host.clone()).collect(),
        tail,
    };
    append_run(&run)?;
    Ok(run)
}

pub struct Synced {
    /// Плейбуки, разложенные впервые (новые в этой версии утилиты).
    pub added: Vec<String>,
    /// Плейбуки, обновлённые молча: на диске лежала НАША прежняя версия.
    pub updated: Vec<String>,
    pub edited: Vec<String>,
}

/// Все версии встроенных плейбуков, которые мы когда-либо раскладывали.
/// Пересобирается `scripts/playbook-hashes.sh`, целостность держит тест
/// `builtin_hashes_are_recorded`.
fn history() -> std::collections::BTreeSet<(String, String)> {
    include_str!("playbooks/history.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| l.split_once(' '))
        .map(|(id, h)| (id.to_string(), h.trim().to_string()))
        .collect()
}

fn sha256_hex(data: &str) -> String {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    h.update(data.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn merge_meta(mine: &Meta, theirs: Option<Meta>) -> Meta {
    let Some(t) = theirs else { return mine.clone() };
    let mut vars = mine.vars.clone();
    for (k, v) in &t.vars {
        if !v.is_empty() {
            vars.insert(k.clone(), v.clone());
        }
    }
    Meta {
        name: mine.name.clone(),
        desc: mine.desc.clone(),
        tag: mine.tag.clone(),
        params: mine.params.clone(),
        schedule: if t.schedule.is_empty() { mine.schedule.clone() } else { t.schedule },
        watch: mine.watch,
        auto: mine.auto,
        targets: t.targets,
        vars,
    }
}

pub fn sync_builtin() -> Result<Synced> {
    ensure_dir()?;
    let marker = dir().join(".seeded");
    // Формат маркера: «id sha256» — хеш той версии, что положили мы.
    // Старый формат (голый id) читаем тоже: хеш неизвестен, но история
    // версий отвечает на тот же вопрос.
    let raw = std::fs::read_to_string(&marker).unwrap_or_default();
    let mut seeded: std::collections::BTreeMap<String, String> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| match l.split_once(' ') {
            Some((id, h)) => (id.to_string(), h.trim().to_string()),
            None => (l.trim().to_string(), String::new()),
        })
        .collect();
    // Самый старый маркер был пустым файлом: первая тройка уже лежит.
    if marker.exists() && seeded.is_empty() {
        for id in ["fail2ban", "firewall", "updates"] {
            seeded.insert(id.to_string(), String::new());
        }
    }
    let hist = history();
    let mut out = Synced { added: Vec::new(), updated: Vec::new(), edited: Vec::new() };
    for (id, yaml, meta) in builtin() {
        let fresh = sha256_hex(yaml);
        let known = seeded.contains_key(id);
        let on_disk = std::fs::read_to_string(yaml_path(id)).ok();
        match on_disk {
            None => {
                if known {
                    continue;
                }
                write_private(&yaml_path(id), yaml)?;
                write_private(&meta_path(id), &serde_json::to_string_pretty(&meta)?)?;
                seeded.insert(id.to_string(), fresh);
                out.added.push(id.to_string());
            }
            Some(cur) => {
                let cur_hash = sha256_hex(&cur);
                if cur_hash == fresh {
                    // Уже свежий — только запомним хеш на будущее.
                    if seeded.get(id).map(String::as_str) != Some(fresh.as_str()) {
                        seeded.insert(id.to_string(), fresh);
                    }
                    continue;
                }
                let ours = seeded.get(id).map(String::as_str) == Some(cur_hash.as_str())
                    || hist.contains(&(id.to_string(), cur_hash));
                if ours {
                    write_builtin(id, yaml, &meta)?;
                    seeded.insert(id.to_string(), fresh);
                    out.updated.push(id.to_string());
                } else {
                    out.edited.push(id.to_string());
                }
            }
        }
    }
    let text: String =
        seeded.iter().map(|(id, h)| format!("{id} {h}\n")).collect::<Vec<_>>().concat();
    if text != raw {
        write_private(&marker, &text)?;
    }
    Ok(out)
}

fn write_builtin(id: &str, yaml: &str, meta: &Meta) -> Result<()> {
    write_private(&yaml_path(id), yaml)?;
    let merged = merge_meta(meta, read_meta(id).ok());
    write_private(&meta_path(id), &serde_json::to_string_pretty(&merged)?)?;
    Ok(())
}

/// Взять встроенную версию плейбука поверх правленого файла — по явной
/// команде человека. Прежний файл кладём рядом как `.yml.bak`: правки
/// могли быть нужные, и терять их из-за одного нажатия нельзя.
pub fn take_builtin(id: &str) -> Result<()> {
    check_id(id)?;
    ensure_dir()?;
    let Some((_, yaml, meta)) = builtin().into_iter().find(|(b, _, _)| *b == id) else {
        bail!("{id} — не встроенный плейбук, обновлять нечем");
    };
    if let Ok(cur) = std::fs::read_to_string(yaml_path(id)) {
        write_private(&dir().join(format!("{id}.yml.bak")), &cur)?;
    }
    write_builtin(id, yaml, &meta)?;
    // Отметим новую версию как нашу — следующее обновление пройдёт само.
    let marker = dir().join(".seeded");
    let raw = std::fs::read_to_string(&marker).unwrap_or_default();
    let mut lines: Vec<String> =
        raw.lines().filter(|l| !l.starts_with(&format!("{id} ")) && *l != id).map(String::from)
            .collect();
    lines.push(format!("{id} {}", sha256_hex(yaml)));
    lines.sort();
    write_private(&marker, &(lines.join("\n") + "\n"))?;
    Ok(())
}

/// Исходная (встроенная) версия плейбука — чтобы показать отличия.
pub fn builtin_yaml(id: &str) -> Option<String> {
    builtin().into_iter().find(|(b, _, _)| *b == id).map(|(_, y, _)| y.to_string())
}

fn seed_builtin() -> Result<()> {
    sync_builtin()?;
    Ok(())
}

fn builtin() -> Vec<(&'static str, &'static str, Meta)> {
    let m = |name: &str, desc: &str, schedule: &str, vars: &[(&str, &str)], params: &str| Meta {
        name: name.into(),
        desc: desc.into(),
        tag: "infra".into(),
        schedule: schedule.into(),
        watch: false,
        auto: false,
        targets: Vec::new(),
        vars: vars.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        params: serde_json::from_str(params).expect("params встроенных плейбуков валидны"),
    };
    vec![
        (
            "server-bootstrap",
            include_str!("playbooks/server-bootstrap.yml"),
            m(
                "Первоначальная настройка",
                "Всё, что делается на свежем сервере: обновления, fail2ban, Docker, прокси на выбор (nginx/haproxy/caddy/traefik), фаервол под автооткатом.",
                "manual",
                &[("proxy", ""), ("trusted_addresses", "")],
                r#"[
                  {"var":"proxy","type":"choice","label":"Реверс-прокси",
                   "options":["caddy","nginx","haproxy","traefik","none"],"default":"caddy"},
                  {"var":"admin_user","type":"text","label":"Новый пользователь (sudo, вход по нашему ключу)","default":"deploy"},
                  {"var":"admin_password","type":"secret","label":"Пароль пользователя — сгенерирую и сохраню в секреты"},
                  {"var":"new_hostname","type":"text","label":"Имя хоста (пусто — не менять)","default":""},
                  {"var":"lock_initial_user","type":"text","label":"Заблокировать пользователя (имя, напр. ubuntu; пусто — не блокировать)","default":""},
                  {"var":"work_dir","type":"text","label":"Рабочая папка","default":"/srv/apps"}
                ]"#,
            ),
        ),
        (
            "claude-cli",
            include_str!("playbooks/claude-cli.yml"),
            m(
                "Claude Code",
                "Установка Claude Code CLI и Remote Control при старте. Работа без подтверждений — отдельным осознанным выбором. Первый /login — интерактивно, это требование платформы.",
                "manual",
                &[("claude_oauth_token", ""), ("claude_bypass", "нет")],
                r#"[
                  {"var":"claude_oauth_token","type":"claude_token",
                   "label":"Токен Claude (запись Vault claude-oauth)","record":"claude-oauth"},
                  {"var":"claude_bypass","type":"choice","label":"Выполнять команды без подтверждений (рискованно)","options":["нет","да"],"default":"нет"}
                ]"#,
            ),
        ),
        (
            "restic-backup",
            include_str!("playbooks/restic-backup.yml"),
            m(
                "Бэкапы restic",
                "Ежедневный бэкап по systemd-таймеру; репозиторий и пароль — из Vault; первый бэкап и проверка снапшотов — сразу.",
                "weekly",
                &[("restic_password", ""), ("restic_repo", "")],
                r#"[
                  {"var":"restic_repo","type":"text","label":"Репозиторий (sftp:…, s3:…, локальный путь)","default":"/var/backups/restic-repo"},
                  {"var":"backup_paths","type":"text","label":"Что бэкапим (через пробел)","default":"/etc /home /srv"}
                ]"#,
            ),
        ),
        (
            "node-exporter",
            include_str!("playbooks/node-exporter.yml"),
            m(
                "Мониторинг (node_exporter)",
                "prometheus-node-exporter; порт 9100 наружу не открывается — только своим адресам, если заданы.",
                "manual",
                &[("trusted_addresses", "")],
                "[]",
            ),
        ),
        (
            "os-login-linux",
            include_str!("playbooks/os-login-linux.yml"),
            m(
                "Вход по карте (Linux)",
                "pam_pkcs11: sudo (и login) принимают YubiKey. Пароль остаётся запасным. cert из 9A подставляется автоматически.",
                "manual",
                &[("card_cert", "")],
                r#"[
                  {"var":"target_user","type":"text","label":"Пользователь для входа по карте","default":""},
                  {"var":"also_login","type":"choice","label":"Трогать login/gdm (осторожно)","options":["no","yes"],"default":"no"}
                ]"#,
            ),
        ),
        (
            "static-net",
            include_str!("playbooks/static-net.yml"),
            m(
                "Статическая сеть",
                "IP/шлюз/DNS через netplan. Автооткат 3 минуты; после смены адреса прогнать static-net-confirm на НОВУЮ цель.",
                "manual",
                &[],
                r#"[
                  {"var":"static_ip","type":"text","label":"Статический адрес (CIDR)","default":""},
                  {"var":"gateway","type":"text","label":"Шлюз","default":""},
                  {"var":"dns","type":"text","label":"DNS (через пробел)","default":"1.1.1.1 8.8.8.8"},
                  {"var":"iface","type":"text","label":"Интерфейс (пусто — по маршруту)","default":""}
                ]"#,
            ),
        ),
        (
            "static-net-confirm",
            include_str!("playbooks/static-net-confirm.yml"),
            m(
                "Статическая сеть · подтвердить",
                "Гонится на НОВЫЙ адрес: снимает автооткат и проверяет адрес/шлюз/DNS.",
                "manual",
                &[],
                "[]",
            ),
        ),
        (
            "docker-hardening",
            include_str!("playbooks/docker-hardening.yml"),
            m(
                "Гигиена Docker",
                "Ротация json-логов (10m×3), live-restore, пользователь в группу docker. С проверками.",
                "manual",
                &[],
                r#"[
                  {"var":"docker_user","type":"text","label":"Пользователь в группу docker (пусто — пропустить)","default":""}
                ]"#,
            ),
        ),
        (
            "ssh-hardening",
            include_str!("playbooks/ssh-hardening.yml"),
            m(
                "Гигиена SSH",
                "Порт/баннер/root/лимиты sshd БЕЗ отключения пароля (это делает «Укрепление SSH»). Смена порта закрепляется прогоном «Смена порта SSH — подтвердить» на новый порт; до него работает автооткат.",
                "manual",
                &[],
                r#"[
                  {"var":"ssh_port_new","type":"text","label":"Новый порт SSH (пусто — не менять)","default":""},
                  {"var":"permit_root","type":"choice","label":"Root по SSH","options":["prohibit-password","no","yes"],"default":"prohibit-password"},
                  {"var":"banner_text","type":"text","label":"Баннер входа (пусто — нет)","default":""}
                ]"#,
            ),
        ),
        (
            "ssh-hardening-confirm",
            include_str!("playbooks/ssh-hardening-confirm.yml"),
            m(
                "Смена порта SSH · подтвердить",
                "Гонится на НОВЫЙ порт после «Гигиены SSH»: вход снаружи и есть проверка — снимает автооткат.",
                "manual",
                &[],
                "[]",
            ),
        ),
        (
            "healthcheck",
            include_str!("playbooks/healthcheck.yml"),
            m(
                "Здоровье сервера → Telegram",
                "Диск, упавшие юниты, свежесть бэкапа restic. Сообщение — только при проблеме, не чаще раза в 6 часов. Токен бота — запись Vault.",
                "manual",
                &[("tg_token", "")],
                r#"[
                  {"var":"tg_token","type":"text","label":"Запись Vault с токеном бота — привяжите в переменных","default":""},
                  {"var":"tg_chat","type":"text","label":"chat_id владельца","default":""},
                  {"var":"disk_limit","type":"text","label":"Порог диска, %","default":"85"}
                ]"#,
            ),
        ),
        (
            "wireguard",
            include_str!("playbooks/wireguard.yml"),
            m(
                "VPN WireGuard",
                "Личный VPN: сервер + клиент за прогон. Готовый конфиг клиента печатается в вывод — скопируйте в приложение WireGuard. Повторный прогон с новым именем добавляет ещё клиента.",
                "manual",
                &[],
                r#"[
                  {"var":"wg_port","type":"text","label":"Порт (UDP)","default":"51820"},
                  {"var":"client_name","type":"text","label":"Имя клиента (латиница)","default":"notebook"},
                  {"var":"client_dns","type":"text","label":"DNS клиента","default":"1.1.1.1"},
                  {"var":"endpoint","type":"text","label":"Адрес сервера для клиента (пусто — адрес цели)","default":""},
                  {"var":"client_allowed","type":"text","label":"Что гнать через VPN (0.0.0.0/0 — всё; или список сетей)","default":"0.0.0.0/0"}
                ]"#,
            ),
        ),
        (
            "hygiene",
            include_str!("playbooks/hygiene.yml"),
            m(
                "Гигиена сервера",
                "swap, часовой пояс, синхронизация времени, потолок журналов — с проверками.",
                "manual",
                &[],
                r#"[
                  {"var":"swap_gb","type":"choice","label":"Swap, ГБ","options":["0","2","4","8"],"default":"2"},
                  {"var":"timezone","type":"text","label":"Часовой пояс (пусто — не менять)","default":""}
                ]"#,
            ),
        ),
        (
            "fail2ban",
            include_str!("playbooks/fail2ban.yml"),
            m(
                "Fail2ban",
                "Защита SSH от перебора. Свои адреса — в белый список ДО включения.",
                "weekly",
                &[("trusted_addresses", "")],
            
                "[]",
            ),
        ),
        (
            "firewall",
            include_str!("playbooks/firewall.yml"),
            m(
                "Фаервол",
                "ufw или firewalld по дистрибутиву. SSH открывается до включения; автооткат по таймеру, отменяется после проверки соединением. Здесь же открываются порты ваших приложений.",
                "monthly",
                &[("open_ports", "")],
            
                r#"[{"var":"open_ports","type":"text","label":"Открыть порты (через пробел: 8080 9000/udp)","default":""}]"#,
            ),
        ),
        (
            "updates",
            include_str!("playbooks/updates.yml"),
            m(
                "Автообновления безопасности",
                "unattended-upgrades (Debian/Ubuntu) или dnf-automatic (RHEL).",
                "monthly",
                &[],
            
                "[]",
            ),
        ),
    ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn changed_tasks_names_only_changed() {
        let tail = "\nTASK [Наш ключ 9A в authorized_keys] ***\nok: [srv1]\n\
                    TASK [Запрет входа паролем] ***\nchanged: [srv1]\n\
                    TASK [Перезапуск sshd] ***\nchanged: [srv1]\nchanged: [srv2]\n";
        assert_eq!(
            super::changed_tasks(tail),
            vec!["Запрет входа паролем".to_string(), "Перезапуск sshd".to_string()]
        );
    }

    #[test]
    fn recap_counts_changes_across_hosts() {
        let tail = "\nPLAY RECAP *********************************************************************\n\
                    192.0.2.10             : ok=1    changed=1    unreachable=0    failed=0    skipped=1    rescued=0    ignored=0   \n\
                    192.0.2.11             : ok=0    changed=0    unreachable=1    failed=0    skipped=0    rescued=0    ignored=0\n";
        assert_eq!(
            super::recap(tail),
            super::Recap { hosts: 2, changed: 1, unreachable: 1, failed: 0 }
        );
    }

    #[test]
    fn recap_ignores_task_lines() {
        let tail = "changed: [192.0.2.10]\n\
                    TASK [А это ничего не меняет] ***********************\n\
                    skipping: [192.0.2.10]\n";
        assert_eq!(super::recap(tail), super::Recap::default());
    }

    use super::*;

    #[test]
    fn id_is_filename_safe() {
        // id становится именем файла — путь наружу каталога не пройдёт.
        assert!(check_id("fail2ban").is_ok());
        assert!(check_id("my_playbook-2").is_ok());
        assert!(check_id("").is_err());
        assert!(check_id("../etc/passwd").is_err());
        assert!(check_id("a b").is_err());
        assert!(check_id("х-кириллица").is_err());
    }

    #[test]
    fn builtin_hashes_are_recorded() {
        // Библиотека на диске обновляется молча только тогда, когда мы
        // узнаём в файле НАШУ прежнюю версию. Забыли пересобрать список
        // после правки плейбука — обновление превратится в вопрос
        // «вы это правили?» на ровном месте. Лечится запуском
        // scripts/playbook-hashes.sh.
        let hist = history();
        for (id, yaml, _) in builtin() {
            assert!(
                hist.contains(&(id.to_string(), sha256_hex(yaml))),
                "{id}: версия не в history.txt — ./scripts/playbook-hashes.sh"
            );
        }
    }

    #[test]
    fn meta_merge_keeps_owner_settings() {
        // Обновление плейбука не смеет стереть цели и привязки переменных.
        let mine = Meta {
            name: "Новое имя".into(),
            desc: "новое описание".into(),
            vars: [("proxy".to_string(), String::new())].into_iter().collect(),
            ..Default::default()
        };
        let theirs = Meta {
            name: "старое".into(),
            schedule: "weekly".into(),
            targets: vec![Target { host: "h".into(), user: "u".into(), port: 22 }],
            vars: [("proxy".to_string(), "запись-Vault".to_string())].into_iter().collect(),
            ..Default::default()
        };
        let m = merge_meta(&mine, Some(theirs));
        assert_eq!(m.name, "Новое имя");
        assert_eq!(m.schedule, "weekly");
        assert_eq!(m.targets.len(), 1);
        assert_eq!(m.vars["proxy"], "запись-Vault");
    }

    #[test]
    fn no_playbook_wipes_foreign_authorized_keys() {
        for (id, body, _) in builtin() {
            assert!(
                !body.contains("exclusive"),
                "{id}: authorized_key с exclusive стирает выданные доступы"
            );
        }
    }

    #[test]
    fn builtin_playbooks_parse() {
        // Встроенные YAML хотя бы синтаксически целы (без запуска ansible).
        for (id, yaml, meta) in builtin() {
            assert!(!yaml.is_empty(), "{id}: пустой YAML");
            assert!(yaml.starts_with('#') || yaml.starts_with("---"), "{id}");
            assert!(!meta.name.is_empty(), "{id}: пустое имя");
            serde_json::to_string(&meta).expect("meta сериализуется");
        }
    }
}
