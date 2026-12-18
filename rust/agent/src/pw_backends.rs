//! Смена пароля на стороне сервиса — по видам (волна 5C).
//!
//! Вид выбирается на вход карточки: Linux (chpasswd по SSH), PostgreSQL
//! (роль: ALTER ROLE через SSH от имени postgres или напрямую своим
//! входом), Forgejo/Gitea (API с токеном администратора), Proxmox VE (API
//! `PUT /access/password` своим входом) и Windows (ADSI по WinRM).
//!
//! Общие правила для всех видов:
//! * пароль НИКОГДА не идёт в аргументы процесса — их видно в `ps` всем
//!   пользователям машины. Только stdin (sshpass/psql/curl `-K -`/python)
//!   или окружение своего же процесса (SSHPASS, PGPASSWORD — как и раньше);
//! * PostgreSQL получает не пароль, а готовый SCRAM-хеш: в журнал сервера
//!   при `log_statement=ddl` уходит только он;
//! * проверка честная — свежим входом НОВЫМ паролем; «отказ» считаем
//!   только по однозначному ответу (неверный пароль), остальное — «не
//!   проверить». Вывод, что делать дальше, — в [`next_step`].
//!
//! Здесь нет Vault и нет службы: только команды, их разбор и сеть. Это
//! держит правки волны отдельно от `daemon.rs` и даёт тесты без сети.

use crate::daemon::t2;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Где менять пароль.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Backend {
    Linux,
    Postgres,
    Forgejo,
    Proxmox,
    Windows,
}

impl Backend {
    pub const ALL: [Backend; 5] = [Backend::Linux, Backend::Postgres, Backend::Forgejo, Backend::Proxmox, Backend::Windows];

    pub fn id(self) -> &'static str {
        match self {
            Backend::Linux => "linux",
            Backend::Postgres => "postgres",
            Backend::Forgejo => "forgejo",
            Backend::Proxmox => "proxmox",
            Backend::Windows => "windows",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Backend::Linux => "Linux",
            Backend::Postgres => "PostgreSQL",
            Backend::Forgejo => "Forgejo",
            Backend::Proxmox => "Proxmox",
            Backend::Windows => "Windows",
        }
    }

    /// Синонимы — чтобы агент не спотыкался о «pg» или «gitea».
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "linux" | "chpasswd" | "ssh" => Some(Backend::Linux),
            "postgres" | "postgresql" | "pg" => Some(Backend::Postgres),
            "forgejo" | "gitea" => Some(Backend::Forgejo),
            "proxmox" | "pve" => Some(Backend::Proxmox),
            "windows" | "win" | "winrm" => Some(Backend::Windows),
            _ => None,
        }
    }

    /// Предел длины: у Proxmox поле пароля — до 64 знаков, у Windows — до
    /// 127 (net user / ADSI). Длиннее — отказ сервиса уже ПОСЛЕ начала
    /// смены; лучше сказать до неё.
    pub fn max_len(self) -> usize {
        match self {
            Backend::Proxmox => 64,
            Backend::Windows => 127,
            _ => 128,
        }
    }
}

/// Годится ли пароль этому виду. Перевод строки и прочее управляющее
/// ломает построчные протоколы (chpasswd, `read -r`, stdin PowerShell);
/// SCRAM без SASLprep честен только на ASCII — генератор и даёт ASCII.
pub fn fits(b: Backend, pw: &str) -> Result<(), String> {
    let n = pw.chars().count();
    if n < 8 || n > b.max_len() {
        return Err(crate::f2!("для {} пароль — от 8 до {} знаков, а не {}",
            "{} needs a password of 8..{} characters, not {}", b.title(), b.max_len(), n));
    }
    if !pw.chars().all(|c| c.is_ascii_graphic()) {
        return Err(crate::f2!("для {} пароль — только видимые латинские знаки, без пробелов",
            "{} needs a password of visible Latin characters without spaces", b.title()));
    }
    Ok(())
}

// ── распознавание вида ───────────────────────────────────────────────────

/// Что известно о входе — без секретов.
pub struct Hint<'a> {
    /// Вид входа карточки: web | ssh | rdp | smb | db | token …
    pub kind: &'a str,
    pub addr: &'a str,
    pub user: &'a str,
    /// Имя карточки, назначение входа, категория — одной строкой.
    pub words: &'a str,
}

/// Узнать вид по входу — только по надёжным приметам. Ошибка тут дороже
/// вопроса: chpasswd на «db»-входе сменил бы пароль ОДНОИМЁННОЙ учётки
/// Linux, а не роли. Нет примет — None, и человек выбирает сам.
pub fn detect(h: &Hint) -> Option<Backend> {
    let kind = h.kind.trim().to_ascii_lowercase();
    let words = format!("{} {}", h.words, h.addr).to_ascii_lowercase();
    let port = split_addr(h.addr, 0).map(|(_, p)| p).unwrap_or(0);
    let scheme = h.addr.trim().to_ascii_lowercase();
    let user = h.user.to_ascii_lowercase();
    match kind.as_str() {
        "rdp" | "winrm" => Some(Backend::Windows),
        "db" | "postgres" | "pg" => {
            let pg = port == 5432 || scheme.starts_with("postgres://") || scheme.starts_with("postgresql://")
                || words.contains("postgres") || words.contains("pgsql");
            pg.then_some(Backend::Postgres)
        }
        "ssh" | "" => Some(Backend::Linux),
        "web" => {
            if port == 8006 || user.ends_with("@pve") || user.ends_with("@pam") || words.contains("proxmox") {
                Some(Backend::Proxmox)
            } else if words.contains("forgejo") || words.contains("gitea") {
                Some(Backend::Forgejo)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Хост и порт из адреса любого вида: схема, логин@, путь — отбрасываем.
pub fn split_addr(addr: &str, default_port: u16) -> Option<(String, u16)> {
    let mut a = addr.trim().replace('\\', "/");
    if let Some(i) = a.find("://") {
        a = a[i + 3..].to_string();
    }
    let a = a.trim_start_matches('/');
    let hp = a.split('/').next().unwrap_or("");
    let hp = hp.rsplit_once('@').map(|(_, h)| h).unwrap_or(hp);
    let (h, p) = match hp.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (h, p.parse().unwrap_or(default_port)),
        _ => (hp, default_port),
    };
    let h = h.trim_start_matches('[').trim_end_matches(']');
    if h.is_empty() { None } else { Some((h.to_string(), p)) }
}

/// Адрес из своей сети. Только для них пускаем самоподписанный
/// сертификат: на публичном адресе это пароль тому, кто встал посередине
/// (то же правило, что у xfloat_web).
pub fn local_host(host: &str) -> bool {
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

// ── исход проверки и что делать дальше ───────────────────────────────────

/// Ответ свежего входа паролем.
#[derive(Clone, Debug, PartialEq)]
pub enum Check {
    /// Вход принят.
    Accepted,
    /// Однозначный отказ: «неверный пароль».
    Rejected,
    /// Проверить нечем (вход паролем закрыт, сеть, 2FA) — с причиной.
    Unknown(String),
}

/// Следующий шаг смены.
#[derive(Debug, PartialEq)]
pub enum Step {
    /// Закрепить новый. `verified` — проверено входом; иначе причина.
    Commit { verified: bool, note: String },
    /// Сервис остался на прежнем — откатить только Vault.
    VaultRevert,
    /// Новый не принят, прежний тоже: вернуть прежний на сервисе.
    ServerRollback,
}

/// Решение после смены. Правило одно: «не вышло» говорим, только когда
/// сервис ОДНОЗНАЧНО отверг новый. Иначе (вход паролем закрыт, 2FA,
/// trust в pg_hba) команда смены сказала «да» — закрепляем и честно
/// пишем, что не проверено. Сравнение с прежним отличает «не применилось»
/// (прежний всё ещё пускает) от «сломалось» (не пускает никакой).
///
/// `applied` — команда смены отчиталась успехом; `old_check` нужен,
/// только когда новый не принят или пускает всякий.
pub fn next_step(applied: bool, new_check: &Check, old_check: Option<&Check>) -> Step {
    match (applied, new_check) {
        // Отчёт об ошибке, но новый пускает: смена прошла, потерялся ответ.
        (_, Check::Accepted) if old_check == Some(&Check::Accepted) => Step::Commit {
            verified: false,
            note: t2("сервис пускает и прежним паролем — похоже, вход без проверки пароля",
                     "the service accepts the previous password too — it looks like logins skip the password check").into(),
        },
        (_, Check::Accepted) => Step::Commit { verified: true, note: String::new() },
        (false, _) => Step::VaultRevert,
        (true, Check::Unknown(why)) => Step::Commit { verified: false, note: why.clone() },
        (true, Check::Rejected) => match old_check {
            Some(Check::Accepted) => Step::VaultRevert,
            _ => Step::ServerRollback,
        },
    }
}

// ── экранирование ────────────────────────────────────────────────────────

/// Строка для sh в одинарных кавычках.
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Имя в SQL: двойные кавычки, внутренняя кавычка удваивается.
pub fn sql_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// Строковый литерал SQL (standard_conforming_strings = on с 9.1).
pub fn sql_lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Значение в кавычках для конфига curl (`-K -`). Перевод строки внутри
/// закрыл бы директиву, и остаток стал бы новой (output, upload-file) —
/// поэтому управляющие знаки экранируем или выбрасываем.
pub fn curl_q(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c.is_control() => {}
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

// ── PostgreSQL: SCRAM-хеш и команды ──────────────────────────────────────

/// SCRAM-SHA-256 «верификатор» пароля — то, что psql `\password` шлёт
/// серверу вместо пароля (RFC 5802/7677). Сервер принимает готовый хеш
/// как есть, а в журнал сервера и в pg_stat_activity попадает только он.
pub fn scram_verifier(pw: &str, salt: &[u8], iters: u32) -> String {
    use base64::Engine;
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    type H = Hmac<Sha256>;
    let mac = |key: &[u8], msg: &[u8]| -> [u8; 32] {
        let mut m = H::new_from_slice(key).expect("HMAC любой длины ключа");
        m.update(msg);
        m.finalize().into_bytes().into()
    };
    // PBKDF2-HMAC-SHA256, один блок: длина ключа = длине хеша.
    let mut s1 = salt.to_vec();
    s1.extend_from_slice(&1u32.to_be_bytes());
    let mut u = mac(pw.as_bytes(), &s1);
    let mut salted = u;
    for _ in 1..iters {
        u = mac(pw.as_bytes(), &u);
        for (a, b) in salted.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    let client = mac(&salted, b"Client Key");
    let stored = Sha256::digest(client);
    let server = mac(&salted, b"Server Key");
    let b = base64::engine::general_purpose::STANDARD;
    format!("SCRAM-SHA-256${iters}:{}${}:{}", b.encode(salt), b.encode(stored), b.encode(server))
}

/// Свежая соль и 4096 итераций — как у самого PostgreSQL.
pub fn scram_new(pw: &str) -> Zeroizing<String> {
    let mut salt = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);
    Zeroizing::new(scram_verifier(pw, &salt, 4096))
}

/// psql от имени postgres на хосте БД. root — через su, иначе sudo:
/// с паролем входа SSH первой строкой stdin (`-S`) или без него (`-n`,
/// NOPASSWD). `cd /tmp` — у postgres нет прав на домашний каталог root.
pub fn pg_as_postgres(ssh_user: &str, sudo_pw: bool) -> String {
    let psql = "cd /tmp && exec psql -X -A -t -q -v ON_ERROR_STOP=1 -d postgres";
    if ssh_user == "root" {
        format!("su postgres -s /bin/sh -c {}", sh_quote(psql))
    } else if sudo_pw {
        sudo_stdin("-u postgres ", &format!("sh -c {}", sh_quote(psql)))
    } else {
        format!("sudo -n -u postgres sh -c {}", sh_quote(psql))
    }
}

/// sudo с паролем первой строкой stdin. Если sudo пускает без пароля
/// (NOPASSWD), он эту строку НЕ читает — и пароль входа ушёл бы дальше,
/// в psql или chpasswd (а psql пишет ошибочный запрос в журнал сервера).
/// Поэтому сперва `sudo -n`: пускает — строку пароля съедаем сами.
pub fn sudo_stdin(as_user: &str, cmd: &str) -> String {
    format!("if sudo -n {as_user}true 2>/dev/null; then IFS= read -r _xf; exec sudo -n {as_user}{cmd}; \
             else exec sudo -S -p '' {as_user}{cmd}; fi")
}

/// Прочитать прежний хеш роли — для отката ровно в прежнее состояние,
/// даже если сохранённый в xFloat пароль был неверен.
pub fn pg_read_sql(role: &str) -> String {
    format!("SELECT 'XF:' || coalesce(rolpassword, '') FROM pg_authid WHERE rolname = {};\n", sql_lit(role))
}

/// Ответ на [`pg_read_sql`]: None — роли нет; Some("") — пароля не было.
pub fn pg_parse_read(out: &str) -> Option<String> {
    out.lines().find_map(|l| l.trim().strip_prefix("XF:").map(str::to_string))
}

/// ALTER ROLE с готовым хешем (`None` — снять пароль, как было до смены).
pub fn pg_alter_sql(role: &str, verifier: Option<&str>) -> String {
    match verifier.filter(|v| !v.is_empty()) {
        Some(v) => format!("ALTER ROLE {} WITH PASSWORD {};\n", sql_ident(role), sql_lit(v)),
        None => format!("ALTER ROLE {} WITH PASSWORD NULL;\n", sql_ident(role)),
    }
}

/// То же своим входом: менять свой пароль роль может и без прав
/// суперпользователя.
pub fn pg_alter_self_sql(verifier: &str) -> String {
    format!("ALTER ROLE CURRENT_USER WITH PASSWORD {};\n", sql_lit(verifier))
}

/// Проверка входа ролью на самом хосте БД. Пароль — первой строкой stdin
/// (`read -r`), в аргументы не идёт; `-w` — psql никогда не спрашивает.
pub fn pg_check_cmd(role: &str, port: u16) -> String {
    format!("IFS= read -r PGPASSWORD; export PGPASSWORD; \
             psql -X -A -t -w -h 127.0.0.1 -p {port} -U {} -d postgres -c 'SELECT 1' 2>&1; echo \"XF_RC=$?\"",
        sh_quote(role))
}

/// Разбор ответа psql на вход. «database does not exist» и «permission
/// denied for database» приходят ПОСЛЕ проверки пароля — вход принят.
pub fn pg_parse_check(out: &str) -> Check {
    if out.lines().any(|l| l.trim() == "1") {
        return Check::Accepted;
    }
    let low = out.to_lowercase();
    if low.contains("password authentication failed") {
        return Check::Rejected;
    }
    if low.contains("permission denied for database") || (low.contains("database") && low.contains("does not exist"))
        || low.contains("not permitted to log in") {
        return Check::Accepted;
    }
    let last = out.lines().map(str::trim).rfind(|l| !l.is_empty() && !l.starts_with("XF_RC=")).unwrap_or("");
    Check::Unknown(if last.is_empty() {
        t2("psql не ответил", "psql gave no answer").to_string()
    } else {
        format!("psql: {last}")
    })
}

// ── Forgejo/Gitea ────────────────────────────────────────────────────────

/// Корень сайта: схема (https, если адрес не говорит http://), хост, порт.
pub fn web_base(addr: &str, default_port: u16) -> Option<String> {
    let http = addr.trim().to_ascii_lowercase().starts_with("http://");
    let (h, p) = split_addr(addr, 0)?;
    let host = if h.contains(':') { format!("[{h}]") } else { h };
    let scheme = if http { "http" } else { "https" };
    Some(match (p, default_port) {
        (0, 0) => format!("{scheme}://{host}"),
        (0, d) => format!("{scheme}://{host}:{d}"),
        (p, _) => format!("{scheme}://{host}:{p}"),
    })
}

/// Имя пользователя для пути API: только безопасные знаки, иначе отказ —
/// «../» в имени ушло бы в чужой путь API.
pub fn fj_user_ok(u: &str) -> bool {
    !u.is_empty() && u.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) && !u.starts_with('.')
}

/// Из ответа `GET /api/v1/users/{u}` (токен администратора): логин входа
/// и источник. Источник ≠ 0 — внешний (LDAP, OAuth): пароль там не наш.
pub fn fj_parse_user(body: &str) -> Option<(String, i64)> {
    let v: Value = serde_json::from_str(body).ok()?;
    v.get("id")?;
    let login_name = v["login_name"].as_str().unwrap_or("").to_string();
    let source = v["source_id"].as_i64().unwrap_or(0);
    Some((login_name, source))
}

/// Тело `PATCH /api/v1/admin/users/{u}`. login_name и source_id старые
/// версии Gitea требуют обязательно — отдаём те, что уже стоят.
pub fn fj_edit_body(user: &str, login_name: &str, source_id: i64, pw: &str) -> Zeroizing<String> {
    let ln = if login_name.is_empty() { user } else { login_name };
    Zeroizing::new(json!({"login_name": ln, "source_id": source_id, "password": pw,
        "must_change_password": false}).to_string())
}

/// Вход паролем в API (`GET /api/v1/user`, basic). 401 — отказ, только
/// если сервис прямо говорит про пароль: при выключенном basic-входе или
/// 2FA тот же 401 приходит и на верный.
pub fn fj_check(status: u16, body: &str) -> Check {
    match status {
        200 => Check::Accepted,
        401 | 403 if body.to_lowercase().contains("password") => Check::Rejected,
        401 | 403 => Check::Unknown(t2("Forgejo не пускает паролем в API (2FA или вход паролем выключен)",
            "Forgejo does not accept passwords in the API (2FA or password login is off)").into()),
        0 => Check::Unknown(t2("Forgejo не ответил", "Forgejo did not answer").into()),
        s => Check::Unknown(format!("Forgejo: HTTP {s}")),
    }
}

// ── Proxmox VE ───────────────────────────────────────────────────────────

/// user@realm; без realm — PAM (так root и входит в веб-панель).
pub fn pve_userid(user: &str) -> String {
    let u = user.trim();
    if u.contains('@') { u.to_string() } else { format!("{u}@pam") }
}

/// Тикет из ответа `POST /access/ticket`: (тикет, CSRF, нужна ли 2FA).
pub fn pve_ticket(body: &str) -> Option<(Zeroizing<String>, String, bool)> {
    let v: Value = serde_json::from_str(body).ok()?;
    let d = v.get("data")?;
    let t = d.get("ticket")?.as_str()?;
    let csrf = d.get("CSRFPreventionToken").and_then(Value::as_str).unwrap_or("").to_string();
    let tfa = d.get("NeedTFA").map(|x| x.as_u64() == Some(1) || x.as_bool() == Some(true)).unwrap_or(false);
    Some((Zeroizing::new(t.to_string()), csrf, tfa))
}

/// Вход в API Proxmox. Тикет с NeedTFA — пароль ВЕРЕН, дальше просят код.
pub fn pve_check(status: u16, body: &str) -> Check {
    match status {
        200 if pve_ticket(body).is_some() => Check::Accepted,
        401 => Check::Rejected,
        0 => Check::Unknown(t2("Proxmox не ответил", "Proxmox did not answer").into()),
        s => Check::Unknown(format!("Proxmox: HTTP {s}")),
    }
}

/// Старый Proxmox не знает `confirmation-password` и отвергает запрос
/// целиком — тогда повторяем без него.
pub fn pve_retry_without_confirm(status: u16, body: &str) -> bool {
    status == 400 && body.contains("confirmation-password")
}

// ── Windows ──────────────────────────────────────────────────────────────

/// Логин Windows: «.\имя» и «имя» — локальные; «ДОМЕН\имя» и имя@домен —
/// доменные, их меняет контроллер домена, не этот компьютер.
pub fn win_local_user(user: &str) -> Result<String, String> {
    let u = user.trim();
    let name = match u.split_once('\\') {
        Some((".", n)) => n,
        Some((_, _)) => return Err(t2("доменную учётку меняет контроллер домена — здесь только локальные",
            "a domain account is changed by the domain controller — only local accounts here").into()),
        None if u.contains('@') => return Err(t2("доменную учётку меняет контроллер домена — здесь только локальные",
            "a domain account is changed by the domain controller — only local accounts here").into()),
        None => u,
    };
    if name.is_empty() {
        return Err(t2("у входа нет логина", "the login has no user name").into());
    }
    Ok(name.to_string())
}

/// Помощник WinRM (pywinrm): JSON на stdin, JSON на stdout. Пароли —
/// только в stdin. Смена — ADSI ChangePassword своей учёткой: скрипт
/// PowerShell без единого секрета, логин и пароли он читает строками из
/// stdin удалённой команды. Текст скрипта пишут журналы PowerShell
/// (4104) — поэтому в нём и нет ничего секретного.
pub const WIN_PY: &str = r#"
import base64, json, sys, warnings
warnings.filterwarnings("ignore")
try:
    import winrm
    from winrm.protocol import Protocol
except ImportError:
    print(json.dumps({"ok": False, "error": "pywinrm module missing: python3 -m pip install --user pywinrm"})); sys.exit(0)
a = json.loads(sys.stdin.read())
PS = """$ErrorActionPreference = 'Stop'
$u = [Console]::In.ReadLine(); $o = [Console]::In.ReadLine(); $n = [Console]::In.ReadLine()
$x = [ADSI]("WinNT://$env:COMPUTERNAME/" + $u + ",user")
$x.ChangePassword($o, $n)
'XF_OK'"""
try:
    p = Protocol(endpoint=a["endpoint"], transport="ntlm", username=a["user"], password=a["pass"],
                 server_cert_validation="ignore", read_timeout_sec=70, operation_timeout_sec=60)
    shell = p.open_shell()
    try:
        if a["mode"] == "check":
            cid = p.run_command(shell, "whoami")
        else:
            if not hasattr(p, "send_command_input"):
                print(json.dumps({"ok": False, "error": "pywinrm too old: python3 -m pip install --user -U pywinrm"})); sys.exit(0)
            enc = base64.b64encode(PS.encode("utf-16-le")).decode()
            cid = p.run_command(shell, "powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", enc])
            p.send_command_input(shell, cid, a["name"] + "\r\n" + a["old"] + "\r\n" + a["new"] + "\r\n", end=True)
        out, err, code = p.get_command_output(shell, cid)
        p.cleanup_command(shell, cid)
    finally:
        p.close_shell(shell)
    print(json.dumps({"ok": True, "code": code, "out": out.decode("utf-8", "replace"), "err": err.decode("utf-8", "replace")}))
except Exception as e:
    print(json.dumps({"ok": False, "error": "%s: %s" % (type(e).__name__, e)}))
"#;

/// Ответ помощника на вход.
pub fn win_check(r: &Value) -> Check {
    if r["ok"].as_bool() == Some(true) {
        return if r["code"].as_i64() == Some(0) { Check::Accepted }
            else { Check::Unknown(format!("WinRM: {}", r["err"].as_str().unwrap_or("").trim())) };
    }
    let e = r["error"].as_str().unwrap_or("");
    if e.contains("401") || e.contains("Unauthorized") || e.contains("InvalidCredentials") || e.contains("credentials were rejected") {
        Check::Rejected
    } else {
        Check::Unknown(format!("WinRM: {e}"))
    }
}

/// Ответ помощника на смену: метка XF_OK — скрипт дошёл до конца.
pub fn win_changed(r: &Value) -> Result<(), String> {
    if r["ok"].as_bool() != Some(true) {
        return Err(format!("WinRM: {}", r["error"].as_str().unwrap_or("?")));
    }
    if r["code"].as_i64() == Some(0) && r["out"].as_str().unwrap_or("").contains("XF_OK") {
        return Ok(());
    }
    // Ошибка ADSI приходит в stderr как CLIXML — берём из неё смысл.
    let err = r["err"].as_str().unwrap_or("");
    let why = err.split("<S S=\"Error\">").nth(1).map(|s| s.split("</S>").next().unwrap_or(""))
        .unwrap_or(err).replace("_x000D__x000A_", " ");
    Err(format!("Windows: {}", why.trim().chars().take(300).collect::<String>()))
}

// ── исполнители ──────────────────────────────────────────────────────────

/// Вход SSH, через который работает вид: адрес и прежний пароль входа
/// (может быть пуст — тогда только ключ xFloat).
#[derive(Clone)]
pub struct Ssh {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: Zeroizing<String>,
}

/// Чем войти по SSH.
#[derive(Clone, Copy)]
enum Auth<'a> {
    Key,
    Pass(&'a str),
}

fn ssh_opts() -> Vec<String> {
    ["StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null", "ConnectTimeout=8",
     "LogLevel=ERROR", "ServerAliveInterval=10", "ServerAliveCountMax=3"]
        .iter().flat_map(|o| ["-o".to_string(), o.to_string()]).collect()
}

/// Запустить с данными на stdin, дождаться с пределом.
fn run_input(mut cmd: Command, input: &[u8], timeout: u64) -> Result<(i32, String, String), String> {
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("{e}"))?;
    if let Some(mut si) = child.stdin.take() {
        let _ = si.write_all(input);
    }
    let mut so = child.stdout.take();
    let mut se = child.stderr.take();
    let t_out = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(s) = so.as_mut() { let _ = s.read_to_end(&mut b); }
        b
    });
    let t_err = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(s) = se.as_mut() { let _ = s.read_to_end(&mut b); }
        b
    });
    let start = Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(-1),
            Ok(None) if start.elapsed() > Duration::from_secs(timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(crate::f2!("прервано по пределу {} с", "stopped after the {} s limit", timeout));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e.to_string()),
        }
    };
    Ok((code,
        String::from_utf8_lossy(&t_out.join().unwrap_or_default()).into_owned(),
        String::from_utf8_lossy(&t_err.join().unwrap_or_default()).into_owned()))
}

/// Команда на сервере: (код, stdout, stderr). Код 255 — до сервера не
/// дошли или вход не принят; 5 у sshpass — пароль отвергнут.
fn ssh_exec(s: &Ssh, auth: Auth, cmd: &str, input: &str) -> Result<(i32, String, String), String> {
    let mut args = ssh_opts();
    let mut c = match auth {
        Auth::Key => {
            for o in ["PasswordAuthentication=no", "KbdInteractiveAuthentication=no"] {
                args.push("-o".into());
                args.push(o.into());
            }
            let mut c = Command::new("ssh");
            c.env("SSH_AUTH_SOCK", crate::ssh::socket_path());
            c
        }
        Auth::Pass(p) => {
            for o in ["PubkeyAuthentication=no", "PreferredAuthentications=password,keyboard-interactive"] {
                args.push("-o".into());
                args.push(o.into());
            }
            let mut c = Command::new(crate::harden_ssh::sshpass_bin());
            c.arg("-e").arg("ssh").env("SSHPASS", p);
            c
        }
    };
    args.extend(["-p".to_string(), s.port.to_string(), format!("{}@{}", s.user, s.host), cmd.to_string()]);
    c.args(&args);
    run_input(c, input.as_bytes(), 120)
}

/// Команда через вход SSH вида: ключом xFloat, не пустил — паролем входа.
/// Падение САМОЙ команды (код не 255) — окончательно: повтор паролем
/// выполнил бы её второй раз.
fn via_run(s: &Ssh, cmd: &str, input: &str) -> Result<String, String> {
    let r = match ssh_exec(s, Auth::Key, cmd, input) {
        Ok((255, ..)) | Err(_) if !s.pass.is_empty() => ssh_exec(s, Auth::Pass(&s.pass), cmd, input)?,
        Ok(x) => x,
        Err(e) => return Err(e),
    };
    match r {
        (0, out, _) => Ok(out),
        (5, _, _) => Err(crate::f2!("сервер {} не принял пароль входа {}", "server {} rejected the password of {}", s.host, s.user)),
        (255, _, e) => Err(crate::f2!("не удалось войти по SSH на {}: {}", "the SSH login to {} failed: {}", s.host, e.trim())),
        (c, out, e) => Err(crate::f2!("команда на сервере упала (код {}): {}", "the command failed on the server (code {}): {}",
            c, if e.trim().is_empty() { out.trim().to_string() } else { e.trim().to_string() })),
    }
}

/// Почему вход паролем не проверить: сервер сам перечисляет способы
/// входа в отказе — нет среди них пароля, значит он закрыт.
pub fn ssh_unknown(err: &str) -> String {
    let e = err.trim();
    let closed = e.is_empty() || (e.contains("Permission denied") && !e.contains("password") && !e.contains("keyboard-interactive"));
    if closed {
        t2("вход паролем на сервере закрыт, проверить нечем", "password login is closed on the server, nothing to check with").into()
    } else {
        format!("SSH: {}", e.lines().last().unwrap_or(""))
    }
}

/// Свежий вход SSH паролем: 0 — принят, 5 — sshpass видел отказ.
fn ssh_try(s: &Ssh, pw: &str) -> Check {
    match ssh_exec(s, Auth::Pass(pw), "true", "") {
        Ok((0, _, _)) => Check::Accepted,
        Ok((5, _, _)) => Check::Rejected,
        Ok((_, _, e)) => Check::Unknown(ssh_unknown(&e)),
        Err(e) => Check::Unknown(e),
    }
}

/// Запрос HTTP через curl: всё секретное (тело, basic, куки, заголовки)
/// — в конфиге на stdin (`-K -`), в аргументах только флаги.
pub struct Req<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub headers: Vec<String>,
    pub form: Vec<(&'a str, String)>,
    pub json: Option<String>,
    pub basic: Option<(String, String)>,
    pub cookie: Option<String>,
    pub insecure: bool,
}

const STATUS_MARK: &str = "\nXF_HTTP_STATUS:";

pub fn curl_config(r: &Req) -> Zeroizing<String> {
    let mut c = String::new();
    c.push_str(&format!("url = {}\n", curl_q(r.url)));
    c.push_str(&format!("request = {}\n", curl_q(r.method)));
    for h in &r.headers {
        c.push_str(&format!("header = {}\n", curl_q(h)));
    }
    if let Some((u, p)) = &r.basic {
        c.push_str(&format!("user = {}\n", curl_q(&format!("{u}:{p}"))));
    }
    if let Some(k) = &r.cookie {
        c.push_str(&format!("cookie = {}\n", curl_q(k)));
    }
    if let Some(j) = &r.json {
        c.push_str("header = \"Content-Type: application/json\"\n");
        // data-raw: «@» в начале не значит «прочитать файл».
        c.push_str(&format!("data-raw = {}\n", curl_q(j)));
    }
    for (k, v) in &r.form {
        c.push_str(&format!("data-urlencode = {}\n", curl_q(&format!("{k}={v}"))));
    }
    if r.insecure {
        c.push_str("insecure\n");
    }
    Zeroizing::new(c)
}

/// (статус, тело). Статус 0 — до сервиса не дошли (сеть, TLS).
pub fn http(r: &Req) -> Result<(u16, String), String> {
    let mut c = Command::new("curl");
    // -q первым: чужой ~/.curlrc не подмешает ни прокси, ни -k.
    c.args(["-q", "-sS", "--proto", "=https,http", "--connect-timeout", "8", "--max-time", "40",
            "--max-filesize", "4000000", "-w", &format!("{STATUS_MARK}%{{http_code}}"), "-K", "-"]);
    let cfg = curl_config(r);
    let (code, out, err) = run_input(c, cfg.as_bytes(), 60)?;
    if code != 0 {
        let e = err.trim();
        let tls = e.contains("SSL") || e.contains("certificate");
        return Err(format!("{}{}", e.lines().last().unwrap_or("curl"),
            if tls { t2(" — сертификат не доверенный (свой самоподписанный пускаем только в своей сети)",
                        " — the certificate is not trusted (a self-signed one is allowed only on a local network)") } else { "" }));
    }
    match out.rfind(STATUS_MARK) {
        Some(i) => Ok((out[i + STATUS_MARK.len()..].trim().parse().unwrap_or(0), out[..i].to_string())),
        None => Ok((0, out)),
    }
}

/// Найти программу: PATH службы урезан (launchd), смотрим и в обычных
/// местах Homebrew/Postgres.app.
pub fn find_bin(names: &[&str]) -> Option<std::path::PathBuf> {
    let mut dirs: Vec<std::path::PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    for d in ["/opt/homebrew/bin", "/opt/homebrew/opt/libpq/bin", "/usr/local/bin", "/usr/local/opt/libpq/bin",
              "/Applications/Postgres.app/Contents/Versions/latest/bin", "/usr/bin", "/bin"] {
        dirs.push(d.into());
    }
    names.iter().flat_map(|n| dirs.iter().map(move |d| d.join(n))).find(|p| p.is_file())
}

/// psql на этом компьютере своим входом роли. Пароль — в окружении
/// СВОЕГО процесса (как SSHPASS), SQL — в stdin; в аргументах только флаги.
fn pg_local(host: &str, port: u16, role: &str, pw: &str, sql: Option<&str>) -> Result<(i32, String), String> {
    let psql = find_bin(&["psql"]).ok_or_else(|| t2(
        "нет psql на этом компьютере (brew install libpq) и нет входа SSH в карточке",
        "there is no psql on this computer (brew install libpq) and no SSH login in the card").to_string())?;
    let mut c = Command::new(psql);
    c.args(["-X", "-A", "-t", "-q", "-w", "-v", "ON_ERROR_STOP=1"])
        .env("PGHOST", host).env("PGPORT", port.to_string()).env("PGUSER", role)
        .env("PGDATABASE", "postgres").env("PGCONNECT_TIMEOUT", "8").env("PGPASSWORD", pw);
    let input = match sql {
        Some(s) => s.to_string(),
        None => {
            c.args(["-c", "SELECT 1"]);
            String::new()
        }
    };
    let (code, out, err) = run_input(c, input.as_bytes(), 40)?;
    Ok((code, format!("{out}\n{err}")))
}

/// План смены: куда и чем идти. Секреты входа (прежний/новый пароль
/// цели) сюда не кладутся — их передают в каждый шаг.
pub enum Plan {
    /// chpasswd: вход самой учёткой (ключом, иначе прежним паролем).
    Linux { t: Ssh },
    /// ALTER ROLE через вход SSH на хост БД от имени postgres.
    PgSsh { via: Ssh, role: String, port: u16, old_hash: Option<Zeroizing<String>> },
    /// ALTER ROLE CURRENT_USER своим же входом по сети (psql на Маке).
    PgDirect { host: String, port: u16, role: String },
    /// API администратора Forgejo/Gitea с токеном.
    Forgejo { base: String, insecure: bool, user: String, token: Zeroizing<String>, login_name: String, source_id: i64 },
    /// API Proxmox своим входом: тикет прежним паролем.
    Proxmox { base: String, insecure: bool, userid: String, ticket: Option<(Zeroizing<String>, String)> },
    /// ADSI ChangePassword по WinRM своим входом.
    Windows { endpoint: String, user: String, name: String },
}

impl Plan {
    /// Куда идём — словами, для журнала и ответа.
    pub fn describe(&self) -> String {
        match self {
            Plan::Linux { t } => format!("Linux {}@{}:{}", t.user, t.host, t.port),
            Plan::PgSsh { via, role, .. } => crate::f2!("PostgreSQL: роль {} на {} (SSH {}@{})",
                "PostgreSQL: role {} on {} (SSH {}@{})", role, via.host, via.user, via.host),
            Plan::PgDirect { host, port, role } => crate::f2!("PostgreSQL: роль {} на {}:{} (напрямую)",
                "PostgreSQL: role {} on {}:{} (direct)", role, host, port),
            Plan::Forgejo { base, user, .. } => format!("Forgejo: {user} @ {base}"),
            Plan::Proxmox { base, userid, .. } => format!("Proxmox: {userid} @ {base}"),
            Plan::Windows { endpoint, user, .. } => format!("Windows: {user} @ {endpoint}"),
        }
    }

    fn win(&self, pass: &str, mode: &str, old: &str, new: &str) -> Value {
        let Plan::Windows { endpoint, user, name } = self else { return json!({"ok": false, "error": "?"}) };
        let Some(py) = find_bin(&["python3"]) else {
            return json!({"ok": false, "error": t2("нет python3 на этом компьютере", "there is no python3 on this computer")});
        };
        let input = Zeroizing::new(json!({"endpoint": endpoint, "user": user, "pass": pass, "mode": mode,
            "name": name, "old": old, "new": new}).to_string());
        let mut c = Command::new(py);
        c.arg("-I").arg("-c").arg(WIN_PY);
        match run_input(c, input.as_bytes(), 90) {
            Ok((_, out, err)) => serde_json::from_str(out.trim()).unwrap_or(json!({"ok": false, "error": err.trim()})),
            Err(e) => json!({"ok": false, "error": e}),
        }
    }

    fn pve_ticket_for(&self, pw: &str) -> Result<(u16, String), String> {
        let Plan::Proxmox { base, insecure, userid, .. } = self else { return Err("?".into()) };
        let url = format!("{base}/api2/json/access/ticket");
        http(&Req { method: "POST", url: &url, headers: vec![], json: None, basic: None, cookie: None,
            form: vec![("username", userid.clone()), ("password", pw.to_string())], insecure: *insecure })
    }

    fn pve_set(&self, ticket: &(Zeroizing<String>, String), confirm: &str, new: &str) -> Result<(), String> {
        let Plan::Proxmox { base, insecure, userid, .. } = self else { return Err("?".into()) };
        let url = format!("{base}/api2/json/access/password");
        let mut form = vec![("userid", userid.clone()), ("password", new.to_string()),
            ("confirmation-password", confirm.to_string())];
        for _ in 0..2 {
            let (st, body) = http(&Req { method: "PUT", url: &url, json: None, basic: None,
                headers: vec![format!("CSRFPreventionToken: {}", ticket.1)],
                cookie: Some(format!("PVEAuthCookie={}", ticket.0.as_str())), form: form.clone(), insecure: *insecure })?;
            if st == 200 {
                return Ok(());
            }
            if pve_retry_without_confirm(st, &body) && form.len() == 3 {
                form.pop();
                continue;
            }
            return Err(format!("Proxmox: HTTP {st} {}", body.trim().chars().take(200).collect::<String>()));
        }
        Err("Proxmox: ?".into())
    }

    fn fj_patch(&self, pw: &str) -> Result<(), String> {
        let Plan::Forgejo { base, insecure, user, token, login_name, source_id } = self else { return Err("?".into()) };
        let url = format!("{base}/api/v1/admin/users/{user}");
        let body = fj_edit_body(user, login_name, *source_id, pw);
        let (st, b) = http(&Req { method: "PATCH", url: &url, headers: vec![format!("Authorization: token {}", token.as_str())],
            form: vec![], json: Some(body.to_string()), basic: None, cookie: None, insecure: *insecure })?;
        match st {
            200 => Ok(()),
            401 | 403 => Err(t2("токен не дал права администратора Forgejo (нужна область write:admin)",
                "the token gave no Forgejo admin rights (the write:admin scope is needed)").into()),
            _ => Err(format!("Forgejo: HTTP {st} {}", b.trim().chars().take(200).collect::<String>())),
        }
    }

    /// Подготовка ДО начала смены в Vault: всё, что может отказать без
    /// вреда (нет роли, токен не тот, прежний пароль не подходит).
    pub fn prepare(&mut self, old: &str) -> Result<(), String> {
        match self {
            Plan::Linux { t } => {
                if t.host.is_empty() {
                    return Err(t2("у входа нет адреса сервера", "the access has no server address").into());
                }
                Ok(())
            }
            Plan::PgSsh { via, role, old_hash, .. } => {
                let cmd = pg_as_postgres(&via.user, !via.pass.is_empty());
                let input = Zeroizing::new(format!("{}{}", sudo_line(via), pg_read_sql(role)));
                let out = via_run(via, &cmd, &input)?;
                match pg_parse_read(&out) {
                    Some(h) => {
                        *old_hash = Some(Zeroizing::new(h));
                        Ok(())
                    }
                    None => Err(crate::f2!("роли «{}» в PostgreSQL на {} нет", "there is no role \"{}\" in PostgreSQL on {}", role, via.host)),
                }
            }
            Plan::PgDirect { host, port, role } => {
                let (_, out) = pg_local(host, *port, role, old, None)?;
                match pg_parse_check(&out) {
                    Check::Accepted => Ok(()),
                    Check::Rejected => Err(t2("прежний пароль роли не подходит — сначала поправьте его в xFloat",
                        "the role's previous password does not work — fix it in xFloat first").into()),
                    Check::Unknown(w) => Err(w),
                }
            }
            Plan::Forgejo { base, insecure, user, token, login_name, source_id } => {
                if !fj_user_ok(user) {
                    return Err(t2("логин Forgejo с недопустимыми знаками", "the Forgejo login has invalid characters").into());
                }
                let url = format!("{base}/api/v1/users/{user}");
                let (st, body) = http(&Req { method: "GET", url: &url, headers: vec![format!("Authorization: token {}", token.as_str())],
                    form: vec![], json: None, basic: None, cookie: None, insecure: *insecure })?;
                match st {
                    200 => {
                        let (ln, src) = fj_parse_user(&body).ok_or_else(|| t2("Forgejo ответил непонятно", "Forgejo gave an unclear answer").to_string())?;
                        if src != 0 {
                            return Err(t2("пользователь входит через внешний источник (LDAP, OAuth) — пароль меняют там",
                                "the user logs in via an external source (LDAP, OAuth) — the password is changed there").into());
                        }
                        *login_name = ln;
                        *source_id = src;
                        Ok(())
                    }
                    401 | 403 => Err(t2("Forgejo не принял токен администратора", "Forgejo rejected the admin token").into()),
                    404 => Err(crate::f2!("пользователя «{}» в Forgejo нет", "there is no user \"{}\" in Forgejo", user)),
                    0 => Err(t2("Forgejo не ответил", "Forgejo did not answer").into()),
                    s => Err(format!("Forgejo: HTTP {s}")),
                }
            }
            Plan::Proxmox { .. } => {
                let (st, body) = self.pve_ticket_for(old)?;
                match pve_check(st, &body) {
                    Check::Accepted => {}
                    Check::Rejected => return Err(t2("Proxmox не принял прежний пароль — сначала поправьте его в xFloat",
                        "Proxmox rejected the previous password — fix it in xFloat first").into()),
                    Check::Unknown(w) => return Err(w),
                }
                let (t, csrf, tfa) = pve_ticket(&body).ok_or_else(|| "Proxmox: ?".to_string())?;
                if tfa {
                    return Err(t2("у входа Proxmox включена 2FA — смените пароль в веб-панели",
                        "the Proxmox login has 2FA on — change the password in the web panel").into());
                }
                if let Plan::Proxmox { ticket, .. } = self {
                    *ticket = Some((t, csrf));
                }
                Ok(())
            }
            Plan::Windows { .. } => match win_check(&self.win(old, "check", "", "")) {
                Check::Accepted => Ok(()),
                Check::Rejected => Err(t2("Windows не принял прежний пароль — сначала поправьте его в xFloat",
                    "Windows rejected the previous password — fix it in xFloat first").into()),
                Check::Unknown(w) => Err(w),
            },
        }
    }

    /// Сменить: `old` — прежний пароль цели, `new` — новый.
    pub fn apply(&self, old: &str, new: &str) -> Result<(), String> {
        match self {
            Plan::Linux { t } => linux_set(t, &[(Auth::Key, old), (Auth::Pass(old), old)], new),
            Plan::PgSsh { via, role, .. } => {
                let cmd = pg_as_postgres(&via.user, !via.pass.is_empty());
                let input = Zeroizing::new(format!("{}{}", sudo_line(via), pg_alter_sql(role, Some(&scram_new(new)))));
                via_run(via, &cmd, &input).map(|_| ())
            }
            Plan::PgDirect { host, port, role } => {
                let sql = Zeroizing::new(pg_alter_self_sql(&scram_new(new)));
                match pg_local(host, *port, role, old, Some(&sql))? {
                    (0, _) => Ok(()),
                    (_, out) => Err(format!("psql: {}", out.trim().lines().last().unwrap_or(""))),
                }
            }
            Plan::Forgejo { .. } => self.fj_patch(new),
            Plan::Proxmox { ticket, .. } => {
                let t = ticket.as_ref().ok_or_else(|| "Proxmox: ?".to_string())?;
                self.pve_set(t, old, new)
            }
            Plan::Windows { .. } => win_changed(&self.win(old, "change", old, new)),
        }
    }

    /// Свежий вход паролем `pw`.
    pub fn check(&self, pw: &str) -> Check {
        match self {
            Plan::Linux { t } => ssh_try(t, pw),
            Plan::PgSsh { via, role, port, .. } => {
                let input = Zeroizing::new(format!("{pw}\n"));
                match via_run(via, &pg_check_cmd(role, *port), &input) {
                    Ok(out) => pg_parse_check(&out),
                    Err(e) => Check::Unknown(e),
                }
            }
            Plan::PgDirect { host, port, role } => match pg_local(host, *port, role, pw, None) {
                Ok((_, out)) => pg_parse_check(&out),
                Err(e) => Check::Unknown(e),
            },
            Plan::Forgejo { base, insecure, user, .. } => {
                let url = format!("{base}/api/v1/user");
                match http(&Req { method: "GET", url: &url, headers: vec![], form: vec![], json: None,
                    basic: Some((user.clone(), pw.to_string())), cookie: None, insecure: *insecure }) {
                    Ok((st, body)) => fj_check(st, &body),
                    Err(e) => Check::Unknown(e),
                }
            }
            Plan::Proxmox { .. } => match self.pve_ticket_for(pw) {
                Ok((st, body)) => pve_check(st, &body),
                Err(e) => Check::Unknown(e),
            },
            Plan::Windows { .. } => win_check(&self.win(pw, "check", "", "")),
        }
    }

    /// Вернуть прежний на сервисе. Чем входить, неизвестно (новый не
    /// принят, прежний тоже) — пробуем по очереди.
    pub fn rollback(&self, old: &str, new: &str) -> Result<(), String> {
        match self {
            Plan::Linux { t } => linux_set(t, &[(Auth::Key, new), (Auth::Pass(new), new), (Auth::Key, old), (Auth::Pass(old), old)], old),
            Plan::PgSsh { via, role, old_hash, .. } => {
                // Ровно прежний хеш — даже если в xFloat лежал неверный пароль.
                let cmd = pg_as_postgres(&via.user, !via.pass.is_empty());
                let h = old_hash.as_ref().map(|h| h.as_str().to_string());
                let input = Zeroizing::new(format!("{}{}", sudo_line(via), pg_alter_sql(role, h.as_deref())));
                via_run(via, &cmd, &input).map(|_| ())
            }
            Plan::PgDirect { .. } => self.apply(new, old).or_else(|_| self.apply(old, old)),
            Plan::Forgejo { .. } => self.fj_patch(old),
            Plan::Proxmox { ticket, .. } => {
                let t = ticket.as_ref().ok_or_else(|| "Proxmox: ?".to_string())?;
                self.pve_set(t, new, old).or_else(|_| self.pve_set(t, old, old))
            }
            Plan::Windows { .. } => win_changed(&self.win(new, "change", new, old))
                .or_else(|_| win_changed(&self.win(old, "change", old, old))),
        }
    }
}

/// Первая строка stdin для `sudo -S`, если вход SSH не root и пароль есть.
fn sudo_line(s: &Ssh) -> String {
    if s.user != "root" && !s.pass.is_empty() { format!("{}\n", s.pass.as_str()) } else { String::new() }
}

/// chpasswd под входом самой учётки: root — как есть, иначе sudo с её
/// паролем (вторым в паре). Пары пробуем по очереди до первой удачи.
fn linux_set(t: &Ssh, ways: &[(Auth, &str)], new: &str) -> Result<(), String> {
    let line = Zeroizing::new(format!("{}:{new}\n", t.user));
    let mut last = String::new();
    for (auth, sudo_pw) in ways {
        let (cmd, input) = if t.user == "root" {
            ("chpasswd".to_string(), Zeroizing::new(line.to_string()))
        } else {
            (sudo_stdin("", "chpasswd"), Zeroizing::new(format!("{sudo_pw}\n{}", line.as_str())))
        };
        match ssh_exec(t, *auth, &cmd, &input) {
            Ok((0, _, _)) => return Ok(()),
            // Вход не прошёл — следующий способ; упала сама команда — тоже
            // (sudo мог не принять этот пароль, а следующий примет).
            Ok((c, out, e)) => last = format!("{} {}", c, if e.trim().is_empty() { out.trim().to_string() } else { e.trim().to_string() }),
            Err(e) => last = e,
        }
    }
    Err(crate::f2!("chpasswd не прошёл: {}", "chpasswd failed: {}", last.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vid_po_primetam() {
        let h = |kind, addr, user, words| detect(&Hint { kind, addr, user, words });
        assert_eq!(h("ssh", "10.0.0.5", "root", "сервер"), Some(Backend::Linux));
        assert_eq!(h("", "", "", ""), Some(Backend::Linux));
        assert_eq!(h("rdp", "10.0.0.44", "adm", ""), Some(Backend::Windows));
        assert_eq!(h("db", "db.lan:5432", "app", ""), Some(Backend::Postgres));
        assert_eq!(h("db", "db.lan", "app", "Postgres прод"), Some(Backend::Postgres));
        // БД без примет — может быть MySQL: не угадываем.
        assert_eq!(h("db", "db.lan:3306", "app", ""), None);
        assert_eq!(h("db", "db.lan", "app", ""), None);
        assert_eq!(h("web", "https://pve.lan:8006", "root@pam", ""), Some(Backend::Proxmox));
        assert_eq!(h("web", "https://10.0.0.2", "ops@pve", ""), Some(Backend::Proxmox));
        assert_eq!(h("web", "https://git.example.com", "deploy", "Forgejo"), Some(Backend::Forgejo));
        assert_eq!(h("web", "https://site.example.com", "admin", "WordPress"), None);
        assert_eq!(h("token", "", "", "Forgejo"), None);
        assert_eq!(Backend::parse("PG"), Some(Backend::Postgres));
        assert_eq!(Backend::parse("gitea"), Some(Backend::Forgejo));
        assert_eq!(Backend::parse("mysql"), None);
        for b in Backend::ALL {
            assert_eq!(Backend::parse(b.id()), Some(b));
        }
    }

    #[test]
    fn parol_po_pravilam_vida() {
        assert!(fits(Backend::Linux, "Abcdef12!").is_ok());
        assert!(fits(Backend::Linux, "short").is_err());
        assert!(fits(Backend::Linux, "with space 123").is_err());
        assert!(fits(Backend::Linux, "line\nbreak12").is_err());
        assert!(fits(Backend::Postgres, "пароль-кириллицей").is_err());
        assert!(fits(Backend::Proxmox, &"a".repeat(65)).is_err());
        assert!(fits(Backend::Proxmox, &"a".repeat(64)).is_ok());
        assert!(fits(Backend::Windows, &"a".repeat(128)).is_err());
        assert!(fits(Backend::Linux, &"a".repeat(128)).is_ok());
    }

    #[test]
    fn ekranirovanie() {
        assert_eq!(sh_quote("it's"), r"'it'\''s'");
        assert_eq!(sql_ident(r#"we"ird"#), r#""we""ird""#);
        assert_eq!(sql_lit("o'k"), "'o''k'");
        assert_eq!(curl_q("a\"b\\c\nd\u{7}"), r#""a\"b\\c\nd""#);
        // Перевод строки не рвёт директиву: в конфиге ровно столько строк,
        // сколько директив, что бы ни лежало в пароле.
        let r = Req { method: "PATCH", url: "https://g.lan/api/v1/admin/users/x", headers: vec!["Authorization: token T".into()],
            form: vec![("password", "p\nupload-file = /etc/passwd".into())], json: Some("{\"a\":\"\\\"\"}".into()),
            basic: Some(("u".into(), "p:w\"".into())), cookie: None, insecure: false };
        let c = curl_config(&r);
        assert_eq!(c.lines().count(), 7, "{}", c.as_str());
        assert!(!c.lines().any(|l| l.starts_with("upload-file")));
        assert!(c.contains(r#"user = "u:p:w\"""#));
        assert!(!c.contains("insecure"));
    }

    #[test]
    fn scram_kak_u_postgres() {
        // Эталон — hashlib.pbkdf2_hmac + hmac из стандартной библиотеки Python.
        let salt: Vec<u8> = (0u8..16).collect();
        assert_eq!(scram_verifier("pencil", &salt, 4096),
            "SCRAM-SHA-256$4096:AAECAwQFBgcICQoLDA0ODw==$zHCdol2044/ZyWzPLi7oxApCkamKw9Z+E4U/QApd/5Y=:dd5peBOitVnLNFu7VmwP+HiDaaw4OUCv396eVCWhYiE=");
        let a = scram_new("pencil");
        let b = scram_new("pencil");
        assert_ne!(a.as_str(), b.as_str(), "соль каждый раз своя");
        assert!(!a.contains("pencil"));
    }

    #[test]
    fn postgres_komandy_i_razbor() {
        let alter = pg_alter_sql("app", Some("SCRAM-SHA-256$4096:x$y:z"));
        assert_eq!(alter, "ALTER ROLE \"app\" WITH PASSWORD 'SCRAM-SHA-256$4096:x$y:z';\n");
        assert_eq!(pg_alter_sql("a\"b", None), "ALTER ROLE \"a\"\"b\" WITH PASSWORD NULL;\n");
        assert_eq!(pg_alter_sql("app", Some("")), "ALTER ROLE \"app\" WITH PASSWORD NULL;\n");
        assert_eq!(pg_alter_self_sql("S$1:a$b:c"), "ALTER ROLE CURRENT_USER WITH PASSWORD 'S$1:a$b:c';\n");
        assert!(pg_read_sql("o'k").contains("rolname = 'o''k'"));
        assert_eq!(pg_parse_read("XF:SCRAM-SHA-256$1:a$b:c\n"), Some("SCRAM-SHA-256$1:a$b:c".into()));
        assert_eq!(pg_parse_read("XF:\n"), Some(String::new()));
        assert_eq!(pg_parse_read(""), None);
        assert_eq!(pg_as_postgres("root", false), "su postgres -s /bin/sh -c 'cd /tmp && exec psql -X -A -t -q -v ON_ERROR_STOP=1 -d postgres'");
        let d = pg_as_postgres("deploy", true);
        assert!(d.starts_with("if sudo -n -u postgres true 2>/dev/null; then IFS= read -r _xf; exec sudo -n -u postgres sh -c '"), "{d}");
        assert!(d.contains("else exec sudo -S -p '' -u postgres sh -c '"), "{d}");
        assert_eq!(sudo_stdin("", "chpasswd"),
            "if sudo -n true 2>/dev/null; then IFS= read -r _xf; exec sudo -n chpasswd; else exec sudo -S -p '' chpasswd; fi");
        assert!(pg_as_postgres("deploy", false).starts_with("sudo -n -u postgres"));
        let c = pg_check_cmd("we'ird", 5433);
        assert!(c.contains("-U 'we'\\''ird'") && c.contains("-p 5433") && c.starts_with("IFS= read -r PGPASSWORD"));
        assert_eq!(pg_parse_check("1\nXF_RC=0\n"), Check::Accepted);
        assert_eq!(pg_parse_check("psql: error: connection to server at \"127.0.0.1\", port 5432 failed: FATAL:  password authentication failed for user \"app\"\nXF_RC=2"), Check::Rejected);
        assert_eq!(pg_parse_check("psql: error: FATAL:  permission denied for database \"postgres\"\nXF_RC=2"), Check::Accepted);
        assert!(matches!(pg_parse_check("psql: error: FATAL:  no pg_hba.conf entry for host \"127.0.0.1\"\nXF_RC=2"), Check::Unknown(_)));
        assert!(matches!(pg_parse_check("XF_RC=127"), Check::Unknown(_)));
    }

    #[test]
    fn forgejo_razbor() {
        assert_eq!(web_base("https://git.example.com/user/login", 0).as_deref(), Some("https://git.example.com"));
        assert_eq!(web_base("git.lan:3000", 0).as_deref(), Some("https://git.lan:3000"));
        assert_eq!(web_base("http://10.0.0.9:3000/", 0).as_deref(), Some("http://10.0.0.9:3000"));
        assert_eq!(web_base("pve.lan", 8006).as_deref(), Some("https://pve.lan:8006"));
        assert!(fj_user_ok("deploy-bot_1.x"));
        assert!(!fj_user_ok("../admin"));
        assert!(!fj_user_ok("a/b"));
        assert!(!fj_user_ok(""));
        assert_eq!(fj_parse_user(r#"{"id":3,"login":"deploy","login_name":"","source_id":0}"#), Some((String::new(), 0)));
        assert_eq!(fj_parse_user(r#"{"id":3,"login_name":"cn=deploy","source_id":2}"#), Some(("cn=deploy".into(), 2)));
        assert_eq!(fj_parse_user("<html>"), None);
        let b: Value = serde_json::from_str(&fj_edit_body("deploy", "", 0, "p\"w")).unwrap();
        assert_eq!(b["login_name"], "deploy");
        assert_eq!(b["password"], "p\"w");
        assert_eq!(b["must_change_password"], false);
        assert_eq!(fj_check(200, "{}"), Check::Accepted);
        assert_eq!(fj_check(401, r#"{"message":"user's password is invalid [uid: 3, name: deploy]"}"#), Check::Rejected);
        assert!(matches!(fj_check(401, r#"{"message":"Only signed in user is allowed to call APIs."}"#), Check::Unknown(_)));
        assert!(matches!(fj_check(502, ""), Check::Unknown(_)));
    }

    #[test]
    fn proxmox_razbor() {
        assert_eq!(pve_userid("root"), "root@pam");
        assert_eq!(pve_userid("ops@pve"), "ops@pve");
        let ok = r#"{"data":{"ticket":"PVE:root@pam:1::x","CSRFPreventionToken":"c:1","username":"root@pam"}}"#;
        let (t, csrf, tfa) = pve_ticket(ok).unwrap();
        assert_eq!((t.as_str(), csrf.as_str(), tfa), ("PVE:root@pam:1::x", "c:1", false));
        let tfa = r#"{"data":{"ticket":"PVE:!tfa!x","CSRFPreventionToken":"c","NeedTFA":1}}"#;
        assert!(pve_ticket(tfa).unwrap().2);
        assert_eq!(pve_check(200, ok), Check::Accepted);
        assert_eq!(pve_check(401, r#"{"data":null}"#), Check::Rejected);
        assert!(matches!(pve_check(200, r#"{"data":null}"#), Check::Unknown(_)));
        assert!(pve_retry_without_confirm(400, r#"{"errors":{"confirmation-password":"property is not defined in schema and the schema does not allow additional properties"}}"#));
        assert!(!pve_retry_without_confirm(400, r#"{"errors":{"password":"too short"}}"#));
    }

    #[test]
    fn windows_razbor() {
        assert_eq!(win_local_user("adm"), Ok("adm".into()));
        assert_eq!(win_local_user(r".\adm"), Ok("adm".into()));
        assert!(win_local_user(r"LAB\adm").is_err());
        assert!(win_local_user("adm@lab.example").is_err());
        // В тексте PowerShell нет ни одного места для секрета: только stdin.
        let ps = WIN_PY.split("PS = \"\"\"").nth(1).unwrap().split("\"\"\"").next().unwrap();
        assert!(!ps.contains('{') && ps.contains("[Console]::In.ReadLine()"));
        assert_eq!(win_check(&json!({"ok": true, "code": 0, "out": "pc\\adm", "err": ""})), Check::Accepted);
        assert_eq!(win_check(&json!({"ok": false, "error": "InvalidCredentialsError: the specified credentials were rejected by the server"})), Check::Rejected);
        assert!(matches!(win_check(&json!({"ok": false, "error": "ConnectionError: refused"})), Check::Unknown(_)));
        assert!(win_changed(&json!({"ok": true, "code": 0, "out": "XF_OK\r\n", "err": ""})).is_ok());
        let e = win_changed(&json!({"ok": true, "code": 1, "out": "",
            "err": "#< CLIXML\r\n<Objs><S S=\"Error\">The password does not meet the password policy requirements._x000D__x000A_</S></Objs>"})).unwrap_err();
        assert!(e.contains("password policy"), "{e}");
    }

    #[test]
    fn reshenie_posle_smeny() {
        let unk = Check::Unknown("x".into());
        // Новый пускает, прежний — нет: проверено.
        assert_eq!(next_step(true, &Check::Accepted, Some(&Check::Rejected)), Step::Commit { verified: true, note: String::new() });
        assert_eq!(next_step(true, &Check::Accepted, None), Step::Commit { verified: true, note: String::new() });
        // Пускает всякий (trust): закрепляем, но «не проверено».
        assert!(matches!(next_step(true, &Check::Accepted, Some(&Check::Accepted)), Step::Commit { verified: false, .. }));
        // Проверить нечем: закрепляем с причиной (сервис сказал «да»).
        assert_eq!(next_step(true, &unk, None), Step::Commit { verified: false, note: "x".into() });
        // Новый отвергнут, прежний пускает: сервис не менялся.
        assert_eq!(next_step(true, &Check::Rejected, Some(&Check::Accepted)), Step::VaultRevert);
        // Не пускает никакой — вернуть прежний на сервисе.
        assert_eq!(next_step(true, &Check::Rejected, Some(&Check::Rejected)), Step::ServerRollback);
        assert_eq!(next_step(true, &Check::Rejected, Some(&unk)), Step::ServerRollback);
        // Смена отчиталась ошибкой: новый пускает — значит прошла.
        assert_eq!(next_step(false, &Check::Accepted, Some(&Check::Rejected)), Step::Commit { verified: true, note: String::new() });
        assert_eq!(next_step(false, &unk, None), Step::VaultRevert);
        assert_eq!(next_step(false, &Check::Rejected, None), Step::VaultRevert);
    }

    #[test]
    fn ssh_zakryt_ili_net_seti() {
        assert!(ssh_unknown("root@h: Permission denied (publickey).").contains(t2("закрыт", "closed")));
        assert!(ssh_unknown("").contains(t2("закрыт", "closed")));
        assert!(ssh_unknown("ssh: connect to host h port 22: Connection timed out").starts_with("SSH: "));
    }

    #[test]
    fn adresa() {
        assert_eq!(split_addr("postgres://db.lan:5433/app", 5432), Some(("db.lan".into(), 5433)));
        assert_eq!(split_addr("root@10.0.0.5", 22), Some(("10.0.0.5".into(), 22)));
        assert_eq!(split_addr("[fd00::1]:8006", 0), Some(("fd00::1".into(), 8006)));
        assert_eq!(split_addr("", 22), None);
        assert!(local_host("10.0.0.105") && local_host("pve.lan") && local_host("nas"));
        assert!(!local_host("git.example.com") && !local_host("8.8.8.8"));
    }
}
