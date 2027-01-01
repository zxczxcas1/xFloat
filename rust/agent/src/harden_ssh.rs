
use crate::daemon::t2;
use anyhow::{bail, Context, Result};
use std::process::Command;

/// Куда и под кем идём. Порт по умолчанию 22.
pub struct Target {
    pub host: String,
    pub user: String,
    pub port: u16,
}

impl Target {
    fn addr(&self) -> String {
        format!("{}@{}", self.user, self.host)
    }
    fn port_args(&self) -> [String; 2] {
        ["-p".into(), self.port.to_string()]
    }
}

/// Единые флаги: не трогаем known_hosts машины, не залипаем на промптах.
fn base_opts() -> Vec<String> {
    [
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=8",
        "-o", "LogLevel=ERROR",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Выполнить команду на сервере ПАРОЛЕМ. sshpass берёт пароль из env
/// (SSHPASS), а не из аргументов — в списке процессов его не видно.
/// Путь к sshpass: демон под launchd имеет урезанный PATH без brew,
/// поэтому ищем в типичных местах, прежде чем довериться PATH.
pub(crate) fn sshpass_bin() -> String {
    for p in ["/opt/homebrew/bin/sshpass", "/usr/local/bin/sshpass", "/usr/bin/sshpass"] {
        if std::path::Path::new(p).exists() {
            return p.to_string();
        }
    }
    "sshpass".to_string()
}

fn run_with_password(t: &Target, password: &str, remote_cmd: &str) -> Result<String> {
    let mut args = vec!["-e".to_string(), "ssh".to_string()];
    args.extend(base_opts());
    // Только пароль: пусть sshpass не пытается ключами (иначе успех по
    // ключу замаскировал бы нерабочий пароль на первом шаге).
    args.push("-o".into());
    args.push("PubkeyAuthentication=no".into());
    // Одна попытка пароля: неверный — сразу отказ, без повторов того же
    // пароля, которые будят fail2ban.
    args.push("-o".into());
    args.push("NumberOfPasswordPrompts=1".into());
    args.extend(t.port_args());
    args.push(t.addr());
    args.push(remote_cmd.to_string());

    let out = Command::new(sshpass_bin())
        .args(&args)
        .env("SSHPASS", password)
        .output()
        .context(t2("запуск sshpass (установлен ли он?)", "starting sshpass (is it installed?)"))?;
    if !out.status.success() {
        // Коды sshpass: 5 — пароль не принят, 255 — ssh не вошёл вовсе;
        // остальное — код УДАЛЁННОЙ команды: вход был, упала команда.
        // Раньше всё звалось «вход паролем не прошёл», и верный пароль
        // выглядел неверным (Proxmox: authorized_keys — ссылка в /etc/pve).
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        match out.status.code() {
            Some(5) => bail!("{}", crate::f2!("сервер не принял пароль для {}", "the server rejected the password for {}", t.addr())),
            Some(255) => bail!("{}", crate::f2!("не удалось войти по SSH: {}", "the SSH login failed: {}", fail_reason(Some(255), &err))),
            c => bail!("{}", crate::f2!("вход прошёл, но команда на сервере упала (код {}): {}", "logged in, but the command failed on the server (code {}): {}", c.unwrap_or(-1), err)),
        }
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Причина неудачи словами: stderr бывает пуст (sshpass молчит при
/// неверном пароле, сервер рвёт соединение без слов) — тогда по коду.
pub(crate) fn fail_reason(code: Option<i32>, stderr: &str) -> String {
    let e = stderr.trim();
    if !e.is_empty() {
        return e.to_string();
    }
    match code {
        Some(5) => t2("сервер не принял пароль", "the server rejected the password").into(),
        Some(6) => t2("ключ сервера неизвестен", "the server host key is unknown").into(),
        Some(255) => t2("сервер закрыл соединение (SSH выключен, нет такого пользователя или вход запрещён)",
            "the server closed the connection (SSH off, no such user or login denied)").into(),
        Some(c) => crate::f2!("код выхода {}", "exit code {}", c),
        None => t2("прервано сигналом", "killed by a signal").into(),
    }
}

/// Команда ПАРОЛЕМ с данными в stdin (chpasswd, sudo -S). Пароль входа —
/// в env SSHPASS, данные — в stdin: ни то, ни другое не видно в `ps`.
/// Смена пароля с волны 5C ходит своим путём (pw_backends: ей нужен код
/// выхода sshpass), функция оставлена для команд с данными в stdin.
#[allow(dead_code)]
/// Пускает ли сервер паролем — ОДНА попытка (п. 30 «Проверить доступ»).
/// `Ok(false)` — сервер отверг пароль; `Err` — до входа не дошло (сеть,
/// sshpass). Защиту от подбора будить нельзя, поэтому без повторов.
pub(crate) fn password_login_ok(t: &Target, password: &str) -> Result<bool> {
    match run_with_password(t, password, "true") {
        Ok(_) => Ok(true),
        Err(e) if e.to_string().contains(t2("сервер не принял пароль", "the server rejected the password")) => Ok(false),
        // Вход был, а `true` упал — так не бывает, но вход прошёл: пускает.
        Err(e) if e.to_string().contains(t2("вход прошёл", "logged in")) => Ok(true),
        Err(e) => Err(e),
    }
}

pub(crate) fn run_with_password_stdin(t: &Target, password: &str, remote_cmd: &str, input: &str) -> Result<String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut args = vec!["-e".to_string(), "ssh".to_string()];
    args.extend(base_opts());
    for o in ["PubkeyAuthentication=no", "PreferredAuthentications=password,keyboard-interactive"] {
        args.push("-o".into());
        args.push(o.into());
    }
    args.extend(t.port_args());
    args.push(t.addr());
    args.push(remote_cmd.to_string());
    let mut child = Command::new(sshpass_bin())
        .args(&args)
        .env("SSHPASS", password)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn()
        .context(t2("запуск sshpass (установлен ли он?)", "starting sshpass (is it installed?)"))?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(input.as_bytes());
    }
    let out = child.wait_with_output().context(t2("ожидание ssh", "waiting for ssh"))?;
    if !out.status.success() {
        bail!("{}", crate::f2!("вход паролем или команда не прошли: {}", "the password login or the command failed: {}",
            fail_reason(out.status.code(), &String::from_utf8_lossy(&out.stderr))));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Чем входить вместо ключа 9A — на время одной операции службы с
/// записью (выдача и отзыв ключей людей, список authorized_keys): у
/// входа может быть свой закрытый ключ (разовый агент, sshkey.rs) или
/// только пароль. Поток запроса один, поэтому хватает thread_local.
pub(crate) enum Auth {
    /// Флаги ssh разового агента (`OneShot::ssh_opts`).
    Agent(Vec<String>),
    Password(zeroize::Zeroizing<String>),
}

thread_local! {
    static AUTH: std::cell::RefCell<Option<Auth>> = const { std::cell::RefCell::new(None) };
}

/// Держит подмену входа, пока жив.
pub(crate) struct AuthScope;
impl Drop for AuthScope {
    fn drop(&mut self) {
        AUTH.with(|a| *a.borrow_mut() = None);
    }
}

pub(crate) fn auth_scope(a: Auth) -> AuthScope {
    AUTH.with(|x| *x.borrow_mut() = Some(a));
    AuthScope
}

fn auth_password() -> Option<zeroize::Zeroizing<String>> {
    AUTH.with(|a| match &*a.borrow() {
        Some(Auth::Password(p)) => Some(p.clone()),
        _ => None,
    })
}

fn auth_agent_opts() -> Vec<String> {
    AUTH.with(|a| match &*a.borrow() {
        Some(Auth::Agent(o)) => o.clone(),
        _ => Vec::new(),
    })
}

/// Выполнить команду на сервере НАШИМ КЛЮЧОМ (через ssh-agent, слот 9A).
/// Только ключ: пароль запрещаем, чтобы проверка входа была честной.
pub(crate) fn run_with_key(t: &Target, remote_cmd: &str) -> Result<String> {
    if let Some(pw) = auth_password() {
        return run_with_password(t, &pw, remote_cmd);
    }
    let mut args = base_opts();
    args.extend(auth_agent_opts());
    args.push("-o".into());
    args.push("PasswordAuthentication=no".into());
    args.push("-o".into());
    args.push("KbdInteractiveAuthentication=no".into());
    args.extend(t.port_args());
    args.push(t.addr());
    args.push(remote_cmd.to_string());

    // ssh должен ходить к нашему ssh-agent (ключ 9A). Демон под launchd
    // не наследует SSH_AUTH_SOCK — задаём явно на сокет нашего агента.
    let out = Command::new("ssh")
        .args(&args)
        .env("SSH_AUTH_SOCK", crate::ssh::socket_path())
        .output()
        .context(t2("запуск ssh", "starting ssh"))?;
    if !out.status.success() {
        bail!("{}", crate::f2!("вход по ключу не прошёл: {}", "the key login failed: {}", fail_reason(out.status.code(), &String::from_utf8_lossy(&out.stderr))));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// То же, но с данными в stdin удалённой команды. Нужен паролю для
/// `sudo -S`: обычный аккаунт Ubuntu без NOPASSWD получает root только
/// так, а по ключу интерактивного пароля нет вовсе. В аргументы пароль
/// не идёт — там его видно в списке процессов.
pub(crate) fn run_with_key_stdin(t: &Target, remote_cmd: &str, input: &str) -> Result<String> {
    use std::io::Write;
    use std::process::Stdio;
    if let Some(pw) = auth_password() {
        return run_with_password_stdin(t, &pw, remote_cmd, input);
    }
    let mut args = base_opts();
    args.extend(auth_agent_opts());
    args.push("-o".into());
    args.push("PasswordAuthentication=no".into());
    args.push("-o".into());
    args.push("KbdInteractiveAuthentication=no".into());
    args.extend(t.port_args());
    args.push(t.addr());
    args.push(remote_cmd.to_string());
    let mut child = Command::new("ssh")
        .args(&args)
        .env("SSH_AUTH_SOCK", crate::ssh::socket_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context(t2("запуск ssh", "starting ssh"))?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(input.as_bytes());
    }
    let out = child.wait_with_output().context(t2("ожидание ssh", "waiting for ssh"))?;
    if !out.status.success() {
        bail!("{}", crate::f2!("команда с правами root не прошла: {}", "the root command failed: {}", fail_reason(out.status.code(), &String::from_utf8_lossy(&out.stderr))));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Выполнить команду от root: root — как есть; обычный аккаунт — через
/// `sudo -S` с паролем в stdin. `body` — то, что идёт в `sh -c '…'`.
fn run_as_root(t: &Target, password: &str, body: &str) -> Result<String> {
    if t.user == "root" {
        run_with_key(t, &format!("sh -c '{body}'"))
    } else {
        run_with_key_stdin(
            t,
            &format!("sudo -S -p '' sh -c '{body}'"),
            &format!("{password}\n"),
        )
    }
}

/// Отчёт о шагах — чтобы интерфейс показал, что именно произошло.
#[derive(Default)]
pub struct Report {
    pub steps: Vec<String>,
}
impl Report {
    fn ok(&mut self, s: &str) {
        self.steps.push(format!("✓ {s}"));
    }
}

/// Команда шага 1: наш ключ и строка пропуска (pass.rs) — «принимать
/// пропуска, подписанные этим ключом». Обе — идемпотентно. Строка
/// пропуска содержит тот же ключ, поэтому «ключ уже есть» проверяем по
/// строкам БЕЗ `cert-authority`: иначе на сервере, где лежит только
/// пропуск, сам ключ не был бы дописан.
pub(crate) fn install_script(key: &str, principal: &str) -> String {
    let ca = crate::pass::ca_line(key, principal);
    format!(
        // chmod — без права на провал: у Proxmox authorized_keys ссылка
        // в /etc/pve (pmxcfs), где chmod запрещён, а запись разрешена.
        "install -d -m 700 ~/.ssh && touch ~/.ssh/authorized_keys && \
         {{ chmod 600 ~/.ssh/authorized_keys 2>/dev/null; true; }} && \
         {{ [ ! -s ~/.ssh/authorized_keys ] || [ -z \"$(tail -c1 ~/.ssh/authorized_keys)\" ] || echo >> ~/.ssh/authorized_keys; }} && \
         {{ grep -F '{key}' ~/.ssh/authorized_keys | grep -qv '^cert-authority' || echo '{key}' >> ~/.ssh/authorized_keys; }} && \
         {{ grep -qF '{ca}' ~/.ssh/authorized_keys || echo '{ca}' >> ~/.ssh/authorized_keys; }}"
    )
}

/// Шаги 1–2 укрепления: положить наш ключ и ДОКАЗАТЬ вход по нему новой
/// сессией. Общие для «развернуть ключ» и «укрепить» — порядок один и тот
/// же, а закрытие пароля идёт только ПОСЛЕ успешной проверки (шаг 2), и
/// без неё не начинается. Пишет свои строки в общий отчёт.
fn install_and_verify(
    t: &Target,
    password: &str,
    pubkey: &str,
    r: &mut Report,
) -> Result<()> {
    // Шаг 1: дописать ключ идемпотентно (grep -q, иначе добавить).
    let key = pubkey.trim();
    if key.split_whitespace().count() < 2 {
        bail!("{}", t2("публичный ключ выглядит неправильно", "the public key looks wrong"));
    }
    let add = install_script(key, &crate::pass::principal(&t.user, &t.host, t.port));
    run_with_password(t, password, &add).context(t2("шаг 1: запись ключа", "step 1: writing the key"))?;
    r.ok("ключ и строка пропуска агентам дописаны в authorized_keys");

    // Шаг 2: проверить вход ПО КЛЮЧУ новой сессией. Без этого — ни шагу дальше.
    let who = run_with_key(t, "id -un").context(t2("шаг 2: проверка входа по ключу", "step 2: checking the key login"))?;
    if who.trim().is_empty() {
        bail!("{}", t2("шаг 2: вход по ключу дал пустой ответ", "step 2: the key login returned an empty answer"));
    }
    r.ok(&format!("вход по ключу проверен (id: {})", who.trim()));
    Ok(())
}

/// Развернуть ключ, НЕ трогая пароль: шаги 1–2 и стоп. Это «перейти на
/// SSH» без запирания — пароль остаётся запасным входом. Отдельная,
/// безопасная и обратимая операция; закрытие пароля — уже `harden`.
pub fn deploy_key(t: &Target, password: &str, pubkey: &str) -> Result<Report> {
    let mut r = Report::default();
    if let Err(e) = install_and_verify(t, password, pubkey, &mut r) {
        // Пароль записи не подошёл или его нет, а ключ на сервере уже
        // стоит: входим ключом и дописываем недостающее (строку пропуска).
        // Ключ не входит тоже — отдаём первую ошибку: она про суть.
        let add = install_script(pubkey.trim(), &crate::pass::principal(&t.user, &t.host, t.port));
        if run_with_key(t, &add).is_err() {
            return Err(e);
        }
        let mut r = Report::default();
        r.ok("ключ на сервере уже стоял — вошли им, строка пропуска агентам на месте");
        r.steps.push(crate::f2!("• вход по паролю записи не прошёл: {e:#}", "• the record's password login failed: {e:#}"));
        return Ok(r);
    }
    r.ok("пароль оставлен как запасной вход");
    Ok(r)
}

/// Укрепить SSH на сервере. `pubkey` — строка authorized_keys (наш 9A).
/// Порядок ниже нарушать нельзя: см. модульный комментарий.
pub fn harden(t: &Target, password: &str, pubkey: &str) -> Result<Report> {
    let mut r = Report::default();

    // Шаги 1–2: тот же обряд, что «развернуть ключ» — ключ и проверка.
    install_and_verify(t, password, pubkey, &mut r)?;

    let rollback = "cp -n /etc/ssh/sshd_config /etc/ssh/sshd_config.harden-bak; \
         echo \"cp -f /etc/ssh/sshd_config.harden-bak /etc/ssh/sshd_config && \
         (systemctl restart sshd 2>/dev/null || service ssh restart 2>/dev/null || \
          launchctl kickstart -k system/com.openssh.sshd 2>/dev/null)\" | at now + 5 minutes 2>/dev/null || true";
    let _ = run_as_root(t, password, rollback); // at может отсутствовать — не критично

    let apply = "\
        sed -i.bak -E \"s/^#?[[:space:]]*PasswordAuthentication.*/PasswordAuthentication no/\" /etc/ssh/sshd_config; \
        grep -q \"^PasswordAuthentication no\" /etc/ssh/sshd_config || echo \"PasswordAuthentication no\" >> /etc/ssh/sshd_config; \
        sed -i.bak2 -E \"s/^#?[[:space:]]*KbdInteractiveAuthentication.*/KbdInteractiveAuthentication no/\" /etc/ssh/sshd_config; \
        grep -q \"^KbdInteractiveAuthentication no\" /etc/ssh/sshd_config || echo \"KbdInteractiveAuthentication no\" >> /etc/ssh/sshd_config; \
        sshd -t";
    run_as_root(t, password, apply).context(t2(
        "шаг 3: не удалось выключить пароль — аккаунт должен состоять в группе sudo (или входите root). Ключ уже развёрнут, вход по паролю НЕ тронут",
        "step 3: could not turn the password off — the account must be in the sudo group (or log in as root). The key is already deployed, password login is UNTOUCHED"))?;
    r.ok("PasswordAuthentication no и KbdInteractiveAuthentication no");

    let restart = "systemctl reload sshd 2>/dev/null || \
        systemctl restart sshd 2>/dev/null || service ssh restart 2>/dev/null || \
        launchctl kickstart -k system/com.openssh.sshd 2>/dev/null || true";
    run_as_root(t, password, restart).context(t2("шаг 4: перезапуск sshd", "step 4: restarting sshd"))?;
    r.ok("sshd перезапущен, текущая сессия не тронута");

    // Шаг 5: третья сессия по ключу — доказательство, что не заперли себя.
    run_with_key(t, "true").context(t2("шаг 5: контрольная проверка входа по ключу", "step 5: the final check of the key login"))?;
    r.ok("вход по ключу после перезапуска подтверждён");

    // Шаг 6: отменить автооткат — всё хорошо.
    let _ = run_as_root(t, password, "atrm $(atq | awk \"{print \\$1}\") 2>/dev/null || true");
    r.ok("автооткат снят — вход теперь только по ключу");

    Ok(r)
}

/// Что реально видно на сервере, не заходя под root и не зная пароля.
///
/// Проба пароля — попытка входа способом «none»: подписи (и касания
/// ключа) она не требует, а sshd в отказе сам перечисляет разрешённые
/// способы — «Permission denied (publickey,password)». Пароль считаем
/// открытым и при keyboard-interactive: через него пароль спрашивается
/// тоже. Проба ключа — настоящий вход агентом (подпись, отсюда касание);
/// в тихом режиме её пропускают.
pub struct Probe {
    pub reachable: bool,
    /// None — пробу ключа не делали (тихий режим) или до неё не дошло.
    pub key_ok: Option<bool>,
    /// None — сервер недостижим, спросить было не у кого.
    pub password_open: Option<bool>,
    /// Чем сервер объяснил недостижимость — как есть, для карточки.
    pub note: String,
}

/// Список способов из отказа sshd: «…Permission denied (a,b,c)…» → [a,b,c].
/// Отказа в тексте нет — None: до аутентификации не дошло (сеть, имя, порт).
fn denied_methods(stderr: &str) -> Option<Vec<String>> {
    let tail = &stderr[stderr.rfind("Permission denied (")?..];
    let inner = &tail["Permission denied (".len()..tail.find(')')?];
    Some(inner.split(',').map(|s| s.trim().to_string()).collect())
}

/// Открытые ключи xFloat (рабочий и резервные) — файлами для `ssh -i`.
/// Только `.pub`: закрытой части нет и быть не может, поэтому ssh дойдёт
/// до «Server accepts key» и остановится, ничего не подписав — без касания.
fn probe_pub_files() -> Vec<std::path::PathBuf> {
    // Только из хранилища открытых ключей, к самому ключу не ходим:
    // обращение к YubiKey из пробы сбивало ему проверку PIN, и агенту
    // посреди работы прилетало окно PIN. Ключ рабочей железки туда
    // кладёт первая же подпись SSH (ssh::remember_pub) и выдача резерва.
    let mut lines: Vec<String> = Vec::new();
    for l in crate::daemon::ssh_pubs_load().into_values() {
        if !lines.iter().any(|x| x.split_whitespace().nth(1) == l.split_whitespace().nth(1)) {
            lines.push(l);
        }
    }
    let dir = crate::daemon::dir().join("probe-keys");
    let _ = std::fs::create_dir_all(&dir);
    let mut out = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let base = dir.join(format!("k{i}"));
        let _ = std::fs::remove_file(&base); // закрытой части тут не бывает
        if std::fs::write(base.with_extension("pub"), format!("{}\n", l.trim())).is_ok() {
            out.push(base);
        }
    }
    out
}

pub(crate) fn probe(t: &Target, _with_key: bool) -> Probe {
    let keys = probe_pub_files();
    // Свои опции, без base_opts: там LogLevel=ERROR, а у ssh побеждает
    // ПЕРВОЕ значение опции — он глушил бы строку «Server accepts key».
    let mut args: Vec<String> = vec!["-F".into(), "/dev/null".into(), "-v".into()];
    for o in ["StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null", "ConnectTimeout=8",
              "IdentityAgent=none", "IdentitiesOnly=yes", "BatchMode=yes",
              "PreferredAuthentications=publickey"] {
        args.push("-o".into());
        args.push(o.into());
    }
    for k in &keys {
        args.push("-o".into());
        args.push(format!("IdentityFile=\"{}\"", k.display()));
    }
    if keys.is_empty() {
        args.push("-o".into());
        args.push("IdentityFile=none".into());
    }
    args.extend(t.port_args());
    args.push(t.addr());
    args.push("exit".into());
    let out = match Command::new("ssh").args(&args).env_remove("SSH_AUTH_SOCK").output() {
        Ok(o) => o,
        Err(e) => return Probe { reachable: false, key_ok: None,
            password_open: None, note: e.to_string() },
    };
    let err = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        return Probe { reachable: true, key_ok: Some(false), password_open: Some(true),
            note: t2("сервер пускает вообще без аутентификации",
                     "the server allows unauthenticated logins").into() };
    }
    let accepted = err.contains("Server accepts key");
    let Some(methods) = denied_methods(&err) else {
        if accepted {
            return Probe { reachable: true, key_ok: Some(true), password_open: None, note: String::new() };
        }
        return Probe { reachable: false, key_ok: None, password_open: None,
            note: err.lines().rfind(|l| !l.starts_with("debug") && !l.starts_with("Warning")).unwrap_or_default().trim().to_string() };
    };
    let pw = methods.iter().any(|m| m == "password" || m == "keyboard-interactive");
    let key_ok = if keys.is_empty() { None } else { Some(accepted) };
    Probe { reachable: true, key_ok, password_open: Some(pw), note: String::new() }
}

/// Проверка без изменений: доходит ли ключ, включён ли ещё пароль.
/// Предпросмотр перед укреплением — ничего не трогает.
pub fn preview(t: &Target, password: &str) -> Result<Report> {
    let mut r = Report::default();
    let pw = run_with_password(t, password, "echo ok").is_ok();
    r.steps.push(format!(
        "{} вход паролем сейчас {}",
        if pw { "•" } else { "✓" },
        if pw { "работает (закроется кнопкой «Отключить вход по паролю»)" } else { "уже закрыт" }
    ));
    match run_with_key(t, "id -un") {
        Ok(who) => r.ok(&format!("вход по нашему ключу уже работает (id: {})", who.trim())),
        Err(_) => r.steps.push("• наш ключ ещё не в authorized_keys".into()),
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::denied_methods;

    /// Ключ и строка пропуска ставятся одной командой, каждая — один раз.
    /// Проверяем настоящим шеллом на временной папке.
    #[cfg(unix)]
    #[test]
    fn klyuch_i_propusk_stavyatsya_po_odnomu_razu() {
        let home = std::env::temp_dir().join(format!("xf-install-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let key = "ssh-rsa AAAAB3NzaC1yc2E xfloat test";
        let script = super::install_script(key, "xf-0a1b");
        let run = || {
            let st = std::process::Command::new("sh").arg("-c").arg(&script).env("HOME", &home).status().unwrap();
            assert!(st.success());
            std::fs::read_to_string(home.join(".ssh/authorized_keys")).unwrap()
        };
        let ca = format!("cert-authority,principals=\"xf-0a1b\" {key}");
        let want = format!("{key}\n{ca}\n");
        assert_eq!(run(), want);
        assert_eq!(run(), want, "повтор ничего не дублирует");
        // Ключ уже лежал — дописывается только пропуск.
        std::fs::write(home.join(".ssh/authorized_keys"), format!("ssh-ed25519 AAAA other\n{key}\n")).unwrap();
        assert_eq!(run(), format!("ssh-ed25519 AAAA other\n{key}\n{ca}\n"));
        // Лежал только пропуск — ключ дописывается.
        std::fs::write(home.join(".ssh/authorized_keys"), format!("{ca}\n")).unwrap();
        assert_eq!(run(), format!("{ca}\n{key}\n"));
        // Строка пропуска на другой вход (другой адрес той же машины) —
        // своя добавляется рядом.
        let other = format!("cert-authority,principals=\"xf-ffff\" {key}");
        std::fs::write(home.join(".ssh/authorized_keys"), format!("{key}\n{other}\n")).unwrap();
        assert_eq!(run(), format!("{key}\n{other}\n{ca}\n"));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn methods_parse() {
        // Обычный отказ: способы в скобках, «password» на месте.
        let e = "user@h: Permission denied (publickey,password).";
        assert_eq!(denied_methods(e).unwrap(), ["publickey", "password"]);
        // Закрытый сервер: только ключ.
        let e = "u@h: Permission denied (publickey).";
        assert_eq!(denied_methods(e).unwrap(), ["publickey"]);
        // gssapi-шум не мешает, разбор — по последнему отказу в тексте.
        let e = "Warning: Permanently added 'h' (ED25519).\r\n\
                 u@h: Permission denied (publickey,gssapi-keyex,gssapi-with-mic,keyboard-interactive).";
        let m = denied_methods(e).unwrap();
        assert!(m.contains(&"keyboard-interactive".to_string()));
        assert!(!m.contains(&"password".to_string()));
        // До аутентификации не дошло — разбирать нечего.
        assert!(denied_methods("ssh: connect to host h port 22: Connection timed out").is_none());
        assert!(denied_methods("").is_none());
    }
}
