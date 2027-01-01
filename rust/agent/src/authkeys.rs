//! Реестр доверенных ключей на сервере: кто пускается в authorized_keys.
//!
//! Это и есть рабочая часть фазы 4 для SSH: «потерянный ключ отозвать
//! невозможно — лечится только ротацией доступов». Здесь ключи на сервер
//! ДОБАВЛЯЮТСЯ (например, публичный ключ резервного YubiKey — у него
//! свой 9A) и ОТЗЫВАЮТСЯ (ключ утерянной железки).
//!
//! Правило «не запереться» зашито жёстко: перед удалением вход текущим
//! ключом проверяется НОВОЙ сессией; удаление собственного ключа агента
//! требует явного force — после него этим агентом не войти.

use crate::daemon::t2;
use crate::harden_ssh::{run_with_key, Target};
use anyhow::{bail, Context, Result};
use ssh_key::{HashAlg, PublicKey};

pub struct KeyEntry {
    pub fingerprint: String,
    pub alg: String,
    pub comment: String,
    /// Это ключ ЭТОГО агента (слот 9A воткнутого ключа).
    pub ours: bool,
    /// Полная строка — нужна для точного удаления.
    pub line: String,
    /// Срок из опции `expiry-time` (временная выдача), если стоит:
    /// «YYYYMMDDHHMMSSZ». Пусто — бессрочный ключ.
    pub expiry: String,
    /// Строка `cert-authority`: не сам ключ, а «принимать пропуска,
    /// подписанные этим ключом» (pass.rs). У нашего ключа таких строк на
    /// сервере две — ключ и пропуск; в списке они должны различаться.
    pub pass: bool,
}

/// Проверить срок временной выдачи: ровно 14 цифр и суффикс Z (UTC).
/// Строгая проверка ДО шелла: срок уходит в опцию authorized_keys, и
/// вольного текста там быть не должно.
pub fn valid_expiry(s: &str) -> bool {
    s.len() == 15
        && s.ends_with('Z')
        && s[..14].bytes().all(|b| b.is_ascii_digit())
}

/// Отделить опции (стоят перед типом ключа) от самого ключа. Нужно, чтобы
/// строку с `expiry-time="…"` можно было и разобрать (отпечаток берётся с
/// ключевой части), и показать срок.
fn split_options(line: &str) -> (&str, &str) {
    for kt in [
        "ssh-rsa ", "ssh-ed25519 ", "ssh-dss ", "ecdsa-sha2-",
        "sk-ssh-ed25519@", "sk-ecdsa-sha2-",
    ] {
        if let Some(pos) = line.find(kt) {
            return (line[..pos].trim_end(), &line[pos..]);
        }
    }
    ("", line)
}

/// Стоит ли среди опций `cert-authority` (регистр опций sshd не важен).
fn is_ca(opts: &str) -> bool {
    // Запятые внутри кавычек (principals="a,b", command="…") — не границы.
    let mut quoted = false;
    opts.split(|c: char| {
        if c == '"' {
            quoted = !quoted;
        }
        c == ',' && !quoted
    }).any(|o| o.trim().eq_ignore_ascii_case("cert-authority"))
}

/// Достать срок из опций: expiry-time="…".
fn expiry_of(opts: &str) -> String {
    opts.split(',')
        .find_map(|o| o.trim().strip_prefix("expiry-time=\""))
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or("")
        .to_string()
}

fn our_key() -> Option<PublicKey> {
    crate::ssh::pub_line().ok().and_then(|l| PublicKey::from_openssh(&l).ok())
}

/// Команда чтения authorized_keys нужного аккаунта. Пусто/свой — домашний
/// каталог того, кем вошли; иначе — по getent того аккаунта.
fn ak_read(login: Option<&str>, connect_user: &str) -> String {
    match login {
        Some(l) if !l.is_empty() && l != connect_user => format!(
            "h=$(getent passwd {l} | cut -d: -f6);              cat \"$h/.ssh/authorized_keys\" 2>/dev/null || true"
        ),
        _ => "cat ~/.ssh/authorized_keys 2>/dev/null || true".into(),
    }
}

fn run_root(t: &Target, password: Option<&str>, inner: &str) -> Result<String> {
    if t.user == "root" {
        return run_with_key(t, inner);
    }
    match password.filter(|p| !p.is_empty()) {
        Some(pw) => crate::harden_ssh::run_with_key_stdin(
            t,
            &format!("sudo -S -p '' sh -c {}", sq(inner)),
            &format!("{pw}\n"),
        ),
        None => run_with_key(t, &format!("sudo -n sh -c {}", sq(inner))),
    }
}

/// Разобрать одну строку authorized_keys в KeyEntry.
fn parse_entry(line: &str, ours: Option<&PublicKey>) -> KeyEntry {
    let (opts, keypart) = split_options(line);
    match PublicKey::from_openssh(keypart) {
        Ok(k) => KeyEntry {
            fingerprint: k.fingerprint(HashAlg::Sha256).to_string(),
            alg: k.algorithm().to_string(),
            comment: k.comment().to_string(),
            ours: ours.map(|o| o.key_data() == k.key_data()).unwrap_or(false),
            line: line.to_string(),
            expiry: expiry_of(opts),
            pass: is_ca(opts),
        },
        // Неразборная строка — показываем честно, отзывать её можно.
        Err(_) => KeyEntry {
            fingerprint: String::new(),
            alg: "?".into(),
            comment: line.chars().take(40).collect(),
            ours: false,
            line: line.to_string(),
            expiry: expiry_of(opts),
            pass: is_ca(opts),
        },
    }
}

/// Прочитать authorized_keys аккаунта (пусто/свой — того, кем вошли).
/// Чтение чужого требует root: root-сессия, пароль для sudo или NOPASSWD.
pub fn list(t: &Target, login: Option<&str>, password: Option<&str>) -> Result<Vec<KeyEntry>> {
    let inner = ak_read(login, &t.user);
    let raw = match login {
        Some(l) if !l.is_empty() && l != t.user => run_root(t, password, &inner)?,
        _ => run_with_key(t, &inner)?,
    };
    let ours = our_key();
    Ok(raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| parse_entry(l, ours.as_ref()))
        .collect())
}

pub fn list_all(
    t: &Target,
    password: Option<&str>,
) -> Result<Vec<(String, Vec<KeyEntry>)>> {
    let inner = "getent passwd | while IFS=: read u x uid g gecos h sh; do \
        f=\"$h/.ssh/authorized_keys\"; \
        if [ -f \"$f\" ]; then echo \"## $u\"; cat \"$f\"; fi; done";
    let raw = if t.user == "root" || password.is_some_and(|p| !p.is_empty()) {
        run_root(t, password, inner)?
    } else {
        // Прав на чужие файлы нет — показываем свой, а не пустоту.
        return Ok(vec![(t.user.clone(), list(t, None, None)?)]);
    };
    let ours = our_key();
    let mut out: Vec<(String, Vec<KeyEntry>)> = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if let Some(login) = line.strip_prefix("## ") {
            out.push((login.trim().to_string(), Vec::new()));
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((_, keys)) = out.last_mut() {
            keys.push(parse_entry(line, ours.as_ref()));
        }
    }
    out.retain(|(_, keys)| !keys.is_empty());
    Ok(out)
}

/// Экранирование для одинарных кавычек шелла.
fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Имя аккаунта, которое можно без страха вставить в командную строку
/// сервера. Проверяем ДО шелла, а не экранируем: логин — не свободный
/// текст, и `useradd` с фокусами в имени не нужен никому.
/// Завершить все сеансы личного аккаунта (после отзыва его последнего
/// ключа): открытая сессия пережила бы отзыв. root и аккаунт, которым
/// входим сами, не трогаем никогда.
pub fn end_sessions(t: &Target, login: &str, password: Option<&str>) -> Result<()> {
    if !valid_login(login) || login == "root" || login == t.user {
        return Ok(());
    }
    run_root(t, password, &format!("pkill -KILL -u {} || true", sq(login))).map(|_| ())
}

pub fn valid_login(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 32
        && l.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && l.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-'
        })
}

/// Команда на сервере: положить ключ в authorized_keys аккаунта `login`,
/// заведя аккаунт, если его нет. Отдельной функцией — чтобы проверять
/// сборку команды тестом, не трогая сеть.
///
/// По умолчанию аккаунт заводится БЕЗ прав: доступ — это вход, а не
/// власть. `admin` добавляет в группу sudo или wheel — какая есть на
/// этом сервере (Debian и RHEL зовут её по-разному); нет ни той ни
/// другой — отказ кодом 23, а не молчаливо обычный аккаунт: человек
/// просил администратора, и «вроде дал» хуже, чем «не смог».
pub fn grant_script(login: &str, line: &str, admin: bool, expiry: &str) -> String {
    let sudo = if admin {
        format!(
            "if getent group sudo >/dev/null; then usermod -aG sudo {login}; \
             elif getent group wheel >/dev/null; then usermod -aG wheel {login}; \
             else exit 23; fi; "
        )
    } else {
        String::new()
    };
    // Временная выдача — опцией самого sshd: expiry-time. После срока
    // sshd перестаёт принимать ключ САМ, даже если наше приложение больше
    // не запустится, — надёжнее любого нашего таймера. Формат проверен
    // valid_expiry, вольного текста в строке нет.
    let full = if expiry.is_empty() {
        line.to_string()
    } else {
        format!("expiry-time=\"{expiry}\" {line}")
    };
    format!(
        "id -u {login} >/dev/null 2>&1 || useradd -m {login} || exit 21; \
         {sudo}h=$(getent passwd {login} | cut -d: -f6); [ -n \"$h\" ] || exit 22; \
         mkdir -p \"$h/.ssh\" && chmod 700 \"$h/.ssh\" && \
         grep -qxF {key} \"$h/.ssh/authorized_keys\" 2>/dev/null || \
         echo {key} >> \"$h/.ssh/authorized_keys\"; \
         chmod 600 \"$h/.ssh/authorized_keys\" && \
         chown -R {login}: \"$h/.ssh\" && \
         cat \"$h/.ssh/authorized_keys\"",
        key = sq(&full)
    )
}

pub fn grant(
    t: &Target,
    pubkey_line: &str,
    login: Option<&str>,
    admin: bool,
    expiry: &str,
    password: Option<&str>,
) -> Result<String> {
    let line = pubkey_line.trim();
    let k = PublicKey::from_openssh(line)
        .map_err(|e| anyhow::anyhow!("{}", crate::f2!("это не публичный ключ OpenSSH: {e}", "this is not an OpenSSH public key: {e}")))?;
    let fp = k.fingerprint(HashAlg::Sha256).to_string();
    if !expiry.is_empty() && !valid_expiry(expiry) {
        bail!("{}", t2(
            "срок временной выдачи должен быть в формате YYYYMMDDHHMMSSZ",
            "the temporary-access expiry must be in the YYYYMMDDHHMMSSZ format"));
    }
    // Ожидаемая строка в authorized_keys — с опцией срока, если он задан.
    let want_line = if expiry.is_empty() {
        line.to_string()
    } else {
        format!("expiry-time=\"{expiry}\" {line}")
    };

    if let Some(login) = login.filter(|l| !l.is_empty() && *l != t.user) {
        if !valid_login(login) {
            bail!("{}", t2(
                "имя аккаунта: строчные латинские, цифры, «-» и «_», до 32 знаков",
                "account name: lowercase latin, digits, “-” and “_”, up to 32 chars"));
        }
        // Чужой authorized_keys и useradd требуют root: root-сессия,
        // sudo с паролем (stdin) или NOPASSWD. Иначе — честный отказ,
        // а не полусозданный аккаунт.
        let script = grant_script(login, line, admin, expiry);
        let out = run_root(t, password, &script).map_err(|e| {
            if admin && e.to_string().contains("23") {
                anyhow::anyhow!("{}", t2(
                    "на сервере нет ни группы sudo, ни wheel — администратора этим путём не выдать",
                    "the server has neither a sudo nor a wheel group — cannot grant admin this way"))
            } else {
                anyhow::anyhow!("{}", crate::f2!(
                    "не вышло положить ключ аккаунту {login}: {e} — аккаунт, которым входим, должен состоять в группе sudo (или входите root)",
                    "failed to place the key for account {login}: {e} — the connecting account must be in the sudo group (or log in as root)"))
            }
        })?;
        // Проверка чтением: сервер сам показал, что ключ лёг.
        if !out.lines().any(|l| l.trim() == want_line) {
            bail!("{}", t2(
                "ключ не появился в authorized_keys аккаунта — сервер его не принял",
                "the key did not appear in the account’s authorized_keys — the server did not accept it"));
        }
        return Ok(fp);
    }

    if list(t, None, None)?.iter().any(|e| e.line == want_line) {
        return Ok(fp); // уже стоит
    }
    run_with_key(
        t,
        &format!(
            "mkdir -p ~/.ssh && chmod 700 ~/.ssh && \
             echo {} >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys",
            sq(&want_line)
        ),
    )?;
    // Проверка чтением: ключ действительно лёг.
    if !list(t, None, None)?.iter().any(|e| e.line == want_line) {
        bail!("{}", t2("ключ не появился в authorized_keys — сервер его не принял", "the key did not appear in authorized_keys — the server did not accept it"));
    }
    Ok(fp)
}

/// Какие строки снять: по точной строке — её одну; по отпечатку — все
/// строки с этим ключом. Ключ, снятый с сервера, не должен остаться там
/// строкой пропуска (`cert-authority`): «у этого ключа здесь больше нет
/// доступа» — значит, ни в каком виде.
fn revoke_lines<'a>(entries: &'a [KeyEntry], selector: &str) -> Vec<&'a str> {
    if let Some(e) = entries.iter().find(|e| e.line == selector) {
        return vec![e.line.as_str()];
    }
    entries.iter().filter(|e| !e.fingerprint.is_empty() && e.fingerprint == selector).map(|e| e.line.as_str()).collect()
}

/// Отозвать ключ по отпечатку (или полной строке для неразборных).
/// Перед удалением — проверка входа новой сессией: не запрёмся.
/// Свой ключ удаляется только с force: после этого этим агентом не войти.
///
/// `login` — из чьего authorized_keys убрать: пусто/свой — того, кем
/// вошли; иначе именной аккаунт (правка чужого файла — root или sudo).
/// Так отзывается временная или ручная выдача коллеге, не трогая наш
/// собственный вход.
pub fn revoke(
    t: &Target,
    fingerprint: &str,
    login: Option<&str>,
    force_own: bool,
    password: Option<&str>,
) -> Result<()> {
    let entries = list(t, login, password)?;
    let lines = revoke_lines(&entries, fingerprint);
    if lines.is_empty() {
        bail!("{}", t2("такого ключа на сервере нет", "there is no such key on the server"));
    }
    // «Свой» имеет смысл только в СВОЁМ authorized_keys: ключ агента в
    // чужом аккаунте — обычная выдача, убирать её можно без force. Строка
    // пропуска — не вход: без неё этим ключом войти по-прежнему можно.
    let own = entries.iter().any(|e| e.ours && !e.pass && lines.contains(&e.line.as_str()))
        && login.filter(|l| !l.is_empty() && *l != t.user).is_none();
    if own && !force_own {
        bail!(
            "{}", t2("это ключ ЭТОГО агента — после удаления вход этим ключом пропадёт; \
             отзыв своего ключа требует явного подтверждения (force)",
                     "this is THIS agent's key — after the removal the login by it is gone; \
             revoking your own key needs an explicit confirmation (force)")
        );
    }

    // Вход живой прямо сейчас — новой сессией, не верой.
    run_with_key(t, "true").context(t2("проверка входа перед удалением не прошла — ничего не трогаем", "the login check before removal failed — we are not touching anything"))?;

    // Путь к authorized_keys нужного аккаунта.
    let named = login.filter(|l| !l.is_empty() && *l != t.user);
    let hpref = match named {
        Some(l) => format!("h=$(getent passwd {l} | cut -d: -f6); "),
        None => "h=~; ".into(),
    };
    // Транзакционно: бэкап остаётся на сервере на случай гонки.
    let inner = format!(
        "{hpref}cp \"$h/.ssh/authorized_keys\" \"$h/.ssh/authorized_keys.bak-agent\" && \
         (grep -vxF {} \"$h/.ssh/authorized_keys.bak-agent\" || true) > \"$h/.ssh/authorized_keys\" && \
         chmod 600 \"$h/.ssh/authorized_keys\"",
        lines.iter().map(|l| format!("-e {}", sq(l))).collect::<Vec<_>>().join(" ")
    );
    if named.is_some() {
        run_root(t, password, &inner)?;
    } else {
        run_with_key(t, &inner)?;
    }

    if entries.iter().any(|e| e.ours && lines.contains(&e.line.as_str())) {
        crate::daemon::pass_skip(&crate::pass::principal(named.unwrap_or(&t.user), &t.host, t.port), true);
    }

    if own && !force_own {
        // Удаляли СВОЙ (в своём же файле) — наш вход обязан жить; иначе
        // честно кричим, бэкап лежит на сервере рядом.
        run_with_key(t, "true").context(t2(
            "после удаления вход НЕ работает — на сервере остался ~/.ssh/authorized_keys.bak-agent",
            "after the removal the login does NOT work — ~/.ssh/authorized_keys.bak-agent is left on the server",
        ))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Строка пропуска (cert-authority) — тот же ключ, но не ключ: в
    /// списке она помечена, отпечаток и «наш» — по ключевой части.
    #[test]
    fn stroka_propuska_otlichaetsya_ot_klyucha() {
        let k = ssh_key::PrivateKey::random(&mut rand::thread_rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let line = k.public_key().to_openssh().unwrap();
        let ours = PublicKey::from_openssh(&line).unwrap();
        let plain = parse_entry(&line, Some(&ours));
        assert!(plain.ours && !plain.pass);
        let ca = parse_entry(&crate::pass::ca_line(&line, "xf-0a1b"), Some(&ours));
        assert!(ca.ours && ca.pass);
        assert_eq!(ca.fingerprint, plain.fingerprint);
        // Среди других опций и в другом регистре.
        let mixed = parse_entry(&format!("no-pty,Cert-Authority,expiry-time=\"20270101000000Z\" {line}"), None);
        assert!(mixed.pass && !mixed.ours);
        assert_eq!(mixed.expiry, "20270101000000Z");
        // Слово внутри чужой опции — не пропуск.
        assert!(!parse_entry(&format!("command=\"cert-authority\" {line}"), None).pass);
        assert!(!parse_entry(&format!("command=\"a,cert-authority,b\" {line}"), None).pass);
        assert!(parse_entry(&format!("principals=\"a,b\",cert-authority {line}"), None).pass);

        // Отзыв по отпечатку снимает ключ целиком — и строку пропуска;
        // по точной строке — только её.
        let (fp, ca_text, plain_text) = (plain.fingerprint.clone(), ca.line.clone(), plain.line.clone());
        let other = ssh_key::PrivateKey::random(&mut rand::thread_rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let stranger = parse_entry(&other.public_key().to_openssh().unwrap(), None);
        let all = vec![plain, stranger, ca];
        assert_eq!(revoke_lines(&all, &fp), [plain_text.as_str(), ca_text.as_str()]);
        assert_eq!(revoke_lines(&all, &ca_text), [ca_text.as_str()]);
        assert!(revoke_lines(&all, "SHA256:none").is_empty());
    }

    #[test]
    fn login_otseivaet_musor() {
        // Разрешённое — обычные unix-имена.
        for ok in ["deploy", "ivan-petrov", "_svc", "a1", "x"] {
            assert!(valid_login(ok), "{ok} должен пройти");
        }
        // Запрещённое — всё, что имеет шанс стать командой или флагом.
        for bad in [
            "", "Ivan", "1abc", "-rf", "a b", "a;b", "a'b", "a$b", "иван",
            "верылонгназваниекотороедлиннеетридцатидвухсимволовточно",
        ] {
            assert!(!valid_login(bad), "«{bad}» не должен пройти");
        }
    }

    #[test]
    fn skript_vydachi_sobran_bezopasno() {
        // Ключ с одинарной кавычкой обязан приехать заэкранированным —
        // иначе комментарий ключа дописывает команды к useradd.
        let s = grant_script("deploy", "ssh-rsa AAAA x'y", false, "");
        assert!(s.contains("useradd -m deploy"));
        assert!(s.contains(r"'ssh-rsa AAAA x'\''y'"), "{s}");
        // Проверка чтением встроена в саму команду.
        assert!(s.trim_end().ends_with(r#"cat "$h/.ssh/authorized_keys""#));
        // Аккаунт заводится без прав: никаких sudo/групп в команде.
        assert!(!s.contains("usermod"), "без admin прав не раздаём");
        assert!(!s.contains("sudo"), "без admin никакого sudo в команде");
    }

    #[test]
    fn vremennaya_vydacha_stavit_expiry_time() {
        let s = grant_script("deploy", "ssh-ed25519 AAAA k", false, "20260901120000Z");
        assert!(s.contains(r#"'expiry-time="20260901120000Z" ssh-ed25519 AAAA k'"#), "{s}");
        let s2 = grant_script("deploy", "ssh-ed25519 AAAA k", false, "");
        assert!(!s2.contains("expiry-time"), "{s2}");
    }

    #[test]
    fn srok_proveryaetsya() {
        assert!(valid_expiry("20260901120000Z"));
        for bad in ["", "20260901120000", "2026Z", "20260901120000z",
                    "2026090112000ZZ", "abcdefghijklmnZ"] {
            assert!(!valid_expiry(bad), "«{bad}» не должен пройти");
        }
    }

    #[test]
    fn opcii_otdelyayutsya_i_srok_chitaetsya() {
        let (opts, key) = split_options(
            r#"expiry-time="20260901120000Z",no-pty ssh-ed25519 AAAA c"#);
        assert_eq!(opts, r#"expiry-time="20260901120000Z",no-pty"#);
        assert_eq!(key, "ssh-ed25519 AAAA c");
        assert_eq!(expiry_of(opts), "20260901120000Z");
        let (o2, k2) = split_options("ssh-rsa AAAA c");
        assert_eq!(o2, "");
        assert_eq!(k2, "ssh-rsa AAAA c");
        assert_eq!(expiry_of(o2), "");
    }

    #[test]
    fn admin_cherez_gruppu_i_s_otkazom() {
        let s = grant_script("deploy", "ssh-rsa AAAA c", true, "");
        // Обе породы серверов: Debian зовёт группу sudo, RHEL — wheel.
        assert!(s.contains("usermod -aG sudo deploy"));
        assert!(s.contains("usermod -aG wheel deploy"));
        // Нет ни той ни другой — отказ, а не молчаливо обычный аккаунт.
        assert!(s.contains("exit 23"));
    }
}
