
use super::*;
use crate::people::Person;
use crate::people_keys::{self as pk, Known, Who};

/// Метка формы «ключ убрать» (в `sshkeys` приходит «-»).
const SSHKEY_DROP: &str = "\u{1}drop";

/// Сколько живёт разовый агент: агенту — ровно на вход, окну — пока
/// человек дождётся терминала.
const AGENT_TTL_MCP: u64 = 60;
const AGENT_TTL_APP: u64 = 120;

fn err(e: impl std::fmt::Display) -> Value {
    json!({"ok": false, "error": e.to_string()})
}

/// Хост, порт и логин из адреса входа/записи (как у `mcp_key_deploy`).
fn host_port(addr: &str) -> (String, u16) {
    let mut x = addr.trim().to_string();
    if let Some(i) = x.find("://") {
        x = x[i + 3..].to_string();
    }
    let x = x.split('/').next().unwrap_or("").rsplit('@').next().unwrap_or("").to_string();
    match x.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), p.parse().unwrap_or(22)),
        _ => (x, 22),
    }
}

/// Человек из справочника: по id или точному имени (без учёта регистра).
fn find_person(q: &str) -> Result<Person, String> {
    let q = q.trim();
    let all = crate::people::list();
    if let Some(p) = all.iter().find(|p| p.id == q) {
        return Ok(p.clone());
    }
    let hits: Vec<&Person> = all.iter().filter(|p| p.name.to_lowercase() == q.to_lowercase()).collect();
    match hits.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(crate::f2!("в «Людях» нет «{q}» — нужен id или точное ФИО",
                             "“{q}” is not in People — give the id or the exact name")),
        _ => Err(crate::f2!("в «Людях» несколько «{q}» — укажи id", "several “{q}” in People — give the id")),
    }
}

/// Готовый вход на сервер: цель и (если надо) подмена ключа 9A на ключ
/// или пароль входа. Держит разовый агент, пока жив.
struct Conn {
    t: crate::harden_ssh::Target,
    /// Пароль для sudo -S — чужие authorized_keys правит root.
    sudo: Option<Zeroizing<String>>,
    _scope: Option<crate::harden_ssh::AuthScope>,
    _agent: Option<crate::sshkey::Guard>,
    /// Разовые агенты промежуточного хоста (owner_conn).
    _more: Vec<crate::sshkey::Guard>,
}

impl Conn {
    fn words(&self) -> String {
        format!("{}@{}:{}", self.t.user, self.t.host, self.t.port)
    }
    fn sudo(&self) -> Option<&str> {
        self.sudo.as_deref().map(String::as_str)
    }
}

/// Подмена входа окна на время одной операции «Доступов»: флаги ssh и
/// разовые агенты. Сначала снимается подмена, потом гаснут агенты.
pub(super) struct KeyScope {
    _scope: crate::harden_ssh::AuthScope,
    _agents: Vec<crate::sshkey::Guard>,
}

impl Daemon {
    /// Наш ключ, ключи резервов и людей — чтобы назвать строки сервера.
    fn keys_known(&self) -> Known {
        let backups: Vec<(String, String)> = ssh_pubs_load().into_iter().collect();
        Known::new(crate::ssh::pub_line().ok(), &backups, &crate::people::list())
    }

    pub(super) fn keys_accounts_json(&self, t: &crate::harden_ssh::Target,
                                      accounts: &[(String, Vec<crate::authkeys::KeyEntry>)]) -> Value {
        let known = self.keys_known();
        let mut seen = Vec::new();
        let mut logins = Vec::new();
        let out: Vec<Value> = accounts.iter().map(|(login, keys)| {
            let login = if login.is_empty() { t.user.clone() } else { login.clone() };
            logins.push(login.clone());
            json!({"login": login, "keys": keys.iter().map(|k| {
                let who = if k.ours { Who::Ours } else { known.who(&k.line) };
                if let Who::Person(id, name) = &who {
                    seen.push((login.clone(), id.clone(), name.clone(), k.fingerprint.clone()));
                }
                json!({"fingerprint": k.fingerprint, "alg": k.alg, "comment": k.comment,
                       "ours": k.ours, "expiry": k.expiry, "pass": k.pass,
                       "who": who.kind(), "name": who.name(),
                       "person": match &who { Who::Person(id, _) => id.as_str(), _ => "" }})
            }).collect::<Vec<_>>()})
        }).collect();
        let _ = pk::reconcile(&t.host, t.port, &logins, &seen, Self::now_secs());
        json!(out)
    }

    /// Положить ключи человека аккаунту `login` (пусто — тому, кем входим).
    /// Идемпотентно по САМОМУ ключу: такой уже стоит (с любым
    /// комментарием) — второй строкой не дописываем. Ответ — отпечатки.
    fn person_grant_core(t: &crate::harden_ssh::Target, p: &Person, login: Option<&str>, sudo: Option<&str>)
        -> Result<Vec<String>, String> {
        let keys = pk::person_keys(p);
        if keys.is_empty() {
            return Err(crate::f2!("у «{}» в карточке нет открытых ключей SSH", "“{}” has no SSH public keys on the card", p.name));
        }
        let login = login.filter(|l| !l.is_empty() && *l != t.user);
        // Нет аккаунта или прав прочитать — не беда: выдача скажет сама.
        let have = crate::authkeys::list(t, login, sudo).unwrap_or_default();
        let mut fps = Vec::new();
        for (line, k) in keys {
            let fp = pk::fingerprint(&k);
            if !have.iter().any(|e| e.fingerprint == fp) {
                crate::authkeys::grant(t, &pk::grant_line(&line, &p.name), login, false, "", sudo)
                    .map_err(|e| format!("{e:#}"))?;
            }
            fps.push(fp);
        }
        Ok(fps)
    }

    /// Убрать строки, которые выбирает `pick` (по ключу человека или по
    /// отпечатку), из аккаунта `login` или из всех читаемых. Прочие
    /// строки остаются. Ответ — (аккаунт, отпечаток) убранного.
    fn keys_revoke_core(t: &crate::harden_ssh::Target, login: Option<&str>, sudo: Option<&str>,
                        pick: &dyn Fn(&crate::authkeys::KeyEntry) -> bool) -> Result<Vec<(String, String)>, String> {
        let login = login.filter(|l| !l.is_empty());
        let accounts = match login {
            Some(l) => vec![(l.to_string(), crate::authkeys::list(t, Some(l), sudo).map_err(|e| format!("{e:#}"))?)],
            None => crate::authkeys::list_all(t, sudo).map_err(|e| format!("{e:#}"))?,
        };
        let mut gone = Vec::new();
        for (acc, entries) in &accounts {
            let named = Some(acc.as_str()).filter(|a| *a != t.user);
            for e in entries.iter().filter(|e| !e.ours && pick(e)) {
                let id = if e.fingerprint.is_empty() { e.line.as_str() } else { e.fingerprint.as_str() };
                crate::authkeys::revoke(t, id, named, false, sudo).map_err(|e| format!("{e:#}"))?;
                gone.push((acc.clone(), e.fingerprint.clone()));
            }
        }
        if gone.is_empty() {
            return Err(t2("таких ключей на сервере не нашлось — ничего не изменено",
                          "no such keys on the server — nothing was changed").into());
        }
        Ok(gone)
    }

    /// Выбор строк человека: по данным ключа, не по комментарию.
    fn person_pick(p: &Person) -> impl Fn(&crate::authkeys::KeyEntry) -> bool {
        let fps: Vec<String> = pk::person_keys(p).iter().map(|(_, k)| pk::fingerprint(k)).collect();
        move |e| fps.contains(&e.fingerprint)
    }

    pub(super) fn keys_app_op(&self, action: &str, req: &Value) -> Value {
        if matches!(&*self.state.lock().unwrap(), State::Locked) {
            return locked();
        }
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        match action {
            "people_access" => pk::grants_json(),
            "ssh_key_agent" => self.ssh_key_agent_app(&s("name"), &s("access"), req.get("pin").and_then(Value::as_str)),
            _ => {
                if !crate::device::verified() {
                    return err(t2("агент заблокирован — сначала разблокируйте", "the agent is locked — unlock it first"));
                }
                let host = s("host");
                if host.is_empty() {
                    return err(t2("нужен host", "host is required"));
                }
                // Закрытый ключ входа записи и «ходить через» — если окно
                // назвало вход; иначе ключ YubiKey, как было.
                let _key = match self.app_key_scope(req) {
                    Ok(k) => k,
                    Err(v) => return v,
                };
                let user = Some(s("user")).filter(|u| !u.is_empty()).unwrap_or_else(|| "root".into());
                let t = crate::harden_ssh::Target {
                    host: host.clone(), user,
                    port: req.get("port").and_then(Value::as_u64).unwrap_or(22) as u16,
                };
                let p = match find_person(&s("person")) {
                    Ok(p) => p,
                    Err(e) => return err(e),
                };
                let login = s("login");
                if !login.is_empty() && !crate::authkeys::valid_login(&login) {
                    return err(t2("имя аккаунта: строчные латинские, цифры, «-» и «_», до 32 знаков",
                                  "account name: lowercase latin, digits, “-” and “_”, up to 32 chars"));
                }
                let pw = Some(s("password")).filter(|x| !x.is_empty()).map(Zeroizing::new);
                let pw = pw.as_deref().map(String::as_str);
                let words = format!("{}@{}:{}", t.user, t.host, t.port);
                let who = client_label();
                if action == "person_key_grant" {
                    let res = Self::person_grant_core(&t, &p, Some(login.as_str()), pw);
                    let lg = if login.is_empty() { t.user.clone() } else { login.clone() };
                    let detail = format!("{} → {lg} ({words}) · {}", p.name,
                        res.as_ref().map(|f| f.join(", ")).unwrap_or_default());
                    crate::audit::log_detail("key_grant", &host, &who, res.is_ok(), &detail);
                    match res {
                        Ok(fps) => {
                            let _ = pk::note_grant(pk::Grant { person: p.id.clone(), name: p.name.clone(),
                                host: t.host.clone(), port: t.port, login: lg.clone(), record: String::new(),
                                fps: fps.clone(), ts: Self::now_secs(), by: String::new() });
                            json!({"ok": true, "login": lg, "fingerprints": fps})
                        }
                        Err(e) => err(e),
                    }
                } else {
                    let pick = Self::person_pick(&p);
                    let res = Self::keys_revoke_core(&t, Some(login.as_str()), pw, &pick);
                    let detail = format!("{} ✕ {words} · {}", p.name,
                        res.as_ref().map(|g| g.iter().map(|(l, f)| format!("{l} {f}")).collect::<Vec<_>>().join(", "))
                            .unwrap_or_default());
                    crate::audit::log_detail("key_revoke", &host, &who, res.is_ok(), &detail);
                    match res {
                        Ok(gone) => {
                            for (l, _) in &gone {
                                let _ = pk::note_revoke(&p.id, &t.host, t.port, l);
                            }
                            json!({"ok": true, "removed": gone.len()})
                        }
                        Err(e) => err(e),
                    }
                }
            }
        }
    }

    /// Закрытый ключ входа для «Войти» в окне: разовый агент на две
    /// минуты. Критичный — по PIN (как «Показать»), ключ в окно не идёт.
    fn ssh_key_agent_app(&self, name: &str, access: &str, pin: Option<&str>) -> Value {
        let acc = match &*self.state.lock().unwrap() {
            State::Unlocked { vault, .. } => vault.records.iter().find(|r| r.name == name)
                .and_then(|r| r.creds.iter().find(|a| a.id == access)).cloned(),
            State::Locked => return locked(),
        };
        let Some(a) = acc else { return err(t2("вход не найден", "the login was not found")) };
        let pem = match self.app_sshkey_pem(&a, pin) {
            Ok(p) => p,
            Err(v) => return v,
        };
        match crate::sshkey::serve(&pem, Duration::from_secs(AGENT_TTL_APP), 3) {
            Ok(one) => {
                crate::audit::log_detail("ssh_key_use", name, &client_label(), true, &one.fp);
                json!({"ok": true, "sock": one.sock, "pubfile": one.pubfile, "fingerprint": one.fp})
            }
            Err(e) => err(format!("{e:#}")),
        }
    }

    /// Закрытый ключ входа для окна: обычный — из памяти, критичный — по
    /// PIN и касанию (need:pin, если PIN не пришёл).
    fn app_sshkey_pem(&self, a: &crate::vault::Access, pin: Option<&str>) -> Result<Zeroizing<String>, Value> {
        if a.sshkey_fp.is_empty() {
            return Err(err(t2("у входа нет закрытого ключа", "the login has no private key")));
        }
        if a.tier != "crit" {
            return Ok(Zeroizing::new(a.sshkey.clone()));
        }
        let Some(pin) = pin else {
            return Err(json!({"ok": false, "need": "pin",
                "error": t2("критичный вход: нужен PIN и касание ключа", "critical login: PIN and a touch of the key are required")}));
        };
        let _touch = Touching::begin();
        let dek = crate::device::with_pin(pin, |d| d.deks().map(|(_, c)| c)).map_err(|e| err(format!("{e:#}")))?;
        match a.sshkey_sealed.as_ref().map(|s| s.open(&dek, &format!("{}/sshkey", a.id))) {
            Some(Ok(v)) => Ok(v),
            _ => Err(err(t2("ключ не открылся", "the key did not open"))),
        }
    }

    /// Окно, «Доступы» сервера: входить закрытым ключом ВХОДА записи
    /// (`name` + `access` в запросе), если он у входа есть, и через его
    /// «ходить через» — промежуточный своим ключом или ключом YubiKey.
    /// Ключа и промежуточного нет (или запрос без записи) — `None`: вход
    /// ключом YubiKey, как было. Держать ответ до конца операции: он
    /// держит подмену входа и разовые агенты.
    pub(super) fn app_key_scope(&self, req: &Value) -> Result<Option<KeyScope>, Value> {
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let (name, access) = (s("name"), s("access"));
        if name.is_empty() || access.is_empty() {
            return Ok(None);
        }
        let pin = req.get("pin").and_then(Value::as_str);
        let (a, hop) = {
            let st = self.state.lock().unwrap();
            let State::Unlocked { vault, .. } = &*st else { return Err(locked()) };
            let a = vault.records.iter().find(|r| r.name == name)
                .and_then(|r| r.creds.iter().find(|x| x.id == access)).cloned()
                .ok_or_else(|| err(t2("вход не найден", "the login was not found")))?;
            let hop = match a.jump.trim() {
                "" => None,
                j => Some(Self::jump_end(&vault.records, j).ok_or_else(|| err(crate::f2!(
                    "«ходить через»: у записи «{}» нет SSH-входа с адресом",
                    "“go through”: the record “{}” has no SSH login with an address", j)))?),
            };
            (a, hop)
        };
        let mut opts = Vec::new();
        let mut agents = Vec::new();
        if !a.sshkey_fp.is_empty() {
            let pem = self.app_sshkey_pem(&a, pin)?;
            let one = crate::sshkey::serve(&pem, Duration::from_secs(AGENT_TTL_APP), 16).map_err(|e| err(format!("{e:#}")))?;
            crate::audit::log_detail("ssh_key_use", &name, &client_label(), true, &one.fp);
            opts.extend(one.ssh_opts());
            agents.push(crate::sshkey::Guard(one));
        }
        if let Some((h, ja)) = hop {
            let key = match ja.filter(|j| !j.sshkey_fp.is_empty()) {
                Some(j) => {
                    let pem = self.app_sshkey_pem(&j, pin)?;
                    let one = crate::sshkey::serve(&pem, Duration::from_secs(AGENT_TTL_APP), 16)
                        .map_err(|e| err(format!("{e:#}")))?;
                    agents.push(crate::sshkey::Guard(one));
                    agents.last().map(|g| (g.0.sock.display().to_string(), g.0.pubfile.display().to_string()))
                }
                None => None,
            };
            opts.extend(crate::sshkey::hop_opts(&h, key.as_ref().map(|(a, b)| (a.as_str(), b.as_str())), true));
        }
        if opts.is_empty() {
            return Ok(None);
        }
        Ok(Some(KeyScope {
            _scope: crate::harden_ssh::auth_scope(crate::harden_ssh::Auth::Agent(opts)),
            _agents: agents,
        }))
    }

    /// Промежуточный хост по имени карточки: её SSH-вход (с ключом —
    /// предпочтительно), адрес входа или карточки, логин (пусто — root).
    pub(super) fn jump_end(records: &[crate::vault::Record], name: &str)
        -> Option<(crate::sshkey::Hop, Option<crate::vault::Access>)> {
        let r = records.iter().find(|r| r.name == name)?;
        let ssh: Vec<&crate::vault::Access> = r.creds.iter().filter(|a| a.kind == "ssh").collect();
        let a = ssh.iter().find(|a| !a.sshkey_fp.is_empty()).or(ssh.first()).copied();
        let (addr, user) = match a {
            Some(a) => (if a.addr.trim().is_empty() { r.addr.clone() } else { a.addr.clone() }, a.username.clone()),
            None => (r.addr.clone(), r.username.clone()),
        };
        let (host, port) = host_port(&addr);
        if host.is_empty() {
            return None;
        }
        // Логин в адресе (user@host) главнее поля логина.
        let in_addr = addr.split("://").last().unwrap_or("").split('/').next().unwrap_or("")
            .rsplit_once('@').map(|(u, _)| u.to_string()).unwrap_or_default();
        let user = [in_addr, user].into_iter().find(|u| !u.is_empty()).unwrap_or_else(|| "root".into());
        Some((crate::sshkey::Hop { host, port, user }, a.cloned()))
    }

    /// Вход на сервер записи для агента: адрес и логин входа; чем
    /// входить — закрытым ключом входа (разовый агент), ключом 9A (вход
    /// по ключу) или паролем входа. Критичное — только ключом из выдачи
    /// «одним касанием»: окна PIN посреди работы агента не бывает.
    fn keys_conn(&self, g: &AiGrant, name: &str, access: Option<&str>) -> Result<Conn, String> {
        let recs = self.ai_records(g)?;
        let r = recs.iter().find(|r| r.name == name)
            .ok_or_else(|| t2("запись не найдена", "the record was not found").to_string())?;
        let a = match access {
            Some(id) => Some(r.creds.iter().find(|a| a.id == id)
                .ok_or_else(|| t2("такого входа у записи нет", "the record has no such login").to_string())?),
            None => r.creds.iter().find(|a| a.kind == "ssh"),
        };
        let (addr, user) = match a {
            Some(a) => (if a.addr.trim().is_empty() { r.addr.clone() } else { a.addr.clone() }, a.username.clone()),
            None => (r.addr.clone(), r.username.clone()),
        };
        let (host, port) = host_port(&addr);
        if host.is_empty() {
            return Err(t2("у входа нет адреса сервера", "the login has no server address").into());
        }
        let t = crate::harden_ssh::Target { host, port, user: if user.is_empty() { "root".into() } else { user } };
        let dek = held_dek();
        let pw = Self::ai_value(r, a.map(|a| a.id.as_str()), dek.as_deref())?.filter(|p| !p.is_empty());
        let mut conn = Conn { t, sudo: pw.clone(), _scope: None, _agent: None, _more: Vec::new() };
        if let Some(a) = a.filter(|a| !a.sshkey_fp.is_empty()) {
            let pem = Self::sshkey_open(a, dek.as_deref())?;
            let one = crate::sshkey::serve(&pem, Duration::from_secs(AGENT_TTL_MCP), 32).map_err(|e| format!("{e:#}"))?;
            conn._scope = Some(crate::harden_ssh::auth_scope(crate::harden_ssh::Auth::Agent(one.ssh_opts())));
            conn._agent = Some(crate::sshkey::Guard(one));
        } else {
            let auth: &[String] = a.map(|a| a.auth.as_slice()).unwrap_or(&r.auth);
            let by_key = auth.iter().any(|x| x == "ssh") || !auth.iter().any(|x| x == "pass");
            if !by_key {
                let Some(p) = pw else {
                    return Err(t2("у входа нет ни ключа, ни пароля", "the login has neither a key nor a password").into());
                };
                conn._scope = Some(crate::harden_ssh::auth_scope(crate::harden_ssh::Auth::Password(p)));
            }
        }
        Ok(conn)
    }

    /// Открыть закрытый ключ входа: обычный — как есть, критичный — ключом
    /// из выдачи (`dek`), иначе отказ.
    pub(super) fn sshkey_open(a: &crate::vault::Access, dek: Option<&[u8; 32]>) -> Result<Zeroizing<String>, String> {
        if a.tier != "crit" {
            return Ok(Zeroizing::new(a.sshkey.clone()));
        }
        let dek = dek.ok_or_else(|| t2(
            "критичный ключ входа: нужен доступ «одним касанием» — попроси владельца",
            "critical login key: needs the “one touch” access — ask the owner").to_string())?;
        a.sshkey_sealed.as_ref()
            .ok_or_else(|| t2("у входа нет ключа", "the login has no key").to_string())?
            .open(dek, &format!("{}/sshkey", a.id)).map_err(|e| format!("{e:#}"))
    }

    pub(super) fn person_key_mcp(&self, req: &Value, agent: &str) -> Value {
        if let Err(e) = self.ai_editor(t2(
            "менять «Людей» можно, только если владелец разрешил правку при выдаче доступа",
            "editing People requires the owner to allow editing when granting access")) {
            return err(e);
        }
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let mut p = match find_person(&s("person")) {
            Ok(p) => p,
            Err(e) => return err(e),
        };
        let line = s("pubkey");
        if line.contains('\n') || line.len() > 16 * 1024 {
            return err(t2("один ключ — одной строкой", "one key — one line"));
        }
        if crate::sshkey::looks_private(&line) {
            return err(t2("это ЗАКРЫТЫЙ ключ — в «Людях» хранятся только открытые (.pub)",
                          "this is a PRIVATE key — People keep only public keys (.pub)"));
        }
        let Some(k) = pk::key_of(&line) else {
            return err(t2("не похоже на открытый SSH-ключ (ssh-ed25519 …, ssh-rsa …, ecdsa-…)",
                          "this does not look like a public SSH key (ssh-ed25519 …, ssh-rsa …, ecdsa-…)"));
        };
        let fp = k.fingerprint(ssh_key::HashAlg::Sha256).to_string();
        if pk::person_keys(&p).iter().any(|(_, have)| have.key_data() == k.key_data()) {
            return json!({"ok": true, "person": p.name, "fingerprint": fp, "already": true});
        }
        let comment = k.comment().to_string();
        let text = crate::f2!("Добавить SSH-ключ {} {}{} в карточку «{}»",
            "Add the SSH key {} {}{} to the card of «{}»",
            k.algorithm().as_str(), fp,
            if comment.is_empty() { String::new() } else { format!(" ({comment})") }, p.name);
        if !ai_confirm(agent, &text, 120) {
            return err(t2("владелец не подтвердил — ключ не добавлен", "the owner did not confirm — the key was not added"));
        }
        if !p.ssh_pubkey.trim().is_empty() && !p.ssh_pubkey.ends_with('\n') {
            p.ssh_pubkey.push('\n');
        }
        p.ssh_pubkey.push_str(&line);
        let name = p.name.clone();
        match crate::people::save(p) {
            Ok(_) => {
                let res = json!({"ok": true});
                Self::ai_log(agent, "mcp_person_key", &name, &res, &fp);
                json!({"ok": true, "person": name, "fingerprint": fp})
            }
            Err(e) => err(e),
        }
    }

    pub(super) fn keys_mcp_op(&self, action: &str, req: &Value, agent: &str) -> Value {
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let name = s("record");
        let g = match self.ai_visible(&name) {
            Ok(g) => g,
            Err(e) => return err(e),
        };
        let access = Some(s("access")).filter(|a| !a.is_empty());
        if action == "mcp_ssh_agent" {
            return self.ssh_key_agent_mcp(&g, &name, access.as_deref());
        }
        if action == "mcp_keys_list" {
            let conn = match self.keys_conn(&g, &name, access.as_deref()) {
                Ok(c) => c,
                Err(e) => return err(e),
            };
            return match crate::authkeys::list_all(&conn.t, conn.sudo()) {
                Ok(acc) => json!({"ok": true, "server": conn.words(),
                    "accounts": self.keys_accounts_json(&conn.t, &acc)}),
                Err(e) => err(format!("{e:#}")),
            };
        }
        if let Err(e) = self.ai_editor(t2(
            "выдавать и отзывать доступ на серверах можно, только если владелец разрешил правку",
            "granting and revoking server access requires the owner to allow editing")) {
            return err(e);
        }
        let login = s("login");
        if !login.is_empty() && !crate::authkeys::valid_login(&login) {
            return err(t2("имя аккаунта: строчные латинские, цифры, «-» и «_», до 32 знаков",
                          "account name: lowercase latin, digits, “-” and “_”, up to 32 chars"));
        }
        let person = match s("person").as_str() {
            "" => None,
            q => match find_person(q) {
                Ok(p) => Some(p),
                Err(e) => return err(e),
            },
        };
        let fp = s("fingerprint");
        let server = format!("«{name}»{}", if login.is_empty() { String::new() } else { format!(", {} {login}", t2("аккаунт", "account")) });
        if action == "mcp_key_grant" {
            let Some(p) = person else { return err(t2("нужен person", "person is required")) };
            let fps: Vec<String> = pk::person_keys(&p).iter().map(|(_, k)| pk::fingerprint(k)).collect();
            if fps.is_empty() {
                return err(crate::f2!("у «{}» в карточке нет открытых ключей SSH", "“{}” has no SSH public keys on the card", p.name));
            }
            let text = crate::f2!("Выдать {} вход на сервер {}: ключи {}", "Grant {} login to the server {}: keys {}",
                p.name, server, fps.join(", "));
            if !ai_confirm(agent, &text, 120) {
                return err(t2("владелец не подтвердил выдачу — ничего не изменено",
                              "the owner did not confirm the grant — nothing was changed"));
            }
            let conn = match self.keys_conn(&g, &name, access.as_deref()) {
                Ok(c) => c,
                Err(e) => return err(e),
            };
            let res = match Self::person_grant_core(&conn.t, &p, Some(login.as_str()), conn.sudo()) {
                Ok(f) => json!({"ok": true, "server": conn.words(),
                    "login": if login.is_empty() { conn.t.user.clone() } else { login.clone() }, "fingerprints": f}),
                Err(e) => err(e),
            };
            let lg = res["login"].as_str().unwrap_or("").to_string();
            Self::ai_log(agent, "key_grant", &name, &res, &format!("{} → {lg} ({}) · {}", p.name, conn.words(), fps.join(", ")));
            if res["ok"] == true {
                let _ = pk::note_grant(pk::Grant { person: p.id.clone(), name: p.name.clone(), host: conn.t.host.clone(),
                    port: conn.t.port, login: lg, record: name.clone(), fps, ts: Self::now_secs(), by: format!("ai:{agent}") });
            }
            return res;
        }
        let known = self.keys_known();
        let what = match (&person, fp.is_empty()) {
            (Some(p), _) => p.name.clone(),
            (None, false) => fp.clone(),
            (None, true) => return err(t2("нужен person или fingerprint", "person or fingerprint is required")),
        };
        let text = crate::f2!("Отозвать вход {} на сервере {}", "Revoke {}’s login on the server {}", what, server);
        if !ai_confirm(agent, &text, 120) {
            return err(t2("владелец не подтвердил отзыв — ничего не изменено",
                          "the owner did not confirm the revocation — nothing was changed"));
        }
        let conn = match self.keys_conn(&g, &name, access.as_deref()) {
            Ok(c) => c,
            Err(e) => return err(e),
        };
        let by_person = person.as_ref().map(Self::person_pick);
        let pick = |e: &crate::authkeys::KeyEntry| -> bool {
            if matches!(known.who(&e.line), Who::Ours | Who::Backup(_)) {
                return false;
            }
            match &by_person {
                Some(f) => f(e),
                None => e.fingerprint == fp,
            }
        };
        let res = match Self::keys_revoke_core(&conn.t, Some(login.as_str()), conn.sudo(), &pick) {
            Ok(gone) => {
                if let Some(p) = &person {
                    for (l, _) in &gone {
                        let _ = pk::note_revoke(&p.id, &conn.t.host, conn.t.port, l);
                    }
                }
                json!({"ok": true, "server": conn.words(), "removed": gone.iter()
                    .map(|(l, f)| json!({"login": l, "fingerprint": f})).collect::<Vec<_>>()})
            }
            Err(e) => err(e),
        };
        let gone: Vec<String> = res["removed"].as_array().map(|a| a.iter()
            .map(|x| format!("{} {}", x["login"].as_str().unwrap_or(""), x["fingerprint"].as_str().unwrap_or(""))).collect())
            .unwrap_or_default();
        Self::ai_log(agent, "key_revoke", &name, &res, &format!("{what} ✕ {} · {}", conn.words(), gone.join(", ")));
        res
    }

    /// Разовый агент закрытого ключа входа для xfloat_ssh: сокет и
    /// открытая половина ключа, сам ключ процессу MCP не уходит.
    fn ssh_key_agent_mcp(&self, g: &AiGrant, name: &str, access: Option<&str>) -> Value {
        let recs = match self.ai_records(g) {
            Ok(r) => r,
            Err(e) => return err(e),
        };
        let Some(r) = recs.iter().find(|r| r.name == name) else {
            return err(t2("запись не найдена", "the record was not found"));
        };
        let a = match access {
            Some(id) => r.creds.iter().find(|a| a.id == id),
            None => r.creds.iter().find(|a| a.kind == "ssh" && !a.sshkey_fp.is_empty()),
        };
        let Some(a) = a.filter(|a| !a.sshkey_fp.is_empty()) else {
            return err(t2("у входа нет закрытого ключа", "the login has no private key"));
        };
        let pem = match Self::sshkey_open(a, held_dek().as_deref()) {
            Ok(p) => p,
            Err(e) => return err(e),
        };
        match crate::sshkey::serve(&pem, Duration::from_secs(AGENT_TTL_MCP), 4) {
            Ok(one) => json!({"ok": true, "sock": one.sock, "pubfile": one.pubfile, "fingerprint": one.fp}),
            Err(e) => err(format!("{e:#}")),
        }
    }

    pub(super) fn mcp_set_sshkey(&self, agent: &str, name: &str, access: &str, text: &str, from: &str) -> Value {
        let parsed = match crate::sshkey::parse(text) {
            Ok(p) => p,
            Err(e) => return err(format!("{e:#}")),
        };
        let (id, words, had) = {
            let st = self.state.lock().unwrap();
            let State::Unlocked { vault, .. } = &*st else { return locked() };
            let Some(r) = vault.records.iter().find(|r| r.name == name) else {
                return err(t2("запись не найдена", "the record was not found"));
            };
            let ssh: Vec<&crate::vault::Access> = r.creds.iter().filter(|a| a.kind == "ssh").collect();
            let a = if !access.is_empty() {
                r.creds.iter().find(|a| a.id == access)
            } else if ssh.len() == 1 {
                Some(ssh[0])
            } else {
                return err(t2("закрытый ключ кладётся в SSH-вход — укажи access",
                              "a private key goes into an SSH login — give access"));
            };
            let Some(a) = a.filter(|a| a.kind == "ssh") else {
                return err(t2("закрытый ключ кладётся только в SSH-вход", "a private key only goes into an SSH login"));
            };
            (a.id.clone(), Self::acc_words(a), !a.sshkey_fp.is_empty())
        };
        let text_ask = format!("{} {words} {} «{name}»{}", t2("Заменить закрытый ключ входа", "Replace the private key of the login"),
            t2("в записи", "in the record"),
            if from.is_empty() { String::new() } else { format!(" — {} {from}", t2("новый из", "new one from")) });
        if had && !ai_confirm(agent, &text_ask, 120) {
            return err(t2("у входа уже есть ключ, а владелец замену не подтвердил — ничего не изменено",
                          "the login already has a key and the owner did not confirm replacing it — nothing was changed"));
        }
        let (n2, id2, pem) = (name.to_string(), id.clone(), parsed.pem.clone());
        let res = self.vault_mutate(move |v, crit| {
            let a = v.records.iter_mut().find(|r| r.name == n2)
                .and_then(|r| r.creds.iter_mut().find(|a| a.id == id2))
                .ok_or_else(|| t2("вход исчез", "the login is gone").to_string())?;
            Self::sshkey_put(a, crit, &pem)
        });
        Self::ai_log(agent, "mcp_secret_set", name, &res, &format!("{words}: {} {}{}",
            t2("закрытый ключ SSH сохранён", "SSH private key saved"), parsed.fp,
            if from.is_empty() { String::new() } else { format!(" ({} {from})", t2("из", "from")) }));
        if res.get("ok") == Some(&Value::Bool(true)) {
            return json!({"ok": true, "record": name, "access": id, "replaced": had, "kind": "sshkey",
                "fingerprint": parsed.fp, "public": parsed.pub_line});
        }
        res
    }

    /// Положить закрытый ключ во вход — по уровню входа: обычный в поле
    /// внутри Vault, критичный вторым слоем (AAD = id + "/sshkey").
    pub(super) fn sshkey_put(a: &mut crate::vault::Access, crit: &mut CritSlot, text: &str) -> Result<(), String> {
        let p = crate::sshkey::parse(text).map_err(|e| format!("{e:#}"))?;
        if a.tier == "crit" {
            a.sshkey_sealed = Some(crate::vault::Sealed::seal(crit.dek()?, &p.pem, &format!("{}/sshkey", a.id))
                .map_err(|e| e.to_string())?);
            a.sshkey.clear();
        } else {
            a.sshkey = p.pem.to_string();
            a.sshkey_sealed = None;
        }
        a.sshkey_fp = p.fp;
        a.changed = Self::now_secs();
        Ok(())
    }

    /// Форма шлёт ключи отдельным полем `sshkeys` (по индексу входов,
    /// как `secrets`): «» — не трогать, «-» — убрать, текст — новый.
    /// До `seal_creds` лежат в `sshkey` входа как есть.
    pub(super) fn stash_sshkeys(rec: &mut crate::vault::Record, v: &Value) {
        let Some(list) = v.get("sshkeys").and_then(Value::as_array) else { return };
        for (a, x) in rec.creds.iter_mut().zip(list) {
            match x.as_str().map(str::trim) {
                Some("-") => a.sshkey = SSHKEY_DROP.into(),
                Some(t) if !t.is_empty() => a.sshkey = t.to_string(),
                _ => {}
            }
        }
    }

    /// Внутри `seal_creds`: присланный ключ — разобрать и положить по
    /// уровню; «убрать» — убрать; иначе перенести прежний. Смена уровня:
    /// обычный → критичный запечатываем сами; обратно — только с новым
    /// ключом (раскрывать критичное молча нельзя, как и пароль).
    pub(super) fn sshkey_carry(a: &mut crate::vault::Access, old: Option<&crate::vault::Access>,
                               crit: &mut CritSlot) -> Result<(), String> {
        let incoming = Zeroizing::new(std::mem::take(&mut a.sshkey));
        a.sshkey_sealed = None;
        a.sshkey_fp.clear();
        if incoming.as_str() == SSHKEY_DROP {
            return Ok(());
        }
        // Тот же текст, что был (правка старым окном переносит creds как
        // есть), — не новый ключ: дату смены не трогаем.
        let same = old.is_some_and(|o| !o.sshkey.is_empty() && o.sshkey == incoming.as_str());
        if !incoming.is_empty() && !same {
            return Self::sshkey_put(a, crit, &incoming);
        }
        let Some(o) = old.filter(|o| !o.sshkey_fp.is_empty()) else { return Ok(()) };
        a.sshkey_fp = o.sshkey_fp.clone();
        match (o.tier == "crit", a.tier == "crit") {
            (false, false) => a.sshkey = o.sshkey.clone(),
            (true, true) => a.sshkey_sealed = o.sshkey_sealed.clone(),
            (false, true) => {
                a.sshkey_sealed = Some(crate::vault::Sealed::seal(crit.dek()?, &o.sshkey, &format!("{}/sshkey", a.id))
                    .map_err(|e| e.to_string())?);
            }
            (true, false) => return Err(t2(
                "вход с закрытым ключом стал обычным — вставьте ключ заново",
                "a login with a private key became normal — paste the key again").into()),
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------
// Личный доступ человека к серверам: xFloat выдаёт человеку СВОЙ ключ,
// ставит его на выбранные серверы в личный аккаунт и собирает карточку
// «Доступ к серверам — …», которую потом отправляют через «Поделиться».
// Отзыв снимает именно этот ключ — с одного сервера или со всех; копия
// карточки у человека после этого бесполезна.

/// Метка карточки доступа человека — по ней карточку и находим (имя
/// зависит от языка и может быть переименовано).
fn access_marker(person_id: &str) -> String {
    format!("[xfloat-access:{person_id}]")
}

/// Метка карточки промежуточного хоста человека.
fn via_marker(person_id: &str, jump: &str) -> String {
    format!("[xfloat-access-via:{person_id}:{jump}]")
}

/// Логин по имени: «Иван Петров» → ivan. Пусто, если не вышло.
pub(super) fn login_from_name(name: &str) -> String {
    let first = name.split_whitespace().next().unwrap_or("").to_lowercase();
    let mut out = String::new();
    for c in first.chars() {
        let t = match c {
            'а' => "a", 'б' => "b", 'в' => "v", 'г' => "g", 'д' => "d", 'е' | 'ё' | 'э' => "e",
            'ж' => "zh", 'з' => "z", 'и' | 'й' | 'ы' => "i", 'к' => "k", 'л' => "l", 'м' => "m",
            'н' => "n", 'о' => "o", 'п' => "p", 'р' => "r", 'с' => "s", 'т' => "t", 'у' => "u",
            'ф' => "f", 'х' => "h", 'ц' => "ts", 'ч' => "ch", 'ш' => "sh", 'щ' => "sch",
            'ю' => "yu", 'я' => "ya", 'ъ' | 'ь' => "",
            c if c.is_ascii_lowercase() || c.is_ascii_digit() => { out.push(c); continue; }
            _ => "",
        };
        out.push_str(t);
    }
    let out: String = out.chars().take(32).collect();
    if crate::authkeys::valid_login(&out) && out.chars().next().is_some_and(|c| c.is_ascii_lowercase()) { out } else { String::new() }
}

impl Daemon {
    fn owner_conn(&self, name: &str, access: Option<&str>) -> Result<(Conn, crate::vault::Access), String> {
        let recs = match &*self.state.lock().unwrap() {
            State::Unlocked { vault, .. } => vault.records.clone(),
            State::Locked => return Err(t2("Vault заперт", "the vault is locked").into()),
        };
        let r = recs.iter().find(|r| r.name == name)
            .ok_or_else(|| crate::f2!("нет записи «{}»", "no record “{}”", name))?;
        let a = match access.filter(|x| !x.is_empty()) {
            Some(id) => r.creds.iter().find(|a| a.id == id)
                .ok_or_else(|| t2("такого входа у записи нет", "the record has no such login").to_string())?,
            None => r.creds.iter().find(|a| a.kind == "ssh")
                .ok_or_else(|| crate::f2!("у «{}» нет SSH-входа", "“{}” has no SSH login", name))?,
        };
        let addr = if a.addr.trim().is_empty() { r.addr.clone() } else { a.addr.clone() };
        let (host, port) = host_port(&addr);
        if host.is_empty() {
            return Err(t2("у входа нет адреса сервера", "the login has no server address").into());
        }
        let user = if a.username.is_empty() { "root".to_string() } else { a.username.clone() };
        let t = crate::harden_ssh::Target { host, port, user };
        let dek = held_dek();
        let pw = Self::ai_value(r, Some(a.id.as_str()), dek.as_deref())?.filter(|p| !p.is_empty());
        let mut conn = Conn { t, sudo: pw.clone(), _scope: None, _agent: None, _more: Vec::new() };
        // Вход: закрытый ключ входа и/или «ходить через» (как «Войти» в окне).
        let mut opts: Vec<String> = Vec::new();
        if !a.sshkey_fp.is_empty() {
            let pem = Self::sshkey_open(a, dek.as_deref())?;
            let one = crate::sshkey::serve(&pem, Duration::from_secs(AGENT_TTL_MCP), 32).map_err(|e| format!("{e:#}"))?;
            opts.extend(one.ssh_opts());
            conn._agent = Some(crate::sshkey::Guard(one));
        }
        if !a.jump.trim().is_empty() {
            let (h, ja) = Self::jump_end(&recs, a.jump.trim()).ok_or_else(|| crate::f2!(
                "«ходить через»: у записи «{}» нет SSH-входа с адресом", "“go through”: the record “{}” has no SSH login with an address", a.jump))?;
            let key = match ja.filter(|j| !j.sshkey_fp.is_empty()) {
                Some(j) => {
                    let pem = Self::sshkey_open(&j, dek.as_deref())?;
                    let one = crate::sshkey::serve(&pem, Duration::from_secs(AGENT_TTL_MCP), 32).map_err(|e| format!("{e:#}"))?;
                    let k = (one.sock.display().to_string(), one.pubfile.display().to_string());
                    conn._more.push(crate::sshkey::Guard(one));
                    Some(k)
                }
                None => None,
            };
            opts.extend(crate::sshkey::hop_opts(&h, key.as_ref().map(|(x, y)| (x.as_str(), y.as_str())), true));
        }
        if !opts.is_empty() {
            conn._scope = Some(crate::harden_ssh::auth_scope(crate::harden_ssh::Auth::Agent(opts)));
        } else if !(a.auth.iter().any(|x| x == "ssh") || !a.auth.iter().any(|x| x == "pass"))
            // Вход «паролем», но ключ xFloat на сервере уже стоит, а пароль
            // по SSH там часто выключен: сначала ключом, пароль — запасной.
            && crate::harden_ssh::run_with_key(&conn.t, "true").is_err() {
            let Some(p) = pw else {
                return Err(t2("у входа нет ни ключа, ни пароля", "the login has neither a key nor a password").into());
            };
            conn._scope = Some(crate::harden_ssh::auth_scope(crate::harden_ssh::Auth::Password(p)));
        }
        Ok((conn, a.clone()))
    }

    /// Карточка доступа человека и её ключ (PEM и открытая строка).
    fn access_card(&self, p: &Person) -> Option<(String, Zeroizing<String>, String)> {
        let marker = access_marker(&p.id);
        let vpref = format!("[xfloat-access-via:{}:", p.id);
        let st = self.state.lock().unwrap();
        let State::Unlocked { vault, .. } = &*st else { return None };
        // Основная карточка; её уже нет — карточка промежуточного (тот же ключ).
        let r = vault.records.iter().find(|r| r.desc.contains(&marker))
            .or_else(|| vault.records.iter().find(|r| r.desc.contains(&vpref)))?;
        let a = r.creds.iter().find(|a| !a.sshkey.is_empty())?;
        let pem = Zeroizing::new(a.sshkey.clone());
        let line = ssh_key::PrivateKey::from_openssh(pem.as_str()).ok()?.public_key().to_openssh().ok()?;
        Some((r.name.clone(), pem, line))
    }

    /// Выдать: `person`, `record` (+`access`) сервера, `login` (пусто —
    /// по имени человека). `by` — кто выдал (для журнала и учёта).
    pub(super) fn person_access_grant(&self, req: &Value, by: &str) -> Value {
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let mut p = match find_person(&s("person")) {
            Ok(p) => p,
            Err(e) => return err(e),
        };
        let name = s("record");
        let login = match s("login") {
            l if l.is_empty() => login_from_name(&p.name),
            l => l,
        };
        if login.is_empty() || !crate::authkeys::valid_login(&login) {
            return err(t2("укажите аккаунт на сервере: строчные латинские, цифры, «-» и «_»",
                          "give the server account: lowercase latin, digits, “-” and “_”"));
        }
        if login == "root" {
            return err(t2("в root личный доступ не выдаётся — у человека свой аккаунт",
                          "personal access is never granted to root — the person gets their own account"));
        }
        let (conn, srv) = match self.owner_conn(&name, Some(s("access").as_str())) {
            Ok(x) => x,
            Err(e) => return err(e),
        };
        // Ключ человека: уже выданный (из его карточки) или новый.
        let (pem, line) = match self.access_card(&p) {
            Some((_, pem, line)) => (pem, line),
            None => {
                let mut k = match ssh_key::PrivateKey::random(&mut rand::thread_rng(), ssh_key::Algorithm::Ed25519) {
                    Ok(k) => k,
                    Err(e) => return err(format!("{e}")),
                };
                k.set_comment(format!("xfloat:{}", p.name));
                let pem = match k.to_openssh(ssh_key::LineEnding::LF) {
                    Ok(x) => Zeroizing::new(x.to_string()),
                    Err(e) => return err(format!("{e}")),
                };
                let line = match k.public_key().to_openssh() {
                    Ok(l) => l,
                    Err(e) => return err(format!("{e}")),
                };
                (pem, line)
            }
        };
        let Some(pubk) = pk::key_of(&line) else { return err("ключ не собрался") };
        let fp = pk::fingerprint(&pubk);
        // Сервер виден только через промежуточный хост — человеку нужен и
        // он: тот же ключ туда же, в такой же личный аккаунт, и отдельная
        // карточка, через которую пойдёт вход на сервер. Первым: не пустит
        // промежуточный — на сервере не останется ключа без учёта.
        let jump = srv.jump.trim().to_string();
        let mut via: Option<(String, u16, String)> = None; // (host, port, id входа)
        if !jump.is_empty() {
            // Отдельным потоком: способ входа ssh держится в ячейке потока
            // (AuthScope), а вход на сервер (conn) уже открыт — два входа в
            // одном потоке затёрли бы друг друга.
            let (pname0, line0, login0, fp0) = (p.name.clone(), line.clone(), login.clone(), fp.clone());
            let got = std::thread::scope(|sc| sc.spawn(|| -> Result<(String, u16, String), String> {
                let (jconn, jsrv) = self.owner_conn(&jump, None)?;
                if let Err(msg) = Self::put_key(&jconn, &line0, &pname0, &login0, &fp0) {
                    crate::audit::log_detail("person_access", &jump, by, false, &format!("{pname0} → {login0}: {msg}"));
                    return Err(msg);
                }
                Ok((jconn.t.host.clone(), jconn.t.port, jsrv.id.clone()))
            }).join().unwrap_or_else(|_| Err("panic".into())));
            let (jh, jp, jid) = match got {
                Ok(x) => x,
                Err(e) => return err(crate::f2!("промежуточный «{}»: {}", "jump host “{}”: {}", jump, e)),
            };
            let _ = pk::note_grant(pk::Grant { person: p.id.clone(), name: p.name.clone(), host: jh.clone(),
                port: jp, login: login.clone(), record: format!("{jump}#{jid}"), fps: vec![fp.clone()],
                ts: Self::now_secs(), by: by.to_string() });
            via = Some((jh, jp, jid));
        }
        // Потом сервер — только этот ключ, в личный аккаунт (нет — заведётся без прав).
        if let Err(msg) = Self::put_key(&conn, &line, &p.name, &login, &fp) {
            crate::audit::log_detail("person_access", &name, by, false, &format!("{} → {login}: {msg}", p.name));
            return err(msg);
        }
        // Ключ встал — теперь он и человеку в «Люди» (раньше нельзя: неудачная
        // выдача оставила бы ему ключ, которого нет ни в одной карточке).
        if !pk::person_keys(&p).iter().any(|(_, k)| k.key_data() == pubk.key_data()) {
            if !p.ssh_pubkey.trim().is_empty() && !p.ssh_pubkey.ends_with('\n') {
                p.ssh_pubkey.push('\n');
            }
            p.ssh_pubkey.push_str(&line);
            p = match crate::people::save(p) {
                Ok(p) => p,
                Err(e) => return err(e),
            };
        }
        // Карточки: вход на этот сервер (и на промежуточный) с ключом человека.
        let addr = if conn.t.port == 22 { conn.t.host.clone() } else { format!("{}:{}", conn.t.host, conn.t.port) };
        let marker = access_marker(&p.id);
        let vmark = via_marker(&p.id, &jump);
        let (pname, pid, srv_label) = (p.name.clone(), p.id.clone(), if srv.label.is_empty() { name.clone() } else { format!("{name} · {}", srv.label) });
        let (lg, addr2, pem2, marker2, jump2) = (login.clone(), addr.clone(), pem.clone(), marker.clone(), jump.clone());
        let via2 = via.clone();
        let mut card_name = String::new();
        let mut via_name = String::new();
        let res = self.vault_mutate(|v, crit| {
            let new_access = |crit: &mut CritSlot, login: &str, addr: &str, label: &str, jump: &str| -> Result<crate::vault::Access, String> {
                let mut a = crate::vault::Access::default();
                a.id = crate::vault::Access::fresh_id();
                a.kind = "ssh".into();
                a.auth = vec!["ssh".into()];
                a.username = login.to_string();
                a.addr = addr.to_string();
                a.tier = "norm".into();
                a.label = label.to_string();
                a.jump = jump.to_string();
                a.changed = Self::now_secs();
                Self::sshkey_put(&mut a, crit, &pem2)?;
                Ok(a)
            };
            let card = |v: &mut crate::vault::Vault, mark: &str, title: String, desc: String| -> usize {
                if let Some(i) = v.records.iter().position(|r| r.desc.contains(mark)) {
                    return i;
                }
                let mut nm = title.clone();
                let mut n = 2;
                while v.records.iter().any(|r| r.name == nm) {
                    nm = format!("{title} {n}");
                    n += 1;
                }
                v.unbury(&nm);
                let mut rec = crate::vault::Record::default();
                rec.name = nm;
                rec.category = "srv".into();
                rec.tag = Some(t2("Доступы", "Access").into());
                rec.tier = "norm".into();
                rec.auth = vec!["ssh".into()];
                rec.desc = desc;
                rec.changed = Self::now_secs();
                v.records.push(rec);
                v.records.len() - 1
            };
            // Промежуточный — своей карточкой; на неё ссылается вход сервера.
            if let Some((jh, jp, _)) = &via2 {
                let vi = card(v, &vmark, crate::f2!("{} · через {}", "{} · via {}",
                    crate::f2!("Доступ к серверам — {}", "Server access — {}", pname), jump2),
                    crate::f2!("Промежуточный хост для доступа {} к серверам: свой ключ, выдан в xFloat. {}",
                        "Jump host for {}’s server access: own key, issued in xFloat. {}", pname, vmark));
                let jaddr = if *jp == 22 { jh.clone() } else { format!("{jh}:{jp}") };
                if !v.records[vi].creds.iter().any(|a| a.addr == jaddr && a.username == lg) {
                    let a = new_access(crit, &lg, &jaddr, &jump2, "")?;
                    let r = &mut v.records[vi];
                    if r.primary.is_empty() {
                        r.primary = a.id.clone();
                    }
                    r.creds.push(a);
                }
                via_name = v.records[vi].name.clone();
            }
            let idx = card(v, &marker2, crate::f2!("Доступ к серверам — {}", "Server access — {}", pname),
                crate::f2!("Личный доступ {} к серверам: свой ключ, выдан в xFloat. Отзывает владелец в «Людях». {}",
                    "Personal server access for {}: own key, issued in xFloat. The owner revokes it in People. {}", pname, marker2));
            if !v.records[idx].creds.iter().any(|a| a.addr == addr2 && a.username == lg) {
                let a = new_access(crit, &lg, &addr2, &srv_label, &via_name)?;
                let r = &mut v.records[idx];
                if r.primary.is_empty() {
                    r.primary = a.id.clone();
                }
                r.creds.push(a);
            }
            card_name = v.records[idx].name.clone();
            Ok(())
        });
        if res.get("ok") != Some(&Value::Bool(true)) {
            return res;
        }
        let _ = pk::note_grant(pk::Grant { person: pid, name: pname.clone(), host: conn.t.host.clone(), port: conn.t.port,
            login: login.clone(), record: format!("{name}#{}", srv.id), fps: vec![fp.clone()], ts: Self::now_secs(), by: by.to_string() });
        crate::audit::log_detail("person_access", &name, by, true, &format!("{pname} → {login}@{addr}{} · {fp}",
            if jump.is_empty() { String::new() } else { format!(" ({} {jump})", t2("через", "via")) }));
        let mut cards = vec![card_name.clone()];
        if !via_name.is_empty() {
            cards.push(via_name.clone());
        }
        json!({"ok": true, "card": card_name, "cards": cards, "server": name, "login": login, "addr": addr,
            "via": jump, "fingerprint": fp})
    }

    /// Ключ человека — в аккаунт `login` (идемпотентно по отпечатку).
    fn put_key(conn: &Conn, line: &str, who: &str, login: &str, fp: &str) -> Result<(), String> {
        let have = crate::authkeys::list(&conn.t, Some(login), conn.sudo()).unwrap_or_default();
        if !have.iter().any(|e| e.fingerprint == fp) {
            crate::authkeys::grant(&conn.t, &pk::grant_line(line, who), Some(login), false, "", conn.sudo())
                .map_err(|e| format!("{e:#}"))?;
        }
        Ok(())
    }

    /// Отозвать: `person`, `record` — один сервер; без `record` — все.
    pub(super) fn person_access_revoke(&self, req: &Value, by: &str) -> Value {
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let p = match find_person(&s("person")) {
            Ok(p) => p,
            Err(e) => return err(e),
        };
        let only = s("record");
        let Some((card, _pem, line)) = self.access_card(&p) else {
            return err(crate::f2!("у «{}» нет выданного в xFloat доступа", "“{}” has no access issued in xFloat", p.name));
        };
        let Some(pubk) = pk::key_of(&line) else { return err("ключ карточки не читается") };
        let fp = pk::fingerprint(&pubk);
        let grants: Vec<pk::Grant> = pk::grants().into_iter()
            .filter(|g| g.person == p.id && g.fps.contains(&fp) && !g.record.is_empty())
            .filter(|g| only.is_empty() || g.record.split('#').next() == Some(only.as_str()))
            .collect();
        if grants.is_empty() {
            return err(t2("таких выдач нет — нечего отзывать", "no such grants — nothing to revoke"));
        }
        let mut done: Vec<(String, String, String)> = Vec::new();
        let mut failed: Vec<Value> = Vec::new();
        for g in &grants {
            let (srv, acc) = g.record.split_once('#').unwrap_or((g.record.as_str(), ""));
            let conn = match self.owner_conn(srv, Some(acc)) {
                Ok((c, _)) => c,
                Err(e) => {
                    failed.push(json!({"server": srv, "error": e}));
                    continue;
                }
            };
            let pick = |e: &crate::authkeys::KeyEntry| e.fingerprint == fp;
            match Self::keys_revoke_core(&conn.t, Some(g.login.as_str()), conn.sudo(), &pick) {
                Ok(_) => {}
                // Строки уже нет (сняли руками) — считаем отозванным.
                Err(e) if crate::authkeys::list(&conn.t, Some(g.login.as_str()), conn.sudo())
                    .map(|l| !l.iter().any(|x| x.fingerprint == fp)).unwrap_or(false) => { let _ = e; }
                Err(e) => {
                    failed.push(json!({"server": srv, "error": e}));
                    continue;
                }
            }
            // Ключей в аккаунте не осталось — открытые сессии тоже вон.
            if crate::authkeys::list(&conn.t, Some(g.login.as_str()), conn.sudo()).map(|l| l.is_empty()).unwrap_or(false) {
                let _ = crate::authkeys::end_sessions(&conn.t, &g.login, conn.sudo());
            }
            let _ = pk::note_revoke(&p.id, &g.host, g.port, &g.login);
            let addr = if g.port == 22 || g.port == 0 { g.host.clone() } else { format!("{}:{}", g.host, g.port) };
            done.push((srv.to_string(), g.login.clone(), addr));
        }
        // Карточка: убрать отозванные входы; пустая — удалить и снять ключ с человека.
        let marker = access_marker(&p.id);
        let vpref = format!("[xfloat-access-via:{}:", p.id);
        let gone = done.clone();
        let mut emptied = false;
        let res = self.vault_mutate(|v, _crit| {
            for i in (0..v.records.len()).rev() {
                let main = v.records[i].desc.contains(&marker);
                if !main && !v.records[i].desc.contains(&vpref) {
                    continue;
                }
                v.records[i].creds.retain(|a| !gone.iter().any(|(_, l, ad)| &a.username == l && &a.addr == ad));
                if v.records[i].creds.is_empty() {
                    // С надгробием: иначе синк привезёт карточку обратно.
                    let nm = v.records[i].name.clone();
                    v.bury(&nm, Self::now_secs());
                    if main {
                        emptied = true;
                    }
                } else if !v.records[i].creds.iter().any(|a| a.id == v.records[i].primary) {
                    v.records[i].primary = v.records[i].creds[0].id.clone();
                }
            }
            Ok(())
        });
        // Карточек человека не осталось совсем — ключ снят отовсюду.
        let emptied = emptied || self.access_card(&p).is_none();
        // Серверов не осталось — промежуточные хосты человеку больше не нужны.
        if emptied && !only.is_empty() {
            let rest = pk::grants().into_iter().any(|g| g.person == p.id && g.fps.contains(&fp) && !g.record.is_empty());
            if rest {
                // Ответ — про всё сразу: этот сервер и промежуточные.
                let mut inner = self.person_access_revoke(&json!({"person": p.id}), by);
                let mut all: Vec<Value> = done.iter().map(|(s, l, a)| json!({"server": s, "login": l, "addr": a})).collect();
                all.extend(inner["removed"].as_array().cloned().unwrap_or_default());
                inner["removed"] = json!(all);
                return inner;
            }
        }
        if emptied {
            let mut p2 = p.clone();
            p2.ssh_pubkey = p2.ssh_pubkey.lines()
                .filter(|l| pk::key_of(l).map(|k| k.key_data() != pubk.key_data()).unwrap_or(true))
                .collect::<Vec<_>>().join("\n");
            let _ = crate::people::save(p2);
        }
        let ok = failed.is_empty();
        crate::audit::log_detail("person_access_revoke", &card, by, ok, &format!("{} ✕ {}{}", p.name,
            done.iter().map(|(s, l, _)| format!("{s} ({l})")).collect::<Vec<_>>().join(", "),
            if failed.is_empty() { String::new() } else { format!(" · не вышло: {}", failed.len()) }));
        if res.get("ok") != Some(&Value::Bool(true)) {
            return res;
        }
        json!({"ok": ok, "removed": done.iter().map(|(s, l, a)| json!({"server": s, "login": l, "addr": a})).collect::<Vec<_>>(),
            "failed": failed, "card_removed": emptied,
            "error": if ok { Value::Null } else { json!(t2("не со всех серверов удалось снять ключ — см. failed", "could not remove the key from every server — see failed")) }})
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn login_iz_imeni() {
        assert_eq!(super::login_from_name("Иван Петров"), "ivan");
        assert_eq!(super::login_from_name("Юлия"), "yuliya");
        assert_eq!(super::login_from_name("Anna B."), "anna");
        assert_eq!(super::login_from_name("123"), "");
    }

    use super::*;

    #[test]
    fn adres_vhoda() {
        assert_eq!(host_port("ssh://root@10.0.0.5:2222/x"), ("10.0.0.5".to_string(), 2222));
        assert_eq!(host_port("crm.example.net"), ("crm.example.net".to_string(), 22));
    }

    fn acc(tier: &str) -> crate::vault::Access {
        let mut a = crate::vault::Access::default();
        a.id = "0123456789abcdef0123456789abcdef".into();
        a.kind = "ssh".into();
        a.tier = tier.into();
        a
    }

    fn pem() -> String {
        ssh_key::PrivateKey::random(&mut rand::thread_rng(), ssh_key::Algorithm::Ed25519).unwrap()
            .to_openssh(ssh_key::LineEnding::LF).unwrap().to_string()
    }

    /// Ключ кладётся по уровню, переносится правкой, убирается «-»;
    /// обычный → критичный запечатывается, обратно — только с новым.
    #[test]
    fn klyuch_po_urovnyu_i_perenos() {
        let dek = [9u8; 32];
        let mut crit = CritSlot::preseeded(dek);
        let key = pem();
        let mut n = acc("norm");
        Daemon::sshkey_put(&mut n, &mut crit, &key).unwrap();
        assert!(n.sshkey.starts_with("-----BEGIN OPENSSH") && n.sshkey_sealed.is_none() && n.sshkey_fp.starts_with("SHA256:"));
        let mut c = acc("crit");
        Daemon::sshkey_put(&mut c, &mut crit, &key).unwrap();
        assert!(c.sshkey.is_empty());
        let opened = Daemon::sshkey_open(&c, Some(&dek)).unwrap();
        assert_eq!(opened.as_str(), n.sshkey.as_str());
        assert!(Daemon::sshkey_open(&c, None).is_err(), "критичный без ключа выдачи не открыть");
        // Правка без нового ключа — перенос.
        let mut e = acc("norm");
        Daemon::sshkey_carry(&mut e, Some(&n), &mut crit).unwrap();
        assert_eq!(e.sshkey, n.sshkey);
        assert_eq!(e.sshkey_fp, n.sshkey_fp);
        // Старое окно прислало creds как были — тот же ключ, не новый.
        let mut same = n.clone();
        same.changed = 5;
        Daemon::sshkey_carry(&mut same, Some(&n), &mut crit).unwrap();
        assert_eq!(same.changed, 5);
        assert_eq!(same.sshkey, n.sshkey);
        // Обычный → критичный: запечатан сам.
        let mut up = acc("crit");
        Daemon::sshkey_carry(&mut up, Some(&n), &mut crit).unwrap();
        assert!(up.sshkey.is_empty() && up.sshkey_sealed.is_some());
        // Критичный → обычный без ключа — отказ.
        let mut down = acc("norm");
        assert!(Daemon::sshkey_carry(&mut down, Some(&c), &mut crit).is_err());
        // «Убрать».
        let mut drop = acc("norm");
        drop.sshkey = SSHKEY_DROP.into();
        Daemon::sshkey_carry(&mut drop, Some(&n), &mut crit).unwrap();
        assert!(drop.sshkey.is_empty() && drop.sshkey_fp.is_empty());
        // Мусор — отказ, без самого текста в ошибке.
        let mut bad = acc("norm");
        bad.sshkey = "-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0LWJvZHk=\n-----END OPENSSH PRIVATE KEY-----".into();
        let e = Daemon::sshkey_carry(&mut bad, None, &mut crit).unwrap_err();
        assert!(!e.contains("c2VjcmV0"), "{e}");
    }

    /// Путь формы целиком: Add с ключом (обычный вход — в поле, критичный
    /// — вторым слоем), правка без ключа его переносит, «-» убирает.
    #[test]
    fn forma_sohranyaet_i_ubiraet_klyuch() {
        let dek = [3u8; 32];
        let mut v = Vault { schema: 2, records: Vec::new(), graves: Vec::new(), presence_totp: None };
        let key = pem();
        let rec = json!({"name": "srv", "tier": "norm", "creds": [
            {"kind": "ssh", "username": "deploy", "tier": "norm"},
            {"kind": "ssh", "username": "root", "tier": "crit"}]});
        let mut crit = CritSlot::preseeded(dek);
        let op = Op::parse(&json!({"op": "add", "record": rec, "secrets": ["pw", ""], "sshkeys": [key, key]})).unwrap();
        Daemon::apply_op(&mut v, &mut crit, op).unwrap();
        let (a, c) = (v.records[0].creds[0].clone(), v.records[0].creds[1].clone());
        assert!(a.sshkey.starts_with("-----BEGIN OPENSSH") && !a.sshkey_fp.is_empty());
        assert!(c.sshkey.is_empty() && c.sshkey_sealed.is_some());
        assert_eq!(Daemon::sshkey_open(&c, Some(&dek)).unwrap().as_str(), a.sshkey.as_str());
        // Правка без ключей — перенос; «-» у первого — убрать.
        let mut rec2 = rec.clone();
        rec2["creds"][0]["id"] = json!(a.id);
        rec2["creds"][1]["id"] = json!(c.id);
        let op = Op::parse(&json!({"op": "edit", "name": "srv", "record": rec2, "sshkeys": ["-", ""]})).unwrap();
        Daemon::apply_op(&mut v, &mut crit, op).unwrap();
        let r = &v.records[0];
        assert!(r.creds[0].sshkey.is_empty() && r.creds[0].sshkey_fp.is_empty());
        assert!(r.creds[1].sshkey_sealed.is_some() && r.creds[1].sshkey_fp == c.sshkey_fp);
        // Пароль первого входа при этом не тронут.
        assert_eq!(r.creds[0].secret, "pw");
    }

    /// Агент: `password=value` с текстом ключа у ssh-входа — ключом, не
    /// паролем; метки «пароль» у входа нет.
    #[test]
    fn agent_kladyot_klyuch_ne_parolem() {
        let mut v = Vault { schema: 2, records: Vec::new(), graves: Vec::new(), presence_totp: None };
        let mut crit = CritSlot::preseeded([4u8; 32]);
        let rec = AiNewRecord { name: "srv".into(), category: String::new(), tag: None, addr: "h".into(), desc: String::new() };
        let accs = vec![AiNewAccess { kind: "ssh".into(), username: "deploy".into(), addr: String::new(),
            label: String::new(), sudo: false, crit: false, jump: String::new(),
            id: crate::vault::Access::fresh_id(), pw: "value".into(), secret: Zeroizing::new(pem()) }];
        Daemon::ai_add_apply(&mut v, &mut crit, &AiScope::All, &rec, &accs).unwrap();
        let a = &v.records[0].creds[0];
        assert!(a.secret.is_empty() && !a.sshkey_fp.is_empty());
        assert!(!a.auth.contains(&"pass".to_string()), "{:?}", a.auth);
    }

    /// «Ходить через»: SSH-вход промежуточной карточки — с ключом
    /// предпочтительно; адрес входа или карточки; логин из адреса главнее.
    #[test]
    fn promezhutochnyy_po_imeni_kartochki() {
        let mut r = crate::vault::Record::default();
        r.name = "Бастион".into();
        r.addr = "bastion.example:2222".into();
        let mut web = acc("norm");
        web.kind = "web".into();
        let mut plain = acc("norm");
        plain.username = "ops".into();
        let mut keyed = acc("norm");
        keyed.id = "ffffffffffffffffffffffffffffffff".into();
        keyed.username = "jump".into();
        keyed.addr = "10.0.0.1".into();
        keyed.sshkey_fp = "SHA256:x".into();
        r.creds = vec![web, plain, keyed];
        let (h, a) = Daemon::jump_end(std::slice::from_ref(&r), "Бастион").unwrap();
        assert_eq!((h.host.as_str(), h.port, h.user.as_str()), ("10.0.0.1", 22, "jump"));
        assert_eq!(a.unwrap().sshkey_fp, "SHA256:x");
        // Без ключа — первый SSH-вход, адрес карточки.
        r.creds.truncate(2);
        let (h, a) = Daemon::jump_end(std::slice::from_ref(&r), "Бастион").unwrap();
        assert_eq!((h.host.as_str(), h.port, h.user.as_str()), ("bastion.example", 2222, "ops"));
        assert!(a.unwrap().sshkey_fp.is_empty());
        // Плоская запись: логин из адреса, иначе root.
        let mut f = crate::vault::Record::default();
        f.name = "old".into();
        f.addr = "admin@gw.example".into();
        let (h, a) = Daemon::jump_end(std::slice::from_ref(&f), "old").unwrap();
        assert_eq!((h.host.as_str(), h.user.as_str()), ("gw.example", "admin"));
        assert!(a.is_none());
        assert!(Daemon::jump_end(&[], "нет").is_none());
    }

    #[test]
    fn forma_shlyot_klyuchi_otdelno() {
        let mut r = crate::vault::Record::default();
        r.creds = vec![acc("norm"), acc("norm"), acc("norm")];
        Daemon::stash_sshkeys(&mut r, &json!({"sshkeys": ["", "-", "PEM"]}));
        assert_eq!(r.creds[0].sshkey, "");
        assert_eq!(r.creds[1].sshkey, SSHKEY_DROP);
        assert_eq!(r.creds[2].sshkey, "PEM");
    }
}
