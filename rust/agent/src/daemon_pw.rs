
use super::*;

#[path = "pw_backends.rs"]
mod backends;
use backends::{Backend, Check, Hint, Plan, Ssh, Step};

/// Вход карточки без секретов — всё, что нужно выбрать вид и путь.
#[derive(Clone)]
struct Meta {
    id: String,
    kind: String,
    user: String,
    /// Адрес входа, а если его нет — адрес карточки.
    addr: String,
    auth: Vec<String>,
    saved: String,
}

/// Путь смены без секретов: что предлагать в окне и из чего строить план.
enum Way {
    Linux { host: String, port: u16, user: String },
    PgSsh { via: Meta, host: String, port: u16, role: String, db_port: u16 },
    PgDirect { host: String, port: u16, role: String },
    Forgejo { base: String, insecure: bool, user: String, token: (String, Option<String>) },
    Proxmox { base: String, insecure: bool, userid: String },
    Windows { endpoint: String, user: String, name: String },
}

impl Way {
    /// Чем и куда — словами для окна.
    fn words(&self) -> String {
        match self {
            Way::Linux { host, port, user } => format!("SSH {user}@{host}:{port} · chpasswd"),
            Way::PgSsh { via, host, role, .. } => crate::f2!("роль {} · через SSH {}@{} от имени postgres",
                "role {} · via SSH {}@{} as postgres", role, via.user, host),
            Way::PgDirect { host, port, role } => crate::f2!("роль {} · напрямую на {}:{}",
                "role {} · directly at {}:{}", role, host, port),
            Way::Forgejo { base, user, token, .. } => crate::f2!("{} · {} · токен администратора «{}»",
                "{} · {} · admin token \"{}\"", base, user, token.0),
            Way::Proxmox { base, userid, .. } => format!("{base} · {userid}"),
            Way::Windows { endpoint, name, .. } => format!("WinRM {endpoint} · {name}"),
        }
    }
}

/// Порт из адреса: явный — как есть, иначе вида по умолчанию.
fn host_of(addr: &str, port: u16) -> Option<(String, u16)> {
    backends::split_addr(addr, port)
}

impl Daemon {
    /// Вход и соседи по карточке. `access` None — плоская запись.
    fn pw_meta(&self, name: &str, access: Option<&str>) -> Result<(Option<Meta>, Meta, Vec<Meta>, String), Value> {
        let st = self.state.lock().unwrap();
        let State::Unlocked { vault, .. } = &*st else { return Err(locked()) };
        let Some(r) = vault.records.iter().find(|r| r.name == name) else {
            return Err(json!({"ok": false, "error": t2("запись не найдена", "the record was not found")}));
        };
        let meta = |a: &crate::vault::Access| Meta {
            id: a.id.clone(), kind: a.kind.clone(), user: a.username.clone(),
            addr: if a.addr.trim().is_empty() { r.addr.clone() } else { a.addr.clone() },
            auth: a.auth.clone(), saved: a.pw_backend.clone(),
        };
        let others: Vec<Meta> = r.creds.iter().map(meta).collect();
        let words = format!("{} {} {}", r.name, r.category, r.desc);
        // Карточка с входами без `access` — основной вход, как у `get`:
        // иначе пароль сменился бы в плоском поле, которым карточка не
        // пользуется, а на сервисе — у основного входа.
        let primary = (!r.primary.is_empty() && r.creds.iter().any(|a| a.id == r.primary))
            .then(|| r.primary.clone()).or_else(|| r.creds.first().map(|a| a.id.clone()));
        let access = access.map(str::to_string).or(primary);
        match access.as_deref() {
            Some(id) => match r.creds.iter().find(|a| a.id == id) {
                Some(a) => {
                    let m = meta(a);
                    Ok((Some(m.clone()), m, others, format!("{words} {}", a.label)))
                }
                None => Err(json!({"ok": false, "error": t2("доступ не найден", "the access was not found")})),
            },
            None => {
                // Плоская запись: вид — по меткам, как в окне (flatKind).
                let ssh = r.auth.iter().any(|x| x == "ssh") || r.category == "srv";
                Ok((None, Meta { id: String::new(), kind: if ssh { "ssh".into() } else { "web".into() },
                    user: r.username.clone(), addr: r.addr.clone(), auth: r.auth.clone(), saved: String::new() },
                    others, words))
            }
        }
    }

    /// Путь смены выбранным видом. `opts` — подсказки запроса: ssh_access
    /// (вход SSH карточки для PostgreSQL), token (запись или запись#вход
    /// с токеном администратора Forgejo).
    fn pw_way(b: Backend, t: &Meta, others: &[Meta], opts: &Value) -> Result<Way, String> {
        let opt = |k: &str| opts.get(k).and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string);
        let need_user = || -> Result<String, String> {
            if t.user.trim().is_empty() {
                Err(t2("у входа нет логина", "the login has no user name").into())
            } else {
                Ok(t.user.trim().to_string())
            }
        };
        match b {
            Backend::Linux => {
                let (host, port) = host_of(&t.addr, 22)
                    .ok_or_else(|| t2("у входа нет адреса сервера", "the access has no server address").to_string())?;
                Ok(Way::Linux { host, port, user: if t.user.is_empty() { "root".into() } else { t.user.clone() } })
            }
            Backend::Postgres => {
                let role = need_user()?;
                let db = host_of(&t.addr, 5432);
                // Вход SSH карточки: заданный, иначе root, иначе первый.
                let ssh: Vec<&Meta> = others.iter().filter(|m| m.kind == "ssh" && m.id != t.id).collect();
                let via = match opt("ssh_access") {
                    Some(id) => Some(others.iter().find(|m| m.id == id && m.kind == "ssh")
                        .ok_or_else(|| t2("ssh_access — не вход SSH этой карточки", "ssh_access is not an SSH login of this card").to_string())?),
                    None => ssh.iter().find(|m| m.user == "root").or(ssh.first()).copied(),
                };
                match via {
                    Some(v) => {
                        let (host, port) = host_of(&v.addr, 22)
                            .ok_or_else(|| t2("у входа SSH нет адреса", "the SSH login has no address").to_string())?;
                        Ok(Way::PgSsh { via: v.clone(), host, port, role, db_port: db.map(|x| x.1).unwrap_or(5432) })
                    }
                    None => {
                        let (host, port) = db.ok_or_else(|| t2("у входа нет адреса базы", "the login has no database address").to_string())?;
                        if backends::find_bin(&["psql"]).is_none() {
                            return Err(t2("в карточке нет входа SSH, а на этом компьютере нет psql (brew install libpq)",
                                "the card has no SSH login and this computer has no psql (brew install libpq)").into());
                        }
                        Ok(Way::PgDirect { host, port, role })
                    }
                }
            }
            Backend::Forgejo => {
                let user = need_user()?;
                let base = backends::web_base(&t.addr, 0)
                    .ok_or_else(|| t2("у входа нет адреса сайта", "the login has no site address").to_string())?;
                let host = host_of(&t.addr, 0).map(|x| x.0).unwrap_or_default();
                let token = match opt("token") {
                    Some(x) => match x.split_once('#') {
                        Some((r, a)) => (r.to_string(), Some(a.to_string())),
                        // Только id входа этой карточки — или имя записи.
                        None if others.iter().any(|m| m.id == x) => (String::new(), Some(x)),
                        None => (x, None),
                    },
                    None => {
                        let m = others.iter().find(|m| m.id != t.id && (m.kind == "token" || m.auth.iter().any(|a| a == "token")))
                            .ok_or_else(|| t2("для Forgejo нужен токен администратора: вход «Токены» в карточке (права write:admin)",
                                "Forgejo needs an admin token: a Tokens login in the card (write:admin scope)").to_string())?;
                        (String::new(), Some(m.id.clone()))
                    }
                };
                Ok(Way::Forgejo { base, insecure: backends::local_host(&host), user, token })
            }
            Backend::Proxmox => {
                let user = need_user()?;
                let base = backends::web_base(&t.addr, 8006)
                    .ok_or_else(|| t2("у входа нет адреса Proxmox", "the login has no Proxmox address").to_string())?;
                let host = host_of(&t.addr, 0).map(|x| x.0).unwrap_or_default();
                Ok(Way::Proxmox { base, insecure: backends::local_host(&host), userid: backends::pve_userid(&user) })
            }
            Backend::Windows => {
                let user = need_user()?;
                let name = backends::win_local_user(&user)?;
                let (host, _) = host_of(&t.addr, 3389)
                    .ok_or_else(|| t2("у входа нет адреса компьютера", "the login has no computer address").to_string())?;
                let h = if host.contains(':') { format!("[{host}]") } else { host };
                Ok(Way::Windows { endpoint: format!("http://{h}:5985/wsman"), user, name })
            }
        }
    }

    /// Вид смены: из запроса, иначе сохранённый у входа, иначе по приметам.
    fn pw_pick(req: Option<&str>, t: &Meta, words: &str) -> Result<(Backend, bool), String> {
        if let Some(x) = req.map(str::trim).filter(|x| !x.is_empty()) {
            return Backend::parse(x).map(|b| (b, true)).ok_or_else(|| crate::f2!(
                "вид смены — linux | postgres | forgejo | proxmox | windows, а не «{}»",
                "the backend must be linux | postgres | forgejo | proxmox | windows, not \"{}\"", x));
        }
        if let Some(b) = Backend::parse(&t.saved) {
            return Ok((b, false));
        }
        backends::detect(&Hint { kind: &t.kind, addr: &t.addr, user: &t.user, words })
            .map(|b| (b, false))
            .ok_or_else(|| t2("не понятно, где менять пароль этого входа — укажите вид: linux, postgres, forgejo, proxmox или windows",
                "it is unclear where to change this login's password — choose: linux, postgres, forgejo, proxmox or windows").into())
    }

    /// Окну: для каждого входа с паролем — какой вид выбран и чем пойдёт
    /// каждый из видов. Только метаданные: без секретов и без сети.
    pub(super) fn pw_backend_info(&self, name: &str) -> Value {
        let ids: Vec<Option<String>> = {
            let st = self.state.lock().unwrap();
            let State::Unlocked { vault, .. } = &*st else { return locked() };
            let Some(r) = vault.records.iter().find(|r| r.name == name) else {
                return json!({"ok": false, "error": t2("запись не найдена", "the record was not found")});
            };
            if r.creds.is_empty() { vec![None] } else { r.creds.iter().map(|a| Some(a.id.clone())).collect() }
        };
        let mut out = Vec::new();
        for id in ids {
            let Ok((_, t, others, words)) = self.pw_meta(name, id.as_deref()) else { continue };
            let auto = backends::detect(&Hint { kind: &t.kind, addr: &t.addr, user: &t.user, words: &words });
            let ways: serde_json::Map<String, Value> = Backend::ALL.iter().map(|b| {
                (b.id().to_string(), match Self::pw_way(*b, &t, &others, &json!({})) {
                    Ok(w) => json!({"ok": true, "via": w.words()}),
                    Err(e) => json!({"ok": false, "why": e}),
                })
            }).collect();
            out.push(json!({"access": id, "auto": auto.map(|b| b.id()),
                "saved": Backend::parse(&t.saved).map(|b| b.id()), "ways": ways}));
        }
        json!({"ok": true, "targets": out})
    }

    /// План с секретами: прежний пароль цели — отдельно (он нужен каждому
    /// шагу), здесь — пароли входа SSH и токен.
    fn pw_plan(&self, name: &str, way: Way, old: &str, agent: Option<&str>) -> Result<Plan, Value> {
        let val = |rec: &str, acc: Option<&str>| -> Result<Zeroizing<String>, Value> {
            let v = self.secret_value(rec, acc);
            if v.get("ok") != Some(&Value::Bool(true)) {
                return Err(v);
            }
            Ok(Zeroizing::new(v["value"].as_str().unwrap_or("").to_string()))
        };
        Ok(match way {
            Way::Linux { host, port, user } => Plan::Linux { t: Ssh { host, port, user, pass: Zeroizing::new(old.to_string()) } },
            Way::PgSsh { via, host, port, role, db_port } => {
                let pass = val(name, Some(&via.id))?;
                let user = if via.user.is_empty() { "root".to_string() } else { via.user.clone() };
                Plan::PgSsh { via: Ssh { host, port, user, pass }, role, port: db_port, old_hash: None }
            }
            Way::PgDirect { host, port, role } => Plan::PgDirect { host, port, role },
            Way::Forgejo { base, insecure, user, token } => {
                let rec = if token.0.is_empty() { name.to_string() } else { token.0.clone() };
                // Токен из чужой записи агенту — только в пределах его доступа.
                if let Some(_a) = agent {
                    if rec != name {
                        self.ai_visible(&rec).map_err(|e| json!({"ok": false, "error": e}))?;
                    }
                }
                let token = val(&rec, token.1.as_deref())?;
                if token.trim().is_empty() {
                    return Err(json!({"ok": false, "error": t2("во входе с токеном пусто", "the token login is empty")}));
                }
                Plan::Forgejo { base, insecure, user, token, login_name: String::new(), source_id: 0 }
            }
            Way::Proxmox { base, insecure, userid } => Plan::Proxmox { base, insecure, userid, ticket: None },
            Way::Windows { endpoint, user, name } => Plan::Windows { endpoint, user, name },
        })
    }

    pub(super) fn pw_change_server(&self, name: &str, access: Option<&str>, new: Option<Zeroizing<String>>,
                                   req: &Value, agent: Option<&str>) -> Value {
        let err = |e: String| json!({"ok": false, "error": e});
        let (eff, t, others, words) = match self.pw_meta(name, access) {
            Ok(x) => x,
            Err(v) => return v,
        };
        let eff = eff.map(|m| m.id);
        let (b, explicit) = match Self::pw_pick(req.get("backend").and_then(Value::as_str), &t, &words) {
            Ok(x) => x,
            Err(e) => return err(e),
        };
        let way = match Self::pw_way(b, &t, &others, req) {
            Ok(w) => w,
            Err(e) => return err(e),
        };
        let old = self.secret_value(name, eff.as_deref());
        if old.get("ok") != Some(&Value::Bool(true)) {
            return old;
        }
        let old = Zeroizing::new(old["value"].as_str().unwrap_or("").to_string());
        let mut plan = match self.pw_plan(name, way, &old, agent) {
            Ok(p) => p,
            Err(v) => return v,
        };
        let new = new.unwrap_or_else(|| Self::strong_password(20));
        if let Err(e) = backends::fits(b, &new) {
            return err(e);
        }
        // 1) Подготовка — до любых правок.
        if let Err(e) = plan.prepare(&old) {
            return err(format!("{}: {e}", t2("смена не начата, всё как было", "the change was not started, nothing changed")));
        }
        // 2) В Vault: новый на место, прежний рядом.
        let begun = match &eff {
            Some(id) => self.rotate_access(name, id, &new),
            None => self.rotate_token(name, &new),
        };
        if begun.get("ok") != Some(&Value::Bool(true)) {
            return begun;
        }
        let end = |ok: bool| match &eff {
            Some(id) => self.rotate_access_end(name, id, ok),
            None => if ok { self.rotate_commit(name) } else { self.rotate_revert(name) },
        };
        // 3) Смена и 4) проверка свежим входом.
        let applied = plan.apply(&old, &new);
        // chpasswd отвечает кодом выхода однозначно: упал — пароль прежний,
        // и лишний неверный вход (fail2ban считает) ни к чему. У сети и
        // WinRM ответ мог потеряться при удачной смене — там проверяем.
        let n = if applied.is_err() && b == Backend::Linux {
            Check::Unknown(String::new())
        } else {
            plan.check(&new)
        };
        // Прежним входим, только когда без этого не решить: новый отвергнут
        // (не применилось или сломалось?) или у PostgreSQL пускает всякий
        // (trust). Лишний неверный вход — шаг к блокировке учётки.
        let o = match &n {
            Check::Rejected if applied.is_ok() => Some(plan.check(&old)),
            Check::Accepted if b == Backend::Postgres && !old.is_empty() && old.as_str() != new.as_str() => Some(plan.check(&old)),
            _ => None,
        };
        let what = plan.describe();
        match backends::next_step(applied.is_ok(), &n, o.as_ref()) {
            Step::Commit { verified, note } => {
                let _ = end(true);
                // Выбранный вручную вид запоминаем у входа: в следующий раз
                // окно и агент начнут с него.
                if explicit && t.saved != b.id() {
                    if let Some(id) = eff.clone() {
                        let (n2, bid) = (name.to_string(), b.id().to_string());
                        let _ = self.vault_mutate(move |v, _| {
                            if let Some(a) = v.records.iter_mut().find(|r| r.name == n2)
                                .and_then(|r| r.creds.iter_mut().find(|a| a.id == id)) {
                                a.pw_backend = bid;
                            }
                            Ok(())
                        });
                    }
                }
                let who = agent.map(|a| format!("ai:{a}")).unwrap_or_else(client_label);
                crate::audit::log_detail("rotate_commit", name, &who, true, &format!("{what} — {}",
                    if verified { t2("проверено входом", "verified by login").to_string() } else { note.clone() }));
                json!({"ok": true, "verified": verified, "backend": b.id(), "where": what, "note": note})
            }
            Step::VaultRevert => {
                let _ = end(false);
                let why = match applied {
                    Err(e) => format!("{}: {e}", t2("на сервисе пароль не сменился, в Vault всё как было",
                        "the password did not change on the service; the vault is as it was")),
                    Ok(()) => t2("сервис не принял новый пароль, а прежний работает — в Vault всё как было",
                        "the service did not accept the new password and the previous one works — the vault is as it was").to_string(),
                };
                err(why)
            }
            Step::ServerRollback => {
                let back = plan.rollback(&old, &new);
                if back.is_ok() && plan.check(&old) != Check::Rejected {
                    let _ = end(false);
                    return err(t2("новый пароль не пустил — прежний возвращён и на сервисе, и в Vault",
                        "the new password did not work — the previous one is restored on the service and in the vault").into());
                }
                // Состояние сервиса неизвестно: оба пароля остаются в xFloat.
                crate::audit::log_detail("rotate_stuck", name, &agent.map(|a| format!("ai:{a}")).unwrap_or_else(client_label),
                    false, &what);
                json!({"ok": false, "pending": true, "error": format!("{}{}",
                    t2("новый пароль не пустил, вернуть прежний не вышло. Смена оставлена незавершённой: в xFloat оба пароля — проверьте вход вручную и нажмите «Новый работает» или «Вернуть прежний»",
                       "the new password did not work and restoring the previous one failed. The change is left unfinished: xFloat keeps both passwords — check the login manually and press \"New one works\" or \"Restore previous\""),
                    back.err().map(|e| format!(" ({e})")).unwrap_or_default())})
            }
        }
    }

    /// Код 2FA для ввода помощником браузера (xfloat_web). Код уходит в
    /// процесс MCP — модели он не показывается (вычищается из вывода),
    /// вводится только на адрес записи. Выдача — тем же шлюзом, что
    /// пароль: критичное без «одного касания» — PIN и касание.
    pub(super) fn mcp_totp(&self, req: &Value, agent: &str) -> Value {
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let name = s("name");
        let access = req.get("access").and_then(Value::as_str).filter(|x| !x.is_empty());
        let g = match self.ai_visible(&name) {
            Ok(g) => g,
            Err(e) => return json!({"ok": false, "error": e}),
        };
        let recs = match self.ai_records(&g) {
            Ok(v) => v,
            Err(e) => return json!({"ok": false, "error": e}),
        };
        let Some(r) = recs.iter().find(|r| r.name == name) else {
            return json!({"ok": false, "error": t2("запись не найдена", "the record was not found")});
        };
        // Семя входа, иначе карточки; без доступа — основной вход.
        let acc = match access {
            Some(id) => match r.creds.iter().find(|a| a.id == id) {
                Some(a) => Some(a),
                None => return json!({"ok": false, "error": t2("доступ не найден", "the access was not found")}),
            },
            None => r.creds.iter().find(|a| a.id == r.primary).or(r.creds.first()),
        };
        let seed = Zeroizing::new(match acc {
            Some(a) if !a.totp.is_empty() => a.totp.clone(),
            _ => r.totp.clone(),
        });
        if seed.is_empty() {
            return json!({"ok": false, "no_totp": true, "error": crate::f2!(
                "у записи «{}» нет кода 2FA — владелец добавляет его в карточке входа",
                "record \"{}\" has no 2FA code — the owner adds it in the login card", name)});
        }
        let crit = acc.map(|a| a.tier == "crit").unwrap_or(r.tier == "crit");
        if crit && g.crit.is_none() {
            let got = self.get(&name, None, true, access);
            if got.get("ok") != Some(&Value::Bool(true)) {
                return got;
            }
        }
        let now = Self::now_secs();
        let (code, left) = match crate::totp::code(&seed, now) {
            Ok(x) => x,
            Err(e) => return json!({"ok": false, "error": format!("{e:#}")}),
        };
        // Следующий код — помощнику на случай, если текущий истечёт, пока
        // грузится страница после пароля. Модели не показывается тоже.
        let next = crate::totp::code(&seed, now + left).map(|x| x.0).unwrap_or_default();
        let host: String = s("host").chars().take(120).collect();
        crate::audit::log_detail("ai_use", &name, &format!("ai:{agent}"), true,
            &crate::f2!("web: код 2FA выдан для ввода на {}", "web: 2FA code issued for entry on {}", host));
        json!({"ok": true, "code": code, "next": next, "left": left})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(id: &str, kind: &str, user: &str, addr: &str) -> Meta {
        Meta { id: id.into(), kind: kind.into(), user: user.into(), addr: addr.into(), auth: vec![], saved: String::new() }
    }

    #[test]
    fn vid_smeny_vybiraetsya_po_poryadku() {
        let mut t = m("a", "db", "app", "db.lan:5432");
        // Запрос — главнее всего; неизвестный — ошибка, а не догадка.
        assert_eq!(Daemon::pw_pick(Some("windows"), &t, "").unwrap(), (Backend::Windows, true));
        assert!(Daemon::pw_pick(Some("mysql"), &t, "").is_err());
        // Без запроса — по приметам.
        assert_eq!(Daemon::pw_pick(None, &t, "").unwrap(), (Backend::Postgres, false));
        // Сохранённый у входа — главнее примет.
        t.saved = "linux".into();
        assert_eq!(Daemon::pw_pick(Some(" "), &t, "").unwrap(), (Backend::Linux, false));
        // Ни запроса, ни сохранённого, ни примет — просим выбрать.
        assert!(Daemon::pw_pick(None, &m("b", "web", "admin", "site.example.com"), "WordPress").is_err());
    }

    #[test]
    fn put_smeny_bez_sekretov() {
        let db = m("db", "db", "app", "db.lan:5433");
        let others = vec![m("w", "web", "admin", "db.lan"), m("s1", "ssh", "deploy", "db.lan"),
            m("s2", "ssh", "root", "db.lan:2222"), db.clone()];
        // PostgreSQL: через SSH-вход root той же карточки, порт базы из адреса.
        match Daemon::pw_way(Backend::Postgres, &db, &others, &json!({})).unwrap() {
            Way::PgSsh { via, host, port, role, db_port } => {
                assert_eq!((via.id.as_str(), host.as_str(), port, role.as_str(), db_port), ("s2", "db.lan", 2222, "app", 5433));
            }
            _ => panic!("ждали путь через SSH"),
        }
        // Явный вход SSH — его и берём; не SSH — отказ.
        assert!(matches!(Daemon::pw_way(Backend::Postgres, &db, &others, &json!({"ssh_access": "s1"})).unwrap(),
            Way::PgSsh { via, .. } if via.id == "s1"));
        assert!(Daemon::pw_way(Backend::Postgres, &db, &others, &json!({"ssh_access": "w"})).is_err());
        // Роль без логина — нечего менять.
        assert!(Daemon::pw_way(Backend::Postgres, &m("x", "db", "", "db.lan"), &others, &json!({})).is_err());

        // Forgejo: токен — вход «Токены» карточки; без него — понятный отказ.
        let fj = m("f", "web", "deploy", "https://git.example.com");
        let tok = m("t", "token", "", "");
        assert!(matches!(Daemon::pw_way(Backend::Forgejo, &fj, &[fj.clone(), tok], &json!({})).unwrap(),
            Way::Forgejo { ref base, insecure: false, ref token, .. } if base == "https://git.example.com" && token.1.as_deref() == Some("t")));
        assert!(Daemon::pw_way(Backend::Forgejo, &fj, std::slice::from_ref(&fj), &json!({})).is_err());
        assert!(matches!(Daemon::pw_way(Backend::Forgejo, &fj, std::slice::from_ref(&fj), &json!({"token": "Forgejo админ#k1"})).unwrap(),
            Way::Forgejo { ref token, .. } if token.0 == "Forgejo админ" && token.1.as_deref() == Some("k1")));

        // Proxmox: порт 8006 по умолчанию, realm PAM, своя сеть — свой сертификат.
        assert!(matches!(Daemon::pw_way(Backend::Proxmox, &m("p", "web", "root", "pve.lan"), &[], &json!({})).unwrap(),
            Way::Proxmox { ref base, insecure: true, ref userid } if base == "https://pve.lan:8006" && userid == "root@pam"));

        // Windows: локальная — да, доменная — нет.
        assert!(matches!(Daemon::pw_way(Backend::Windows, &m("r", "rdp", r".\adm", "10.0.0.44:3389"), &[], &json!({})).unwrap(),
            Way::Windows { ref endpoint, ref name, .. } if endpoint == "http://10.0.0.44:5985/wsman" && name == "adm"));
        assert!(Daemon::pw_way(Backend::Windows, &m("r", "rdp", r"LAB\adm", "10.0.0.44"), &[], &json!({})).is_err());

        // Linux: логин по умолчанию root, порт из адреса.
        assert!(matches!(Daemon::pw_way(Backend::Linux, &m("l", "ssh", "", "10.0.0.5:2200"), &[], &json!({})).unwrap(),
            Way::Linux { ref host, port: 2200, ref user } if host == "10.0.0.5" && user == "root"));
    }

    #[test]
    fn vid_smeny_v_vault_obratno_sovmestim() {
        // Старый вход без поля читается; пустое поле не пишется —
        // Vault прежних версий на диске не меняется ни байтом.
        let old = r#"{"id":"aa","kind":"ssh","auth":["ssh"],"username":"root","tier":"norm","secret":"s","changed":0}"#;
        let a: crate::vault::Access = serde_json::from_str(old).unwrap();
        assert!(a.pw_backend.is_empty());
        let back = serde_json::to_string(&a).unwrap();
        assert!(!back.contains("pw_backend"), "{back}");
        let again: crate::vault::Access = serde_json::from_str(&back).unwrap();
        assert_eq!(serde_json::to_value(&again).unwrap(), serde_json::to_value(&a).unwrap());
        // Заданный — переживает запись и чтение.
        let mut b: crate::vault::Access = serde_json::from_str(old).unwrap();
        b.pw_backend = "postgres".into();
        let c: crate::vault::Access = serde_json::from_str(&serde_json::to_string(&b).unwrap()).unwrap();
        assert_eq!(c.pw_backend, "postgres");
        // Форма окна поле не присылает — разбор даёт пусто, а seal_creds
        // переносит прежнее по id (как пасскей).
        let p = Daemon::parse_access(&json!({"id": "aa", "kind": "ssh", "username": "root"}));
        assert!(p.pw_backend.is_empty());
    }
}
