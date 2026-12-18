
use super::*;

impl Daemon {
    pub(super) fn ext_save(&self, req: &Value) -> Value {
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let mode = s("mode");
        let host = s("host").to_lowercase();
        let url = s("url");
        let name: String = s("name").chars().take(120).collect();
        let username: String = s("username").chars().take(200).collect();
        let access = s("access");
        let secret = Zeroizing::new(req.get("secret").and_then(Value::as_str).unwrap_or("").to_string());
        if host.is_empty() || name.is_empty() {
            return json!({"ok": false, "error": t2("нет сайта или имени записи", "no site or record name")});
        }
        if secret.is_empty() || secret.len() > 4096 {
            return json!({"ok": false, "error": t2("пустой или слишком длинный пароль", "the password is empty or too long")});
        }
        // Адрес записи — тот самый сайт, со схемы до хоста; путь и запрос
        // не берём: в них бывают одноразовые метки входа.
        let origin = if url.starts_with("https://") || url.starts_with("http://") {
            let rest = url.split_once("://").map(|(_, r)| r).unwrap_or("");
            format!("{}://{}", url.split("://").next().unwrap_or("https"), rest.split('/').next().unwrap_or(""))
        } else {
            format!("https://{host}")
        };
        if addr_host(&origin).to_lowercase() != host {
            return json!({"ok": false, "error": t2("адрес не совпадает с сайтом", "the address does not match the site")});
        }
        let about_site = |addr: &str| {
            let h = addr_host(addr).to_lowercase();
            !h.is_empty() && (h == host || host.ends_with(&format!(".{h}")) || h.ends_with(&format!(".{host}")))
        };
        let res = match mode.as_str() {
            "new" => {
                let taken = match &*self.state.lock().unwrap() {
                    State::Unlocked { vault, .. } => vault.records.iter().any(|r| r.name == name),
                    State::Locked => return locked(),
                };
                if taken {
                    return json!({"ok": false, "error": t2("запись с таким именем уже есть", "a record with this name already exists")});
                }
                self.add_record(&json!({
                    "name": name, "category": "web", "tag": t2("Входящие", "Inbox"),
                    "tier": "norm", "auth": ["pass"], "username": username, "addr": origin,
                }), &secret, false, vec![])
            }
            "update" => {
                // Проверки — до правки: запись есть, обычная, про этот сайт.
                let pick: Option<String> = {
                    let st = self.state.lock().unwrap();
                    let State::Unlocked { vault, .. } = &*st else { return locked() };
                    let Some(r) = vault.records.iter().find(|r| r.name == name) else {
                        return json!({"ok": false, "error": t2("запись не найдена", "the record was not found")});
                    };
                    if r.tier == "crit" {
                        return json!({"ok": false, "error": t2("критичную запись из браузера не меняем — только в окне xFloat", "a critical record is not changed from the browser — only in the xFloat window")});
                    }
                    if access.is_empty() {
                        if !about_site(&r.addr) {
                            return json!({"ok": false, "error": t2("запись не про этот сайт", "the record is not about this site")});
                        }
                        None
                    } else {
                        let Some(a) = r.creds.iter().find(|a| a.id == access) else {
                            return json!({"ok": false, "error": t2("такого входа у записи нет", "the record has no such login")});
                        };
                        if a.tier == "crit" {
                            return json!({"ok": false, "error": t2("критичный вход из браузера не меняем — только в окне xFloat", "a critical login is not changed from the browser — only in the xFloat window")});
                        }
                        let addr = if a.addr.is_empty() { &r.addr } else { &a.addr };
                        if !about_site(addr) {
                            return json!({"ok": false, "error": t2("вход не про этот сайт", "the login is not about this site")});
                        }
                        Some(a.id.clone())
                    }
                };
                let n = name.clone();
                let val = secret.clone();
                self.vault_mutate(move |v, crit| Self::put_secret(v, crit, &n, pick.as_deref(), &val))
            }
            _ => return json!({"ok": false, "error": t2("mode — new или update", "mode is new or update")}),
        };
        let ok = res.get("ok") == Some(&Value::Bool(true));
        crate::audit::log_detail("ext_save", &name, "browser", ok,
            &format!("{} · {host}", if mode == "new" { t2("новая запись", "new record") } else { t2("новый пароль", "new password") }));
        res
    }
}
