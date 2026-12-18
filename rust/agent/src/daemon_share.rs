
use super::*;
use crate::people::{self, Person, Shared};
use crate::share_send::{self as ss, Courier, Kind, Outcome, Via};

/// Что отдаёт `open` в `share_rec_build` для входа: (секрет, закрытый ключ).
type Opened = (Zeroizing<String>, Zeroizing<String>);

/// Записей в одной передаче — с запасом на «весь проект», но не весь Vault.
const MAX_RECORDS: usize = 50;

/// Живые каналы службы: Telegram (аккаунт или бот) и почта.
struct LiveCourier<'a> {
    d: &'a Daemon,
    agent: Option<String>,
    client: String,
}

impl Courier for LiveCourier<'_> {
    fn tg(&self, account: &str, chat: &str, file: Option<&std::path::Path>, msg: &crate::tg_fmt::Fmt)
        -> Result<String, String> {
        crate::tg_user::share_deliver(account, chat, file, msg, self.agent.as_deref(), &|r: &str| self.d.bot_token(r))
    }

    fn mail(&self, account: &str, to: &str, l: &ss::Letter, attach: Option<(&str, &[u8])>) -> Result<String, String> {
        // Канал «gmail-api:<адрес>» — письмо через Gmail API, без SMTP;
        // та же HTML-карточка, что у обычной почты.
        if account.starts_with("gmail-api:") {
            let host = super::google_glue::GoogleHost { d: self.d, client: self.client.clone() };
            return crate::google_api::share_send(&host, &crate::google::load(), account, to, &l.subject, &l.text,
                Some(&l.html), attach, self.agent.as_deref());
        }
        let host = MailHost { d: self.d, client: self.client.clone(), background: false };
        crate::mail::share_send(&host, account, to, &l.subject, &l.text, Some(&l.html), attach, self.agent.as_deref())
    }

    fn mail_from(&self, account: &str) -> String {
        if let Some(addr) = account.strip_prefix("gmail-api:") {
            return addr.to_string();
        }
        let host = MailHost { d: self.d, client: self.client.clone(), background: false };
        crate::mail::account_of(&host, account).map(|a| a.email).unwrap_or_default()
    }
}

struct Plan {
    records: Vec<String>,
    person: Person,
    new: bool,
    file: Via,
    phrase: Via,
    /// Одним письмом: файл и пароль вместе (только почта, с согласия).
    together: bool,
    /// Сообщение отправителя к файлу (инструкция), до ss::NOTE_MAX знаков.
    note: String,
}

fn from_window() -> bool {
    crate::gate::owner_window_only(current_peer()).is_ok()
}

fn window_only() -> Value {
    json!({"ok": false, "error": t2(
        "это делается только в окне xFloat", "this can only be done in the xFloat window")})
}

impl Daemon {
    /// Справочник людей: список (с историей), сохранить, удалить.
    pub(super) fn people_op(&self, action: &str, req: &Value) -> Value {
        if matches!(&*self.state.lock().unwrap(), State::Locked) {
            return locked();
        }
        if action != "people_list" && !from_window() {
            return window_only();
        }
        people::app_op(action, req)
    }

    /// Имена записей из запроса: `names` (окно) или `records` (агент).
    fn share_names(req: &Value) -> Result<Vec<String>, String> {
        let raw = req.get("names").or_else(|| req.get("records")).and_then(Value::as_array);
        let mut out: Vec<String> = Vec::new();
        for n in raw.into_iter().flatten().filter_map(Value::as_str).map(str::trim) {
            if !n.is_empty() && !out.iter().any(|x| x == n) {
                out.push(n.to_string());
            }
        }
        if out.is_empty() {
            return Err(t2("записи не выбраны", "no records selected").into());
        }
        if out.len() > MAX_RECORDS {
            return Err(crate::f2!("за раз — не больше {} записей", "at most {} records at a time", MAX_RECORDS));
        }
        Ok(out)
    }

    /// Собрать и проверить план: человек, каналы (есть ли такие аккаунты,
    /// открыты ли агенту), разные ли они. Ни PIN, ни сети на отправку.
    fn share_plan(&self, req: &Value, agent: Option<&str>) -> Result<Plan, String> {
        let records = Self::share_names(req)?;
        let list = people::list();
        let (person, new) = match (req.get("person"), req.get("new_person")) {
            (Some(Value::String(k)), _) if !k.trim().is_empty() => (people::resolve(&list, k)?.clone(), false),
            (_, Some(np)) if np.is_object() => {
                let p: Person = serde_json::from_value(np.clone())
                    .map_err(|e| crate::f2!("new_person не разобрать: {e}", "new_person cannot be parsed: {e}"))?;
                if let Some(same) = list.iter().find(|x| x.name.trim().to_lowercase() == p.name.trim().to_lowercase()) {
                    (same.clone(), false)
                } else {
                    let mut p = people::validate(Person { id: String::new(), ..p }, &list)?;
                    // id выдадим при сохранении — сейчас это только предпросмотр.
                    p.id.clear();
                    (p, true)
                }
            }
            _ => return Err(t2("не указан получатель: person (id или ФИО) или new_person",
                               "no recipient: person (id or name) or new_person").into()),
        };
        let ss::Ask { mut file, mut phrase, together, same_ok } = ss::ask_vias(req, &person)?;
        for via in [&mut file, &mut phrase] {
            self.share_check_via(via, agent)?;
        }
        if together {
            ss::check_together(&file, &phrase, same_ok)?;
        } else {
            ss::check_split(&file, &phrase, same_ok)?;
        }
        let note: String = req.get("message").and_then(Value::as_str).unwrap_or("").trim()
            .chars().take(ss::NOTE_MAX).collect();
        Ok(Plan { records, person, new, file, phrase, together, note })
    }

    /// Канал существует и (для агента) открыт ему; дописать подписи.
    fn share_check_via(&self, via: &mut Via, agent: Option<&str>) -> Result<(), String> {
        match via.kind {
            Kind::Tg => {
                let (chat, label) = crate::tg_user::share_check(&via.account, &via.dest, agent,
                    &|r: &str| self.bot_token(r))?;
                via.dest = chat.id.to_string();
                via.shown = chat.title;
                if via.account.is_empty() {
                    via.account = label;
                }
            }
            Kind::Mail => {
                if via.account.is_empty() {
                    // Ящик не назван: годится только единственный (ящики
                    // IMAP/EWS и Gmail через API — вместе).
                    let all: Vec<String> = crate::mail::load().into_iter().map(|a| a.id)
                        .chain(crate::google_api::mail_channels(&crate::google::load()))
                        .collect();
                    via.account = match all.as_slice() {
                        [one] => one.clone(),
                        [] => return Err(t2("почтовых ящиков не настроено: добавьте ящик в «Связи»",
                                            "no mailboxes are set up: add one in Communication").into()),
                        many => return Err(crate::f2!("укажите ящик, с которого отправить: {}",
                            "name the mailbox to send from: {}", many.join(", "))),
                    };
                }
                if via.account.starts_with("gmail-api:") {
                    let a = crate::google_api::share_check(&crate::google::load(), &via.account, &via.dest, agent,
                        &|ag, it| ai_gate(ag, "google", it))?;
                    via.account = format!("gmail-api:{}", a.email);
                    return Ok(());
                }
                let host = MailHost { d: self, client: client_label(), background: false };
                let a = crate::mail::share_check(&host, &via.account, &via.dest, agent)?;
                via.account = a.id;
            }
        }
        Ok(())
    }

    /// «Только этот вход»: `accesses: {имя записи: id входа}` в запросе.
    /// Нет — карточка едет целиком.
    fn share_only(req: &Value, name: &str) -> Option<String> {
        req.get("accesses").and_then(|m| m.get(name)).and_then(Value::as_str)
            .map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
    }

    /// Запись в путь: поля карточки и секреты. Плоская (v1) — основной
    /// секрет `flat`; карточка v2 — КАЖДЫЙ вход (или один, `only`) со
    /// своим секретом и ключом: их отдаёт `open` по правилам уровня входа.
    /// Файлы-секреты не едут (как у `share_export`).
    pub(super) fn share_rec_build<E>(base: &crate::vault::Record, flat: String, only: Option<&str>,
        open: &mut dyn FnMut(&crate::vault::Access) -> Result<Opened, E>,
        missing: impl FnOnce() -> E) -> Result<crate::share::ShareRec, E> {
        let mut rec = crate::share::ShareRec {
            name: base.name.clone(),
            category: base.category.clone(),
            tag: base.tag.clone(),
            tier: base.tier.clone(),
            auth: base.auth.clone(),
            secret: flat,
            username: base.username.clone(),
            addr: base.addr.clone(),
            desc: base.desc.clone(),
            note: base.note.clone(),
            totp: base.totp.clone(),
            passkey: base.passkey.clone(),
            creds: Vec::new(),
        };
        if base.creds.is_empty() {
            return Ok(rec);
        }
        // Карточка v2: плоские поля у неё — тень основного входа (после
        // подъёма из v1), вторым экземпляром их не везём.
        rec.secret.clear();
        rec.totp.clear();
        rec.passkey.clear();
        let picked: Vec<&crate::vault::Access> = match only {
            Some(id) => match base.creds.iter().find(|a| a.id == id) {
                Some(a) => vec![a],
                None => return Err(missing()),
            },
            None => base.creds.iter().collect(),
        };
        let primary = if only.is_some() || !base.creds.iter().any(|a| a.id == base.primary) {
            picked[0].id.clone()
        } else {
            base.primary.clone()
        };
        if let Some(a) = picked.iter().find(|a| a.id == primary) {
            rec.tier = if a.tier == "crit" { "crit".into() } else { "norm".into() };
            rec.username = a.username.clone();
        }
        for a in picked {
            let (secret, sshkey) = open(a)?;
            rec.creds.push(crate::share::ShareAccess {
                kind: a.kind.clone(),
                auth: a.auth.clone(),
                username: a.username.clone(),
                addr: a.addr.clone(),
                tier: if a.tier == "crit" { "crit".into() } else { "norm".into() },
                label: a.label.clone(),
                jump: a.jump.clone(),
                secret: secret.to_string(),
                totp: a.totp.clone(),
                passkey: a.passkey.clone(),
                sshkey: sshkey.to_string(),
                pw_backend: a.pw_backend.clone(),
                primary: a.id == primary,
            });
        }
        Ok(rec)
    }

    /// Есть ли у записи (или выбранного входа) файл-секрет — он не едет.
    fn share_has_file(base: &crate::vault::Record, only: Option<&str>) -> bool {
        base.blob.is_some() || base.creds.iter().any(|a| a.blob.is_some() && only.is_none_or(|id| a.id == id))
    }

    /// Секрет и закрытый ключ входа для окна. Обычный — из памяти.
    /// Критичный — как «Показать»: доказательство присутствия, PIN и
    /// касание на КАЖДЫЙ вход; секрет и ключ одного входа открываются
    /// одним касанием. PIN, спрошенный окном службы, живёт в `asked` до
    /// конца передачи — второй раз его не спрашиваем.
    fn share_open_app(&self, name: &str, a: &crate::vault::Access, pin: Option<&str>, prompt: bool,
                      asked: &mut Option<Zeroizing<String>>) -> Result<(Zeroizing<String>, Zeroizing<String>), Value> {
        if a.tier != "crit" {
            return Ok((Zeroizing::new(a.secret.clone()), Zeroizing::new(a.sshkey.clone())));
        }
        if a.sealed.is_none() && a.sshkey_sealed.is_none() {
            return Ok((Zeroizing::new(String::new()), Zeroizing::new(String::new())));
        }
        let (dev, touch_on) = match &*self.state.lock().unwrap() {
            State::Unlocked { device, touch_on, .. } => (*device, *touch_on),
            State::Locked => return Err(locked()),
        };
        if let Err(d) = crate::presence::require(dev, touch_on, "Показать секрет", name) {
            return Err(self.denied(d, name));
        }
        let pin: Zeroizing<String> = match (pin, asked.as_ref()) {
            (Some(p), _) => Zeroizing::new(p.to_string()),
            (None, Some(p)) => p.clone(),
            (None, None) if prompt => match prompt_pin(&crate::f2!("Критичная запись «{}»: PIN",
                "Critical record “{}”: PIN", name)) {
                Ok(p) => {
                    *asked = Some(p.clone());
                    p
                }
                Err(e) => return Err(json!({"ok": false, "error": format!("{e:#}")})),
            },
            (None, None) => return Err(json!({"ok": false, "need": "pin",
                "error": t2("критичная запись: нужен PIN и касание ключа",
                            "critical record: PIN and a touch of the key are required")})),
        };
        let _touch = Touching::begin();
        let dek = crate::device::with_pin(&pin, |d| d.deks().map(|(_, c)| c))
            .map_err(|e| json!({"ok": false, "error": format!("{e:#}")}))?;
        let fail = || json!({"ok": false, "error": t2("секрет входа не открылся", "the login secret did not open")});
        let secret = match &a.sealed {
            Some(s) => s.open(&dek, &a.id).map_err(|_| fail())?,
            None => Zeroizing::new(String::new()),
        };
        let key = match &a.sshkey_sealed {
            Some(s) => s.open(&dek, &format!("{}/sshkey", a.id)).map_err(|_| fail())?,
            None => Zeroizing::new(String::new()),
        };
        Ok((secret, key))
    }

    /// Секреты для окна: тем же правилом, что «Показать», — критичное по
    /// PIN и касанию. Отказ уходит окну как есть (need:pin). Карточка v2
    /// едет со всеми входами (или одним — `accesses`).
    pub(super) fn share_collect_app(&self, names: &[String], req: &Value)
        -> Result<(Vec<crate::share::ShareRec>, Vec<String>), Value> {
        let pin = req.get("pin").and_then(Value::as_str).map(str::to_string);
        let prompt = req.get("prompt").and_then(Value::as_bool) == Some(true);
        let mut asked: Option<Zeroizing<String>> = None;
        let mut recs = Vec::new();
        let mut skipped = Vec::new();
        for name in names {
            let base = match &*self.state.lock().unwrap() {
                State::Locked => return Err(locked()),
                State::Unlocked { vault, .. } => match vault.records.iter().find(|r| r.name == *name) {
                    Some(r) => r.clone(),
                    None => return Err(json!({"ok": false, "error": crate::f2!(
                        "записи «{name}» нет в Vault", "the record “{name}” is not in the vault")})),
                },
            };
            let only = Self::share_only(req, name);
            if Self::share_has_file(&base, only.as_deref()) {
                skipped.push(base.name.clone());
            }
            let flat = if base.creds.is_empty() {
                let got = self.get(name, pin.as_deref(), prompt, None);
                if got.get("ok") != Some(&Value::Bool(true)) {
                    return Err(got);
                }
                got["value"].as_str().unwrap_or_default().to_string()
            } else {
                String::new()
            };
            let rec = Self::share_rec_build(&base, flat, only.as_deref(),
                &mut |a| self.share_open_app(name, a, pin.as_deref(), prompt, &mut asked),
                || json!({"ok": false, "error": t2("такого входа у записи нет", "the record has no such login")}))?;
            recs.push(rec);
        }
        Ok((recs, skipped))
    }

    fn share_collect_ai(&self, names: &[String], req: &Value)
        -> Result<(Vec<crate::share::ShareRec>, Vec<String>), String> {
        let mut recs = Vec::new();
        let mut skipped = Vec::new();
        let mut asked: Option<Zeroizing<String>> = None;
        let held = |g: &AiGrant| g.crit.as_ref().map(|k| Zeroizing::new(*k.0));
        for name in names {
            let g = self.ai_visible(name)?;
            let all = self.ai_records(&g)?;
            let base = all.iter().find(|r| r.name == *name)
                .ok_or_else(|| t2("запись не найдена", "the record was not found").to_string())?;
            let only = Self::share_only(req, name);
            if Self::share_has_file(base, only.as_deref()) {
                skipped.push(base.name.clone());
            }
            let dek = held(&g);
            let unlocked = || !matches!(&*self.state.lock().unwrap(), State::Locked);
            let locked_crit = || t2(
                "критичная запись: Vault заблокирован, а доступ выдан без «одного касания» — откройте Vault или выдайте доступ заново",
                "critical record: the vault is locked and access was granted without \"one touch\" — unlock the vault or grant access again").to_string();
            let flat = if base.creds.is_empty() {
                match Self::ai_value(base, None, dek.as_deref())? {
                    Some(v) => v.to_string(),
                    None => {
                        if !unlocked() {
                            return Err(locked_crit());
                        }
                        let r = self.get(name, None, true, None);
                        if r.get("ok") != Some(&Value::Bool(true)) {
                            return Err(r.get("error").and_then(Value::as_str).unwrap_or("").to_string());
                        }
                        r["value"].as_str().unwrap_or_default().to_string()
                    }
                }
            } else {
                String::new()
            };
            let rec = Self::share_rec_build(base, flat, only.as_deref(), &mut |a| {
                if a.tier != "crit" || dek.is_some() {
                    let secret = Self::ai_value(base, Some(&a.id), dek.as_deref())?.unwrap_or_default();
                    let key = if a.sshkey_fp.is_empty() { Zeroizing::new(String::new()) }
                        else { Self::sshkey_open(a, dek.as_deref())? };
                    return Ok((secret, key));
                }
                if !unlocked() {
                    return Err(locked_crit());
                }
                self.share_open_app(name, a, None, true, &mut asked)
                    .map_err(|v| v.get("error").and_then(Value::as_str).unwrap_or("").to_string())
            }, || t2("такого входа у записи нет", "the record has no such login").to_string())?;
            recs.push(rec);
        }
        Ok((recs, skipped))
    }

    /// Принять переданное в СВОЙ Vault (внутри транзакции). Занятое имя
    /// не затирается — приехавшее получает суффикс. Карточка v2 ложится
    /// со всеми входами: уровень входа сохраняется, критичное закрывается
    /// ключом получателя (AAD = новый id входа), закрытый ключ SSH — в
    /// поле ключа по уровню. «Ходить через» на карточку из этого же файла
    /// следует за её новым именем. Ответ — (сколько, переименованные).
    pub(super) fn share_import_apply(v: &mut Vault, crit: &mut CritSlot, recs: Vec<crate::share::ShareRec>)
        -> Result<(usize, Vec<String>), String> {
        let mut renamed = Vec::new();
        let mut names: Vec<(String, String)> = Vec::new();
        let mut added = 0usize;
        let mut new_cards: Vec<String> = Vec::new();
        for sr in recs {
            let mut name = sr.name.clone();
            let mut i = 1;
            while v.records.iter().any(|r| r.name == name) {
                i += 1;
                name = if i == 2 {
                    crate::f2!("{} (получено)", "{} (received)", sr.name)
                } else {
                    // Вторая копия — «(получено 2)», без пропуска номера.
                    crate::f2!("{} (получено {})", "{} (received {})", sr.name, i - 1)
                };
                if i > 99 {
                    return Err(t2("не нашлось свободного имени", "no free name found").to_string());
                }
            }
            if name != sr.name {
                renamed.push(name.clone());
            }
            names.push((sr.name.clone(), name.clone()));
            let mut rec: crate::vault::Record = serde_json::from_value(json!({
                "name": name.clone(),
                "category": sr.category,
                "tag": sr.tag,
                "tier": if sr.tier == "crit" { "crit" } else { "norm" },
                "auth": sr.auth,
                "username": sr.username,
                "addr": sr.addr,
                "desc": sr.desc,
                "note": sr.note,
                // 2FA и пасскей приезжают с карточкой.
                "totp": sr.totp,
                "passkey": sr.passkey,
            }))
            .map_err(|e| e.to_string())?;
            if sr.creds.is_empty() {
                Self::seal_secret(&mut rec, &sr.secret, crit)?;
            } else {
                rec.changed = Self::now_secs();
                for x in &sr.creds {
                    let mut a = crate::vault::Access::default();
                    a.id = crate::vault::Access::fresh_id();
                    a.kind = x.kind.clone();
                    a.auth = x.auth.clone();
                    a.username = x.username.clone();
                    a.addr = x.addr.clone();
                    a.tier = if x.tier == "crit" { "crit".into() } else { "norm".into() };
                    a.label = x.label.clone();
                    a.jump = x.jump.clone();
                    a.totp = x.totp.clone();
                    a.passkey = x.passkey.clone();
                    a.pw_backend = x.pw_backend.clone();
                    a.changed = Self::now_secs();
                    if !x.secret.is_empty() {
                        if a.tier == "crit" {
                            a.sealed = Some(crate::vault::Sealed::seal(crit.dek()?, &x.secret, &a.id)
                                .map_err(|e| e.to_string())?);
                        } else {
                            a.secret = x.secret.clone();
                        }
                    }
                    if !x.sshkey.is_empty() {
                        Self::sshkey_put(&mut a, crit, &x.sshkey)?;
                    }
                    for t in &a.auth {
                        if !rec.auth.contains(t) {
                            rec.auth.push(t.clone());
                        }
                    }
                    if x.primary {
                        rec.primary = a.id.clone();
                    }
                    rec.creds.push(a);
                }
                if rec.primary.is_empty() {
                    rec.primary = rec.creds[0].id.clone();
                }
                new_cards.push(name.clone());
            }
            v.unbury(&name);
            v.records.push(rec);
            added += 1;
        }
        // «Через» на карточку из этого же файла — за её новым именем.
        for card in &new_cards {
            if let Some(r) = v.records.iter_mut().find(|r| r.name == *card) {
                for a in r.creds.iter_mut() {
                    if let Some((_, to)) = names.iter().find(|(from, _)| *from == a.jump) {
                        a.jump = to.clone();
                    }
                }
            }
        }
        Ok((added, renamed))
    }

    /// Зашифровать, отвезти, записать в журнал и историю. Фраза живёт
    /// только здесь и в канале фразы.
    fn share_go(&self, plan: &Plan, recs: Vec<crate::share::ShareRec>, agent: Option<&str>)
        -> (Outcome, Option<Zeroizing<String>>) {
        let n = recs.len();
        let phrase = match crate::share::new_phrase() {
            Ok(p) => p,
            Err(e) => return (Outcome::Failed(format!("{e:#}")), None),
        };
        let bytes = match crate::share::encode(recs, &phrase) {
            Ok(b) => b,
            Err(e) => return (Outcome::Failed(format!("{e:#}")), None),
        };
        let who = agent.map(|a| format!("ai:{a}")).unwrap_or_else(client_label);
        let c = LiveCourier { d: self, agent: agent.map(str::to_string), client: who };
        let out = ss::deliver(&c, &plan.file, &plan.phrase, &bytes, &phrase, n, &dir(), plan.together, &plan.note);
        (out, Some(phrase))
    }

    /// Записать итог: событие журнала + строка истории.
    fn share_note(plan: &Plan, outcome: &Outcome, status: &str, agent: Option<&str>) {
        let ok = matches!(outcome, Outcome::Sent);
        let mut detail = ss::detail(&plan.records, &plan.file, &plan.phrase, plan.together);
        let err = match outcome {
            Outcome::Sent => String::new(),
            Outcome::FileOnly(e) => crate::f2!("файл ушёл, пароль — нет: {}", "the file went, the password did not: {}", e),
            Outcome::Failed(e) => e.clone(),
        };
        if !err.is_empty() {
            detail = format!("{detail} — {err}").chars().take(800).collect();
        }
        let who = agent.map(|a| format!("ai:{a}")).unwrap_or_else(client_label);
        crate::audit::log_detail("share_sent", &plan.person.label(), &who, ok, &detail);
        people::note_share(Shared {
            ts: Self::now_secs(),
            person: plan.person.id.clone(),
            name: plan.person.label(),
            records: plan.records.clone(),
            file_kind: plan.file.kind.code().into(),
            file_via: plan.file.words(),
            phrase_kind: plan.phrase.kind.code().into(),
            phrase_via: plan.phrase.words(),
            together: plan.together,
            ok,
            status: status.into(),
            error: err.chars().take(300).collect(),
            by: agent.unwrap_or("").to_string(),
        });
    }

    /// Окно: отправить записи человеку. Окно уже завело карточку и
    /// выбрало каналы; критичные — по PIN, как при «Показать».
    pub(super) fn share_send(&self, req: &Value) -> Value {
        if !from_window() {
            return window_only();
        }
        if matches!(&*self.state.lock().unwrap(), State::Locked) {
            return locked();
        }
        let plan = match self.share_plan(req, None) {
            Ok(p) => p,
            Err(e) => return json!({"ok": false, "error": e}),
        };
        if plan.new {
            return json!({"ok": false, "error": t2("сначала сохраните человека в «Людях»",
                                                   "save the person in People first")});
        }
        let (recs, skipped) = match self.share_collect_app(&plan.records, req) {
            Ok(v) => v,
            Err(v) => return v,
        };
        let (out, phrase) = self.share_go(&plan, recs, None);
        Self::share_note(&plan, &out, out.status(), None);
        let base = json!({"status": out.status(), "records": plan.records.len(),
            "person": plan.person.id, "file_via": plan.file.words(), "phrase_via": plan.phrase.words(),
            "together": plan.together, "skipped_files": skipped});
        let mut r = base;
        match out {
            Outcome::Sent => r["ok"] = json!(true),
            Outcome::Failed(e) => {
                r["ok"] = json!(false);
                r["error"] = json!(e);
            }
            Outcome::FileOnly(e) => {
                r["ok"] = json!(false);
                r["error"] = json!(crate::f2!("файл ушёл, пароль — нет: {}", "the file went, the password did not: {}", e));
                if let Some(p) = phrase {
                    r["phrase"] = json!(p.as_str());
                }
            }
        }
        r
    }

    pub(super) fn mcp_share(&self, req: &Value, agent: &str) -> Value {
        let dry = req.get("dry_run").and_then(Value::as_bool) == Some(true);
        let refuse = |e: String| json!({"ok": false, "error": e});
        if self.ai_current().is_none() {
            return refuse(t2("доступ для ИИ не выдан: владелец выдаёт его в xFloat",
                             "AI access is not granted: the owner grants it in xFloat").into());
        }
        // Кому можно отправить: ФИО, должность и ЕСТЬ ЛИ каналы. Сами чаты
        // и адреса агенту не нужны — их подставит служба из карточки.
        if req.get("list_people").and_then(Value::as_bool) == Some(true) {
            let list: Vec<Value> = people::list().iter().map(|p| {
                let mut ch = Vec::new();
                if p.telegram.is_some() { ch.push("tg"); }
                if !p.email.is_empty() { ch.push("mail"); }
                json!({"id": p.id, "name": p.name, "position": p.position, "channels": ch})
            }).collect();
            return json!({"ok": true, "people": list});
        }
        let plan = match self.share_plan(req, Some(agent)) {
            Ok(p) => p,
            Err(e) => return refuse(e),
        };
        for n in &plan.records {
            if let Err(e) = self.ai_visible(n) {
                return refuse(e);
            }
        }
        let who = plan.person.label();
        let mut text = ss::preview(&plan.records, &who, plan.new, &plan.file, &plan.phrase, plan.together);
        if !plan.note.is_empty() {
            text.push_str(&crate::f2!("\nСообщение к файлу: «{}»", "\nMessage with the file: “{}”", plan.note));
        }
        if dry {
            return json!({"ok": true, "dry_run": true, "plan": text});
        }
        if !ai_confirm(agent, &text, 120) {
            Self::share_note(&plan, &Outcome::Failed(t2("владелец не подтвердил", "the owner did not confirm").into()),
                "denied", Some(agent));
            return refuse(t2("владелец не подтвердил передачу", "the owner did not confirm the share").into());
        }
        let mut plan = plan;
        if plan.new {
            match people::save(plan.person.clone()) {
                Ok(p) => plan.person = p,
                Err(e) => return refuse(e),
            }
        }
        let (recs, _skipped) = match self.share_collect_ai(&plan.records, req) {
            Ok(v) => v,
            Err(e) => {
                Self::share_note(&plan, &Outcome::Failed(e.clone()), "failed", Some(agent));
                return refuse(e);
            }
        };
        let (out, phrase) = self.share_go(&plan, recs, Some(agent));
        drop(phrase);
        // Новый человек остаётся в «Людях», только если ему что-то ушло:
        // иначе каждая неудачная попытка плодила бы двойников.
        if plan.new && matches!(out, Outcome::Failed(_)) {
            let _ = people::delete(&plan.person.id);
        }
        Self::share_note(&plan, &out, out.status(), Some(agent));
        match out {
            Outcome::Sent => json!({"ok": true, "status": "sent", "records": plan.records.len(),
                "person": plan.person.id, "to": who,
                "file_via": plan.file.words(), "phrase_via": plan.phrase.words(), "together": plan.together}),
            Outcome::FileOnly(e) => refuse(crate::f2!(
                "файл ушёл, а пароль не дошёл ({}). Пароль не сохранён нигде — попроси владельца отправить заново из xFloat",
                "the file went but the password did not ({}). The password is not stored anywhere — ask the owner to send again from xFloat", e)),
            Outcome::Failed(e) => refuse(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{Access, Record, Sealed};

    fn pem() -> String {
        ssh_key::PrivateKey::random(&mut rand::thread_rng(), ssh_key::Algorithm::Ed25519).unwrap()
            .to_openssh(ssh_key::LineEnding::LF).unwrap().to_string()
    }

    /// Карточка отправителя: обычный веб с 2FA и критичный SSH с паролем
    /// и закрытым ключом под его критичным ключом `dek`.
    fn card(dek: &[u8; 32], key: &str) -> Record {
        let mut web = Access::default();
        web.id = Access::fresh_id();
        web.kind = "web".into();
        web.auth = vec!["pass".into(), "totp".into()];
        web.username = "admin".into();
        web.addr = "panel.example:8443".into();
        web.tier = "norm".into();
        web.secret = "webpw".into();
        web.totp = "JBSWY3DPEHPK3PXP".into();
        web.label = "панель".into();
        let mut ssh = Access::default();
        ssh.id = Access::fresh_id();
        ssh.kind = "ssh".into();
        ssh.auth = vec!["ssh".into(), "pass".into()];
        ssh.username = "root".into();
        ssh.tier = "crit".into();
        ssh.jump = "Бастион".into();
        ssh.sealed = Some(Sealed::seal(dek, "rootpw", &ssh.id).unwrap());
        let p = crate::sshkey::parse(key).unwrap();
        ssh.sshkey_sealed = Some(Sealed::seal(dek, &p.pem, &format!("{}/sshkey", ssh.id)).unwrap());
        ssh.sshkey_fp = p.fp;
        let mut r = Record::default();
        r.name = "Plesk".into();
        r.category = "srv".into();
        r.tier = "norm".into();
        r.addr = "panel.example".into();
        r.primary = web.id.clone();
        r.creds = vec![web, ssh];
        r
    }

    /// Открыть вход как окно: обычный — из памяти, критичный — ключом.
    fn opener(dek: [u8; 32], calls: &mut Vec<String>)
        -> impl FnMut(&Access) -> Result<(Zeroizing<String>, Zeroizing<String>), String> + '_ {
        move |a: &Access| {
            calls.push(a.tier.clone());
            if a.tier != "crit" {
                return Ok((Zeroizing::new(a.secret.clone()), Zeroizing::new(a.sshkey.clone())));
            }
            let s = a.sealed.as_ref().map(|s| s.open(&dek, &a.id).unwrap()).unwrap_or_default();
            let k = a.sshkey_sealed.as_ref().map(|s| s.open(&dek, &format!("{}/sshkey", a.id)).unwrap())
                .unwrap_or_default();
            Ok((s, k))
        }
    }

    /// Вся карточка: каждый вход со своим секретом; критичный распечатан
    /// своим путём (PIN/касание), вместе с закрытым ключом.
    #[test]
    fn kartochka_tselikom_i_odin_vhod() {
        let dek = [5u8; 32];
        let key = pem();
        let r = card(&dek, &key);
        let mut calls = Vec::new();
        let rec = Daemon::share_rec_build(&r, String::new(), None, &mut opener(dek, &mut calls), || "нет".to_string())
            .unwrap();
        assert_eq!(calls, vec!["norm", "crit"], "критичный — через распечатку");
        assert_eq!(rec.creds.len(), 2);
        assert!(rec.secret.is_empty() && rec.totp.is_empty(), "плоская тень не едет");
        assert!(rec.creds[0].primary && rec.creds[0].totp == "JBSWY3DPEHPK3PXP");
        assert_eq!(rec.creds[1].secret, "rootpw");
        assert_eq!(rec.creds[1].tier, "crit");
        assert!(rec.creds[1].sshkey.contains("OPENSSH PRIVATE KEY"));
        // «Только этот вход»: один, он же основной.
        let id = r.creds[1].id.clone();
        let mut calls = Vec::new();
        let one = Daemon::share_rec_build(&r, String::new(), Some(&id), &mut opener(dek, &mut calls), || "нет".to_string())
            .unwrap();
        assert_eq!(one.creds.len(), 1);
        assert!(one.creds[0].primary && one.creds[0].username == "root");
        assert_eq!(one.tier, "crit");
        // Чужой id — отказ, а не «вся карточка».
        let mut calls = Vec::new();
        assert!(Daemon::share_rec_build(&r, String::new(), Some("zz"), &mut opener(dek, &mut calls), || "нет".to_string())
            .is_err());
        // Отказ распечатки (нет PIN) останавливает сборку.
        let mut deny = |a: &Access| if a.tier == "crit" { Err("need pin".to_string()) }
            else { Ok((Zeroizing::new(String::new()), Zeroizing::new(String::new()))) };
        assert_eq!(Daemon::share_rec_build(&r, String::new(), None, &mut deny, || "нет".to_string()).err().unwrap(), "need pin");
    }

    /// Путь целиком: карточка → файл (v2) → Vault получателя. Входы на
    /// месте, критичное закрыто ЕГО ключом под новым id, ключ SSH — в
    /// поле ключа по уровню, «через» следует за переименованием.
    #[test]
    fn import_kartochki_so_vhodami_i_klyuchami() {
        let (dek_a, dek_b) = ([5u8; 32], [6u8; 32]);
        let key = pem();
        let fp = crate::sshkey::parse(&key).unwrap().fp;
        let r = card(&dek_a, &key);
        let mut calls = Vec::new();
        let rec = Daemon::share_rec_build(&r, String::new(), None, &mut opener(dek_a, &mut calls), String::new)
            .unwrap();
        let mut bastion = crate::share::ShareRec {
            name: "Бастион".into(), category: "srv".into(), tag: None, tier: "norm".into(),
            auth: vec!["ssh".into()], secret: "bpw".into(), username: "jump".into(), addr: "10.0.0.1".into(),
            desc: String::new(), note: String::new(), totp: String::new(), passkey: String::new(), creds: Vec::new(),
        };
        bastion.secret = "bpw".into();
        let phrase = crate::share::new_phrase().unwrap();
        let bytes = crate::share::encode(vec![rec, bastion], &phrase).unwrap();
        assert_eq!(bytes[4], 2);
        let recs = crate::share::decode(&bytes, &phrase).unwrap();

        // У получателя уже есть свой «Бастион» — приехавший переименуется.
        let mut v = Vault { schema: 2, records: Vec::new(), graves: Vec::new(), presence_totp: None };
        let mut mine = Record::default();
        mine.name = "Бастион".into();
        v.records.push(mine);
        let mut crit = CritSlot::preseeded(dek_b);
        let (n, renamed) = Daemon::share_import_apply(&mut v, &mut crit, recs).unwrap();
        assert_eq!(n, 2);
        assert_eq!(renamed.len(), 1);
        let got = v.records.iter().find(|r| r.name == "Plesk").unwrap();
        assert_eq!(got.creds.len(), 2);
        let (w, s) = (&got.creds[0], &got.creds[1]);
        assert_eq!(got.primary, w.id);
        assert_ne!(w.id, r.creds[0].id, "id входов — свои у получателя");
        assert_eq!((w.secret.as_str(), w.totp.as_str(), w.label.as_str(), w.addr.as_str()),
                   ("webpw", "JBSWY3DPEHPK3PXP", "панель", "panel.example:8443"));
        // Критичный остался критичным: открытого текста нет, открывает
        // ключ ПОЛУЧАТЕЛЯ под новым id; ключ отправителя — нет.
        assert_eq!(s.tier, "crit");
        assert!(s.secret.is_empty() && s.sshkey.is_empty());
        assert_eq!(s.sealed.as_ref().unwrap().open(&dek_b, &s.id).unwrap().as_str(), "rootpw");
        assert!(s.sealed.as_ref().unwrap().open(&dek_a, &s.id).is_err());
        let k = s.sshkey_sealed.as_ref().unwrap().open(&dek_b, &format!("{}/sshkey", s.id)).unwrap();
        assert!(k.contains("OPENSSH PRIVATE KEY"));
        assert_eq!(s.sshkey_fp, fp);
        // «Через» — на переименованный приехавший «Бастион».
        assert_eq!(s.jump, renamed[0]);
        // Плоская запись — как раньше, плоской.
        let b = v.records.iter().find(|r| r.name == renamed[0]).unwrap();
        assert!(b.creds.is_empty() && b.secret == "bpw");
    }

    /// Обычный вход с ключом: ключ ложится в поле (не вторым слоем).
    #[test]
    fn import_obychnyy_klyuch_v_pole() {
        let key = pem();
        let rec = crate::share::ShareRec {
            name: "git".into(), category: "srv".into(), tag: None, tier: "norm".into(), auth: vec![],
            secret: String::new(), username: String::new(), addr: "git.example".into(), desc: String::new(),
            note: String::new(), totp: String::new(), passkey: String::new(),
            creds: vec![crate::share::ShareAccess { kind: "ssh".into(), auth: vec!["ssh".into()],
                username: "deploy".into(), tier: "norm".into(), sshkey: key.clone(), ..Default::default() }],
        };
        let mut v = Vault { schema: 2, records: Vec::new(), graves: Vec::new(), presence_totp: None };
        let mut crit = CritSlot::preseeded([1u8; 32]);
        Daemon::share_import_apply(&mut v, &mut crit, vec![rec]).unwrap();
        let a = &v.records[0].creds[0];
        assert!(a.sshkey.starts_with("-----BEGIN OPENSSH") && a.sshkey_sealed.is_none() && !a.sshkey_fp.is_empty());
        assert_eq!(v.records[0].primary, a.id);
        assert_eq!(v.records[0].auth, vec!["ssh".to_string()]);
    }
}
