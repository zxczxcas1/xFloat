//! Волна 5A: жизнь пароля доступа — когда менялся, до какого срока сменить,
//! где ещё лежит; фильтры поиска агента по этим сведениям.
//!
//! Отдельным модулем, а не внутри daemon.rs: правила «просрочен ли» и
//! «подходит ли под фильтр» нужны и списку окна, и шлюзу ИИ, и проверке
//! здоровья — одно место правды вместо трёх копий.

use crate::daemon::t2;
use crate::vault::{Access, Record};
use serde_json::{json, Value};

pub const DAY: u64 = 86_400;
/// «Пора сменить»: срок прошёл или наступит в эти дни. Тот же порог у окна
/// (`kDueSoonDays` в models.dart) — иначе окно и агент спорили бы.
pub const DUE_SOON_DAYS: u64 = 14;
/// «Давно не менялся»: полгода — как «старый пароль» в окне (`recFlags`).
pub const STALE_DAYS: u64 = 180;

/// Метки разбора «ключа в запросе не было — перенести прежнее» (как
/// `JUMP_KEEP`): клиент, который про сроки ещё не знает (вторая машина на
/// прежней версии), иначе стирал бы их любой правкой карточки.
const KEEP_BY: u64 = u64::MAX;
const KEEP_DAYS: u32 = u32::MAX;
const KEEP_USED: &str = "\u{1}keep";

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ── календарь без внешних крейтов (алгоритм Хиннанта) ──────────────────

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { yoe + era * 400 + 1 } else { yoe + era * 400 }, m, d)
}

pub fn date(secs: u64) -> String {
    let (y, m, d) = civil_from_days((secs / DAY) as i64);
    format!("{d:02}.{m:02}.{y}")
}

pub fn parse_date(v: &Value) -> Result<u64, String> {
    let bad = || crate::f2!(
        "срок «{}» не разобрать: нужна дата ГГГГ-ММ-ДД или ДД.ММ.ГГГГ",
        "cannot read the date \"{}\": use YYYY-MM-DD or DD.MM.YYYY", v);
    match v {
        Value::Null => Ok(0),
        Value::Number(n) => n.as_u64().ok_or_else(bad),
        Value::String(s) => {
            let s = s.trim();
            if s.is_empty() || s == "0" {
                return Ok(0);
            }
            let parts: Vec<&str> = s.split(['-', '.']).collect();
            let nums: Vec<i64> = parts.iter().filter_map(|p| p.parse().ok()).collect();
            if parts.len() != 3 || nums.len() != 3 {
                return Err(bad());
            }
            let (y, m, d) = if s.contains('-') { (nums[0], nums[1], nums[2]) } else { (nums[2], nums[1], nums[0]) };
            if !(2000..=2200).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
                return Err(bad());
            }
            let days = days_from_civil(y, m as u32, d as u32);
            if civil_from_days(days) != (y, m as u32, d as u32) {
                return Err(bad());
            }
            Ok(days as u64 * DAY + DAY / 2)
        }
        _ => Err(bad()),
    }
}

/// «N дней»/«N days» — с русским склонением.
pub fn days_words(n: u64) -> String {
    let ru = match (n % 100, n % 10) {
        (11..=14, _) => "дней",
        (_, 1) => "день",
        (_, 2..=4) => "дня",
        _ => "дней",
    };
    let en = if n == 1 { "day" } else { "days" };
    format!("{n} {}", if crate::daemon::ui_lang() == "en" { en } else { ru })
}

impl Access {
    /// Пароль у доступа ЕСТЬ (значение наружу не идёт): сроки и «давно не
    /// менялся» имеют смысл только для него.
    pub fn has_secret(&self) -> bool {
        !self.secret.is_empty() || self.sealed.is_some()
    }

    /// Ближайший срок смены: разовый «сменить до» или `changed` + политика.
    /// 0 — срока нет. Без даты смены политика срока не даёт: «неизвестно,
    /// когда менялся» — не просрочка (то же правило у окна).
    pub fn due_at(&self) -> u64 {
        let by_policy = if self.rotate_days > 0 && self.changed > 0 {
            self.changed + self.rotate_days as u64 * DAY
        } else {
            0
        };
        match (self.change_by, by_policy) {
            (0, p) => p,
            (c, 0) => c,
            (c, p) => c.min(p),
        }
    }

    /// Сколько дней пароль не менялся; None — дата неизвестна.
    pub fn age_days(&self, now: u64) -> Option<u64> {
        (self.changed > 0).then(|| now.saturating_sub(self.changed) / DAY)
    }

    /// Записан НОВЫЙ пароль: штамп времени и закрытие разового срока —
    /// «сменить до» выполнено. Политика остаётся и отсчитывается заново.
    pub fn secret_written(&mut self, now: u64) {
        self.changed = now;
        self.change_by = 0;
    }
}

/// Разбор сроков доступа из JSON окна. Ключа нет — метка «перенести».
pub fn parse_into(a: &mut Access, c: &Value) {
    a.change_by = match c.get("change_by") {
        Some(v) => parse_date(v).unwrap_or(0),
        None => KEEP_BY,
    };
    a.rotate_days = match c.get("rotate_days") {
        Some(v) => v.as_u64().unwrap_or(0).min(3650) as u32,
        None => KEEP_DAYS,
    };
    a.used_in = match c.get("used_in").and_then(Value::as_array) {
        Some(l) => clean_used(l),
        None if c.get("used_in").is_some() => Vec::new(),
        None => vec![KEEP_USED.to_string()],
    };
}

/// Список «где используется»: без пустых строк и повторов, в разумных
/// пределах — это заметки, а не хранилище.
pub fn clean_used(l: &[Value]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for x in l.iter().filter_map(Value::as_str) {
        let x: String = x.trim().chars().take(200).collect();
        if !x.is_empty() && !out.contains(&x) && out.len() < 30 {
            out.push(x);
        }
    }
    out
}

/// Снять метки «перенести»: взять прежнее значение (`old`) или пустое.
pub fn carry(a: &mut Access, old: Option<&Access>) {
    if a.change_by == KEEP_BY {
        a.change_by = old.map(|o| o.change_by).unwrap_or(0);
    }
    if a.rotate_days == KEEP_DAYS {
        a.rotate_days = old.map(|o| o.rotate_days).unwrap_or(0);
    }
    if a.used_in.len() == 1 && a.used_in[0] == KEEP_USED {
        a.used_in = old.map(|o| o.used_in.clone()).unwrap_or_default();
    }
}

/// Поля сроков для JSON (список окна, поиск агента). `due_at` — уже
/// посчитанный срок, чтобы клиенты не повторяли правило у себя.
pub fn life_json(a: &Access) -> Value {
    json!({"changed": a.changed, "change_by": a.change_by, "rotate_days": a.rotate_days,
           "due_at": a.due_at(), "used_in": a.used_in})
}

/// Дописать поля сроков в объект доступа.
pub fn with_life(mut v: Value, a: &Access) -> Value {
    if let (Some(o), Value::Object(l)) = (v.as_object_mut(), life_json(a)) {
        o.extend(l);
    }
    v
}

// ── фильтры поиска агента ─────────────────────────────────────────────

/// Фильтры `xfloat_search`. Папка и категория — про карточку; уровень,
/// вид, «давно не меняли» и «пора сменить» — про ДОСТУП: карточка
/// подходит, если подходит хоть один её доступ, и в ответе остаются
/// только подходящие доступы.
#[derive(Default)]
pub struct Filter {
    folder: String,
    category: String,
    tier: String,
    kind: String,
    stale_days: Option<u64>,
    due: Option<u64>,
}

impl Filter {
    pub fn from(req: &Value) -> Result<Filter, String> {
        let s = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").trim().to_lowercase();
        let tier = s("tier");
        if !matches!(tier.as_str(), "" | "norm" | "crit") {
            return Err(t2("tier — norm или crit", "tier must be norm or crit").into());
        }
        // Число строкой («30») агенты шлют нередко — понимаем и его.
        let n = |k: &str| req.get(k).and_then(|v| v.as_u64().or_else(|| v.as_str()?.trim().parse().ok()));
        Ok(Filter {
            folder: s("folder").trim_matches('/').to_string(),
            category: s("category"),
            tier,
            kind: s("kind"),
            stale_days: n("stale_days"),
            due: n("due"),
        })
    }

    /// Есть ли фильтры уровня доступа (тогда ответ режет доступы).
    pub fn by_access(&self) -> bool {
        !self.tier.is_empty() || !self.kind.is_empty() || self.stale_days.is_some() || self.due.is_some()
    }

    /// Папка «Работа/Demo» берёт и саму папку, и всё внутри неё;
    /// «Работа/Hub» — нет: граница только по «/».
    fn folder_ok(&self, r: &Record) -> bool {
        if self.folder.is_empty() {
            return true;
        }
        let tag = r.tag.as_deref().unwrap_or("").trim_matches('/').to_lowercase();
        tag == self.folder || tag.starts_with(&format!("{}/", self.folder))
    }

    fn acc_ok(&self, a: &Access, now: u64) -> bool {
        if !self.tier.is_empty() && a.tier != self.tier {
            return false;
        }
        if !self.kind.is_empty() && a.kind != self.kind && !a.auth.contains(&self.kind) {
            return false;
        }
        if let Some(n) = self.stale_days {
            // Дата неизвестна — не «давно»: так же считает окно.
            if !a.has_secret() || a.age_days(now).is_none_or(|d| d < n) {
                return false;
            }
        }
        if let Some(n) = self.due {
            let due = a.due_at();
            if due == 0 || due > now + n * DAY {
                return false;
            }
        }
        true
    }

    /// Плоская (v1) запись — один доступ полями самой записи; сроков у неё нет.
    fn flat_ok(&self, r: &Record, now: u64) -> bool {
        if !self.tier.is_empty() && r.tier != self.tier {
            return false;
        }
        if !self.kind.is_empty() && !r.auth.contains(&self.kind) {
            let web = !r.auth.iter().any(|x| matches!(x.as_str(), "ssh" | "rdp" | "smb"));
            if !(self.kind == "web" && web) {
                return false;
            }
        }
        if let Some(n) = self.stale_days {
            let set = !r.secret.is_empty() || r.sealed.is_some();
            if !set || r.changed == 0 || now.saturating_sub(r.changed) / DAY < n {
                return false;
            }
        }
        self.due.is_none()
    }

    /// Подходит ли карточка; `Some(ids)` — id подходящих доступов (все,
    /// если фильтров доступа нет).
    pub fn pick(&self, r: &Record, now: u64) -> Option<Vec<String>> {
        if !self.folder_ok(r) || (!self.category.is_empty() && r.category.to_lowercase() != self.category) {
            return None;
        }
        if r.creds.is_empty() {
            return (!self.by_access() || self.flat_ok(r, now)).then(Vec::new);
        }
        let ids: Vec<String> = r.creds.iter().filter(|a| self.acc_ok(a, now)).map(|a| a.id.clone()).collect();
        (!ids.is_empty()).then_some(ids)
    }
}

// ── вердикты сроков для проверки здоровья ─────────────────────────────

/// «Давно не менялся» и «пора сменить» по видимым карточкам. Только даты —
/// значений паролей здесь нет и не нужно.
pub fn verdicts<'a>(records: impl Iterator<Item = &'a Record>, now: u64) -> Vec<Value> {
    let mut out = Vec::new();
    for r in records {
        for a in r.creds.iter().filter(|a| a.has_secret()) {
            let mut why = Vec::new();
            if let Some(d) = a.age_days(now).filter(|d| *d >= STALE_DAYS) {
                why.push(crate::f2!("давно не менялся ({})", "not changed for a long time ({})", days_words(d)));
            }
            let due = a.due_at();
            if due > 0 && due <= now + DUE_SOON_DAYS * DAY {
                why.push(match (a.is_token(), due <= now) {
                    (true, true) => crate::f2!("истёк {}", "expired on {}", date(due)),
                    (true, false) => crate::f2!("истекает {}", "expires on {}", date(due)),
                    (false, true) => crate::f2!("пора сменить (срок {} прошёл)", "time to change (the {} deadline has passed)", date(due)),
                    (false, false) => crate::f2!("пора сменить (срок {})", "time to change (due {})", date(due)),
                });
            }
            if why.is_empty() {
                continue;
            }
            let who = if a.username.is_empty() { a.kind.clone() } else { a.username.clone() };
            out.push(json!({"name": format!("{} · {who}", r.name), "access": a.id,
                            "why": why, "used_in": a.used_in}));
        }
    }
    out
}


impl Access {
    /// Вход вида «Токен»: его `change_by` — срок действия токена.
    pub fn is_token(&self) -> bool {
        self.kind == "token"
    }
}

/// Токен, которому вот-вот истекать (или уже истёкший).
pub struct TokenDue {
    /// Повод напоминания: id входа и ДЕНЬ срока. День в id — затем, чтобы
    /// «больше не напоминать» относилось к ЭТОМУ сроку: продлили токен,
    /// поставили новую дату — о новой напомним снова, а не промолчим.
    pub id: String,
    /// «Cloudflare · AI Management» — запись и назначение входа.
    pub name: String,
    pub at: u64,
}

pub fn tokens_due<'a>(records: impl Iterator<Item = &'a Record>, now: u64) -> Vec<TokenDue> {
    let mut out: Vec<TokenDue> = Vec::new();
    for r in records {
        for a in r.creds.iter().filter(|a| a.is_token() && a.change_by > 0) {
            if a.change_by > now + DUE_SOON_DAYS * DAY {
                continue;
            }
            let label = a.label.trim();
            out.push(TokenDue {
                id: format!("tok:{}:{}", a.id, a.change_by / DAY),
                name: if label.is_empty() { r.name.clone() } else { format!("{} · {label}", r.name) },
                at: a.change_by,
            });
        }
    }
    out.sort_by_key(|t| t.at);
    out
}

/// Напоминание о токене одной фразой: её видят готовность, уведомление
/// системы и Telegram — везде одна и та же.
pub fn token_words(t: &TokenDue, now: u64) -> String {
    if t.at <= now {
        crate::f2!("токен «{}» истёк", "the token “{}” has expired", t.name)
    } else {
        crate::f2!("токен «{}» истекает {} — продлите и вставьте новый",
                   "the token “{}” expires on {} — renew it and paste the new one", t.name, date(t.at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acc(changed: u64, by: u64, days: u32) -> Access {
        let mut a = Access::default();
        a.id = "aa".into();
        a.kind = "ssh".into();
        a.tier = "norm".into();
        a.secret = "x".into();
        a.changed = changed;
        a.change_by = by;
        a.rotate_days = days;
        a
    }

    #[test]
    fn data_tuda_i_obratno() {
        let t = parse_date(&json!("2027-02-01")).unwrap();
        assert_eq!(date(t), "01.02.2027");
        assert_eq!(parse_date(&json!("01.02.2027")).unwrap(), t);
        assert_eq!(parse_date(&json!("")).unwrap(), 0);
        assert_eq!(parse_date(&json!(0)).unwrap(), 0);
        assert_eq!(parse_date(&json!(1_800_000_000u64)).unwrap(), 1_800_000_000);
        assert!(parse_date(&json!("31.02.2027")).is_err(), "несуществующий день");
        assert!(parse_date(&json!("завтра")).is_err());
        assert_eq!(date(0), "01.01.1970");
    }

    #[test]
    fn srok_politika_i_razovyy() {
        let now = 1_800_000_000;
        assert_eq!(acc(0, 0, 90).due_at(), 0, "без даты смены политика срока не даёт");
        assert_eq!(acc(now, 0, 90).due_at(), now + 90 * DAY);
        assert_eq!(acc(now, now + DAY, 90).due_at(), now + DAY, "берём ближайший");
        let mut a = acc(now - 400 * DAY, now - DAY, 0);
        assert_eq!(a.age_days(now), Some(400));
        a.secret_written(now);
        assert_eq!((a.changed, a.change_by), (now, 0), "новый пароль закрывает разовый срок");
    }

    #[test]
    fn metka_perenosa() {
        let mut old = acc(5, 77, 30);
        old.used_in = vec!["служба postgres".into()];
        let mut a = Access::default();
        parse_into(&mut a, &json!({}));
        carry(&mut a, Some(&old));
        assert_eq!((a.change_by, a.rotate_days, a.used_in.clone()), (77, 30, old.used_in.clone()));
        // Явно присланные значения — как есть, даже пустые (снять).
        let mut b = Access::default();
        parse_into(&mut b, &json!({"change_by": "", "rotate_days": 0, "used_in": []}));
        carry(&mut b, Some(&old));
        assert_eq!((b.change_by, b.rotate_days, b.used_in.len()), (0, 0, 0));
        // Нового доступа метки не касаются.
        let mut c = Access::default();
        parse_into(&mut c, &json!({}));
        carry(&mut c, None);
        assert_eq!((c.change_by, c.rotate_days, c.used_in.len()), (0, 0, 0));
    }

    #[test]
    fn filtry_poiska() {
        let now = 1_800_000_000;
        let mut r = Record::default();
        r.name = "Портал".into();
        r.tag = Some("Работа/Demo/Прод".into());
        let mut old = acc(now - 400 * DAY, 0, 0);
        old.id = "a1".into();
        let mut due = acc(now, now + 3 * DAY, 0);
        due.id = "a2".into();
        due.kind = "web".into();
        due.tier = "crit".into();
        r.creds = vec![old, due];
        let f = |v: Value| Filter::from(&v).unwrap().pick(&r, now);
        assert!(f(json!({"folder": "Работа/Demo"})).is_some(), "вложенная папка");
        assert!(f(json!({"folder": "работа/hub"})).is_none(), "граница — только «/»");
        assert_eq!(f(json!({"stale_days": 365})).unwrap(), vec!["a1".to_string()]);
        assert_eq!(f(json!({"due": 7})).unwrap(), vec!["a2".to_string()]);
        assert!(f(json!({"due": 0})).is_none(), "срок ещё не прошёл");
        assert_eq!(f(json!({"tier": "crit", "kind": "web"})).unwrap(), vec!["a2".to_string()]);
        assert!(f(json!({"kind": "rdp"})).is_none());
        assert!(Filter::from(&json!({"tier": "high"})).is_err());
    }

    /// Совместимость формата: старый вольт (без новых полей) читается, доступ
    /// без сроков пишется побайтно как раньше, сроки переживают круг
    /// «запечатать → открыть».
    #[test]
    fn format_vaulta_sovmestim() {
        use crate::vault::Vault;
        let old = r#"{"schema":3,"records":[{"name":"A","category":"srv","creds":[
            {"id":"aa","kind":"ssh","username":"root","tier":"norm","secret":"p","changed":5}]}]}"#;
        let v: Vault = serde_json::from_str(old).unwrap();
        let a = &v.records[0].creds[0];
        assert_eq!((a.change_by, a.rotate_days, a.used_in.len()), (0, 0, 0));
        let j = serde_json::to_string(a).unwrap();
        for k in ["change_by", "rotate_days", "used_in"] {
            assert!(!j.contains(k), "пустое поле {k} не пишется");
        }

        let mut v = v;
        let a = &mut v.records[0].creds[0];
        a.change_by = 1_800_000_000;
        a.rotate_days = 90;
        a.used_in = vec![".env портала /srv/portal/.env".into()];
        let dek = [7u8; 32];
        let back = Vault::open(&dek, &v.seal(&dek, &[3u8; 12]).unwrap()).unwrap();
        let b = &back.records[0].creds[0];
        assert_eq!((b.change_by, b.rotate_days), (1_800_000_000, 90));
        assert_eq!(b.used_in, vec![".env портала /srv/portal/.env".to_string()]);
        assert_eq!(b.secret, "p");
    }

    #[test]
    fn tokeny_istekayut() {
        let now = 1_800_000_000;
        let mut r = Record::default();
        r.name = "Cloudflare".into();
        let tok = |id: &str, by: u64, label: &str| {
            let mut a = acc(now, by, 0);
            a.id = id.into();
            a.kind = "token".into();
            a.username = String::new();
            a.label = label.into();
            a
        };
        let mut pw = acc(now, now + DAY, 0);
        pw.id = "pw".into();
        r.creds = vec![
            tok("far", now + 300 * DAY, ""),
            tok("soon", now + 10 * DAY, "AI Management"),
            tok("gone", now - DAY, ""),
            tok("none", 0, ""),
            pw, // пароль со сроком — не токен, у него свои слова
        ];
        let l = tokens_due([&r].into_iter(), now);
        assert_eq!(l.iter().map(|t| t.at).collect::<Vec<_>>(), vec![now - DAY, now + 10 * DAY],
                   "дальний срок и вход без срока не напоминают; ближайший первым");
        assert_eq!(l[1].name, "Cloudflare · AI Management");
        assert!(l[1].id.starts_with("tok:soon:"), "{}", l[1].id);
        // В Telegram id едет в callback_data: не длиннее 64 байт с «s:7:».
        let long = tok(&"f".repeat(32), now, "");
        assert!(format!("s:7:tok:{}:{}", long.id, long.change_by / DAY).len() <= 64);
        if crate::daemon::ui_lang() != "en" {
            assert_eq!(token_words(&l[0], now), "токен «Cloudflare» истёк");
            assert_eq!(token_words(&l[1], now),
                format!("токен «Cloudflare · AI Management» истекает {} — продлите и вставьте новый", date(now + 10 * DAY)));
            let v = verdicts([&r].into_iter(), now);
            let s = serde_json::to_string(&v).unwrap();
            assert!(s.contains("истёк") && s.contains("истекает"), "{s}");
        }
    }

    #[test]
    fn verdikty_bez_znacheniy() {
        let now = 1_800_000_000;
        let mut r = Record::default();
        r.name = "Портал".into();
        r.creds = vec![acc(now - 200 * DAY, now - DAY, 0), acc(now, 0, 0)];
        let v = verdicts([&r].into_iter(), now);
        assert_eq!(v.len(), 1, "свежий пароль без срока — не вердикт");
        let s = v[0].to_string();
        assert!(!s.contains("\"x\""), "значение пароля в вердикт не попадает");
        assert_eq!(v[0]["why"].as_array().unwrap().len(), 2);
    }
}
