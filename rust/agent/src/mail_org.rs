
use crate::daemon::t2;
use crate::f2;
use crate::mail::{self, Account, Header, Host, Uid};
use crate::mail_ews::{self, EwsFolder, FolderRef};
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// Пункт выдачи «убирать в ящике»: `work/#organize`. `work/*` его включает.
pub const GATE_ORGANIZE: &str = "#organize";
/// Больше писем за одно действие не трогаем: остальное — следующим разом.
pub const ORG_MAX: usize = 500;
/// Сколько писем IMAP просматриваем сами, если сервер отобрал грубо.
const SCAN_MAX: usize = 5000;
const SAMPLE: usize = 4;
/// Заголовков в ответе пробы.
const LIST_MAX: usize = 20;
const MAX_RULES: usize = 40;
/// «Старше» — не дальше пяти лет: дальше это опечатка, а не правило.
const AGE_MAX: u64 = 24 * 366 * 5;
const TEXT_MAX: usize = 200;
/// Как часто служба сама выполняет правила.
pub const RUN_EVERY_MIN: u64 = 30;

// ───────────────────────────── время ─────────────────────────────

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Дни от 1970-01-01 до даты (григорианский календарь, H. Hinnant).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// unix → «2026-12-13T10:00:00Z» (так время ждёт Exchange).
pub fn utc_stamp(t: i64) -> String {
    let (y, m, d) = civil_from_days(t.div_euclid(86400));
    let s = t.rem_euclid(86400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, s % 3600 / 60, s % 60)
}

/// «2026-12-07T10:00:00Z» или «…+05:00» → unix. Иное — None.
pub fn parse_stamp(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.len() < 19 {
        return None;
    }
    mail_parser::DateTime::parse_rfc3339(s).filter(|d| d.is_valid()).map(|d| d.to_timestamp())
}

/// unix → «13-Dec-2026» для SINCE/BEFORE в IMAP.
fn imap_day(t: i64) -> String {
    const MON: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (y, m, d) = civil_from_days(t.div_euclid(86400));
    format!("{d}-{}-{y}", MON[(m - 1) as usize])
}

/// «Старше N часов» словами: «сразу», «старше 24 ч», «старше 7 дн».
pub fn age_words(h: u64) -> String {
    match h {
        0 => t2("сразу", "right away").to_string(),
        h if h % 24 == 0 => f2!("старше {} дн", "older than {} d", h / 24),
        h => f2!("старше {h} ч", "older than {h} h"),
    }
}

// ───────────────────────────── условия ─────────────────────────────

fn clean(s: &str) -> String {
    s.trim().chars().filter(|c| !c.is_control()).take(TEXT_MAX).collect()
}

fn has_control(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn lc(s: &str) -> String {
    s.trim().to_lowercase()
}

/// Что должно совпасть в письме. Пустое поле — не условие.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Match {
    /// Часть отправителя: адрес или имя («mail.vendor.example»).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub from_contains: String,
    /// Тема начинается с («Secure link to log in»).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subject_starts: String,
    /// Тема содержит.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subject_contains: String,
}

impl Match {
    pub fn is_empty(&self) -> bool {
        self.from_contains.trim().is_empty()
            && self.subject_starts.trim().is_empty()
            && self.subject_contains.trim().is_empty()
    }

    fn cleaned(&self) -> Match {
        Match {
            from_contains: clean(&self.from_contains),
            subject_starts: clean(&self.subject_starts),
            subject_contains: clean(&self.subject_contains),
        }
    }
}

/// Условия отбора: совпадение, возраст, «не раньше даты».
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Filter {
    pub m: Match,
    /// Пришло раньше, чем N часов назад. 0 — возраст не важен.
    pub older_than_hours: u64,
    /// Не раньше даты (ГГГГ-ММ-ДД).
    pub since: String,
}

impl Filter {
    pub fn is_empty(&self) -> bool {
        self.m.is_empty() && self.older_than_hours == 0 && self.since.trim().is_empty()
    }

    /// Граница возраста: письма, пришедшие раньше неё.
    pub fn cutoff(&self, now: i64) -> Option<i64> {
        (self.older_than_hours > 0).then(|| now - (self.older_than_hours as i64) * 3600)
    }

    pub fn since_secs(&self) -> Result<Option<i64>> {
        if self.since.trim().is_empty() {
            return Ok(None);
        }
        let (y, m, d) = mail::parse_date(&self.since)?;
        Ok(Some(days_from_civil(y as i64, m as u32, d) * 86400))
    }

    /// Ввод годится: без управляющих символов (в IMAP перевод строки —
    /// новая команда), дата читается, возраст в пределах.
    pub fn check(&self) -> Result<()> {
        let m = &self.m;
        for v in [&m.from_contains, &m.subject_starts, &m.subject_contains, &self.since] {
            if has_control(v) {
                bail!("{}", t2("в условиях управляющие символы", "control characters in the conditions"));
            }
            if v.chars().count() > TEXT_MAX {
                bail!("{}", t2("условие длиннее 200 знаков", "a condition is longer than 200 characters"));
            }
        }
        if self.older_than_hours > AGE_MAX {
            bail!("{}", t2("«старше» — не больше пяти лет", "\"older than\" is at most five years"));
        }
        self.since_secs()?;
        Ok(())
    }

    /// Совпадает ли письмо. Сервер отбирает грубо (и по-своему понимает
    /// регистр и часовые пояса) — окончательно решаем здесь. Письмо с
    /// неизвестной датой условие возраста не проходит: лучше оставить
    /// лишнее, чем убрать нужное.
    pub fn matches(&self, h: &Header, now: i64) -> bool {
        let m = &self.m;
        let from = lc(&m.from_contains);
        let starts = lc(&m.subject_starts);
        let part = lc(&m.subject_contains);
        let subj = lc(&h.subject);
        if !from.is_empty() && !h.from.to_lowercase().contains(&from) {
            return false;
        }
        if !starts.is_empty() && !subj.starts_with(&starts) {
            return false;
        }
        if !part.is_empty() && !subj.contains(&part) {
            return false;
        }
        if let Some(cut) = self.cutoff(now) {
            if h.received <= 0 || h.received >= cut {
                return false;
            }
        }
        if let Ok(Some(since)) = self.since_secs() {
            if h.received <= 0 || h.received < since {
                return false;
            }
        }
        true
    }

    /// Условия словами — для журнала и подтверждения.
    pub fn describe(&self) -> String {
        let m = &self.m;
        let mut p = Vec::new();
        if !m.from_contains.trim().is_empty() {
            p.push(f2!("от «{}»", "from \"{}\"", m.from_contains.trim()));
        }
        if !m.subject_starts.trim().is_empty() {
            p.push(f2!("тема начинается с «{}»", "subject starts with \"{}\"", m.subject_starts.trim()));
        }
        if !m.subject_contains.trim().is_empty() {
            p.push(f2!("в теме «{}»", "subject contains \"{}\"", m.subject_contains.trim()));
        }
        if self.older_than_hours > 0 {
            p.push(age_words(self.older_than_hours));
        }
        if !self.since.trim().is_empty() {
            p.push(f2!("с {}", "since {}", self.since.trim()));
        }
        p.join("; ")
    }
}

/// Условия IMAP для уборки. Второе — нужен ли CHARSET UTF-8.
///
/// UNDELETED — всегда: письмо, помеченное удалённым на сервере без MOVE
/// и UIDPLUS, иначе перекладывалось бы снова на каждом прогоне. Дата
/// «раньше» берётся с запасом в двое суток (сервер сравнивает даты в
/// своём часовом поясе), точная граница — в `Filter::matches`.
pub fn imap_filter(f: &Filter, now: i64) -> Result<(String, bool)> {
    f.check()?;
    let mut parts = vec!["UNDELETED".to_string()];
    if let Some(since) = f.since_secs()? {
        parts.push(format!("SINCE {}", imap_day(since - 86400)));
    }
    if let Some(cut) = f.cutoff(now) {
        parts.push(format!("BEFORE {}", imap_day(cut + 2 * 86400)));
    }
    let m = &f.m;
    if !m.from_contains.trim().is_empty() {
        parts.push(format!("FROM {}", mail::imap_quote(m.from_contains.trim())));
    }
    for s in [&m.subject_starts, &m.subject_contains] {
        if !s.trim().is_empty() {
            parts.push(format!("SUBJECT {}", mail::imap_quote(s.trim())));
        }
    }
    let utf8 = !m.from_contains.is_ascii() || !m.subject_starts.is_ascii() || !m.subject_contains.is_ascii();
    let body = parts.join(" ");
    Ok((if utf8 { format!("CHARSET UTF-8 {body}") } else { body }, utf8))
}

/// Набор uid для IMAP: подряд идущие — диапазоном («3:7,9»).
pub fn uid_set(uids: &[u32]) -> String {
    let mut v = uids.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let mut j = i;
        while j + 1 < v.len() && v[j + 1] == v[j] + 1 {
            j += 1;
        }
        out.push(if i == j { v[i].to_string() } else { format!("{}:{}", v[i], v[j]) });
        i = j + 1;
    }
    out.join(",")
}

/// Команды IMAP «переложить» для выбранной папки: MOVE (RFC 6851), а без
/// него — COPY, пометка \Deleted и UID EXPUNGE ровно этих писем (UIDPLUS).
/// Без UIDPLUS общий EXPUNGE не зовём: он стёр бы и чужие помеченные
/// письма — копии ложатся, а пометка остаётся почтовому клиенту.
pub fn imap_move_cmds(uids: &[u32], dest: &str, has_move: bool, has_uidplus: bool) -> Vec<String> {
    let mb = mail::imap_quote(&mail::mutf7_encode(dest));
    let mut out = Vec::new();
    for chunk in uids.chunks(200) {
        let set = uid_set(chunk);
        if has_move {
            out.push(format!("UID MOVE {set} {mb}"));
        } else {
            out.push(format!("UID COPY {set} {mb}"));
            out.push(format!("UID STORE {set} +FLAGS.SILENT (\\Deleted)"));
            if has_uidplus {
                out.push(format!("UID EXPUNGE {set}"));
            }
        }
    }
    out
}

/// Путь новой папки: части через «/», без управляющих символов и пустых
/// частей, не длиннее 200 знаков.
pub fn path_ok(p: &str) -> Result<String> {
    let p = p.trim().trim_matches('/').to_string();
    if p.is_empty() {
        bail!("{}", t2("не названа папка", "no folder is named"));
    }
    if has_control(&p) || p.chars().count() > TEXT_MAX || p.split('/').any(|x| x.trim().is_empty()) {
        bail!("{}", f2!("имя папки «{p}» не годится", "folder name \"{p}\" is not valid"));
    }
    Ok(p.split('/').map(str::trim).collect::<Vec<_>>().join("/"))
}

// ───────────────────────────── правила ─────────────────────────────

fn yes() -> bool {
    true
}
fn inbox() -> String {
    "INBOX".into()
}

/// Правило уборки ящика — хранится в `mail.json` у ящика (`rules`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Rule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Откуда: папка как в списке папок; по умолчанию входящие.
    #[serde(default = "inbox")]
    pub folder: String,
    #[serde(default, rename = "match")]
    pub matcher: Match,
    /// «move_to:<папка>» или «delete» (в корзину).
    #[serde(default)]
    pub action: String,
    /// Трогать письма старше стольких часов; 0 — сразу.
    #[serde(default)]
    pub older_than_hours: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Act {
    MoveTo(String),
    Delete,
}

pub fn parse_action(s: &str) -> Result<Act> {
    let s = s.trim();
    if s.eq_ignore_ascii_case("delete") {
        return Ok(Act::Delete);
    }
    if let Some(to) = s.strip_prefix("move_to:") {
        return Ok(Act::MoveTo(path_ok(to)?));
    }
    bail!("{}", t2("действие правила — move_to:<папка> или delete", "a rule action is move_to:<folder> or delete"))
}

impl Rule {
    pub fn filter(&self) -> Filter {
        Filter { m: self.matcher.clone(), older_than_hours: self.older_than_hours, since: String::new() }
    }

    pub fn act(&self) -> Result<Act> {
        parse_action(&self.action)
    }

    /// Правило словами: «INBOX: от «x»; старше 1 дн → Счета».
    pub fn describe(&self) -> String {
        let to = match self.act() {
            Ok(Act::MoveTo(f)) => f,
            Ok(Act::Delete) => t2("в корзину", "to the trash").to_string(),
            Err(_) => "?".into(),
        };
        let cond = self.filter().describe();
        let age = if self.older_than_hours == 0 { format!("; {}", age_words(0)) } else { String::new() };
        format!("{}: {cond}{age} → {to}", self.folder)
    }
}

/// Правило из запроса: объект как в `mail.json` или с условиями прямо
/// в нём (`from_contains`, `subject_starts`, `subject_contains`).
pub fn rule_of(v: &Value) -> Result<Rule> {
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        let mut m = o.get("match").cloned().unwrap_or_else(|| json!({}));
        for k in ["from_contains", "subject_starts", "subject_contains"] {
            if let Some(x) = o.remove(k) {
                m[k] = x;
            }
        }
        o.insert("match".into(), m);
    }
    serde_json::from_value(v).map_err(|e| anyhow!(f2!("правило не разобрать: {e}", "the rule cannot be parsed: {e}")))
}

/// Проверить и причесать правило. `existing` — уже сохранённые правила
/// ящика: пустой id получает свободное «rN».
pub fn validate_rule(mut r: Rule, existing: &[Rule]) -> Result<Rule> {
    r.name = clean(&r.name).chars().take(80).collect();
    r.folder = clean(&r.folder);
    if r.folder.is_empty() {
        r.folder = inbox();
    }
    if has_control(&r.matcher.from_contains) || has_control(&r.matcher.subject_starts) || has_control(&r.matcher.subject_contains) {
        bail!("{}", t2("в условиях управляющие символы", "control characters in the conditions"));
    }
    r.matcher = r.matcher.cleaned();
    if r.matcher.is_empty() {
        bail!("{}", t2("нужно условие: от кого или тема — правило без условий тронуло бы всю папку",
                       "a condition is needed: sender or subject — a rule without one would touch the whole folder"));
    }
    if r.older_than_hours > AGE_MAX {
        bail!("{}", t2("«старше» — не больше пяти лет", "\"older than\" is at most five years"));
    }
    r.action = match parse_action(&r.action)? {
        Act::Delete => "delete".into(),
        Act::MoveTo(to) => {
            if same(&to, &r.folder) {
                bail!("{}", t2("папка «куда» совпадает с папкой «откуда»", "the target folder is the source folder"));
            }
            format!("move_to:{to}")
        }
    };
    if r.name.is_empty() {
        let m = &r.matcher;
        r.name = [&m.subject_starts, &m.subject_contains, &m.from_contains]
            .into_iter()
            .find(|x| !x.is_empty())
            .map(|x| mail::short(x, 40))
            .unwrap_or_default();
    }
    let id: String = r
        .id
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(40)
        .collect();
    r.id = if id.is_empty() {
        let mut n = existing.len() + 1;
        while existing.iter().any(|x| x.id == format!("r{n}")) {
            n += 1;
        }
        format!("r{n}")
    } else {
        id
    };
    if !existing.iter().any(|x| x.id == r.id) && existing.len() >= MAX_RULES {
        bail!("{}", t2("у ящика уже 40 правил", "the mailbox already has 40 rules"));
    }
    Ok(r)
}

/// Все правила ящика годятся (настройку пишет и окно целиком).
pub fn validate_all(rules: Vec<Rule>) -> Result<Vec<Rule>> {
    let mut out: Vec<Rule> = Vec::new();
    for r in rules {
        let r = validate_rule(r, &out)?;
        match out.iter_mut().find(|x| x.id == r.id) {
            Some(x) => *x = r,
            None => out.push(r),
        }
    }
    Ok(out)
}

// ───────────────────────────── отбор ─────────────────────────────

/// Что убираем: папка и либо список uid, либо условия.
#[derive(Clone, Debug, PartialEq)]
pub struct Select {
    pub folder: String,
    pub uids: Vec<Uid>,
    pub filter: Filter,
}

fn uid_from(v: &Value) -> Option<Uid> {
    match v {
        Value::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()).map(Uid::Num),
        Value::String(s) => {
            let s = s.trim();
            match s.parse() {
                Ok(n) => Some(Uid::Num(n)),
                Err(_) if !s.is_empty() => Some(Uid::Ews(s.to_string())),
                Err(_) => None,
            }
        }
        _ => None,
    }
}

fn filter_of(v: &Value) -> Filter {
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let or = |a: String, b: &str| if a.trim().is_empty() { s(b) } else { a };
    Filter {
        m: Match {
            from_contains: or(s("from"), "from_contains"),
            subject_starts: s("subject_starts"),
            subject_contains: or(s("subject"), "subject_contains"),
        },
        older_than_hours: v.get("older_than_hours").and_then(Value::as_u64).unwrap_or(0),
        since: s("since"),
    }
}

/// Отбор из запроса: `folder`, `uids` или `filter`. Пустой отбор («вся
/// папка») не принимаем, и обоих сразу — тоже: непонятно, что главнее.
pub fn select_of(req: &Value) -> Result<Select> {
    let uids: Vec<Uid> = match req.get("uids") {
        Some(Value::Array(l)) => {
            let v: Vec<Uid> = l.iter().filter_map(uid_from).collect();
            if v.len() != l.len() {
                bail!("{}", t2("uid писем — как в поиске: числа или строки Exchange", "message uids are as in the search: numbers or Exchange strings"));
            }
            v
        }
        Some(Value::Null) | None => Vec::new(),
        Some(_) => bail!("{}", t2("uids — список", "uids is a list")),
    };
    if uids.len() > ORG_MAX {
        bail!("{}", t2("за раз — не больше 500 писем", "at most 500 messages at once"));
    }
    let filter = req.get("filter").map(filter_of).unwrap_or_default();
    filter.check()?;
    if uids.is_empty() && filter.is_empty() {
        bail!("{}", t2("нужны uids писем или условия filter — всю папку целиком не трогаем",
                       "message uids or filter conditions are needed — a whole folder is never touched"));
    }
    if !uids.is_empty() && !filter.is_empty() {
        bail!("{}", t2("либо uids, либо filter", "either uids or filter"));
    }
    Ok(Select { folder: mail::folder_of(req), uids, filter })
}

// ───────────────────────────── соединение ─────────────────────────────

/// Открытый ящик на время одной уборки: IMAP — сессия, EWS — пароль и
/// дерево папок (его берём один раз).
pub(crate) enum Conn {
    Imap(Box<mail::Session>),
    Ews { a: Box<Account>, c: mail::Creds, tree: Option<Vec<EwsFolder>> },
}

fn imap_enc(folder: &str) -> String {
    mail::mutf7_encode(folder)
}

impl Conn {
    pub fn open(host: &dyn Host, a: &Account) -> Result<Conn, Value> {
        let c = host.creds(a)?;
        if mail_ews::is_ews(a) {
            return Ok(Conn::Ews { a: Box::new(a.clone()), c, tree: None });
        }
        let s = mail::imap_open(a, &c).map_err(mail::fail_any)?;
        Ok(Conn::Imap(Box::new(s)))
    }

    pub fn close(self) {
        if let Conn::Imap(mut s) = self {
            let _ = s.logout();
        }
    }

    fn tree(&mut self) -> Result<&[EwsFolder]> {
        match self {
            Conn::Ews { a, c, tree } => {
                if tree.is_none() {
                    *tree = Some(mail_ews::folder_tree(a, c)?);
                }
                Ok(tree.as_deref().unwrap_or_default())
            }
            Conn::Imap(_) => Ok(&[]),
        }
    }

    /// Письма под отбор: (заголовки старыми первыми, есть ли ещё).
    pub fn find(&mut self, sel: &Select, now: i64) -> Result<(Vec<Header>, bool)> {
        if let Conn::Ews { .. } = self {
            let fref = mail_ews::folder_ref(self.tree()?, &sel.folder)?;
            let Conn::Ews { a, c, .. } = self else { unreachable!() };
            if !sel.uids.is_empty() {
                let ids = ews_ids(&sel.uids)?;
                let fid = mail_ews::ref_id(a, c, &fref)?;
                return Ok((mail_ews::heads(a, c, &fid, &ids)?, false));
            }
            return mail_ews::find_org(a, c, &fref, &sel.filter, now, ORG_MAX);
        }
        let Conn::Imap(s) = self else { unreachable!() };
        s.examine(imap_enc(&sel.folder)).map_err(|e| {
            anyhow!(f2!("папка «{}» не открылась: {e}", "folder \"{}\" did not open: {e}", sel.folder))
        })?;
        if !sel.uids.is_empty() {
            let mut h = mail::fetch_headers(s, &imap_nums(&sel.uids)?)?;
            h.reverse();
            return Ok((h, false));
        }
        imap_find(s, &sel.filter, now)
    }

    /// Имя существующей папки как у сервера (регистр — любой; у EWS —
    /// и по одному имени без пути, если такое одно). Нет — None.
    pub fn existing(&mut self, name: &str) -> Result<Option<String>> {
        if let Conn::Imap(s) = self {
            // «INBOX/Счета» у сервера с разделителем «.» — это «INBOX.Счета».
            let want = name.trim().to_lowercase();
            let alt = want.replace('/', &imap_delim(s));
            let list = mail::list_folders(s)?;
            return Ok(list
                .into_iter()
                .find(|f| !f.noselect && (f.name.to_lowercase() == want || f.name.to_lowercase() == alt))
                .map(|f| f.name));
        }
        if name.trim().eq_ignore_ascii_case("INBOX") {
            return Ok(Some("INBOX".into()));
        }
        Ok(mail_ews::pick(self.tree()?, name).ok().map(|f| f.name.clone()))
    }

    /// Корзина ящика по-человечески. Нет корзины — отказ: насовсем мы не
    /// удаляем.
    pub fn trash(&mut self) -> Result<String> {
        match self {
            Conn::Imap(s) => {
                let list = mail::list_folders(s)?;
                mail::special_folder(&list, "trash").ok_or_else(|| {
                    anyhow!(t2("корзина ящика не найдена — насовсем xFloat письма не удаляет",
                               "the mailbox trash was not found — xFloat never deletes messages for good"))
                })
            }
            Conn::Ews { a, c, .. } => Ok(mail_ews::trash_name(a, c)),
        }
    }

    /// Завести папку (и недостающих предков). Путь — как в списке папок:
    /// «INBOX/Счета» — внутри входящих, «Счета» — рядом с ними.
    pub fn create(&mut self, path: &str) -> Result<String> {
        let path = path_ok(path)?;
        match self {
            Conn::Imap(s) => {
                let delim = imap_delim(s);
                let name = if delim == "/" { path.clone() } else { path.replace('/', &delim) };
                s.create(imap_enc(&name)).map_err(|e| {
                    anyhow!(f2!("папку «{name}» не завести: {e}", "folder \"{name}\" could not be created: {e}"))
                })?;
                let _ = s.subscribe(imap_enc(&name));
                Ok(name)
            }
            Conn::Ews { .. } => {
                let tree = self.tree()?.to_vec();
                let Conn::Ews { a, c, tree: cache } = self else { unreachable!() };
                let mut parts: Vec<&str> = path.split('/').collect();
                let mut parent = FolderRef::Known("msgfolderroot");
                let mut done: Vec<String> = Vec::new();
                if parts.first().is_some_and(|p| p.eq_ignore_ascii_case("INBOX")) {
                    parent = FolderRef::Known("inbox");
                    done.push("INBOX".into());
                    parts.remove(0);
                }
                if parts.is_empty() {
                    bail!("{}", t2("входящие уже есть", "the inbox already exists"));
                }
                for p in parts {
                    done.push(p.to_string());
                    let full = done.join("/");
                    parent = match tree.iter().find(|f| f.name.to_lowercase() == full.to_lowercase()) {
                        Some(f) => FolderRef::Id(f.id.clone()),
                        None => FolderRef::Id(mail_ews::create_folder(a, c, &parent, p)?),
                    };
                }
                *cache = None;
                Ok(done.join("/"))
            }
        }
    }

    /// Переложить письма из `from` в `to` (у EWS `trash` — «Удалённые»).
    pub fn move_to(&mut self, from: &str, uids: &[Uid], to: &str, trash: bool) -> Result<usize> {
        if uids.is_empty() {
            return Ok(0);
        }
        if let Conn::Ews { .. } = self {
            let to_ref = if trash { FolderRef::Known("deleteditems") } else { mail_ews::folder_ref(self.tree()?, to)? };
            let Conn::Ews { a, c, .. } = self else { unreachable!() };
            return mail_ews::move_items(a, c, &ews_ids(uids)?, &to_ref);
        }
        let Conn::Imap(s) = self else { unreachable!() };
        let nums = imap_nums(uids)?;
        s.select(imap_enc(from)).map_err(|e| {
            anyhow!(f2!("папка «{from}» не открылась: {e}", "folder \"{from}\" did not open: {e}"))
        })?;
        let caps = s.capabilities().map_err(mail::imap_err)?;
        let (mv, plus) = (caps.has_str("MOVE"), caps.has_str("UIDPLUS"));
        drop(caps);
        let mut done = 0;
        for chunk in nums.chunks(200) {
            for cmd in imap_move_cmds(chunk, to, mv, plus) {
                s.run_command_and_check_ok(&cmd).map_err(|e| {
                    anyhow!(f2!("переложено {done}, дальше сервер отказал: {e}", "{done} moved, then the server refused: {e}"))
                })?;
            }
            done += chunk.len();
        }
        Ok(done)
    }
}

/// Разделитель уровней папок у сервера IMAP («/» или «.»).
fn imap_delim(s: &mut mail::Session) -> String {
    s.list(Some(""), Some(""))
        .ok()
        .and_then(|l| l.iter().next().and_then(|n| n.delimiter().map(str::to_string)))
        .unwrap_or_else(|| "/".into())
}

fn ews_ids(uids: &[Uid]) -> Result<Vec<String>> {
    uids.iter()
        .map(|u| match u {
            Uid::Ews(id) => Ok(id.clone()),
            Uid::Num(_) => Err(anyhow!(t2("у ящика Exchange uid письма — строка из поиска, как есть",
                                          "an Exchange mailbox message uid is the string from the search, as is"))),
        })
        .collect()
}

fn imap_nums(uids: &[Uid]) -> Result<Vec<u32>> {
    uids.iter()
        .map(|u| match u {
            Uid::Num(n) => Ok(*n),
            Uid::Ews(_) => Err(anyhow!(t2("uid письма — число из поиска", "a message uid is the number from the search"))),
        })
        .collect()
}

/// Поиск IMAP для уборки: сервер отбирает, мы сверяем точно. Сервер не
/// понял русский текст — отбираем по датам и сверяем всё сами.
fn imap_find(s: &mut mail::Session, f: &Filter, now: i64) -> Result<(Vec<Header>, bool)> {
    let (crit, utf8) = imap_filter(f, now)?;
    let found = match s.uid_search(&crit) {
        Ok(u) => u,
        Err(imap::Error::No(_)) | Err(imap::Error::Bad(_)) if utf8 => {
            let dates = Filter { m: Match::default(), ..f.clone() };
            let (base, _) = imap_filter(&dates, now)?;
            s.uid_search(&base).map_err(mail::imap_err)?
        }
        Err(e) => return Err(mail::imap_err(e)),
    };
    let mut all: Vec<u32> = found.into_iter().collect();
    all.sort_unstable();
    let cut = all.len() > SCAN_MAX;
    all.truncate(SCAN_MAX);
    let mut out = Vec::new();
    for chunk in all.chunks(200) {
        let mut h = mail::fetch_headers(s, chunk)?;
        h.reverse();
        out.extend(h.into_iter().filter(|h| f.matches(h, now)));
        if out.len() > ORG_MAX {
            out.truncate(ORG_MAX);
            return Ok((out, true));
        }
    }
    Ok((out, cut))
}

// ───────────────────────────── действие ─────────────────────────────

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Move { to: String, create: bool },
    Delete,
}

/// Итог одного действия.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub heads: Vec<Header>,
    pub more: bool,
    pub to: String,
    /// Папки «куда» нет — она заведётся при настоящем выполнении.
    pub new_folder: bool,
    pub created: bool,
    pub moved: usize,
}

pub fn preview(a: &Account, sel: &Select, kind: &Kind, to: &str, new_folder: bool, heads: &[Header], more: bool) -> String {
    let n = format!("{}{}", heads.len(), if more { "+" } else { "" });
    let head = match kind {
        Kind::Move { .. } => f2!("Переложить писем: {n} — {}: {} → {to}", "Move {n} messages — {}: {} → {to}", a.id, sel.folder),
        Kind::Delete => f2!("В корзину писем: {n} — {}: {} → {to}", "Move {n} messages to the trash — {}: {} → {to}", a.id, sel.folder),
    };
    let mut t = head;
    if new_folder {
        t.push_str(t2(" (папка будет создана)", " (the folder will be created)"));
    }
    let cond = sel.filter.describe();
    if !cond.is_empty() {
        t.push_str(&format!("\n{} {cond}", t2("Условия:", "Conditions:")));
    }
    for h in heads.iter().take(SAMPLE) {
        t.push_str(&format!("\n• {} — {}", mail::short(&h.subject, 60), mail::short(&h.from, 40)));
    }
    if heads.len() > SAMPLE {
        t.push_str(&f2!("\n… и ещё {}", "\n… and {} more", heads.len() - SAMPLE));
    }
    t
}

fn same(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

pub(crate) fn execute(conn: &mut Conn, a: &Account, sel: &Select, kind: &Kind, dry: bool, now: i64,
                      ask: &dyn Fn(&str) -> bool) -> Result<Outcome> {
    let (heads, more) = conn.find(sel, now)?;
    let (to, need_create) = match kind {
        Kind::Delete => (conn.trash()?, false),
        Kind::Move { to, create } => match conn.existing(to)? {
            Some(name) => (name, false),
            None if *create => (path_ok(to)?, true),
            None => bail!("{}", f2!("папки «{to}» нет; create=true — завести её", "folder \"{to}\" does not exist; create=true creates it")),
        },
    };
    if same(&to, &sel.folder) {
        bail!("{}", match kind {
            Kind::Delete => t2("письма уже в корзине — насовсем xFloat не удаляет", "the messages are already in the trash — xFloat never deletes for good"),
            Kind::Move { .. } => t2("папка «куда» совпадает с папкой «откуда»", "the target folder is the source folder"),
        });
    }
    let mut out = Outcome { heads, more, to, new_folder: need_create, ..Default::default() };
    if dry || out.heads.is_empty() {
        return Ok(out);
    }
    if !ask(&preview(a, sel, kind, &out.to, need_create, &out.heads, out.more)) {
        bail!("{}", t2("владелец не подтвердил", "the owner did not confirm"));
    }
    if need_create {
        out.to = conn.create(&out.to)?;
        out.created = true;
    }
    let uids: Vec<Uid> = out.heads.iter().map(|h| h.uid.clone()).collect();
    out.moved = conn.move_to(&sel.folder, &uids, &out.to, matches!(kind, Kind::Delete))?;
    Ok(out)
}

fn ev_of(kind: &Kind) -> &'static str {
    match kind {
        Kind::Move { .. } => "mail_move",
        Kind::Delete => "mail_delete",
    }
}

/// Строка журнала: папки, счёт, условия. Тем писем здесь нет.
fn detail(sel: &Select, to: &str, n: usize, extra: &str) -> String {
    let cond = if sel.uids.is_empty() { sel.filter.describe() } else { f2!("по списку uid: {}", "by uid list: {}", sel.uids.len()) };
    mail::short(&format!("{} → {to}: {n}; {cond}{extra}", sel.folder), 240)
}

fn out_json(a: &Account, sel: &Select, o: &Outcome, dry: bool) -> Value {
    let list: Vec<&Header> = o.heads.iter().take(LIST_MAX).collect();
    json!({"ok": true, "account": a.id, "folder": sel.folder, "to": o.to, "matched": o.heads.len(),
           "more": o.more, "moved": o.moved, "created": o.created, "new_folder": o.new_folder && !o.created,
           "dry_run": dry, "messages": list})
}

/// Переложить или удалить: открыть ящик, сделать, записать в журнал.
fn do_org(host: &dyn Host, a: &Account, sel: &Select, kind: &Kind, dry: bool, ask: &dyn Fn(&str) -> bool) -> Value {
    let target = match kind {
        Kind::Move { to, .. } => to.clone(),
        Kind::Delete => t2("корзина", "trash").to_string(),
    };
    let mut conn = match Conn::open(host, a) {
        Ok(c) => c,
        Err(v) => {
            if !dry {
                host.audit(ev_of(kind), &a.id, false, &detail(sel, &target, 0, ""));
            }
            return v;
        }
    };
    let r = execute(&mut conn, a, sel, kind, dry, now_secs(), ask);
    conn.close();
    match r {
        Ok(o) => {
            if !dry && o.moved > 0 {
                if o.created {
                    host.audit("mail_folder", &a.id, true, &o.to);
                }
                host.audit(ev_of(kind), &a.id, true, &detail(sel, &o.to, o.moved, ""));
            }
            out_json(a, sel, &o, dry)
        }
        Err(e) => {
            if !dry {
                host.audit(ev_of(kind), &a.id, false, &detail(sel, &target, 0, &format!(" — {}", mail::short(&format!("{e:#}"), 80))));
            }
            mail::fail_any(e)
        }
    }
}

fn kind_of(action: &str, req: &Value) -> Result<Kind> {
    if action.ends_with("delete") {
        return Ok(Kind::Delete);
    }
    let to = req.get("to").and_then(Value::as_str).unwrap_or("");
    Ok(Kind::Move { to: path_ok(to)?, create: req.get("create").and_then(Value::as_bool).unwrap_or(false) })
}

fn dry_of(req: &Value) -> bool {
    req.get("dry_run").and_then(Value::as_bool) == Some(true)
}

// ───────────────────────────── прогон правил ─────────────────────────────

/// Итог правила в прогоне.
#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct RuleRun {
    pub id: String,
    pub name: String,
    pub matched: usize,
    pub more: bool,
    pub moved: usize,
    pub to: String,
    /// Папки «куда» ещё нет — заведётся при выполнении.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub new_folder: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// Пароль ящика в критичной записи: фоновый прогон касания не просит.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub need_touch: bool,
    /// Темы первых писем — только в пробе (окну и агенту с доступом).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sample: Vec<String>,
    pub at: i64,
}

static RUNNING: AtomicBool = AtomicBool::new(false);
/// Ящики, чьи правила выполнить фоном на ближайшем тике сторожа.
static KICK: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Попросить фоновый прогон правил ящика (после сохранения).
pub fn kick(id: &str) {
    if id.is_empty() {
        return;
    }
    let mut k = KICK.lock().unwrap_or_else(|e| e.into_inner());
    if !k.iter().any(|x| x == id) {
        k.push(id.to_string());
    }
}

pub fn take_kicks() -> Vec<String> {
    std::mem::take(&mut *KICK.lock().unwrap_or_else(|e| e.into_inner()))
}
/// Последний итог по правилу: «ящик/правило» → итог. В памяти службы:
/// настройку каждые полчаса переписывать незачем.
static LAST: Mutex<BTreeMap<String, RuleRun>> = Mutex::new(BTreeMap::new());

fn last_key(a: &Account, r: &str) -> String {
    format!("{}/{}", a.id, r)
}

pub fn last_of(a: &Account, rule: &str) -> Option<RuleRun> {
    LAST.lock().unwrap_or_else(|e| e.into_inner()).get(&last_key(a, rule)).cloned()
}

/// Правила по одному соединению. Отказ входа — у каждого правила.
pub(crate) fn run_box(host: &dyn Host, a: &Account, rules: &[Rule], dry: bool, ask: &dyn Fn(&str) -> bool) -> Vec<RuleRun> {
    let now = now_secs();
    let base = |r: &Rule| RuleRun { id: r.id.clone(), name: r.name.clone(), at: now, ..Default::default() };
    let mut conn = match Conn::open(host, a) {
        Ok(c) => c,
        Err(v) => {
            let touch = v.get("need").and_then(Value::as_str) == Some("touch");
            let e = v.get("error").and_then(Value::as_str).unwrap_or("").to_string();
            return rules.iter().map(|r| RuleRun { error: e.clone(), need_touch: touch, ..base(r) }).collect();
        }
    };
    let mut out = Vec::new();
    for r in rules {
        let mut run = base(r);
        let kind = match r.act() {
            Ok(Act::Delete) => Kind::Delete,
            Ok(Act::MoveTo(to)) => Kind::Move { to, create: true },
            Err(e) => {
                run.error = format!("{e:#}");
                out.push(run);
                continue;
            }
        };
        let sel = Select { folder: r.folder.clone(), uids: Vec::new(), filter: r.filter() };
        match execute(&mut conn, a, &sel, &kind, dry, now, ask) {
            Ok(o) => {
                run.matched = o.heads.len();
                run.more = o.more;
                run.moved = o.moved;
                run.to = o.to.clone();
                run.new_folder = o.new_folder && !o.created;
                if dry {
                    run.sample = o.heads.iter().take(SAMPLE).map(|h| mail::short(&h.subject, 80)).collect();
                } else if o.moved > 0 && o.created {
                    host.audit("mail_folder", &a.id, true, &o.to);
                }
            }
            Err(e) => run.error = format!("{e:#}"),
        }
        out.push(run);
    }
    conn.close();
    out
}

/// Запомнить итог настоящего прогона и записать в журнал — если что-то
/// переложено или ошибка новая (одна и та же ошибка раз в полчаса —
/// не новость).
fn record(host: &dyn Host, a: &Account, runs: &[RuleRun]) {
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let mut parts = Vec::new();
    let mut news = false;
    let mut ok = true;
    for r in runs {
        let prev = last.insert(last_key(a, &r.id), r.clone());
        if r.moved > 0 {
            news = true;
            parts.push(format!("«{}»: {} → {}", r.name, r.moved, r.to));
        }
        if !r.error.is_empty() {
            ok = false;
            let words = if r.need_touch { t2("нужно касание", "a touch is needed").to_string() } else { mail::short(&r.error, 80) };
            parts.push(format!("«{}»: {words}", r.name));
            if prev.is_none_or(|p| p.error != r.error) {
                news = true;
            }
        }
    }
    drop(last);
    if news {
        host.audit("mail_cleanup", &a.id, ok, &mail::short(&parts.join("; "), 300));
    }
}

/// Фоновый прогон: все включённые правила всех ящиков (или одного).
/// Второй прогон, пока идёт первый, не начинается.
pub fn background(host: &dyn Host, only: Option<&str>) {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    for a in host.accounts() {
        if only.is_some_and(|id| id != a.id) {
            continue;
        }
        let rules: Vec<Rule> = a.rules.iter().filter(|r| r.enabled).cloned().collect();
        if rules.is_empty() {
            continue;
        }
        let runs = run_box(host, &a, &rules, false, &|_| true);
        record(host, &a, &runs);
    }
    RUNNING.store(false, Ordering::SeqCst);
}

fn rules_json(a: &Account) -> Value {
    let list: Vec<Value> = a
        .rules
        .iter()
        .map(|r| {
            let mut v = serde_json::to_value(r).unwrap_or(Value::Null);
            v["last"] = last_of(a, &r.id).map(|x| serde_json::to_value(x).unwrap_or(Value::Null)).unwrap_or(Value::Null);
            v
        })
        .collect();
    json!({"ok": true, "account": a.id, "rules": list, "every_min": RUN_EVERY_MIN})
}

fn save_rules(host: &dyn Host, a: &Account, rules: Vec<Rule>) -> Result<Account, Value> {
    let mut list = host.accounts();
    let Some(x) = list.iter_mut().find(|x| x.id == a.id) else {
        return Err(mail::fail(f2!("ящик «{}» не найден", "mailbox \"{}\" not found", a.id)));
    };
    x.rules = rules;
    let saved = x.clone();
    host.save_accounts(&list).map_err(mail::fail)?;
    Ok(saved)
}

fn runs_json(a: &Account, runs: &[RuleRun], dry: bool) -> Value {
    json!({"ok": true, "account": a.id, "dry_run": dry, "results": runs})
}

// ───────────────────────────── окно ─────────────────────────────

pub fn app_op(action: &str, req: &Value, host: &dyn Host, a: &Account) -> Value {
    match action {
        "mail_folder_create" => {
            let path = match path_ok(req.get("path").and_then(Value::as_str).unwrap_or("")) {
                Ok(p) => p,
                Err(e) => return mail::fail_any(e),
            };
            let mut conn = match Conn::open(host, a) {
                Ok(c) => c,
                Err(v) => return v,
            };
            let r = match conn.existing(&path) {
                Ok(Some(_)) => Err(anyhow!(f2!("папка «{path}» уже есть", "folder \"{path}\" already exists"))),
                Ok(None) => conn.create(&path),
                Err(e) => Err(e),
            };
            conn.close();
            host.audit("mail_folder", &a.id, r.is_ok(), &path);
            match r {
                Ok(name) => json!({"ok": true, "account": a.id, "folder": name}),
                Err(e) => mail::fail_any(e),
            }
        }
        "mail_move" | "mail_delete" => {
            let (sel, kind) = match select_of(req).and_then(|s| Ok((s, kind_of(action, req)?))) {
                Ok(x) => x,
                Err(e) => return mail::fail_any(e),
            };
            do_org(host, a, &sel, &kind, dry_of(req), &|_| true)
        }
        "mail_rules" => rules_json(a),
        "mail_rule_save" => {
            let rule = match req.get("rule").map(rule_of) {
                Some(Ok(r)) => r,
                Some(Err(e)) => return mail::fail_any(e),
                None => return mail::fail(t2("нужно правило: rule", "rule is needed")),
            };
            let r = match validate_rule(rule, &a.rules) {
                Ok(r) => r,
                Err(e) => return mail::fail_any(e),
            };
            let mut rules = a.rules.clone();
            let fresh = !rules.iter().any(|x| x.id == r.id);
            match rules.iter_mut().find(|x| x.id == r.id) {
                Some(x) => *x = r.clone(),
                None => rules.push(r.clone()),
            }
            let res = save_rules(host, a, rules);
            let what = if fresh { t2("добавлено", "added") } else if r.enabled { t2("сохранено", "saved") } else { t2("выключено", "turned off") };
            host.audit("mail_rule", &a.id, res.is_ok(), &mail::short(&format!("«{}» {what}: {}", r.name, r.describe()), 240));
            match res {
                Ok(acc) => {
                    let mut v = rules_json(&acc);
                    v["id"] = json!(r.id);
                    v
                }
                Err(v) => v,
            }
        }
        "mail_rule_delete" => {
            let rid = req.get("rule").and_then(Value::as_str).unwrap_or("");
            let Some(old) = a.rules.iter().find(|x| x.id == rid).cloned() else {
                return mail::fail(f2!("правила «{rid}» нет", "there is no rule \"{rid}\""));
            };
            let rules: Vec<Rule> = a.rules.iter().filter(|x| x.id != rid).cloned().collect();
            let res = save_rules(host, a, rules);
            host.audit("mail_rule", &a.id, res.is_ok(), &format!("«{}» {}", old.name, t2("удалено", "removed")));
            match res {
                Ok(acc) => rules_json(&acc),
                Err(v) => v,
            }
        }
        "mail_rules_run" => {
            let dry = dry_of(req);
            // Черновик из формы — только проба: несохранённое не выполняем.
            if let Some(d) = req.get("draft") {
                let r = match rule_of(d).and_then(|r| validate_rule(r, &a.rules)) {
                    Ok(r) => r,
                    Err(e) => return mail::fail_any(e),
                };
                return runs_json(a, &run_box(host, a, &[r], true, &|_| true), true);
            }
            let rid = req.get("rule").and_then(Value::as_str).unwrap_or("");
            let rules: Vec<Rule> = a.rules.iter().filter(|r| if rid.is_empty() { r.enabled } else { r.id == rid }).cloned().collect();
            if rules.is_empty() {
                return mail::fail(t2("включённых правил нет", "no rules are turned on"));
            }
            let runs = run_box(host, a, &rules, dry, &|_| true);
            if !dry {
                record(host, a, &runs);
            }
            runs_json(a, &runs, dry)
        }
        _ => mail::fail(format!("op: {action}")),
    }
}

// ───────────────────────────── агент ─────────────────────────────

pub fn mcp_op(action: &str, req: &Value, agent: &str, host: &dyn Host, a: &Account) -> Value {
    let gate = |item: &str| host.gate(agent, &mail::gate_item(a, item));
    let organize = || {
        gate(GATE_ORGANIZE).map_err(|e| {
            f2!("{e} — уборке нужен пункт выдачи «{}/#organize» (или «{}/*»)",
                "{e} — organizing needs the grant item \"{}/#organize\" (or \"{}/*\")", a.id, a.id)
        })
    };
    let ask = |text: &str| host.confirm(agent, text);
    match action {
        "mcp_mail_move" | "mcp_mail_delete" => {
            let action = action.trim_start_matches("mcp_");
            let (sel, kind) = match select_of(req).and_then(|s| Ok((s, kind_of(action, req)?))) {
                Ok(x) => x,
                Err(e) => return mail::fail_any(e),
            };
            let dry = dry_of(req);
            let target = match &kind {
                Kind::Move { to, .. } => to.clone(),
                Kind::Delete => t2("корзина", "trash").to_string(),
            };
            if let Err(e) = gate(&sel.folder).and_then(|_| organize()) {
                if !dry {
                    host.audit(ev_of(&kind), &a.id, false, &detail(&sel, &target, 0, t2(" — нет доступа", " — no access")));
                }
                return mail::fail(e);
            }
            do_org(host, a, &sel, &kind, dry, &ask)
        }
        "mcp_mail_rules" => {
            if let Err(e) = organize() {
                return mail::fail(e);
            }
            let op = req.get("op").and_then(Value::as_str).unwrap_or("list");
            let dry = dry_of(req);
            match op {
                "list" => rules_json(a),
                "add" => {
                    let r = match req.get("rule").map(|v| rule_of(v).and_then(|r| validate_rule(Rule { id: String::new(), ..r }, &a.rules))) {
                        Some(Ok(r)) => r,
                        Some(Err(e)) => return mail::fail_any(e),
                        None => return mail::fail(t2("нужно правило: rule", "rule is needed")),
                    };
                    // Роль («sent», «архив») — в имя папки сейчас: прогоны идут
                    // без агента и папку ищут по имени.
                    let mut r = r;
                    r.folder = match mail::folder_for_agent(host, a, agent, &r.folder) {
                        Ok(f) => f,
                        Err(v) => return v,
                    };
                    if let Some(to) = r.action.strip_prefix("move_to:") {
                        r.action = match mail::folder_for_agent(host, a, agent, to) {
                            Ok(f) => format!("move_to:{f}"),
                            Err(v) => return v,
                        };
                    }
                    if let Err(e) = gate(&r.folder) {
                        return mail::fail(e);
                    }
                    if dry {
                        return json!({"ok": true, "dry_run": true, "account": a.id, "rule": r});
                    }
                    let text = f2!("Новое правило уборки — {}: «{}»\n{}", "New cleanup rule — {}: \"{}\"\n{}", a.id, r.name, r.describe());
                    if !host.confirm(agent, &text) {
                        host.audit("mail_rule", &a.id, false, &mail::short(&format!("«{}»: {}", r.name, t2("владелец не подтвердил", "the owner did not confirm")), 240));
                        return mail::fail(t2("владелец не подтвердил", "the owner did not confirm"));
                    }
                    let mut rules = a.rules.clone();
                    rules.push(r.clone());
                    let res = save_rules(host, a, rules);
                    host.audit("mail_rule", &a.id, res.is_ok(), &mail::short(&format!("«{}» {}: {}", r.name, t2("добавлено", "added"), r.describe()), 240));
                    match res {
                        Ok(acc) => {
                            kick(&acc.id);
                            let mut v = rules_json(&acc);
                            v["id"] = json!(r.id);
                            v
                        }
                        Err(v) => v,
                    }
                }
                "remove" => {
                    let rid = req.get("rule_id").and_then(Value::as_str).unwrap_or("");
                    let Some(old) = a.rules.iter().find(|x| x.id == rid).cloned() else {
                        return mail::fail(f2!("правила «{rid}» нет", "there is no rule \"{rid}\""));
                    };
                    if dry {
                        return json!({"ok": true, "dry_run": true, "account": a.id, "rule": old});
                    }
                    let text = f2!("Убрать правило уборки — {}: «{}»\n{}", "Remove a cleanup rule — {}: \"{}\"\n{}", a.id, old.name, old.describe());
                    if !host.confirm(agent, &text) {
                        host.audit("mail_rule", &a.id, false, &format!("«{}»: {}", old.name, t2("владелец не подтвердил", "the owner did not confirm")));
                        return mail::fail(t2("владелец не подтвердил", "the owner did not confirm"));
                    }
                    let rules: Vec<Rule> = a.rules.iter().filter(|x| x.id != rid).cloned().collect();
                    let res = save_rules(host, a, rules);
                    host.audit("mail_rule", &a.id, res.is_ok(), &format!("«{}» {}", old.name, t2("удалено", "removed")));
                    match res {
                        Ok(acc) => rules_json(&acc),
                        Err(v) => v,
                    }
                }
                "run" => {
                    let rid = req.get("rule_id").and_then(Value::as_str).unwrap_or("");
                    let picked: Vec<&Rule> = a.rules.iter().filter(|r| if rid.is_empty() { r.enabled } else { r.id == rid }).collect();
                    if picked.is_empty() {
                        return mail::fail(t2("включённых правил нет", "no rules are turned on"));
                    }
                    // Правило про папку, которой агенту не выдали, он не трогает.
                    let mut skipped = Vec::new();
                    let rules: Vec<Rule> = picked
                        .into_iter()
                        .filter(|r| match gate(&r.folder) {
                            Ok(()) => true,
                            Err(e) => {
                                skipped.push(json!({"id": r.id, "name": r.name, "error": e}));
                                false
                            }
                        })
                        .cloned()
                        .collect();
                    if rules.is_empty() {
                        return json!({"ok": false, "error": t2("ни одна папка правил не выдана агенту", "none of the rule folders is granted to the agent"), "skipped": skipped});
                    }
                    let probe = run_box(host, a, &rules, true, &|_| true);
                    let total: usize = probe.iter().map(|r| r.matched).sum();
                    if dry || total == 0 {
                        let mut v = runs_json(a, &probe, true);
                        v["skipped"] = json!(skipped);
                        return v;
                    }
                    let mut text = f2!("Выполнить правила уборки — {}:", "Run the cleanup rules — {}:", a.id);
                    for r in probe.iter().filter(|r| r.matched > 0) {
                        text.push_str(&format!("\n«{}»: {}{} → {}", r.name, r.matched, if r.more { "+" } else { "" }, r.to));
                    }
                    if !host.confirm(agent, &text) {
                        host.audit("mail_cleanup", &a.id, false, t2("владелец не подтвердил", "the owner did not confirm"));
                        return mail::fail(t2("владелец не подтвердил", "the owner did not confirm"));
                    }
                    // Подтверждено всё сразу — по правилу уже не спрашиваем.
                    let runs = run_box(host, a, &rules, false, &|_| true);
                    record(host, a, &runs);
                    let mut v = runs_json(a, &runs, false);
                    v["skipped"] = json!(skipped);
                    v
                }
                _ => mail::fail(t2("op — list, add, remove или run", "op is list, add, remove or run")),
            }
        }
        _ => mail::fail(format!("op: {action}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// 2026-12-13T10:00:00Z.
    const NOW: i64 = 1_797_156_000;

    fn head(from: &str, subject: &str, age_h: i64) -> Header {
        Header { folder: String::new(), uid: Uid::Num(1), from: from.into(), subject: subject.into(),
                 received: if age_h < 0 { 0 } else { NOW - age_h * 3600 }, ..Default::default() }
    }

    fn link_rule() -> Rule {
        rule_of(&json!({"name": "Ссылки входа", "from_contains": "mail.vendor.example",
            "subject_starts": "Secure link to log in to Vendor", "action": "delete", "older_than_hours": 24})).unwrap()
    }

    #[test]
    fn vremya_tuda_i_obratno() {
        assert_eq!(utc_stamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_stamp(NOW), "2026-12-13T10:00:00Z");
        assert_eq!(utc_stamp(951_782_400), "2000-02-29T00:00:00Z", "високосный день");
        assert_eq!(days_from_civil(2026, 12, 13) * 86400 + 36000, NOW);
        for d in [-1000, 0, 11_016, 20_800, 60_000] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
        assert_eq!(parse_stamp("2026-12-13T10:00:00Z"), Some(NOW));
        assert_eq!(parse_stamp("2026-12-13T15:00:00+05:00"), Some(NOW), "пояс учитывается");
        assert_eq!(parse_stamp("вчера"), None);
        assert_eq!(parse_stamp(""), None);
        assert_eq!(imap_day(NOW), "13-Dec-2026");
        assert_eq!(age_words(0), t2("сразу", "right away"));
        assert!(age_words(168).contains('7'));
        assert!(age_words(5).contains('5'));
    }

    #[test]
    fn pravilo_ssylok_vhoda() {
        let f = link_rule().filter();
        let from = "Vendor <no-reply-5b1c@mail.vendor.example>";
        let subj = "Secure link to log in to Vendor | Ссылка";
        assert!(f.matches(&head(from, subj, 25), NOW));
        assert!(!f.matches(&head(from, subj, 23), NOW), "моложе суток — не трогаем");
        assert!(!f.matches(&head(from, subj, -1), NOW), "дата неизвестна — не трогаем");
        assert!(f.matches(&head("VENDOR <NO-REPLY@MAIL.VENDOR.EXAMPLE>", "secure LINK to log in to vendor", 48), NOW),
            "регистр не важен");
        assert!(!f.matches(&head("Phisher <x@mail-vendor.example>", subj, 48), NOW), "чужой отправитель");
        assert!(!f.matches(&head(from, "Re: Secure link to log in to Vendor", 48), NOW), "тема начинается иначе");
        // «Счета — в папку»: сразу, только по отправителю.
        let inv = Filter { m: Match { from_contains: "billing@".into(), ..Default::default() }, ..Default::default() };
        assert!(inv.matches(&head("Vendor Inc <billing@mail.vendor.example>", "Your receipt", 0), NOW));
        assert!(inv.matches(&head("<billing@x.com.example>", "", -1), NOW), "без возраста дата не нужна");
        // «С даты» — от полуночи UTC.
        let since = Filter { since: "2026-12-13".into(), ..Default::default() };
        assert!(since.matches(&head("a", "b", 9), NOW));
        assert!(!since.matches(&head("a", "b", 11), NOW));
        assert!(Filter::default().is_empty() && !f.is_empty());
        let d = f.describe();
        assert!(d.contains("mail.vendor.example") && d.contains("Secure link"), "{d}");
    }

    #[test]
    fn usloviya_imap_i_komandy() {
        let f = link_rule().filter();
        let (c, utf8) = imap_filter(&f, NOW).unwrap();
        assert!(!utf8);
        assert_eq!(c, "UNDELETED BEFORE 14-Dec-2026 FROM \"mail.vendor.example\" SUBJECT \"Secure link to log in to Vendor\"",
            "граница — с запасом, точная сверка у нас");
        let ru = Filter { m: Match { subject_contains: "Счёт \"№1\"".into(), ..Default::default() }, since: "2026-12-01".into(), ..Default::default() };
        let (c, utf8) = imap_filter(&ru, NOW).unwrap();
        assert!(utf8);
        assert_eq!(c, "CHARSET UTF-8 UNDELETED SINCE 30-Nov-2026 SUBJECT \"Счёт \\\"№1\\\"\"");
        let bad = Filter { m: Match { from_contains: "x\r\nA1 DELETE INBOX".into(), ..Default::default() }, ..Default::default() };
        assert!(imap_filter(&bad, NOW).is_err(), "перевод строки — новая команда");
        assert!(imap_filter(&Filter { older_than_hours: AGE_MAX + 1, ..Default::default() }, NOW).is_err());

        assert_eq!(uid_set(&[9, 3, 4, 5, 7, 4]), "3:5,7,9");
        assert_eq!(uid_set(&[]), "");
        assert_eq!(imap_move_cmds(&[3, 4, 5, 9], "Счета", true, true), vec!["UID MOVE 3:5,9 \"&BCEERwQ1BEIEMA-\"".to_string()]);
        assert_eq!(imap_move_cmds(&[7], "Trash", false, true),
            vec!["UID COPY 7 \"Trash\"".to_string(), "UID STORE 7 +FLAGS.SILENT (\\Deleted)".into(), "UID EXPUNGE 7".into()]);
        let no_plus = imap_move_cmds(&[7], "[Gmail]/Trash", false, false);
        assert_eq!(no_plus.len(), 2, "без UIDPLUS общий EXPUNGE не зовём: {no_plus:?}");
        assert!(!no_plus.iter().any(|c| c.contains("EXPUNGE")));
        let many: Vec<u32> = (1..=450).map(|i| i * 2).collect();
        assert_eq!(imap_move_cmds(&many, "X", true, false).len(), 3, "пачками по 200");

        assert_eq!(path_ok(" INBOX / Счета ").unwrap(), "INBOX/Счета");
        assert!(path_ok("").is_err());
        assert!(path_ok("a//b").is_err());
        assert!(path_ok("a\nb").is_err());
    }

    #[test]
    fn pravila_proveryayutsya() {
        let r = validate_rule(link_rule(), &[]).unwrap();
        assert_eq!(r.id, "r1");
        assert_eq!(r.action, "delete");
        assert_eq!(r.folder, "INBOX");
        assert!(r.enabled);
        let r2 = validate_rule(rule_of(&json!({"from_contains": " billing@ ", "action": "move_to: Счета "})).unwrap(), std::slice::from_ref(&r)).unwrap();
        assert_eq!(r2.id, "r2");
        assert_eq!(r2.action, "move_to:Счета");
        assert_eq!(r2.name, "billing@", "имя — из условия");
        assert_eq!(r2.matcher.from_contains, "billing@");
        assert!(r2.describe().contains("Счета"));
        // Без условий, кривое действие, «куда» = «откуда», управляющие символы.
        assert!(validate_rule(rule_of(&json!({"action": "delete", "older_than_hours": 24})).unwrap(), &[]).is_err());
        assert!(validate_rule(rule_of(&json!({"from_contains": "x", "action": "purge"})).unwrap(), &[]).is_err());
        assert!(validate_rule(rule_of(&json!({"from_contains": "x", "action": "move_to:inbox"})).unwrap(), &[]).is_err());
        assert!(validate_rule(rule_of(&json!({"from_contains": "x\ny", "action": "delete"})).unwrap(), &[]).is_err());
        assert!(validate_rule(rule_of(&json!({"from_contains": "x", "action": "move_to:"})).unwrap(), &[]).is_err());
        assert!(rule_of(&json!({"from_contains": "x", "action": 5})).is_err());
        // Правка — тем же id.
        let mut edit = r.clone();
        edit.enabled = false;
        assert_eq!(validate_rule(edit, std::slice::from_ref(&r)).unwrap().id, "r1");
        let all = validate_all(vec![r.clone(), r2.clone()]).unwrap();
        assert_eq!(all.len(), 2);
    }

    /// mail.json прежних версий читается как был; правила — рядом,
    /// с умолчаниями, и пустой список в файл не пишется.
    #[test]
    fn nastroyka_sovmestima() {
        let old = r#"[{"id":"work","email":"ai@corp.example","protocol":"ews","secret_record":"x"}]"#;
        let v = mail::parse_accounts(old).unwrap();
        assert!(v[0].rules.is_empty());
        assert!(!serde_json::to_string(&v).unwrap().contains("rules"), "пустые правила в файл не пишутся");
        let new = r#"[{"id":"work","email":"ai@corp.example","protocol":"ews","secret_record":"x",
            "rules":[{"id":"r1","name":"Счета","match":{"from_contains":"billing@"},"action":"move_to:Счета"}]}]"#;
        let v = mail::parse_accounts(new).unwrap();
        let r = &v[0].rules[0];
        assert!(r.enabled, "включено по умолчанию");
        assert_eq!(r.folder, "INBOX");
        assert_eq!(r.older_than_hours, 0);
        assert_eq!(r.act().unwrap(), Act::MoveTo("Счета".into()));
        let back: Value = serde_json::to_value(&v).unwrap();
        assert_eq!(back[0]["rules"][0]["match"]["from_contains"], "billing@");
        assert!(back[0]["rules"][0]["match"].get("subject_starts").is_none());
    }

    #[test]
    fn otbor_iz_zaprosa() {
        assert!(select_of(&json!({})).is_err(), "всю папку не трогаем");
        assert!(select_of(&json!({"uids": [1], "filter": {"from": "x"}})).is_err());
        assert!(select_of(&json!({"uids": [1, {}]})).is_err());
        let s = select_of(&json!({"folder": "Spam", "uids": [5, "6", "AAMk="]})).unwrap();
        assert_eq!(s.folder, "Spam");
        assert_eq!(s.uids, vec![Uid::Num(5), Uid::Num(6), Uid::Ews("AAMk=".into())]);
        let s = select_of(&json!({"filter": {"from": "bank", "subject": "счёт", "older_than_hours": 48}})).unwrap();
        assert_eq!(s.folder, "INBOX");
        assert_eq!(s.filter.m.from_contains, "bank");
        assert_eq!(s.filter.m.subject_contains, "счёт");
        assert_eq!(s.filter.older_than_hours, 48);
        assert!(select_of(&json!({"filter": {"since": "вчера"}})).is_err());
        let many: Vec<u32> = (1..=501).collect();
        assert!(select_of(&json!({"uids": many})).is_err());
    }

    #[test]
    fn prevyu_dlya_vladeltsa() {
        let a = Account { id: "work".into(), ..Default::default() };
        let sel = Select { folder: "INBOX".into(), uids: vec![], filter: link_rule().filter() };
        let heads: Vec<Header> = (0..6).map(|i| head("Vendor <x@mail.vendor.example>", &format!("Secure link {i}"), 30)).collect();
        let p = preview(&a, &sel, &Kind::Delete, "Удалённые", false, &heads, true);
        assert!(p.contains("6+"), "{p}");
        assert!(p.contains("INBOX → Удалённые"), "{p}");
        assert!(p.contains("Secure link 0") && p.contains("Secure link 3") && !p.contains("Secure link 4"), "{p}");
        assert!(p.contains("mail.vendor.example"));
        let p = preview(&a, &sel, &Kind::Move { to: "Счета".into(), create: true }, "Счета", true, &heads[..1], false);
        assert!(p.contains(t2("папка будет создана", "the folder will be created")), "{p}");
        assert!(p.chars().count() < 600, "подтверждение режется на 600 знаках");
    }

    /// Поддельная служба: шлюз и «да» по настройке, пароля нет никогда —
    /// до сети тесты не доходят; счётчик показывает, спрашивали ли его.
    struct Mock {
        allow: Vec<&'static str>,
        confirm: bool,
        need_touch: bool,
        accounts: RefCell<Vec<Account>>,
        creds_asked: RefCell<usize>,
        confirms: RefCell<Vec<String>>,
        log: RefCell<Vec<(String, bool, String)>>,
    }

    impl Mock {
        fn new(allow: Vec<&'static str>, confirm: bool) -> Mock {
            let a = Account { id: "work".into(), email: "ai@corp.example".into(), protocol: "ews".into(),
                              secret_record: "x".into(), rules: vec![validate_rule(link_rule(), &[]).unwrap()],
                              ..Default::default() };
            Mock { allow, confirm, need_touch: false, accounts: RefCell::new(vec![a]), creds_asked: RefCell::new(0),
                   confirms: RefCell::new(vec![]), log: RefCell::new(vec![]) }
        }
        fn acc(&self) -> Account {
            self.accounts.borrow()[0].clone()
        }
    }

    impl Host for Mock {
        fn accounts(&self) -> Vec<Account> {
            self.accounts.borrow().clone()
        }
        fn save_accounts(&self, list: &[Account]) -> Result<(), String> {
            *self.accounts.borrow_mut() = list.to_vec();
            Ok(())
        }
        fn record_ok(&self, _name: &str, _access: Option<&str>) -> Result<(), Value> {
            Ok(())
        }
        fn creds(&self, _a: &Account) -> Result<mail::Creds, Value> {
            *self.creds_asked.borrow_mut() += 1;
            if self.need_touch {
                return Err(json!({"ok": false, "need": "touch", "error": "нужно касание"}));
            }
            Err(json!({"ok": false, "error": "нет пароля в тесте"}))
        }
        fn gate(&self, _agent: &str, item: &str) -> Result<(), String> {
            // «ящик/*» — весь ящик, как у настоящего шлюза.
            let whole = item.split('/').next().map(|b| format!("{b}/*")).unwrap_or_default();
            if self.allow.contains(&item) || self.allow.contains(&whole.as_str()) { Ok(()) } else { Err("нет доступа".into()) }
        }
        fn confirm(&self, _agent: &str, text: &str) -> bool {
            self.confirms.borrow_mut().push(text.to_string());
            self.confirm
        }
        fn audit(&self, ev: &str, _target: &str, ok: bool, detail: &str) {
            self.log.borrow_mut().push((ev.to_string(), ok, detail.to_string()));
        }
    }

    fn mv() -> Value {
        json!({"account": "work", "filter": {"from": "billing@"}, "to": "Счета", "create": true})
    }

    #[test]
    fn shlyuz_uborki_do_parolya() {
        // Папка выдана, «#organize» — нет: отказ без пароля, в журнале — попытка.
        let m = Mock::new(vec!["work/INBOX"], true);
        let r = mail::mcp_op("mcp_mail_move", &mv(), "C", &m);
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("#organize"), "{r}");
        assert_eq!(*m.creds_asked.borrow(), 0);
        assert_eq!(m.log.borrow()[0].0, "mail_move");
        assert!(!m.log.borrow()[0].1);
        // «#organize» есть, папки нет — тоже до пароля.
        let m = Mock::new(vec!["work/#organize"], true);
        assert_eq!(mail::mcp_op("mcp_mail_delete", &json!({"account": "work", "uids": ["A="]}), "C", &m)["ok"], false);
        assert_eq!(*m.creds_asked.borrow(), 0);
        assert_eq!(m.log.borrow()[0].0, "mail_delete");
        // Проба без журнала попыток, кривой ввод — до шлюза.
        let m = Mock::new(vec![], true);
        let mut dry = mv();
        dry["dry_run"] = json!(true);
        let _ = mail::mcp_op("mcp_mail_move", &dry, "C", &m);
        assert!(m.log.borrow().is_empty(), "проба в журнал службы не пишется");
        assert_eq!(mail::mcp_op("mcp_mail_move", &json!({"account": "work", "to": "X"}), "C", &m)["ok"], false);
        // Оба пункта — дальше пароль (в тесте его нет, до сети не дойдём),
        // а подтверждения до отбора не бывает: показывать ещё нечего.
        let m = Mock::new(vec!["work/INBOX", "work/#organize"], true);
        let _ = mail::mcp_op("mcp_mail_move", &mv(), "C", &m);
        assert_eq!(*m.creds_asked.borrow(), 1);
        assert!(m.confirms.borrow().is_empty());
        let log = m.log.borrow();
        assert_eq!(log.len(), 1);
        assert!(log[0].2.contains("INBOX → Счета") && log[0].2.contains("billing@"), "{:?}", log[0]);
    }

    #[test]
    fn pravila_agenta_s_podtverzhdeniem() {
        let add = json!({"account": "work", "op": "add",
            "rule": {"name": "Счета", "from_contains": "billing@", "action": "move_to:Счета"}});
        // Без «#organize» — ни списка, ни правки.
        let m = Mock::new(vec!["work/INBOX"], true);
        assert_eq!(mail::mcp_op("mcp_mail_rules", &json!({"account": "work", "op": "list"}), "C", &m)["ok"], false);
        let m = Mock::new(vec!["work/*"], false);
        let r = mail::mcp_op("mcp_mail_rules", &add, "C", &m);
        assert_eq!(r["ok"], false);
        assert_eq!(m.acc().rules.len(), 1);
        assert!(m.confirms.borrow()[0].contains("billing@"), "{:?}", m.confirms.borrow());
        assert!(!m.log.borrow()[0].1);
        // Согласился — сохранено, id выдан службой.
        let m = Mock::new(vec!["work/*"], true);
        let r = mail::mcp_op("mcp_mail_rules", &add, "C", &m);
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["id"], "r2");
        assert_eq!(m.acc().rules.len(), 2);
        assert_eq!(*m.creds_asked.borrow(), 0, "правка правил — без пароля ящика");
        assert_eq!(m.log.borrow().last().unwrap().0, "mail_rule");
        // Проба добавления — без вопроса и без сохранения.
        let mut dry = add.clone();
        dry["dry_run"] = json!(true);
        let n = m.confirms.borrow().len();
        assert_eq!(mail::mcp_op("mcp_mail_rules", &dry, "C", &m)["dry_run"], true);
        assert_eq!(m.confirms.borrow().len(), n);
        // Убрать — тоже с «да».
        let r = mail::mcp_op("mcp_mail_rules", &json!({"account": "work", "op": "remove", "rule_id": "r1"}), "C", &m);
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(m.acc().rules.len(), 1);
        assert_eq!(m.acc().rules[0].id, "r2");
        // Правило про папку, которой агенту не дали, — не заводится.
        let m = Mock::new(vec!["work/#organize"], true);
        assert_eq!(mail::mcp_op("mcp_mail_rules", &add, "C", &m)["ok"], false);
        assert!(m.confirms.borrow().is_empty());
        // Прогон: папка правила не выдана — пропуск, пароль не нужен.
        let r = mail::mcp_op("mcp_mail_rules", &json!({"account": "work", "op": "run"}), "C", &m);
        assert_eq!(r["ok"], false);
        assert_eq!(r["skipped"][0]["id"], "r1");
        assert_eq!(*m.creds_asked.borrow(), 0);
    }

    #[test]
    fn okno_pravila_i_fon() {
        let m = Mock::new(vec![], false);
        let save = |rule: Value| mail::app_op("mail_rule_save", &json!({"id": "work", "rule": rule}), &m);
        let r = save(json!({"name": "Счета", "match": {"from_contains": "billing@"}, "action": "move_to:Счета"}));
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["rules"].as_array().unwrap().len(), 2);
        // Выключить — тем же id.
        let r = save(json!({"id": "r2", "name": "Счета", "enabled": false, "match": {"from_contains": "billing@"},
            "action": "move_to:Счета"}));
        assert_eq!(r["rules"][1]["enabled"], false);
        assert!(m.log.borrow().iter().all(|(ev, _, _)| ev == "mail_rule"));
        assert!(save(json!({"action": "delete"}))["ok"] == false, "правило без условий");
        // Сохранение ящика окном прежней версии (без rules) правил не стирает.
        let mut acc = serde_json::to_value(m.acc()).unwrap();
        acc.as_object_mut().unwrap().remove("rules");
        let r = mail::app_op("mail_account_save", &json!({"account": acc}), &m);
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(m.acc().rules.len(), 2);
        let r = mail::app_op("mail_rule_delete", &json!({"id": "work", "rule": "r2"}), &m);
        assert_eq!(r["rules"].as_array().unwrap().len(), 1);
        assert_eq!(mail::app_op("mail_rule_delete", &json!({"id": "work", "rule": "r2"}), &m)["ok"], false);
        // Проба черновика: несохранённое правило не сохраняется.
        let r = mail::app_op("mail_rules_run", &json!({"id": "work", "draft": {"from_contains": "x", "action": "delete"}}), &m);
        assert_eq!(r["dry_run"], true);
        assert_eq!(m.acc().rules.len(), 1);

        // Фон: пароль в критичной записи — «нужно касание» у правила, в
        // журнале один раз, а не каждые полчаса.
        let mut m = Mock::new(vec![], false);
        m.need_touch = true;
        background(&m, Some("work"));
        let a = m.acc();
        let last = last_of(&a, "r1").unwrap();
        assert!(last.need_touch);
        assert_eq!(m.log.borrow().len(), 1);
        assert_eq!(m.log.borrow()[0].0, "mail_cleanup");
        assert!(!m.log.borrow()[0].1);
        background(&m, Some("work"));
        assert_eq!(m.log.borrow().len(), 1, "та же ошибка — не новость");
        assert_eq!(*m.creds_asked.borrow(), 2);
        let list = mail::app_op("mail_rules", &json!({"id": "work"}), &m);
        assert_eq!(list["rules"][0]["last"]["need_touch"], true);
        assert_eq!(list["every_min"], RUN_EVERY_MIN);
        // Выключенные правила фон не трогает.
        let mut off = m.acc();
        off.rules[0].enabled = false;
        *m.accounts.borrow_mut() = vec![off];
        background(&m, None);
        assert_eq!(*m.creds_asked.borrow(), 2);
        kick("work");
        kick("work");
        assert_eq!(take_kicks(), vec!["work".to_string()]);
        assert!(take_kicks().is_empty());
    }
}
