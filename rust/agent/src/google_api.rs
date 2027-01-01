
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::daemon::t2;
use crate::f2;
use crate::google::{self, enc, Account, Api, Body, Config, Secrets, Service, Transport};

pub const GMAIL: &str = "https://gmail.googleapis.com/gmail/v1/users/me";
const GMAIL_UP: &str = "https://gmail.googleapis.com/upload/gmail/v1/users/me";
pub const DRIVE: &str = "https://www.googleapis.com/drive/v3";
const DRIVE_UP: &str = "https://www.googleapis.com/upload/drive/v3";
pub const DOCS: &str = "https://docs.googleapis.com/v1/documents";
pub const SHEETS: &str = "https://sheets.googleapis.com/v4/spreadsheets";
pub const CAL: &str = "https://www.googleapis.com/calendar/v3";

/// Текст документа или файла агенту — не больше этого.
const TEXT_CAP: usize = 256 * 1024;
/// Файл агенту или от агента (вложение, выгрузка) — не больше этого.
pub const FILE_CAP: usize = 25 * 1024 * 1024;
const FOLDER_MIME: &str = "application/vnd.google-apps.folder";

pub trait Host {
    fn secret(&self, record: &str) -> Result<Zeroizing<String>, String>;
    fn transport(&self) -> &dyn Transport;
    fn gate(&self, agent: &str, item: &str) -> Result<(), String>;
    fn confirm(&self, agent: &str, text: &str) -> bool;
    fn audit(&self, ev: &str, target: &str, ok: bool, detail: &str);
}

struct Keys<'a>(&'a dyn Host);
impl Secrets for Keys<'_> {
    fn secret(&self, record: &str) -> Result<Zeroizing<String>, String> {
        self.0.secret(record)
    }
}

fn fail(e: impl std::fmt::Display) -> Value {
    json!({"ok": false, "error": e.to_string()})
}

fn s(req: &Value, k: &str) -> String {
    req.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string()
}

fn short(x: &str, n: usize) -> String {
    let t: String = x.chars().take(n).collect();
    if x.chars().count() > n { format!("{t}…") } else { t }
}

/// id из ссылки Google («…/d/<id>/edit») или как есть.
pub fn file_id(x: &str) -> String {
    let x = x.trim();
    if let Some(i) = x.find("/d/") {
        return x[i + 3..].split(['/', '?', '#']).next().unwrap_or("").to_string();
    }
    if let Some(i) = x.find("id=") {
        return x[i + 3..].split(['&', '#']).next().unwrap_or("").to_string();
    }
    x.to_string()
}

fn id_ok(id: &str) -> Result<String, String> {
    let id = file_id(id);
    if id.is_empty() || id.len() > 200 || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '@' | '.')) {
        return Err(t2("нужен id (или ссылка) файла, письма или документа", "an id (or a link) of a file, message or document is needed").into());
    }
    Ok(id)
}

fn limit(req: &Value, def: u64, max: u64) -> u64 {
    req.get("limit").and_then(Value::as_u64).unwrap_or(def).clamp(1, max)
}

fn str_list(req: &Value, k: &str) -> Vec<String> {
    match req.get(k) {
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(str::to_string)
            .or_else(|| x.as_u64().map(|n| n.to_string()))).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        Some(Value::String(x)) => x.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect(),
        _ => vec![],
    }
}

// ───────────────────────────── таблица операций ─────────────────────────────

pub struct OpInfo {
    pub svc: Service,
    pub gate: &'static str,
    pub ev: &'static str,
}

pub fn op_info(tool: &str, op: &str) -> Option<OpInfo> {
    let i = |svc, gate, _confirm: bool, ev| Some(OpInfo { svc, gate, ev });
    use Service::*;
    match (tool, op) {
        ("gmail", "search" | "read" | "labels" | "filters") => i(Gmail, "gmail", false, "google_read"),
        ("gmail", "label_create" | "modify" | "draft") => i(Gmail, "gmail", false, "google_change"),
        ("gmail", "trash") => i(Gmail, "gmail", true, "google_delete"),
        ("gmail", "send") => i(Gmail, "gmail#send", true, "google_send"),
        ("gmail", "filter_create" | "filter_delete") => i(Gmail, "gmail", true, "google_change"),
        ("drive", "list" | "get" | "export" | "permissions") => i(Drive, "drive", false, "google_read"),
        ("drive", "upload" | "mkdir" | "move") => i(Drive, "drive", false, "google_change"),
        ("drive", "share" | "unshare") => i(Drive, "drive#share", true, "google_share"),
        ("drive", "trash") => i(Drive, "drive", true, "google_delete"),
        ("docs", "read") => i(Docs, "docs", false, "google_read"),
        ("docs", "create" | "append" | "replace") => i(Docs, "docs", false, "google_change"),
        ("sheets", "read") => i(Sheets, "sheets", false, "google_read"),
        ("sheets", "append" | "update" | "create") => i(Sheets, "sheets", false, "google_change"),
        ("calendar", "list" | "calendars") => i(Calendar, "calendar", false, "google_read"),
        // «Да» — только если есть приглашённые: решает сама операция.
        ("calendar", "create") => i(Calendar, "calendar", false, "google_change"),
        _ => None,
    }
}

pub const OPS: &[(&str, &[&str])] = &[
    ("gmail", &["search", "read", "labels", "label_create", "modify", "trash", "draft", "send", "filters", "filter_create", "filter_delete"]),
    ("drive", &["list", "get", "export", "upload", "mkdir", "move", "share", "unshare", "permissions", "trash"]),
    ("docs", &["read", "create", "append", "replace"]),
    ("sheets", &["read", "append", "update", "create"]),
    ("calendar", &["list", "calendars", "create"]),
];

/// Ответ операции: итог для агента и строка журнала (без содержимого).
struct Done {
    out: Value,
    detail: String,
}

fn done(out: Value, detail: impl Into<String>) -> Result<Done, String> {
    Ok(Done { out, detail: detail.into() })
}

/// Вход для агента: `tool` — gmail | drive | docs | sheets | calendar.
pub fn mcp_op(tool: &str, req: &Value, agent: &str, host: &dyn Host, cfg: &Config) -> Value {
    let op = s(req, "op");
    let Some(info) = op_info(tool, &op) else {
        let list = OPS.iter().find(|(t, _)| *t == tool).map(|(_, o)| o.join(", ")).unwrap_or_default();
        return fail(f2!("op: нужен один из {list}", "op: one of {list} is needed"));
    };
    let acc = match google::find_account(cfg, &s(req, "account"), Some(info.svc)) {
        Ok(a) => a,
        Err(e) => return fail(e),
    };
    let item = google::gate_item(&acc, info.gate);
    if let Err(e) = host.gate(agent, &item) {
        host.audit(info.ev, &acc.email, false, &format!("{tool} {op}: {}", t2("закрыто выдачей", "closed by the grant")));
        return fail(f2!("{e} — нужен пункт выдачи «{item}»", "{e} — the grant item \"{item}\" is needed"));
    }
    if tool == "gmail" && op.starts_with("filter") && !acc.has_filters() {
        return fail(f2!("у входа {} нет разрешения на фильтры Gmail — войдите заново в «Связи»",
                        "the sign-in for {} has no Gmail filter permission — sign in again in Communication", acc.email));
    }
    let keys = Keys(host);
    let api = match Api::new(host.transport(), &keys, acc.clone(), cfg) {
        Ok(a) => a,
        Err(e) => return fail(e),
    };
    // Подтверждение: текст собирает сама операция (ей видно, что уйдёт).
    let ask = |text: String| -> Result<(), String> {
        if host.confirm(agent, &text) {
            Ok(())
        } else {
            Err(t2("владелец не подтвердил", "the owner did not confirm").into())
        }
    };
    let r = run(tool, &op, req, &api, &ask);
    match r {
        Ok(d) => {
            host.audit(info.ev, &acc.email, true, &short(&format!("{tool} {op}: {}", d.detail), 300));
            let mut out = d.out;
            out["ok"] = json!(true);
            out["account"] = json!(acc.email);
            out
        }
        Err(e) => {
            host.audit(info.ev, &acc.email, false, &short(&format!("{tool} {op}: {e}"), 300));
            fail(e)
        }
    }
}

type Ask<'a> = &'a dyn Fn(String) -> Result<(), String>;

fn run(tool: &str, op: &str, req: &Value, api: &Api, ask: Ask) -> Result<Done, String> {
    match tool {
        "gmail" => gmail(op, req, api, ask),
        "drive" => drive(op, req, api, ask),
        "docs" => docs(op, req, api),
        "sheets" => sheets(op, req, api),
        "calendar" => calendar(op, req, api, ask),
        _ => Err(format!("op: {tool}")),
    }
}

// ───────────────────────────── Gmail ─────────────────────────────

fn unescape(s: &str) -> String {
    s.replace("&#39;", "'").replace("&quot;", "\"").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

/// Строка поиска из ответа messages.get(format=metadata).
pub fn header_row(m: &Value) -> Value {
    let hs = m.pointer("/payload/headers").and_then(Value::as_array).cloned().unwrap_or_default();
    let h = |n: &str| hs.iter().find(|x| x["name"].as_str().is_some_and(|k| k.eq_ignore_ascii_case(n)))
        .and_then(|x| x["value"].as_str()).unwrap_or("").to_string();
    let labels: Vec<String> = m["labelIds"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
    json!({
        "id": m["id"], "thread_id": m["threadId"],
        "from": h("From"), "to": h("To"), "subject": h("Subject"), "date": h("Date"),
        "unread": labels.iter().any(|l| l == "UNREAD"),
        "labels": labels,
        "snippet": unescape(m["snippet"].as_str().unwrap_or("")),
    })
}

pub fn search_url(q: &str, n: u64, page: &str) -> String {
    let mut u = format!("{GMAIL}/messages?maxResults={n}");
    if !q.is_empty() {
        u.push_str(&format!("&q={}", enc(q)));
    }
    if !page.is_empty() {
        u.push_str(&format!("&pageToken={}", enc(page)));
    }
    u
}

pub fn meta_url(id: &str) -> String {
    format!("{GMAIL}/messages/{}?format=metadata&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Subject&metadataHeaders=Date", enc(id))
}

/// Письмо целиком (format=raw) → заголовки, текст, вложения (имя и размер).
pub fn read_raw(m: &Value) -> Result<Value, String> {
    let raw = m["raw"].as_str().and_then(google::b64url_decode)
        .ok_or_else(|| t2("Google отдал письмо без содержимого", "Google returned the message without its content").to_string())?;
    let l = crate::mail::render(0, &raw, false);
    Ok(json!({
        "id": m["id"], "thread_id": m["threadId"], "labels": m["labelIds"],
        "from": l.from, "to": l.to, "cc": l.cc, "subject": l.subject, "date": l.date,
        "message_id": l.message_id, "text": l.text, "truncated": l.truncated, "attachments": l.attachments,
    }))
}

/// Метки по именам или id. Системные (INBOX, UNREAD, STARRED…) — как есть.
pub fn resolve_labels(all: &Value, names: &[String]) -> Result<Vec<String>, String> {
    let list = all["labels"].as_array().cloned().unwrap_or_default();
    names.iter().map(|n| {
        list.iter().find(|l| l["id"].as_str() == Some(n.as_str())
                || l["name"].as_str().is_some_and(|x| x.to_lowercase() == n.to_lowercase()))
            .and_then(|l| l["id"].as_str().map(str::to_string))
            .ok_or_else(|| f2!("метки «{n}» нет — заведите её op=label_create", "there is no label \"{n}\" — create it with op=label_create"))
    }).collect()
}

fn label_names(all: &Value, ids: &Value) -> Vec<String> {
    let list = all["labels"].as_array().cloned().unwrap_or_default();
    ids.as_array().map(|a| a.iter().filter_map(Value::as_str).map(|id| {
        list.iter().find(|l| l["id"].as_str() == Some(id)).and_then(|l| l["name"].as_str()).unwrap_or(id).to_string()
    }).collect()).unwrap_or_default()
}

fn gmail_account(acc: &Account) -> crate::mail::Account {
    crate::mail::Account { id: acc.email.clone(), email: acc.email.clone(), ..Default::default() }
}

fn draft_of(req: &Value) -> crate::mail::Draft {
    crate::mail::Draft { to: s(req, "to"), cc: s(req, "cc"), subject: s(req, "subject"),
        text: req.get("text").and_then(Value::as_str).unwrap_or("").to_string() }
}

pub fn send_preview(acc: &Account, d: &crate::mail::Draft, x: &crate::mail::Extra) -> String {
    crate::mail::send_preview_rich(&gmail_account(acc), d, x)
}

/// Хвост строки журнала: имена вложений (без содержимого).
fn files_tail(x: &crate::mail::Extra) -> String {
    if x.files.is_empty() { String::new() } else { format!(" + {}", crate::mail::files_words(&x.files, 240, false)) }
}

/// Письмо через Gmail API: загрузка message/rfc822 (до 35 МБ, без base64).
pub fn send_raw(api: &Api, raw: Vec<u8>) -> Result<Value, String> {
    let r = api.call("POST", &format!("{GMAIL_UP}/messages/send?uploadType=media"),
        Body::Bytes { ctype: "message/rfc822".into(), data: raw }, Some(Service::Gmail))?;
    Ok(r.json())
}

/// Условия и действия фильтра Gmail. Пересылки нет намеренно: фильтр,
/// который тихо уводит почту наружу, агенту заводить незачем.
pub fn filter_body(f: &Value, labels: &Value) -> Result<Value, String> {
    let g = |k: &str| f.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
    let mut crit = serde_json::Map::new();
    for (k, api_k) in [("from", "from"), ("to", "to"), ("subject", "subject"), ("query", "query"), ("negated_query", "negatedQuery")] {
        if !g(k).is_empty() {
            crit.insert(api_k.into(), json!(g(k)));
        }
    }
    if f.get("has_attachment").and_then(Value::as_bool) == Some(true) {
        crit.insert("hasAttachment".into(), json!(true));
    }
    if crit.is_empty() {
        return Err(t2("у фильтра нет условия: from, to, subject или query", "the filter has no condition: from, to, subject or query").into());
    }
    let flag = |k: &str| f.get(k).and_then(Value::as_bool) == Some(true);
    let mut add = resolve_labels(labels, &str_list(f, "add_labels"))?;
    let mut remove = resolve_labels(labels, &str_list(f, "remove_labels"))?;
    if flag("archive") { remove.push("INBOX".into()); }
    if flag("mark_read") { remove.push("UNREAD".into()); }
    if flag("star") { add.push("STARRED".into()); }
    if flag("important") { add.push("IMPORTANT".into()); }
    if flag("trash") { add.push("TRASH".into()); }
    if f.get("forward").is_some() {
        return Err(t2("пересылку фильтром xFloat не заводит", "xFloat does not create forwarding filters").into());
    }
    if add.is_empty() && remove.is_empty() {
        return Err(t2("у фильтра нет действия: метки, archive, mark_read, star или trash",
                      "the filter has no action: labels, archive, mark_read, star or trash").into());
    }
    let mut action = serde_json::Map::new();
    if !add.is_empty() { action.insert("addLabelIds".into(), json!(add)); }
    if !remove.is_empty() { action.insert("removeLabelIds".into(), json!(remove)); }
    Ok(json!({"criteria": crit, "action": action}))
}

fn filter_words(f: &Value, labels: &Value) -> String {
    let c = &f["criteria"];
    let a = &f["action"];
    let crit: Vec<String> = c.as_object().map(|m| m.iter().map(|(k, v)| format!("{k}: {}", v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()))).collect()).unwrap_or_default();
    let add = label_names(labels, &a["addLabelIds"]);
    let rm = label_names(labels, &a["removeLabelIds"]);
    let mut s = crit.join(", ");
    if !add.is_empty() { s.push_str(&f2!(" → добавить: {}", " → add: {}", add.join(", "))); }
    if !rm.is_empty() { s.push_str(&f2!(" → снять: {}", " → remove: {}", rm.join(", "))); }
    s
}

fn gmail(op: &str, req: &Value, api: &Api, ask: Ask) -> Result<Done, String> {
    let acc = &api.acc;
    let gm = Service::Gmail;
    match op {
        "search" => {
            let q = s(req, "query");
            let n = limit(req, 20, 50);
            let v = api.json("GET", &search_url(&q, n, &s(req, "page_token")), None, gm)?;
            let ids: Vec<String> = v["messages"].as_array().map(|a| a.iter().filter_map(|m| m["id"].as_str().map(str::to_string)).collect()).unwrap_or_default();
            let rows: Vec<Value> = api.get_many(&ids.iter().map(|i| meta_url(i)).collect::<Vec<_>>(), gm)?.iter().map(header_row).collect();
            let n = rows.len();
            done(json!({"messages": rows, "next_page_token": v["nextPageToken"], "estimate": v["resultSizeEstimate"]}),
                format!("«{}» → {n}", short(&q, 80)))
        }
        "read" => {
            let id = id_ok(&s(req, "id"))?;
            let m = api.json("GET", &format!("{GMAIL}/messages/{}?format=raw", enc(&id)), None, gm)?;
            let out = read_raw(&m)?;
            let subj = out["subject"].as_str().unwrap_or("").to_string();
            done(out, format!("{id} «{}»", short(&subj, 80)))
        }
        "labels" => {
            let v = api.json("GET", &format!("{GMAIL}/labels"), None, gm)?;
            let list: Vec<Value> = v["labels"].as_array().cloned().unwrap_or_default().iter()
                .map(|l| json!({"id": l["id"], "name": l["name"], "type": l["type"]})).collect();
            let n = list.len();
            done(json!({"labels": list}), format!("{n}"))
        }
        "label_create" => {
            let name = s(req, "name");
            if name.is_empty() || name.len() > 225 {
                return Err(t2("нужно name — имя метки (вложенная — через «/»)", "name is needed — the label name (nested with “/”)").into());
            }
            let v = api.json("POST", &format!("{GMAIL}/labels"),
                Some(json!({"name": name, "labelListVisibility": "labelShow", "messageListVisibility": "show"})), gm)?;
            done(json!({"id": v["id"], "name": v["name"]}), format!("«{name}»"))
        }
        "modify" => {
            let ids = str_list(req, "ids");
            if ids.is_empty() || ids.len() > 500 {
                return Err(t2("ids — от 1 до 500 id писем из search", "ids must list 1..500 message ids from search").into());
            }
            let add_n = str_list(req, "add");
            let mut rm_n = str_list(req, "remove");
            if req.get("archive").and_then(Value::as_bool) == Some(true) {
                rm_n.push("INBOX".into());
            }
            if add_n.iter().chain(rm_n.iter()).any(|x| x.eq_ignore_ascii_case("TRASH") || x.eq_ignore_ascii_case("SPAM")) {
                return Err(t2("в корзину — op=trash; спам меткой не ставится", "to the trash — op=trash; spam is not set as a label").into());
            }
            if add_n.is_empty() && rm_n.is_empty() {
                return Err(t2("нечего менять: add, remove или archive", "nothing to change: add, remove or archive").into());
            }
            let labels = api.json("GET", &format!("{GMAIL}/labels"), None, gm)?;
            let add = resolve_labels(&labels, &add_n)?;
            let rm = resolve_labels(&labels, &rm_n)?;
            for id in &ids {
                id_ok(id)?;
            }
            api.call("POST", &format!("{GMAIL}/messages/batchModify"),
                Body::Json(json!({"ids": ids, "addLabelIds": add, "removeLabelIds": rm}).to_string()), Some(gm))?;
            done(json!({"modified": ids.len()}), format!("{}: +[{}] −[{}]", ids.len(), add_n.join(", "), rm_n.join(", ")))
        }
        "trash" => {
            let ids = str_list(req, "ids");
            if ids.is_empty() || ids.len() > 100 {
                return Err(t2("ids — от 1 до 100 id писем из search", "ids must list 1..100 message ids from search").into());
            }
            for id in &ids {
                id_ok(id)?;
            }
            let heads = api.get_many(&ids.iter().take(5).map(|i| meta_url(i)).collect::<Vec<_>>(), gm)?;
            let subj: Vec<String> = heads.iter().map(|m| format!("• {}", short(header_row(m)["subject"].as_str().unwrap_or(""), 80))).collect();
            ask(f2!("Убрать в корзину писем: {} ({})\n{}", "Move {} messages to the trash ({})\n{}", ids.len(), acc.email, subj.join("\n")))?;
            let mut n = 0;
            for id in &ids {
                api.call("POST", &format!("{GMAIL}/messages/{}/trash", enc(id)), Body::None, Some(gm))?;
                n += 1;
            }
            done(json!({"trashed": n}), format!("{n}"))
        }
        "draft" => {
            let mut d = draft_of(req);
            let x = crate::mail::extra_of(req, &mut d)?;
            let msg = crate::mail::compose_all(&gmail_account(acc), &d, false, x.html.as_ref(), &x.files())
                .map_err(|e| format!("{e:#}"))?;
            let raw = msg.formatted();
            let thread = s(req, "thread_id");
            let v = if x.files.is_empty() {
                use base64::Engine;
                let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw);
                let mut m = json!({"raw": b});
                if !thread.is_empty() {
                    m["threadId"] = json!(thread);
                }
                api.json("POST", &format!("{GMAIL}/drafts"), Some(json!({"message": m})), gm)?
            } else if thread.is_empty() {
                // С вложениями — загрузкой message/rfc822, как отправка.
                api.call("POST", &format!("{GMAIL_UP}/drafts?uploadType=media"),
                    Body::Bytes { ctype: "message/rfc822".into(), data: raw }, Some(gm))?.json()
            } else {
                // В переписку: описание (threadId) и письмо одной составной загрузкой.
                let (ctype, body) = multipart(&json!({"message": {"threadId": thread}}), "message/rfc822", &raw);
                api.call("POST", &format!("{GMAIL_UP}/drafts?uploadType=multipart"),
                    Body::Bytes { ctype, data: body }, Some(gm))?.json()
            };
            done(json!({"draft_id": v["id"], "message_id": v.pointer("/message/id"), "attachments": x.files.len()}),
                format!("→ {} «{}»{}", short(&d.to, 120), short(&d.subject, 80), files_tail(&x)))
        }
        "send" => {
            let mut d = draft_of(req);
            let x = crate::mail::extra_of(req, &mut d)?;
            let msg = crate::mail::compose_all(&gmail_account(acc), &d, true, x.html.as_ref(), &x.files())
                .map_err(|e| format!("{e:#}"))?;
            ask(send_preview(acc, &d, &x))?;
            let v = send_raw(api, msg.formatted())?;
            done(json!({"id": v["id"], "thread_id": v["threadId"]}),
                format!("→ {} «{}»{}", short(&d.to, 120), short(&d.subject, 80), files_tail(&x)))
        }
        "filters" => {
            let labels = api.json("GET", &format!("{GMAIL}/labels"), None, gm)?;
            let v = api.json("GET", &format!("{GMAIL}/settings/filters"), None, gm)?;
            let list: Vec<Value> = v["filter"].as_array().cloned().unwrap_or_default().iter()
                .map(|f| json!({"id": f["id"], "criteria": f["criteria"], "action": f["action"], "words": filter_words(f, &labels)})).collect();
            let n = list.len();
            done(json!({"filters": list}), format!("{n}"))
        }
        "filter_create" => {
            let labels = api.json("GET", &format!("{GMAIL}/labels"), None, gm)?;
            let body = filter_body(req.get("filter").unwrap_or(&Value::Null), &labels)?;
            let words = filter_words(&body, &labels);
            ask(f2!("Новый фильтр Gmail ({}):\n{}", "New Gmail filter ({}):\n{}", acc.email, words))?;
            let v = api.json("POST", &format!("{GMAIL}/settings/filters"), Some(body), gm)?;
            done(json!({"id": v["id"]}), words)
        }
        "filter_delete" => {
            let id = id_ok(&s(req, "id"))?;
            let labels = api.json("GET", &format!("{GMAIL}/labels"), None, gm)?;
            let f = api.json("GET", &format!("{GMAIL}/settings/filters/{}", enc(&id)), None, gm)?;
            let words = filter_words(&f, &labels);
            ask(f2!("Убрать фильтр Gmail ({}):\n{}", "Remove the Gmail filter ({}):\n{}", acc.email, words))?;
            api.call("DELETE", &format!("{GMAIL}/settings/filters/{}", enc(&id)), Body::None, Some(gm))?;
            done(json!({"deleted": id}), words)
        }
        _ => Err(format!("op: {op}")),
    }
}

// ───────────────────────────── Диск ─────────────────────────────

const FILE_FIELDS: &str = "id,name,mimeType,size,modifiedTime,parents,webViewLink,trashed";

pub fn list_url(q: &str, folder: &str, n: u64, page: &str) -> String {
    let mut parts = Vec::new();
    if !folder.is_empty() {
        parts.push(format!("'{}' in parents", folder.replace('\\', "\\\\").replace('\'', "\\'")));
    }
    if !q.is_empty() {
        parts.push(format!("({q})"));
    }
    if !q.contains("trashed") {
        parts.push("trashed = false".into());
    }
    let query = parts.join(" and ");
    let mut u = format!("{DRIVE}/files?pageSize={n}&q={}&fields={}&supportsAllDrives=true&includeItemsFromAllDrives=true",
        enc(&query), enc(&format!("nextPageToken,files({FILE_FIELDS})")));
    // Сортировка с полнотекстовым поиском у Диска не работает.
    if !q.contains("fullText") {
        u.push_str("&orderBy=");
        u.push_str(&enc("folder,modifiedTime desc"));
    }
    if !page.is_empty() {
        u.push_str(&format!("&pageToken={}", enc(page)));
    }
    u
}

/// Во что выгружать файлы Google: документ — текст, таблица — CSV,
/// презентация — текст. `want` — желаемый формат (md, html, pdf, docx…).
pub fn export_mime(mime: &str, want: &str) -> Option<&'static str> {
    let want = want.trim().trim_start_matches('.').to_lowercase();
    let by_want = match want.as_str() {
        "txt" | "text" => Some("text/plain"),
        "md" | "markdown" => Some("text/markdown"),
        "html" => Some("text/html"),
        "pdf" => Some("application/pdf"),
        "docx" => Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        "xlsx" => Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "pptx" => Some("application/vnd.openxmlformats-officedocument.presentationml.presentation"),
        "csv" => Some("text/csv"),
        "png" => Some("image/png"),
        _ => None,
    };
    match mime {
        "application/vnd.google-apps.document" => by_want.or(Some("text/plain")),
        "application/vnd.google-apps.spreadsheet" => by_want.or(Some("text/csv")),
        "application/vnd.google-apps.presentation" => by_want.or(Some("text/plain")),
        "application/vnd.google-apps.drawing" => by_want.or(Some("image/png")),
        _ => None,
    }
}

pub fn is_text(ctype: &str) -> bool {
    let c = ctype.to_lowercase();
    c.starts_with("text/") || c.contains("json") || c.contains("xml") || c.contains("csv") || c.contains("javascript")
}

/// Тело multipart/related для загрузки: метаданные JSON и сам файл.
pub fn multipart(meta: &Value, mime: &str, data: &[u8]) -> (String, Vec<u8>) {
    let b = format!("xfloat{:016x}", rand::random::<u64>());
    let mut out = Vec::with_capacity(data.len() + 512);
    out.extend_from_slice(format!("--{b}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{meta}\r\n--{b}\r\nContent-Type: {mime}\r\n\r\n").as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
    (format!("multipart/related; boundary={b}"), out)
}

fn file_row(f: &Value) -> Value {
    json!({"id": f["id"], "name": f["name"], "mime": f["mimeType"], "size": f["size"],
           "modified": f["modifiedTime"], "parents": f["parents"], "link": f["webViewLink"],
           "folder": f["mimeType"] == FOLDER_MIME, "trashed": f["trashed"]})
}

fn file_meta(api: &Api, id: &str) -> Result<Value, String> {
    api.json("GET", &format!("{DRIVE}/files/{}?supportsAllDrives=true&fields={}", enc(id),
        enc("id,name,mimeType,size,modifiedTime,createdTime,parents,owners(emailAddress,displayName),webViewLink,shared,description,trashed")),
        None, Service::Drive)
}

fn upload_data(req: &Value) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let data = if let Some(t) = req.get("content").and_then(Value::as_str) {
        t.as_bytes().to_vec()
    } else if let Some(b) = req.get("data_b64").and_then(Value::as_str) {
        base64::engine::general_purpose::STANDARD.decode(b)
            .map_err(|_| t2("data_b64 не разобрать", "data_b64 cannot be decoded").to_string())?
    } else {
        return Err(t2("нужно content (текст) или path (файл)", "content (text) or path (a file) is needed").into());
    };
    if data.len() > FILE_CAP {
        return Err(t2("файл больше 25 МБ", "the file is over 25 MB").into());
    }
    Ok(data)
}

/// Тип файла по расширению — для загрузки на Диск и для вложений писем.
pub(crate) fn mime_by_name(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or("").to_lowercase().as_str() {
        "txt" | "log" => "text/plain",
        "md" => "text/markdown",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "json" => "application/json",
        "xml" => "application/xml",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "zip" => "application/zip",
        "7z" => "application/x-7z-compressed",
        "rtf" => "application/rtf",
        "doc" => "application/msword",
        "xls" => "application/vnd.ms-excel",
        "ppt" => "application/vnd.ms-powerpoint",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        _ => "application/octet-stream",
    }
}

fn drive(op: &str, req: &Value, api: &Api, ask: Ask) -> Result<Done, String> {
    let dv = Service::Drive;
    match op {
        "list" => {
            let q = s(req, "query");
            let folder = if s(req, "folder").is_empty() { String::new() } else { id_ok(&s(req, "folder"))? };
            let v = api.json("GET", &list_url(&q, &folder, limit(req, 30, 100), &s(req, "page_token")), None, dv)?;
            let files: Vec<Value> = v["files"].as_array().cloned().unwrap_or_default().iter().map(file_row).collect();
            let n = files.len();
            done(json!({"files": files, "next_page_token": v["nextPageToken"]}),
                format!("{} {} → {n}", folder, short(&q, 80)))
        }
        "get" => {
            let id = id_ok(&s(req, "id"))?;
            let f = file_meta(api, &id)?;
            let name = f["name"].as_str().unwrap_or("").to_string();
            done(json!({"file": f}), format!("{id} «{name}»"))
        }
        "permissions" => {
            let id = id_ok(&s(req, "id"))?;
            let v = api.json("GET", &format!("{DRIVE}/files/{}/permissions?supportsAllDrives=true&fields={}", enc(&id),
                enc("permissions(id,type,role,emailAddress,domain,displayName)")), None, dv)?;
            done(json!({"permissions": v["permissions"]}), id)
        }
        "export" => {
            let id = id_ok(&s(req, "id"))?;
            let f = file_meta(api, &id)?;
            let mime = f["mimeType"].as_str().unwrap_or("").to_string();
            let name = f["name"].as_str().unwrap_or("").to_string();
            let want = s(req, "format");
            let url = if mime.starts_with("application/vnd.google-apps.") {
                if mime == FOLDER_MIME {
                    return Err(t2("это папка — её содержимое: op=list с folder", "this is a folder — list it with op=list and folder").into());
                }
                let to = export_mime(&mime, &want).ok_or_else(|| f2!("файл вида {mime} не выгружается", "a {mime} file cannot be exported"))?;
                format!("{DRIVE}/files/{}/export?mimeType={}", enc(&id), enc(to))
            } else {
                if f["size"].as_str().and_then(|x| x.parse::<usize>().ok()).unwrap_or(0) > FILE_CAP {
                    return Err(t2("файл больше 25 МБ — откройте его в браузере", "the file is over 25 MB — open it in a browser").into());
                }
                format!("{DRIVE}/files/{}?alt=media&supportsAllDrives=true", enc(&id))
            };
            let r = api.call("GET", &url, Body::None, Some(dv))?;
            let save = req.get("save").and_then(Value::as_bool) == Some(true);
            let mut out = json!({"name": name, "mime": r.ctype, "size": r.body.len()});
            if is_text(&r.ctype) {
                let text = String::from_utf8_lossy(&r.body).to_string();
                let (t, cut) = crate::mail::cap_text(&text, TEXT_CAP);
                out["text"] = json!(t);
                out["truncated"] = json!(cut);
            } else if !save {
                return Err(f2!("файл двоичный ({}) — укажи save_to, куда сохранить", "the file is binary ({}) — give save_to to store it", r.ctype));
            }
            if save {
                use base64::Engine;
                out["data_b64"] = json!(base64::engine::general_purpose::STANDARD.encode(&r.body));
            }
            done(out, format!("{id} «{name}» {} Б", r.body.len()))
        }
        "upload" => {
            let name: String = s(req, "name").chars().filter(|c| !c.is_control()).take(250).collect();
            if name.is_empty() {
                return Err(t2("нужно name — имя файла на Диске", "name is needed — the file name on Drive").into());
            }
            let data = upload_data(req)?;
            let mime = if s(req, "mime").is_empty() { mime_by_name(&name).to_string() } else { s(req, "mime") };
            let mut meta = json!({"name": name});
            if !s(req, "folder").is_empty() {
                meta["parents"] = json!([id_ok(&s(req, "folder"))?]);
            }
            // as_google: текст — Документом, CSV — Таблицей.
            if req.get("as_google").and_then(Value::as_bool) == Some(true) {
                meta["mimeType"] = json!(match mime.as_str() {
                    "text/csv" => "application/vnd.google-apps.spreadsheet",
                    _ => "application/vnd.google-apps.document",
                });
            }
            let (ctype, body) = multipart(&meta, &mime, &data);
            let r = api.call("POST", &format!("{DRIVE_UP}/files?uploadType=multipart&supportsAllDrives=true&fields={}",
                enc("id,name,mimeType,webViewLink")), Body::Bytes { ctype, data: body }, Some(dv))?;
            let v = r.json();
            done(json!({"file": file_row(&v)}), format!("«{name}» {} Б", data.len()))
        }
        "mkdir" => {
            let name = s(req, "name");
            if name.is_empty() {
                return Err(t2("нужно name — имя папки", "name is needed — the folder name").into());
            }
            let mut meta = json!({"name": name, "mimeType": FOLDER_MIME});
            if !s(req, "folder").is_empty() {
                meta["parents"] = json!([id_ok(&s(req, "folder"))?]);
            }
            let v = api.json("POST", &format!("{DRIVE}/files?supportsAllDrives=true&fields={}", enc("id,name,webViewLink")), Some(meta), dv)?;
            done(json!({"folder": file_row(&v)}), format!("«{name}»"))
        }
        "move" => {
            let id = id_ok(&s(req, "id"))?;
            let to = if s(req, "to").is_empty() { String::new() } else { id_ok(&s(req, "to"))? };
            let name = s(req, "name");
            if to.is_empty() && name.is_empty() {
                return Err(t2("нужно to (папка) или name (новое имя)", "to (a folder) or name (a new name) is needed").into());
            }
            let mut url = format!("{DRIVE}/files/{}?supportsAllDrives=true&fields={}", enc(&id), enc("id,name,parents,webViewLink"));
            if !to.is_empty() {
                let f = file_meta(api, &id)?;
                let old: Vec<String> = f["parents"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
                url.push_str(&format!("&addParents={}", enc(&to)));
                if !old.is_empty() {
                    url.push_str(&format!("&removeParents={}", enc(&old.join(","))));
                }
            }
            let body = if name.is_empty() { json!({}) } else { json!({"name": name}) };
            let v = api.json("PATCH", &url, Some(body), dv)?;
            done(json!({"file": file_row(&v)}), format!("{id} → {to} {name}"))
        }
        "share" => {
            let id = id_ok(&s(req, "id"))?;
            let role = if s(req, "role").is_empty() { "reader".to_string() } else { s(req, "role") };
            if !matches!(role.as_str(), "reader" | "commenter" | "writer") {
                return Err(t2("role — reader, commenter или writer (владельца xFloat не передаёт)",
                              "role is reader, commenter or writer (xFloat does not transfer ownership)").into());
            }
            let anyone = req.get("anyone").and_then(Value::as_bool) == Some(true);
            let email = s(req, "email");
            if !anyone && (email.is_empty() || !email.contains('@') || email.contains(char::is_whitespace)) {
                return Err(t2("нужен email человека (или anyone=true — всем по ссылке)", "a person's email is needed (or anyone=true — anyone with the link)").into());
            }
            let f = file_meta(api, &id)?;
            let name = f["name"].as_str().unwrap_or("").to_string();
            let who = if anyone { t2("всем, у кого есть ссылка", "anyone with the link").to_string() } else { email.clone() };
            ask(f2!("Открыть доступ к «{}» на Диске ({}): {} — {}", "Share “{}” on Drive ({}): {} — {}",
                name, api.acc.email, who, role))?;
            let notify = req.get("notify").and_then(Value::as_bool).unwrap_or(true);
            let (body, url) = if anyone {
                (json!({"type": "anyone", "role": role}),
                 format!("{DRIVE}/files/{}/permissions?supportsAllDrives=true", enc(&id)))
            } else {
                (json!({"type": "user", "role": role, "emailAddress": email}),
                 format!("{DRIVE}/files/{}/permissions?supportsAllDrives=true&sendNotificationEmail={notify}", enc(&id)))
            };
            let v = api.json("POST", &url, Some(body), dv)?;
            done(json!({"permission_id": v["id"], "link": f["webViewLink"]}), format!("«{name}» → {who} ({role})"))
        }
        "unshare" => {
            let id = id_ok(&s(req, "id"))?;
            let pid = s(req, "permission_id");
            if pid.is_empty() || !pid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                return Err(t2("нужен permission_id из op=permissions", "permission_id from op=permissions is needed").into());
            }
            let f = file_meta(api, &id)?;
            let name = f["name"].as_str().unwrap_or("").to_string();
            ask(f2!("Закрыть доступ {} к «{}» на Диске ({})", "Remove access {} to “{}” on Drive ({})", pid, name, api.acc.email))?;
            api.call("DELETE", &format!("{DRIVE}/files/{}/permissions/{}?supportsAllDrives=true", enc(&id), enc(&pid)), Body::None, Some(dv))?;
            done(json!({"removed": pid}), format!("«{name}» − {pid}"))
        }
        "trash" => {
            let id = id_ok(&s(req, "id"))?;
            let f = file_meta(api, &id)?;
            let name = f["name"].as_str().unwrap_or("").to_string();
            ask(f2!("Убрать в корзину Диска «{}» ({})", "Move “{}” to the Drive trash ({})", name, api.acc.email))?;
            api.json("PATCH", &format!("{DRIVE}/files/{}?supportsAllDrives=true", enc(&id)), Some(json!({"trashed": true})), dv)?;
            done(json!({"trashed": id}), format!("«{name}»"))
        }
        _ => Err(format!("op: {op}")),
    }
}

// ───────────────────────────── Документы ─────────────────────────────

/// Документ Google → обычный текст: абзацы, таблицы строками «a | b».
pub fn doc_text(doc: &Value) -> String {
    fn walk(content: &Value, out: &mut String) {
        for el in content.as_array().into_iter().flatten() {
            if let Some(p) = el.get("paragraph") {
                for e in p["elements"].as_array().into_iter().flatten() {
                    if let Some(t) = e.pointer("/textRun/content").and_then(Value::as_str) {
                        out.push_str(t);
                    }
                }
            } else if let Some(t) = el.get("table") {
                for row in t["tableRows"].as_array().into_iter().flatten() {
                    let cells: Vec<String> = row["tableCells"].as_array().into_iter().flatten().map(|c| {
                        let mut s = String::new();
                        walk(&c["content"], &mut s);
                        s.trim().replace('\n', " ")
                    }).collect();
                    out.push_str(&cells.join(" | "));
                    out.push('\n');
                }
            } else if let Some(t) = el.get("tableOfContents") {
                walk(&t["content"], out);
            }
        }
    }
    let mut out = String::new();
    walk(doc.pointer("/body/content").unwrap_or(&Value::Null), &mut out);
    out
}

fn doc_url(id: &str) -> String {
    format!("https://docs.google.com/document/d/{id}/edit")
}

fn docs(op: &str, req: &Value, api: &Api) -> Result<Done, String> {
    let ds = Service::Docs;
    let text = req.get("text").and_then(Value::as_str).unwrap_or("").to_string();
    match op {
        "read" => {
            let id = id_ok(&s(req, "id"))?;
            let d = api.json("GET", &format!("{DOCS}/{}", enc(&id)), None, ds)?;
            let (t, cut) = crate::mail::cap_text(&doc_text(&d), TEXT_CAP);
            let title = d["title"].as_str().unwrap_or("").to_string();
            done(json!({"id": id, "title": title, "text": t, "truncated": cut, "link": doc_url(&id)}), format!("{id} «{title}»"))
        }
        "create" => {
            let title = s(req, "title");
            if title.is_empty() {
                return Err(t2("нужно title — название документа", "title is needed — the document title").into());
            }
            let d = api.json("POST", DOCS, Some(json!({"title": title})), ds)?;
            let id = d["documentId"].as_str().unwrap_or("").to_string();
            if !text.is_empty() {
                api.json("POST", &format!("{DOCS}/{}:batchUpdate", enc(&id)),
                    Some(json!({"requests": [{"insertText": {"location": {"index": 1}, "text": text}}]})), ds)?;
            }
            done(json!({"id": id, "title": title, "link": doc_url(&id)}), format!("«{title}»"))
        }
        "append" => {
            let id = id_ok(&s(req, "id"))?;
            if text.is_empty() {
                return Err(t2("нужно text — что дописать", "text is needed — what to append").into());
            }
            api.json("POST", &format!("{DOCS}/{}:batchUpdate", enc(&id)),
                Some(json!({"requests": [{"insertText": {"endOfSegmentLocation": {}, "text": text}}]})), ds)?;
            done(json!({"id": id, "appended": text.chars().count()}), format!("{id} +{} зн.", text.chars().count()))
        }
        "replace" => {
            let id = id_ok(&s(req, "id"))?;
            let find = req.get("find").and_then(Value::as_str).unwrap_or("").to_string();
            if find.is_empty() {
                return Err(t2("нужно find — что заменить", "find is needed — what to replace").into());
            }
            let with = req.get("replace").and_then(Value::as_str).unwrap_or("");
            let mc = req.get("match_case").and_then(Value::as_bool).unwrap_or(true);
            let v = api.json("POST", &format!("{DOCS}/{}:batchUpdate", enc(&id)),
                Some(json!({"requests": [{"replaceAllText": {"containsText": {"text": find, "matchCase": mc}, "replaceText": with}}]})), ds)?;
            let n = v.pointer("/replies/0/replaceAllText/occurrencesChanged").and_then(Value::as_u64).unwrap_or(0);
            done(json!({"id": id, "replaced": n}), format!("{id}: {n}"))
        }
        _ => Err(format!("op: {op}")),
    }
}

// ───────────────────────────── Таблицы ─────────────────────────────

fn rows_of(req: &Value) -> Result<Value, String> {
    let rows = req.get("rows").cloned().unwrap_or(Value::Null);
    let ok = rows.as_array().is_some_and(|a| !a.is_empty() && a.len() <= 10_000 && a.iter().all(Value::is_array));
    if !ok {
        return Err(t2("rows — список строк, каждая строка — список ячеек", "rows is a list of rows, each a list of cells").into());
    }
    Ok(rows)
}

fn range_of(req: &Value) -> Result<String, String> {
    let r = s(req, "range");
    if r.is_empty() || r.len() > 200 {
        return Err(t2("нужен range, например «Лист1!A1:C20»", "range is needed, e.g. “Sheet1!A1:C20”").into());
    }
    Ok(r)
}

fn sheets(op: &str, req: &Value, api: &Api) -> Result<Done, String> {
    let ss = Service::Sheets;
    match op {
        "read" => {
            let id = id_ok(&s(req, "id"))?;
            if s(req, "range").is_empty() {
                let v = api.json("GET", &format!("{SHEETS}/{}?fields={}", enc(&id),
                    enc("properties.title,sheets.properties(sheetId,title,gridProperties(rowCount,columnCount))")), None, ss)?;
                let list: Vec<Value> = v["sheets"].as_array().cloned().unwrap_or_default().iter().map(|x| json!({
                    "title": x.pointer("/properties/title"), "rows": x.pointer("/properties/gridProperties/rowCount"),
                    "columns": x.pointer("/properties/gridProperties/columnCount")})).collect();
                let title = v.pointer("/properties/title").and_then(Value::as_str).unwrap_or("").to_string();
                return done(json!({"id": id, "title": title, "sheets": list}), format!("{id} «{title}»"));
            }
            let range = range_of(req)?;
            let v = api.json("GET", &format!("{SHEETS}/{}/values/{}?majorDimension=ROWS", enc(&id), enc(&range)), None, ss)?;
            let mut values = v["values"].as_array().cloned().unwrap_or_default();
            let cut = values.len() > 5000;
            values.truncate(5000);
            done(json!({"id": id, "range": v["range"], "values": values, "truncated": cut}), format!("{id} {range}"))
        }
        "append" => {
            let id = id_ok(&s(req, "id"))?;
            let range = range_of(req)?;
            let rows = rows_of(req)?;
            let n = rows.as_array().map(Vec::len).unwrap_or(0);
            let v = api.json("POST", &format!("{SHEETS}/{}/values/{}:append?valueInputOption=USER_ENTERED&insertDataOption=INSERT_ROWS",
                enc(&id), enc(&range)), Some(json!({"values": rows})), ss)?;
            done(json!({"id": id, "range": v.pointer("/updates/updatedRange"), "rows": v.pointer("/updates/updatedRows")}),
                format!("{id} {range} +{n}"))
        }
        "update" => {
            let id = id_ok(&s(req, "id"))?;
            let range = range_of(req)?;
            let rows = rows_of(req)?;
            let v = api.json("PUT", &format!("{SHEETS}/{}/values/{}?valueInputOption=USER_ENTERED", enc(&id), enc(&range)),
                Some(json!({"range": range, "majorDimension": "ROWS", "values": rows})), ss)?;
            done(json!({"id": id, "range": v["updatedRange"], "cells": v["updatedCells"]}), format!("{id} {range}"))
        }
        "create" => {
            let title = s(req, "title");
            if title.is_empty() {
                return Err(t2("нужно title — название таблицы", "title is needed — the spreadsheet title").into());
            }
            let v = api.json("POST", SHEETS, Some(json!({"properties": {"title": title}})), ss)?;
            done(json!({"id": v["spreadsheetId"], "link": v["spreadsheetUrl"]}), format!("«{title}»"))
        }
        _ => Err(format!("op: {op}")),
    }
}

// ───────────────────────────── Календарь ─────────────────────────────

/// Время события: «ГГГГ-ММ-ДД» — весь день; «ГГГГ-ММ-ДД ЧЧ:ММ[:СС][±ЧЧ:ММ|Z]».
/// Без смещения — в поясе календаря (`tz`).
pub fn when(x: &str, tz: &str) -> Result<Value, String> {
    let x = x.trim();
    let bad = || f2!("время «{x}» не разобрать: ГГГГ-ММ-ДД или ГГГГ-ММ-ДДTЧЧ:ММ", "time \"{x}\" cannot be parsed: YYYY-MM-DD or YYYY-MM-DDTHH:MM");
    let date_ok = |d: &str| d.len() == 10 && d.chars().enumerate().all(|(i, c)| if i == 4 || i == 7 { c == '-' } else { c.is_ascii_digit() });
    if date_ok(x) {
        return Ok(json!({"date": x}));
    }
    let t = x.replacen(' ', "T", 1);
    let (d, rest) = t.split_once('T').ok_or_else(bad)?;
    if !date_ok(d) {
        return Err(bad());
    }
    let (clock, off) = match rest.find(['Z', '+', '-']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let parts: Vec<&str> = clock.split(':').collect();
    if !(2..=3).contains(&parts.len()) || !parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_digit())) {
        return Err(bad());
    }
    let clock = if parts.len() == 2 { format!("{clock}:00") } else { clock.to_string() };
    if off.is_empty() {
        Ok(json!({"dateTime": format!("{d}T{clock}"), "timeZone": tz}))
    } else {
        Ok(json!({"dateTime": format!("{d}T{clock}{off}")}))
    }
}

/// «ГГГГ-ММ-ДД» по unix-секундам (UTC).
pub fn iso_day(secs: u64) -> String {
    let (y, m, d) = crate::pwlife::civil_from_days((secs / 86_400) as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

fn event_row(e: &Value) -> Value {
    let desc = e["description"].as_str().map(|d| short(d, 2000));
    json!({"id": e["id"], "summary": e["summary"], "start": e["start"], "end": e["end"],
           "location": e["location"], "description": desc, "status": e["status"], "link": e["htmlLink"],
           "attendees": e["attendees"].as_array().map(|a| a.iter().filter_map(|x| x["email"].as_str()).collect::<Vec<_>>())})
}

fn cal_id(req: &Value) -> String {
    let c = s(req, "calendar");
    if c.is_empty() { "primary".into() } else { c }
}

fn calendar(op: &str, req: &Value, api: &Api, ask: Ask) -> Result<Done, String> {
    let cs = Service::Calendar;
    match op {
        "calendars" => {
            let v = api.json("GET", &format!("{CAL}/users/me/calendarList?fields={}", enc("items(id,summary,primary,accessRole,timeZone)")), None, cs)?;
            let n = v["items"].as_array().map(Vec::len).unwrap_or(0);
            done(json!({"calendars": v["items"]}), format!("{n}"))
        }
        "list" => {
            let cal = cal_id(req);
            let tz = api.json("GET", &format!("{CAL}/calendars/{}?fields=timeZone", enc(&cal)), None, cs)?["timeZone"]
                .as_str().unwrap_or("UTC").to_string();
            let mut u = format!("{CAL}/calendars/{}/events?singleEvents=true&orderBy=startTime&maxResults={}", enc(&cal), limit(req, 25, 250));
            let rfc = |k: &str, def: Option<String>| -> Result<Option<String>, String> {
                let x = s(req, k);
                if x.is_empty() {
                    return Ok(def);
                }
                let w = when(&x, &tz)?;
                Ok(Some(match w.get("date").and_then(Value::as_str) {
                    Some(d) => format!("{d}T00:00:00Z"),
                    None => w["dateTime"].as_str().unwrap_or("").to_string() + if w.get("timeZone").is_some() { "Z" } else { "" },
                }))
            };
            let now = iso_day(google::now());
            if let Some(m) = rfc("from", Some(format!("{now}T00:00:00Z")))? {
                u.push_str(&format!("&timeMin={}", enc(&m)));
            }
            if let Some(m) = rfc("to", None)? {
                u.push_str(&format!("&timeMax={}", enc(&m)));
            }
            if !s(req, "query").is_empty() {
                u.push_str(&format!("&q={}", enc(&s(req, "query"))));
            }
            let v = api.json("GET", &u, None, cs)?;
            let ev: Vec<Value> = v["items"].as_array().cloned().unwrap_or_default().iter().map(event_row).collect();
            let n = ev.len();
            done(json!({"calendar": cal, "time_zone": tz, "events": ev}), format!("{cal} → {n}"))
        }
        "create" => {
            let cal = cal_id(req);
            let summary = s(req, "summary");
            if summary.is_empty() || s(req, "start").is_empty() || s(req, "end").is_empty() {
                return Err(t2("нужны summary, start и end", "summary, start and end are needed").into());
            }
            let tz = api.json("GET", &format!("{CAL}/calendars/{}?fields=timeZone", enc(&cal)), None, cs)?["timeZone"]
                .as_str().unwrap_or("UTC").to_string();
            let attendees = str_list(req, "attendees");
            for a in &attendees {
                if !a.contains('@') || a.contains(char::is_whitespace) {
                    return Err(f2!("адрес «{a}» не годится", "address \"{a}\" is not valid"));
                }
            }
            let mut body = json!({"summary": summary, "start": when(&s(req, "start"), &tz)?, "end": when(&s(req, "end"), &tz)?});
            for k in ["description", "location"] {
                if !s(req, k).is_empty() {
                    body[k] = json!(s(req, k));
                }
            }
            if !attendees.is_empty() {
                body["attendees"] = json!(attendees.iter().map(|a| json!({"email": a})).collect::<Vec<_>>());
                ask(f2!("Событие «{}» ({} — {}) с приглашением: {}\nGoogle разошлёт приглашения от {}",
                        "Event “{}” ({} — {}) inviting: {}\nGoogle will send invitations from {}",
                        summary, s(req, "start"), s(req, "end"), attendees.join(", "), api.acc.email))?;
            }
            let send = if attendees.is_empty() { "none" } else { "all" };
            let v = api.json("POST", &format!("{CAL}/calendars/{}/events?sendUpdates={send}", enc(&cal)), Some(body), cs)?;
            done(json!({"event": event_row(&v)}),
                format!("«{}» {}{}", short(&summary, 80), s(req, "start"),
                    if attendees.is_empty() { String::new() } else { format!(" → {}", attendees.join(", ")) }))
        }
        _ => Err(format!("op: {op}")),
    }
}

// ───────────────────────────── «Поделиться» через Gmail API ─────────────────────────────

pub fn share_check(cfg: &Config, key: &str, to: &str, agent: Option<&str>, gate: &dyn Fn(&str, &str) -> Result<(), String>)
    -> Result<Account, String> {
    let a = google::find_account(cfg, key, Some(Service::Gmail))?;
    let list = crate::mail::rcpts(to).map_err(|e| format!("{e:#}"))?;
    if list.len() != 1 {
        return Err(t2("нужен один адрес получателя", "exactly one recipient address is needed").into());
    }
    if let Some(ag) = agent {
        gate(ag, &google::gate_item(&a, "gmail#send"))?;
    }
    Ok(a)
}

/// Отправить письмо передачи через Gmail API. Ok — адрес, с которого ушло.
#[allow(clippy::too_many_arguments)]
pub fn share_send(host: &dyn Host, cfg: &Config, key: &str, to: &str, subject: &str, text: &str,
    html: Option<&crate::mail::HtmlBody>, attach: Option<(&str, &[u8])>, agent: Option<&str>) -> Result<String, String> {
    let a = share_check(cfg, key, to, agent, &|ag, it| host.gate(ag, it))?;
    let d = crate::mail::Draft { to: to.into(), cc: String::new(), subject: subject.into(), text: text.into() };
    let msg = crate::mail::compose_rich(&gmail_account(&a), &d, html, attach).map_err(|e| format!("{e:#}"))?;
    let keys = Keys(host);
    let api = Api::new(host.transport(), &keys, a.clone(), cfg)?;
    send_raw(&api, msg.formatted())?;
    Ok(a.email)
}

/// Каналы «gmail-api:<адрес>» для «Поделиться».
pub fn mail_channels(cfg: &Config) -> Vec<String> {
    cfg.accounts.iter().filter(|a| a.has(Service::Gmail)).map(|a| format!("gmail-api:{}", a.email)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::google::tests::{cfg, Fake, Keys as TKeys, TOKEN_OK};
    use std::cell::RefCell;

    struct H<'a> {
        f: &'a Fake,
        allow: Vec<String>,
        yes: bool,
        asked: RefCell<Vec<String>>,
        log: RefCell<Vec<(String, String, bool, String)>>,
    }

    impl<'a> H<'a> {
        fn new(f: &'a Fake, allow: &[&str], yes: bool) -> H<'a> {
            // Каждый случай — с чистой памятью токенов: иначе заготовленный
            // ответ «токен» ушёл бы вместо ответа API.
            for a in cfg().accounts {
                crate::google::forget(&a.email);
            }
            H { f, allow: allow.iter().map(|x| x.to_string()).collect(), yes, asked: RefCell::new(vec![]), log: RefCell::new(vec![]) }
        }
    }

    impl Host for H<'_> {
        fn secret(&self, record: &str) -> Result<Zeroizing<String>, String> {
            TKeys.secret(record)
        }
        fn transport(&self) -> &dyn Transport {
            self.f
        }
        fn gate(&self, _agent: &str, item: &str) -> Result<(), String> {
            let hit = self.allow.iter().any(|x| x == "*" || x == item
                || (x.ends_with("/*") && item.starts_with(&format!("{}/", x.trim_end_matches("/*")))));
            if hit { Ok(()) } else { Err(format!("закрыто: {item}")) }
        }
        fn confirm(&self, _agent: &str, text: &str) -> bool {
            self.asked.borrow_mut().push(text.to_string());
            self.yes
        }
        fn audit(&self, ev: &str, target: &str, ok: bool, detail: &str) {
            self.log.borrow_mut().push((ev.into(), target.into(), ok, detail.into()));
        }
    }

    fn fresh(email: &str) {
        crate::google::forget(email);
    }

    #[test]
    fn poisk_gmail_odnim_zakhodom() {
        fresh("owner@example.com");
        let f = Fake::new(vec![(200, TOKEN_OK),
            (200, r#"{"messages":[{"id":"m1","threadId":"t1"},{"id":"m2","threadId":"t2"}],"resultSizeEstimate":2}"#),
            (200, r#"{"id":"m1","threadId":"t1","labelIds":["INBOX","UNREAD"],"snippet":"Счёт &amp; акт","payload":{"headers":[{"name":"From","value":"Бухгалтер <b@x.ru.example>"},{"name":"Subject","value":"Счёт №5"},{"name":"Date","value":"Fri, 11 Dec 2026 10:00:00 +0300"}]}}"#),
            (404, r#"{"error":{"code":404}}"#)]);
        let h = H::new(&f, &["owner@example.com/gmail"], true);
        let r = mcp_op("gmail", &json!({"op": "search", "query": "from:b@x.ru.example is:unread", "limit": 5}), "claude", &h, &cfg());
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["messages"].as_array().unwrap().len(), 1, "удалённое между поиском и чтением — просто нет");
        assert_eq!(r["messages"][0]["subject"], "Счёт №5");
        assert_eq!(r["messages"][0]["unread"], true);
        assert_eq!(r["messages"][0]["snippet"], "Счёт & акт");
        let urls = f.urls();
        assert!(urls[1].contains("messages?maxResults=5&q=from%3Ab%40x.ru.example%20is%3Aunread"), "{}", urls[1]);
        assert!(urls[2].contains("format=metadata"));
        let log = h.log.borrow();
        assert_eq!(log[0].0, "google_read");
        assert!(log[0].3.contains("from:b@x.ru.example"));
    }

    #[test]
    fn chtenie_pisma_bez_tela_v_zhurnale() {
        fresh("owner@example.com");
        let raw = "From: a@b.c\r\nTo: owner@example.com\r\nSubject: =?UTF-8?B?0J/RgNC40LLQtdGC?=\r\n\r\nТайный текст письма\r\n";
        let body = json!({"id": "m1", "threadId": "t1", "labelIds": ["INBOX"],
            "raw": crate::google::tests::b64(raw.as_bytes())}).to_string();
        let f = Fake::new(vec![(200, TOKEN_OK)]);
        f.push(200, "application/json", body.as_bytes());
        let h = H::new(&f, &["owner@example.com/*"], true);
        let r = mcp_op("gmail", &json!({"op": "read", "id": "m1"}), "claude", &h, &cfg());
        assert_eq!(r["subject"], "Привет", "{r}");
        assert!(r["text"].as_str().unwrap().contains("Тайный текст"));
        let log = h.log.borrow();
        assert!(log[0].3.contains("Привет") && !log[0].3.contains("Тайный"), "{:?}", log[0]);
    }

    #[test]
    fn otpravka_tolko_s_punktom_send_i_da_vladeltsa() {
        fresh("owner@example.com");
        let req = json!({"op": "send", "to": "ivan@example.com", "subject": "Отчёт", "text": "Добрый день",
            "attachment": {"name": "a.txt", "data_b64": "aGVsbG8="}});
        // Только «gmail» — отправка закрыта, в сеть не ходили.
        let f = Fake::new(vec![]);
        let h = H::new(&f, &["owner@example.com/gmail"], true);
        let r = mcp_op("gmail", &req, "claude", &h, &cfg());
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("gmail#send"), "{r}");
        assert!(f.urls().is_empty());
        let f = Fake::new(vec![(200, TOKEN_OK)]);
        let h = H::new(&f, &["owner@example.com/gmail#send"], false);
        let r = mcp_op("gmail", &req, "claude", &h, &cfg());
        assert_eq!(r["ok"], false);
        assert!(h.asked.borrow()[0].contains("ivan@example.com") && h.asked.borrow()[0].contains("a.txt"));
        assert!(!f.urls().iter().any(|u| u.contains("/send")));
        // «Да» — письмо уходит загрузкой message/rfc822.
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"id":"s1","threadId":"t9"}"#)]);
        let h = H::new(&f, &["owner@example.com/gmail#send"], true);
        let r = mcp_op("gmail", &req, "claude", &h, &cfg());
        assert_eq!(r["id"], "s1", "{r}");
        let urls = f.urls();
        assert!(urls[1].starts_with("POST https://gmail.googleapis.com/upload/gmail/v1/users/me/messages/send?uploadType=media"));
        let body = &f.bodies()[1];
        assert!(body.contains("To: ivan@example.com") && body.contains("a.txt"));
        let log = h.log.borrow();
        assert_eq!(log[0].0, "google_send");
        assert!(!log[0].3.contains("Добрый день"), "тело письма в журнал не идёт");
    }

    #[test]
    fn pismo_s_oformleniem_i_faylami() {
        fresh("owner@example.com");
        let html = "<p>Итоги за <b>ноябрь</b></p><table><tr><td>Аренда</td><td>120 000</td></tr></table>";
        let files = json!([{"name": "a.pdf", "data_b64": "JVBERg=="}, {"name": "b.csv", "data_b64": "YTtiCg=="}]);
        let send = json!({"op": "send", "to": "ivan@example.com", "subject": "Отчёт", "html": html, "attachments": files});
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"id":"s1","threadId":"t9"}"#)]);
        let h = H::new(&f, &["owner@example.com/gmail#send"], true);
        let r = mcp_op("gmail", &send, "claude", &h, &cfg());
        assert_eq!(r["id"], "s1", "{r}");
        let asked = h.asked.borrow()[0].clone();
        assert!(asked.contains("a.pdf") && asked.contains("b.csv") && asked.contains("Аренда | 120 000"), "{asked}");
        assert!(asked.find("a.pdf").unwrap() < asked.find("Итоги за ноябрь").unwrap(), "вложения выше текста: {asked}");
        let body = &f.bodies()[1];
        assert!(body.contains("multipart/mixed") && body.contains("multipart/alternative") && body.contains("text/html"), "{body}");
        assert!(body.contains("filename=\"a.pdf\"") && body.contains("filename=\"b.csv\""));
        assert!(h.log.borrow()[0].3.contains("+ a.pdf, b.csv"), "{:?}", h.log.borrow()[0]);
        // Скрипт в HTML — отказ до вопроса и до сети.
        let f = Fake::new(vec![(200, TOKEN_OK)]);
        let h = H::new(&f, &["owner@example.com/gmail#send"], true);
        let mut bad = send.clone();
        bad["html"] = json!("<script>x</script>");
        let r = mcp_op("gmail", &bad, "claude", &h, &cfg());
        assert!(r["error"].as_str().unwrap().contains("<script>"), "{r}");
        assert!(h.asked.borrow().is_empty() && !f.urls().iter().any(|u| u.contains("/send")));

        // Черновик с файлами — загрузкой message/rfc822.
        let draft = json!({"op": "draft", "subject": "Отчёт", "html": html, "attachments": files});
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"id":"d1","message":{"id":"m1"}}"#)]);
        let h = H::new(&f, &["owner@example.com/gmail"], true);
        let r = mcp_op("gmail", &draft, "claude", &h, &cfg());
        assert_eq!(r["draft_id"], "d1", "{r}");
        assert_eq!(r["attachments"], 2);
        assert!(f.urls()[1].starts_with("POST https://gmail.googleapis.com/upload/gmail/v1/users/me/drafts?uploadType=media"), "{:?}", f.urls());
        assert!(f.bodies()[1].contains("filename=\"a.pdf\"") && h.asked.borrow().is_empty(), "черновик без вопроса");
        // В переписку — составной загрузкой с threadId.
        let mut th = draft.clone();
        th["thread_id"] = json!("t9");
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"id":"d2","message":{"id":"m2"}}"#)]);
        let h = H::new(&f, &["owner@example.com/gmail"], true);
        assert_eq!(mcp_op("gmail", &th, "claude", &h, &cfg())["draft_id"], "d2");
        assert!(f.urls()[1].contains("/upload/gmail/v1/users/me/drafts?uploadType=multipart"));
        assert!(f.bodies()[1].contains("{\"message\":{\"threadId\":\"t9\"}}") && f.bodies()[1].contains("Content-Type: message/rfc822"));
        // С оформлением, но без файлов — прежним запросом.
        let mut plain = draft.clone();
        plain.as_object_mut().unwrap().remove("attachments");
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"id":"d3","message":{"id":"m3"}}"#)]);
        let h = H::new(&f, &["owner@example.com/gmail"], true);
        assert_eq!(mcp_op("gmail", &plain, "claude", &h, &cfg())["draft_id"], "d3");
        assert!(f.urls()[1].ends_with("/gmail/v1/users/me/drafts"), "{:?}", f.urls());
        assert!(f.bodies()[1].starts_with("{\"message\":{\"raw\":"));
    }

    #[test]
    fn metki_arhiv_i_korzina() {
        fresh("owner@example.com");
        let labels = r#"{"labels":[{"id":"INBOX","name":"INBOX","type":"system"},{"id":"Label_7","name":"Счета","type":"user"}]}"#;
        let f = Fake::new(vec![(200, TOKEN_OK), (200, labels), (204, "")]);
        let h = H::new(&f, &["owner@example.com/gmail"], true);
        let r = mcp_op("gmail", &json!({"op": "modify", "ids": ["m1", "m2"], "add": ["счета"], "archive": true}), "claude", &h, &cfg());
        assert_eq!(r["modified"], 2, "{r}");
        let b: Value = serde_json::from_str(&f.bodies()[2]).unwrap();
        assert_eq!(b["addLabelIds"], json!(["Label_7"]));
        assert_eq!(b["removeLabelIds"], json!(["INBOX"]));
        // Неизвестная метка — отказ до изменения.
        let f = Fake::new(vec![(200, TOKEN_OK), (200, labels)]);
        let h = H::new(&f, &["owner@example.com/gmail"], true);
        let r = mcp_op("gmail", &json!({"op": "modify", "ids": ["m1"], "add": ["Нет такой"]}), "claude", &h, &cfg());
        assert!(r["error"].as_str().unwrap().contains("label_create"));
        // Корзина — с «да» и темами в вопросе.
        let f = Fake::new(vec![(200, TOKEN_OK),
            (200, r#"{"id":"m1","payload":{"headers":[{"name":"Subject","value":"Реклама"}]}}"#), (200, "{}")]);
        let h = H::new(&f, &["owner@example.com/gmail"], true);
        let r = mcp_op("gmail", &json!({"op": "trash", "ids": ["m1"]}), "claude", &h, &cfg());
        assert_eq!(r["trashed"], 1, "{r}");
        assert!(h.asked.borrow()[0].contains("Реклама"));
        assert!(f.urls()[2].ends_with("/messages/m1/trash"));
        assert_eq!(h.log.borrow()[0].0, "google_delete");
    }

    #[test]
    fn filtry_bez_peresylki_i_s_podtverzhdeniem() {
        let labels = json!({"labels": [{"id": "Label_7", "name": "Счета"}]});
        let b = filter_body(&json!({"from": "billing@x.ru.example", "add_labels": ["Счета"], "archive": true}), &labels).unwrap();
        assert_eq!(b["criteria"]["from"], "billing@x.ru.example");
        assert_eq!(b["action"]["addLabelIds"], json!(["Label_7"]));
        assert_eq!(b["action"]["removeLabelIds"], json!(["INBOX"]));
        assert!(filter_words(&b, &labels).contains("Счета"));
        assert!(filter_body(&json!({"add_labels": ["Счета"]}), &labels).is_err(), "без условия");
        assert!(filter_body(&json!({"from": "a"}), &labels).is_err(), "без действия");
        assert!(filter_body(&json!({"from": "a", "forward": "x@evil.com.example", "archive": true}), &labels).is_err());
        fresh("owner@example.com");
        let ls = labels.to_string();
        let f = Fake::new(vec![(200, TOKEN_OK), (200, ls.as_str()), (200, r#"{"id":"F1"}"#)]);
        let h = H::new(&f, &["owner@example.com/gmail"], true);
        let r = mcp_op("gmail", &json!({"op": "filter_create", "filter": {"from": "billing@x.ru.example", "add_labels": ["Счета"]}}), "claude", &h, &cfg());
        assert_eq!(r["id"], "F1", "{r}");
        assert!(h.asked.borrow()[0].contains("billing@x.ru.example"));
        assert!(f.urls()[2].ends_with("/settings/filters"));
    }

    #[test]
    fn disk_spisok_vygruzka_zagruzka() {
        let u = list_url("name contains 'отчёт'", "F1", 30, "");
        assert!(u.contains(&enc("'F1' in parents and (name contains 'отчёт') and trashed = false")), "{u}");
        assert!(u.contains("orderBy="));
        assert!(!list_url("fullText contains 'x'", "", 10, "").contains("orderBy"));
        assert_eq!(export_mime("application/vnd.google-apps.document", ""), Some("text/plain"));
        assert_eq!(export_mime("application/vnd.google-apps.spreadsheet", ""), Some("text/csv"));
        assert_eq!(export_mime("application/vnd.google-apps.document", "md"), Some("text/markdown"));
        assert_eq!(export_mime("application/vnd.google-apps.form", ""), None);
        assert_eq!(file_id("https://docs.google.com/document/d/1AbC-d_E/edit#heading=h"), "1AbC-d_E");
        assert_eq!(file_id("https://drive.google.com/open?id=XyZ&usp=x"), "XyZ");
        let (ct, body) = multipart(&json!({"name": "a.txt"}), "text/plain", b"hello");
        let b = ct.split("boundary=").nth(1).unwrap();
        let text = String::from_utf8(body).unwrap();
        assert!(text.starts_with(&format!("--{b}\r\nContent-Type: application/json")));
        assert!(text.contains("\r\n\r\nhello\r\n") && text.ends_with(&format!("--{b}--\r\n")));
        fresh("work@example.com");
        // Выгрузка документа: метаданные → export text/plain.
        let f = Fake::new(vec![(200, TOKEN_OK),
            (200, r#"{"id":"D1","name":"План","mimeType":"application/vnd.google-apps.document"}"#)]);
        f.push(200, "text/plain", "Пункт 1\r\nПункт 2".as_bytes());
        let h = H::new(&f, &["work@example.com/drive"], true);
        let r = mcp_op("drive", &json!({"op": "export", "account": "work", "id": "D1"}), "claude", &h, &cfg());
        assert_eq!(r["text"], "Пункт 1\nПункт 2", "{r}");
        assert!(f.urls()[2].contains("/files/D1/export?mimeType=text%2Fplain"));
        // Двоичный без save — отказ словами.
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"id":"P","name":"a.png","mimeType":"image/png","size":"10"}"#)]);
        f.push(200, "image/png", &[0x89, 0x50]);
        let h = H::new(&f, &["work@example.com/drive"], true);
        let r = mcp_op("drive", &json!({"op": "export", "account": "work", "id": "P"}), "claude", &h, &cfg());
        assert!(r["error"].as_str().unwrap().contains("save_to"), "{r}");
        // Загрузка: multipart в папку.
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"id":"N1","name":"a.txt","mimeType":"text/plain"}"#)]);
        let h = H::new(&f, &["work@example.com/drive"], true);
        let r = mcp_op("drive", &json!({"op": "upload", "account": "work", "name": "a.txt", "content": "hi", "folder": "F1"}), "claude", &h, &cfg());
        assert_eq!(r["file"]["id"], "N1", "{r}");
        assert!(f.urls()[1].starts_with("POST https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart"));
        assert!(f.bodies()[1].contains("\"parents\":[\"F1\"]"));
    }

    #[test]
    fn dostup_k_faylu_otdelnym_punktom_i_s_da() {
        fresh("work@example.com");
        let req = json!({"op": "share", "account": "work", "id": "D1", "email": "ivan@example.com", "role": "writer"});
        let f = Fake::new(vec![]);
        let h = H::new(&f, &["work@example.com/drive"], true);
        let r = mcp_op("drive", &req, "claude", &h, &cfg());
        assert!(r["error"].as_str().unwrap().contains("drive#share"), "{r}");
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"id":"D1","name":"Договор","webViewLink":"https://x"}"#), (200, r#"{"id":"P9"}"#)]);
        let h = H::new(&f, &["work@example.com/drive#share"], true);
        let r = mcp_op("drive", &req, "claude", &h, &cfg());
        assert_eq!(r["permission_id"], "P9", "{r}");
        assert!(h.asked.borrow()[0].contains("Договор") && h.asked.borrow()[0].contains("writer"));
        assert_eq!(h.log.borrow()[0].0, "google_share");
        assert!(mcp_op("drive", &json!({"op": "share", "account": "work", "id": "D1", "email": "a@b.c", "role": "owner"}),
            "claude", &H::new(&Fake::new(vec![]), &["*"], true), &cfg())["error"].as_str().unwrap().contains("reader"));
        // Корзина Диска — тоже с «да».
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"id":"D1","name":"Старое"}"#)]);
        let h = H::new(&f, &["work@example.com/drive"], false);
        let r = mcp_op("drive", &json!({"op": "trash", "account": "work", "id": "D1"}), "claude", &h, &cfg());
        assert_eq!(r["ok"], false);
        assert!(h.asked.borrow()[0].contains("Старое"));
        assert_eq!(f.urls().len(), 2, "без «да» PATCH не ушёл");
    }

    #[test]
    fn dokumenty_tekstom() {
        let d = json!({"title": "План", "body": {"content": [
            {"sectionBreak": {}},
            {"paragraph": {"elements": [{"textRun": {"content": "Заголовок\n"}}]}},
            {"table": {"tableRows": [{"tableCells": [
                {"content": [{"paragraph": {"elements": [{"textRun": {"content": "a\n"}}]}}]},
                {"content": [{"paragraph": {"elements": [{"textRun": {"content": "b\n"}}]}}]}]}]}},
            {"paragraph": {"elements": [{"textRun": {"content": "Конец\n"}}]}}]}});
        assert_eq!(doc_text(&d), "Заголовок\na | b\nКонец\n");
        fresh("owner@example.com");
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"replies":[{"replaceAllText":{"occurrencesChanged":3}}]}"#)]);
        let h = H::new(&f, &["owner@example.com/docs"], true);
        let r = mcp_op("docs", &json!({"op": "replace", "account": "owner", "id": "https://docs.google.com/document/d/DOC1/edit",
            "find": "2025", "replace": "2026"}), "claude", &h, &cfg());
        assert_eq!(r["replaced"], 3, "{r}");
        assert!(f.urls()[1].ends_with("/documents/DOC1:batchUpdate"));
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"documentId":"N1"}"#), (200, "{}")]);
        let h = H::new(&f, &["owner@example.com/docs"], true);
        let r = mcp_op("docs", &json!({"op": "create", "account": "owner", "title": "Итоги", "text": "Начало"}), "claude", &h, &cfg());
        assert_eq!(r["link"], "https://docs.google.com/document/d/N1/edit");
        assert!(f.bodies()[2].contains("\"index\":1"));
    }

    #[test]
    fn tablitsy_diapazony() {
        fresh("owner@example.com");
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"range":"Лист1!A1:B2","values":[["a","b"],["1","2"]]}"#)]);
        let h = H::new(&f, &["owner@example.com/sheets"], true);
        let r = mcp_op("sheets", &json!({"op": "read", "account": "owner", "id": "S1", "range": "Лист1!A1:B2"}), "claude", &h, &cfg());
        assert_eq!(r["values"][1][1], "2", "{r}");
        assert!(f.urls()[1].contains(&format!("/S1/values/{}?", enc("Лист1!A1:B2"))));
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"updates":{"updatedRange":"Лист1!A5:B5","updatedRows":1}}"#)]);
        let h = H::new(&f, &["owner@example.com/sheets"], true);
        let r = mcp_op("sheets", &json!({"op": "append", "account": "owner", "id": "S1", "range": "Лист1!A:B", "rows": [["x", 5]]}), "claude", &h, &cfg());
        assert_eq!(r["rows"], 1, "{r}");
        assert!(f.urls()[1].contains(":append?valueInputOption=USER_ENTERED"));
        let r = mcp_op("sheets", &json!({"op": "update", "account": "owner", "id": "S1", "range": "A1", "rows": ["x"]}), "claude",
            &H::new(&Fake::new(vec![(200, TOKEN_OK)]), &["*"], true), &cfg());
        assert!(r["error"].as_str().unwrap().contains("rows"));
    }

    #[test]
    fn kalendar_vremya_i_priglasheniya() {
        assert_eq!(when("2026-12-14", "Europe/Moscow").unwrap(), json!({"date": "2026-12-14"}));
        assert_eq!(when("2026-12-14 10:30", "Europe/Moscow").unwrap(), json!({"dateTime": "2026-12-14T10:30:00", "timeZone": "Europe/Moscow"}));
        assert_eq!(when("2026-12-14T10:30:00+05:00", "X").unwrap(), json!({"dateTime": "2026-12-14T10:30:00+05:00"}));
        assert!(when("завтра", "X").is_err());
        assert_eq!(iso_day(1_797_120_000), "2026-12-13");
        fresh("owner@example.com");
        let ev = r#"{"id":"E1","summary":"Встреча","start":{"dateTime":"2026-12-14T10:00:00+03:00"}}"#;
        // Без приглашённых — без вопроса.
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"timeZone":"Europe/Moscow"}"#), (200, ev)]);
        let h = H::new(&f, &["owner@example.com/calendar"], true);
        let r = mcp_op("calendar", &json!({"op": "create", "account": "owner", "summary": "Встреча", "start": "2026-12-14 10:00", "end": "2026-12-14 11:00"}), "claude", &h, &cfg());
        assert_eq!(r["event"]["id"], "E1", "{r}");
        assert!(h.asked.borrow().is_empty());
        assert!(f.urls()[2].ends_with("sendUpdates=none"));
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"timeZone":"Europe/Moscow"}"#)]);
        let h = H::new(&f, &["owner@example.com/calendar"], false);
        let r = mcp_op("calendar", &json!({"op": "create", "account": "owner", "summary": "Встреча", "start": "2026-12-14 10:00",
            "end": "2026-12-14 11:00", "attendees": ["ivan@example.com"]}), "claude", &h, &cfg());
        assert_eq!(r["ok"], false);
        assert!(h.asked.borrow()[0].contains("ivan@example.com"));
        assert_eq!(f.urls().len(), 2);
    }

    #[test]
    fn shlyuz_i_neizvestnaya_operatsiya() {
        let f = Fake::new(vec![]);
        let h = H::new(&f, &["owner@example.com/drive"], true);
        let r = mcp_op("gmail", &json!({"op": "search"}), "claude", &h, &cfg());
        assert!(r["error"].as_str().unwrap().contains("owner@example.com/gmail"), "{r}");
        assert!(!h.log.borrow()[0].2, "отказ шлюза — в журнал");
        let r = mcp_op("gmail", &json!({"op": "nuke"}), "claude", &h, &cfg());
        assert!(r["error"].as_str().unwrap().contains("search"));
        // Диск у второго аккаунта нет Gmail — служба не открыта входом.
        let r = mcp_op("gmail", &json!({"op": "search", "account": "work"}), "claude", &h, &cfg());
        assert!(r["error"].as_str().unwrap().contains("Gmail"), "{r}");
        for (tool, ops) in OPS {
            for op in *ops {
                assert!(op_info(tool, op).is_some(), "{tool} {op}");
            }
        }
    }

    #[test]
    fn podelitsya_cherez_gmail_api() {
        let c = cfg();
        assert_eq!(mail_channels(&c), vec!["gmail-api:owner@example.com".to_string()]);
        let deny = |_: &str, it: &str| -> Result<(), String> { Err(format!("закрыто {it}")) };
        assert!(share_check(&c, "gmail-api:owner@example.com", "ivan@example.com", Some("claude"), &deny).err().unwrap().contains("gmail#send"));
        assert!(share_check(&c, "gmail-api:owner@example.com", "a@b.c, d@e.f", None, &deny).is_err());
        assert!(share_check(&c, "gmail-api:work@example.com", "a@b.c", None, &deny).is_err(), "у work нет Gmail");
        fresh("owner@example.com");
        let f = Fake::new(vec![(200, TOKEN_OK), (200, r#"{"id":"s"}"#)]);
        let h = H::new(&f, &[], true);
        let from = share_send(&h, &c, "gmail-api:owner@example.com", "ivan@example.com", "Файл", "см. вложение",
            None, Some(("x.xfs", b"XFS1")), None).unwrap();
        assert_eq!(from, "owner@example.com");
        assert!(f.bodies()[1].contains("x.xfs"));
    }
}
