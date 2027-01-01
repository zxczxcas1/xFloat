//! Почта Exchange по EWS — веб-службе Exchange поверх HTTPS.
//!
//! Зачем второй путь рядом с IMAP/SMTP: у локального Exchange наружу
//! часто открыт только 443. IMAP выключен или закрыт стеной, а SMTP на
//! 587 предъявляет самоподписанный сертификат по умолчанию («CN=EXCH01»),
//! которому macOS справедливо не доверяет. Веб-почта при этом работает —
//! на 443 стоит настоящий сертификат, и там же живёт EWS.
//!
//! Транспорт — системный curl, как у Telegram (`telegram.rs`): вход NTLM
//! он умеет сам, доверие — системное (без `-k`), а пароль уходит ему
//! только конфигом на stdin. В командной строке, которую видит `ps`,
//! торчат лишь флаги. Ответы разбирает roxmltree: он только читает и DTD
//! не принимает вовсе — раздувающихся сущностей и внешних ссылок нет.
//!
//! Поведение то же, что у IMAP: чтение не снимает «непрочитанное»
//! (GetItem флаги не трогает, UpdateItem мы не зовём), папки — по-человечески,
//! входящие называются «INBOX», как у Exchange по IMAP, — шлюзы агентов
//! («work/INBOX») остаются прежними. Отличие одно: uid письма — строка
//! (ItemId Exchange), а не число.

use crate::daemon::t2;
use crate::f2;
use crate::mail::{cap_text, rcpts, Account, Creds, Draft, Folder, Header, Letter, Query, Uid, TEXT_CAP};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::json;
use std::io::Write;
use zeroize::Zeroizing;

/// Версия схемы запросов. 2010 SP2 понимают все Exchange от 2010 SP2 до
/// 2019 и Exchange Online; вложение прямо в CreateItem — оттуда же.
const SERVER_VERSION: &str = "Exchange2010_SP2";
const CONNECT_TIMEOUT: &str = "15";
const MAX_TIME: u64 = 60;
const MAX_TIME_SEND: u64 = 180;
/// Потолок ответа: письмо без вложений столько не весит никогда.
const MAX_REPLY: &str = "67108864";
/// Потолок запроса в строке конфига. Конфиг curl читается построчно, и
/// строка длиннее десяти мегабайт у свежего curl обрезается — упираемся
/// заранее.
const MAX_REQUEST: usize = 9 * 1024 * 1024;
/// Тело длиннее этого (письмо с вложениями) идёт не строкой конфига, а
/// времянкой рядом — тем же способом, что и загрузки в Google.
const INLINE_BODY: usize = 1024 * 1024;
/// Потолок запроса с времянкой: 25 МБ вложений в base64 и само письмо.
const MAX_BODY: usize = 40 * 1024 * 1024;
/// Метка статуса в конце вывода curl: тело ответа — до неё.
const STATUS_MARK: &str = "\nXFLOAT-HTTP ";

pub fn default_url(host: &str) -> String {
    format!("https://{host}/EWS/Exchange.asmx")
}

/// Хост из адреса EWS: «https://mail0.corp.example:8443/EWS/…» → «mail0.corp.example:8443».
pub fn url_host(u: &str) -> &str {
    let rest = u.strip_prefix("https://").unwrap_or(u);
    rest.split(['/', '?', '#']).next().unwrap_or("")
}

/// Адрес годится: только https, хост как у серверов почты, без пробелов,
/// кавычек и управляющих символов (он уходит в конфиг curl).
pub fn url_ok(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else { return false };
    let host = url_host(u);
    !host.is_empty()
        && u.len() <= 2048
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
        && !rest.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\\' | '<' | '>'))
}

/// Ящик ходит в Exchange по EWS.
pub fn is_ews(a: &Account) -> bool {
    a.protocol == "ews"
}

fn url_of(a: &Account) -> String {
    if a.ews_url.is_empty() {
        default_url(&a.imap_host)
    } else {
        a.ews_url.clone()
    }
}

// ───────────────────────────── XML наружу ─────────────────────────────

/// Текст в XML: пять сущностей, а символы, которых XML 1.0 не допускает
/// вовсе (управляющие, кроме табуляции и переводов строки), — вон.
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            '\t' | '\n' | '\r' => o.push(c),
            c if (c as u32) < 0x20 || c == '\u{FFFE}' || c == '\u{FFFF}' => {}
            c => o.push(c),
        }
    }
    o
}

pub fn envelope(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\" \
xmlns:t=\"http://schemas.microsoft.com/exchange/services/2006/types\" \
xmlns:m=\"http://schemas.microsoft.com/exchange/services/2006/messages\">\
<soap:Header><t:RequestServerVersion Version=\"{SERVER_VERSION}\"/></soap:Header>\
<soap:Body>{body}</soap:Body></soap:Envelope>"
    )
}

/// Папка в запросе: известная по назначению или по id из списка.
#[derive(Clone, Debug, PartialEq)]
pub enum FolderRef {
    Known(&'static str),
    Id(String),
}

impl FolderRef {
    fn xml(&self) -> String {
        match self {
            FolderRef::Known(k) => format!("<t:DistinguishedFolderId Id=\"{k}\"/>"),
            FolderRef::Id(id) => format!("<t:FolderId Id=\"{}\"/>", esc(id)),
        }
    }
}

pub fn req_get_folder(known: &[&str]) -> String {
    let ids: String = known.iter().map(|k| format!("<t:DistinguishedFolderId Id=\"{k}\"/>")).collect();
    envelope(&format!(
        "<m:GetFolder><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape><t:AdditionalProperties>\
<t:FieldURI FieldURI=\"folder:DisplayName\"/></t:AdditionalProperties></m:FolderShape>\
<m:FolderIds>{ids}</m:FolderIds></m:GetFolder>"
    ))
}

pub fn req_find_folder() -> String {
    envelope(
        "<m:FindFolder Traversal=\"Deep\"><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape>\
<t:AdditionalProperties><t:FieldURI FieldURI=\"folder:DisplayName\"/>\
<t:FieldURI FieldURI=\"folder:ParentFolderId\"/><t:FieldURI FieldURI=\"folder:FolderClass\"/>\
</t:AdditionalProperties></m:FolderShape>\
<m:ParentFolderIds><t:DistinguishedFolderId Id=\"msgfolderroot\"/></m:ParentFolderIds></m:FindFolder>",
    )
}

fn contains(field: &str, value: &str) -> String {
    contains_mode(field, value, "Substring")
}

/// «Substring» — где угодно, «Prefixed» — с начала значения.
fn contains_mode(field: &str, value: &str, mode: &str) -> String {
    format!(
        "<t:Contains ContainmentMode=\"{mode}\" ContainmentComparison=\"IgnoreCase\">{field}\
<t:Constant Value=\"{}\"/></t:Contains>",
        esc(value)
    )
}

fn ext(tag: &str) -> String {
    format!("<t:ExtendedFieldURI PropertyTag=\"{tag}\" PropertyType=\"String\"/>")
}

fn any_of(parts: Vec<String>) -> String {
    if parts.len() == 1 {
        parts.into_iter().next().unwrap_or_default()
    } else {
        format!("<t:Or>{}</t:Or>", parts.concat())
    }
}

/// Отправитель: имя (PR_SENT_REPRESENTING_NAME), адрес как есть и адрес
/// SMTP — у своих Exchange хранит адрес внутренним (/O=…), и по нему
/// «ivan@corp.example» не нашёлся бы.
fn from_terms(v: &str) -> Vec<String> {
    ["0x0042", "0x0065", "0x5D02"].iter().map(|t| contains(&ext(t), v)).collect()
}

/// Ограничение поиска: дата, отправитель, текст (тема, тело, отправитель,
/// адресаты). Без индекса поиска Exchange — он есть не у каждого сервера,
/// а подстрочное сравнение работает везде.
pub fn restriction(q: &Query) -> Result<Option<String>> {
    let mut all = Vec::new();
    if !q.since.trim().is_empty() {
        let (y, m, d) = crate::mail::parse_date(&q.since)?;
        all.push(format!(
            "<t:IsGreaterThanOrEqualTo><t:FieldURI FieldURI=\"item:DateTimeReceived\"/>\
<t:FieldURIOrConstant><t:Constant Value=\"{y:04}-{m:02}-{d:02}T00:00:00Z\"/></t:FieldURIOrConstant>\
</t:IsGreaterThanOrEqualTo>"
        ));
    }
    let from = q.from.trim();
    if !from.is_empty() {
        all.push(any_of(from_terms(from)));
    }
    let text = q.query.trim();
    if !text.is_empty() {
        let mut p = vec![
            contains("<t:FieldURI FieldURI=\"item:Subject\"/>", text),
            contains("<t:FieldURI FieldURI=\"item:Body\"/>", text),
            // PR_DISPLAY_TO: имена адресатов строкой.
            contains(&ext("0x0E04"), text),
        ];
        p.extend(from_terms(text));
        all.push(any_of(p));
    }
    Ok(match all.len() {
        0 => None,
        1 => all.pop(),
        _ => Some(format!("<t:And>{}</t:And>", all.concat())),
    })
}

pub fn req_find_item(folder: &FolderRef, q: &Query) -> Result<String> {
    let r = restriction(q)?.map(|r| format!("<m:Restriction>{r}</m:Restriction>")).unwrap_or_default();
    Ok(envelope(&format!(
        "<m:FindItem Traversal=\"Shallow\"><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>\
<t:AdditionalProperties><t:FieldURI FieldURI=\"item:Subject\"/><t:FieldURI FieldURI=\"message:From\"/>\
<t:FieldURI FieldURI=\"item:DisplayTo\"/><t:FieldURI FieldURI=\"item:DateTimeReceived\"/>\
<t:FieldURI FieldURI=\"message:IsRead\"/></t:AdditionalProperties></m:ItemShape>\
<m:IndexedPageItemView MaxEntriesReturned=\"{}\" Offset=\"0\" BasePoint=\"Beginning\"/>{r}\
<m:SortOrder><t:FieldOrder Order=\"Descending\"><t:FieldURI FieldURI=\"item:DateTimeReceived\"/></t:FieldOrder></m:SortOrder>\
<m:ParentFolderIds>{}</m:ParentFolderIds></m:FindItem>",
        q.limit,
        folder.xml()
    )))
}

pub fn req_get_item(id: &str) -> String {
    envelope(&format!(
        "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape><t:BodyType>Text</t:BodyType>\
<t:AdditionalProperties><t:FieldURI FieldURI=\"item:Subject\"/><t:FieldURI FieldURI=\"item:ParentFolderId\"/>\
<t:FieldURI FieldURI=\"message:From\"/><t:FieldURI FieldURI=\"message:ToRecipients\"/>\
<t:FieldURI FieldURI=\"message:CcRecipients\"/><t:FieldURI FieldURI=\"item:DateTimeSent\"/>\
<t:FieldURI FieldURI=\"item:DateTimeReceived\"/><t:FieldURI FieldURI=\"message:InternetMessageId\"/>\
<t:FieldURI FieldURI=\"message:References\"/><t:FieldURI FieldURI=\"message:ReplyTo\"/>\
<t:FieldURI FieldURI=\"item:Body\"/><t:FieldURI FieldURI=\"item:Attachments\"/>\
</t:AdditionalProperties></m:ItemShape><m:ItemIds><t:ItemId Id=\"{}\"/></m:ItemIds></m:GetItem>",
        esc(id)
    ))
}

/// Что сделать с новым письмом.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Disposition {
    /// Черновик в «Черновики».
    Draft,
    /// Отправить и положить копию в «Отправленные».
    SendAndSave,
    /// Отправить без копии (письмо «Поделиться»).
    SendOnly,
}

fn mailboxes(tag: &str, list: &str) -> Result<String> {
    let all = rcpts(list)?;
    if all.is_empty() {
        return Ok(String::new());
    }
    let inner: String = all
        .iter()
        .map(|m| {
            let name = m.name.as_deref().map(|n| format!("<t:Name>{}</t:Name>", esc(n))).unwrap_or_default();
            format!("<t:Mailbox>{name}<t:EmailAddress>{}</t:EmailAddress></t:Mailbox>", esc(m.email.as_ref()))
        })
        .collect();
    Ok(format!("<t:{tag}>{inner}</t:{tag}>"))
}

/// Язык писем — язык интерфейса xFloat.
pub fn content_language() -> &'static str {
    if crate::daemon::ui_lang() == "en" { "en-US" } else { "ru-RU" }
}

/// Письмо для CreateItem. Порядок элементов задан схемой Exchange:
/// тема, тело, вложения, потом адресаты.
#[cfg(test)]
pub fn req_create(d: &Draft, how: Disposition, attach: Option<(&str, &[u8])>) -> Result<String> {
    req_create_rich(d, how, None, attach)
}

/// То же с HTML — письмо «Поделиться» с одним файлом.
#[cfg(test)]
pub fn req_create_rich(d: &Draft, how: Disposition, html: Option<&crate::mail::HtmlBody>,
    attach: Option<(&str, &[u8])>) -> Result<String> {
    req_create_all(d, how, html, attach.as_slice())
}

/// Письмо с оформлением и вложениями: тело — HTML (простой текст
/// Exchange выведет сам), картинки — вложениями IsInline с ContentId, на
/// них HTML ссылается `cid:`, файлы — обычными вложениями следом.
/// Порядок полей FileAttachment — по схеме: Name, ContentType,
/// ContentId, IsInline, Content.
#[cfg(test)]
pub fn req_create_all(d: &Draft, how: Disposition, html: Option<&crate::mail::HtmlBody>,
    attach: &[(&str, &[u8])]) -> Result<String> {
    req_create_letter(d, how, html, attach, None)
}

/// То же для письма агента: ответ несёт заголовки цепочки. По схеме
/// Exchange InReplyTo стоит после вложений (до Culture), References —
/// после адресатов.
pub fn req_create_letter(d: &Draft, how: Disposition, html: Option<&crate::mail::HtmlBody>,
    attach: &[(&str, &[u8])], reply: Option<&crate::mail::Reply>) -> Result<String> {
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let (disp, folder) = match how {
        Disposition::Draft => ("SaveOnly", Some("drafts")),
        Disposition::SendAndSave => ("SendAndSaveCopy", Some("sentitems")),
        Disposition::SendOnly => ("SendOnly", None),
    };
    let saved = folder
        .map(|f| format!("<m:SavedItemFolderId><t:DistinguishedFolderId Id=\"{f}\"/></m:SavedItemFolderId>"))
        .unwrap_or_default();
    let subject: String = d.subject.chars().filter(|c| !c.is_control()).take(300).collect();
    let mut files = String::new();
    for i in html.map(|h| h.inline.as_slice()).unwrap_or_default() {
        files.push_str(&format!(
            "<t:FileAttachment><t:Name>{}</t:Name><t:ContentType>{}</t:ContentType>\
<t:ContentId>{}</t:ContentId><t:IsInline>true</t:IsInline><t:Content>{}</t:Content></t:FileAttachment>",
            esc(&i.name), esc(&i.mime), esc(&i.cid), b64(&i.bytes)));
    }
    for (name, bytes) in attach {
        files.push_str(&format!(
            "<t:FileAttachment><t:Name>{}</t:Name>\
<t:ContentType>{}</t:ContentType><t:Content>{}</t:Content>\
</t:FileAttachment>",
            esc(name), crate::google_api::mime_by_name(name), b64(bytes)));
    }
    let att = if files.is_empty() { String::new() } else { format!("<t:Attachments>{files}</t:Attachments>") };
    let (kind, body) = match html {
        Some(h) => ("HTML", h.html.clone()),
        None => ("Text", d.text.replace("\r\n", "\n")),
    };
    // Язык письма: иначе Exchange ставит язык ящика (en-US), и Gmail
    // предлагает «перевести с английского» русское письмо.
    let culture = content_language();
    let (in_reply, refs) = match reply {
        Some(r) => (format!("<t:InReplyTo>{}</t:InReplyTo>", esc(&r.in_reply_to)),
                    format!("<t:References>{}</t:References>", esc(&r.references))),
        None => (String::new(), String::new()),
    };
    Ok(envelope(&format!(
        "<m:CreateItem MessageDisposition=\"{disp}\">{saved}<m:Items><t:Message>\
<t:Subject>{}</t:Subject><t:Body BodyType=\"{kind}\">{}</t:Body>{att}{in_reply}<t:Culture>{culture}</t:Culture>{}{}{refs}\
</t:Message></m:Items></m:CreateItem>",
        esc(&subject),
        esc(&body),
        mailboxes("ToRecipients", &d.to)?,
        mailboxes("CcRecipients", &d.cc)?,
    )))
}

// ───────────────────────────── XML внутрь ─────────────────────────────

/// Отказ Exchange: код схемы (ErrorItemNotFound…) и текст сервера.
#[derive(Debug)]
pub struct EwsError {
    pub code: String,
    pub text: String,
}

impl std::fmt::Display for EwsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let human = match self.code.as_str() {
            "ErrorItemNotFound" | "ErrorInvalidIdMalformed" | "ErrorInvalidIdEmpty" => {
                t2("письма нет — uid устарел или неверный", "no such message — the uid is stale or wrong")
            }
            "ErrorFolderNotFound" => t2("папка не найдена", "the folder was not found"),
            "ErrorFolderExists" => t2("такая папка уже есть", "such a folder already exists"),
            "ErrorMoveCopyFailed" | "ErrorCannotDeleteObject" => {
                t2("Exchange не переложил письмо", "Exchange could not move the message")
            }
            "ErrorAccessDenied" => t2("Exchange отказал в доступе", "Exchange denied access"),
            "ErrorNonExistentMailbox" | "ErrorMailboxStoreUnavailable" | "ErrorMailboxMoveInProgress" => {
                t2("ящик на сервере сейчас недоступен", "the mailbox is unavailable on the server")
            }
            "ErrorServerBusy" | "ErrorTimeoutExpired" => {
                t2("сервер Exchange перегружен — повторите через минуту", "the Exchange server is busy — retry in a minute")
            }
            "ErrorInvalidRecipients" => t2("Exchange не принял адресатов", "Exchange rejected the recipients"),
            "ErrorMessageSizeExceeded" => {
                t2("письмо больше, чем разрешает сервер", "the message is larger than the server allows")
            }
            "ErrorQuotaExceeded" => t2("ящик переполнен", "the mailbox is full"),
            "ErrorSendAsDenied" => {
                t2("Exchange не разрешает отправку от этого адреса", "Exchange does not allow sending as this address")
            }
            _ => t2("Exchange отказал", "Exchange refused"),
        };
        let text = self.text.trim();
        if text.is_empty() {
            write!(f, "{human} ({})", self.code)
        } else {
            write!(f, "{human} ({}: {text})", self.code)
        }
    }
}

impl std::error::Error for EwsError {}

pub fn parse(xml: &str) -> Result<roxmltree::Document<'_>> {
    roxmltree::Document::parse(xml).map_err(|e| {
        anyhow!(f2!("ответ Exchange не разобрать: {e}", "the Exchange reply cannot be parsed: {e}"))
    })
}

fn child<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    n.children().find(|c| c.has_tag_name(name))
}

fn text_of(n: roxmltree::Node, name: &str) -> String {
    child(n, name).and_then(|c| c.text()).unwrap_or("").to_string()
}

fn first<'a, 'i>(doc: &'a roxmltree::Document<'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    doc.descendants().find(|n| n.has_tag_name(name))
}

/// SOAP Fault (ошибка схемы, неверная версия и т.п.) — отказ целиком.
pub fn fault(doc: &roxmltree::Document) -> Option<EwsError> {
    let f = first(doc, "Fault")?;
    let code = f
        .descendants()
        .find(|n| n.has_tag_name("ResponseCode"))
        .and_then(|n| n.text())
        .or_else(|| f.descendants().find(|n| n.has_tag_name("faultcode")).and_then(|n| n.text()))
        .unwrap_or("Fault")
        .to_string();
    let text = f
        .descendants()
        .find(|n| n.has_tag_name("faultstring"))
        .or_else(|| f.descendants().find(|n| n.has_tag_name("Message")))
        .and_then(|n| n.text())
        .unwrap_or("")
        .to_string();
    Some(EwsError { code, text })
}

/// Ответы на каждый элемент запроса (…ResponseMessage) — по порядку.
fn messages<'a, 'i>(doc: &'a roxmltree::Document<'i>) -> Vec<roxmltree::Node<'a, 'i>> {
    doc.descendants()
        .filter(|n| n.is_element() && n.tag_name().name().ends_with("ResponseMessage") && n.attribute("ResponseClass").is_some())
        .collect()
}

fn msg_ok(m: roxmltree::Node) -> Result<(), EwsError> {
    if m.attribute("ResponseClass") == Some("Error") {
        return Err(EwsError { code: text_of(m, "ResponseCode"), text: text_of(m, "MessageText") });
    }
    Ok(())
}

/// Первый ответ обязан быть успешным: весь документ или отказ.
fn single<'a, 'i>(doc: &'a roxmltree::Document<'i>) -> Result<roxmltree::Node<'a, 'i>> {
    if let Some(f) = fault(doc) {
        return Err(f.into());
    }
    let m = messages(doc).into_iter().next().ok_or_else(|| {
        anyhow!(t2("Exchange ответил без результата", "Exchange answered without a result"))
    })?;
    msg_ok(m)?;
    Ok(m)
}

/// GetFolder: (id, имя) на каждую запрошенную папку; отказ — по месту.
pub fn parse_get_folder(xml: &str) -> Result<Vec<Result<(String, String), EwsError>>> {
    let doc = parse(xml)?;
    if let Some(f) = fault(&doc) {
        return Err(f.into());
    }
    Ok(messages(&doc)
        .into_iter()
        .map(|m| {
            msg_ok(m)?;
            let f = m
                .descendants()
                .find(|n| n.has_tag_name("FolderId"))
                .and_then(|n| n.attribute("Id"))
                .unwrap_or("")
                .to_string();
            let name = m.descendants().find(|n| n.has_tag_name("DisplayName")).and_then(|n| n.text()).unwrap_or("");
            Ok((f, name.to_string()))
        })
        .collect())
}

#[derive(Clone, Debug, PartialEq)]
pub struct RawFolder {
    pub id: String,
    pub parent: String,
    pub name: String,
    pub class: String,
}

pub fn parse_find_folder(xml: &str) -> Result<Vec<RawFolder>> {
    let doc = parse(xml)?;
    let m = single(&doc)?;
    let Some(list) = m.descendants().find(|n| n.has_tag_name("Folders")) else {
        return Ok(Vec::new());
    };
    Ok(list
        .children()
        .filter(|n| n.is_element())
        .filter_map(|f| {
            let id = child(f, "FolderId")?.attribute("Id")?.to_string();
            Some(RawFolder {
                id,
                parent: child(f, "ParentFolderId").and_then(|p| p.attribute("Id")).unwrap_or("").to_string(),
                name: text_of(f, "DisplayName"),
                class: text_of(f, "FolderClass"),
            })
        })
        .collect())
}

/// Папка списка: id для запросов и путь для людей и шлюза.
#[derive(Clone, Debug, PartialEq)]
pub struct EwsFolder {
    pub id: String,
    pub name: String,
    pub special: String,
}

/// Известные папки, которые просим по назначению, и их пометки (как
/// RFC 6154 у IMAP). Входящие пометки не носят — они «INBOX».
pub const KNOWN: [(&str, &str); 5] =
    [("inbox", ""), ("drafts", "drafts"), ("sentitems", "sent"), ("deleteditems", "trash"), ("junkemail", "junk")];

/// Дерево из плоского списка: путь через «/», входящие — «INBOX» (как у
/// Exchange по IMAP: шлюзы агентов прежние). Календари, контакты, задачи
/// — не почта, их нет.
pub fn tree(raw: &[RawFolder], known: &[(String, &str)], inbox: &str) -> Vec<EwsFolder> {
    let by_id: std::collections::HashMap<&str, &RawFolder> = raw.iter().map(|f| (f.id.as_str(), f)).collect();
    let label = |f: &RawFolder| if f.id == inbox { "INBOX".to_string() } else { f.name.replace('/', "∕") };
    let mail = |f: &RawFolder| f.class.is_empty() || f.class.to_ascii_lowercase().starts_with("ipf.note");
    let mut out: Vec<EwsFolder> = raw
        .iter()
        .filter(|f| mail(f))
        .map(|f| {
            let mut parts = vec![label(f)];
            let mut cur = f;
            // Предки — пока они в списке; корень ящика в список не входит.
            for _ in 0..32 {
                match by_id.get(cur.parent.as_str()) {
                    Some(p) => {
                        parts.push(label(p));
                        cur = p;
                    }
                    None => break,
                }
            }
            parts.reverse();
            EwsFolder {
                id: f.id.clone(),
                name: parts.join("/"),
                special: known.iter().find(|(id, _)| *id == f.id).map(|(_, s)| s.to_string()).unwrap_or_default(),
            }
        })
        .collect();
    out.sort_by(|a, b| (a.name != "INBOX", &a.name).cmp(&(b.name != "INBOX", &b.name)));
    out
}

/// Папка по имени: путь целиком, иначе единственная с таким именем.
pub fn pick<'a>(list: &'a [EwsFolder], name: &str) -> Result<&'a EwsFolder> {
    let n = name.trim();
    // Регистр — и у кириллицы: «черновики» — это «Черновики».
    let low = n.to_lowercase();
    if let Some(f) = list.iter().find(|f| f.name.to_lowercase() == low) {
        return Ok(f);
    }
    let leaf: Vec<&EwsFolder> =
        list.iter().filter(|f| f.name.rsplit('/').next().is_some_and(|l| l.to_lowercase() == low)).collect();
    if let [one] = leaf.as_slice() {
        return Ok(one);
    }
    let known = list.iter().take(30).map(|f| f.name.clone()).collect::<Vec<_>>().join(", ");
    bail!("{}", f2!("папка «{n}» не найдена; есть: {known}", "folder \"{n}\" not found; available: {known}"))
}

fn mailbox_str(m: roxmltree::Node) -> String {
    let name = text_of(m, "Name");
    let email = text_of(m, "EmailAddress");
    let routing = text_of(m, "RoutingType");
    // Свои отправители у Exchange бывают с внутренним адресом
    // (/O=EXCHANGELABS/…): человеку он ничего не скажет — только имя.
    let smtp = !email.is_empty() && !routing.eq_ignore_ascii_case("EX") && !email.starts_with('/');
    match (name.trim().is_empty(), smtp) {
        (false, true) if name.trim() != email => format!("{} <{email}>", name.trim()),
        (_, true) => email,
        (false, false) => name.trim().to_string(),
        (true, false) => String::new(),
    }
}

fn mailbox_list(n: Option<roxmltree::Node>) -> String {
    let Some(n) = n else { return String::new() };
    let all: Vec<String> = n
        .descendants()
        .filter(|m| m.has_tag_name("Mailbox"))
        .map(mailbox_str)
        .filter(|s| !s.is_empty())
        .collect();
    if all.len() > 10 {
        format!("{} (+{})", all[..10].join(", "), all.len() - 10)
    } else {
        all.join(", ")
    }
}

pub fn parse_find_item(xml: &str) -> Result<Vec<Header>> {
    Ok(parse_find_page(xml)?.0)
}

/// FindItem постранично: заголовки и «есть ли ещё» (IncludesLastItemInRange).
pub fn parse_find_page(xml: &str) -> Result<(Vec<Header>, bool)> {
    let doc = parse(xml)?;
    let m = single(&doc)?;
    let more = m
        .descendants()
        .find(|n| n.has_tag_name("RootFolder"))
        .and_then(|r| r.attribute("IncludesLastItemInRange"))
        == Some("false");
    let Some(items) = m.descendants().find(|n| n.has_tag_name("Items")) else {
        return Ok((Vec::new(), more));
    };
    Ok((items
        .children()
        .filter(|n| n.is_element())
        .filter_map(header_of)
        .collect(), more))
}

/// Письмо из ответа FindItem.
fn header_of(it: roxmltree::Node) -> Option<Header> {
    let id = child(it, "ItemId")?.attribute("Id")?.to_string();
    let date = text_of(it, "DateTimeReceived");
    Some(Header {
        uid: Uid::Ews(id),
        from: mailbox_list(child(it, "From")),
        to: text_of(it, "DisplayTo").split(';').map(str::trim).filter(|s| !s.is_empty())
            .collect::<Vec<_>>().join(", "),
        subject: text_of(it, "Subject"),
        seen: text_of(it, "IsRead") == "true",
        folder: String::new(),
        received: crate::mail_org::parse_stamp(&date).unwrap_or(0),
        date,
    })
}

/// FindItem по нескольким папкам разом: на каждую папку запроса — свой
/// ответ в том же порядке (письма либо отказ по этой папке).
pub fn parse_find_multi(xml: &str) -> Result<Vec<Result<Vec<Header>, EwsError>>> {
    let doc = parse(xml)?;
    if let Some(f) = fault(&doc) {
        return Err(f.into());
    }
    Ok(messages(&doc)
        .into_iter()
        .map(|m| {
            msg_ok(m)?;
            let Some(items) = m.descendants().find(|n| n.has_tag_name("Items")) else {
                return Ok(Vec::new());
            };
            Ok(items
                .children()
                .filter(|n| n.is_element())
                .filter_map(header_of)
                .collect())
        })
        .collect())
}

/// Письмо и id его папки (для проверки, что письмо в названной папке).
pub fn parse_get_item(xml: &str) -> Result<(Letter, String)> {
    let doc = parse(xml)?;
    let m = single(&doc)?;
    let it = m
        .descendants()
        .find(|n| n.has_tag_name("Items"))
        .and_then(|l| l.children().find(|n| n.is_element()))
        .ok_or_else(|| anyhow!(t2("Exchange ответил без письма", "Exchange answered without the message")))?;
    let id = child(it, "ItemId").and_then(|n| n.attribute("Id")).unwrap_or("").to_string();
    let parent = child(it, "ParentFolderId").and_then(|n| n.attribute("Id")).unwrap_or("").to_string();
    let body = child(it, "Body");
    let (text, cut) = cap_text(body.and_then(|b| b.text()).unwrap_or(""), TEXT_CAP);
    let server_cut = body.and_then(|b| b.attribute("IsTruncated")) == Some("true");
    let mut date = text_of(it, "DateTimeSent");
    if date.is_empty() {
        date = text_of(it, "DateTimeReceived");
    }
    let attachments = child(it, "Attachments")
        .map(|a| {
            a.children()
                .filter(|n| n.is_element())
                // Картинки подписи и прочее встроенное — не вложения.
                .filter(|n| text_of(*n, "IsInline") != "true")
                .map(|n| {
                    json!({"name": text_of(n, "Name"),
                           "size": text_of(n, "Size").parse::<u64>().unwrap_or(0)})
                })
                .collect()
        })
        .unwrap_or_default();
    Ok((
        Letter {
            uid: Uid::Ews(id),
            from: mailbox_list(child(it, "From")),
            to: mailbox_list(child(it, "ToRecipients")),
            cc: mailbox_list(child(it, "CcRecipients")),
            subject: text_of(it, "Subject"),
            date,
            message_id: text_of(it, "InternetMessageId"),
            reply_to: mailbox_list(child(it, "ReplyTo")),
            references: text_of(it, "References").split_whitespace().map(str::to_string).collect(),
            text,
            truncated: cut || server_cut,
            attachments,
        },
        parent,
    ))
}

#[cfg(test)]
pub fn parse_create(xml: &str) -> Result<()> {
    parse_create_id(xml).map(|_| ())
}

/// Ответ CreateItem или GetItem: id письма и метка его версии (ChangeKey
/// меняется при каждой правке). У отправленного без копии письма нет.
pub fn parse_create_id(xml: &str) -> Result<Option<(String, String)>> {
    let doc = parse(xml)?;
    let m = single(&doc)?;
    Ok(m.descendants()
        .find(|n| n.has_tag_name("Items"))
        .and_then(|l| l.children().find(|n| n.is_element()))
        .and_then(|it| child(it, "ItemId"))
        .and_then(|n| Some((n.attribute("Id").filter(|id| !id.is_empty())?.to_string(),
                            n.attribute("ChangeKey").unwrap_or("").to_string()))))
}

/// GetItem только за id и меткой версии.
pub fn req_get_id(id: &str) -> String {
    envelope(&format!(
        "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
<m:ItemIds><t:ItemId Id=\"{}\"/></m:ItemIds></m:GetItem>",
        esc(id)
    ))
}

/// Exchange не принял само письмо (поле или схему), а не отказал в
/// доступе: такой отказ с заголовками ответа лечится письмом без них.
fn shape_refused(e: &anyhow::Error) -> bool {
    e.downcast_ref::<EwsError>().is_some_and(|x| x.code.contains("Property") || x.code.contains("Schema"))
}

/// Создать письмо; ответ, который сервер не принял из-за заголовков
/// цепочки, создаём ещё раз без них. Второе — легло ли письмо в цепочку.
fn create_letter(a: &Account, c: &Creds, d: &Draft, how: Disposition, html: Option<&crate::mail::HtmlBody>,
    files: &[(&str, &[u8])], reply: Option<&crate::mail::Reply>) -> Result<(Option<(String, String)>, bool)> {
    // Отправке — больше времени, чем черновику.
    let max_time = if how == Disposition::Draft { MAX_TIME } else { MAX_TIME_SEND };
    let go = |r: Option<&crate::mail::Reply>| -> Result<Option<(String, String)>> {
        parse_create_id(&post(a, c, &req_create_letter(d, how, html, files, r)?, max_time)?)
    };
    match go(reply) {
        Ok(id) => Ok((id, true)),
        // Отказ по схеме — письмо не создано и не ушло: повтор безопасен.
        Err(e) if reply.is_some() && shape_refused(&e) => Ok((go(None)?, false)),
        Err(e) => Err(e),
    }
}

/// Письмо для ответа: заголовки цепочки исходного (оно обязано лежать в
/// названной папке — как при чтении).
pub fn reply_meta(a: &Account, c: &Creds, folder: &str, id: &str) -> Result<crate::mail::Reply> {
    let l = read(a, c, folder, id)?;
    let to = if l.reply_to.trim().is_empty() { &l.from } else { &l.reply_to };
    let mut r = crate::mail::reply_from(&l.message_id, &l.references, &l.subject, to)?;
    r.to = crate::mail::emails_in(&l.to);
    Ok(r)
}

// ───────────────────────────── curl ─────────────────────────────

/// Значение для конфига curl в кавычках. Перевод строки закончил бы
/// строку конфига, и остаток стал бы новой директивой (output, upload-file…)
/// — поэтому он экранируется, как и кавычка с обратным слэшем.
pub fn curl_quote(s: &str) -> Result<String> {
    if s.contains('\0') {
        bail!("{}", t2("в значении нулевой символ", "a NUL character in the value"));
    }
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c => o.push(c),
        }
    }
    o.push('"');
    Ok(o)
}

/// Конфиг curl: адрес, логин с паролем и тело запроса. Живёт в
/// зануляемой памяти и уходит только в stdin.
pub fn curl_config(url: &str, c: &Creds, body: &str) -> Result<Zeroizing<String>> {
    let data = curl_quote(body)?;
    if data.len() > MAX_REQUEST {
        bail!("{}", t2("письмо слишком большое для отправки через Exchange", "the message is too large to send through Exchange"));
    }
    // Тело всегда начинается с «<?xml»: «@» в начале значения curl понял
    // бы как имя файла.
    curl_config_with(url, c, &data)
}

/// То же, но тело curl читает из файла: большое письмо в строку конфига
/// не влезает. Пароль по-прежнему только в stdin — в файле его нет.
pub fn curl_config_file(url: &str, c: &Creds, body: &std::path::Path) -> Result<Zeroizing<String>> {
    let p = body.to_str().ok_or_else(|| anyhow!(t2("путь времянки не разобрать", "the temporary file path cannot be read")))?;
    curl_config_with(url, c, &curl_quote(&format!("@{p}"))?)
}

/// Общая часть: `data` — готовое значение `data-binary` в кавычках.
fn curl_config_with(url: &str, c: &Creds, data: &str) -> Result<Zeroizing<String>> {
    if c.login.contains(':') {
        bail!("{}", t2("логин Exchange не может содержать двоеточие", "an Exchange login cannot contain a colon"));
    }
    let mut cfg = Zeroizing::new(String::with_capacity(data.len() + 512));
    cfg.push_str(&format!("url = {}\n", curl_quote(url)?));
    let user = Zeroizing::new(format!("{}:{}", c.login, c.password.as_str()));
    let quoted = Zeroizing::new(curl_quote(&user)?);
    cfg.push_str("user = ");
    cfg.push_str(&quoted);
    cfg.push('\n');
    cfg.push_str("header = \"Content-Type: text/xml; charset=utf-8\"\n");
    cfg.push_str("user-agent = \"xFloat\"\n");
    cfg.push_str("data-binary = ");
    cfg.push_str(data);
    cfg.push('\n');
    Ok(cfg)
}

/// Чем входить: NTLM, а у curl без него — Negotiate (Kerberos; работает
/// только при выданном системой билете). Узнаём один раз из `curl -V`.
fn auth_flag() -> Result<&'static str> {
    static MODE: std::sync::OnceLock<Option<&'static str>> = std::sync::OnceLock::new();
    let m = MODE.get_or_init(|| {
        let out = std::process::Command::new("curl").arg("-V").output().ok()?;
        let s = String::from_utf8_lossy(&out.stdout).to_string();
        let feat: Vec<String> = s
            .lines()
            .find(|l| l.starts_with("Features:"))?
            .split_whitespace()
            .map(str::to_string)
            .collect();
        if feat.iter().any(|w| w == "NTLM") {
            Some("--ntlm")
        } else if feat.iter().any(|w| w == "SPNEGO" || w == "GSS-API") {
            Some("--negotiate")
        } else {
            None
        }
    });
    m.ok_or_else(|| {
        anyhow!(t2(
            "curl в этой системе не найден или собран без входа NTLM — Exchange по EWS недоступен",
            "curl is missing on this system or built without NTLM — Exchange over EWS is unavailable"
        ))
    })
}

/// Отказ curl по коду выхода — словами, с хостом.
pub fn curl_exit_err(code: i32, stderr: &str, host: &str) -> anyhow::Error {
    let why = stderr
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .trim_start_matches("curl: ")
        .to_string();
    let why = match why.split_once(") ") {
        Some((head, rest)) if head.starts_with('(') => rest.to_string(),
        _ => why,
    };
    match code {
        6 => anyhow!(f2!("сервер {host} не находится", "server {host} cannot be resolved")),
        7 => anyhow!(f2!("нет связи с {host}: {why}", "no connection to {host}: {why}")),
        28 => anyhow!(f2!("сервер {host} не ответил вовремя", "server {host} did not answer in time")),
        35 => anyhow!(f2!("TLS с {host} не установлен: {why}", "TLS with {host} failed: {why}")),
        51 | 58 | 60 | 77 | 83 | 90 | 91 => anyhow!(f2!(
            "система не доверяет сертификату {host}: {why}",
            "the system does not trust the certificate of {host}: {why}"
        )),
        63 => anyhow!(t2("ответ Exchange слишком большой", "the Exchange reply is too large")),
        _ => anyhow!(f2!("запрос к Exchange не прошёл (curl {code}): {why}",
                         "the request to Exchange failed (curl {code}): {why}")),
    }
}

/// Ответ HTTP не 200 — словами. 500 с SOAP Fault — отказ Exchange.
pub fn http_err(status: u16, body: &str, url: &str, negotiate: bool) -> anyhow::Error {
    if let Ok(doc) = roxmltree::Document::parse(body) {
        if let Some(f) = fault(&doc) {
            return f.into();
        }
        if let Some(m) = messages(&doc).into_iter().find(|m| m.attribute("ResponseClass") == Some("Error")) {
            if let Err(e) = msg_ok(m) {
                return e.into();
            }
        }
    }
    match status {
        401 if negotiate => anyhow!(t2(
            "Exchange не пустил: curl этой системы умеет только вход Kerberos, а билета нет",
            "Exchange refused: this system's curl can only sign in with Kerberos, and there is no ticket"
        )),
        401 => anyhow!(t2(
            "неверный логин или пароль Exchange. Логин — ДОМЕН\\имя, имя@домен или адрес ящика",
            "wrong Exchange login or password. The login is DOMAIN\\name, name@domain or the mailbox address"
        )),
        403 => anyhow!(t2(
            "Exchange запретил EWS этому ящику или с этого адреса — это настраивает администратор",
            "Exchange forbids EWS for this mailbox or from this address — the administrator sets this"
        )),
        404 => anyhow!(f2!("по адресу {url} нет EWS — проверьте адрес", "there is no EWS at {url} — check the address")),
        301 | 302 | 303 | 307 | 308 | 440 => anyhow!(f2!(
            "адрес {url} уводит на страницу входа — нужен точный адрес …/EWS/Exchange.asmx",
            "{url} redirects to a sign-in page — the exact …/EWS/Exchange.asmx address is needed"
        )),
        503 => anyhow!(t2("сервер Exchange перегружен — повторите через минуту", "the Exchange server is busy — retry in a minute")),
        0 => anyhow!(f2!("сервер {url} не ответил", "server {url} did not answer")),
        s => anyhow!(f2!("сервер Exchange ответил HTTP {s}", "the Exchange server answered HTTP {s}")),
    }
}

/// Тело и статус из вывода curl: статус — последней строкой после метки.
pub fn split_status(out: &str) -> (u16, &str) {
    match out.rfind(STATUS_MARK) {
        Some(i) => (out[i + STATUS_MARK.len()..].trim().parse().unwrap_or(0), &out[..i]),
        None => (0, out),
    }
}

/// POST SOAP с входом NTLM. Ok — XML ответа со статусом 200.
fn post(a: &Account, c: &Creds, body: &str, max_time: u64) -> Result<String> {
    let url = url_of(a);
    if !url_ok(&url) {
        bail!("{}", f2!("адрес EWS «{url}» не годится: нужен https://…", "EWS address \"{url}\" is not valid: https://… is needed"));
    }
    let flag = auth_flag()?;
    if body.len() > MAX_BODY {
        bail!("{}", t2("письмо слишком большое для отправки через Exchange", "the message is too large to send through Exchange"));
    }
    // Времянка живёт до конца запроса и стирается в любом случае.
    let tmp = if body.len() > INLINE_BODY {
        Some(crate::google::TmpBody::write_as("ews-up", body.as_bytes()).map_err(|e| anyhow!(e))?)
    } else {
        None
    };
    let cfg = match &tmp {
        Some(t) => curl_config_file(&url, c, t.path())?,
        None => curl_config(&url, c, body)?,
    };
    // Большому письму — время на выгрузку: не меньше 100 КБ/с.
    let max_time = max_time.max(60 + (body.len() / 100_000) as u64).min(900);
    let max_time = max_time.to_string();
    let write_out = format!("{STATUS_MARK}%{{http_code}}");
    // -q первым: чужой ~/.curlrc не подмешает ни прокси, ни -k.
    // HTTP/1.1 — NTLM держится за соединение и по HTTP/2 не ходит.
    let mut cmd = std::process::Command::new("curl")
        .args(["-q", "-sS", "--http1.1", "--proto", "=https", flag,
               "--connect-timeout", CONNECT_TIMEOUT, "--max-time", &max_time,
               "--max-filesize", MAX_REPLY, "-w", &write_out, "-K", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context(t2("запуск curl", "starting curl"))?;
    {
        let stdin = cmd.stdin.as_mut().context("stdin curl")?;
        stdin.write_all(cfg.as_bytes()).context("stdin curl")?;
    }
    drop(cfg);
    let out = cmd.wait_with_output().context("curl")?;
    let host = url_host(&url);
    let code = out.status.code().unwrap_or(-1);
    if code != 0 {
        return Err(curl_exit_err(code, &String::from_utf8_lossy(&out.stderr), host));
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (status, body) = split_status(&text);
    if status != 200 {
        return Err(http_err(status, body, &url, flag == "--negotiate"));
    }
    Ok(body.to_string())
}

/// Отвечает ли на сервере EWS (401 с NTLM/Negotiate) — без логина и
/// пароля. Зовётся проверкой ящика, когда IMAP или SMTP не пускают:
/// тогда подсказка «переключите на EWS» — не догадка, а факт.
pub fn probe(host: &str) -> bool {
    if host.is_empty() || !url_ok(&default_url(host)) {
        return false;
    }
    let Ok(out) = std::process::Command::new("curl")
        .args(["-q", "-sS", "--http1.1", "--proto", "=https", "--connect-timeout", "5", "--max-time", "8",
               "-o", "/dev/null", "-D", "-", &default_url(host)])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
    else {
        return false;
    };
    probe_says_ews(&String::from_utf8_lossy(&out.stdout))
}

pub fn probe_says_ews(headers: &str) -> bool {
    let mut lines = headers.lines();
    let status_401 = lines.next().is_some_and(|l| l.starts_with("HTTP/") && l.split_whitespace().nth(1) == Some("401"));
    status_401
        && headers.lines().any(|l| {
            let l = l.to_ascii_lowercase();
            l.starts_with("www-authenticate:") && (l.contains("ntlm") || l.contains("negotiate"))
        })
}

// ───────────────────────────── действия ─────────────────────────────

/// Проверка ящика: один GetFolder входящих.
pub fn test(a: &Account, c: &Creds) -> Result<()> {
    let r = post(a, c, &req_get_folder(&["inbox"]), MAX_TIME)?;
    parse_get_folder(&r)?.into_iter().next().ok_or_else(|| {
        anyhow!(t2("Exchange ответил без результата", "Exchange answered without a result"))
    })??;
    Ok(())
}

/// Id известных папок: (id, пометка, назначение). Папки, которой у ящика
/// нет, просто нет в ответе.
fn known_ids(a: &Account, c: &Creds) -> Result<Vec<(String, &'static str, &'static str)>> {
    let names: Vec<&str> = KNOWN.iter().map(|(k, _)| *k).collect();
    let r = post(a, c, &req_get_folder(&names), MAX_TIME)?;
    let got = parse_get_folder(&r)?;
    if let Some(Err(e)) = got.first() {
        // Входящих нет — дальше идти незачем: ящик не наш или пуст.
        return Err(anyhow!(e.to_string()));
    }
    Ok(KNOWN.iter().zip(got).filter_map(|((k, s), g)| g.ok().map(|(id, _)| (id, *s, *k))).collect())
}

fn folder_list(a: &Account, c: &Creds) -> Result<Vec<EwsFolder>> {
    let known = known_ids(a, c)?;
    let inbox = known.iter().find(|(_, _, k)| *k == "inbox").map(|(id, _, _)| id.clone()).unwrap_or_default();
    let marks: Vec<(String, &str)> = known.iter().map(|(id, s, _)| (id.clone(), *s)).collect();
    let raw = parse_find_folder(&post(a, c, &req_find_folder(), MAX_TIME)?)?;
    Ok(tree(&raw, &marks, &inbox))
}

pub fn folders(a: &Account, c: &Creds) -> Result<Vec<Folder>> {
    Ok(folder_list(a, c)?
        .into_iter()
        .map(|f| Folder { name: f.name, special: f.special, noselect: false })
        .collect())
}

fn is_inbox(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case("INBOX")
}

/// Id папки для сверки с письмом: входящие — одним GetFolder, прочие —
/// из списка.
fn folder_id(a: &Account, c: &Creds, name: &str) -> Result<String> {
    if is_inbox(name) {
        let r = post(a, c, &req_get_folder(&["inbox"]), MAX_TIME)?;
        let (id, _) = parse_get_folder(&r)?.into_iter().next().ok_or_else(|| {
            anyhow!(t2("Exchange ответил без результата", "Exchange answered without a result"))
        })??;
        return Ok(id);
    }
    Ok(pick(&folder_list(a, c)?, name)?.id.clone())
}

pub fn search(a: &Account, c: &Creds, q: &Query) -> Result<(Vec<Header>, bool)> {
    let folder = if is_inbox(&q.folder) {
        FolderRef::Known("inbox")
    } else {
        FolderRef::Id(pick(&folder_list(a, c)?, &q.folder)?.id.clone())
    };
    let r = post(a, c, &req_find_item(&folder, q)?, MAX_TIME)?;
    let mut list = parse_find_item(&r)?;
    list.truncate(q.limit);
    Ok((list, false))
}

/// Запрос FindItem сразу по нескольким папкам (их id — в `ParentFolderIds`).
pub fn req_find_multi(ids: &[String], q: &Query) -> Result<String> {
    let one = req_find_item(&FolderRef::Known("inbox"), q)?;
    let all: String = ids.iter().map(|id| FolderRef::Id(id.clone()).xml()).collect();
    let marker = format!("<m:ParentFolderIds>{}</m:ParentFolderIds>", FolderRef::Known("inbox").xml());
    if !one.contains(&marker) {
        bail!("{}", t2("запрос поиска не собрался", "the search request could not be built"));
    }
    Ok(one.replace(&marker, &format!("<m:ParentFolderIds>{all}</m:ParentFolderIds>")))
}

/// Поиск по всем папкам ящика одним запросом: Exchange отвечает по
/// каждой папке отдельно, мы сводим и подписываем письма папкой.
pub fn search_all(a: &Account, c: &Creds, q: &Query) -> Result<crate::mail::FoundAll> {
    let tree = folder_list(a, c)?;
    let as_folders: Vec<Folder> = tree.iter()
        .map(|f| Folder { name: f.name.clone(), special: f.special.clone(), noselect: false }).collect();
    let (names, extra) = crate::mail::folders_to_search(&as_folders);
    let picked: Vec<&EwsFolder> = names.iter().filter_map(|n| tree.iter().find(|f| &f.name == n)).collect();
    let ids: Vec<String> = picked.iter().map(|f| f.id.clone()).collect();
    let mut out = crate::mail::FoundAll { list: Vec::new(), searched: 0, failed: Vec::new(), extra, local: false };
    if ids.is_empty() {
        return Ok(out);
    }
    // Одним запросом; сервер, который так не умеет (ответ не по числу
    // папок или отказ по всем), обходим по папке за раз.
    let multi = post(a, c, &req_find_multi(&ids, q)?, MAX_TIME).and_then(|x| parse_find_multi(&x));
    let got: Vec<Result<Vec<Header>>> = match multi {
        Ok(g) if g.len() == picked.len() && g.iter().any(|r| r.is_ok()) => {
            g.into_iter().map(|r| r.map_err(anyhow::Error::from)).collect()
        }
        // Сеть или вход не прошли — по папке за раз будет то же самое,
        // только в сорок раз дольше.
        Err(e) if e.downcast_ref::<EwsError>().is_none() => return Err(e),
        _ => {
            let mut got = Vec::new();
            for f in &picked {
                let r = post(a, c, &req_find_item(&FolderRef::Id(f.id.clone()), q)?, MAX_TIME).and_then(|x| parse_find_item(&x));
                match r {
                    Err(e) if e.downcast_ref::<EwsError>().is_none() => return Err(e),
                    r => got.push(r),
                }
            }
            got
        }
    };
    for (f, r) in picked.iter().zip(got) {
        match r {
            Ok(mut list) => {
                for h in &mut list {
                    h.folder = f.name.clone();
                }
                out.list.extend(list);
                out.searched += 1;
            }
            Err(_) => out.failed.push(f.name.clone()),
        }
    }
    out.list = crate::mail::merge_found(std::mem::take(&mut out.list), q.limit);
    crate::mail::none_opened(&out)?;
    Ok(out)
}

/// ItemId Exchange — base64; иное не отправляем серверу вовсе.
pub fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 1024
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_'))
}

pub fn read(a: &Account, c: &Creds, folder: &str, id: &str) -> Result<Letter> {
    if !id_ok(id) {
        bail!("{}", t2("uid письма Exchange — строка из поиска, как есть", "an Exchange message uid is the string from the search, as is"));
    }
    let fid = folder_id(a, c, folder)?;
    let r = post(a, c, &req_get_item(id), MAX_TIME)?;
    let (letter, parent) = match parse_get_item(&r) {
        Ok(x) => x,
        Err(e) if e.downcast_ref::<EwsError>().is_some_and(|x| x.code.starts_with("ErrorInvalidId") || x.code == "ErrorItemNotFound") => {
            bail!("{}", f2!("письма {} в папке «{folder}» нет", "there is no message {} in folder \"{folder}\"", short_id(id)))
        }
        Err(e) => return Err(e),
    };
    // Письмо из другой папки не отдаём: доступ агенту выдан на папку, и
    // чужой uid не должен открывать то, что в неё не входит.
    if parent != fid {
        bail!("{}", f2!("письма {} в папке «{folder}» нет", "there is no message {} in folder \"{folder}\"", short_id(id)));
    }
    Ok(letter)
}

/// Вложение письма в ответе GetItem: имя, id, размер; `item` — это
/// вложенное письмо или иной объект Outlook, а не файл.
#[derive(Debug, PartialEq)]
pub struct AttRef {
    pub name: String,
    pub id: String,
    pub size: usize,
    pub item: bool,
}

/// Вложения из ответа GetItem — те же, что в списке письма (без картинок
/// подписи), но с id для загрузки.
pub fn parse_attachment_refs(xml: &str) -> Result<Vec<AttRef>> {
    let doc = parse(xml)?;
    let m = single(&doc)?;
    Ok(m.descendants()
        .find(|n| n.has_tag_name("Attachments"))
        .map(|a| {
            a.children()
                .filter(|n| n.is_element())
                .filter(|n| text_of(*n, "IsInline") != "true")
                .filter_map(|n| {
                    Some(AttRef {
                        id: child(n, "AttachmentId")?.attribute("Id")?.to_string(),
                        name: text_of(n, "Name"),
                        size: text_of(n, "Size").parse().unwrap_or(0),
                        item: n.has_tag_name("ItemAttachment"),
                    })
                })
                .collect()
        })
        .unwrap_or_default())
}

/// GetAttachment по одному id. Вложенное письмо просим в виде MIME —
/// так оно сохраняется обычным .eml.
pub fn req_get_attachment(id: &str) -> String {
    envelope(&format!(
        "<m:GetAttachment><m:AttachmentShape><t:IncludeMimeContent>true</t:IncludeMimeContent></m:AttachmentShape>\
<m:AttachmentIds><t:AttachmentId Id=\"{}\"/></m:AttachmentIds></m:GetAttachment>",
        esc(id)
    ))
}

/// Содержимое вложения: у файла — Content, у вложенного письма — MimeContent.
pub fn parse_get_attachment(xml: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let doc = parse(xml)?;
    let m = single(&doc)?;
    let b64 = m
        .descendants()
        .find(|n| n.has_tag_name("Content") || n.has_tag_name("MimeContent"))
        .and_then(|n| n.text())
        .ok_or_else(|| anyhow!(t2("Exchange ответил без содержимого вложения", "Exchange answered without the attachment content")))?;
    let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(clean)
        .map_err(|_| anyhow!(t2("содержимое вложения не разобрать", "the attachment content cannot be decoded")))
}

/// Письмо вместе с вложениями (все или одно по имени). Вложения качаем
/// по одному: так ответ Exchange не упирается в общий предел размера.
pub fn read_files(a: &Account, c: &Creds, folder: &str, id: &str, want: &str) -> Result<(Letter, crate::mail::Files)> {
    use crate::mail::{file_wanted, FilePart, ATTACH_CAP, MAX_FILES};
    // Проверка папки — та же, что при чтении: чужой uid файлов не откроет.
    let letter = read(a, c, folder, id)?;
    let refs = parse_attachment_refs(&post(a, c, &req_get_item(id), MAX_TIME)?)?;
    let mut out = crate::mail::Files::default();
    let (mut total, mut seen) = (0usize, false);
    for r in refs {
        if !file_wanted(want, &r.name) {
            continue;
        }
        seen = true;
        if r.size > ATTACH_CAP {
            out.skipped.push(crate::mail::too_big(&r.name));
            continue;
        }
        if total + r.size > ATTACH_CAP || out.got.len() >= MAX_FILES {
            out.skipped.push(f2!("{} — не влезло в 25 МБ за раз, запроси его отдельно по имени",
                "{} — did not fit into 25 MB at once, ask for it separately by name", r.name));
            continue;
        }
        match post(a, c, &req_get_attachment(&r.id), MAX_TIME_SEND).and_then(|x| parse_get_attachment(&x)) {
            Ok(bytes) => {
                total += bytes.len();
                let name = if r.item && !r.name.to_lowercase().ends_with(".eml") { format!("{}.eml", r.name) } else { r.name };
                out.got.push(FilePart { name, bytes });
            }
            Err(e) => out.skipped.push(format!("{} — {e:#}", r.name)),
        }
    }
    if !seen && !want.trim().is_empty() {
        bail!("{}", f2!("вложения «{}» в письме нет", "the message has no attachment \"{}\"", want.trim()));
    }
    Ok((letter, out))
}

pub fn short_id(id: &str) -> String {
    let n = id.chars().count();
    if n <= 12 {
        id.to_string()
    } else {
        format!("…{}", id.chars().skip(n - 10).collect::<String>())
    }
}

/// Имя известной папки по-человечески (для ответа «положено в …»).
fn known_name(a: &Account, c: &Creds, known: &str, fallback: &str) -> String {
    post(a, c, &req_get_folder(&[known]), MAX_TIME)
        .ok()
        .and_then(|r| parse_get_folder(&r).ok())
        .and_then(|v| v.into_iter().next())
        .and_then(|x| x.ok())
        .map(|(_, n)| n)
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

/// Итог письма агента на Exchange.
pub struct Created {
    /// Папка, куда легло (черновики или копия отправленного).
    pub folder: Option<String>,
    /// id черновика и метка его версии (ChangeKey).
    pub id: Option<(String, String)>,
    /// Ответ лёг в цепочку (false — сервер не принял заголовки ответа).
    pub threaded: bool,
}

/// Черновик: простой или с оформлением и вложениями.
pub fn draft_all(a: &Account, c: &Creds, d: &Draft, html: Option<&crate::mail::HtmlBody>,
    files: &[(&str, &[u8])], reply: Option<&crate::mail::Reply>) -> Result<Created> {
    let (id, threaded) = create_letter(a, c, d, Disposition::Draft, html, files, reply)?;
    Ok(Created { folder: Some(known_name(a, c, "drafts", "Drafts")), id, threaded })
}

pub fn to_trash(a: &Account, c: &Creds, id: &str, mark: &str) -> Result<()> {
    if !id_ok(id) {
        bail!("{}", t2("uid письма Exchange — строка из поиска, как есть", "an Exchange message uid is the string from the search, as is"));
    }
    let gone = || anyhow!(t2("в черновиках его уже нет — отправлен, перемещён или убран", "it is no longer in drafts — sent, moved or removed"));
    let now = match parse_create_id(&post(a, c, &req_get_id(id), MAX_TIME)?) {
        Ok(Some((_, key))) => key,
        Ok(None) => return Err(gone()),
        Err(e) if e.downcast_ref::<EwsError>().is_some_and(|x| x.code.starts_with("ErrorInvalidId") || x.code == "ErrorItemNotFound") => {
            return Err(gone());
        }
        Err(e) => return Err(e),
    };
    if !draft_untouched(mark, &now) {
        bail!("{}", t2("его правили после xFloat — оставлен как есть", "it was edited after xFloat — left as is"));
    }
    let (_, errs) = parse_move(&post(a, c, &req_move(&[id.to_string()], &FolderRef::Known("deleteditems")), MAX_TIME)?)?;
    match errs.into_iter().next() {
        Some(e) => Err(e.into()),
        None => Ok(()),
    }
}

/// Черновик не меняли с тех пор, как xFloat его положил: метка версии та
/// же. Без метки (старый сервер её не вернул) сравнивать не с чем.
pub(crate) fn draft_untouched(mark: &str, now: &str) -> bool {
    mark.is_empty() || mark == now
}

/// Отправка с HTML и картинками внутри — письмо «Поделиться».
pub fn send_rich(a: &Account, c: &Creds, d: &Draft, save_copy: bool, html: Option<&crate::mail::HtmlBody>,
    attach: Option<(&str, &[u8])>) -> Result<Option<String>> {
    Ok(send_all(a, c, d, save_copy, html, attach.as_slice(), None)?.folder)
}

/// Отправка: простая или с оформлением и вложениями. Ok — папка с
/// копией, если копию просили.
pub fn send_all(a: &Account, c: &Creds, d: &Draft, save_copy: bool, html: Option<&crate::mail::HtmlBody>,
    files: &[(&str, &[u8])], reply: Option<&crate::mail::Reply>) -> Result<Created> {
    let how = if save_copy { Disposition::SendAndSave } else { Disposition::SendOnly };
    let (_, threaded) = create_letter(a, c, d, how, html, files, reply)?;
    Ok(Created { folder: save_copy.then(|| known_name(a, c, "sentitems", "Sent Items")), id: None, threaded })
}

// ───────────────────────────── уборка ─────────────────────────────

const SUBJECT: &str = "<t:FieldURI FieldURI=\"item:Subject\"/>";
const RECEIVED: &str = "<t:FieldURI FieldURI=\"item:DateTimeReceived\"/>";

fn received_cmp(op: &str, stamp: &str) -> String {
    format!("<t:{op}>{RECEIVED}<t:FieldURIOrConstant><t:Constant Value=\"{stamp}\"/></t:FieldURIOrConstant></t:{op}>")
}

/// Ограничение для уборки: отправитель, начало и часть темы, «пришло
/// раньше» и «не раньше даты». Сервер отбирает грубо, точную сверку
/// делает `Filter::matches` на нашей стороне — по тем же условиям.
pub fn org_restriction(f: &crate::mail_org::Filter, now: i64) -> Result<Option<String>> {
    f.check()?;
    let mut all = Vec::new();
    if let Some(since) = f.since_secs()? {
        all.push(received_cmp("IsGreaterThanOrEqualTo", &crate::mail_org::utc_stamp(since)));
    }
    if let Some(cut) = f.cutoff(now) {
        all.push(received_cmp("IsLessThan", &crate::mail_org::utc_stamp(cut)));
    }
    let from = f.m.from_contains.trim();
    if !from.is_empty() {
        all.push(any_of(from_terms(from)));
    }
    let starts = f.m.subject_starts.trim();
    if !starts.is_empty() {
        all.push(contains_mode(SUBJECT, starts, "Prefixed"));
    }
    let part = f.m.subject_contains.trim();
    if !part.is_empty() {
        all.push(contains(SUBJECT, part));
    }
    Ok(match all.len() {
        0 => None,
        1 => all.pop(),
        _ => Some(format!("<t:And>{}</t:And>", all.concat())),
    })
}

/// FindItem для уборки: старые первыми — «старше суток» обычно копится
/// с начала папки. `limit` — на одну страницу.
pub fn req_find_org(folder: &FolderRef, f: &crate::mail_org::Filter, now: i64, limit: usize, offset: usize) -> Result<String> {
    let r = org_restriction(f, now)?.map(|r| format!("<m:Restriction>{r}</m:Restriction>")).unwrap_or_default();
    Ok(envelope(&format!(
        "<m:FindItem Traversal=\"Shallow\"><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>\
<t:AdditionalProperties>{SUBJECT}<t:FieldURI FieldURI=\"message:From\"/>\
<t:FieldURI FieldURI=\"item:DisplayTo\"/>{RECEIVED}\
<t:FieldURI FieldURI=\"message:IsRead\"/></t:AdditionalProperties></m:ItemShape>\
<m:IndexedPageItemView MaxEntriesReturned=\"{limit}\" Offset=\"{offset}\" BasePoint=\"Beginning\"/>{r}\
<m:SortOrder><t:FieldOrder Order=\"Ascending\">{RECEIVED}</t:FieldOrder></m:SortOrder>\
<m:ParentFolderIds>{}</m:ParentFolderIds></m:FindItem>",
        folder.xml()
    )))
}

/// Заголовки писем по их id — для уборки по списку uid: тема и папка,
/// чтобы не тронуть письмо из чужой папки.
pub fn req_get_heads(ids: &[String]) -> String {
    let list: String = ids.iter().map(|id| format!("<t:ItemId Id=\"{}\"/>", esc(id))).collect();
    envelope(&format!(
        "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape><t:AdditionalProperties>\
{SUBJECT}<t:FieldURI FieldURI=\"item:ParentFolderId\"/><t:FieldURI FieldURI=\"message:From\"/>\
{RECEIVED}<t:FieldURI FieldURI=\"message:IsRead\"/></t:AdditionalProperties></m:ItemShape>\
<m:ItemIds>{list}</m:ItemIds></m:GetItem>"
    ))
}

/// GetItem по списку: на каждый id — заголовок и id папки либо отказ.
pub fn parse_get_heads(xml: &str) -> Result<Vec<Result<(Header, String), EwsError>>> {
    let doc = parse(xml)?;
    if let Some(f) = fault(&doc) {
        return Err(f.into());
    }
    Ok(messages(&doc)
        .into_iter()
        .map(|m| {
            msg_ok(m)?;
            let it = m
                .descendants()
                .find(|n| n.has_tag_name("Items"))
                .and_then(|l| l.children().find(|n| n.is_element()))
                .ok_or_else(|| EwsError { code: "ErrorItemNotFound".into(), text: String::new() })?;
            let id = child(it, "ItemId").and_then(|n| n.attribute("Id")).unwrap_or("").to_string();
            let parent = child(it, "ParentFolderId").and_then(|n| n.attribute("Id")).unwrap_or("").to_string();
            let date = text_of(it, "DateTimeReceived");
            Ok((
                Header {
                    uid: Uid::Ews(id),
                    from: mailbox_list(child(it, "From")),
                    to: String::new(),
                    subject: text_of(it, "Subject"),
                    received: crate::mail_org::parse_stamp(&date).unwrap_or(0),
                    date,
                    seen: text_of(it, "IsRead") == "true",
                    folder: String::new(),
                },
                parent,
            ))
        })
        .collect())
}

/// Новая папка писем (IPF.Note) внутри `parent`. Порядок элементов
/// папки задан схемой: класс раньше имени.
pub fn req_create_folder(parent: &FolderRef, name: &str) -> String {
    envelope(&format!(
        "<m:CreateFolder><m:ParentFolderId>{}</m:ParentFolderId><m:Folders><t:Folder>\
<t:FolderClass>IPF.Note</t:FolderClass><t:DisplayName>{}</t:DisplayName></t:Folder></m:Folders></m:CreateFolder>",
        parent.xml(),
        esc(name)
    ))
}

/// Id созданной папки.
pub fn parse_create_folder(xml: &str) -> Result<String> {
    let doc = parse(xml)?;
    let m = single(&doc)?;
    m.descendants()
        .find(|n| n.has_tag_name("FolderId"))
        .and_then(|n| n.attribute("Id"))
        .map(str::to_string)
        .ok_or_else(|| anyhow!(t2("Exchange не вернул id новой папки", "Exchange did not return the new folder id")))
}

/// Переложить письма. В корзину — тем же MoveItem в «Удалённые»: из
/// корзины письмо можно вернуть, а DeleteItem мы не зовём вовсе.
pub fn req_move(ids: &[String], to: &FolderRef) -> String {
    let list: String = ids.iter().map(|id| format!("<t:ItemId Id=\"{}\"/>", esc(id))).collect();
    envelope(&format!(
        "<m:MoveItem><m:ToFolderId>{}</m:ToFolderId><m:ItemIds>{list}</m:ItemIds></m:MoveItem>",
        to.xml()
    ))
}

/// Итог MoveItem: сколько переехало и отказы по отдельным письмам.
pub fn parse_move(xml: &str) -> Result<(usize, Vec<EwsError>)> {
    let doc = parse(xml)?;
    if let Some(f) = fault(&doc) {
        return Err(f.into());
    }
    let all = messages(&doc);
    if all.is_empty() {
        bail!("{}", t2("Exchange ответил без результата", "Exchange answered without a result"));
    }
    let mut ok = 0;
    let mut errs = Vec::new();
    for m in all {
        match msg_ok(m) {
            Ok(()) => ok += 1,
            Err(e) => errs.push(e),
        }
    }
    Ok((ok, errs))
}

/// Сколько писем за раз в одном MoveItem/GetItem: запрос не раздувается,
/// а отказ сервера не задевает всю пачку.
const BATCH: usize = 100;

/// Ссылка на папку по имени: входящие — по назначению, прочие — по id.
pub fn folder_ref(list: &[EwsFolder], name: &str) -> Result<FolderRef> {
    if is_inbox(name) {
        return Ok(FolderRef::Known("inbox"));
    }
    Ok(FolderRef::Id(pick(list, name)?.id.clone()))
}

pub fn folder_tree(a: &Account, c: &Creds) -> Result<Vec<EwsFolder>> {
    folder_list(a, c)
}

/// Письма папки под условия уборки, старые первыми, не больше `cap`.
/// Второе — нашлись ли ещё сверх `cap`.
pub fn find_org(a: &Account, c: &Creds, folder: &FolderRef, f: &crate::mail_org::Filter, now: i64, cap: usize)
    -> Result<(Vec<Header>, bool)> {
    let mut out = Vec::new();
    let mut offset = 0;
    // Страницы по 200: сервер отбирает грубо, точная сверка — у нас.
    for _ in 0..50 {
        let r = post(a, c, &req_find_org(folder, f, now, 200, offset)?, MAX_TIME)?;
        let (page, more) = parse_find_page(&r)?;
        offset += page.len();
        out.extend(page.into_iter().filter(|h| f.matches(h, now)));
        if out.len() > cap {
            out.truncate(cap);
            return Ok((out, true));
        }
        if !more || offset == 0 {
            return Ok((out, false));
        }
    }
    Ok((out, true))
}

/// Заголовки писем по id; письма из другой папки и пропавшие — мимо.
pub fn heads(a: &Account, c: &Creds, folder_id: &str, ids: &[String]) -> Result<Vec<Header>> {
    let mut out = Vec::new();
    for chunk in ids.chunks(BATCH) {
        for id in chunk {
            if !id_ok(id) {
                bail!("{}", t2("uid письма Exchange — строка из поиска, как есть", "an Exchange message uid is the string from the search, as is"));
            }
        }
        let r = post(a, c, &req_get_heads(chunk), MAX_TIME)?;
        for x in parse_get_heads(&r)?.into_iter().flatten() {
            if x.1 == folder_id {
                out.push(x.0);
            }
        }
    }
    Ok(out)
}

/// Id папки по ссылке (для сверки «письмо в этой папке»).
pub fn ref_id(a: &Account, c: &Creds, r: &FolderRef) -> Result<String> {
    match r {
        FolderRef::Id(id) => Ok(id.clone()),
        FolderRef::Known(k) => {
            let x = post(a, c, &req_get_folder(&[k]), MAX_TIME)?;
            let (id, _) = parse_get_folder(&x)?.into_iter().next().ok_or_else(|| {
                anyhow!(t2("Exchange ответил без результата", "Exchange answered without a result"))
            })??;
            Ok(id)
        }
    }
}

pub fn create_folder(a: &Account, c: &Creds, parent: &FolderRef, name: &str) -> Result<String> {
    parse_create_folder(&post(a, c, &req_create_folder(parent, name), MAX_TIME)?)
}

/// Переложить письма; Ok — сколько переехало. Отказ по части писем —
/// ошибка с числом переехавших до неё в тексте.
pub fn move_items(a: &Account, c: &Creds, ids: &[String], to: &FolderRef) -> Result<usize> {
    let mut moved = 0;
    for chunk in ids.chunks(BATCH) {
        let (ok, errs) = parse_move(&post(a, c, &req_move(chunk, to), MAX_TIME)?)?;
        moved += ok;
        if let Some(e) = errs.into_iter().next() {
            bail!("{}", f2!("переложено {moved}, дальше Exchange отказал: {e}", "{moved} moved, then Exchange refused: {e}"));
        }
    }
    Ok(moved)
}

pub fn trash_name(a: &Account, c: &Creds) -> String {
    known_name(a, c, "deleteditems", "Deleted Items")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(folder: &str, query: &str, from: &str, since: &str) -> Query {
        Query { folder: folder.into(), query: query.into(), from: from.into(), since: since.into(), limit: 20 }
    }

    fn wrap(body: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<s:Header><h:ServerVersionInfo MajorVersion=\"15\" MinorVersion=\"1\" xmlns:h=\"http://schemas.microsoft.com/exchange/services/2006/types\"/></s:Header>\
<s:Body xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">{body}</s:Body></s:Envelope>"
        )
    }

    const M: &str = "xmlns:m=\"http://schemas.microsoft.com/exchange/services/2006/messages\" \
xmlns:t=\"http://schemas.microsoft.com/exchange/services/2006/types\"";

    /// Ответ в цепочке: заголовки стоят там, где велит схема Exchange
    /// (иначе сервер отвергает запрос целиком); id черновика — из ответа.
    #[test]
    fn otvet_i_id_chernovika() {
        let d = Draft { to: "ivan@example.com".into(), cc: "anna@example.com".into(), subject: "Re: Счёт".into(), text: "Принято".into() };
        let reply = crate::mail::reply_from("<m2@example.com>", &["<m1@example.com>".into()], "Счёт", "ivan@example.com").unwrap();
        let r = req_create_letter(&d, Disposition::Draft, None, &[("a.txt", b"hi")], Some(&reply)).unwrap();
        let at = |needle: &str| r.find(needle).unwrap_or_else(|| panic!("нет {needle}: {r}"));
        assert!(at("</t:Attachments>") < at("<t:InReplyTo>&lt;m2@example.com&gt;</t:InReplyTo>"));
        assert!(at("<t:InReplyTo>") < at("<t:Culture>"));
        assert!(at("<t:CcRecipients>") < at("<t:References>&lt;m1@example.com&gt; &lt;m2@example.com&gt;</t:References>"));
        assert!(at("</t:References>") < at("</t:Message>"));
        // Обычное письмо этих полей не несёт и собирается как раньше.
        let plain = req_create_all(&d, Disposition::Draft, None, &[]).unwrap();
        assert!(!plain.contains("InReplyTo") && !plain.contains("References"));
        assert_eq!(plain, req_create_letter(&d, Disposition::Draft, None, &[], None).unwrap());

        let made = wrap(&format!("<m:CreateItemResponse {M}><m:ResponseMessages>\
<m:CreateItemResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode><m:Items>\
<t:Message><t:ItemId Id=\"AAMkDraft1=\" ChangeKey=\"CQAA\"/></t:Message></m:Items></m:CreateItemResponseMessage>\
</m:ResponseMessages></m:CreateItemResponse>"));
        assert_eq!(parse_create_id(&made).unwrap(), Some(("AAMkDraft1=".to_string(), "CQAA".to_string())));
        assert!(draft_untouched("CQAA", "CQAA"));
        assert!(!draft_untouched("CQAA", "CQAB"), "метка сменилась — черновик правили");
        assert!(draft_untouched("", "CQAB"), "без метки сравнивать не с чем");
        assert!(req_get_id("AAMk\"x").contains("<t:ItemId Id=\"AAMk&quot;x\"/>"));
        assert!(parse_create(&made).is_ok());
        // Отправленное без копии: письма в ответе нет — и это не ошибка.
        let sent = wrap(&format!("<m:CreateItemResponse {M}><m:ResponseMessages>\
<m:CreateItemResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode><m:Items/></m:CreateItemResponseMessage>\
</m:ResponseMessages></m:CreateItemResponse>"));
        assert_eq!(parse_create_id(&sent).unwrap(), None);
        // Отказ по схеме или полю лечится письмом без заголовков ответа;
        // отказ в доступе — нет.
        let refused = |code: &str| anyhow::Error::from(EwsError { code: code.into(), text: String::new() });
        assert!(shape_refused(&refused("ErrorSchemaValidation")));
        assert!(shape_refused(&refused("ErrorInvalidPropertySet")));
        assert!(!shape_refused(&refused("ErrorAccessDenied")));
        assert!(!shape_refused(&anyhow!("сеть")));
    }

    /// Вложения Exchange: id — из письма, содержимое — отдельным запросом;
    /// вложенное письмо приходит как MIME.
    #[test]
    fn vlozheniya_exchange() {
        let get = wrap(&format!("<m:GetItemResponse {M}><m:ResponseMessages>\
<m:GetItemResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode><m:Items><t:Message>\
<t:ItemId Id=\"AAMkA1=\"/><t:ParentFolderId Id=\"IN\"/><t:Subject>Счёт</t:Subject>\
<t:Attachments><t:FileAttachment><t:AttachmentId Id=\"ATT1=\"/><t:Name>r.pdf</t:Name><t:Size>12345</t:Size><t:IsInline>false</t:IsInline></t:FileAttachment>\
<t:FileAttachment><t:AttachmentId Id=\"ATT2=\"/><t:Name>image001.png</t:Name><t:Size>99</t:Size><t:IsInline>true</t:IsInline></t:FileAttachment>\
<t:ItemAttachment><t:AttachmentId Id=\"ATT3=\"/><t:Name>Пересланное</t:Name><t:Size>777</t:Size></t:ItemAttachment></t:Attachments>\
</t:Message></m:Items></m:GetItemResponseMessage></m:ResponseMessages></m:GetItemResponse>"));
        let refs = parse_attachment_refs(&get).unwrap();
        assert_eq!(refs, [
            AttRef { name: "r.pdf".into(), id: "ATT1=".into(), size: 12345, item: false },
            AttRef { name: "Пересланное".into(), id: "ATT3=".into(), size: 777, item: true },
        ], "картинка подписи — не вложение");
        let q = req_get_attachment("ATT1=\"/><x");
        assert!(q.contains("<t:AttachmentId Id=\"ATT1=&quot;/&gt;&lt;x\"/>"), "{q}");
        assert!(q.find("<m:AttachmentShape>").unwrap() < q.find("<m:AttachmentIds>").unwrap());
        let file = wrap(&format!("<m:GetAttachmentResponse {M}><m:ResponseMessages>\
<m:GetAttachmentResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode><m:Attachments>\
<t:FileAttachment><t:AttachmentId Id=\"ATT1=\"/><t:Name>r.pdf</t:Name><t:Content>JVBERi0x\r\nLjcgZmFrZQ==</t:Content></t:FileAttachment>\
</m:Attachments></m:GetAttachmentResponseMessage></m:ResponseMessages></m:GetAttachmentResponse>"));
        assert_eq!(parse_get_attachment(&file).unwrap(), b"%PDF-1.7 fake");
        let item = wrap(&format!("<m:GetAttachmentResponse {M}><m:ResponseMessages>\
<m:GetAttachmentResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode><m:Attachments>\
<t:ItemAttachment><t:AttachmentId Id=\"ATT3=\"/><t:Name>Пересланное</t:Name><t:Message>\
<t:MimeContent CharacterSet=\"UTF-8\">U3ViamVjdDogeA0KDQp5</t:MimeContent></t:Message></t:ItemAttachment>\
</m:Attachments></m:GetAttachmentResponseMessage></m:ResponseMessages></m:GetAttachmentResponse>"));
        assert_eq!(parse_get_attachment(&item).unwrap(), b"Subject: x\r\n\r\ny");
        let gone = wrap(&format!("<m:GetAttachmentResponse {M}><m:ResponseMessages>\
<m:GetAttachmentResponseMessage ResponseClass=\"Error\"><m:MessageText>нет</m:MessageText>\
<m:ResponseCode>ErrorItemNotFound</m:ResponseCode></m:GetAttachmentResponseMessage></m:ResponseMessages></m:GetAttachmentResponse>"));
        assert!(parse_get_attachment(&gone).is_err());
    }

    /// Поиск по всем папкам: один запрос с несколькими папками, ответ —
    /// по папке на каждую, отказ одной папки остальным не мешает.
    #[test]
    fn poisk_po_neskolkim_papkam() {
        let q = Query { folder: "*".into(), query: "договор".into(), from: String::new(), since: String::new(), limit: 5 };
        let r = req_find_multi(&["AAA=".into(), "BBB=".into()], &q).unwrap();
        assert!(r.contains("<m:ParentFolderIds><t:FolderId Id=\"AAA=\"/><t:FolderId Id=\"BBB=\"/></m:ParentFolderIds>"), "{r}");
        assert!(!r.contains("DistinguishedFolderId"), "{r}");
        assert!(r.contains("MaxEntriesReturned=\"5\""));
        let xml = r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<m:FindItemResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><m:ResponseMessages>
<m:FindItemResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:RootFolder IncludesLastItemInRange="true"><t:Items>
<t:Message><t:ItemId Id="AA1="/><t:Subject>Договор</t:Subject><t:DateTimeReceived>2026-12-27T10:00:00Z</t:DateTimeReceived><t:DisplayTo>Иван</t:DisplayTo><t:IsRead>true</t:IsRead></t:Message>
</t:Items></m:RootFolder></m:FindItemResponseMessage>
<m:FindItemResponseMessage ResponseClass="Error"><m:MessageText>нет доступа</m:MessageText><m:ResponseCode>ErrorAccessDenied</m:ResponseCode></m:FindItemResponseMessage>
<m:FindItemResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:RootFolder IncludesLastItemInRange="true"><t:Items/></m:RootFolder></m:FindItemResponseMessage>
</m:ResponseMessages></m:FindItemResponse></s:Body></s:Envelope>"#;
        let got = parse_find_multi(xml).unwrap();
        assert_eq!(got.len(), 3);
        let first = got[0].as_ref().unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].subject, "Договор");
        assert_eq!(first[0].uid, Uid::Ews("AA1=".into()));
        assert!(first[0].received > 0);
        assert_eq!(got[1].as_ref().unwrap_err().code, "ErrorAccessDenied");
        assert!(got[2].as_ref().unwrap().is_empty());
    }

    #[test]
    fn adres_ews_i_ekranirovanie() {
        assert_eq!(default_url("mail0.corp.example"), "https://mail0.corp.example/EWS/Exchange.asmx");
        assert!(url_ok("https://mail0.corp.example/EWS/Exchange.asmx"));
        assert!(url_ok("https://mail0.corp.example:8443/EWS/Exchange.asmx"));
        assert_eq!(url_host("https://mail0.corp.example:8443/EWS/Exchange.asmx"), "mail0.corp.example:8443");
        assert!(!url_ok("http://mail0.corp.example/EWS/Exchange.asmx"), "без TLS пароль не уходит");
        assert!(!url_ok("https://mail0.corp.example/EWS/\"\nupload-file = /etc/passwd"));
        assert!(!url_ok("https:///EWS"));
        assert!(!url_ok("https://a b/"));
        assert_eq!(esc("a<b>&\"c'\u{1}\n"), "a&lt;b&gt;&amp;&quot;c&apos;\n");
    }

    #[test]
    fn konfig_curl_ne_lomaetsya_parolem() {
        let c = Creds { login: "CORP\\owner".into(), password: Zeroizing::new("p\"a\\ss\nurl = x".into()) };
        let cfg = curl_config("https://m.corp.example/EWS/Exchange.asmx", &c, "<?xml?><a>\n</a>").unwrap();
        let lines: Vec<&str> = cfg.lines().collect();
        assert_eq!(lines.len(), 5, "перевод строки в пароле — не новая директива: {}", cfg.as_str());
        assert_eq!(lines[1], "user = \"CORP\\\\owner:p\\\"a\\\\ss\\nurl = x\"");
        assert!(lines[4].starts_with("data-binary = \"<?xml"), "тело не файл: {}", lines[4]);
        let bad = Creds { login: "a:b".into(), password: Zeroizing::new("x".into()) };
        assert!(curl_config("https://m/", &bad, "<x/>").is_err());
        assert!(curl_quote("a\0b").is_err());
    }

    #[test]
    fn zaprosy_sobirayutsya_i_ekraniruyut() {
        let r = req_find_item(&FolderRef::Known("inbox"), &q("INBOX", "счёт <b>&", "ivan@corp.example", "2026-12-01")).unwrap();
        assert!(r.contains("RequestServerVersion Version=\"Exchange2010_SP2\""));
        assert!(r.contains("<t:DistinguishedFolderId Id=\"inbox\"/>"));
        assert!(r.contains("MaxEntriesReturned=\"20\""));
        assert!(r.contains("Value=\"2026-12-01T00:00:00Z\""), "{r}");
        assert!(r.contains("Value=\"счёт &lt;b&gt;&amp;\""), "{r}");
        assert!(r.contains("<t:And>"));
        assert!(r.contains("PropertyTag=\"0x5D02\""));
        assert!(!r.contains("<b>"));
        // Порядок элементов FindItem задан схемой.
        let pos = |s: &str| r.find(s).unwrap();
        assert!(pos("<m:ItemShape>") < pos("<m:IndexedPageItemView") && pos("<m:IndexedPageItemView") < pos("<m:Restriction>")
            && pos("<m:Restriction>") < pos("<m:SortOrder>") && pos("<m:SortOrder>") < pos("<m:ParentFolderIds>"));
        // Пустые условия — без ограничения вовсе.
        let r = req_find_item(&FolderRef::Id("AQ\"x".into()), &q("Работа", "", "", "")).unwrap();
        assert!(!r.contains("Restriction"));
        assert!(r.contains("<t:FolderId Id=\"AQ&quot;x\"/>"));
        assert!(req_find_item(&FolderRef::Known("inbox"), &q("INBOX", "", "", "вчера")).is_err());
        // Одно условие — без And.
        let r = restriction(&q("INBOX", "", "", "2026-01-05")).unwrap().unwrap();
        assert!(r.starts_with("<t:IsGreaterThanOrEqualTo>"), "{r}");

        let g = req_get_item("AAMk+/=");
        assert!(g.contains("<t:BodyType>Text</t:BodyType>"));
        assert!(g.find("<t:BodyType>").unwrap() < g.find("<t:AdditionalProperties>").unwrap());
        assert!(g.contains("<t:ItemId Id=\"AAMk+/=\"/>"));
        assert!(!g.contains("UpdateItem") && !g.contains("IsRead"), "чтение не снимает «непрочитанное»");
    }

    #[test]
    fn pismo_dlya_createitem() {
        let d = Draft { to: "Иван <ivan@corp.example>, acc@corp.example".into(), cc: "boss@corp.example".into(),
            subject: "Отчёт\r\n<x>".into(), text: "Строка 1\r\nA & B".into() };
        let x = req_create(&d, Disposition::Draft, None).unwrap();
        assert!(x.contains("MessageDisposition=\"SaveOnly\""));
        assert!(x.contains("<t:DistinguishedFolderId Id=\"drafts\"/>"));
        assert!(x.contains("<t:Subject>Отчёт&lt;x&gt;</t:Subject>"), "{x}");
        assert!(x.contains("<t:Body BodyType=\"Text\">Строка 1\nA &amp; B</t:Body>"), "{x}");
        assert!(x.contains("<t:Mailbox><t:Name>Иван</t:Name><t:EmailAddress>ivan@corp.example</t:EmailAddress></t:Mailbox>"), "{x}");
        assert!(x.contains("<t:CcRecipients><t:Mailbox><t:EmailAddress>boss@corp.example</t:EmailAddress>"));
        assert!(x.find("<t:Body").unwrap() < x.find("<t:ToRecipients>").unwrap());
        let s = req_create(&d, Disposition::SendAndSave, None).unwrap();
        assert!(s.contains("SendAndSaveCopy") && s.contains("Id=\"sentitems\""));
        let o = req_create(&d, Disposition::SendOnly, Some(("f.xfs", b"XFS1"))).unwrap();
        assert!(o.contains("MessageDisposition=\"SendOnly\"") && !o.contains("SavedItemFolderId"));
        assert!(o.contains("<t:FileAttachment><t:Name>f.xfs</t:Name>"));
        assert!(o.contains("<t:Content>WEZTMQ==</t:Content>"));
        assert!(o.find("<t:Attachments>").unwrap() < o.find("<t:ToRecipients>").unwrap(), "вложения до адресатов");
        let bad = Draft { to: "кому-то".into(), cc: String::new(), subject: String::new(), text: String::new() };
        assert!(req_create(&bad, Disposition::SendOnly, None).is_err());
    }

    /// HTML-тело и логотип вложением IsInline с ContentId; поля
    /// FileAttachment — в порядке схемы; файл передачи — обычным
    /// вложением следом.
    #[test]
    fn pismo_html_s_kartinkoy_vnutri() {
        let l = crate::share_send::file_letter(2, "me@corp.example", crate::share_send::PwWay::Other);
        let d = Draft { to: "ivan@corp.example".into(), cc: String::new(), subject: l.subject.clone(), text: l.text.clone() };
        let x = req_create_rich(&d, Disposition::SendOnly, Some(&l.html), Some(("f.xfs", b"XFS1"))).unwrap();
        assert!(x.contains("<t:Body BodyType=\"HTML\">&lt;!DOCTYPE html&gt;"), "{x}");
        assert!(x.contains(&format!("src=&quot;cid:{}&quot;", crate::share_send::LOGO_CID)), "ссылка на картинку");
        let inline = format!("<t:FileAttachment><t:Name>xfloat.png</t:Name><t:ContentType>image/png</t:ContentType>\
<t:ContentId>{}</t:ContentId><t:IsInline>true</t:IsInline><t:Content>iVBORw0KGgo", crate::share_send::LOGO_CID);
        assert!(x.contains(&inline), "{x}");
        assert!(x.find(&inline).unwrap() < x.find("<t:Name>f.xfs</t:Name>").unwrap());
        assert_eq!(x.matches("<t:Attachments>").count(), 1);
        assert!(x.find("</t:Attachments>").unwrap() < x.find("<t:ToRecipients>").unwrap());
        assert!(!x.contains("<t:Body BodyType=\"Text\">"));
        // Без HTML — как было.
        assert_eq!(req_create(&d, Disposition::SendOnly, None).unwrap(), req_create_rich(&d, Disposition::SendOnly, None, None).unwrap());
    }

    /// Черновик агента: HTML-тело как написано и два файла со своими
    /// типами — обычными вложениями, до адресатов; адресат черновику не
    /// обязателен.
    #[test]
    fn chernovik_s_oformleniem_i_dvumya_faylami() {
        let html = crate::mail::HtmlBody { html: "<p>Итоги: <b>ок</b></p><table><tr><td>A & B</td></tr></table>".into(), inline: vec![] };
        let d = Draft { to: String::new(), cc: String::new(), subject: "Отчёт".into(), text: "Итоги: ок".into() };
        let files: [(&str, &[u8]); 2] = [("отчёт.pdf", b"%PDF"), ("данные <1>.xlsx", b"PK")];
        let x = req_create_all(&d, Disposition::Draft, Some(&html), &files).unwrap();
        assert!(x.contains("MessageDisposition=\"SaveOnly\"") && x.contains("<t:DistinguishedFolderId Id=\"drafts\"/>"));
        assert!(x.contains("<t:Body BodyType=\"HTML\">&lt;p&gt;Итоги: &lt;b&gt;ок&lt;/b&gt;&lt;/p&gt;&lt;table&gt;&lt;tr&gt;&lt;td&gt;A &amp; B&lt;/td&gt;"), "{x}");
        assert!(x.contains("<t:FileAttachment><t:Name>отчёт.pdf</t:Name>\
<t:ContentType>application/pdf</t:ContentType><t:Content>JVBERg==</t:Content></t:FileAttachment>"), "{x}");
        assert!(x.contains("<t:Name>данные &lt;1&gt;.xlsx</t:Name>\
<t:ContentType>application/vnd.openxmlformats-officedocument.spreadsheetml.sheet</t:ContentType><t:Content>UEs=</t:Content>"), "{x}");
        assert_eq!(x.matches("<t:FileAttachment>").count(), 2);
        assert_eq!(x.matches("<t:Attachments>").count(), 1);
        assert!(!x.contains("IsInline") && !x.contains("ToRecipients"), "{x}");
        assert!(x.find("<t:Body").unwrap() < x.find("<t:Attachments>").unwrap());
        assert!(x.find("</t:Attachments>").unwrap() < x.find("<t:Culture>").unwrap());
        roxmltree::Document::parse(&x).expect("запрос — правильный XML");
        // Отправка того же письма: адресаты после вложений.
        let d = Draft { to: "ivan@example.com".into(), ..d };
        let s = req_create_all(&d, Disposition::SendAndSave, Some(&html), &files).unwrap();
        assert!(s.contains("SendAndSaveCopy") && s.find("</t:Attachments>").unwrap() < s.find("<t:ToRecipients>").unwrap());
        // Только файлы — тело текстом; без всего — как простое письмо.
        let t = req_create_all(&d, Disposition::Draft, None, &files[..1]).unwrap();
        assert!(t.contains("<t:Body BodyType=\"Text\">Итоги: ок</t:Body><t:Attachments>"));
        assert_eq!(req_create_all(&d, Disposition::Draft, None, &[]).unwrap(), req_create(&d, Disposition::Draft, None).unwrap());
    }

    /// Большое письмо: тело — файлом рядом, пароль по-прежнему только в
    /// конфиге, что уходит в stdin.
    #[test]
    fn bolshoe_telo_idyot_faylom() {
        let c = Creds { login: "CORP\\owner".into(), password: Zeroizing::new("p\"a\nss".into()) };
        let cfg = curl_config_file("https://m.example.com/EWS/Exchange.asmx", &c, std::path::Path::new("/tmp/xf dir/ews-up-1.bin")).unwrap();
        let lines: Vec<&str> = cfg.lines().collect();
        assert_eq!(lines.len(), 5, "{}", cfg.as_str());
        assert_eq!(lines[4], "data-binary = \"@/tmp/xf dir/ews-up-1.bin\"");
        assert!(lines[1].starts_with("user = \"CORP\\\\owner:p"));
        let win = curl_config_file("https://m.example.com/EWS/Exchange.asmx", &c, std::path::Path::new("C:\\Users\\u\\ews.bin")).unwrap();
        assert!(win.lines().last().unwrap().ends_with("\"@C:\\\\Users\\\\u\\\\ews.bin\""), "{}", win.as_str());
        // Запрос с вложениями на 25 МБ в строку конфига не влезает, а в потолок времянки — да.
        let big = 25 * 1024 * 1024 * 4 / 3 + 64 * 1024;
        assert!(big > MAX_REQUEST && big < MAX_BODY && INLINE_BODY < MAX_REQUEST);
    }

    #[test]
    fn papki_derevom() {
        let get = wrap(&format!("<m:GetFolderResponse {M}><m:ResponseMessages>\
<m:GetFolderResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode><m:Folders><t:Folder>\
<t:FolderId Id=\"IN\" ChangeKey=\"c\"/><t:DisplayName>Входящие</t:DisplayName></t:Folder></m:Folders></m:GetFolderResponseMessage>\
<m:GetFolderResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode><m:Folders><t:Folder>\
<t:FolderId Id=\"DR\" ChangeKey=\"c\"/><t:DisplayName>Черновики</t:DisplayName></t:Folder></m:Folders></m:GetFolderResponseMessage>\
<m:GetFolderResponseMessage ResponseClass=\"Error\"><m:MessageText>nope</m:MessageText><m:ResponseCode>ErrorFolderNotFound</m:ResponseCode></m:GetFolderResponseMessage>\
</m:ResponseMessages></m:GetFolderResponse>"));
        let g = parse_get_folder(&get).unwrap();
        assert_eq!(g.len(), 3);
        assert_eq!(g[0].as_ref().unwrap(), &("IN".to_string(), "Входящие".to_string()));
        assert_eq!(g[2].as_ref().unwrap_err().code, "ErrorFolderNotFound");

        let find = wrap(&format!("<m:FindFolderResponse {M}><m:ResponseMessages>\
<m:FindFolderResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode>\
<m:RootFolder TotalItemsInView=\"6\" IncludesLastItemInRange=\"true\"><t:Folders>\
<t:Folder><t:FolderId Id=\"IN\"/><t:ParentFolderId Id=\"ROOT\"/><t:FolderClass>IPF.Note</t:FolderClass><t:DisplayName>Входящие</t:DisplayName></t:Folder>\
<t:Folder><t:FolderId Id=\"P1\"/><t:ParentFolderId Id=\"IN\"/><t:FolderClass>IPF.Note</t:FolderClass><t:DisplayName>Проекты</t:DisplayName></t:Folder>\
<t:Folder><t:FolderId Id=\"P2\"/><t:ParentFolderId Id=\"P1\"/><t:DisplayName>2026 &amp; далее</t:DisplayName></t:Folder>\
<t:Folder><t:FolderId Id=\"DR\"/><t:ParentFolderId Id=\"ROOT\"/><t:FolderClass>IPF.Note</t:FolderClass><t:DisplayName>Черновики</t:DisplayName></t:Folder>\
<t:CalendarFolder><t:FolderId Id=\"CAL\"/><t:ParentFolderId Id=\"ROOT\"/><t:FolderClass>IPF.Appointment</t:FolderClass><t:DisplayName>Календарь</t:DisplayName></t:CalendarFolder>\
<t:ContactsFolder><t:FolderId Id=\"CON\"/><t:ParentFolderId Id=\"ROOT\"/><t:FolderClass>IPF.Contact</t:FolderClass><t:DisplayName>Контакты</t:DisplayName></t:ContactsFolder>\
</t:Folders></m:RootFolder></m:FindFolderResponseMessage></m:ResponseMessages></m:FindFolderResponse>"));
        let raw = parse_find_folder(&find).unwrap();
        assert_eq!(raw.len(), 6);
        let t = tree(&raw, &[("IN".into(), ""), ("DR".into(), "drafts")], "IN");
        let names: Vec<&str> = t.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["INBOX", "INBOX/Проекты", "INBOX/Проекты/2026 & далее", "Черновики"]);
        assert_eq!(t[3].special, "drafts");
        assert_eq!(pick(&t, "черновики").unwrap().id, "DR");
        assert_eq!(pick(&t, "2026 & далее").unwrap().id, "P2", "по имени, если оно одно");
        assert!(pick(&t, "Календарь").is_err(), "не почта");
    }

    #[test]
    fn poisk_i_pismo() {
        let find = wrap(&format!("<m:FindItemResponse {M}><m:ResponseMessages>\
<m:FindItemResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode>\
<m:RootFolder IndexedPagingOffset=\"2\" TotalItemsInView=\"57\" IncludesLastItemInRange=\"false\"><t:Items>\
<t:Message><t:ItemId Id=\"AAMkA1=\" ChangeKey=\"CQ\"/><t:Subject>Счёт № 7</t:Subject><t:DateTimeReceived>2026-12-07T10:00:00Z</t:DateTimeReceived>\
<t:DisplayTo>Owner; Бухгалтерия</t:DisplayTo><t:From><t:Mailbox><t:Name>Иван Петров</t:Name><t:EmailAddress>ivan@corp.example</t:EmailAddress>\
<t:RoutingType>SMTP</t:RoutingType></t:Mailbox></t:From><t:IsRead>false</t:IsRead></t:Message>\
<t:MeetingRequest><t:ItemId Id=\"AAMkA2=\"/><t:Subject>Встреча</t:Subject><t:From><t:Mailbox><t:Name>Анна</t:Name>\
<t:EmailAddress>/O=CORP/OU=EXCHANGE/CN=RECIPIENTS/CN=ANNA</t:EmailAddress><t:RoutingType>EX</t:RoutingType></t:Mailbox></t:From>\
<t:IsRead>true</t:IsRead></t:MeetingRequest>\
</t:Items></m:RootFolder></m:FindItemResponseMessage></m:ResponseMessages></m:FindItemResponse>"));
        let h = parse_find_item(&find).unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].uid, Uid::Ews("AAMkA1=".into()));
        assert_eq!(h[0].from, "Иван Петров <ivan@corp.example>");
        assert_eq!(h[0].to, "Owner, Бухгалтерия");
        assert_eq!(h[0].subject, "Счёт № 7");
        assert!(!h[0].seen);
        assert_eq!(h[1].from, "Анна", "внутренний адрес Exchange человеку не показываем");
        assert!(h[1].seen);
        assert_eq!(serde_json::to_value(&h[0]).unwrap()["uid"], "AAMkA1=", "uid — строка");

        let get = wrap(&format!("<m:GetItemResponse {M}><m:ResponseMessages>\
<m:GetItemResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode><m:Items><t:Message>\
<t:ItemId Id=\"AAMkA1=\"/><t:ParentFolderId Id=\"IN\"/><t:Subject>Счёт</t:Subject>\
<t:Body BodyType=\"Text\" IsTruncated=\"false\">Добрый день,\r\n\r\n\r\n\r\nсчёт &lt;во вложении&gt;.</t:Body>\
<t:Attachments><t:FileAttachment><t:AttachmentId Id=\"x\"/><t:Name>r.pdf</t:Name><t:Size>12345</t:Size><t:IsInline>false</t:IsInline></t:FileAttachment>\
<t:FileAttachment><t:Name>image001.png</t:Name><t:Size>99</t:Size><t:IsInline>true</t:IsInline></t:FileAttachment>\
<t:ItemAttachment><t:Name>Пересланное</t:Name><t:Size>777</t:Size></t:ItemAttachment></t:Attachments>\
<t:DateTimeSent>2026-12-07T09:59:00Z</t:DateTimeSent><t:DateTimeReceived>2026-12-07T10:00:00Z</t:DateTimeReceived>\
<t:ToRecipients><t:Mailbox><t:Name>Owner</t:Name><t:EmailAddress>owner@corp.example</t:EmailAddress><t:RoutingType>SMTP</t:RoutingType></t:Mailbox></t:ToRecipients>\
<t:From><t:Mailbox><t:Name>ivan@corp.example</t:Name><t:EmailAddress>ivan@corp.example</t:EmailAddress></t:Mailbox></t:From>\
<t:InternetMessageId>&lt;abc@corp.example&gt;</t:InternetMessageId></t:Message></m:Items></m:GetItemResponseMessage>\
</m:ResponseMessages></m:GetItemResponse>"));
        let (l, parent) = parse_get_item(&get).unwrap();
        assert_eq!(parent, "IN");
        assert_eq!(l.from, "ivan@corp.example", "имя равно адресу — без повтора");
        assert_eq!(l.to, "Owner <owner@corp.example>");
        assert_eq!(l.cc, "");
        assert_eq!(l.text, "Добрый день,\n\nсчёт <во вложении>.");
        assert_eq!(l.date, "2026-12-07T09:59:00Z");
        assert_eq!(l.message_id, "<abc@corp.example>");
        assert!(!l.truncated);
        assert_eq!(l.attachments.len(), 2, "встроенная картинка — не вложение");
        assert_eq!(l.attachments[0]["name"], "r.pdf");
        assert_eq!(l.attachments[0]["size"], 12345);
        assert_eq!(l.attachments[1]["name"], "Пересланное");
    }

    #[test]
    fn otkazy_exchange() {
        let err = wrap(&format!("<m:GetItemResponse {M}><m:ResponseMessages>\
<m:GetItemResponseMessage ResponseClass=\"Error\"><m:MessageText>The specified object was not found in the store.</m:MessageText>\
<m:ResponseCode>ErrorItemNotFound</m:ResponseCode><m:DescriptiveLinkKey>0</m:DescriptiveLinkKey><m:Items/></m:GetItemResponseMessage>\
</m:ResponseMessages></m:GetItemResponse>"));
        let e = parse_get_item(&err).unwrap_err();
        assert_eq!(e.downcast_ref::<EwsError>().unwrap().code, "ErrorItemNotFound");
        assert!(format!("{e:#}").contains("ErrorItemNotFound"));

        let fault = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault>\
<faultcode xmlns:a=\"http://schemas.microsoft.com/exchange/services/2006/types\">a:ErrorSchemaValidation</faultcode>\
<faultstring xml:lang=\"en-US\">The request failed schema validation: bad element.</faultstring>\
<detail><e:ResponseCode xmlns:e=\"http://schemas.microsoft.com/exchange/services/2006/errors\">ErrorSchemaValidation</e:ResponseCode>\
<e:Message xmlns:e=\"http://schemas.microsoft.com/exchange/services/2006/errors\">The request failed schema validation.</e:Message></detail>\
</s:Fault></s:Body></s:Envelope>";
        let e = parse_create(fault).unwrap_err();
        let ee = e.downcast_ref::<EwsError>().unwrap();
        assert_eq!(ee.code, "ErrorSchemaValidation");
        assert!(ee.text.contains("schema validation"));
        let h = http_err(500, fault, "https://m/EWS/Exchange.asmx", false);
        assert!(h.to_string().contains("ErrorSchemaValidation"), "{h}");

        // Статусы без SOAP — словами.
        assert!(http_err(401, "", "u", false).to_string().contains(t2("неверный логин или пароль", "wrong Exchange login")));
        assert!(http_err(404, "", "https://m/x", false).to_string().contains("https://m/x"));
        assert!(http_err(302, "<html>", "u", false).to_string().contains("Exchange.asmx"));
        // DTD не принимаем: ни сущностей-бомб, ни внешних ссылок.
        let bomb = "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY x \"xx\">]><a>&x;</a>";
        assert!(parse(bomb).is_err());
        assert!(parse_find_item("<not xml").is_err());
    }

    #[test]
    fn vyvod_curl_i_proba() {
        assert_eq!(split_status("<x/>\nXFLOAT-HTTP 200"), (200, "<x/>"));
        assert_eq!(split_status("\nXFLOAT-HTTP 401"), (401, ""));
        assert_eq!(split_status("garbage"), (0, "garbage"));
        let e = curl_exit_err(60, "curl: (60) SSL certificate problem: self signed certificate\n", "m.corp.example");
        assert!(e.to_string().contains("SSL certificate problem: self signed"), "{e}");
        assert!(!e.to_string().contains("(60)"));
        assert!(curl_exit_err(6, "", "m.corp.example").to_string().contains("m.corp.example"));
        let h = "HTTP/1.1 401 Unauthorized\r\nServer: \r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM\r\n\r\n";
        assert!(probe_says_ews(h));
        assert!(!probe_says_ews("HTTP/1.1 404 Not Found\r\n\r\n"));
        assert!(!probe_says_ews("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=x\r\n"));
        assert!(id_ok("AAMkADk2+/=_-"));
        assert!(!id_ok("AA\"/><x"));
        assert!(!id_ok(""));
        assert_eq!(short_id("AAMkADk2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1234567890"), "…1234567890");
    }

    #[test]
    fn uborka_zaprosy() {
        use crate::mail_org::{Filter, Match};
        let now = 1_765_620_000; // 2025-12-13T10:00:00Z
        let f = Filter {
            m: Match { from_contains: "mail.vendor.example".into(), subject_starts: "Secure link to log in".into(),
                       subject_contains: "<Claude>".into() },
            older_than_hours: 24,
            since: String::new(),
        };
        let r = req_find_org(&FolderRef::Known("inbox"), &f, now, 200, 400).unwrap();
        assert!(r.contains("<t:IsLessThan><t:FieldURI FieldURI=\"item:DateTimeReceived\"/>"), "{r}");
        assert!(r.contains("Value=\"2025-12-12T10:00:00Z\""), "сутки назад: {r}");
        assert!(r.contains("ContainmentMode=\"Prefixed\" ContainmentComparison=\"IgnoreCase\"><t:FieldURI FieldURI=\"item:Subject\"/><t:Constant Value=\"Secure link to log in\"/>"), "{r}");
        assert!(r.contains("Value=\"&lt;Claude&gt;\""), "экранирование: {r}");
        assert!(r.contains("PropertyTag=\"0x5D02\""), "отправитель и по SMTP-адресу");
        assert!(r.contains("<t:And>"));
        assert!(r.contains("Order=\"Ascending\""), "старые первыми");
        assert!(r.contains("Offset=\"400\"") && r.contains("MaxEntriesReturned=\"200\""));
        let pos = |s: &str| r.find(s).unwrap();
        assert!(pos("<m:IndexedPageItemView") < pos("<m:Restriction>") && pos("<m:Restriction>") < pos("<m:SortOrder>"));
        // Только возраст — одно условие без And; «с даты» — не раньше полуночи UTC.
        let only = Filter { older_than_hours: 1, ..Default::default() };
        assert!(org_restriction(&only, now).unwrap().unwrap().starts_with("<t:IsLessThan>"));
        let since = Filter { since: "2025-12-01".into(), ..Default::default() };
        assert!(org_restriction(&since, now).unwrap().unwrap().contains("Value=\"2025-12-01T00:00:00Z\""));
        let bad = Filter { m: Match { from_contains: "a\nb".into(), ..Default::default() }, ..Default::default() };
        assert!(req_find_org(&FolderRef::Known("inbox"), &bad, now, 10, 0).is_err());

        let c = req_create_folder(&FolderRef::Known("inbox"), "Счета & <акты>");
        assert!(c.contains("<m:ParentFolderId><t:DistinguishedFolderId Id=\"inbox\"/></m:ParentFolderId>"), "{c}");
        assert!(c.contains("<t:DisplayName>Счета &amp; &lt;акты&gt;</t:DisplayName>"), "{c}");
        assert!(c.find("<t:FolderClass>IPF.Note</t:FolderClass>").unwrap() < c.find("<t:DisplayName>").unwrap(),
            "класс раньше имени — так велит схема");
        let root = req_create_folder(&FolderRef::Known("msgfolderroot"), "Счета");
        assert!(root.contains("Id=\"msgfolderroot\""));

        let m = req_move(&["AA1=".into(), "AA\"2".into()], &FolderRef::Known("deleteditems"));
        assert!(m.contains("<m:ToFolderId><t:DistinguishedFolderId Id=\"deleteditems\"/></m:ToFolderId>"), "{m}");
        assert!(m.contains("<t:ItemId Id=\"AA1=\"/><t:ItemId Id=\"AA&quot;2\"/>"), "{m}");
        assert!(!m.contains("DeleteItem") && !m.contains("HardDelete"), "насовсем не удаляем никогда");
        let m2 = req_move(&["X".into()], &FolderRef::Id("F1".into()));
        assert!(m2.contains("<m:ToFolderId><t:FolderId Id=\"F1\"/></m:ToFolderId>"));

        let g = req_get_heads(&["AA1=".into()]);
        assert!(g.contains("item:ParentFolderId") && !g.contains("item:Body"), "тела писем не просим");
    }

    #[test]
    fn uborka_otvety() {
        let ok = wrap(&format!("<m:CreateFolderResponse {M}><m:ResponseMessages>\
<m:CreateFolderResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode>\
<m:Folders><t:Folder><t:FolderId Id=\"NEWF\" ChangeKey=\"AQ\"/></t:Folder></m:Folders></m:CreateFolderResponseMessage>\
</m:ResponseMessages></m:CreateFolderResponse>"));
        assert_eq!(parse_create_folder(&ok).unwrap(), "NEWF");
        let exists = wrap(&format!("<m:CreateFolderResponse {M}><m:ResponseMessages>\
<m:CreateFolderResponseMessage ResponseClass=\"Error\"><m:MessageText>A folder with the specified name already exists.</m:MessageText>\
<m:ResponseCode>ErrorFolderExists</m:ResponseCode><m:DescriptiveLinkKey>0</m:DescriptiveLinkKey><m:Folders/></m:CreateFolderResponseMessage>\
</m:ResponseMessages></m:CreateFolderResponse>"));
        let e = parse_create_folder(&exists).unwrap_err();
        assert_eq!(e.downcast_ref::<EwsError>().unwrap().code, "ErrorFolderExists");
        assert!(e.to_string().contains(t2("такая папка уже есть", "such a folder already exists")), "{e}");

        let mv = wrap(&format!("<m:MoveItemResponse {M}><m:ResponseMessages>\
<m:MoveItemResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode><m:Items/></m:MoveItemResponseMessage>\
<m:MoveItemResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode><m:Items/></m:MoveItemResponseMessage>\
<m:MoveItemResponseMessage ResponseClass=\"Error\"><m:MessageText>The specified object was not found in the store.</m:MessageText>\
<m:ResponseCode>ErrorItemNotFound</m:ResponseCode><m:DescriptiveLinkKey>0</m:DescriptiveLinkKey><m:Items/></m:MoveItemResponseMessage>\
</m:ResponseMessages></m:MoveItemResponse>"));
        let (n, errs) = parse_move(&mv).unwrap();
        assert_eq!(n, 2);
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].code, "ErrorItemNotFound");
        assert!(parse_move(&wrap(&format!("<m:MoveItemResponse {M}><m:ResponseMessages/></m:MoveItemResponse>"))).is_err(),
            "пустой ответ — не «переложено 0»");
        let fault = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault>\
<faultcode>a:ErrorSchemaValidation</faultcode><faultstring>bad</faultstring></s:Fault></s:Body></s:Envelope>";
        assert!(parse_move(fault).is_err());

        // Страница поиска: «есть ли ещё» и время прихода.
        let page = wrap(&format!("<m:FindItemResponse {M}><m:ResponseMessages>\
<m:FindItemResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode>\
<m:RootFolder IndexedPagingOffset=\"1\" TotalItemsInView=\"3\" IncludesLastItemInRange=\"false\"><t:Items>\
<t:Message><t:ItemId Id=\"L1=\"/><t:Subject>Secure link to log in to Vendor</t:Subject>\
<t:DateTimeReceived>2025-12-11T08:30:00Z</t:DateTimeReceived><t:From><t:Mailbox><t:Name>Vendor</t:Name>\
<t:EmailAddress>no-reply-x1@mail.vendor.example</t:EmailAddress><t:RoutingType>SMTP</t:RoutingType></t:Mailbox></t:From>\
<t:IsRead>false</t:IsRead></t:Message></t:Items></m:RootFolder></m:FindItemResponseMessage></m:ResponseMessages></m:FindItemResponse>"));
        let (h, more) = parse_find_page(&page).unwrap();
        assert!(more);
        assert_eq!(h[0].received, 1_765_441_800);
        assert_eq!(h[0].from, "Vendor <no-reply-x1@mail.vendor.example>");
        let last = page.replace("IncludesLastItemInRange=\"false\"", "IncludesLastItemInRange=\"true\"");
        assert!(!parse_find_page(&last).unwrap().1);

        // Заголовки по id: письмо и его папка; пропавшее — отказом по месту.
        let heads = wrap(&format!("<m:GetItemResponse {M}><m:ResponseMessages>\
<m:GetItemResponseMessage ResponseClass=\"Success\"><m:ResponseCode>NoError</m:ResponseCode><m:Items><t:Message>\
<t:ItemId Id=\"A1=\"/><t:ParentFolderId Id=\"IN\"/><t:Subject>Your receipt</t:Subject>\
<t:DateTimeReceived>2025-12-10T00:00:00Z</t:DateTimeReceived><t:From><t:Mailbox><t:Name>Vendor</t:Name>\
<t:EmailAddress>billing@mail.vendor.example</t:EmailAddress></t:Mailbox></t:From></t:Message></m:Items></m:GetItemResponseMessage>\
<m:GetItemResponseMessage ResponseClass=\"Error\"><m:ResponseCode>ErrorItemNotFound</m:ResponseCode><m:Items/></m:GetItemResponseMessage>\
</m:ResponseMessages></m:GetItemResponse>"));
        let got = parse_get_heads(&heads).unwrap();
        assert_eq!(got.len(), 2);
        let (h, parent) = got[0].as_ref().unwrap();
        assert_eq!(parent, "IN");
        assert_eq!(h.uid, Uid::Ews("A1=".into()));
        assert_eq!(h.subject, "Your receipt");
        assert!(h.received > 0);
        assert_eq!(got[1].as_ref().unwrap_err().code, "ErrorItemNotFound");
    }
}
