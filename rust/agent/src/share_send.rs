
use serde_json::Value;
use std::path::{Path, PathBuf};

use crate::daemon::t2;
use crate::people::Person;
use crate::tg_fmt::Fmt;

/// Имя файла у получателя: то же, что у «Сохранить файл» в окне.
pub const FILE_NAME: &str = "xfloat-peredacha.xfs";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Tg,
    Mail,
}

impl Kind {
    pub fn code(self) -> &'static str {
        match self {
            Kind::Tg => "tg",
            Kind::Mail => "mail",
        }
    }

    fn parse(s: &str) -> Option<Kind> {
        match s.trim().to_lowercase().as_str() {
            "tg" | "telegram" => Some(Kind::Tg),
            "mail" | "email" | "почта" => Some(Kind::Mail),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Via {
    pub kind: Kind,
    /// Пусто у почты — служба возьмёт единственный ящик.
    pub account: String,
    pub dest: String,
    /// Как адресат называется человеку: название чата или адрес.
    pub shown: String,
}

impl Via {
    /// Словами для подтверждения и журнала: «Telegram «Иван» (main)»,
    /// «почта ivan@example.com (gmail)».
    pub fn words(&self) -> String {
        let who = if self.shown.is_empty() { &self.dest } else { &self.shown };
        let acc = if self.account.is_empty() { String::new() } else { format!(" ({})", self.account) };
        match self.kind {
            Kind::Tg => crate::f2!("Telegram «{}»{}", "Telegram “{}”{}", who, acc),
            Kind::Mail => crate::f2!("почта {}{}", "mail {}{}", who, acc),
        }
    }

    /// Тот же канал: один вид связи. Два разных аккаунта Telegram к
    /// одному человеку — всё равно его один Telegram.
    pub fn same_as(&self, o: &Via) -> bool {
        self.kind == o.kind
    }
}

/// Канал по запросу: строка «tg»/«mail» или объект {kind, account,
/// chat|to}. Чего не хватает — берём из карточки человека.
pub fn parse_via(v: Option<&Value>, person: Option<&Person>, fallback: Option<Kind>) -> Result<Via, String> {
    let s = |k: &str| v.and_then(|o| o.get(k)).and_then(Value::as_str).map(str::trim).unwrap_or("").to_string();
    let kind = match v {
        Some(Value::String(k)) => Kind::parse(k),
        Some(Value::Object(_)) => Kind::parse(&s("kind")).or_else(|| {
            if !s("to").is_empty() { Some(Kind::Mail) } else if v.and_then(|o| o.get("chat")).is_some() { Some(Kind::Tg) } else { None }
        }),
        _ => None,
    }
    .or(fallback)
    .ok_or_else(|| t2("не указан канал: tg или mail", "no channel given: tg or mail").to_string())?;
    let chat = match v.and_then(|o| o.get("chat")) {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(c)) => c.trim().to_string(),
        _ => String::new(),
    };
    let mut via = Via { kind, account: s("account"), dest: String::new(), shown: String::new() };
    match kind {
        Kind::Tg => {
            let tg = person.and_then(|p| p.telegram.as_ref());
            via.dest = if chat.is_empty() { tg.map(|t| t.chat.clone()).unwrap_or_default() } else { chat };
            if via.account.is_empty() {
                via.account = tg.map(|t| t.account.clone()).unwrap_or_default();
            }
            if let Some(t) = tg.filter(|t| t.chat == via.dest) {
                via.shown = t.title.clone();
            }
            if via.dest.is_empty() {
                return Err(t2("нет чата Telegram: у человека он не записан и в запросе не указан",
                              "no Telegram chat: the person has none and the request names none").into());
            }
        }
        Kind::Mail => {
            let to = s("to");
            via.dest = if to.is_empty() { person.map(|p| p.email.clone()).unwrap_or_default() } else { to };
            via.shown = via.dest.clone();
            if via.dest.is_empty() {
                return Err(t2("нет адреса почты: у человека он не записан и в запросе не указан",
                              "no email address: the person has none and the request names none").into());
            }
        }
    }
    Ok(via)
}

/// Каналы по умолчанию для человека: файл — Telegram, фраза — почта
/// (есть оба); иначе тот, что есть. Нет ничего — `None`.
pub fn defaults(p: &Person) -> Option<(Kind, Kind)> {
    match (p.telegram.is_some(), !p.email.is_empty()) {
        (true, true) => Some((Kind::Tg, Kind::Mail)),
        (true, false) => Some((Kind::Tg, Kind::Tg)),
        (false, true) => Some((Kind::Mail, Kind::Mail)),
        (false, false) => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Файл — Telegram, пароль — почта (по умолчанию, рекомендуется).
    TgMail,
    /// Файл — почта, пароль — Telegram.
    MailTg,
    /// Только Telegram: два сообщения в один чат.
    TgTwo,
    /// Только Telegram: одно сообщение — файл с паролем в подписи.
    TgOne,
    /// Только почта: два письма.
    MailTwo,
    /// Только почта: одно письмо, файл и пароль вместе.
    MailOne,
}

impl Mode {
    pub const ALL: [&'static str; 6] = ["tg_mail", "mail_tg", "tg_two", "tg_one", "mail_two", "mail_one"];

    pub fn parse(s: &str) -> Result<Mode, String> {
        Ok(match s.trim() {
            "tg_mail" => Mode::TgMail,
            "mail_tg" => Mode::MailTg,
            "tg_two" => Mode::TgTwo,
            "tg_one" => Mode::TgOne,
            "mail_two" => Mode::MailTwo,
            "mail_one" => Mode::MailOne,
            other => return Err(crate::f2!("неизвестный mode «{}»: {}", "unknown mode “{}”: {}",
                other, Mode::ALL.join(", "))),
        })
    }

    /// Вид канала файла и пароля.
    pub fn kinds(self) -> (Kind, Kind) {
        match self {
            Mode::TgMail => (Kind::Tg, Kind::Mail),
            Mode::MailTg => (Kind::Mail, Kind::Tg),
            Mode::TgTwo | Mode::TgOne => (Kind::Tg, Kind::Tg),
            Mode::MailTwo | Mode::MailOne => (Kind::Mail, Kind::Mail),
        }
    }

    /// Один канал на оба — согласие в самом выборе.
    pub fn same(self) -> bool {
        !matches!(self, Mode::TgMail | Mode::MailTg)
    }

    /// Файл и пароль одним сообщением или письмом.
    pub fn together(self) -> bool {
        matches!(self, Mode::TgOne | Mode::MailOne)
    }
}

/// Каналы из запроса — до проверки аккаунтов: файл, пароль, одним ли
/// письмом и есть ли согласие на один канал.
#[derive(Debug)]
pub struct Ask {
    pub file: Via,
    pub phrase: Via,
    pub together: bool,
    pub same_ok: bool,
}

/// Разобрать `mode` / `file_via` / `phrase_via` / `same_channel` /
/// `together`. `mode` задаёт виды каналов (и согласие); `file_via` и
/// `phrase_via` уточняют аккаунт, чат и адрес — и обязаны с ним
/// совпадать по виду. Без пароля в запросе у режимов «одним каналом»
/// пароль идёт туда же, куда файл.
pub fn ask_vias(req: &Value, person: &Person) -> Result<Ask, String> {
    let flag = |k: &str| req.get(k).and_then(Value::as_bool) == Some(true);
    let mode = match req.get("mode").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        Some(m) => Some(Mode::parse(m)?),
        None => None,
    };
    let together = flag("together") || mode.is_some_and(Mode::together);
    let same_ok = flag("same_channel") || mode.is_some_and(Mode::same);
    let (fk, pk) = match mode {
        Some(m) => {
            let (a, b) = m.kinds();
            (Some(a), Some(b))
        }
        None if together => (Some(Kind::Mail), Some(Kind::Mail)),
        None => defaults(person).unzip(),
    };
    let file = parse_via(req.get("file_via"), Some(person), fk)?;
    let one_way = together || mode.is_some_and(Mode::same);
    let phrase = match req.get("phrase_via") {
        None if one_way => file.clone(),
        v => parse_via(v, Some(person), pk)?,
    };
    if let Some(m) = mode {
        if (file.kind, phrase.kind) != m.kinds() {
            return Err(t2("file_via / phrase_via не совпадают с mode по виду канала",
                          "file_via / phrase_via do not match mode in channel kind").into());
        }
    }
    Ok(Ask { file, phrase, together, same_ok })
}

/// Одно письмо или одно сообщение на оба (`together`): тот же вид
/// канала, тот же аккаунт (ящик) и тот же адресат у файла и пароля, и
/// только с явного согласия (`same_channel`) — кто получит это письмо
/// или сообщение, откроет записи.
pub fn check_together(file: &Via, phrase: &Via, consent: bool) -> Result<(), String> {
    if file.kind != phrase.kind {
        return Err(t2("одним сообщением — только одним каналом: файл и пароль оба через tg или оба через mail",
                      "one message means one channel: both the file and the password by tg or both by mail").into());
    }
    if file.account != phrase.account || !file.dest.trim().eq_ignore_ascii_case(phrase.dest.trim()) {
        return Err(t2("одним сообщением — один аккаунт и один адресат у файла и пароля",
                      "one message means one account and one recipient for the file and the password").into());
    }
    if !consent {
        return Err(t2(
            "файл и пароль в одном сообщении — кто его получит, откроет записи. Подтвердите явно (same_channel)",
            "the file and the password in one message — whoever gets it opens the records. Confirm explicitly (same_channel)").into());
    }
    Ok(())
}

/// «Одним письмом» или «одним сообщением» — словами.
fn together_words(kind: Kind) -> &'static str {
    match kind {
        Kind::Mail => t2("одним письмом", "in one email"),
        Kind::Tg => t2("одним сообщением", "in one message"),
    }
}

/// Где пароль относительно сообщения с файлом — от этого слова в нём.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PwWay {
    /// Другим каналом.
    Other,
    /// Той же почтой, отдельным письмом.
    NextMail,
    /// Тем же чатом Telegram, следующим сообщением.
    Below,
    /// В этом же письме (`together`).
    Inside,
}

impl PwWay {
    pub fn of(file: &Via, phrase: &Via, together: bool) -> PwWay {
        match (file.kind, phrase.kind) {
            _ if together => PwWay::Inside,
            (Kind::Tg, Kind::Tg) if file.dest == phrase.dest => PwWay::Below,
            (Kind::Mail, Kind::Mail) => PwWay::NextMail,
            _ => PwWay::Other,
        }
    }
}

/// Отказ «один канал на оба» — если не было явного согласия.
pub fn check_split(file: &Via, phrase: &Via, same_ok: bool) -> Result<(), String> {
    if file.same_as(phrase) && !same_ok {
        return Err(t2(
            "файл и пароль пойдут одним каналом — кто перехватит его, прочитает всё. Выберите разные каналы или подтвердите явно (same_channel)",
            "the file and the password would travel the same channel — whoever intercepts it reads everything. Pick different channels or confirm explicitly (same_channel)").into());
    }
    Ok(())
}

// ───────────────────────────── что пишем ─────────────────────────────
//
// Тексты нейтральны: без имён записей (переписка может попасть не туда,
// и названия систем там лишние — они внутри шифрованного файла), только
// число. Письмо — карточкой HTML с логотипом (картинка внутри письма,
// `cid:`, а не ссылкой наружу — почтовики режут внешние картинки) и
// простым текстом рядом. Telegram — короткий текст с разметкой.

pub const XFLOAT_SITE: &str = "https://xfloat.code-nox.com";

/// Девиз под словом «xFloat» — один на оба языка.
pub const SLOGAN: &str = "Safe secrets. Safe confidence. Safe sharing";

/// Логотип внутри письма: на него ссылается `cid:`.
pub const LOGO_CID: &str = "xfloat-logo@xfloat.example";
const LOGO_NAME: &str = "xfloat.png";
const LOGO_PNG: &[u8] = include_bytes!("../assets/xfloat-logo-128.png");

/// Начало сообщения с паролем — по нему `mcp::hide_share_phrases`
/// прячет 12 слов от агента в любом виде этого сообщения (текст, HTML,
/// Telegram). Менять — только вместе с ним.
pub const PHRASE_MARKS: [&str; 2] = ["Пароль к файлу xFloat", "Password for the xFloat file"];

/// Страница «Скопировать пароль» (site/copy-worker): скрипт копирования
/// в письмо не пустят, а страница по ссылке — может. Слова идут во
/// фрагменте `#…`: браузер его на сервер не отправляет.
/// `mcp::hide_share_phrases` прячет фрагмент от агента.
pub const COPY_PAGE: &str = "https://xfloat.code-nox.com/";

pub fn copy_link(words: &[&str]) -> String {
    use base64::Engine as _;
    match bip39::Mnemonic::parse_normalized(&words.join(" ")) {
        Ok(m) => format!("{COPY_PAGE}#k={}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(m.to_entropy())),
        Err(_) => format!("{COPY_PAGE}#{}", words.join("-")),
    }
}

pub fn site() -> String {
    std::fs::read_to_string(crate::daemon::config_dir().join("app-settings.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.get("share_site").and_then(Value::as_str).map(|s| s.trim().trim_end_matches('/').to_string()))
        .filter(|s| s.len() > 8 && s.starts_with("https://") && !s.contains(|c: char| c.is_whitespace() || "\"'<>\\".contains(c)))
        .unwrap_or_else(|| XFLOAT_SITE.to_string())
}

/// Сайт словами: «xfloat.code-nox.com».
fn site_shown(site: &str) -> String {
    site.trim_start_matches("https://").trim_end_matches('/').to_string()
}

/// Письмо передачи: тема, простой текст и HTML с логотипом. Текст и
/// HTML стираются из памяти, когда письмо больше не нужно, — в письме с
/// паролем там 12 слов.
pub struct Letter {
    pub subject: String,
    pub text: String,
    pub html: crate::mail::HtmlBody,
}

impl Drop for Letter {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.text.zeroize();
        self.html.html.zeroize();
    }
}

fn esc(s: &str) -> String {
    crate::tg_fmt::html_esc(s)
}

const FONT: &str = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
const MONO: &str = "'SF Mono',SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace";

fn card(title: &str, preheader: &str, body: &str, footer: &str, site: &str) -> String {
    let lang = if crate::daemon::ui_lang() == "en" { "en" } else { "ru" };
    format!(
        r##"<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="supported-color-schemes" content="light dark">
<title>{title}</title>
<style>
@media (prefers-color-scheme: dark) {{
  .xf-page {{ background:#121212 !important; }}
  .xf-card {{ background:#1A1A1A !important; border-color:#312C25 !important; }}
  .xf-ink {{ color:#F7F2E8 !important; }}
  .xf-ink2 {{ color:#CBC2B2 !important; }}
  .xf-muted {{ color:#9C9384 !important; }}
  .xf-cell {{ background:#232323 !important; border-color:#3A342B !important; }}
  .xf-line {{ background:#232323 !important; border-color:#5A4E38 !important; }}
  .xf-warn {{ background:#262626 !important; border-color:#6B5426 !important; color:#E9C77E !important; }}
  .xf-rule {{ border-color:#312C25 !important; }}
  .xf-link {{ color:#DCB669 !important; }}
  .xf-head {{ border-bottom:1px solid #312C25 !important; }}
}}
@media (max-width:600px) {{
  .xf-pad {{ padding-left:16px !important; padding-right:16px !important; }}
  .xf-cell {{ padding:8px 6px !important; }}
  .xf-word {{ font-size:14px !important; }}
}}
</style>
</head>
<body class="xf-page" style="margin:0;padding:0;background:#121212;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;mso-hide:all;">{preheader}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="xf-page" style="background:#121212;">
<tr><td align="center" style="padding:32px 12px;">
<!--[if mso]><table role="presentation" width="560" align="center" cellpadding="0" cellspacing="0" border="0"><tr><td><![endif]-->
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="xf-card" style="max-width:560px;background:#1A1A1A;border:1px solid #312C25;border-radius:14px;border-collapse:separate;">
<tr><td class="xf-pad xf-head" style="background:#1A1A1A;border-bottom:1px solid #312C25;border-radius:13px 13px 0 0;padding:22px 32px;">
<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
<td style="vertical-align:middle;padding-right:14px;"><img src="cid:{cid}" width="44" height="44" alt="xFloat" style="display:block;border:0;outline:none;width:44px;height:44px;border-radius:10px;"></td>
<td style="vertical-align:middle;font-family:{FONT};">
<div style="font-size:20px;line-height:24px;font-weight:700;color:#F7F2E8;letter-spacing:0.2px;">xFloat</div>
<div style="font-size:12px;line-height:17px;color:#DCB669;letter-spacing:0.2px;">{slogan}</div>
</td></tr></table>
</td></tr>
<tr><td class="xf-pad" style="padding:30px 32px 6px;font-family:{FONT};">
{body}
</td></tr>
<tr><td class="xf-pad" style="padding:6px 32px 28px;font-family:{FONT};">
<div class="xf-rule xf-muted" style="border-top:1px solid #312C25;padding-top:16px;font-size:13px;line-height:19px;color:#9C9384;">{footer}</div>
</td></tr>
</table>
<!--[if mso]></td></tr></table><![endif]-->
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;">
<tr><td align="center" class="xf-muted" style="padding:16px 12px 0;font-family:{FONT};font-size:12px;line-height:18px;color:#9C9384;">
xFloat · <a class="xf-link" href="{site}" style="color:#DCB669;text-decoration:none;">{shown}</a>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
"##,
        title = esc(title),
        preheader = esc(preheader),
        cid = LOGO_CID,
        slogan = esc(SLOGAN),
        shown = esc(&site_shown(site)),
        site = esc(site),
    )
}

fn logo() -> crate::mail::Inline {
    crate::mail::Inline { cid: LOGO_CID.into(), name: LOGO_NAME.into(), mime: "image/png".into(), bytes: LOGO_PNG.to_vec() }
}

fn h1(t: &str) -> String {
    format!(r#"<h1 class="xf-ink" style="margin:0 0 14px;font-size:22px;line-height:28px;font-weight:700;color:#F7F2E8;">{}</h1>"#, esc(t))
}

fn para(html: &str) -> String {
    format!(r#"<p class="xf-ink2" style="margin:0 0 18px;font-size:15px;line-height:22px;color:#CBC2B2;">{html}</p>"#)
}

/// Шаг инструкции: номер в кружке и текст (HTML).
fn step(n: usize, html: &str) -> String {
    format!(
        r#"<tr><td width="34" style="vertical-align:top;padding:0 12px 16px 0;"><div style="width:26px;height:26px;border-radius:13px;border:1.5px solid #DCB669;box-sizing:border-box;line-height:23px;color:#DCB669;font-size:13px;font-weight:700;text-align:center;">{n}</div></td>
<td class="xf-ink2" style="vertical-align:top;padding:3px 0 16px;font-size:15px;line-height:22px;color:#CBC2B2;">{html}</td></tr>"#
    )
}

/// Кнопка-ссылка, которая держится и в Outlook (фон на ячейке).
fn button(text: &str, url: &str) -> String {
    format!(
        r##"<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin-top:10px;"><tr><td style="border-radius:8px;border:1.5px solid #DCB669;"><a href="{}" style="display:inline-block;padding:9px 20px;font-size:14px;line-height:20px;font-weight:600;color:#DCB669;text-decoration:none;border-radius:8px;">{}</a></td></tr></table>"##,
        esc(url), esc(text)
    )
}

fn b(t: &str) -> String {
    format!(r#"<strong class="xf-ink" style="color:#F7F2E8;font-weight:600;">{}</strong>"#, esc(t))
}

fn mono(t: &str) -> String {
    format!(r#"<span class="xf-ink" style="font-family:{MONO};font-size:14px;color:#F7F2E8;white-space:nowrap;">{}</span>"#, esc(t))
}

fn link(t: &str, url: &str) -> String {
    format!(r#"<a class="xf-link" href="{}" style="color:#DCB669;text-decoration:underline;">{}</a>"#, esc(url), esc(t))
}

/// Ряд «подпись — значение» в сводке письма.
fn fact(label: &str, value_html: &str) -> String {
    format!(
        r#"<tr><td class="xf-muted" style="padding:3px 16px 3px 0;font-size:13px;line-height:20px;color:#9C9384;white-space:nowrap;">{}</td><td class="xf-ink" style="padding:3px 0;font-size:14px;line-height:20px;color:#F7F2E8;">{value_html}</td></tr>"#,
        esc(label)
    )
}

/// Подпись простого текста: та же шапка, что у карточки, только внизу.
fn text_sign(site: &str) -> String {
    format!("—\nxFloat · {SLOGAN}\n{site}\n")
}

/// Где пароль — словами для письма с файлом: «Пароль из 12 слов
/// направлен отдельно, другим способом.» и т. п.
fn pw_where(way: PwWay) -> &'static str {
    match way {
        PwWay::Other => t2("Пароль из 12 слов направлен отдельно, другим способом.",
                           "The 12-word password was sent separately, by another channel."),
        PwWay::NextMail => t2("Пароль из 12 слов направлен отдельным письмом.",
                              "The 12-word password was sent in a separate email."),
        PwWay::Below => t2("Пароль из 12 слов — ниже, отдельным сообщением.",
                           "The 12-word password is below, in a separate message."),
        PwWay::Inside => t2("Пароль из 12 слов — ниже, в этом письме.",
                            "The 12-word password is below, in this email."),
    }
}

/// Третий шаг «Как открыть»: где взять пароль.
fn pw_step_tail(way: PwWay) -> &'static str {
    match way {
        PwWay::Inside => t2("он ниже, в этом письме", "it is below, in this email"),
        PwWay::NextMail => t2("он направлен отдельным письмом", "it was sent in a separate email"),
        _ => t2("он направлен отдельно, другим способом", "it was sent separately, by another channel"),
    }
}

/// Сводка и шаги «Как открыть» — общие у письма с файлом и письма
/// «одним письмом». Ответ — (простой текст, HTML).
fn file_part(n: usize, from: &str, way: PwWay, site: &str) -> (String, String) {
    let shown = site_shown(site);
    let mut text = String::new();
    if !from.is_empty() {
        text.push_str(&crate::f2!("От: {}\n", "From: {}\n", from));
    }
    text.push_str(&crate::f2!("Записей в файле: {}\nФайл: {}\n\n", "Records in the file: {}\nFile: {}\n\n", n, FILE_NAME));
    text.push_str(t2("Как открыть:\n", "How to open it:\n"));
    text.push_str(&crate::f2!("1. Установите xFloat — {}\n", "1. Install xFloat — {}\n", site));
    text.push_str(t2("2. Откройте xFloat → «Обмен» → «Принять файл».\n", "2. Open xFloat → Exchange → “Accept a file”.\n"));
    text.push_str(&crate::f2!("3. Выберите вложение {} и введите пароль из 12 слов — {}.\n",
        "3. Choose the attachment {} and enter the 12-word password — {}.\n", FILE_NAME, pw_step_tail(way)));

    let mut facts = String::new();
    if !from.is_empty() {
        facts.push_str(&fact(t2("От", "From"), &esc(from)));
    }
    facts.push_str(&fact(t2("Записей", "Records"), &b(&n.to_string())));
    facts.push_str(&fact(t2("Файл", "File"), &mono(FILE_NAME)));
    let steps = [
        format!("{}{}",
            crate::f2!("Установите xFloat — {}", "Install xFloat — {}", link(&shown, site)),
            button(t2("Подробнее о xFloat", "About xFloat"), site)),
        crate::f2!("Откройте xFloat → {} → {}.", "Open xFloat → {} → {}.",
            b(t2("«Обмен»", "Exchange")), b(t2("«Принять файл»", "“Accept a file”"))),
        crate::f2!("Выберите вложение {} и введите пароль из 12 слов — {}.",
            "Choose the attachment {} and enter the 12-word password — {}.",
            mono(FILE_NAME), esc(pw_step_tail(way))),
    ];
    let steps: String = steps.iter().enumerate().map(|(i, s)| step(i + 1, s)).collect();
    let html = format!(
        r#"<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 22px;">{facts}</table>
<div class="xf-muted" style="margin:0 0 12px;font-size:12px;line-height:16px;font-weight:600;letter-spacing:0.8px;text-transform:uppercase;color:#9C9384;">{how}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">{steps}</table>"#,
        how = esc(t2("Как открыть", "How to open it")),
    );
    (text, html)
}

/// 12 слов простым текстом: сеткой по три с номерами и строкой целиком.
fn phrase_text(words: &[&str]) -> String {
    let mut text = String::new();
    for (r, ws) in words.chunks(3).enumerate() {
        let line: Vec<String> = ws.iter().enumerate()
            .map(|(k, w)| format!("{:>2}. {:<10}", r * 3 + k + 1, w)).collect();
        text.push_str(line.join(" ").trim_end());
        text.push('\n');
    }
    text.push_str(&format!("\n{}: {}\n",
        t2("Скопировать одним нажатием", "Copy with one click"), copy_link(words)));
    text
}

/// 12 слов в HTML: сетка с номерами (читать и вводить по порядку) и под
/// ней та же фраза ОДНОЙ строкой — выделяется целиком одним щелчком
/// (`user-select: all` прямо в атрибуте: скриптов почтовики не
/// пускают, а стиль в `<style>` иные режут). Сетка — сразу за меткой:
/// так её находит `mcp::hide_share_phrases`.
fn phrase_html(words: &[&str]) -> String {
    let mut grid = String::new();
    for (r, ws) in words.chunks(3).enumerate() {
        grid.push_str("<tr>");
        for (k, w) in ws.iter().enumerate() {
            grid.push_str(&format!(
                r#"<td class="xf-cell" width="33%" style="background:#232323;border:1px solid #3A342B;border-radius:8px;padding:10px 12px;font-family:{MONO};"><span class="xf-muted" style="font-size:12px;color:#9C9384;">{n}</span>&nbsp;<span class="xf-ink xf-word" style="font-size:18px;line-height:24px;font-weight:600;color:#F7F2E8;">{w}</span></td>"#,
                // Номер в две позиции: слова в столбце встают ровно.
                n = format!("{:>2}", r * 3 + k + 1).replace(' ', "&nbsp;"), w = esc(w)));
        }
        grid.push_str("</tr>\n");
    }
    format!(
        r##"<div style="-webkit-user-select:all;-moz-user-select:all;-ms-user-select:all;user-select:all;cursor:text;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="6" border="0" style="margin:0 0 6px;border-collapse:separate;">
{grid}</table></div>
<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:4px 0 8px;"><tr><td class="xf-btn" style="border:1.5px solid #DCB669;border-radius:10px;">
<a href="{link}" target="_blank" style="display:inline-block;padding:11px 26px;font-size:15px;line-height:20px;font-weight:600;color:#DCB669;text-decoration:none;border-radius:10px;">{btn}</a></td></tr></table>
<div class="xf-muted" style="margin:0 0 18px;font-size:12px;line-height:17px;color:#9C9384;">{hint}</div>"##,
        link = esc(&copy_link(words)),
        btn = esc(t2("Скопировать пароль", "Copy the password")),
        hint = esc(t2("Откроется страница с кнопкой копирования — слова не уходят на сервер. Или выделите сетку и скопируйте ⌘C / Ctrl+C: номера xFloat отбросит сам",
                      "A page with a copy button opens — the words never reach a server. Or select the grid and copy with ⌘C / Ctrl+C: xFloat drops the numbers itself")),
    )
}

fn phrase_mark() -> &'static str {
    PHRASE_MARKS[if crate::daemon::ui_lang() == "en" { 1 } else { 0 }]
}

/// Письмо с файлом. `from` — ящик отправителя (пусто — строки «От» нет);
/// `way` — где пароль: от него слова «направлен отдельно…».
pub fn file_letter(n: usize, from: &str, way: PwWay) -> Letter {
    let site = site();
    let subject = crate::f2!("xFloat: вам передали записи ({})", "xFloat: records shared with you ({})", n);
    let title = t2("Вам передали записи", "Records shared with you");
    let foot1 = t2("Файл зашифрован. Без пароля его не открыть.", "The file is encrypted. It cannot be opened without the password.");
    let foot2 = t2("Если вы не ждали это письмо — просто удалите его.", "If you weren’t expecting this email, just delete it.");

    let (part_text, part_html) = file_part(n, from, way, &site);
    let text = format!("{title}\n\n{part_text}\n{foot1}\n{foot2}\n\n{}", text_sign(&site));
    let body = format!("{}\n{NOTE_MARK}\n{part_html}", h1(title));
    let footer = format!("{}<br>{}", esc(foot1), esc(foot2));
    let preheader = format!("{} {}", crate::f2!("Записей в файле: {}.", "Records in the file: {}.", n), pw_where(way));
    let html = card(&subject, &preheader, &body, &footer, &site);
    Letter { subject, text, html: crate::mail::HtmlBody { html, inline: vec![logo()] } }
}

/// Место для сообщения отправителя в письме с файлом.
const NOTE_MARK: &str = "<!--xf-note-->";
/// Сообщение отправителя (инструкция к переданному) — не длиннее.
pub const NOTE_MAX: usize = 500;

fn note_label() -> &'static str {
    t2("Сообщение отправителя", "Message from the sender")
}

/// Сообщение отправителя — в письмо с ФАЙЛОМ (не в письмо с паролем):
/// блоком сразу под заголовком и строками в текстовой версии.
pub fn add_note(l: &mut Letter, note: &str) {
    let note = note.trim();
    if note.is_empty() {
        return;
    }
    let block = format!(
        r#"<div style="margin:0 0 22px;padding:12px 14px;border-left:3px solid #DCB669;background:#232323;border-radius:6px;font-family:{FONT};"><div class="xf-muted" style="font-size:12px;line-height:16px;color:#9C9384;margin-bottom:4px;">{}</div><div class="xf-ink" style="font-size:15px;line-height:22px;color:#F7F2E8;white-space:pre-wrap;">{}</div></div>"#,
        esc(note_label()), esc(note));
    l.html.html = l.html.html.replacen(NOTE_MARK, &block, 1);
    if let Some(i) = l.text.find("\n\n") {
        l.text.insert_str(i + 2, &format!("{}:\n{note}\n\n", note_label()));
    }
}

/// То же для Telegram: подписью под файлом.
pub fn tg_note(f: Fmt, note: &str) -> Fmt {
    let note = note.trim();
    if note.is_empty() {
        return f;
    }
    f.plain("\n\n").bold(note_label()).plain("\n").plain(note)
}

/// «Одним письмом» (`together`): файл вложением, шаги и тут же пароль —
/// сеткой и строкой. Метка пароля — заголовком прямо перед сеткой, как в
/// письме с паролем: так 12 слов прячет от агента `hide_share_phrases`.
pub fn together_letter(n: usize, from: &str, phrase: &str) -> Letter {
    let site = site();
    let words: Vec<&str> = phrase.split_whitespace().collect();
    let subject = crate::f2!("xFloat: вам передали записи ({})", "xFloat: records shared with you ({})", n);
    let title = t2("Вам передали записи", "Records shared with you");
    let mark = phrase_mark();
    let warn = t2("Файл и пароль в одном письме — сотрите письмо после того, как откроете файл.",
                  "The file and the password are in one email — delete the email once you have opened the file.");
    let foot1 = t2("Файл зашифрован, пароль к нему — выше: кто получит это письмо, откроет записи.",
                   "The file is encrypted and its password is above: whoever gets this email can open the records.");
    let foot2 = t2("Если вы не ждали это письмо — просто удалите его.", "If you weren’t expecting this email, just delete it.");

    let (part_text, part_html) = file_part(n, from, PwWay::Inside, &site);
    let text = format!("{title}\n\n{part_text}\n{}\n\n{}\n⚠ {warn}\n\n{foot1}\n{foot2}\n\n{}",
        crate::f2!("{} (12 слов):", "{} (12 words):", mark), phrase_text(&words), text_sign(&site));
    let body = format!(
        r#"{h}
{NOTE_MARK}
{part_html}
<h2 class="xf-ink" style="margin:14px 0 10px;font-size:18px;line-height:24px;font-weight:700;color:#F7F2E8;">{mark}</h2>{grid}
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 18px;"><tr><td class="xf-warn" style="background:#262626;border:1px solid #6B5426;border-radius:8px;padding:10px 12px;font-size:14px;line-height:20px;color:#E9C77E;">⚠&nbsp;{warn}</td></tr></table>"#,
        h = h1(title),
        mark = esc(mark),
        grid = phrase_html(&words),
        warn = esc(warn),
    );
    let footer = format!("{}<br>{}", esc(foot1), esc(foot2));
    let preheader = format!("{} {}", crate::f2!("Записей в файле: {}.", "Records in the file: {}.", n), pw_where(PwWay::Inside));
    let html = card(&subject, &preheader, &body, &footer, &site);
    Letter { subject, text, html: crate::mail::HtmlBody { html, inline: vec![logo()] } }
}

/// Письмо с паролем: 12 слов сеткой с номерами и строкой целиком. Сразу
/// за заголовком — сетка, без слов между ними: так их находит
/// `mcp::hide_share_phrases`.
pub fn phrase_letter(phrase: &str) -> Letter {
    let site = site();
    let words: Vec<&str> = phrase.split_whitespace().collect();
    let subject = t2("xFloat: пароль к файлу", "xFloat: password for the file").to_string();
    let mark = phrase_mark();
    let after = t2("Файл направлен отдельно. Откройте xFloat → «Обмен» → «Принять файл» и введите эти слова по порядку.",
                   "The file was sent separately. Open xFloat → Exchange → “Accept a file” and enter these words in order.");
    let foot = t2("Сотрите это письмо после того, как откроете файл.", "Delete this email once you have opened the file.");

    let text = format!("{}\n\n{}\n{after}\n\n{foot}\n\n{}",
        crate::f2!("{} (12 слов):", "{} (12 words):", mark), phrase_text(&words), text_sign(&site));
    let body = format!("{h}{grid}\n{p}", h = h1(mark), grid = phrase_html(&words), p = para(&esc(after)));
    let preheader = t2("12 слов к файлу, который направлен отдельно.", "12 words for the file that was sent separately.");
    let html = card(&subject, preheader, &body, &esc(foot), &site);
    Letter { subject, text, html: crate::mail::HtmlBody { html, inline: vec![logo()] } }
}

/// Подпись к файлу в Telegram: заголовок, число записей, где пароль,
/// «Как открыть» тремя строками, девиз.
pub fn file_tg(n: usize, way: PwWay) -> Fmt {
    let site = site();
    let pw = match way {
        PwWay::Below => t2("Пароль из 12 слов — ниже, отдельным сообщением",
                           "The 12-word password is below, in a separate message"),
        _ => t2("Пароль из 12 слов направлен отдельно, другим способом",
                "The 12-word password was sent separately, by another channel"),
    };
    Fmt::new()
        .bold(t2("Вам передали записи в xFloat", "Records shared with you in xFloat"))
        .plain("\n\n")
        .plain(&crate::f2!("Записей: {}", "Records: {}", n))
        .plain("\n")
        .plain(pw)
        .plain("\n\n")
        .bold(t2("Как открыть", "How to open it"))
        .plain(t2("\n1. Установите xFloat — ", "\n1. Install xFloat — "))
        .link(&site_shown(&site), &site)
        .plain(t2("\n2. «Обмен» → «Принять файл»", "\n2. Exchange → “Accept a file”"))
        .plain(t2("\n3. Выберите этот файл и введите пароль", "\n3. Choose this file and enter the password"))
        .plain("\n\n")
        .italic(SLOGAN)
}

/// Пароль в Telegram: метка, слова ОДНИМ моноширинным куском на одной
/// строке — касание копирует все разом, подсказка. Сетка тут не нужна.
/// `same_chat` — файл ушёл в этот же чат сообщением выше.
pub fn phrase_tg(phrase: &str, same_chat: bool) -> Fmt {
    let words = phrase.split_whitespace().collect::<Vec<_>>().join(" ");
    let file = if same_chat {
        t2("Файл — сообщением выше.", "The file is in the message above.")
    } else {
        t2("Файл направлен отдельно.", "The file was sent separately.")
    };
    Fmt::new()
        .bold(phrase_mark())
        .plain("\n")
        .code(&words)
        .plain("\n")
        .plain(t2("Нажмите на слова — скопируются", "Tap the words to copy them"))
        .plain("\n\n")
        .plain(file)
        .plain(" ")
        .plain(t2("Сотрите это сообщение, когда откроете файл.", "Delete this message once you have opened the file."))
}

/// «Одним сообщением» в Telegram: файл, а в подписи к нему — всё:
/// заголовок, число записей, пароль одним моноширинным куском (касание
/// копирует), «Как открыть», предупреждение, девиз. Метка пароля —
/// прямо перед словами: так их прячет `mcp::hide_share_phrases`.
/// Подпись к документу — до 1024 единиц UTF-16.
pub fn together_tg(n: usize, phrase: &str) -> Fmt {
    let site = site();
    let words = phrase.split_whitespace().collect::<Vec<_>>().join(" ");
    Fmt::new()
        .bold(t2("Вам передали записи в xFloat", "Records shared with you in xFloat"))
        .plain("\n\n")
        .plain(&crate::f2!("Записей: {}", "Records: {}", n))
        .plain("\n\n")
        .bold(phrase_mark())
        .plain("\n")
        .code(&words)
        .plain("\n")
        .plain(t2("Нажмите на слова — скопируются", "Tap the words to copy them"))
        .plain("\n\n")
        .bold(t2("Как открыть", "How to open it"))
        .plain(t2("\n1. Установите xFloat — ", "\n1. Install xFloat — "))
        .link(&site_shown(&site), &site)
        .plain(t2("\n2. «Обмен» → «Принять файл»", "\n2. Exchange → “Accept a file”"))
        .plain(t2("\n3. Выберите этот файл и введите пароль", "\n3. Choose this file and enter the password"))
        .plain("\n\n")
        .plain(t2("⚠ Файл и пароль в одном сообщении — сотрите его, когда откроете файл.",
                  "⚠ The file and the password are in one message — delete it once you have opened the file."))
        .plain("\n\n")
        .italic(SLOGAN)
}

/// Чем везти: живые Telegram и почта в службе, подделка в тестах.
pub trait Courier {
    /// Ok — название чата.
    fn tg(&self, account: &str, chat: &str, file: Option<&Path>, msg: &Fmt) -> Result<String, String>;
    /// Ok — адрес ящика, с которого ушло.
    fn mail(&self, account: &str, to: &str, letter: &Letter, attach: Option<(&str, &[u8])>) -> Result<String, String>;
    /// Как назвать отправителя в письме: адрес ящика. Пусто — не знаем.
    fn mail_from(&self, _account: &str) -> String {
        String::new()
    }
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// Ушло всё.
    Sent,
    /// Файл ушёл, фраза — нет (причина).
    FileOnly(String),
    /// Не ушло ничего (причина).
    Failed(String),
}

impl Outcome {
    pub fn status(&self) -> &'static str {
        match self {
            Outcome::Sent => "sent",
            Outcome::FileOnly(_) => "file_only",
            Outcome::Failed(_) => "failed",
        }
    }
}

/// Временный каталог с файлом передачи; стирается, когда выходит из
/// области — чем бы ни кончилась отправка.
pub(crate) struct TmpFile(PathBuf);

impl TmpFile {
    fn write(root: &Path, bytes: &[u8]) -> Result<(TmpFile, PathBuf), String> {
        TmpFile::write_as(root, FILE_NAME, bytes)
    }

    /// Стереть каталоги, забытые прошлым запуском службы.
    pub(crate) fn sweep(root: &Path) {
        for f in std::fs::read_dir(root).into_iter().flatten().flatten() {
            let n = f.file_name().to_string_lossy().into_owned();
            if n.strip_prefix("outbox-").is_some_and(|h| h.len() == 16 && h.chars().all(|c| c.is_ascii_hexdigit())) {
                let _ = std::fs::remove_dir_all(f.path());
            }
        }
    }

    /// `name` — уже безопасное имя (`mcp::safe_file_name`): его увидит
    /// получатель.
    pub(crate) fn write_as(root: &Path, name: &str, bytes: &[u8]) -> Result<(TmpFile, PathBuf), String> {
        use std::io::Write as _;
        use crate::plat::fs::{DirBuilderExt, OpenOptionsExt};
        let dir = root.join(format!("outbox-{:016x}", rand::random::<u64>()));
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)
            .map_err(|e| crate::f2!("временный файл: {e}", "temporary file: {e}"))?;
        let guard = TmpFile(dir.clone());
        let file = dir.join(name);
        let mut f = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&file)
            .map_err(|e| crate::f2!("временный файл: {e}", "temporary file: {e}"))?;
        f.write_all(bytes).map_err(|e| crate::f2!("временный файл: {e}", "temporary file: {e}"))?;
        Ok((guard, file))
    }
}

impl Drop for TmpFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Отвезти передачу: файл, потом фраза. `tmp_root` — где положить файл
/// для Telegram (каталог службы). `together` — одним письмом или
/// сообщением: файл и фраза уходят вместе, итог — всё или ничего.
#[allow(clippy::too_many_arguments)]
pub fn deliver(c: &dyn Courier, file: &Via, phrase_via: &Via, bytes: &[u8], phrase: &str, n: usize,
    tmp_root: &Path, together: bool, note: &str) -> Outcome {
    if together {
        let sent = match file.kind {
            Kind::Mail => {
                let mut l = together_letter(n, &c.mail_from(&file.account), phrase);
                add_note(&mut l, note);
                c.mail(&file.account, &file.dest, &l, Some((FILE_NAME, bytes)))
            }
            Kind::Tg => match TmpFile::write(tmp_root, bytes) {
                Ok((_guard, path)) => c.tg(&file.account, &file.dest, Some(&path), &tg_note(together_tg(n, phrase), note)),
                Err(e) => Err(e),
            },
        };
        return match sent {
            Ok(_) => Outcome::Sent,
            Err(e) => Outcome::Failed(e),
        };
    }
    let way = PwWay::of(file, phrase_via, false);
    let sent = match file.kind {
        Kind::Tg => match TmpFile::write(tmp_root, bytes) {
            Ok((_guard, path)) => c.tg(&file.account, &file.dest, Some(&path), &tg_note(file_tg(n, way), note)),
            Err(e) => Err(e),
        },
        Kind::Mail => {
            let mut l = file_letter(n, &c.mail_from(&file.account), way);
            add_note(&mut l, note);
            c.mail(&file.account, &file.dest, &l, Some((FILE_NAME, bytes)))
        }
    };
    if let Err(e) = sent {
        return Outcome::Failed(e);
    }
    // Письмо и сообщение с фразой стирают себя сами (Drop).
    let sent = match phrase_via.kind {
        Kind::Tg => c.tg(&phrase_via.account, &phrase_via.dest, None, &phrase_tg(phrase, way == PwWay::Below)),
        Kind::Mail => c.mail(&phrase_via.account, &phrase_via.dest, &phrase_letter(phrase), None),
    };
    match sent {
        Ok(_) => Outcome::Sent,
        Err(e) => Outcome::FileOnly(e),
    }
}

/// Подробность для журнала: записи и каналы. Без фразы и значений.
pub fn detail(records: &[String], file: &Via, phrase: &Via, together: bool) -> String {
    let d = if together {
        crate::f2!("записи: {}; файл и пароль {}: {}", "records: {}; file and password {}: {}",
            records.join(", "), together_words(file.kind), file.words())
    } else {
        crate::f2!("записи: {}; файл: {}; пароль: {}", "records: {}; file: {}; password: {}",
            records.join(", "), file.words(), phrase.words())
    };
    d.chars().take(600).collect()
}

pub fn preview(records: &[String], who: &str, new: bool, file: &Via, phrase: &Via, together: bool) -> String {
    let mut t = crate::f2!("Поделиться записями ({}): {}", "Share records ({}): {}", records.len(), records.join(", "));
    t.push('\n');
    t.push_str(&if new {
        crate::f2!("Кому: {} (новый человек — заведётся в «Людях»)", "To: {} (a new person — will be added to People)", who)
    } else {
        crate::f2!("Кому: {}", "To: {}", who)
    });
    t.push('\n');
    if together {
        t.push_str(&crate::f2!("Файл и пароль {}: {}", "File and password {}: {}", together_words(file.kind), file.words()));
        t.push('\n');
        t.push_str(match file.kind {
            Kind::Mail => t2("⚠ файл и пароль в одном письме — кто получит письмо, откроет записи",
                             "⚠ the file and the password in one email — whoever gets the email opens the records"),
            Kind::Tg => t2("⚠ файл и пароль в одном сообщении — кто его получит, откроет записи",
                           "⚠ the file and the password in one message — whoever gets it opens the records"),
        });
        return t;
    }
    t.push_str(&crate::f2!("Файл: {}", "File: {}", file.words()));
    t.push('\n');
    t.push_str(&crate::f2!("Пароль: {}", "Password: {}", phrase.words()));
    if file.same_as(phrase) {
        t.push('\n');
        t.push_str(t2("⚠ файл и пароль идут одним каналом", "⚠ the file and the password travel the same channel"));
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::people::TgContact;
    use serde_json::json;
    use std::cell::RefCell;

    fn ivan() -> Person {
        Person {
            id: "p-1".into(), name: "Иван Петров".into(), position: "бухгалтер".into(),
            telegram: Some(TgContact { account: "main".into(), chat: "42".into(), title: "Иван".into() }),
            email: "ivan@example.com".into(), ..Default::default()
        }
    }

    type Sent = Vec<(String, String, String, Option<Vec<u8>>)>;

    /// Выгрузка писем в .eml для проверки вёрстки в почтовиках:
    /// `XF_EML_DIR=… cargo test --release dump_eml -- --ignored`.
    #[test]
    fn soobshchenie_otpravitelya() {
        let mut l = file_letter(2, "me@x.com.example", PwWay::Other);
        add_note(&mut l, "Вход: ssh deploy@db\n<b>не html</b>");
        assert!(l.html.html.contains("Сообщение отправителя") && l.html.html.contains("&lt;b&gt;не html&lt;/b&gt;"));
        assert!(!l.html.html.contains(NOTE_MARK));
        assert!(l.text.contains("Сообщение отправителя:\nВход: ssh deploy@db"));
        let mut plain = file_letter(2, "me@x.com.example", PwWay::Other);
        add_note(&mut plain, "  ");
        assert!(!plain.text.contains("Сообщение"));
        let t = tg_note(file_tg(1, PwWay::Other), "инструкция");
        assert!(t.text.ends_with("инструкция"));
    }

    #[test]
    #[ignore]
    fn dump_eml() {
        use base64::Engine as _;
        let dir = std::env::var("XF_EML_DIR").expect("XF_EML_DIR");
        let ph = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let all = [("file", file_letter(1, "ai@acme.example", PwWay::NextMail)), ("phrase", phrase_letter(ph)),
            ("together", together_letter(1, "ai@acme.example", ph))];
        let b64 = |b: &[u8]| {
            let s = base64::engine::general_purpose::STANDARD.encode(b);
            s.as_bytes().chunks(76).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\r\n")
        };
        for (name, l) in all.iter() {
            let mut e = format!("From: ai <ai@acme.example>\r\nTo: test@example.com\r\nSubject: =?utf-8?B?{}?=\r\nMIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=\"xfB\"\r\n\r\n--xfB\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
                base64::engine::general_purpose::STANDARD.encode(l.subject.as_bytes()), b64(l.html.html.as_bytes()));
            for i in &l.html.inline {
                e += &format!("--xfB\r\nContent-Type: {}; name=\"{}\"\r\nContent-ID: <{}>\r\nContent-Disposition: inline; filename=\"{}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n", i.mime, i.name, i.cid, i.name, b64(&i.bytes));
            }
            e += "--xfB--\r\n";
            std::fs::write(format!("{dir}/{name}.eml"), e).unwrap();
            std::fs::write(format!("{dir}/{name}.html"), &l.html.html).unwrap();
        }
    }


    #[derive(Default)]
    struct Fake {
        /// (канал, куда, текст, был ли файл и что в нём лежало)
        log: RefCell<Sent>,
        fail_tg: bool,
        fail_mail: bool,
        paths: RefCell<Vec<PathBuf>>,
    }

    impl Courier for Fake {
        fn tg(&self, _a: &str, chat: &str, file: Option<&Path>, msg: &Fmt) -> Result<String, String> {
            let body = file.map(|f| {
                self.paths.borrow_mut().push(f.to_path_buf());
                std::fs::read(f).expect("файл на месте во время отправки")
            });
            self.log.borrow_mut().push(("tg".into(), chat.into(), msg.text.clone(), body));
            if self.fail_tg { Err("сеть".into()) } else { Ok("Иван".into()) }
        }
        fn mail(&self, _a: &str, to: &str, l: &Letter, attach: Option<(&str, &[u8])>) -> Result<String, String> {
            // Текст и HTML вместе: проверки «нет фразы» — по обоим.
            let all = format!("{}\n{}\n{}", l.subject, l.text, l.html.html);
            self.log.borrow_mut().push(("mail".into(), to.into(), all, attach.map(|(_, b)| b.to_vec())));
            if self.fail_mail { Err("smtp".into()) } else { Ok("me@x.com.example".into()) }
        }
        fn mail_from(&self, _a: &str) -> String {
            "me@x.com.example".into()
        }
    }

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("xfloat-share-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn kanaly_iz_kartochki_i_iz_zaprosa() {
        let p = ivan();
        let (fk, pk) = defaults(&p).unwrap();
        assert_eq!((fk, pk), (Kind::Tg, Kind::Mail));
        let f = parse_via(None, Some(&p), Some(fk)).unwrap();
        assert_eq!((f.account.as_str(), f.dest.as_str(), f.shown.as_str()), ("main", "42", "Иван"));
        let m = parse_via(Some(&json!("mail")), Some(&p), None).unwrap();
        assert_eq!(m.dest, "ivan@example.com");
        let o = parse_via(Some(&json!({"kind": "tg", "account": "work", "chat": -100})), Some(&p), None).unwrap();
        assert_eq!((o.account.as_str(), o.dest.as_str()), ("work", "-100"));
        let to = parse_via(Some(&json!({"to": "a@b.c"})), None, None).unwrap();
        assert_eq!(to.kind, Kind::Mail);
        let bare = Person { name: "Анна".into(), ..Default::default() };
        assert!(defaults(&bare).is_none());
        assert!(parse_via(Some(&json!("tg")), Some(&bare), None).is_err(), "чата нет — отказ");
        assert!(parse_via(None, None, None).is_err());
    }

    #[test]
    fn odin_kanal_tolko_s_yavnym_soglasiem() {
        let p = ivan();
        let a = parse_via(Some(&json!("tg")), Some(&p), None).unwrap();
        let b = parse_via(Some(&json!({"kind": "tg", "account": "work", "chat": "42"})), Some(&p), None).unwrap();
        assert!(check_split(&a, &b, false).is_err(), "два аккаунта Telegram — всё равно один канал");
        assert!(check_split(&a, &b, true).is_ok());
        let m = parse_via(Some(&json!("mail")), Some(&p), None).unwrap();
        assert!(check_split(&a, &m, false).is_ok());
        assert!(preview(&["Банк".into()], "Иван Петров — бухгалтер", false, &a, &b, false).contains("⚠"));
    }

    /// Файл — только каналом файла, фраза — только каналом фразы;
    /// временный файл стёрт; в подписи к файлу нет фразы.
    #[test]
    fn fayl_i_fraza_raznymi_putyami_vremennyy_steryot() {
        let p = ivan();
        let f = parse_via(Some(&json!("tg")), Some(&p), None).unwrap();
        let m = parse_via(Some(&json!("mail")), Some(&p), None).unwrap();
        let root = tmp();
        let c = Fake::default();
        let phrase = "alpha beta gamma";
        assert_eq!(deliver(&c, &f, &m, b"XFS1data", phrase, 2, &root, false, ""), Outcome::Sent);
        let log = c.log.borrow();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].0, "tg");
        assert_eq!(log[0].3.as_deref(), Some(&b"XFS1data"[..]));
        assert!(!log[0].2.contains("alpha"), "подпись файла без фразы");
        assert_eq!(log[1].0, "mail");
        for w in ["alpha", "beta", "gamma"] {
            assert!(log[1].2.contains(w), "{w}");
        }
        assert!(log[1].3.is_none(), "к фразе файл не прикладывается");
        drop(log);
        // Наоборот: файл почтой (с адресом отправителя), фраза в Telegram.
        let c2 = Fake::default();
        assert_eq!(deliver(&c2, &m, &f, b"XFS1data", phrase, 2, &root, false, ""), Outcome::Sent);
        let log = c2.log.borrow();
        assert!(!log[0].2.contains("alpha") && log[0].2.contains("me@x.com.example"), "{}", log[0].2);
        assert!(log[1].2.contains(phrase), "в Telegram слова одной строкой");
        drop(log);
        assert!(!c.paths.borrow()[0].exists(), "временный файл стёрт");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0, "и каталог тоже");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ne_ushyol_fayl_frazu_ne_shlyom() {
        let p = ivan();
        let f = parse_via(Some(&json!("tg")), Some(&p), None).unwrap();
        let m = parse_via(Some(&json!("mail")), Some(&p), None).unwrap();
        let root = tmp();
        let c = Fake { fail_tg: true, ..Default::default() };
        assert_eq!(deliver(&c, &f, &m, b"x", "secret words", 1, &root, false, ""), Outcome::Failed("сеть".into()));
        assert_eq!(c.log.borrow().len(), 1, "фраза не ушла");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0, "временный стёрт и при отказе");
        // Наоборот: файл почтой ушёл, фраза в Telegram — нет.
        let c = Fake { fail_tg: true, ..Default::default() };
        assert_eq!(deliver(&c, &m, &f, b"x", "w", 1, &root, false, ""), Outcome::FileOnly("сеть".into()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn zhurnal_bez_frazy() {
        let p = ivan();
        let f = parse_via(Some(&json!("tg")), Some(&p), None).unwrap();
        let m = parse_via(Some(&json!("mail")), Some(&p), None).unwrap();
        let d = detail(&["Банк".into(), "Почта".into()], &f, &m, false);
        assert!(d.contains("Банк, Почта") && d.contains("Telegram") && d.contains("ivan@example.com"), "{d}");
    }

    const PHRASE: &str = "panic foam warfare wage early mix shoe fall modify shaft dog arrange";

    /// Разметка не разъехалась: открытых тегов таблицы столько же, сколько
    /// закрытых.
    fn balanced(h: &str) {
        for t in ["table", "tr", "td", "div", "span", "a", "p", "h1", "h2", "strong"] {
            let open = h.matches(&format!("<{t} ")).count() + h.matches(&format!("<{t}>")).count();
            assert_eq!(open, h.matches(&format!("</{t}>")).count(), "<{t}> не закрыт");
        }
    }

    #[test]
    fn pismo_s_faylom_kartochkoy() {
        let site = site();
        let l = file_letter(3, "me@x.com.example", PwWay::Other);
        assert!(l.subject.starts_with("xFloat: ") && l.subject.ends_with("(3)"), "{}", l.subject);
        // Текст: отправитель, число, файл, сайт, девиз — и ни слова о том,
        // что за записи (имён у письма нет вовсе).
        for want in ["me@x.com.example", "3", FILE_NAME, &site, SLOGAN, "1. ", "2. ", "3. "] {
            assert!(l.text.contains(want), "{want}: {}", l.text);
        }
        let h = &l.html.html;
        assert!(h.starts_with("<!DOCTYPE html>"));
        assert!(h.contains(&format!("src=\"cid:{LOGO_CID}\"")), "логотип — картинкой внутри письма");
        assert!(!h.contains("src=\"http"), "внешних картинок нет");
        assert!(h.contains(&format!("href=\"{site}\"")) && h.contains(&site_shown(&site)));
        assert!(h.contains(SLOGAN) && h.contains("max-width:560px") && h.contains("prefers-color-scheme"));
        assert!(h.contains(FILE_NAME) && h.contains("me@x.com.example"));
        assert!(!h.contains("<script") && !h.contains("forgejo") && !h.contains("git.example"));
        assert_eq!(h.matches("<tr><td width=\"34\"").count(), 3, "три шага");
        balanced(h);
        assert_eq!(l.html.inline.len(), 1);
        let logo = &l.html.inline[0];
        assert_eq!((logo.cid.as_str(), logo.mime.as_str()), (LOGO_CID, "image/png"));
        assert!(logo.bytes.starts_with(b"\x89PNG"));
        // Без адреса отправителя строки «От» нет, а письмо то же.
        let anon = file_letter(1, "", PwWay::Other);
        assert!(!anon.text.contains("me@x.com.example") && anon.text.contains(FILE_NAME));
        // Отправитель с разметкой — экранируется.
        assert!(file_letter(1, "<b>x</b>@y", PwWay::Other).html.html.contains("&lt;b&gt;x&lt;/b&gt;@y"));
    }

    #[test]
    fn pismo_s_parolem_setkoy() {
        let l = phrase_letter(PHRASE);
        let words: Vec<&str> = PHRASE.split(' ').collect();
        // Текст: сеткой по три, с номерами 1–12, в порядке фразы.
        assert!(l.text.contains(" 1. panic") && l.text.contains("12. arrange"), "{}", l.text);
        assert_eq!(l.text.lines().filter(|x| x.trim_start().starts_with(|c: char| c.is_ascii_digit())).count(), 4);
        let h = &l.html.html;
        let mut at = 0;
        for (i, w) in words.iter().enumerate() {
            let cell = format!(">{}</span>&nbsp;<span class=\"xf-ink xf-word\"", format!("{:>2}", i + 1).replace(' ', "&nbsp;"));
            let pos = h[at..].find(&cell).unwrap_or_else(|| panic!("ячейка {}", i + 1)) + at;
            assert!(h[pos..].starts_with(&cell) && h[pos..].contains(&format!(">{w}</span>")));
            at = pos + cell.len();
        }
        assert_eq!(h.matches("class=\"xf-cell\"").count(), 12);
        assert!(h.contains("font-family:'SF Mono'"), "моноширинный");
        assert!(h.contains(&format!("src=\"cid:{LOGO_CID}\"")));
        // Метка — заголовок, и сразу за ней сетка: без текста между.
        let mark = PHRASE_MARKS.iter().find(|m| h.contains(*m)).expect("метка в HTML");
        let after = &h[h.find(mark).unwrap() + mark.len()..];
        let grid = after.find("xf-cell").unwrap();
        assert!(!after[..grid].contains(|c: char| c.is_alphabetic() && !c.is_ascii()), "между меткой и сеткой нет слов");
        balanced(h);
        assert!(l.subject.starts_with("xFloat: "));
    }

    #[test]
    fn telegram_s_razmetkoy() {
        let site = site();
        let f = file_tg(2, PwWay::Other);
        let u: Vec<u16> = f.text.encode_utf16().collect();
        let cut = |e: &crate::tg_fmt::Entity| String::from_utf16(&u[e.offset..e.offset + e.length]).unwrap();
        assert_eq!(f.entities[0].kind, crate::tg_fmt::Kind::Bold);
        assert!(f.text.starts_with(&cut(&f.entities[0])));
        let link = f.entities.iter().find(|e| matches!(&e.kind, crate::tg_fmt::Kind::Link(x) if *x == site)).expect("ссылка на сайт");
        assert_eq!(cut(link), site_shown(&site));
        assert_eq!(cut(f.entities.last().unwrap()), SLOGAN);
        assert!(f.text.chars().count() < 1024, "в подпись к файлу влезает");
        assert!(!f.text.contains("forgejo"));
        let p = phrase_tg(PHRASE, false);
        let code = p.entities.iter().find(|e| e.kind == crate::tg_fmt::Kind::Code).unwrap();
        let u: Vec<u16> = p.text.encode_utf16().collect();
        assert_eq!(String::from_utf16(&u[code.offset..code.offset + code.length]).unwrap(), PHRASE);
        assert!(PHRASE_MARKS.iter().any(|m| p.text.starts_with(m)));
        assert!(p.to_html().contains(&format!("<code>{PHRASE}</code>")));
    }

    /// «Одним письмом»: только почта, тот же ящик и тот же адрес, и
    /// только с явного согласия.
    #[test]
    fn odnim_pismom_tolko_pochtoy_i_s_soglasiem() {
        let p = ivan();
        let tg = parse_via(Some(&json!("tg")), Some(&p), None).unwrap();
        let m = parse_via(Some(&json!({"kind": "mail", "account": "gmail"})), Some(&p), None).unwrap();
        let m_upper = parse_via(Some(&json!({"kind": "mail", "account": "gmail", "to": "IVAN@example.com"})), Some(&p), None).unwrap();
        let other_box = parse_via(Some(&json!({"kind": "mail", "account": "work"})), Some(&p), None).unwrap();
        let other_to = parse_via(Some(&json!({"kind": "mail", "account": "gmail", "to": "anna@example.com"})), Some(&p), None).unwrap();
        assert!(check_together(&m, &m, true).is_ok());
        assert!(check_together(&m, &m_upper, true).is_ok(), "адрес без оглядки на регистр");
        assert!(check_together(&m, &m, false).unwrap_err().contains("same_channel"), "без согласия — отказ");
        assert!(check_together(&tg, &tg, true).is_ok(), "Telegram одним сообщением");
        assert!(check_together(&tg, &tg, false).is_err());
        assert!(check_together(&tg, &m, true).is_err(), "разные каналы — не одно сообщение");
        let tg2 = parse_via(Some(&json!({"kind": "tg", "chat": "77"})), Some(&p), None).unwrap();
        assert!(check_together(&tg, &tg2, true).is_err(), "другой чат — тоже");
        assert!(check_together(&m, &other_box, true).is_err(), "другой ящик — уже не одно письмо");
        assert!(check_together(&m, &other_to, true).is_err(), "другой адрес — тоже");
        // Где пароль — от вида пути.
        assert_eq!(PwWay::of(&tg, &m, false), PwWay::Other);
        assert_eq!(PwWay::of(&m, &tg, false), PwWay::Other);
        assert_eq!(PwWay::of(&tg, &tg, false), PwWay::Below);
        assert_eq!(PwWay::of(&tg, &tg2, false), PwWay::Other, "другой чат — не «ниже»");
        assert_eq!(PwWay::of(&m, &m, false), PwWay::NextMail);
        assert_eq!(PwWay::of(&m, &m, true), PwWay::Inside);
        // Подтверждение и журнал говорят прямо.
        let pv = preview(&["Банк".into()], "Иван Петров — бухгалтер", false, &m, &m, true);
        assert!(pv.contains("одним письмом") && pv.contains("⚠") && pv.contains("ivan@example.com"), "{pv}");
        assert!(detail(&["Банк".into()], &m, &m, true).contains("одним письмом"));
    }

    /// Пять способов `mode`: виды каналов, согласие в самом режиме,
    /// пароль — туда же, куда файл, если отдельно не указан; уточнение
    /// каналом другого вида — отказ.
    #[test]
    fn rezhimy_otpravki() {
        let p = ivan();
        let ask = |r: serde_json::Value| ask_vias(&r, &p);
        let a = ask(json!({})).unwrap();
        assert_eq!((a.file.kind, a.phrase.kind, a.together, a.same_ok), (Kind::Tg, Kind::Mail, false, false), "по умолчанию");
        let a = ask(json!({"mode": "mail_tg"})).unwrap();
        assert_eq!((a.file.kind, a.phrase.kind, a.same_ok), (Kind::Mail, Kind::Tg, false));
        let a = ask(json!({"mode": "tg_two", "file_via": {"kind": "tg", "account": "work", "chat": "42"}})).unwrap();
        assert_eq!((a.file.kind, a.phrase.kind, a.same_ok, a.together), (Kind::Tg, Kind::Tg, true, false));
        assert_eq!(a.phrase, a.file, "пароль — в тот же чат тем же аккаунтом");
        assert_eq!(PwWay::of(&a.file, &a.phrase, a.together), PwWay::Below);
        let a = ask(json!({"mode": "mail_two", "file_via": {"kind": "mail", "account": "gmail"}})).unwrap();
        assert_eq!((a.file.kind, a.phrase.kind, a.same_ok, a.together), (Kind::Mail, Kind::Mail, true, false));
        assert_eq!(a.phrase.account, "gmail");
        let a = ask(json!({"mode": "mail_one"})).unwrap();
        assert!(a.together && a.same_ok && a.file == a.phrase);
        assert!(check_together(&a.file, &a.phrase, a.same_ok).is_ok());
        // together без mode: почта по умолчанию, согласие — отдельно.
        let a = ask(json!({"together": true})).unwrap();
        assert!(a.together && !a.same_ok && a.file.kind == Kind::Mail);
        assert!(check_together(&a.file, &a.phrase, a.same_ok).is_err(), "без same_channel — отказ");
        let a = ask(json!({"mode": "tg_one"})).unwrap();
        assert!(a.together && a.same_ok && a.file == a.phrase && a.file.kind == Kind::Tg);
        assert!(check_together(&a.file, &a.phrase, a.same_ok).is_ok());
        assert!(ask(json!({"together": true, "file_via": "tg", "phrase_via": "mail"}))
            .is_ok_and(|a| check_together(&a.file, &a.phrase, true).is_err()), "разные каналы одним сообщением — отказ");
        // Без mode один канал на оба — только с согласием.
        let a = ask(json!({"file_via": "tg", "phrase_via": "tg"})).unwrap();
        assert!(check_split(&a.file, &a.phrase, a.same_ok).is_err());
        assert!(ask(json!({"mode": "tg_mail", "file_via": "mail"})).is_err(), "вид канала спорит с mode");
        assert!(ask(json!({"mode": "telegram"})).unwrap_err().contains("mail_one"), "неизвестный — со списком");
        let bare = Person { name: "Анна".into(), email: "anna@x.com.example".into(), ..Default::default() };
        assert!(ask_vias(&json!({"mode": "tg_two"}), &bare).is_err(), "у человека нет Telegram");
        assert!(ask_vias(&json!({"mode": "mail_one"}), &bare).is_ok());
    }

    /// Одним письмом: ровно одно письмо — вложение, шаги и пароль; не
    /// ушло — «не ушло ничего», без «файл ушёл».
    #[test]
    fn odnim_pismom_odno_pismo() {
        let p = ivan();
        let m = parse_via(Some(&json!("mail")), Some(&p), None).unwrap();
        let root = tmp();
        let c = Fake::default();
        assert_eq!(deliver(&c, &m, &m, b"XFS1data", PHRASE, 4, &root, true, ""), Outcome::Sent);
        let log = c.log.borrow();
        assert_eq!(log.len(), 1, "одно письмо");
        assert_eq!(log[0].0, "mail");
        assert_eq!(log[0].3.as_deref(), Some(&b"XFS1data"[..]), "файл — вложением");
        assert!(log[0].2.contains("12. arrange"), "сетка в тексте");
        assert!(log[0].2.contains("me@x.com.example") && log[0].2.contains("(4)"));
        drop(log);
        let c = Fake { fail_mail: true, ..Default::default() };
        assert_eq!(deliver(&c, &m, &m, b"x", PHRASE, 1, &root, true, ""), Outcome::Failed("smtp".into()));
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0, "временных файлов почте не нужно");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Карточка «одним письмом»: шаги «Как открыть», метка пароля прямо
    /// перед сеткой, 12 ячеек и строка целиком с user-select:all.
    #[test]
    fn pismo_odnim_pismom_kartochkoy() {
        let l = together_letter(3, "me@x.com.example", PHRASE);
        let h = &l.html.html;
        assert!(l.subject.ends_with("(3)"));
        assert_eq!(h.matches("<tr><td width=\"34\"").count(), 3, "три шага");
        assert!(h.contains(FILE_NAME) && h.contains("me@x.com.example") && h.contains(&format!("src=\"cid:{LOGO_CID}\"")));
        assert!(h.contains("в этом письме"), "шаг 3: пароль ниже, в этом письме");
        assert!(!h.contains("направлен отдельно"), "ничего не «направлено отдельно»");
        assert_eq!(h.matches("class=\"xf-cell\"").count(), 12);
        let mark = PHRASE_MARKS.iter().find(|m| h.contains(*m)).expect("метка");
        let after = &h[h.find(mark).unwrap() + mark.len()..];
        assert!(!after[..after.find("xf-cell").unwrap()].contains(|c: char| c.is_alphabetic() && !c.is_ascii()));
        // Одна сетка без повтора строкой; щелчок выделяет её целиком.
        assert!(!h.contains(&format!(">{PHRASE}</div>")), "без повтора строкой");
        let grid_at = h.find("class=\"xf-cell\"").unwrap();
        let wrap = &h[..grid_at];
        let wrap = &wrap[wrap.rfind("<div").unwrap()..];
        assert!(wrap.contains("user-select:all") && wrap.contains("-webkit-user-select:all"), "{wrap}");
        assert!(h.contains("⌘C / Ctrl+C") && !h.contains("Строкой"));
        assert!(h.contains("Файл и пароль в одном письме — сотрите письмо после того, как откроете файл."));
        assert!(l.text.contains("⚠ Файл и пароль в одном письме"));
        assert!(!h.contains("<script"));
        balanced(h);
        // Простой текст: шаги, сетка, строка целиком.
        assert!(l.text.contains("3. ") && l.text.contains(" 1. panic") && l.text.contains("12. arrange"), "{}", l.text);
        assert!(!l.text.contains("Строкой"), "{}", l.text);
        // В письме с паролем — то же: сетка и строка.
        let p = phrase_letter(PHRASE);
        assert!(p.html.html.contains("user-select:all") && p.html.html.matches("class=\"xf-cell\"").count() == 12);
        assert!(p.text.contains("12. arrange"));
        assert!(p.html.html.contains("Файл направлен отдельно") && p.text.contains("Файл направлен отдельно"));
        balanced(&p.html.html);
        // Письмо с файлом: «направлен отдельно» — по виду пути.
        assert!(file_letter(1, "", PwWay::Other).text.contains("направлен отдельно, другим способом"));
        assert!(file_letter(1, "", PwWay::NextMail).html.html.contains("направлен отдельным письмом"));
        for w in [PwWay::Other, PwWay::NextMail] {
            let f = file_letter(2, "me@x.com.example", w);
            assert!(!f.text.contains("придёт") && !f.html.html.contains("придёт"));
        }
    }

    /// Telegram: подпись к файлу — заголовок, число, где пароль, «Как
    /// открыть» тремя строками; пароль — метка и ОДНА сущность code на
    /// одной строке. Смещения — UTF-16, HTML бота — те же куски.
    #[test]
    fn telegram_raskladka_i_smeshcheniya() {
        use crate::tg_fmt::Kind as K;
        let site = site();
        let f = file_tg(5, PwWay::Other);
        let lines: Vec<&str> = f.text.lines().collect();
        assert_eq!(lines[0], "Вам передали записи в xFloat");
        assert_eq!(lines[1], "");
        assert_eq!(lines[2], "Записей: 5");
        assert_eq!(lines[3], "Пароль из 12 слов направлен отдельно, другим способом");
        assert_eq!(lines[4], "");
        assert_eq!(lines[5], "Как открыть");
        assert_eq!(lines[6], format!("1. Установите xFloat — {}", site_shown(&site)));
        assert_eq!(lines[7], "2. «Обмен» → «Принять файл»");
        assert_eq!(lines[8], "3. Выберите этот файл и введите пароль");
        assert_eq!(lines[9], "");
        assert_eq!(lines[10], SLOGAN);
        let u: Vec<u16> = f.text.encode_utf16().collect();
        let cut = |u: &[u16], e: &crate::tg_fmt::Entity| String::from_utf16(&u[e.offset..e.offset + e.length]).unwrap();
        let kinds: Vec<(K, String)> = f.entities.iter().map(|e| (e.kind.clone(), cut(&u, e))).collect();
        assert_eq!(kinds, vec![
            (K::Bold, "Вам передали записи в xFloat".to_string()),
            (K::Bold, "Как открыть".to_string()),
            (K::Link(site.clone()), site_shown(&site)),
            (K::Italic, SLOGAN.to_string()),
        ]);
        // TDLib: те же смещения в formattedText.
        let td = f.to_td();
        for (i, e) in f.entities.iter().enumerate() {
            assert_eq!(td["entities"][i]["offset"], e.offset);
            assert_eq!(td["entities"][i]["length"], e.length);
        }
        // Бот: HTML из тех же кусков — без разметки совпадает с текстом.
        let h = f.to_html();
        assert!(h.starts_with("<b>Вам передали записи в xFloat</b>\n\nЗаписей: 5\n"), "{h}");
        assert!(h.contains("<b>Как открыть</b>\n1. ") && h.contains(&format!("<a href=\"{site}\">")));
        assert!(h.ends_with(&format!("<i>{SLOGAN}</i>")));
        assert!(f.text.chars().count() < 1024);
        assert!(file_tg(1, PwWay::Below).text.contains("Пароль из 12 слов — ниже, отдельным сообщением"));

        for same in [false, true] {
            let p = phrase_tg(PHRASE, same);
            let u: Vec<u16> = p.text.encode_utf16().collect();
            assert_eq!(p.entities.len(), 2, "метка и слова");
            assert_eq!((p.entities[0].kind.clone(), cut(&u, &p.entities[0])), (K::Bold, PHRASE_MARKS[0].to_string()));
            let codes: Vec<_> = p.entities.iter().filter(|e| e.kind == K::Code).collect();
            assert_eq!(codes.len(), 1, "слова — одной сущностью: касание копирует все");
            assert_eq!(cut(&u, codes[0]), PHRASE);
            // Кириллица перед словами: смещение в UTF-16 = в буквах.
            assert_eq!(codes[0].offset, PHRASE_MARKS[0].chars().count() + 1);
            let lines: Vec<&str> = p.text.lines().collect();
            assert_eq!(lines[1], PHRASE, "слова на одной строке");
            assert_eq!(lines[2], "Нажмите на слова — скопируются");
            assert!(!p.text.contains(" 1. "), "сетка в Telegram не нужна");
            assert!(p.to_html().starts_with(&format!("<b>{}</b>\n<code>{PHRASE}</code>\n", PHRASE_MARKS[0])));
            assert_eq!(p.text.contains("выше"), same);
            assert_eq!(p.text.contains("Файл направлен отдельно"), !same);
        }
    }

    /// «Одним сообщением» в Telegram: один документ, в подписи — всё,
    /// слова одной сущностью code; подпись влезает в 1024 единицы UTF-16
    /// на обоих языках; HTML бота — те же куски; временный файл стёрт.
    #[test]
    fn telegram_odnim_soobshcheniem() {
        use crate::tg_fmt::Kind as K;
        let site = site();
        let f = together_tg(7, PHRASE);
        let u: Vec<u16> = f.text.encode_utf16().collect();
        assert!(u.len() <= 1024, "подпись к документу: {} единиц UTF-16", u.len());
        let cut = |e: &crate::tg_fmt::Entity| String::from_utf16(&u[e.offset..e.offset + e.length]).unwrap();
        let got: Vec<(K, String)> = f.entities.iter().map(|e| (e.kind.clone(), cut(e))).collect();
        assert_eq!(got, vec![
            (K::Bold, "Вам передали записи в xFloat".to_string()),
            (K::Bold, PHRASE_MARKS[0].to_string()),
            (K::Code, PHRASE.to_string()),
            (K::Bold, "Как открыть".to_string()),
            (K::Link(site.clone()), site_shown(&site)),
            (K::Italic, SLOGAN.to_string()),
        ]);
        let lines: Vec<&str> = f.text.lines().collect();
        for want in ["Записей: 7", PHRASE, "Нажмите на слова — скопируются", "2. «Обмен» → «Принять файл»",
                     "3. Выберите этот файл и введите пароль"] {
            assert!(lines.contains(&want), "{want}: {}", f.text);
        }
        assert!(f.text.contains("⚠ Файл и пароль в одном сообщении"));
        let td = f.to_td();
        assert_eq!(td["entities"][2]["type"]["@type"], "textEntityTypeCode");
        assert_eq!(td["entities"][2]["offset"], f.entities[2].offset);
        let h = f.to_html();
        assert!(h.contains(&format!("<b>{}</b>\n<code>{PHRASE}</code>\n", PHRASE_MARKS[0])), "{h}");
        assert!(h.contains(&format!("<a href=\"{site}\">{}</a>", site_shown(&site))));
        assert_eq!(h.matches('<').count(), h.matches('>').count());
        // Самая длинная подпись: слова по 8 букв, большое число записей.
        let long = "abstract abstract abstract abstract abstract abstract abstract abstract abstract abstract abstract abstract";
        assert!(together_tg(50, long).text.encode_utf16().count() <= 1024);
        // Отвезти: одно сообщение с файлом, фраза в нём, временный стёрт.
        let p = ivan();
        let tg = parse_via(Some(&json!("tg")), Some(&p), None).unwrap();
        let root = tmp();
        let c = Fake::default();
        assert_eq!(deliver(&c, &tg, &tg, b"XFS1data", PHRASE, 7, &root, true, ""), Outcome::Sent);
        let log = c.log.borrow();
        assert_eq!(log.len(), 1, "одно сообщение");
        assert_eq!((log[0].0.as_str(), log[0].3.as_deref()), ("tg", Some(&b"XFS1data"[..])));
        assert!(log[0].2.contains(PHRASE));
        drop(log);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0, "временный стёрт");
        let c = Fake { fail_tg: true, ..Default::default() };
        assert_eq!(deliver(&c, &tg, &tg, b"x", PHRASE, 1, &root, true, ""), Outcome::Failed("сеть".into()));
        let _ = std::fs::remove_dir_all(&root);
        let pv = preview(&["Банк".into()], "Иван", false, &tg, &tg, true);
        assert!(pv.contains("одним сообщением") && pv.contains("⚠"), "{pv}");
    }

    /// Образцы для глаз: XFLOAT_SHARE_SAMPLES=<каталог> cargo test … —
    /// карточки с логотипом прямо в HTML (data:), без сети.
    #[test]
    fn obraztsy_pisem() {
        let Ok(dir) = std::env::var("XFLOAT_SHARE_SAMPLES") else { return };
        use base64::Engine as _;
        let data = format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(LOGO_PNG));
        let dir = PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, l) in [("file-card", file_letter(3, "anna@example.com", PwWay::Other)), ("password-card", phrase_letter(PHRASE)),
                          ("together-card", together_letter(3, "anna@example.com", PHRASE))] {
            std::fs::write(dir.join(format!("{name}.html")), l.html.html.replace(&format!("cid:{LOGO_CID}"), &data)).unwrap();
            std::fs::write(dir.join(format!("{name}.txt")), format!("Subject: {}\n\n{}", l.subject, l.text)).unwrap();
        }
        std::fs::write(dir.join("telegram.html"), format!("<pre style=\"white-space:pre-wrap;font-family:sans-serif\">{}<hr>{}<hr>{}<hr>{}<hr>{}</pre>",
            file_tg(3, PwWay::Other).to_html(), phrase_tg(PHRASE, false).to_html(),
            file_tg(3, PwWay::Below).to_html(), phrase_tg(PHRASE, true).to_html(),
            together_tg(3, PHRASE).to_html())).unwrap();
    }
}
