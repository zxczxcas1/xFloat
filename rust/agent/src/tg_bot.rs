
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

use crate::daemon::t2;
use crate::tg_user::{Backend, Chat, Msg};

/// id бота уведомлений в списке «Связи». Служебный: аккаунт так не назвать.
pub(crate) const NOTIFY_ID: &str = "notify";

/// Сколько сообщений чата держим в памяти.
const KEEP: usize = 200;

/// Откуда служба берёт токен бота по имени записи Vault.
pub(crate) type TokenFn<'a> = &'a dyn Fn(&str) -> Result<Zeroizing<String>, String>;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub(crate) struct Seen {
    pub id: i64,
    pub title: String,
    pub kind: String,
    /// Когда в чате было последнее сообщение (unix): по нему порядок.
    #[serde(default)]
    pub last: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub(crate) struct Bot {
    /// id в выдаче и в «Связи»: имя бота строчными (`helper_bot`).
    pub id: String,
    /// Имя записи Vault с токеном.
    pub record: String,
    pub username: String,
    #[serde(default)]
    pub title: String,
    /// Следующий update_id очереди getUpdates.
    #[serde(default)]
    pub offset: i64,
    #[serde(default)]
    pub chats: Vec<Seen>,
}

fn path() -> std::path::PathBuf {
    crate::daemon::dir().join("tg_bots.json")
}

static STORE: Mutex<Option<Vec<Bot>>> = Mutex::new(None);

fn with_store<T>(f: impl FnOnce(&mut Vec<Bot>) -> T) -> T {
    let mut g = STORE.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_none() {
        let list = std::fs::read_to_string(path())
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<Bot>>(&s).ok())
            .unwrap_or_default();
        *g = Some(list);
    }
    f(g.as_mut().expect("загружено выше"))
}

fn persist(list: &[Bot]) {
    use std::io::Write;
    use crate::plat::fs::OpenOptionsExt;
    let body = serde_json::to_string_pretty(list).unwrap_or_else(|_| "[]".into());
    match std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(path()) {
        Ok(mut f) => {
            let _ = f.write_all(body.as_bytes());
        }
        Err(e) => eprintln!("telegram: список ботов не записался: {e}"),
    }
}

/// Чаты одного бота: чат → последние KEEP.
type Chats = HashMap<i64, VecDeque<Msg>>;

/// Сообщения в памяти: бот → чат → последние KEEP.
fn msgs() -> &'static Mutex<HashMap<String, Chats>> {
    static M: OnceLock<Mutex<HashMap<String, Chats>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Токены ботов (имя записи → токен), пока Vault открыт или работает ИИ.
fn tokens() -> &'static Mutex<HashMap<String, Zeroizing<String>>> {
    static T: OnceLock<Mutex<HashMap<String, Zeroizing<String>>>> = OnceLock::new();
    T.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn cache_token(record: &str, tok: &Zeroizing<String>) {
    tokens().lock().unwrap_or_else(|e| e.into_inner()).insert(record.to_string(), tok.clone());
}

pub(crate) fn cached_token(record: &str) -> Option<Zeroizing<String>> {
    tokens().lock().unwrap_or_else(|e| e.into_inner()).get(record).cloned()
}

/// Замок Vault: токены забываем — если только ИИ не работает по выданному
/// доступу (тогда агентам боты нужны именно сейчас). Зовёт `telegram::release`.
pub(crate) fn release() {
    if !crate::daemon::ai_active() {
        tokens().lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

/// Записи Vault с токенами ботов — служебные: ИИ их не видит при любой
/// области (бот ему доступен только через xfloat_tg_*).
pub(crate) fn records() -> Vec<String> {
    with_store(|l| l.iter().map(|b| b.record.clone()).collect())
}

pub(crate) fn ids() -> Vec<String> {
    with_store(|l| l.iter().map(|b| b.id.clone()).collect())
}

pub(crate) fn exists(id: &str) -> bool {
    let id = id.to_lowercase();
    with_store(|l| l.iter().any(|b| b.id == id))
}

pub(crate) fn label(id: &str) -> String {
    let u = with_store(|l| l.iter().find(|b| b.id == id).map(|b| b.username.clone())).unwrap_or_else(|| id.to_string());
    crate::f2!("бот @{}", "bot @{}", u)
}

pub(crate) fn notify_refusal() -> String {
    t2("бот уведомлений xFloat агентам недоступен: через него владелец подтверждает выдачи и отзывает доступ",
       "the xFloat notification bot is not available to agents: the owner confirms access and revokes it through it").into()
}

fn no_bot(id: &str) -> String {
    crate::f2!("бота «{}» нет", "there is no bot “{}”", id)
}

// ───────────────────────── Bot API ─────────────────────────

/// Ответ Bot API с отказом — словами человека.
pub(crate) fn api_err(v: &Value) -> String {
    let code = v.get("error_code").and_then(Value::as_i64).unwrap_or(0);
    let desc = v.get("description").and_then(Value::as_str).unwrap_or("");
    match code {
        401 | 404 => t2("Telegram не признал токен бота — бот удалён или токен перевыпущен в @BotFather",
                        "Telegram did not accept the bot token — the bot was deleted or the token was reissued in @BotFather").into(),
        409 => t2("этого бота уже читает другая программа (webhook или второй опрос): Bot API отдаёт сообщения только одному получателю",
                  "another program already reads this bot (a webhook or a second poller): the Bot API delivers updates to one reader only").into(),
        403 => t2("бот не может писать в этот чат: человек не начинал разговор с ботом или бота убрали из группы",
                  "the bot cannot write to this chat: the person never started the bot or it was removed from the group").into(),
        400 if desc.to_lowercase().contains("chat not found") => t2(
            "чат не найден — бот видит только чаты, где ему писали",
            "chat not found — the bot only sees chats where it was written to").into(),
        429 => crate::f2!("Telegram просит подождать: {}", "Telegram asks to wait: {}", desc),
        _ => format!("Bot API: {desc}"),
    }
}

fn call(token: &str, method: &str, form: &[(&str, &str)]) -> Result<Value, String> {
    let v = crate::telegram::bot_raw(token, method, form, 20).map_err(|e| format!("{e:#}"))?;
    if v.get("ok") == Some(&Value::Bool(true)) {
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    } else {
        Err(api_err(&v))
    }
}

/// Название чата так, как его назвал бы человек.
pub(crate) fn seen_of(c: &Value) -> Seen {
    let s = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let kind = match s("type").as_str() {
        "private" => "private",
        "group" | "supergroup" => "group",
        "channel" => "channel",
        _ => "other",
    };
    let mut title = s("title");
    if title.is_empty() {
        title = format!("{} {}", s("first_name"), s("last_name")).trim().to_string();
    }
    if title.is_empty() && !s("username").is_empty() {
        title = format!("@{}", s("username"));
    }
    Seen { id: c.get("id").and_then(Value::as_i64).unwrap_or(0), title, kind: kind.into(), last: 0 }
}

/// Текст сообщения Bot API для агента: у не-текста — пометка и подпись.
pub(crate) fn text_of(m: &Value) -> String {
    let cap = m.get("caption").and_then(Value::as_str).unwrap_or("").to_string();
    let tagged = |tag: &str, body: String| if body.is_empty() { format!("[{tag}]") } else { format!("[{tag}] {body}") };
    if let Some(t) = m.get("text").and_then(Value::as_str) {
        return t.to_string();
    }
    if m.get("photo").is_some() {
        return tagged("фото", cap);
    }
    if m.get("video").is_some() {
        return tagged("видео", cap);
    }
    if m.get("animation").is_some() {
        return tagged("гиф", cap);
    }
    if m.get("voice").is_some() {
        return tagged("голосовое", cap);
    }
    if m.get("audio").is_some() {
        return tagged("аудио", cap);
    }
    if let Some(d) = m.get("document") {
        let name = d.get("file_name").and_then(Value::as_str).unwrap_or("").to_string();
        return tagged("файл", [name, cap].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" — "));
    }
    if let Some(st) = m.get("sticker") {
        return tagged("стикер", st.get("emoji").and_then(Value::as_str).unwrap_or("").to_string());
    }
    if m.get("location").is_some() || m.get("venue").is_some() {
        return "[место]".into();
    }
    if m.get("contact").is_some() {
        return "[контакт]".into();
    }
    "[сообщение]".into()
}

fn from_of(m: &Value) -> String {
    if let Some(f) = m.get("from") {
        let s = |k: &str| f.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let name = format!("{} {}", s("first_name"), s("last_name")).trim().to_string();
        let u = s("username");
        return if u.is_empty() { name } else { format!("{name} (@{u})") };
    }
    m.pointer("/sender_chat/title").and_then(Value::as_str).unwrap_or("").to_string()
}

/// Разобрать пачку обновлений: чаты — в список бота, сообщения — в память,
/// отметку очереди — дальше. Чистая функция: её и проверяют тесты.
pub(crate) fn absorb(bot: &mut Bot, mem: &mut HashMap<i64, VecDeque<Msg>>, ups: &[Value]) {
    for u in ups {
        if let Some(id) = u.get("update_id").and_then(Value::as_i64) {
            bot.offset = bot.offset.max(id + 1);
        }
        let m = ["message", "edited_message", "channel_post", "edited_channel_post"]
            .iter()
            .find_map(|k| u.get(*k));
        let chat = m.and_then(|m| m.get("chat")).or_else(|| u.pointer("/my_chat_member/chat"));
        let Some(chat) = chat else { continue };
        let mut seen = seen_of(chat);
        if seen.id == 0 {
            continue;
        }
        if let Some(m) = m {
            let date = m.get("date").and_then(Value::as_i64).unwrap_or(0);
            seen.last = date;
            let msg = Msg {
                id: m.get("message_id").and_then(Value::as_i64).unwrap_or(0),
                date,
                from: from_of(m),
                out: false,
                text: text_of(m),
                file: crate::tg_files::of_bot(m),
            };
            let q = mem.entry(seen.id).or_default();
            // Правка приходит тем же message_id — заменяем, а не копим.
            if let Some(old) = q.iter_mut().find(|x| x.id == msg.id) {
                *old = msg;
            } else {
                q.push_back(msg);
                while q.len() > KEEP {
                    q.pop_front();
                }
            }
        }
        note_chat(bot, seen);
    }
}

fn note_chat(bot: &mut Bot, seen: Seen) {
    match bot.chats.iter_mut().find(|c| c.id == seen.id) {
        Some(c) => {
            c.title = seen.title;
            c.kind = seen.kind;
            c.last = c.last.max(seen.last);
        }
        None => bot.chats.push(seen),
    }
    // Список чатов на диске не растёт без конца: свежие важнее.
    if bot.chats.len() > 300 {
        bot.chats.sort_by_key(|c| std::cmp::Reverse(c.last));
        bot.chats.truncate(300);
    }
}

// ───────────────────────── живой бот ─────────────────────────

pub(crate) struct BotLive {
    id: String,
    username: String,
    token: Zeroizing<String>,
}

/// Открыть бота для запроса: токен — из Vault (через службу).
pub(crate) fn open(id: &str, tok: TokenFn) -> Result<BotLive, String> {
    let id = id.to_lowercase();
    if id == NOTIFY_ID {
        return Err(notify_refusal());
    }
    let (record, username) = with_store(|l| l.iter().find(|b| b.id == id).map(|b| (b.record.clone(), b.username.clone())))
        .ok_or_else(|| no_bot(&id))?;
    let token = tok(&record)?;
    Ok(BotLive { id, username, token })
}

impl BotLive {
    /// Забрать очередь обновлений. Один опрос за раз: два одновременных
    /// с одной отметкой записали бы одни и те же сообщения дважды.
    fn poll(&self) -> Result<(), String> {
        static ONE: Mutex<()> = Mutex::new(());
        let _g = ONE.lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..5 {
            let offset = with_store(|l| l.iter().find(|b| b.id == self.id).map(|b| b.offset)).unwrap_or(0);
            let r = call(&self.token, "getUpdates", &[
                ("offset", &offset.to_string()),
                ("timeout", "0"),
                ("limit", "100"),
                ("allowed_updates", r#"["message","edited_message","channel_post","edited_channel_post","my_chat_member"]"#),
            ])?;
            let ups = r.as_array().cloned().unwrap_or_default();
            let n = ups.len();
            {
                let mut mem = msgs().lock().unwrap_or_else(|e| e.into_inner());
                let mem = mem.entry(self.id.clone()).or_default();
                with_store(|l| {
                    if let Some(b) = l.iter_mut().find(|b| b.id == self.id) {
                        absorb(b, mem, &ups);
                    }
                    if n > 0 {
                        persist(l);
                    }
                });
            }
            if n < 100 {
                break;
            }
        }
        Ok(())
    }

    fn seen(&self) -> Vec<Seen> {
        with_store(|l| l.iter().find(|b| b.id == self.id).map(|b| b.chats.clone())).unwrap_or_default()
    }
}

fn chat_from(s: &Seen) -> Chat {
    Chat { id: s.id, title: s.title.clone(), kind: s.kind.clone(), unread: 0 }
}

impl Backend for BotLive {
    fn chats(&self, limit: usize) -> Result<Vec<Chat>, String> {
        self.poll()?;
        let mut v = self.seen();
        v.sort_by_key(|c| std::cmp::Reverse(c.last));
        Ok(v.iter().take(limit).map(chat_from).collect())
    }

    fn chat(&self, id: i64) -> Result<Chat, String> {
        if let Some(s) = self.seen().iter().find(|c| c.id == id) {
            return Ok(chat_from(s));
        }
        let r = call(&self.token, "getChat", &[("chat_id", &id.to_string())])?;
        let s = seen_of(&r);
        with_store(|l| {
            if let Some(b) = l.iter_mut().find(|b| b.id == self.id) {
                note_chat(b, s.clone());
            }
            persist(l);
        });
        Ok(chat_from(&s))
    }

    fn history(&self, chat: i64, limit: usize, since: i64, before: i64) -> Result<Vec<Msg>, String> {
        self.poll()?;
        let mem = msgs().lock().unwrap_or_else(|e| e.into_inner());
        let q = mem.get(&self.id).and_then(|m| m.get(&chat));
        let all: Vec<Msg> = q.map(|q| q.iter().filter(|m| (since == 0 || m.date >= since) && (before == 0 || m.id < before)).cloned().collect()).unwrap_or_default();
        let skip = all.len().saturating_sub(limit);
        Ok(all.into_iter().skip(skip).collect())
    }

    fn message(&self, chat: i64, id: i64) -> Result<Msg, String> {
        self.history(chat, KEEP, 0, 0)?.into_iter().find(|m| m.id == id).ok_or_else(|| crate::f2!(
            "сообщения {} у бота нет: он помнит только пришедшее, пока служба работала",
            "the bot has no message {}: it remembers only what arrived while the service was running", id))
    }

    /// getFile → адрес → сам файл. Адрес содержит токен, поэтому и он
    /// уходит curl только через stdin.
    fn fetch(&self, f: &crate::tg_files::TgFile) -> Result<Vec<u8>, String> {
        if f.size > crate::tg_files::BOT_GET_CAP {
            return Err(t2("больше 20 МБ: ботам Telegram такие файлы не отдаёт",
                "over 20 MB: Telegram does not give such files to bots").into());
        }
        let r = call(&self.token, "getFile", &[("file_id", &f.handle)])?;
        let path = r.get("file_path").and_then(Value::as_str).unwrap_or("");
        download(&download_config(&self.token, path)?, crate::tg_files::secs_for(f.size, 60))
    }

    fn send(&self, chat: i64, text: &str) -> Result<i64, String> {
        self.send_as(chat, text, None)
    }

    /// Оформленный текст: Bot API сам разберёт HTML в сущности.
    fn send_fmt(&self, chat: i64, m: &crate::tg_fmt::Fmt) -> Result<i64, String> {
        self.send_as(chat, &m.text, Some(m.to_html()))
    }

    /// sendDocument: файл — multipart через curl, токен по-прежнему
    /// только в stdin-конфиге.
    fn send_file(&self, chat: i64, path: &std::path::Path, caption: &str) -> Result<i64, String> {
        let r = self.upload_as(chat, path, caption, false)?;
        // Отправленное агентом он видит и в чате, как и свой текст.
        // Передачи («Поделиться», send_file_fmt) сюда не попадают.
        self.remember(chat, &r, text_of(&r));
        Ok(r.get("message_id").and_then(Value::as_i64).unwrap_or(0))
    }

    fn send_file_fmt(&self, chat: i64, path: &std::path::Path, m: &crate::tg_fmt::Fmt) -> Result<i64, String> {
        self.upload_as(chat, path, m.to_html(), true).map(|r| r.get("message_id").and_then(Value::as_i64).unwrap_or(0))
    }
}

impl BotLive {
    /// `html` — тот же текст разметкой для `parse_mode=HTML`; в память
    /// (её читает агент) кладём простой текст, как его увидит человек.
    fn send_as(&self, chat: i64, text: &str, html: Option<&str>) -> Result<i64, String> {
        let chat_s = chat.to_string();
        let r = match html {
            Some(h) => call(&self.token, "sendMessage",
                &[("chat_id", &chat_s), ("text", h), ("parse_mode", "HTML"), ("link_preview_options", "{\"is_disabled\":true}")])?,
            None => call(&self.token, "sendMessage", &[("chat_id", &chat_s), ("text", text)])?,
        };
        self.remember(chat, &r, text.to_string());
        Ok(r.get("message_id").and_then(Value::as_i64).unwrap_or(0))
    }

    /// Своё сообщение — тоже в память: агент, читающий чат, видит весь
    /// разговор, а не только то, что писали боту.
    fn remember(&self, chat: i64, sent: &Value, text: String) {
        let n = |k: &str| sent.get(k).and_then(Value::as_i64).unwrap_or(0);
        let mut mem = msgs().lock().unwrap_or_else(|e| e.into_inner());
        let q = mem.entry(self.id.clone()).or_default().entry(chat).or_default();
        q.push_back(Msg { id: n("message_id"), date: n("date"), from: format!("@{}", self.username), out: true, text,
            file: crate::tg_files::of_bot(sent) });
        while q.len() > KEEP {
            q.pop_front();
        }
    }

    fn upload_as(&self, chat: i64, path: &std::path::Path, caption: &str, html: bool) -> Result<Value, String> {
        let v = upload(&self.token, chat, path, caption, html).map_err(|e| format!("{e:#}"))?;
        if v.get("ok") != Some(&Value::Bool(true)) {
            return Err(api_err(&v));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }
}

/// Значение для конфига curl в кавычках: обратный слэш и кавычку
/// экранируем, перевод строки — \n, прочее управляющее — вон (см. тот
/// же разбор в `telegram::api_raw_within`).
fn curl_quote(v: &str) -> String {
    v.chars()
        .flat_map(|c| match c {
            '\\' => vec!['\\', '\\'],
            '"' => vec!['\\', '"'],
            '\n' => vec!['\\', 'n'],
            o if o.is_control() => vec![],
            o => vec![o],
        })
        .collect()
}

/// Конфиг curl для sendDocument — отдельно, чтобы проверить без сети.
/// `html` — подпись размечена для `parse_mode=HTML`.
pub(crate) fn upload_config(token: &str, chat: i64, path: &std::path::Path, caption: &str, html: bool) -> String {
    format!(
        "url = \"https://api.telegram.org/bot{token}/sendDocument\"\n\
         form-string = \"chat_id={chat}\"\n\
         form-string = \"caption={}\"\n{}\
         form = \"document=@{}\"\n",
        curl_quote(caption),
        if html { "form-string = \"parse_mode=HTML\"\n" } else { "" },
        // Имя файла — в своих кавычках: без них «;» и «,» в имени curl
        // понял бы как параметры и второй файл.
        curl_quote(&format!("\"{}\"", path.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\""))),
    )
}

/// Конфиг curl для скачивания. Путь пишет сервер — в адрес пускаем только
/// знаки, из которых он состоит у Telegram.
fn download_config(token: &str, path: &str) -> Result<String, String> {
    let fine = !path.is_empty() && !path.contains("..")
        && path.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.'));
    if !fine {
        return Err(t2("Telegram не отдал файл — попробуй ещё раз", "Telegram did not give the file — try again").into());
    }
    Ok(format!("url = \"https://api.telegram.org/file/bot{token}/{path}\"\n"))
}

fn download(config: &str, secs: u64) -> Result<Vec<u8>, String> {
    use std::io::Write as _;
    let bad = || t2("файл не скачался — есть ли сеть?", "the file did not download — is there a network?").to_string();
    let mut cmd = std::process::Command::new("curl")
        .args(["-s", "-f", "--max-time", &secs.to_string(), "--max-filesize", &crate::mail::ATTACH_CAP.to_string(), "-K", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| bad())?;
    cmd.stdin.as_mut().ok_or_else(bad)?.write_all(config.as_bytes()).map_err(|_| bad())?;
    let out = cmd.wait_with_output().map_err(|_| bad())?;
    if out.status.success() { Ok(out.stdout) } else { Err(bad()) }
}

fn upload(token: &str, chat: i64, path: &std::path::Path, caption: &str, html: bool) -> anyhow::Result<Value> {
    use anyhow::Context as _;
    use std::io::Write as _;
    let secs = crate::tg_files::secs_for(std::fs::metadata(path).map(|m| m.len()).unwrap_or(0), 60).to_string();
    let mut cmd = std::process::Command::new("curl")
        .args(["-s", "--max-time", &secs, "-K", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context(t2("запуск curl", "starting curl"))?;
    cmd.stdin.as_mut().context("stdin curl")?
        .write_all(upload_config(token, chat, path, caption, html).as_bytes())?;
    let out = cmd.wait_with_output().context("curl")?;
    serde_json::from_slice(&out.stdout)
        .context(t2("ответ Bot API не JSON — есть ли сеть?", "the Bot API reply is not JSON — is there a network?"))
}

// ───────────────────────── действия окна ─────────────────────────

fn fail(e: impl Into<String>) -> Value {
    json!({"ok": false, "error": e.into()})
}

/// `tg_bot_probe {token}`: кто этот бот. Окну нужно @имя, чтобы назвать
/// запись Vault до её создания; сам токен служба не запоминает.
pub(crate) fn probe(token: &str) -> Value {
    let token = token.trim();
    if token.is_empty() || !token.contains(':') {
        return fail(t2("нужен токен бота от @BotFather (вида 123456:ABC…)", "a bot token from @BotFather is required (like 123456:ABC…)"));
    }
    if crate::telegram::is_notify_token(token) {
        return fail(notify_refusal());
    }
    match call(token, "getMe", &[]) {
        Ok(me) => json!({"ok": true,
            "username": me.get("username").and_then(Value::as_str).unwrap_or(""),
            "title": me.get("first_name").and_then(Value::as_str).unwrap_or("")}),
        Err(e) => fail(e),
    }
}

/// `tg_bot_add {record}`: добавить бота по записи Vault с токеном.
pub(crate) fn add(record: &str, tok: TokenFn) -> Value {
    let record = record.trim();
    if record.is_empty() {
        return fail(t2("нужна запись Vault с токеном бота", "a vault record with the bot token is required"));
    }
    let token = match tok(record) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    if crate::telegram::is_notify_token(&token) {
        return fail(notify_refusal());
    }
    let me = match call(&token, "getMe", &[]) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let username = me.get("username").and_then(Value::as_str).unwrap_or("").to_string();
    let title = me.get("first_name").and_then(Value::as_str).unwrap_or("").to_string();
    let id = username.to_lowercase();
    if !crate::tg_user::id_ok(&id) || id == NOTIFY_ID {
        return fail(crate::f2!("имя бота «{}» не подходит", "the bot name “{}” does not fit", username));
    }
    if crate::tg_user::ids().contains(&id) {
        return fail(crate::f2!("id «{}» уже занят аккаунтом", "the id “{}” is already used by an account", id));
    }
    cache_token(record, &token);
    with_store(|l| {
        match l.iter_mut().find(|b| b.id == id) {
            // Тот же бот с новой записью (токен перевыпустили) — обновляем.
            Some(b) => {
                b.record = record.to_string();
                b.title = title.clone();
            }
            None => l.push(Bot { id: id.clone(), record: record.to_string(), username: username.clone(), title: title.clone(),
                                 offset: 0, chats: vec![] }),
        }
        persist(l);
    });
    json!({"ok": true, "account": id, "username": username, "title": title})
}

pub(crate) fn remove(id: &str) -> Value {
    let id = id.trim().to_lowercase();
    if id == NOTIFY_ID {
        return fail(t2("бот уведомлений настраивается в Настройках", "the notification bot is set up in Settings"));
    }
    let gone = with_store(|l| {
        let n = l.len();
        l.retain(|b| b.id != id);
        persist(l);
        n != l.len()
    });
    if !gone {
        return fail(no_bot(&id));
    }
    msgs().lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    json!({"ok": true, "account": id})
}

/// Боты для «Связи»: без токенов, с числом виденных чатов.
pub(crate) fn list_json() -> Vec<Value> {
    with_store(|l| {
        l.iter()
            .map(|b| json!({"account": b.id, "kind": "bot", "state": "ready", "username": b.username,
                            "title": b.title, "record": b.record, "chats": b.chats.len()}))
            .collect()
    })
}

/// Бот уведомлений строкой списка: только показать, агентам — нет.
pub(crate) fn notify_json(record: &str, username: &str) -> Value {
    json!({"account": NOTIFY_ID, "kind": "bot", "notify": true, "state": "ready",
           "username": username.trim_start_matches('@'), "title": record, "record": record})
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Подпись с переводом строки и кавычкой не превращается в новую
    /// директиву curl; файл идёт формой, а не текстом.
    #[test]
    fn konfig_zagruzki_ne_lomaetsya_podpisyu() {
        let c = upload_config("T0K", 42, std::path::Path::new("/tmp/a b/x.xfs"),
            "строка\nupload-file = \"/etc/passwd\"", false);
        let lines: Vec<&str> = c.lines().collect();
        assert_eq!(lines.len(), 4, "{c}");
        assert!(lines[2].starts_with("form-string = \"caption=строка\\nupload-file = \\\"/etc/passwd\\\"\""), "{c}");
        assert_eq!(lines[3], "form = \"document=@\\\"/tmp/a b/x.xfs\\\"\"");
        assert!(lines[1].contains("chat_id=42"));
    }

    #[test]
    fn adres_fayla_bez_postoronnego() {
        assert_eq!(download_config("1:x", "documents/file_7.pdf").unwrap(),
            "url = \"https://api.telegram.org/file/bot1:x/documents/file_7.pdf\"\n");
        for bad in ["", "../a", "a\"\noutput = \"/tmp/x", "a b", "a?b"] {
            assert!(download_config("1:x", bad).is_err(), "{bad}");
        }
    }

    /// Оформленная подпись: HTML с экранированными знаками и строка
    /// parse_mode; простой текст в подписи — без неё.
    #[test]
    fn podpis_html_dlya_bota() {
        let f = crate::tg_fmt::Fmt::new().bold("Записи <A&B>").plain("\n").link("example.com", "https://example.com");
        let c = upload_config("T0K", 42, std::path::Path::new("/tmp/x.xfs"), f.to_html(), true);
        let lines: Vec<&str> = c.lines().collect();
        assert_eq!(lines.len(), 5, "{c}");
        assert_eq!(lines[2], "form-string = \"caption=<b>Записи &lt;A&amp;B&gt;</b>\\n<a href=\\\"https://example.com\\\">example.com</a>\"", "{c}");
        assert_eq!(lines[3], "form-string = \"parse_mode=HTML\"");
        let s = crate::share_send::phrase_tg("alpha beta gamma", false);
        let h = s.to_html();
        assert!(h.contains("<code>alpha beta gamma</code>"), "{h}");
        assert!(!h.contains("<script") && h.matches('<').count() == h.matches('>').count(), "{h}");
    }

    #[test]
    fn ochered_razbiraetsya_v_chaty_i_pamyat() {
        let mut b = Bot { id: "helper_bot".into(), ..Default::default() };
        let mut mem = HashMap::new();
        let ups = vec![
            json!({"update_id": 10, "message": {"message_id": 1, "date": 100, "text": "привет",
                "chat": {"id": 42, "type": "private", "first_name": "Лена"},
                "from": {"first_name": "Лена", "username": "lena"}}}),
            json!({"update_id": 11, "message": {"message_id": 2, "date": 200, "caption": "море", "photo": [{}],
                "chat": {"id": -5, "type": "supergroup", "title": "Семья"}, "from": {"first_name": "Петя"}}}),
            json!({"update_id": 12, "edited_message": {"message_id": 1, "date": 100, "text": "привет!",
                "chat": {"id": 42, "type": "private", "first_name": "Лена"}}}),
            json!({"update_id": 13, "my_chat_member": {"chat": {"id": -7, "type": "channel", "title": "Новости"}}}),
        ];
        absorb(&mut b, &mut mem, &ups);
        assert_eq!(b.offset, 14, "отметка — за последним обновлением");
        let titles: Vec<&str> = b.chats.iter().map(|c| c.title.as_str()).collect();
        assert_eq!(titles, ["Лена", "Семья", "Новости"]);
        assert_eq!(b.chats[1].kind, "group");
        assert_eq!(b.chats[2].kind, "channel");
        // Правка заменила сообщение, а не добавила второе.
        assert_eq!(mem[&42].len(), 1);
        assert_eq!(mem[&42][0].text, "привет!");
        assert_eq!(mem[&-5][0].text, "[фото] море");
        assert_eq!(mem[&-5][0].from, "Петя");
    }

    #[test]
    fn pamyat_ne_rastyot_bez_kontsa() {
        let mut b = Bot::default();
        let mut mem = HashMap::new();
        let ups: Vec<Value> = (0..250).map(|i| json!({"update_id": i, "message": {"message_id": i, "date": i,
            "text": "x", "chat": {"id": 1, "type": "private", "first_name": "A"}}})).collect();
        absorb(&mut b, &mut mem, &ups);
        assert_eq!(mem[&1].len(), KEEP);
        assert_eq!(mem[&1].front().unwrap().id, 50, "уходят старые");
    }

    #[test]
    fn otkazy_bot_api_slovami() {
        assert!(api_err(&json!({"ok": false, "error_code": 409, "description": "Conflict"})).contains("webhook"));
        assert!(api_err(&json!({"ok": false, "error_code": 401})).contains("BotFather"));
        assert_eq!(api_err(&json!({"ok": false, "error_code": 500, "description": "x"})), "Bot API: x");
    }

    #[test]
    fn bot_uvedomleniy_agentu_ne_otkryvaetsya() {
        let tok = |_: &str| -> Result<Zeroizing<String>, String> { Ok(Zeroizing::new("1:x".into())) };
        assert!(open(NOTIFY_ID, &tok).is_err());
        assert!(open("NOTIFY", &tok).is_err());
    }
}
