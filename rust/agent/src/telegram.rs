
use crate::audit::Entry;
use crate::daemon::t2;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Config {
    pub chat_id: String,
    /// Имя записи Vault с токеном бота (обычная запись).
    pub token_record: String,
    /// off — молчать · min — только подтверждения и итоги плейбуков ·
    /// crit — заметные события · all — все события аудита ·
    /// custom — те семьи, что перечислены в `families`.
    #[serde(default)]
    pub notify: String,
    /// Какие семьи событий писать в чат, когда режим `custom`. Пусто в
    /// этом режиме означает «ничего, кроме отказов» — и это честно:
    /// человек снял все галочки сам.
    #[serde(default)]
    pub families: Vec<String>,
    /// Критичная выдача требует «да» с телефона (код в чат).
    #[serde(default)]
    pub confirm_crit: bool,
}

fn config_path() -> std::path::PathBuf {
    crate::daemon::dir().join("telegram.json")
}

pub fn load() -> Option<Config> {
    serde_json::from_str(&std::fs::read_to_string(config_path()).ok()?).ok()
}

pub fn save(cfg: &Config) -> Result<()> {
    std::fs::write(config_path(), serde_json::to_string_pretty(cfg)?)
        .context(t2("запись настройки Telegram", "writing the Telegram settings"))?;
    Ok(())
}

/// Токен бота живёт здесь, пока Vault разблокирован. Замок стирает.
static TOKEN: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

/// Номер бота уведомлений — начало его токена, не секрет. Помним и после
/// замка: агенты работают и на запертом Vault.
static BOT_ID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

fn bot_id_of(token: &str) -> i64 {
    token.trim().split(':').next().and_then(|x| x.parse().ok()).unwrap_or(0)
}

pub(crate) fn is_notify_chat(id: i64) -> bool {
    let bot = BOT_ID.load(std::sync::atomic::Ordering::Relaxed);
    notify_chat(id, bot, load().and_then(|c| c.chat_id.trim().parse().ok()).unwrap_or(0))
}

fn notify_chat(id: i64, bot: i64, chat: i64) -> bool {
    (bot != 0 && id == bot) || (chat < 0 && id == chat)
}

pub fn set_token(t: Option<String>) {
    if let Some(id) = t.as_deref().map(bot_id_of).filter(|id| *id != 0) {
        BOT_ID.store(id, std::sync::atomic::Ordering::Relaxed);
    }
    *TOKEN.lock().unwrap_or_else(|e| e.into_inner()) = t.map(Zeroizing::new);
}

pub fn release() {
    if !crate::daemon::ai_active() {
        set_token(None);
    }
    // Токены ботов для агентов — по тому же правилу и в тот же миг.
    crate::tg_bot::release();
    // И токены Google (доступа и прочитанные из Vault секреты входов).
    crate::google::release();
}

/// Это токен бота уведомлений? Его агентам отдавать нельзя (см. tg_bot):
/// окно не должно завести «бота для агентов» с тем же токеном.
pub(crate) fn is_notify_token(t: &str) -> bool {
    token().is_some_and(|x| x.as_str() == t.trim())
}

fn token() -> Option<Zeroizing<String>> {
    TOKEN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Заметные события для режима crit: смена состояния и критичные выдачи.
/// Любой отказ (ok=false) заметен всегда — это и есть сигнал тревоги.
/// Стоит ли ради этого события зажигать экран телефона.
///
/// Правка сообщения уведомления НЕ вызывает — Телеграм на неё не звонит.
/// Значит выбор простой: либо новое сообщение (телефон дёрнется, но в
/// чате копится), либо правка живой строки (не копится, но и не дёрнет).
/// Поэтому делим не по механике, а по смыслу.
///
/// Тревога — то, из-за чего стоит прервать человека: любой отказ, выдача
/// файла подписи, снятие защиты с записи, смена доверенных программ,
/// всё, что трогает сами ключи.
///
/// Рутина — открыли, закрыли, поправили запись, синхронизировались.
///
/// Отдельно про выдачу критичного секрета: её здесь НЕТ, и это не
/// упущение. Когда присутствие доказывает второй канал, человек уже
/// видел вопрос с кнопками; когда касание — он держал палец на ключе.
/// В обоих случаях он и так знает. Остаётся случай «доказывать нечем»,
/// но там программа прямо говорит, что критичный уровень не отличается
/// от обычного, и звонить об этом каждый раз — не помощь.
fn alarm(ev: &str, ok: bool) -> bool {
    if !ok {
        return true;
    }
    matches!(ev, "p12_issue" | "p12_retract" | "tier_down" | "trust"
        | "key_grant" | "key_revoke" | "backup_key" | "ssh_backup" | "recovery_add"
        | "rekey" | "wipe_key" | "change_pin" | "first_run" | "totp_set"
        | "claude_token" | "import" | "export"
        | "vault_export" | "vault_export_open" | "share_out" | "sec_settings")
}

fn must_tell(ev: &str) -> bool {
    matches!(ev, "vault_export" | "vault_export_open" | "share_out" | "sec_settings")
}

/// Живая строка: одно сообщение на всю рутину, переписывается на месте.
///
/// Номер держим на диске, а не в памяти: служба переживает перезапуски
/// чаще, чем чат — а после каждого перезапуска начиналась бы новая
/// строка, и в чате копилось бы ровно то, от чего мы уходим.
fn live_path() -> std::path::PathBuf {
    crate::daemon::dir().join("telegram-live.json")
}

fn live_id() -> Option<i64> {
    serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(live_path()).ok()?)
        .ok()?
        .get("msg_id")?
        .as_i64()
}

fn live_save(id: i64) {
    let _ = std::fs::write(live_path(), serde_json::json!({"msg_id": id}).to_string());
}

/// Переписать живую строку, а если не вышло — начать новую.
///
/// Не вышло бывает штатно: сообщение удалили, оно старше двух суток
/// (Телеграм такие править не даёт), или чат почистили. Это не ошибка,
/// это повод завести строку заново.
fn live_update(tok: &str, chat: &str, text: &str) -> Result<()> {
    if let Some(id) = live_id() {
        let r = api(tok, "editMessageText", &[
            ("chat_id", chat),
            ("message_id", &id.to_string()),
            ("parse_mode", "HTML"),
            ("text", text),
        ]);
        if r.is_ok() {
            return Ok(());
        }
    }
    let sent = api(tok, "sendMessage", &[
        ("chat_id", chat),
        ("text", text),
        ("parse_mode", "HTML"),
    ])?;
    if let Some(id) = sent["result"]["message_id"].as_i64() {
        live_save(id);
    }
    Ok(())
}

fn notable(ev: &str) -> bool {
    matches!(ev, "unlock" | "p12_issue" | "delete" | "first_run" | "trust"
        | "backup_key" | "ssh_backup" | "recovery_add" | "claude_token" | "key_grant"
        | "import" | "export" | "vault_export" | "vault_export_open" | "share_out" | "sec_settings"
        | "tier_down"
        | "playbook" | "playbook_update" | "playbook_drift"
        // Укрепление сервера и раздача доступа — из той же семьи.
        | "harden_ssh" | "key_revoke"
        | "mcp_delete"
        | "tg_send" | "tg_login" | "tg_logout"
        | "tg_bot"
        | "share_sent"
        | "google_send" | "google_share" | "google_account")
}

/// Семья события — та же группировка, что стоит за значком и за
/// настройкой «о чём писать в чат».
///
/// Одна на оба применения нарочно: пока это были два списка, они бы
/// разошлись — событие сменило бы значок, а настройка о нём и не
/// узнала бы. Здесь событие приписано к семье ровно один раз.
///
/// Семей дюжина, а не сорок: с телефона лента читается взглядом, и
/// человек сортирует её по смыслу — «трогали железку», «выдали секрет».
/// Сорок оттенков дали бы пестроту вместо смысла и настройку, в которой
/// невозможно разобраться.
pub fn family(ev: &str) -> &'static str {
    match ev {
        // Vault открыт или закрылось.
        "unlock" | "lock" => "vault",
        // Секрет ушёл человеку.
        "get" | "copy" | "totp" | "rotate" | "autotype" | "mcp_get" | "mcp_reveal" | "ai_use" => "issue",
        // Закрытый ключ входа подан ssh разовым агентом (окно «Войти»).
        "ssh_key_use" => "issue",
        "tg_read" | "tg_send" => "issue",
        // Записи ушли другому человеку — файлом в руки или каналами.
        "share_out" | "share_sent" => "issue",
        // Чужие записи приняты в свой Vault — обмен.
        "share_in" => "sync",
        // Правка записей.
        "add" | "edit" | "edit_batch" | "delete" | "mcp_edit" | "mcp_add" | "mcp_delete"
        | "mcp_move" | "mcp_secret_set" | "mcp_tag_rename" => "edit",
        // Снятие защиты — отдельно от правки: это не «поправили», это
        // «ослабили», и в ленте оно обязано отличаться и от правки, и от
        // выдачи.
        "tier_down" | "declined" => "tier",
        // Файл подписи.
        "p12_import" | "p12_issue" | "p12_retract" => "p12",
        // Обмен между машинами.
        "export" | "import" | "git_sync" | "sync_key" => "sync",
        // Секреты ушли файлом (полный, открытый, передача) или пришли.
        "vault_export" | "vault_export_open" => "sync",
        // Сами железки и их коды.
        "first_run" | "backup_key" | "ssh_backup" | "change_pin" | "rekey" | "rekey_report"
        | "wipe_key" => "hw",
        // Доказательства присутствия.
        "recovery_add" | "totp_set" => "presence",
        // Серверы.
        "harden_ssh" | "key_grant" | "key_revoke" | "ssh_sign" => "servers",
        // Плейбуки.
        "playbook" | "playbook_update" | "playbook_drift" => "playbook",
        // Токены сторонних служб.
        "claude_token" | "rotate_token" | "rotate_commit" | "rotate_revert" => "tokens",
        // Доверенные программы.
        "trust" | "ai_grant" | "ai_revoke" | "ai_request" | "ai_confirm" | "ai_rebind" => "trust",
        // Сменился ключ сервера, команда агента по обычному ssh — серверы.
        "host_key" | "ai_ssh_cmd" => "servers",
        // Ослаблены настройки безопасности (второй канал, обновления,
        // синк, автозамок) — тот же вопрос доверия.
        "sec_settings" => "trust",
        // Аккаунт Telegram подключён к xFloat или отключён.
        "tg_login" | "tg_logout" => "trust",
        // Бот для агентов добавлен или убран — тот же вопрос доверия.
        "tg_bot" => "trust",
        "mail_read" | "mail_draft" | "mail_send" | "mail_account" => "mail",
        // Уборка почты: перемещения, корзина, папки, правила и их прогоны.
        "mail_move" | "mail_delete" | "mail_folder" | "mail_rule" | "mail_cleanup" => "mail",
        "google_read" | "google_change" | "google_send" | "google_delete" => "mail",
        "google_share" => "issue",
        // Аккаунт Google подключён к xFloat или убран — вопрос доверия.
        "google_account" => "trust",
        _ => "",
    }
}

fn icon(ev: &str) -> &'static str {
    // Стирание ключа — единственное, что выбивается из своей семьи:
    // это не «трогали железку», это «железки больше нет».
    if ev == "wipe_key" {
        return "💥";
    }
    match family(ev) {
        "vault" => if ev == "lock" { "🔒" } else { "🔓" },
        "issue" => "🛡",
        "edit" => "✏️",
        "tier" => "🔻",
        "p12" => "📄",
        "sync" => "📦",
        "hw" => "🔑",
        "presence" => "📱",
        "servers" => "🖥",
        "playbook" => "📜",
        "tokens" => "🔁",
        "trust" => "🗂",
        "mail" => "✉️",
        _ => "",
    }
}

/// Событие человеческим языком: (что произошло, что не удалось).
///
/// Две формы, потому что одной не хватает: «Отказ: секрет скопирован» —
/// это не по-русски. Первая ставится к успеху, вторая к отказу.
///
/// Здесь НЕ идентификаторы событий. В чат человек смотрит с телефона,
/// между делом, и `p12_issue` или `tier_down` ему не говорят ничего —
/// а сообщение должно читаться с одного взгляда, иначе его перестанут
/// открывать, и вместе с ним пропустят настоящую тревогу.
/// Как назвать событие человеку: «PIN сменён», «Железка стёрта».
///
/// Слова уже были — их берёт второй канал, — но журнал аудита отдавал
/// наружу сырое имя события, и окно показывало человеку `unlock`,
/// `wipe_key`, `first_run`. Один словарь на оба применения.
pub fn said(ev: &str) -> Option<&'static str> {
    phrase(ev).map(|(done, _)| done)
}

/// То же для ленты журнала, с учётом исхода. У неудачи — что пытались
/// сделать («Открыть Vault», «Синхронизировать»): итог лента допишет
/// словом («ОШИБКА», «ОТКАЗ»). Раньше неудача читалась как «Vault открыт
/// — ОТКАЗ». События, которые сами по себе плохая новость (`always`),
/// называются как есть.
pub fn said_of(ev: &str, ok: bool) -> Option<String> {
    let (done, tried) = phrase(ev)?;
    if ok || always(ev).is_some() {
        return Some(done.to_string());
    }
    let mut rest = tried.chars();
    let first = rest.next()?;
    Some(first.to_uppercase().collect::<String>() + rest.as_str())
}

fn phrase(ev: &str) -> Option<(&'static str, &'static str)> {
    Some(match ev {
        "unlock" => (t2("Vault открыт", "Vault unlocked"), t2("открыть Vault", "unlock the vault")),
        "lock" => (t2("Vault закрыт", "Vault locked"), t2("закрыть Vault", "lock the vault")),
        "get" => (t2("Секрет показан", "Secret shown"), t2("показать секрет", "show the secret")),
        "copy" => (t2("Секрет скопирован", "Secret copied"), t2("скопировать секрет", "copy the secret")),
        "autotype" => (t2("Секрет напечатан в окно", "Secret typed into a window"),
                       t2("напечатать секрет", "type the secret")),
        "totp" => (t2("Код двухфакторки выдан", "Two-factor code issued"), t2("выдать код двухфакторки", "issue the two-factor code")),
        "rotate" => (t2("Пароль сменён", "Password changed"), t2("сменить пароль", "change the password")),
        "add" => (t2("Запись создана", "Record created"), t2("создать запись", "create the record")),
        "edit" => (t2("Запись изменена", "Record changed"), t2("изменить запись", "change the record")),
        "edit_batch" => (t2("Правки сохранены", "Edits saved"), t2("сохранить правки", "save the edits")),
        "delete" => (t2("Запись удалена", "Record deleted"), t2("удалить запись", "delete the record")),
        "tier_down" => (t2("Запись понижена до обычной", "Record downgraded to ordinary"), t2("понизить запись", "downgrade the record")),
        "declined" => (t2("Выдача отклонена, Vault закрыт", "Request declined, vault locked"), t2("отклонить выдачу", "decline the request")),
        "p12_import" => (t2("Подпись загружена", "Signature file imported"), t2("загрузить подпись", "import the signature file")),
        "p12_issue" => (t2("Файл подписи выдан", "Signature file issued"), t2("выдать файл подписи", "issue the signature file")),
        "p12_retract" => (t2("Файл подписи отозван", "Signature file retracted"), t2("отозвать файл подписи", "retract the signature file")),
        "export" => (t2("Перенос сохранён", "Bundle saved"), t2("сохранить перенос", "save the bundle")),
        "import" => (t2("Перенос загружен", "Bundle loaded"), t2("загрузить перенос", "load the bundle")),
        "vault_export" => (t2("ПОЛНЫЙ экспорт Vault сохранён в файл", "FULL vault export saved to a file"),
                           t2("сохранить полный экспорт", "save the full export")),
        "vault_export_open" => (t2("Пароли выгружены ОТКРЫТЫМ текстом", "Passwords exported as PLAIN text"),
                                t2("выгрузить пароли открытым текстом", "export passwords as plain text")),
        "share_out" => (t2("Записи переданы файлом", "Records shared as a file"), t2("передать записи файлом", "share records as a file")),
        "share_in" => (t2("Переданные записи приняты", "Shared records accepted"), t2("принять переданные записи", "accept shared records")),
        "sec_settings" => (t2("Защита ослаблена в настройках", "Protection lowered in settings"),
                           t2("ослабить защиту в настройках", "lower the protection in settings")),
        "git_sync" => (t2("Синхронизация прошла", "Sync finished"), t2("синхронизировать", "synchronise")),
        "sync_key" => (t2("Резервный ключ обновлён", "Backup device updated"), t2("обновить резервный ключ", "update the backup device")),
        "rekey" => (t2("Ключи Vault заменены", "Vault keys reissued"), t2("заменить ключи", "reissue the vault keys")),
        "rekey_report" => (t2("Отчёт о замене ключей", "Reissue report"), t2("составить отчёт", "compile the report")),
        "backup_key" => (t2("Резервный ключ заведён", "Backup device set up"), t2("завести резервный ключ", "set up the backup device")),
        "ssh_backup" => (t2("Ключ SSH на резервном заведён", "SSH key set up on the backup device"), t2("завести ключ SSH на резервном", "set up the SSH key on the backup device")),
        "first_run" => (t2("Ключ настроен", "Device set up"), t2("настроить ключ", "set up the device")),
        "recovery_add" => (t2("Резервный код заведён", "Recovery code set up"), t2("завести резервный код", "set up the recovery code")),
        "totp_set" => (t2("Код из приложения заведён", "Presence code set up"), t2("завести код из приложения", "set up the presence code")),
        "change_pin" => (t2("PIN сменён", "PIN changed"), t2("сменить PIN", "change the PIN")),
        "wipe_key" => (t2("Ключ стёрт", "Device wiped"), t2("стереть ключ", "wipe the device")),
        "playbook" => (t2("Плейбук выполнен", "Playbook applied"), t2("выполнить плейбук", "apply the playbook")),
        "playbook_update" => (t2("Плейбук обновлён", "Playbook updated"), t2("обновить плейбук", "update the playbook")),
        "harden_ssh" => (t2("Вход по паролю отключён", "Password login disabled"), t2("отключить вход по паролю", "disable password login")),
        "key_grant" => (t2("Доступ на сервер выдан", "Server access granted"), t2("выдать доступ на сервер", "grant server access")),
        "key_revoke" => (t2("Доступ на сервер отозван", "Server access revoked"), t2("отозвать доступ на сервер", "revoke server access")),
        "ssh_key_use" => (t2("Вход закрытым ключом", "Logged in with a private key"), t2("войти закрытым ключом", "log in with a private key")),
        "claude_token" => (t2("Токен Claude сохранён", "Claude token saved"), t2("сохранить токен Claude", "save the Claude token")),
        "rotate_token" => (t2("Токен в ротации", "Token rotation started"), t2("начать ротацию токена", "start the token rotation")),
        "rotate_commit" => (t2("Ротация завершена", "Rotation finished"), t2("завершить ротацию", "finish the rotation")),
        "rotate_revert" => (t2("Ротация откачена", "Rotation rolled back"), t2("откатить ротацию", "roll back the rotation")),
        "ai_grant" => (t2("Доступ для ИИ выдан", "AI access granted"), t2("выдать доступ для ИИ", "grant AI access")),
        "ai_revoke" => (t2("Доступ для ИИ отозван", "AI access revoked"), t2("отозвать доступ для ИИ", "revoke AI access")),
        "host_key" => (t2("Ключ сервера сменился", "Server key changed"), t2("доверять новому ключу сервера", "trust the new server key")),
        "ai_ssh_cmd" => (t2("ИИ выполнил команду на сервере", "AI ran a command on a server"), t2("выполнить команду на сервере", "run a command on a server")),
        "ai_rebind" => (t2("Доступ ИИ сохранён: тот же чат переподключился", "AI access kept: the same chat reconnected"), t2("перенести доступ ИИ", "carry over AI access")),
        "mcp_get" => (t2("Секрет использован ИИ", "Secret used by AI"), t2("дать секрет ИИ", "give a secret to AI")),
        "ssh_sign" => (t2("Вход по SSH ключом", "SSH key login"), t2("войти по SSH ключом", "log in with the SSH key")),
        "ai_use" => (t2("ИИ поработал с записью", "AI used a record"), t2("действие ИИ", "an AI action")),
        "ai_request" => (t2("ИИ просит доступ", "AI asks for access"), t2("запросить доступ для ИИ", "request AI access")),
        "mcp_edit" => (t2("Записи поправлены ИИ", "Records edited by AI"), t2("поправить записи ИИ", "let AI edit records")),
        "mcp_reveal" => (t2("Секрет показан ИИ", "Secret shown to AI"), t2("показать секрет ИИ", "show a secret to AI")),
        "mcp_add" => (t2("ИИ завёл запись", "AI added a record"), t2("завести запись ИИ", "let AI add a record")),
        "mcp_delete" => (t2("ИИ удалил запись или вход", "AI deleted a record or login"), t2("удалить запись ИИ", "let AI delete a record")),
        "mcp_move" => (t2("ИИ перенёс вход в другую запись", "AI moved a login to another record"), t2("перенести вход ИИ", "let AI move a login")),
        "mcp_secret_set" => (t2("ИИ сохранил пароль из файла или команды", "AI saved a password from a file or command"), t2("сохранить пароль ИИ", "let AI save a password")),
        "mcp_tag_rename" => (t2("ИИ переименовал теги", "AI renamed tags"), t2("переименовать теги ИИ", "let AI rename tags")),
        "ai_confirm" => (t2("Владельца спросили о действии ИИ", "The owner was asked about an AI action"), t2("подтвердить действие ИИ", "confirm an AI action")),
        "tg_read" => (t2("ИИ прочитал чат Telegram", "AI read a Telegram chat"), t2("прочитать чат Telegram", "read a Telegram chat")),
        "tg_send" => (t2("ИИ написал в Telegram", "AI sent a Telegram message"), t2("отправить сообщение в Telegram", "send a Telegram message")),
        "tg_login" => (t2("Telegram подключён", "Telegram connected"), t2("войти в Telegram", "sign in to Telegram")),
        "tg_logout" => (t2("Telegram отключён", "Telegram disconnected"), t2("выйти из Telegram", "sign out of Telegram")),
        "tg_bot" => (t2("Бот Telegram для агентов изменён", "Telegram bot for agents changed"), t2("добавить бота Telegram", "add a Telegram bot")),
        "trust" => (t2("Список доверенных программ изменён", "Trusted-program list changed"), t2("изменить список программ", "change the program list")),
        "mail_read" => (t2("Письмо прочитано", "Message read"), t2("прочитать письмо", "read the message")),
        "mail_draft" => (t2("Черновик письма сохранён", "Message draft saved"), t2("сохранить черновик письма", "save the message draft")),
        "mail_send" => (t2("Письмо отправлено", "Message sent"), t2("отправить письмо", "send the message")),
        "mail_account" => (t2("Почтовый ящик настроен", "Mailbox settings changed"), t2("настроить почтовый ящик", "change the mailbox settings")),
        "mail_move" => (t2("Письма переложены", "Messages moved"), t2("переложить письма", "move the messages")),
        "mail_delete" => (t2("Письма убраны в корзину", "Messages moved to the trash"), t2("убрать письма в корзину", "move the messages to the trash")),
        "mail_folder" => (t2("Почтовая папка заведена", "Mail folder created"), t2("завести почтовую папку", "create the mail folder")),
        "mail_rule" => (t2("Правило уборки почты изменено", "Mail cleanup rule changed"), t2("изменить правило уборки почты", "change the mail cleanup rule")),
        "mail_cleanup" => (t2("Уборка почты выполнена", "Mail cleanup done"), t2("выполнить уборку почты", "run the mail cleanup")),
        "share_sent" => (t2("Записи отправлены человеку", "Records sent to a person"), t2("отправить записи человеку", "send records to a person")),
        "google_account" => (t2("Аккаунт Google в xFloat изменён", "Google account in xFloat changed"), t2("подключить аккаунт Google", "connect the Google account")),
        "google_read" => (t2("ИИ прочитал данные Google", "AI read Google data"), t2("прочитать данные Google", "read Google data")),
        "google_change" => (t2("ИИ изменил данные Google", "AI changed Google data"), t2("изменить данные Google", "change Google data")),
        "google_send" => (t2("ИИ отправил письмо через Gmail", "AI sent a message via Gmail"), t2("отправить письмо через Gmail", "send a message via Gmail")),
        "google_share" => (t2("ИИ изменил доступ к файлу на Google Диске", "AI changed access to a Google Drive file"), t2("изменить доступ к файлу на Диске", "change access to a Drive file")),
        "google_delete" => (t2("ИИ убрал в корзину Google", "AI moved items to the Google trash"), t2("убрать в корзину Google", "move items to the Google trash")),
        // Незнакомого события лучше не выдумывать: покажем его
        // идентификатор как есть. Молчать о том, чего мы не
        // предусмотрели, — худший вариант из возможных.
        _ => return None,
    })
}

fn targets_block(target: &str) -> String {
    let names: Vec<&str> = target
        .split(", ")
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .collect();
    if names.is_empty() {
        return String::new();
    }
    let list = names
        .iter()
        .map(|n| format!("<code>{}</code>", esc(n)))
        .collect::<Vec<_>>()
        .join("\n");
    format!("<blockquote>{list}</blockquote>")
}

/// Экранировать для HTML-разметки Телеграма.
///
/// Имена записей приезжают синком с других машин — это недоверенный
/// ввод. Запись, названная `<b>`, без этого либо порвала бы разметку
/// (Телеграм отверг бы всё сообщение, и уведомление молча пропало бы),
/// либо подделала бы оформление чужого текста.
fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// События, которые сами по себе — плохая новость.
///
/// У них нет «неудачной» формы, и переворачивать их нельзя: «не удалось
/// отклонить выдачу» — бессмыслица, отклонение как раз удалось. В журнал
/// такое событие пишется с `ok: false`, потому что отказана ОПЕРАЦИЯ, но
/// человеку важно не это.
fn always(ev: &str) -> Option<&'static str> {
    Some(match ev {
        "declined" => t2("⛔ Выдача отклонена, Vault закрыт",
                         "⛔ Request declined, vault locked"),
        // Расхождение с плейбуком — не «не удалось проверить», а
        // «проверили, и сервер оказался не таким». Переворачивать эту
        // фразу в неудачу нельзя: сверка как раз удалась.
        "playbook_drift" => t2("⚠ Сервер разошёлся с плейбуком",
                               "⚠ A server has drifted from its playbook"),
        _ => return None,
    })
}

/// Строка события для чата. Коротко: что произошло и с чем.
///
/// Метку клиента сюда НЕ кладём. На Linux это полный путь к бинарю —
/// в сообщении с телефона он занимает две строки и не отвечает ни на
/// один вопрос человека. Для разбора инцидента она есть в журнале.
fn render(e: &Entry) -> String {
    if let Some(fixed) = always(&e.ev) {
        return if e.target.is_empty() {
            format!("<b>{fixed}</b>")
        } else {
            format!("<b>{fixed}</b>\n{}", targets_block(&e.target))
        };
    }
    let head = match (phrase(&e.ev), e.ok) {
        // Не «⚠ Не удалось»: xFloat не подвёл и не отказал.
        _ if agent_cmd_error(e) => t2("Команда ИИ завершилась с ошибкой", "An AI command ended with an error").to_string(),
        (Some((done, _)), true) => {
            let sign = icon(&e.ev);
            if sign.is_empty() { done.to_string() } else { format!("{sign} {done}") }
        }
        (Some((_, failed)), false) => crate::f2!("⚠ Не удалось {}", "⚠ Could not {}", failed),
        (None, true) => esc(&e.ev),
        (None, false) => crate::f2!("⚠ Отказ: {}", "⚠ Refused: {}", esc(&e.ev)),
    };
    if e.target.is_empty() {
        format!("<b>{head}</b>")
    } else {
        format!("<b>{head}</b>\n{}", targets_block(&e.target))
    }
}

/// Хук аудита: отправить, если настроено. Никогда не мешает операции —
/// шлём из отдельного потока, ошибки уходят в лог демона.
pub fn notify_event(e: &Entry) {
    // Отметить отказ надо ПЕРВЫМ делом, до всех проверок: сам он в чат
    // не идёт (вопрос с кнопками уже переписан на итог), но по нему
    // гасится эхо — а если выйти раньше, эхо не с чем будет сравнить.
    if echo_of_answer(e) {
        return;
    }
    let Some(cfg) = load() else { return };
    let mode = cfg.notify.as_str();
    let failed = !e.ok && !agent_cmd_error(e);
    let pass = match mode {
        "all" => true,
        "crit" => notable(&e.ev) || failed,
        "min" => matches!(e.ev.as_str(), "playbook" | "playbook_update") || must_tell(&e.ev),
        // Свой набор семей. Отказ проходит ВСЕГДА, какие бы галочки ни
        // стояли: настройка отвечает на вопрос «о чём рассказывать», а
        // не «о чём молчать, когда не вышло». Молча проглоченная неудача
        // — это ровно та тишина, ради которой второй канал и заводили.
        "custom" => failed || must_tell(&e.ev) || cfg.families.iter().any(|f| f == family(&e.ev)),
        _ => false,
    };
    if !pass {
        return;
    }
    let Some(tok) = token() else { return };
    let text = render(e);
    let chat = cfg.chat_id.clone();
    let ring = alarm(&e.ev, !failed);
    std::thread::spawn(move || {
        let r = if ring {
            send(&tok, &chat, &text)
        } else {
            live_update(&tok, &chat, &text)
        };
        if let Err(err) = r {
            eprintln!("telegram: не отправилось: {err}");
        }
    });
}

/// Действие агента, где xFloat своё сделал, а не вышло у команды или
/// сервера (`ai_use` с итогом `err`, см. `audit::outcome`).
fn agent_cmd_error(e: &Entry) -> bool {
    e.ev == "ai_use" && crate::audit::outcome(e) == "err"
}

/// Не повторять историю дважды.
///
/// Вопрос со вторым каналом переписывается на итог ТАМ ЖЕ, где человек
/// его читал: «✅ Подтверждено», «⛔ Отклонено, Vault закрыт», «не
/// подтверждено, время вышло». После этого само действие ложится в
/// журнал — и уходило бы вторым сообщением о том же самом.
///
/// Человек, читающий с телефона, от таких пар начинает пролистывать — и
/// пролистает настоящую тревогу. Поэтому эхо в течение пяти секунд по
/// той же цели гасим; события, случившиеся сами по себе, доходят как
/// прежде.
fn answered() -> &'static Mutex<(Vec<String>, u64)> {
    static ANSWERED: std::sync::OnceLock<Mutex<(Vec<String>, u64)>> = std::sync::OnceLock::new();
    ANSWERED.get_or_init(|| Mutex::new((Vec::new(), 0)))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn mark_answered(target: &str) {
    let names: Vec<String> = target
        .split(", ")
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect();
    *answered().lock().unwrap_or_else(|p| p.into_inner()) = (names, now_secs());
}

fn echo_of_answer(e: &Entry) -> bool {
    // Само событие отказа — тоже эхо: его историю рассказал переписанный
    // вопрос, отдельным сообщением она не нужна.
    if e.ev == "declined" {
        return true;
    }
    let last = answered().lock().unwrap_or_else(|p| p.into_inner());
    if last.0.is_empty() || e.ts.saturating_sub(last.1) > 5 {
        return false;
    }
    // Имя совпало — это событие про ту же запись.
    if last.0.iter().any(|n| n == &e.target) {
        return true;
    }
    e.target.is_empty()
}

/// POST к Bot API через curl; токен уходит только в stdin-конфиг curl.
/// Разговор с Bot API без разбора исхода.
///
/// Отделено от `api` ради одного случая: неверный токен. Bot API на него
/// отвечает СОДЕРЖАТЕЛЬНО — 401 Unauthorized, — а склеенный с сетевыми
/// бедами он читался как «проверьте сеть», и человек шёл чинить не то.
fn api_raw(token: &str, method: &str, form: &[(&str, &str)]) -> Result<serde_json::Value> {
    api_raw_within(token, method, form, 15)
}

/// То же, но со своим сроком. Отдельный вход нужен длинному опросу:
/// `getUpdates` держит соединение открытым, пока не придёт обновление,
/// и общие пятнадцать секунд обрывали бы его на середине ожидания.
fn api_raw_within(
    token: &str,
    method: &str,
    form: &[(&str, &str)],
    max_time: u64,
) -> Result<serde_json::Value> {
    use std::io::Write as _;
    let max_time = max_time.to_string();
    let mut cmd = std::process::Command::new("curl")
        .args(["-s", "--max-time", &max_time, "-K", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context(t2("запуск curl", "starting curl"))?;
    {
        let stdin = cmd.stdin.as_mut().context("stdin curl")?;
        writeln!(stdin, "url = \"https://api.telegram.org/bot{token}/{method}\"")?;
        for (k, v) in form {
            // Перевод строки в значении завершил бы строку конфига curl,
            // и следующий «текст» стал бы новой директивой (upload-file,
            // output…). Имена записей приезжают синком с других машин —
            // это недоверенный ввод, поэтому управляющие символы вырезаем.
            //
            // Кавычку ЭКРАНИРУЕМ, а не подменяем. Прежняя подмена на
            // апостроф была и порчей (имя записи с кавычкой приезжало в
            // чат искажённым), и тупиком: разметка кнопок — это JSON, он
            // состоит из кавычек, и подмена превращала его в мусор.
            // Конфиг curl понимает \\ и \" внутри кавычек; обратный слэш
            // экранируем ПЕРВЫМ, иначе он съел бы следующее экранирование.
            let clean: String = v
                .chars()
                .flat_map(|c| match c {
                    '\\' => vec!['\\', '\\'],
                    '"' => vec!['\\', '"'],
                    // Перенос строки НАШ и нужен: без него заголовок
                    // слипается с именем записи в одно слово. Вырезать
                    // его вместе с прочими управляющими было ошибкой —
                    // санитайзер съедал разметку собственных сообщений.
                    '\n' => vec!['\\', 'n'],
                    // Остальное управляющее — вон: перевод каретки и
                    // прочее из недоверенных имён записей.
                    other if other.is_control() => vec![],
                    other => vec![other],
                })
                .collect();
            writeln!(stdin, "data-urlencode = \"{k}={clean}\"")?;
        }
    }
    let out = cmd.wait_with_output().context("curl")?;
    serde_json::from_slice(&out.stdout)
        .context(t2("ответ Bot API не JSON — есть ли сеть?",
                  "the Bot API reply is not JSON — is there a network?"))
}

/// Разговор с Bot API для ботов агентов (`tg_bot.rs`): тот же curl с
/// токеном только в stdin, разбор отказа — на стороне вызывающего.
pub(crate) fn bot_raw(token: &str, method: &str, form: &[(&str, &str)], max_time: u64) -> Result<serde_json::Value> {
    api_raw_within(token, method, form, max_time)
}

fn api(token: &str, method: &str, form: &[(&str, &str)]) -> Result<serde_json::Value> {
    api_within(token, method, form, 15)
}

/// То же со своим сроком — для длинного опроса. Срок должен быть ЗАМЕТНО
/// больше запрошенного ожидания: curl считает время от начала запроса, и
/// равный срок обрывал бы ответ ровно в тот миг, когда Телеграм его
/// отдаёт. Соврать здесь легко и незаметно: опрос выглядел бы живым, а
/// на деле каждый круг падал бы по таймауту curl и уходил в паузу.
fn api_within(
    token: &str,
    method: &str,
    form: &[(&str, &str)],
    max_time: u64,
) -> Result<serde_json::Value> {
    let v = api_raw_within(token, method, form, max_time)?;
    if v["ok"] != true {
        bail!("Bot API: {}", v["description"].as_str().unwrap_or(t2("отказ", "refused")));
    }
    Ok(v)
}

/// ── Мастер бота ────────────────────────────────────────────────────
///
/// Создать бота программой нельзя: BotFather разговаривает только с
/// пользовательским аккаунтом, а у нас его нет и быть не должно.
/// Автоматизируем всё остальное — проверку токена, добычу chat_id и
/// проверочное сообщение.
///
/// Токен ВВОДИТСЯ В СЛУЖБЕ, нативным окном, и в приложение не заходит
/// ни на шаг: пока мастер идёт, он живёт вот здесь, а по завершении
/// уезжает в Vault обычной записью. Печатать его в поле приложения
/// значило бы завести ему ещё одну жизнь — в чужой памяти, которую мы
/// не зануляем.
static PENDING: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

/// Код связки и то, что нужно, чтобы не засчитать старое сообщение.
struct Pairing {
    code: String,
    offset: i64,
}
static PAIRING: Mutex<Option<Pairing>> = Mutex::new(None);

fn pending() -> Option<Zeroizing<String>> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Положить токен на время мастера или забыть его. Забываем ВМЕСТЕ с
/// начатой связкой: код от одного бота ничего не значит для другого.
pub fn set_pending(t: Option<Zeroizing<String>>) {
    let empty = t.is_none();
    *PENDING.lock().unwrap_or_else(|e| e.into_inner()) = t;
    if empty {
        *PAIRING.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Забрать токен мастера себе: он нужен ровно один раз — чтобы лечь в
/// Vault. Забираем, а не копируем: после этого шага мастеру он не нужен,
/// а лишняя копия секрета в памяти — лишняя копия секрета в памяти.
pub fn take_pending() -> Option<Zeroizing<String>> {
    let t = PENDING.lock().unwrap_or_else(|e| e.into_inner()).take();
    *PAIRING.lock().unwrap_or_else(|e| e.into_inner()) = None;
    t
}

/// Кто этот бот. Единственная безобидная проверка токена: `getMe`
/// ничего не шлёт и ничего не меняет — ошибиться токеном не страшно.
pub fn probe(token: &str) -> Result<String> {
    let v = api_raw(token, "getMe", &[])?;
    if v["ok"] != true {
        // ЛЮБОЙ ответ Bot API здесь значит одно: токен не подошёл.
        // `getMe` с верным токеном не отказывает — ни прав не требует,
        // ни состояния. Telegram при этом отвечает по-разному: 401 на
        // токен верной формы, но чужой, 404 — на строку, не похожую на
        // токен вовсе. Оба прежде читались как «проверьте сеть», и
        // человек с опечаткой шёл смотреть роутер.
        //
        // Нет сети — это другое: туда мы досюда не доходим, `api_raw`
        // отдаёт ошибку разбора ответа.
        bail!("токен бота не признан ({})",
              v["description"].as_str().unwrap_or(t2("отказ", "refused")));
    }
    v["result"]["username"]
        .as_str()
        .map(|u| u.to_string())
        .ok_or_else(|| anyhow!("{}", t2("Bot API не назвал имя бота",
                                        "the Bot API did not name the bot")))
}

/// Начать связку: показать код, который человек пришлёт боту.
///
/// Кодом, а не набором chat_id руками. Свой айди человек не знает, за
/// ним идут к стороннему боту (@userinfobot) — то есть в настройку
/// второго канала встроен поход к третьему лицу. Здесь достаточно
/// отправить своему же боту шесть цифр с экрана.
///
/// Накопившееся съедаем ДО показа кода: сообщение, висевшее в очереди с
/// прошлой попытки, иначе засчиталось бы за эту.
pub fn pair_start() -> Result<String> {
    let tok = pending()
        .ok_or_else(|| anyhow!("{}", t2("токен ещё не введён", "the token is not entered yet")))?;
    let v = api(&tok, "getUpdates", &[("timeout", "0"), ("limit", "100")])?;
    let offset = v["result"]
        .as_array()
        .and_then(|a| a.last())
        .and_then(|u| u["update_id"].as_i64())
        .map(|i| i + 1)
        .unwrap_or(0);
    let code = format!("xf-{:06}", rand::random::<u32>() % 1_000_000);
    *PAIRING.lock().unwrap_or_else(|e| e.into_inner()) =
        Some(Pairing { code: code.clone(), offset });
    Ok(code)
}

/// Дождаться кода в чате. `Ok(None)` — не дождались за отведённое время;
/// это не ошибка, человек просто ещё не отправил.
pub fn pair_wait(seconds: u64) -> Result<Option<String>> {
    let tok = pending()
        .ok_or_else(|| anyhow!("{}", t2("токен ещё не введён", "the token is not entered yet")))?;
    let code = {
        let g = PAIRING.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref().map(|p| p.code.clone())
    }
    .ok_or_else(|| anyhow!("{}", t2("связка не начата", "pairing has not started")))?;

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    while std::time::Instant::now() < deadline {
        let offset = {
            let g = PAIRING.lock().unwrap_or_else(|e| e.into_inner());
            g.as_ref().map(|p| p.offset).unwrap_or(0)
        };
        let v = api(&tok, "getUpdates",
            &[("timeout", "2"), ("offset", &offset.to_string())])?;
        for u in v["result"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
            // Сдвигаем ВСЕГДА, даже на чужом сообщении: иначе одно
            // непонятое обновление крутилось бы в ответе до конца срока
            // и заслоняло собой то, которого ждём.
            {
                let mut g = PAIRING.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(p) = g.as_mut() {
                    p.offset = p.offset.max(u["update_id"].as_i64().unwrap_or(0) + 1);
                }
            }
            let Some(m) = u.get("message") else { continue };
            let text = m["text"].as_str().unwrap_or("");
            if !text.contains(&code) {
                continue;
            }
            let Some(chat) = m["chat"]["id"].as_i64() else { continue };
            return Ok(Some(chat.to_string()));
        }
    }
    Ok(None)
}

/// Отправить сообщение с разметкой.
///
/// HTML, а не Markdown: в MarkdownV2 экранировать надо полтора десятка
/// символов, и любой пропущенный роняет ВСЁ сообщение — уведомление
/// молча не дойдёт. В HTML их три, и они закрыты `esc`.
pub fn send(token: &str, chat_id: &str, text: &str) -> Result<()> {
    api(token, "sendMessage", &[
        ("chat_id", chat_id),
        ("text", text),
        ("parse_mode", "HTML"),
    ])?;
    Ok(())
}

/// Отправка кэшированным токеном (для проверки настройки из интерфейса).
pub fn send_cached(chat_id: &str, text: &str) -> Result<()> {
    let tok = token().ok_or_else(|| {
        anyhow!("{}", t2("токен бота недоступен — Vault заперт или запись не найдена",
                         "the bot token is unavailable — the vault is locked or the record is missing"))
    })?;
    send(&tok, chat_id, text)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer {
    Yes,
    No,
    Timeout,
}

/// ── Постоянный слушатель ───────────────────────────────────────────
///
/// Bot API отдаёт обновления ОДНОМУ читателю: второй `getUpdates`
/// обрывает первый, и оба начинают терять нажатия. Поэтому читатель в
/// службе ровно один — вот этот поток, — а все, кому нужны обновления,
/// подписываются на него.
///
/// Зачем это вообще: до сих пор служба слушала чат только те шестьдесят
/// секунд, пока висел вопрос второго канала. Всё остальное время кнопка
/// под уведомлением была бы нарисована и мертва — нажатие уходило бы в
/// очередь Телеграма и не разбиралось никогда. Слушатель — фундамент
/// для кнопок, живущих дольше одного вопроса.
///
/// Токен бота лежит записью Vault, поэтому на замке слушать нечем: поток
/// в это время просто спит и ждёт, пока Vault откроют. Это не сбой,
/// это цена хранения токена в Vault — она же записана в шапке модуля.
/// Сколько Телеграм держит соединение, пока обновлений нет.
const POLL_SECS: u64 = 25;

static SUBS: Mutex<Vec<(u64, std::sync::mpsc::Sender<serde_json::Value>)>> =
    Mutex::new(Vec::new());
static SUB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static LISTENING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Подписка живёт, пока жив её `Sub`: ушёл со сцены тот, кто ждал, —
/// ушла и подписка. Иначе очередь ответов копилась бы в памяти службы
/// на каждый заданный за день вопрос.
struct Sub {
    id: u64,
    rx: std::sync::mpsc::Receiver<serde_json::Value>,
}

impl Drop for Sub {
    fn drop(&mut self) {
        SUBS.lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(i, _)| *i != self.id);
    }
}

fn subscribe() -> Sub {
    let id = SUB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (tx, rx) = std::sync::mpsc::channel();
    SUBS.lock().unwrap_or_else(|e| e.into_inner()).push((id, tx));
    Sub { id, rx }
}

/// Слушать чат постоянно. Вызывается службой один раз при запуске;
/// повторный вызов ничего не делает.
pub fn listen() {
    use std::sync::atomic::Ordering;
    if LISTENING.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        // Смена бота обнуляет очередь: номера обновлений у каждого бота
        // свои, и чужой offset либо пропустил бы всё, либо вернул чужое.
        // Сам токен для сравнения не храним — только отпечаток.
        let mut owner: Option<[u8; 32]> = None;
        let mut offset: i64 = 0;
        let mut wait = 2u64;
        loop {
            // Мастер бота разговаривает с Телеграмом сам, своим токеном:
            // пока он идёт, читателей опять двое. Уступаем ему — код
            // связки человек шлёт один раз, и потерять его нельзя.
            let tok = match token() {
                Some(t) if pending().is_none() => t,
                _ => {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    continue;
                }
            };
            let mark: [u8; 32] = {
                use sha2::{Digest, Sha256};
                Sha256::digest(tok.as_bytes()).into()
            };
            if owner != Some(mark) {
                // Накопившееся за время замка съедаем, а не разбираем:
                // нажатию суточной давности отвечать «сделано» поздно,
                // человек давно ушёл от телефона.
                offset = match api(&tok, "getUpdates", &[("timeout", "0"), ("limit", "100")]) {
                    Ok(v) => v["result"]
                        .as_array()
                        .and_then(|a| a.last())
                        .and_then(|u| u["update_id"].as_i64())
                        .map(|i| i + 1)
                        .unwrap_or(0),
                    Err(_) => {
                        std::thread::sleep(std::time::Duration::from_secs(wait));
                        wait = (wait * 2).min(60);
                        continue;
                    }
                };
                owner = Some(mark);
            }

            // Длинный опрос: соединение висит до обновления или до конца
            // срока. Короткий с паузой стоил бы столько же запросов, но
            // отвечал бы на нажатие с задержкой в эту паузу.
            let got = api_within(
                &tok,
                "getUpdates",
                &[
                    ("timeout", &POLL_SECS.to_string()),
                    ("offset", &offset.to_string()),
                    ("allowed_updates", r#"["message","callback_query"]"#),
                ],
                POLL_SECS + 15,
            );
            let v = match got {
                Ok(v) => {
                    wait = 2;
                    v
                }
                // Сеть отвалилась, ноутбук уснул, Телеграм ответил 429 —
                // всё это лечится ожиданием. Растущим: долбиться в
                // отсутствующую сеть раз в две секунды сутками незачем.
                Err(_) => {
                    std::thread::sleep(std::time::Duration::from_secs(wait));
                    wait = (wait * 2).min(60);
                    continue;
                }
            };
            for u in v["result"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
                // Сдвигаем ВСЕГДА, даже на непонятом обновлении: иначе
                // оно вернулось бы следующим запросом и заслоняло собой
                // всё, что придёт после.
                offset = offset.max(u["update_id"].as_i64().unwrap_or(0) + 1);
                dispatch(&tok, u);
            }
        }
    });
}

/// Куда деть одно обновление.
///
/// Сначала кнопки, которые служба разбирает сама (они живут в чате
/// сутками), потом подписчики. Не наоборот: подписчик вопроса, увидев
/// чужую кнопку, гасит у клиента «часики» ответом «уже не актуально», и
/// человек, нажавший «отложить», получил бы отлуп на сработавшую кнопку.
fn dispatch(tok: &str, u: &serde_json::Value) {
    let owner = load().map(|c| c.chat_id).unwrap_or_default();
    if let Some(cb) = u.get("callback_query") {
        if cb["data"].as_str() == Some(AI_REVOKE) {
            let from = cb["message"]["chat"]["id"].as_i64().map(|i| i.to_string()).unwrap_or_default();
            if !owner.is_empty() && from == owner {
                ai_revoke_pressed(tok, cb);
            }
            return;
        }
    }
    if let Some(m) = u.get("message") {
        let text = m["text"].as_str().unwrap_or("").trim();
        let from = m["chat"]["id"].as_i64().map(|i| i.to_string()).unwrap_or_default();
        if (text == "/stop" || text.eq_ignore_ascii_case("стоп")) && !owner.is_empty() && from == owner {
            let was = crate::daemon::ai_active();
            crate::daemon::ai_wipe();
            crate::audit::log("ai_revoke", "", "telegram", true);
            let _ = api(tok, "sendMessage", &[
                ("chat_id", &owner),
                ("text", if was { t2("⛔ Доступ ИИ отозван. Агенты остановлены.", "⛔ AI access revoked. The agents are stopped.") }
                         else { t2("Доступ ИИ и так не выдан.", "AI access is not granted anyway.") }),
            ]);
            return;
        }
    }
    if let Some(cb) = u.get("callback_query") {
        if let Some((days, id)) = snooze_data(cb["data"].as_str().unwrap_or("")) {
            snooze_pressed(tok, cb, days, &id);
            return;
        }
    }
    let subs = SUBS.lock().unwrap_or_else(|e| e.into_inner());
    let alone = subs.is_empty();
    for (_, tx) in subs.iter() {
        let _ = tx.send(u.clone());
    }
    drop(subs);
    // Кнопка, которую ждать уже некому: у клиента крутятся «часики», и
    // без ответа они будут крутиться до собственного таймаута. Молчать
    // тут — значит показывать человеку зависшую кнопку.
    if alone {
        if let Some(cb) = u.get("callback_query") {
            let _ = api(
                tok,
                "answerCallbackQuery",
                &[
                    ("callback_query_id", cb["id"].as_str().unwrap_or("")),
                    (
                        "text",
                        t2("этот вопрос уже не актуален", "this question is no longer current"),
                    ),
                ],
            );
        }
    }
}

/// Кнопка «Отозвать доступ ИИ» — её данные.
const AI_REVOKE: &str = "ai:revoke";

fn ai_revoke_markup() -> String {
    format!(
        r#"{{"inline_keyboard":[[{{"text":"{t}","callback_data":"{AI_REVOKE}"}}]]}}"#,
        t = t2("⛔ Отозвать доступ ИИ", "⛔ Revoke AI access"),
    )
}

fn hhmm(until: u64) -> String {
    if until == u64::MAX {
        return t2("пока не отзовёте", "until you revoke it").to_string();
    }
    // Местное время Мака: человеку нужно «до 18:40», а не UTC.
    let out = std::process::Command::new("date")
        .args(["-r", &until.to_string(), "+%H:%M"])
        .output();
    let t = out.ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    crate::f2!("до {}", "until {}", t)
}

fn ai_push(text: String) {
    let Some(cfg) = load() else { return };
    if cfg.chat_id.is_empty() {
        return;
    }
    let Some(tok) = token() else { return };
    let markup = ai_revoke_markup();
    if let Err(e) = api(&tok, "sendMessage", &[
        ("chat_id", &cfg.chat_id),
        ("text", &text),
        ("parse_mode", "HTML"),
        ("reply_markup", &markup),
    ]) {
        eprintln!("{}", crate::f2!("telegram: о доступе ИИ не отправилось: {}",
                                   "telegram: the AI access notice did not go out: {}", e));
    }
}

pub fn ai_request_notice(agent: &str, reason: &str) {
    let Some(cfg) = load() else { return };
    if cfg.chat_id.is_empty() { return }
    let Some(tok) = token() else { return };
    let text = format!("🙋 <b>{}</b>\n{}\n{}", esc(&crate::f2!("{} просит доступ", "{} asks for access", agent)),
        esc(reason), esc(t2("Выдаётся в xFloat: PIN и касание ключа.", "Granted in xFloat: PIN and a touch of the key.")));
    let _ = api(&tok, "sendMessage", &[("chat_id", &cfg.chat_id), ("text", &text), ("parse_mode", "HTML")]);
}

pub fn plain_notice(text: &str) {
    let Some(cfg) = load() else { return };
    if cfg.chat_id.is_empty() { return }
    let Some(tok) = token() else { return };
    let text = esc(text);
    std::thread::spawn(move || {
        let _ = api(&tok, "sendMessage", &[("chat_id", &cfg.chat_id), ("text", &text), ("parse_mode", "HTML")]);
    });
}

/// Доступ выдан — в чат, сразу с кнопкой отзыва.
pub fn ai_granted_notice(who: &str, what: &str, until: u64) {
    ai_push(format!("🤖 <b>{}</b>\n{} · {}\n{}",
        esc(&crate::f2!("Доступ выдан: {}", "Access granted: {}", who)), esc(what), esc(&hhmm(until)),
        esc(t2("Остановить всех агентов — кнопкой ниже или словом /stop.", "Stop all agents with the button below or /stop."))));
}

pub fn ai_locked_notice(grants: &[(String, usize, u64)]) {
    let lines: Vec<String> = grants.iter().map(|(who, n, until)| esc(&crate::f2!(
        "{} — записей: {} · {}", "{} — records: {} · {}", who, n, hhmm(*until)))).collect();
    ai_push(format!("🔒 <b>{}</b>\n{}",
        esc(t2("Vault заблокирован — агенты продолжают работу", "The vault is locked — the agents keep working")),
        lines.join("\n")));
}

fn ai_revoke_pressed(tok: &str, cb: &serde_json::Value) {
    let was = crate::daemon::ai_active();
    crate::daemon::ai_wipe();
    crate::audit::log("ai_revoke", "", "telegram", true);
    let done = if was { t2("Доступ ИИ отозван", "AI access revoked") } else { t2("Доступ уже не действовал", "Access was no longer active") };
    let _ = api(tok, "answerCallbackQuery", &[
        ("callback_query_id", cb["id"].as_str().unwrap_or("")),
        ("text", done),
    ]);
    let chat = cb["message"]["chat"]["id"].as_i64().unwrap_or(0).to_string();
    let msg = cb["message"]["message_id"].as_i64().unwrap_or(0).to_string();
    let head = cb["message"]["text"].as_str().unwrap_or("").to_string();
    let _ = api(tok, "editMessageText", &[
        ("chat_id", &chat),
        ("message_id", &msg),
        ("text", &format!("{}\n\n· ⛔ {done}", esc(&head))),
        ("parse_mode", "HTML"),
    ]);
}

/// Кнопки напоминания. Разметка и разбор стоят рядом и проверены общим
/// тестом: разъехавшись, они дали бы кнопку, которая нажимается и не
/// делает ничего, — а это ровно то, чего мы избегаем.
fn snooze_markup(id: &str) -> String {
    format!(
        r#"{{"inline_keyboard":[[{{"text":"{later}","callback_data":"s:7:{id}"}},{{"text":"{never}","callback_data":"s:0:{id}"}}]]}}"#,
        later = t2("🕗 Отложить на неделю", "🕗 Put off for a week"),
        never = t2("✖ Больше не напоминать", "✖ Stop reminding"),
        id = esc(id),
    )
}

/// `s:<суток>:<повод>`; нулевые сутки — «не напоминать больше». Чужие
/// нажатия (вопрос второго канала) сюда не попадают — у них свой вид.
fn snooze_data(data: &str) -> Option<(u32, String)> {
    let (days, id) = data.strip_prefix("s:")?.split_once(':')?;
    if id.is_empty() {
        return None;
    }
    Some((days.parse().ok()?, id.to_string()))
}

/// Нажали «отложить» под напоминанием.
///
/// Итог пишем В ТО ЖЕ сообщение, а не новым: человек смотрит на кнопку,
/// которую нажал, и ответ должен появиться там же. Заодно исчезают сами
/// кнопки — иначе завтра он нажмёт их снова, не понимая, что откладывает.
fn snooze_pressed(tok: &str, cb: &serde_json::Value, days: u32, id: &str) {
    crate::remind::snooze(id, if days == 0 { None } else { Some(days) });
    let done = if days == 0 {
        t2("Больше не напомню", "I will not remind again").to_string()
    } else {
        crate::f2!("Отложено на {} сут.", "Put off for {} days", days)
    };
    let _ = api(
        tok,
        "answerCallbackQuery",
        &[
            ("callback_query_id", cb["id"].as_str().unwrap_or("")),
            ("text", &done),
        ],
    );
    let chat = cb["message"]["chat"]["id"].as_i64().unwrap_or(0).to_string();
    let msg = cb["message"]["message_id"].as_i64().unwrap_or(0).to_string();
    let head = cb["message"]["text"].as_str().unwrap_or("").to_string();
    let _ = api(
        tok,
        "editMessageText",
        &[
            ("chat_id", &chat),
            ("message_id", &msg),
            ("text", &format!("{}\n\n· {done}", esc(&head))),
            ("parse_mode", "HTML"),
        ],
    );
}

/// Напоминание в чат — с кнопками, которые работают.
///
/// Ровно то же, что показано всплывашкой на машине, и ровно тогда же:
/// раз в сутки и только про самое важное непокрытое (`remind`). Разница
/// одна — с телефона это можно отложить, не подходя к компьютеру.
pub fn remind_push(id: &str, title: &str, text: &str) {
    let Some(cfg) = load() else { return };
    if cfg.notify == "off" || cfg.chat_id.is_empty() {
        return;
    }
    let Some(tok) = token() else { return };
    let markup = snooze_markup(id);
    let body = format!("<b>{}</b>\n{}", esc(title), esc(text));
    let chat = cfg.chat_id.clone();
    std::thread::spawn(move || {
        if let Err(e) = api(
            &tok,
            "sendMessage",
            &[
                ("chat_id", &chat),
                ("text", &body),
                ("parse_mode", "HTML"),
                ("reply_markup", &markup),
            ],
        ) {
            eprintln!("{}", crate::f2!("telegram: напоминание не отправилось: {}",
                                       "telegram: the reminder did not go out: {}", e));
        }
    });
}

/// Спросить подтверждение кнопками в чате.
///
/// Кнопки, а не «ответьте числом»: одно касание вместо переписывания
/// кода, и промахнуться мимо своего же вопроса негде. Номер вопроса всё
/// равно есть — он уезжает в `callback_data` и возвращается с нажатием,
/// поэтому ответ на ПРОШЛЫЙ вопрос не засчитается за ответ на этот.
///
/// Набор числом оставлен запасным путём: клиент может быть старым, а
/// кнопка — не нажаться. Отказывать человеку из-за версии клиента,
/// когда он смотрит на вопрос и готов ответить, было бы глупо.
pub fn confirm(action: &str, target: &str, timeout_secs: u64) -> Result<Answer> {
    let cfg = load().ok_or_else(|| anyhow!("Telegram не настроен"))?;
    let tok = token().ok_or_else(|| anyhow!("{}", t2("токен бота недоступен (Vault заперт?)",
                                              "the bot token is unavailable (vault locked?)")))?;
    let code: u32 = 100 + (rand::random::<u32>() % 900);

    // Подписываемся ДО отправки вопроса: между отправкой и подпиской
    // человек успел бы нажать кнопку, и ответ уехал бы в пустоту.
    // Читает чат не этот поток, а общий слушатель (`listen`): двух
    // читателей `getUpdates` Bot API не терпит.
    let sub = subscribe();

    let markup = format!(
        r#"{{"inline_keyboard":[[{{"text":"{yes}","callback_data":"y:{code}"}},{{"text":"{no}","callback_data":"n:{code}"}}]]}}"#,
        yes = t2("✅ Подтвердить", "✅ Confirm"),
        no = t2("⛔ Отклонить", "⛔ Decline")
    );
    // Действие — наше, оно из фиксированного набора. Цель приходит из
    // Vault и доверенной не является: экранируем ТОЛЬКО её.
    let text = format!(
        "{}\n{action}\n{}\n\n{}",
        t2("<b>Подтвердите</b>", "<b>Please confirm</b>"),
        targets_block(target),
        t2("Не вы — «Отклонить», Vault закроется.",
           "Not you? Tap Decline — the vault will lock."),
    );
    let _ = timeout_secs;
    let sent = api(&tok, "sendMessage", &[
        ("chat_id", cfg.chat_id.as_str()),
        ("text", text.as_str()),
        ("parse_mode", "HTML"),
        ("reply_markup", markup.as_str()),
    ])?;
    let msg_id = sent["result"]["message_id"].as_i64().unwrap_or(0).to_string();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    let mut answer = Answer::Timeout;
    'outer: loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        let Ok(u) = sub.rx.recv_timeout(left) else { break };

        // Нажатие кнопки.
        if let Some(cb) = u.get("callback_query") {
            if cb["message"]["chat"]["id"].as_i64().map(|i| i.to_string())
                != Some(cfg.chat_id.clone())
            {
                continue; // чужой чат не голосует
            }
            let data = cb["data"].as_str().unwrap_or("");
            let got = match data.split_once(':') {
                Some(("y", n)) if n == code.to_string() => Answer::Yes,
                Some(("n", n)) if n == code.to_string() => Answer::No,
                // Кнопка от другого вопроса: гасим «часики» у клиента
                // и ждём дальше — иначе он будет крутиться до таймаута.
                _ => {
                    let _ = api(&tok, "answerCallbackQuery", &[
                        ("callback_query_id", cb["id"].as_str().unwrap_or("")),
                        ("text", t2("этот вопрос уже не актуален", "this question is no longer current")),
                    ]);
                    continue;
                }
            };
            let _ = api(&tok, "answerCallbackQuery", &[
                ("callback_query_id", cb["id"].as_str().unwrap_or("")),
                ("text", if got == Answer::Yes { t2("принято", "accepted") }
                         else { t2("закрываю Vault", "locking the vault") }),
            ]);
            answer = got;
            break 'outer;
        }

        // Запасной путь: ответ числом или словом.
        let msg = &u["message"];
        if msg["chat"]["id"].as_i64().map(|i| i.to_string()) != Some(cfg.chat_id.clone()) {
            continue;
        }
        let t = msg["text"].as_str().unwrap_or("").trim().to_lowercase();
        if t == code.to_string() {
            answer = Answer::Yes;
            break 'outer;
        }
        if t == "нет" || t == "no" {
            answer = Answer::No;
            break 'outer;
        }
    }

    // Убрать кнопки у отвеченного вопроса: иначе они останутся в чате
    // живыми, и человек нажмёт их завтра, не понимая, что подтверждает.
    let done = match answer {
        Answer::Yes => t2("✅ Подтверждено", "✅ Confirmed"),
        Answer::No => t2("⛔ Отклонено, Vault закрыт",
                         "⛔ Declined, vault locked"),
        Answer::Timeout => t2("· Не подтверждено, время вышло",
                              "· Not confirmed, time ran out"),
    };
    mark_answered(target);
    let _ = api(&tok, "editMessageText", &[
        ("chat_id", cfg.chat_id.as_str()),
        ("message_id", msg_id.as_str()),
        ("parse_mode", "HTML"),
        ("text", &format!("<b>{done}</b>\n{action}\n{}", targets_block(target))),
    ]);
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Кнопка напоминания должна разбираться тем же кодом, что её рисует.
    /// Разъехаться им нельзя молча: нажатие ушло бы в общую раздачу,
    /// подписчиков у неё нет, и человек получил бы «уже не актуально» на
    /// кнопку, которую служба сама и нарисовала час назад.
    /// Чат с ботом уведомлений агентам закрыт: там подтверждают выдачи.
    #[test]
    fn chat_podtverzhdeniy_zakryt() {
        assert_eq!(super::bot_id_of(" 123456:пример"), 123456);
        assert_eq!(super::bot_id_of("мусор"), 0);
        assert!(super::notify_chat(123456, 123456, 42));
        assert!(super::notify_chat(-100500, 123456, -100500), "группа подтверждений");
        assert!(!super::notify_chat(42, 123456, 42), "«Избранное» владельца — не чат бота");
        assert!(!super::notify_chat(0, 0, 0));
    }

    #[test]
    fn snooze_button_reads_back() {
        let m: serde_json::Value =
            serde_json::from_str(&snooze_markup("rotate")).expect("разметка — не JSON");
        let row = m["inline_keyboard"][0].as_array().expect("нет ряда кнопок");
        let got: Vec<(u32, String)> = row
            .iter()
            .map(|b| snooze_data(b["callback_data"].as_str().unwrap_or("")).expect("не разобралось"))
            .collect();
        assert_eq!(got, vec![(7, "rotate".to_string()), (0, "rotate".to_string())]);
    }

    /// Чужие нажатия слушатель себе не забирает: вопрос второго канала
    /// ждёт их сам, и перехват оставил бы человека без ответа.
    #[test]
    fn snooze_takes_only_its_own() {
        assert_eq!(snooze_data("y:123"), None);
        assert_eq!(snooze_data("n:123"), None);
        assert_eq!(snooze_data("s:семь:rotate"), None);
        assert_eq!(snooze_data("s:7:"), None);
        assert_eq!(snooze_data(""), None);
    }

    /// В чат уходит имя записи, но НИКОГДА её значение — и человеческая
    /// строка вместо идентификатора события.
    #[test]
    fn render_is_human_and_valueless() {
        let e = Entry { res: String::new(), ts: 1, ev: "copy".into(), target: "bank.example".into(),
                        client: "app".into(), how: String::new(), detail: String::new(), ok: true };
        let s = render(&e);
        assert!(s.contains("bank.example"), "{s}");
        assert!(s.contains("Секрет скопирован"), "{s}");
        assert!(!s.contains("copy"), "идентификатор события наружу не идёт: {s}");
        // Метка клиента — путь к бинарю; в сообщении ей не место.
        assert!(!s.contains("app"), "{s}");
    }

    /// Имя записи приезжает синком и доверенным не является: разметку
    /// им порвать нельзя, иначе Телеграм отвергнет всё сообщение и
    /// уведомление молча пропадёт.
    #[test]
    fn record_name_cannot_break_markup() {
        let e = Entry { res: String::new(), ts: 1, ev: "copy".into(), target: "<b>чужое</b> & Co".into(),
                        client: String::new(), how: String::new(), detail: String::new(), ok: true };
        let s = render(&e);
        assert!(s.contains("&lt;b&gt;"), "{s}");
        assert!(s.contains("&amp;"), "{s}");
        // Наши собственные теги на месте — экранируется ЗНАЧЕНИЕ, не оправа.
        assert!(s.starts_with("<b>") && s.contains("<code>"), "{s}");
    }

    /// У «отклонено» нет неудачной формы: перевернуть его значит
    /// напечатать человеку бессмыслицу про неудавшееся отклонение.
    #[test]
    fn decline_is_never_flipped() {
        let e = Entry { res: String::new(), ts: 1, ev: "declined".into(), target: "bank.example".into(),
                        client: String::new(), how: "channel".into(), ok: false, detail: String::new() };
        let s = render(&e);
        assert!(s.contains("Выдача отклонена"), "{s}");
        assert!(!s.contains("Не удалось"), "{s}");
    }

    /// У каждого события, которое мы называем словами, есть и значок.
    ///
    /// Иначе лента выходит рваной: часть строк со значком, часть без —
    /// ровно та пестрота, от которой значки и заводили.
    #[test]
    fn every_event_has_words_icon_and_family() {
        const EVENTS: &[&str] = &[
            "unlock", "lock", "get", "copy", "totp", "rotate", "add", "edit",
            "edit_batch", "delete", "tier_down", "declined", "p12_import",
            "p12_issue", "p12_retract", "export", "import", "git_sync",
            "sync_key", "rekey", "rekey_report", "backup_key", "ssh_backup", "first_run",
            "recovery_add", "totp_set", "change_pin", "wipe_key", "playbook",
            "playbook_update", "harden_ssh", "key_grant", "key_revoke",
            "claude_token", "rotate_token", "rotate_commit", "rotate_revert",
            "trust", "autotype", "playbook_drift", "ai_grant", "ai_revoke", "ai_use", "ai_request", "ssh_sign",
            "ai_rebind", "host_key", "ai_ssh_cmd",
            "mcp_get", "mcp_reveal", "mcp_edit", "mcp_add", "mcp_delete", "mcp_move", "mcp_secret_set",
            "mcp_tag_rename", "ai_confirm",
            "tg_read", "tg_send", "tg_login", "tg_logout", "tg_bot",
            "mail_read", "mail_draft", "mail_send", "mail_account",
            "mail_move", "mail_delete", "mail_folder", "mail_rule", "mail_cleanup",
            "google_account", "google_read", "google_change", "google_send", "google_share", "google_delete",
            "vault_export", "vault_export_open", "share_out", "share_in", "share_sent", "sec_settings",
        ];
        let mut bare = Vec::new();
        // Семья нужна КАЖДОМУ, включая «declined»: без неё событие молча
        // выпадает из настройки «о чём писать в чат» — человек ставит
        // галочки, а оно не совпадает ни с одной и не приходит никогда.
        let orphans: Vec<&str> =
            EVENTS.iter().copied().filter(|e| family(e).is_empty()).collect();
        assert!(orphans.is_empty(), "события без семьи: {orphans:?}");
        for ev in EVENTS {
            // «declined» и «playbook_drift» рисуются целиком в `always`
            // со своим значком внутри фразы.
            if *ev == "declined" || *ev == "playbook_drift" {
                continue;
            }
            assert!(phrase(ev).is_some(), "событие без слов: {ev}");
            if icon(ev).is_empty() {
                bare.push(*ev);
            }
        }
        assert!(bare.is_empty(), "события без значка: {bare:?}");
    }

    #[test]
    fn many_targets_render_as_a_list() {
        let one = targets_block("биржа.пример");
        assert!(one.starts_with("<blockquote>"), "цель в цитате: {one}");
        assert!(one.contains("<code>биржа.пример</code>"));
        assert!(targets_block("").is_empty(), "показывать нечего — и черты нет");
        let many = targets_block("биржа.пример, касса.пример");
        assert!(many.starts_with("<blockquote>"), "список в цитате: {many}");
        assert_eq!(many.matches('\n').count(), 1, "каждая цель со своей строки");
        assert!(many.contains("<code>биржа.пример</code>"));
        assert!(many.contains("<code>касса.пример</code>"));
    }

    #[test]
    fn batch_answer_silences_each_name() {
        mark_answered("биржа.пример, касса.пример");
        let at = now_secs();
        for n in ["биржа.пример", "касса.пример"] {
            let e = Entry { res: String::new(), ev: "tier_down".into(), target: n.into(), ok: true,
                            ts: at, client: String::new(), how: String::new(), detail: String::new() };
            assert!(echo_of_answer(&e), "эхо по «{n}» обязано погаснуть");
        }
        let other = Entry { res: String::new(), ev: "tier_down".into(), target: "чужая.запись".into(),
                            ok: true, ts: at, client: String::new(), how: String::new(), detail: String::new() };
        assert!(!echo_of_answer(&other), "чужое событие гасить нечем");

        // «Зонтик» операции приходит БЕЗ имени — и тоже эхо.
        let umbrella = Entry { res: String::new(), ev: "edit_batch".into(), target: String::new(),
                               ok: true, ts: at, client: String::new(), how: String::new(), detail: String::new() };
        assert!(echo_of_answer(&umbrella),
                "«Правки сохранены» — вторая новость об одном и том же");

        // А спустя срок — уже самостоятельное событие, гасить нечего.
        let later = Entry { res: String::new(), ev: "edit_batch".into(), target: String::new(),
                            ok: true, ts: at + 30, client: String::new(), how: String::new(), detail: String::new() };
        assert!(!echo_of_answer(&later), "через полминуты это уже своя новость");
    }

    /// Итог вопроса показан в переписанном сообщении — второе о том же
    /// не нужно, и неважно, подтвердили или отклонили.
    #[test]
    fn echo_after_any_answer_is_swallowed() {
        let ev = |name: &str, ts: u64, ok: bool| Entry { res: String::new(),
            ts, ev: "get".into(), target: name.into(),
            client: String::new(), how: String::new(), detail: String::new(), ok,
        };
        mark_answered("bank.example");
        let t = now_secs();
        assert!(echo_of_answer(&ev("bank.example", t, true)), "подтверждённое — эхо");
        assert!(echo_of_answer(&ev("bank.example", t, false)), "отказ следом — тоже эхо");
        assert!(!echo_of_answer(&ev("mail.example", t, true)), "чужая цель доходит");
        assert!(!echo_of_answer(&ev("bank.example", t + 60, true)), "через минуту — своя новость");
    }

    /// Само событие отказа рассказано переписанным вопросом.
    #[test]
    fn decline_event_never_notifies() {
        let dec = Entry { res: String::new(), ts: 1, ev: "declined".into(), target: "bank.example".into(),
                          client: String::new(), how: String::new(), detail: String::new(), ok: false };
        assert!(echo_of_answer(&dec));
    }

    /// Рутина не должна звонить, тревога — должна. Любой отказ —
    /// тревога, даже у самого будничного действия.
    #[test]
    fn alarm_separates_routine_from_trouble() {
        assert!(!alarm("unlock", true), "открыли — рутина");
        assert!(!alarm("edit", true), "поправили запись — рутина");
        assert!(!alarm("git_sync", true), "синк — рутина");
        assert!(alarm("tier_down", true), "сняли защиту — тревога");
        assert!(alarm("p12_issue", true), "выдали файл подписи — тревога");
        assert!(alarm("unlock", false), "не открылось — тревога");
    }

    /// В ленте журнала неудача названа тем, что пытались сделать.
    #[test]
    fn neudacha_v_lente_nazvana_popytkoy() {
        assert_eq!(said_of("unlock", true).as_deref(), said("unlock"));
        let tried = said_of("unlock", false).unwrap();
        assert_ne!(Some(tried.as_str()), said("unlock"), "«Vault открыт — ОТКАЗ» читалось наоборот");
        assert!(tried.chars().next().unwrap().is_uppercase(), "{tried}");
        // «Выдача отклонена» — сама по себе новость, её не переворачиваем.
        assert_eq!(said_of("declined", false).as_deref(), said("declined"));
        assert_eq!(said_of("нет такого события", false), None);
    }

    /// Отказ читается по-русски, а не «Отказ: секрет скопирован».
    #[test]
    fn failure_reads_as_a_sentence() {
        let bad = Entry { res: String::new(), ts: 1, ev: "copy".into(), target: "bank.example".into(),
                          client: String::new(), how: String::new(), detail: String::new(), ok: false };
        assert!(render(&bad).contains("Не удалось скопировать секрет"), "{}", render(&bad));
    }

    #[test]
    fn notable_set() {
        assert!(notable("p12_issue") && notable("unlock") && notable("trust"));
        assert!(!notable("copy"), "copy шумел бы в crit-режиме");
    }
}
