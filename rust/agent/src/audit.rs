
use serde::{Deserialize, Serialize};
use std::io::Write as _;
use crate::plat::fs::OpenOptionsExt;

const ROTATE_AT: u64 = 2 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone)]
pub struct Entry {
    pub ts: u64,
    /// Событие: unlock, copy, reveal, totp, p12_issue, ssh_sign, …
    pub ev: String,
    /// Цель: имя записи, id плейбука, серийник — без значений.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    /// Метка клиента (identifier подписи либо pid).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client: String,
    /// Чем доказано присутствие человека: touch, channel, none. Пусто —
    /// событие не про снятие защиты. Разбор инцидента упирается именно
    /// в этот вопрос: «сняли защиту — а человек-то был?».
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub how: String,
    pub ok: bool,
    /// Подробность действия: у ИИ — инструмент и команда («ssh: df -h»).
    /// Без значений секретов: пишется то, что знает сам агент.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub res: String,
}

thread_local! {
    static REFUSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn refuse_mark() {
    REFUSED.with(|c| c.set(true));
}

/// Новый запрос — отметка прошлого не в счёт.
pub fn refuse_reset() {
    REFUSED.with(|c| c.set(false));
}

pub fn refuse_seen() -> bool {
    REFUSED.with(|c| c.get())
}

/// События-операции: их неудача без отказа xFloat — сбой самой операции
/// (сеть, сервер, чужой сервис). У остальных событий неудача без пометки
/// читается как отказ: так журнал не спрячет настоящий отказ в «ошибки».
const RUNS: &[&str] = &[
    "mail_read", "mail_draft", "mail_send", "mail_account", "mail_move", "mail_delete", "mail_folder",
    "mail_rule", "mail_cleanup", "google_read", "google_change", "google_send", "google_delete",
    "google_share", "google_account", "tg_read", "tg_send", "tg_login", "tg_bot", "share_sent",
    "key_grant", "key_revoke", "harden_ssh", "person_access", "person_access_revoke",
    "rotate", "rotate_stuck", "rotate_token", "git_sync", "sync_key", "playbook", "access_check",
    "ext_save", "import", "export", "mcp_add", "mcp_edit", "mcp_delete", "mcp_move", "mcp_secret_set",
    "mcp_tag_rename", "mcp_put_secret", "mcp_person_key",
];

pub fn outcome(e: &Entry) -> &'static str {
    if e.ok {
        return "ok";
    }
    match e.res.as_str() {
        "err" => return "err",
        "deny" => return "deny",
        _ => {}
    }
    if e.ev == "ai_use" {
        const DENY: [&str; 12] = ["не выдан", "выданного доступа", "не подтвердил", "Не запускаю",
            "не разрешен", "не разрешён", "заблокирован", "закрытая папка", "не входит в выданный",
            "not granted", "outside the granted", "did not confirm"];
        return if DENY.iter().any(|w| e.detail.contains(w)) { "deny" } else { "err" };
    }
    if RUNS.contains(&e.ev.as_str()) { "err" } else { "deny" }
}

fn path() -> std::path::PathBuf {
    crate::daemon::dir().join("audit.jsonl")
}

/// Какие действия сокета попадают в журнал. Статусные опросы и чтение
/// метаданных — нет: журнал про выдачу секретов и смену состояния.
/// Завели новое событие — впишите его семью в `telegram::family`:
/// без семьи оно молча выпадет из настройки «о чём писать в чат». За
/// этим следит тест `every_logged_event_has_a_family`.
pub fn event_for(action: &str) -> Option<&'static str> {
    Some(match action {
        "unlock" => "unlock",
        "lock" => "lock",
        "get" => "get",
        "copy" => "copy",
        "autotype" => "autotype",
        "totp" => "totp",
        "rotate" => "rotate",
        "add_record" => "add",
        "edit_record" => "edit",
        // Пасскеи: заведение/перенос/пересадка/снятие — правки Vault,
        // журналу обязательны. Отсутствие следа уже стоило дня отладки:
        // «дошло ли заведение до демона» приходилось доказывать косвенно.
        "pk_create" => "pk_create",
        "pk_import" => "pk_import",
        "pk_attach" => "pk_attach",
        "pk_detach" => "pk_detach",
        "edit_batch" => "edit_batch",
        "cred_move" => "edit",
        "delete_record" => "delete",
        "p12_import" => "p12_import",
        "p12_issue" => "p12_issue",
        "p12_retract" => "p12_retract",
        "export_bundle" => "export",
        // Полный экспорт (все секреты, включая критичные, под фразой) и
        // открытый CSV — самые тяжёлые выдачи из всех: журналу обязательно
        // (находка №4 ревью — раньше их не было в журнале вовсе).
        "vault_export_full" => "vault_export",
        "vault_export_open" => "vault_export_open",
        "import_bundle" => "import",
        // Передача записей другому человеку — событие безопасности само
        // по себе: секреты покидают Vault файлом. Журналу — обязательно.
        "share_export" => "share_out",
        "share_import" => "share_in",
        "git_sync" => "git_sync",
        "sync_key" => "sync_key",
        // Перевыпуск ключей после потери — самая тяжёлая операция над
        // Vault: меняются все DEK, ставится черта инцидента. Без записи
        // в журнале был бы пробел ровно в том месте, ради разбора
        // которого журнал и заведён.
        "rekey" => "rekey",
        "add_backup_key" => "backup_key",
        // Новый ключ SSH на резерве и его раздача на серверы — меняют,
        // кого пускают серверы: журналу обязательно.
        "ssh_init_backup" => "ssh_backup",
        "ssh_spread" => "key_grant",
        "recover_secrets" => "edit_batch",
        "first_run" => "first_run",
        "add_recovery" => "recovery_add",
        "presence_totp_save" => "totp_set",
        "playbook_run" => "playbook",
        "harden_ssh" => "harden_ssh",
        // «Поставить ключ» из окна: тот же след, что раздача ключа, —
        // реестр доступов показывает по нему, на какие серверы стоит наш.
        "deploy_key" => "key_grant",
        "server_key_grant" => "key_grant",
        "server_key_revoke" => "key_revoke",
        "save_claude_token" => "claude_token",
        "rotate_copy_prev" => "copy",
        "pw_change_server" => "rotate",
        "rotate_token" => "rotate_token",
        "rotate_commit" => "rotate_commit",
        "rotate_revert" => "rotate_revert",
        "trust" => "trust",
        // Доступ для ИИ (MCP): выдача/отзыв — событие доверия, а каждое
        // использование секрета через MCP — выдача, как get/copy.
        "ai_grant" => "ai_grant",
        "ai_revoke" => "ai_revoke",
        "mcp_add" => "mcp_add",
        "mcp_delete" => "mcp_delete",
        "mcp_move" => "mcp_move",
        "mcp_set_secret" => "mcp_secret_set",
        "mcp_tag_rename" => "mcp_tag_rename",
        "mcp_key_deploy" => "key_grant",
        "mcp_pw_change" => "rotate",
        "mcp_secret" => "mcp_get",
        "mcp_reveal" => "mcp_reveal",
        "mcp_edit" => "mcp_edit",
        "tg_logout" => "tg_logout",
        // Смена PIN и сброс ключа меняют САМ КЛЮЧ — без них в истории
        // был бы пробел ровно там, где человек потом спрашивает «что
        // я вообще делал с этим ключом».
        "change_pin" => "change_pin",
        "wipe_key" => "wipe_key",
        // Отчёт перевыпуска: цифры «сделано / осталось руками».
        "rekey_report" => "rekey_report",
        // Взятие нашей версии плейбука поверх правленого: перезаписан
        // файл, который человек правил сам.
        "playbook_take_builtin" => "playbook_update",
        // Почта (mail_read / mail_draft / mail_send / mail_account) сюда
        // НЕ входит нарочно: mail.rs пишет эти события сам, с подробностью
        // (папка и тема, адресаты), а общая запись без неё была бы дублем.
        _ => return None,
    })
}

/// Записать событие. Ошибки записи журнала не роняют операцию —
/// но и не молчат: строка в stderr останется в логе демона.
pub fn log(ev: &str, target: &str, client: &str, ok: bool) {
    log_how(ev, target, client, ok, "")
}

/// То же, но с записью, ЧЕМ доказано присутствие (см. `presence.rs`).
pub fn log_how(ev: &str, target: &str, client: &str, ok: bool, how: &str) {
    log_full(ev, target, client, ok, how, "", "")
}

/// То же, с подробностью действия (журнал ИИ).
pub fn log_detail(ev: &str, target: &str, client: &str, ok: bool, detail: &str) {
    log_full(ev, target, client, ok, "", detail, "")
}

/// Неудача с известным итогом: `err` — сбой операции, `deny` — отказ.
/// Для мест, где итог знает сам вызывающий (журнал действий агента).
pub fn log_fail(ev: &str, target: &str, client: &str, res: &str, detail: &str) {
    log_full(ev, target, client, false, "", detail, if res == "err" { "err" } else { "deny" })
}

/// Итог неудачи для записи: названный вызывающим, иначе по отметке отказа
/// в этом запросе, иначе по виду события. Пусто — «не знаем» (при чтении
/// такое считается отказом).
fn fail_res(ev: &str, ok: bool, given: &str) -> &'static str {
    if ok {
        ""
    } else if given == "err" {
        "err"
    } else if given == "deny" || refuse_seen() {
        "deny"
    } else if RUNS.contains(&ev) {
        "err"
    } else {
        ""
    }
}

thread_local! {
    /// Чат агента в текущем запросе. Доступ приложения Claude общий на все
    /// чаты, и имя в журнале у них одно — из какого чата пришло действие,
    /// говорит подробность.
    static CHAT: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

pub fn set_chat(chat: &str) {
    CHAT.with(|c| *c.borrow_mut() = chat.to_string());
}

/// Подробность действия ИИ — с чатом, если он известен.
fn with_chat(client: &str, detail: &str) -> String {
    CHAT.with(|c| {
        let c = c.borrow();
        match (client.starts_with("ai:") && !c.is_empty(), detail.is_empty()) {
            (false, _) => detail.to_string(),
            (true, true) => crate::f2!("чат {}", "chat {}", *c),
            (true, false) => crate::f2!("{} · чат {}", "{} · chat {}", detail, *c),
        }
    })
}

fn log_full(ev: &str, target: &str, client: &str, ok: bool, how: &str, detail: &str, res: &str) {
    let e = Entry {
        ts: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        ev: ev.to_string(),
        target: target.to_string(),
        client: client.to_string(),
        how: how.to_string(),
        ok,
        detail: with_chat(client, detail),
        res: fail_res(ev, ok, res).to_string(),
    };
    if let Err(err) = append(&e) {
        eprintln!("аудит: не записалось: {err}");
    }
    // Второй канал: критичные события уходят уведомлением, если настроен.
    crate::telegram::notify_event(&e);
}

fn append(e: &Entry) -> anyhow::Result<()> {
    let p = path();
    if std::fs::metadata(&p).map(|m| m.len() > ROTATE_AT).unwrap_or(false) {
        let _ = std::fs::rename(&p, p.with_extension("jsonl.1"));
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&p)?;
    writeln!(f, "{}", serde_json::to_string(e)?)?;
    Ok(())
}

/// Последние n событий, свежие первыми.
/// Когда к записи обращались в последний раз — по журналу, который у нас
/// и так есть. Отдельного счётчика заводить не стали: он был бы вторым
/// местом правды об одном и том же, да ещё и требовал бы записи на диск
/// на каждую выдачу.
///
/// Считаем только УСПЕШНЫЕ обращения и только те, что означают «человек
/// этим воспользовался»: выдача значения, буфер, код 2FA, выдача ЭЦП.
/// Лаунчер сюда попадает сам — он берёт пароль тем же `copy`. Правки
/// записи не в счёт: «переименовал» не значит «подключался».
pub fn last_used() -> std::collections::HashMap<String, u64> {
    const USE: [&str; 4] = ["get", "copy", "totp", "p12_issue"];
    let mut out = std::collections::HashMap::new();
    // Оба поколения: свежее — вторым, чтобы его метки победили.
    for f in [path().with_extension("jsonl.1"), path()] {
        let Ok(raw) = std::fs::read_to_string(&f) else { continue };
        for e in raw.lines().filter_map(|l| serde_json::from_str::<Entry>(l).ok()) {
            if !e.ok || e.target.is_empty() || !USE.contains(&e.ev.as_str()) {
                continue;
            }
            let slot = out.entry(e.target).or_insert(0u64);
            if e.ts > *slot {
                *slot = e.ts;
            }
        }
    }
    out
}

/// Последние `n` событий из списка `evs` — по ОБОИМ поколениям файла,
/// свежие первыми. Для реестра доступов: выдачи ИИ и раздачи ключей
/// случаются редко, и в `tail` их съедают тысячи обычных событий.
pub fn select(evs: &[&str], n: usize) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    for f in [path().with_extension("jsonl.1"), path()] {
        let Ok(raw) = std::fs::read_to_string(&f) else { continue };
        out.extend(raw.lines()
            .filter_map(|l| serde_json::from_str::<Entry>(l).ok())
            .filter(|e| evs.contains(&e.ev.as_str())));
    }
    out.reverse();
    out.truncate(n);
    out
}

/// События одного клиента (`ai:<агент>`) не старше `since` — по обоим
/// поколениям файла, свежие первыми. Для `xfloat_journal`: агент видит
/// только своё, чужие строки и строки окна сюда не попадают.
pub fn by_client(client: &str, since: u64, n: usize) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    for f in [path().with_extension("jsonl.1"), path()] {
        let Ok(raw) = std::fs::read_to_string(&f) else { continue };
        out.extend(of_client(&raw, client, since));
    }
    out.reverse();
    out.truncate(n);
    out
}

fn of_client(raw: &str, client: &str, since: u64) -> Vec<Entry> {
    raw.lines()
        .filter_map(|l| serde_json::from_str::<Entry>(l).ok())
        .filter(|e| e.client == client && e.ts >= since)
        .collect()
}

pub fn tail(n: usize) -> Vec<Entry> {
    let Ok(raw) = std::fs::read_to_string(path()) else {
        return Vec::new();
    };
    let mut out: Vec<Entry> =
        raw.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    out.reverse();
    out.truncate(n);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_v_podrobnosti() {
        super::set_chat("Project");
        assert_eq!(super::with_chat("ai:Claude", "hostname"), "hostname · чат Project");
        assert_eq!(super::with_chat("ai:Claude", ""), "чат Project");
        assert_eq!(super::with_chat("com.code-nox.secretsYubikey", "x"), "x", "действие владельца — без чата");
        super::set_chat("");
        assert_eq!(super::with_chat("ai:Claude", "x"), "x");
    }

    #[test]
    fn event_mapping_covers_secrets_not_noise() {
        assert!(event_for("copy").is_some());
        assert!(event_for("p12_issue").is_some());
        assert!(event_for("status").is_none(), "опросы — не события");
        assert!(event_for("list").is_none(), "чтение списка — не выдача");
        for a in ["vault_export_full", "vault_export_open", "share_export", "share_import",
                  "export_bundle"] {
            let ev = event_for(a).unwrap_or_else(|| panic!("{a}: экспорт без события"));
            assert!(!crate::telegram::family(ev).is_empty(), "{ev}: событие без семьи");
        }
        for a in ["mcp_add", "mcp_edit", "mcp_delete", "mcp_move", "mcp_set_secret",
                  "mcp_tag_rename", "mcp_key_deploy", "mcp_pw_change", "deploy_key"] {
            let ev = event_for(a).unwrap_or_else(|| panic!("{a}: правка ИИ без события"));
            assert!(!crate::telegram::family(ev).is_empty(), "{ev}: событие без семьи");
        }
    }

    #[test]
    fn zhurnal_agenta_tolko_svoy() {
        let raw = [
            r#"{"ts":10,"ev":"ai_use","client":"ai:A · x","ok":true,"detail":"ssh: df -h"}"#,
            r#"{"ts":20,"ev":"copy","target":"r","client":"com.code-nox.secretsYubikey","ok":true}"#,
            r#"{"ts":30,"ev":"mcp_edit","client":"ai:B · y","ok":true}"#,
            r#"{"ts":40,"ev":"mcp_edit","client":"ai:A · x","ok":true}"#,
        ].join("\n");
        let a = of_client(&raw, "ai:A · x", 0);
        assert_eq!(a.iter().map(|e| e.ts).collect::<Vec<_>>(), vec![10, 40]);
        assert_eq!(of_client(&raw, "ai:A · x", 20).len(), 1, "since режет старое");
        assert!(of_client(&raw, "ai:A", 0).is_empty(), "имя — целиком, не по началу");
    }

    #[test]
    fn entry_roundtrip() {
        let e = Entry { res: String::new(), ts: 5, how: String::new(), detail: String::new(), ev: "copy".into(), target: "a.example".into(),
                        client: "com.example.app".into(), ok: true };
        let s = serde_json::to_string(&e).unwrap();
        assert!(!s.contains("secret"), "значений в журнале не бывает");
        let back: Entry = serde_json::from_str(&s).unwrap();
        assert_eq!(back.target, "a.example");
    }
    #[test]
    fn tri_ishoda() {
        let e = |ev: &str, ok: bool, res: &str, detail: &str| Entry { ts: 1, ev: ev.into(), target: String::new(),
            client: "ai:A · x".into(), how: String::new(), ok, detail: detail.into(), res: res.into() };
        assert_eq!(outcome(&e("ai_use", true, "", "ssh: df -h")), "ok");
        assert_eq!(outcome(&e("ai_use", false, "err", "ssh: grep x · код выхода: 1")), "err");
        assert_eq!(outcome(&e("ai_use", false, "deny", "ssh: ls · вне выданного доступа")), "deny");
        // Старые строки действий агента: причина дописана в подробность.
        assert_eq!(outcome(&e("ai_use", false, "", "ssh: grep x · код выхода: 1")), "err");
        assert_eq!(outcome(&e("ai_use", false, "", "ssh: sleep 99 · 30 с · прервано по пределу")), "err");
        assert_eq!(outcome(&e("ai_use", false, "", "key_deploy:  · root@192.0.2.7: Permission denied (publickey)")), "err");
        assert_eq!(outcome(&e("ai_use", false, "", "ssh: tail -f x · Не запускаю: `tail -f` не кончается")), "deny");
        assert_eq!(outcome(&e("ai_use", false, "", "reveal: · доступ для ИИ не выдан")), "deny");
        assert_eq!(outcome(&e("ai_use", false, "", "ssh: ls · записи «Стенд» нет в пределах выданного доступа")), "deny");
        assert_eq!(outcome(&e("ai_use", false, "", "move: a → Б · владелец не подтвердил перенос")), "deny");
        assert_eq!(outcome(&e("ai_use", false, "", "mail_search: box Sent · папка «Sent» не найдена")), "err");
        assert_eq!(outcome(&e("ai_use", false, "", "add: · нужно имя записи")), "err");
        // Прочие события: операция — ошибка, остальное — отказ, как раньше.
        assert_eq!(outcome(&e("git_sync", false, "", "")), "err");
        assert_eq!(outcome(&e("mail_send", false, "", "")), "err");
        assert_eq!(outcome(&e("unlock", false, "", "")), "deny");
        assert_eq!(outcome(&e("ssh_sign", false, "", "")), "deny");
        assert_eq!(outcome(&e("declined", false, "", "")), "deny");
    }

    /// Итог при записи: названный вызывающим, иначе отметка отказа этого
    /// запроса, иначе вид события; удача итога не несёт.
    #[test]
    fn itog_pri_zapisi() {
        refuse_reset();
        assert_eq!(fail_res("mail_send", true, ""), "");
        assert_eq!(fail_res("mail_send", false, ""), "err", "шлюз не отказывал — сбой отправки");
        assert_eq!(fail_res("unlock", false, ""), "", "не знаем — при чтении это отказ");
        assert_eq!(fail_res("ai_use", false, "err"), "err");
        refuse_mark();
        assert_eq!(fail_res("mail_send", false, ""), "deny", "отказал шлюз или владелец");
        assert_eq!(fail_res("ai_use", false, "err"), "err", "названный итог важнее отметки");
        refuse_reset();
        assert!(!refuse_seen());
        // Поле не раздувает журнал и не ломает чтение старых строк.
        let line = serde_json::to_string(&Entry { ts: 1, ev: "copy".into(), target: "a.example".into(),
            client: String::new(), how: String::new(), ok: true, detail: String::new(), res: String::new() }).unwrap();
        assert!(!line.contains("res"), "{line}");
        let old: Entry = serde_json::from_str(r#"{"ts":10,"ev":"ai_use","client":"ai:A · x","ok":false,"detail":"ssh: false · код выхода: 1"}"#).unwrap();
        assert_eq!(outcome(&old), "err");
    }

}
