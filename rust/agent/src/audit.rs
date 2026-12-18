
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
    log_full(ev, target, client, ok, how, "")
}

/// То же, с подробностью действия (журнал ИИ).
pub fn log_detail(ev: &str, target: &str, client: &str, ok: bool, detail: &str) {
    log_full(ev, target, client, ok, "", detail)
}

fn log_full(ev: &str, target: &str, client: &str, ok: bool, how: &str, detail: &str) {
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
        detail: detail.to_string(),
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
        let e = Entry { ts: 5, how: String::new(), detail: String::new(), ev: "copy".into(), target: "a.example".into(),
                        client: "com.example.app".into(), ok: true };
        let s = serde_json::to_string(&e).unwrap();
        assert!(!s.contains("secret"), "значений в журнале не бывает");
        let back: Entry = serde_json::from_str(&s).unwrap();
        assert_eq!(back.target, "a.example");
    }
}
