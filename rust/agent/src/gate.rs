
/// Идентификатор подписи окна xFloat.
// Только мак: на Linux/Windows окно узнаётся по пути и отпечаткам.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const APP_ID: &str = "com.code-nox.secretsYubikey";
/// Идентификатор подписи бинаря службы/CLI/MCP/моста.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const AGENT_ID: &str = "com.code-nox.xfloat.agent";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    /// Окно xFloat (подписано нашим сертификатом).
    App,
    /// Мост расширения браузера: наш бинарь, родитель — браузер.
    /// Сюда же — расширение Safari (appex с id под приложением).
    Browser,
    /// Наш бинарь в любом другом режиме: MCP, CLI `agent ask`, запуск
    /// моделью через xfloat_run. Всё, кроме опросов, — только шлюзом ИИ.
    Agent,
    Other,
}

impl Peer {
    /// Слово для журнала и для окна PIN: кто начал запрос.
    pub fn word(self) -> &'static str {
        match self {
            Peer::App => "app",
            Peer::Browser => "ext",
            Peer::Agent => "agent",
            Peer::Other => "other",
        }
    }
}

/// Кто на том конце — по фактам подписи.
///
/// * `ours` — подпись цела и сделана ТЕМ ЖЕ сертификатом, что и у самой
///   службы (см. `codesign::of`). Идентификатор без этого — просто строка:
///   ad-hoc подписью его ставит кто угодно (`codesign -s - -i …`).
/// * `browser_parent` — родитель процесса подписан издателем браузера.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn classify(ours: bool, identifier: Option<&str>, browser_parent: bool) -> Peer {
    if !ours {
        return Peer::Other;
    }
    match identifier {
        Some(APP_ID) => Peer::App,
        // Расширение Safari живёт внутри приложения и подписано им же.
        Some(id) if id.starts_with("com.code-nox.secretsYubikey.") => Peer::Browser,
        Some(AGENT_ID) if browser_parent => Peer::Browser,
        Some(AGENT_ID) => Peer::Agent,
        _ => Peer::Other,
    }
}

/// Что служба делает с запросом.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Serve,
    /// Только через шлюз ИИ: выданный доступ, область, подтверждения.
    Mcp,
    /// Отказ.
    Deny,
}

/// Опросы — без секретов и без смены настроек; можно всем. `lock` —
/// только в сторону безопасности.
const PUBLIC: &[&str] = &["status", "readiness", "lock"];

/// Что нужно расширению браузера (extension/background.js). Пополнять —
/// только вместе с расширением и только тем, что ему правда нужно.
const BROWSER: &[&str] = &[
    "list", "get", "copy", "totp", "pk_list", "pk_get", "pk_create", "unlock", "wake",
    // «Сохранить в xFloat?»: только обычные записи сайта, поля ставит служба.
    "ext_save",
];

pub fn decide(peer: Peer, action: &str, via_mcp: bool, dev_mcp: bool) -> Verdict {
    if peer == Peer::Agent {
        return if via_mcp {
            Verdict::Mcp
        } else if PUBLIC.contains(&action) {
            Verdict::Serve
        } else {
            Verdict::Deny
        };
    }
    if via_mcp {
        // От имени ИИ говорит только наш бинарь. Чужой — лишь на стенде.
        return match peer {
            Peer::Other if !dev_mcp => Verdict::Deny,
            _ => Verdict::Mcp,
        };
    }
    match peer {
        Peer::App => Verdict::Serve,
        _ if PUBLIC.contains(&action) => Verdict::Serve,
        Peer::Browser if BROWSER.contains(&action) => Verdict::Serve,
        // Стенд: подтверждать просьбы агентов скриптом (как было до сих пор).
        Peer::Other if dev_mcp && action == "ai_confirm_answer" => Verdict::Serve,
        _ => Verdict::Deny,
    }
}

/// Действие, которое выпускает секреты из Vault файлом (экспорт, передача
/// записей, отправка такого файла), — только окну xFloat. Отдельной
/// функцией, чтобы ставить её на новые действия того же рода (`share_send`)
/// одной строкой: общий шлюз `decide` уже не пустит туда чужих, но явная
/// проверка у самого действия переживёт любую правку таблиц выше.
pub fn owner_window_only(peer: Peer) -> Result<(), &'static str> {
    if peer == Peer::App {
        Ok(())
    } else {
        Err("e_owner_window_only")
    }
}

/// PIN в теле запроса (`pin`) — только от окна xFloat.
///
/// Каждый неверный PIN сжигает одну из трёх попыток PIV: три подряд — и
/// ключ заперт до PUK. Мост браузера (а через него любой процесс, что
/// умеет запустить наш бинарь из браузера) раньше мог слать `unlock` с
/// полем `pin` сколько угодно раз. Теперь PIN от всех, кроме окна, служба
/// не берёт вовсе: остальным — `prompt: true`, и PIN спрашивает окно (или
/// Touch ID) у самого человека.
pub fn pin_field_allowed(peer: Peer) -> bool {
    peer == Peer::App
}

pub fn may_submit_pin(tries_left: Option<u8>, confirmed: bool) -> bool {
    !(tries_left == Some(1) && !confirmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_v_zaprose_tolko_ot_okna() {
        assert!(pin_field_allowed(Peer::App));
        for p in [Peer::Browser, Peer::Agent, Peer::Other] {
            assert!(!pin_field_allowed(p), "{p:?}");
        }
    }

    #[test]
    fn poslednyaya_popytka_tolko_s_soglasiya() {
        assert!(may_submit_pin(None, false), "не знаем — как обычно");
        assert!(may_submit_pin(Some(3), false));
        assert!(may_submit_pin(Some(2), false));
        assert!(!may_submit_pin(Some(1), false), "последняя — только с согласия");
        assert!(may_submit_pin(Some(1), true));
        assert!(may_submit_pin(Some(0), false), "заперт — ответит карта, не мы");
    }

    #[test]
    fn lichnost_po_podpisi_a_ne_po_imeni() {
        // Наш сертификат.
        assert_eq!(classify(true, Some(APP_ID), false), Peer::App);
        assert_eq!(classify(true, Some(AGENT_ID), false), Peer::Agent);
        assert_eq!(classify(true, Some(AGENT_ID), true), Peer::Browser);
        assert_eq!(classify(true, Some("com.code-nox.secretsYubikey.Safari"), false), Peer::Browser);
        assert_eq!(classify(true, Some("com.code-nox.other"), false), Peer::Other);
        assert_eq!(classify(true, None, false), Peer::Other);
        // Чужая (или ad-hoc) подпись с нашим идентификатором — никто.
        assert_eq!(classify(false, Some(APP_ID), false), Peer::Other);
        assert_eq!(classify(false, Some(AGENT_ID), true), Peer::Other);
        // Окно, запущенное «браузером», остаётся окном.
        assert_eq!(classify(true, Some(APP_ID), true), Peer::App);
    }

    #[test]
    fn okno_mozhet_vsyo() {
        for a in ["get", "vault_export_full", "share_export", "telegram_config", "policy",
                  "ai_grant", "ai_confirm_answer", "prompt_answer", "trust", "update_config"] {
            assert_eq!(decide(Peer::App, a, false, false), Verdict::Serve, "{a}");
        }
    }

    #[test]
    fn agent_nikogda_ne_vladelets() {
        for a in ["get", "vault_export_full", "share_export", "telegram_config", "copy",
                  "ai_grant", "ai_confirm_answer", "prompt_answer", "unlock", "mcp_secret",
                  "trust", "policy", "pin_check", "list"] {
            assert_eq!(decide(Peer::Agent, a, true, false), Verdict::Mcp, "{a}");
            assert_eq!(decide(Peer::Agent, a, false, false), Verdict::Deny, "{a}");
            assert_eq!(decide(Peer::Agent, a, false, true), Verdict::Deny, "{a}: стенд прав не даёт");
        }
        assert_eq!(decide(Peer::Agent, "status", true, false), Verdict::Mcp);
        // Опросы — без шлюза.
        assert_eq!(decide(Peer::Agent, "status", false, false), Verdict::Serve);
        assert_eq!(decide(Peer::Agent, "readiness", false, false), Verdict::Serve);
        assert_eq!(decide(Peer::Agent, "lock", false, false), Verdict::Serve);
    }

    #[test]
    fn brauzer_tolko_avtozapolnenie() {
        for a in ["status", "list", "get", "copy", "totp", "pk_list", "pk_get", "pk_create",
                  "unlock", "lock", "wake"] {
            assert_eq!(decide(Peer::Browser, a, false, false), Verdict::Serve, "{a}");
        }
        for a in ["vault_export_full", "vault_export_open", "export_bundle", "share_export",
                  "telegram_config", "update_config", "git_sync_config", "policy", "trust",
                  "ai_grant", "ai_confirm_answer", "prompt_answer", "pin_check", "edit_record",
                  "delete_record", "audit", "autotype"] {
            assert_eq!(decide(Peer::Browser, a, false, false), Verdict::Deny, "{a}");
        }
    }

    #[test]
    fn chuzhoy_tolko_oprosy() {
        for a in ["status", "readiness", "lock"] {
            assert_eq!(decide(Peer::Other, a, false, false), Verdict::Serve, "{a}");
        }
        for a in ["get", "list", "copy", "unlock", "vault_export_full", "share_export",
                  "telegram_config", "policy", "ai_grant", "ai_confirm_answer", "prompt_answer",
                  "pin_check", "wake", "trust"] {
            assert_eq!(decide(Peer::Other, a, false, false), Verdict::Deny, "{a}");
        }
        // От имени ИИ — нет; на стенде (XFLOAT_DEV_MCP) — да, но только шлюзом.
        assert_eq!(decide(Peer::Other, "mcp_secret", true, false), Verdict::Deny);
        assert_eq!(decide(Peer::Other, "mcp_secret", true, true), Verdict::Mcp);
        assert_eq!(decide(Peer::Other, "get", false, true), Verdict::Deny);
        assert_eq!(decide(Peer::Other, "ai_confirm_answer", false, true), Verdict::Serve);
    }

    #[test]
    fn eksport_tolko_oknu() {
        assert!(owner_window_only(Peer::App).is_ok());
        for p in [Peer::Browser, Peer::Agent, Peer::Other] {
            assert!(owner_window_only(p).is_err(), "{p:?}");
        }
    }
}
