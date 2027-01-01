//! Код отказа вместо сравнения текстов.
//!
//! Раньше окно узнавало ошибку так: искало в русском тексте службы
//! кусок («PIN не принят») и по нему выбирало, что показать. Работало,
//! пока в службе никто не правил слова. Поправишь запятую — совпадение
//! молча пропадает, человеку приезжает сырой текст, и НИ ОДИН ТЕСТ
//! этого не замечает: таблица была в одном языке программирования, а
//! сообщения в другом.
//!
//! Теперь таблица живёт ЗДЕСЬ, рядом с сообщениями, и на неё есть тест:
//! он читает исходники и падает, если образец больше нигде не встречается.
//! Окно получает готовый код и никаких текстов не сравнивает.
//!
//! Код — это ключ словаря приложения. Так задумано: код и есть договор
//! между службой и окном, и называться он должен одинаково с обеих
//! сторон.

/// (образец в сообщении службы, код для окна). Порядок ВАЖЕН: первое
/// совпадение выигрывает, поэтому частное стоит выше общего.
pub const TABLE: &[(&str, &str)] = &[
    ("выгрузить секреты можно только из окна xFloat", "e_owner_window_only"),
    ("выполняется только в окне xFloat", "e_peer_denied"),
    // Сторож последней попытки (card::guard): PIN к карте не ходил.
    ("осталась последняя попытка PIN", "e_pin_last_try"),
    ("only one PIN attempt is left", "e_pin_last_try"),
    // PIN в запросе не от окна (gate::pin_field_allowed).
    ("PIN принимает только окно xFloat", "e_pin_window_only"),
    ("only the xFloat window may send a PIN", "e_pin_window_only"),
    // Выдача доступа ИИ: запрос сменился, пока был открыт лист (aibind.rs).
    ("запрос агента сменился", "e_ai_request_changed"),
    ("the agent request changed", "e_ai_request_changed"),
    ("помощник Рутокена закрылся", "e_rt_helper"),
    ("the Rutoken helper exited", "e_rt_helper"),
    ("PIN такой длины этот токен не принимает", "e_rt_pin_len"),
    ("the token does not take a PIN of this length", "e_rt_pin_len"),
    ("PIN второго ключа не принят", "e_pin_bad2"),
    ("PIN не принят", "e_pin_bad"),
    ("PIN пуст", "e_pin_empty"),
    ("PIN — от 6 до 8 цифр", "e_pin_len"),
    ("PIN на этой сессии не вводился", "e_locked"),
    ("ключ вынимали", "e_card_gone"),
    ("связь с ключом", "e_card_taken"),
    ("агент заблокирован", "e_locked"),
    ("заблокировано", "e_locked"),
    ("ECDH на втором ключе", "e_touch2"),
    ("ECDH на карте", "e_touch"),
    ("ключ не найден", "e_nokey"),
    ("PC/SC недоступен", "e_pcsc"),
    ("несколько ключей", "e_many_keys"),
    ("DEK не разворачивается фразой", "e_phrase_bad"),
    ("Vault открылся ЧУЖИМ ключом", "e_alien"),
    ("DEK не разворачивается", "e_wrong_key"),
    ("Vault не влезает", "e_full"),
    ("запись не найдена", "e_no_record"),
    ("запись исчезла", "e_no_record"),
    ("новое значение пустое", "e_empty_value"),
    ("SPKI", "e_vault_broken"),
    ("заголовок", "e_vault_broken"),
    ("чанк", "e_vault_broken"),
    ("AEAD", "e_vault_broken"),
    ("nonce", "e_vault_broken"),
    ("brotli", "e_vault_broken"),
    ("base64", "e_vault_broken"),
    ("DER", "e_vault_broken"),
    ("DEK", "e_vault_broken"),
    ("фраза не проходит проверку списка слов", "e_phrase_words"),
    ("бумажная фраза", "e_phrase_needed"),
    ("файл не похож на .p12", "e_p12"),
    ("пароль контейнера не подходит", "e_p12_pw"),
    ("Telegram не настроен", "e_tg"),
    ("подтверждение не получено", "e_tg_no"),
    ("код присутствия: не подтверждено", "e_totp_no"),
    ("токен бота не признан", "e_tg_token"),
    ("Bot API", "e_net"),
    ("синхронизация не настроена", "e_gs"),
    ("токен синхронизации должен быть", "e_gs_tok"),
    ("Authentication failed", "e_gs_auth"),
    ("could not read Username", "e_gs_auth"),
    ("git не найден", "e_git"),
    ("не похоже на токен", "e_token"),
    ("никого не видел", "e_trust_none"),
    ("список пуст — сначала trust_seen", "e_trust_empty"),
    ("подпись SHA-1", "e_sha1"),
    ("слот 9A пуст", "e_no_ssh"),
    ("не встроенный плейбук", "e_pb_builtin"),
    ("C_Get", "e_pkcs11"),
    ("C_Initialize", "e_pkcs11"),
];

/// Код по тексту ошибки. Нет в таблице — `None`, окно покажет как есть.
pub fn of(msg: &str) -> Option<&'static str> {
    TABLE.iter().find(|(n, _)| msg.contains(n)).map(|(_, k)| *k)
}

#[cfg(test)]
mod tests {
    use super::TABLE;

    /// Каждый образец обязан встречаться в исходниках службы.
    ///
    /// Это и есть та проверка, которой не было: пока таблица жила в
    /// приложении, переименование сообщения в службе ломало перевод
    /// молча. Теперь ломает сборку.
    ///
    /// Образцы, которых в коде нет по определению (текст рождается у
    /// сторонних программ — git, Telegram), перечислены отдельно.
    #[test]
    fn every_needle_still_exists() {
        const FOREIGN: &[&str] = &[
            "Authentication failed",
            "could not read Username",
            "Bot API",
        ];
        let mut src = String::new();
        for e in std::fs::read_dir("src").expect("каталог исходников") {
            let p = e.expect("файл").path();
            if p.extension().and_then(|x| x.to_str()) == Some("rs") {
                src.push_str(&std::fs::read_to_string(&p).expect("чтение"));
            }
        }
        let lost: Vec<&str> = TABLE
            .iter()
            .map(|(n, _)| *n)
            .filter(|n| !FOREIGN.contains(n) && !src.contains(n))
            .collect();
        assert!(
            lost.is_empty(),
            "образцы больше не встречаются в службе — перевод отвалится молча: {lost:?}"
        );
    }
}
