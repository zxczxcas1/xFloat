
use crate::daemon::t2;
use anyhow::{bail, Context, Result};
use ctap_hid_fido2::{Cfg, FidoKeyHidFactory};

/// Сколько FIDO-устройств видно. Нужно, чтобы отличить «ключа нет» от
/// «ключей несколько» — раньше и то и другое показывалось как «не
/// найдено», и человек с двумя ключами в портах читал, что железки нет.
pub fn devices() -> usize {
    ctap_hid_fido2::get_fidokey_devices().len()
}

/// Сводка о passkey ОДНИМ JSON — для процесса-разведчика.
///
/// На части машин Apple Silicon перечисление HID через hidapi роняет
/// процесс аппаратной ловушкой PAC (EXC_BREAKPOINT) — это дефект
/// C-зависимости, поймать его внутри процесса нельзя (это не Rust-паника,
/// а трап). Поэтому службе нельзя звать это у себя: падение унесёт весь
/// Vault. Служба запускает ОТДЕЛЬНЫЙ процесс `agent passkeys-probe`,
/// который печатает вот это; уронит его hidapi — умрёт только разведчик,
/// служба цела и честно скажет «инвентарь passkey недоступен».
pub fn probe_json() -> serde_json::Value {
    use serde_json::json;
    let n = devices();
    match summary() {
        Ok((versions, rk, pin)) => json!({"ok": true, "devices": n,
            "versions": versions, "rk": rk, "pin_set": pin}),
        Err(e) => json!({"ok": false, "devices": n, "error": e.to_string()}),
    }
}

/// «2 ключа», а не «2 ключей». Текст, который читает человек, обязан
/// быть написан по-русски — иначе он выглядит как ошибка программы.
fn plural(n: usize) -> &'static str {
    let (d10, d100) = (n % 10, n % 100);
    if d10 == 1 && d100 != 11 {
        "ключ"
    } else if (2..=4).contains(&d10) && !(12..=14).contains(&d100) {
        "ключа"
    } else {
        "ключей"
    }
}

fn dev() -> Result<ctap_hid_fido2::FidoKeyHid> {
    // Крейт при нескольких устройствах отказывает — и правильно делает:
    // FIDO не сообщает серийника, а значит выбрать «тот самый» ключ
    // нечем. Гадать нельзя: passkey чужого ключа, выданные за свои, —
    // хуже, чем честное «не знаю».
    match devices() {
        0 => bail!("{}", t2("ключ с FIDO не найден — вставлен ли он", "a key with FIDO was not found — is it plugged in")),
        1 => {}
        n => bail!(
            "{}",
            crate::f2!(
                "подключено {n} {} с FIDO, а какой из них какой — FIDO не сообщает. \
                 Оставьте один, чтобы посмотреть passkey",
                "there are {n} {} with FIDO in the ports, and FIDO does not say which is which. \
                 Leave one to look at the passkey",
                plural(n)
            )
        ),
    }
    FidoKeyHidFactory::create(&Cfg::init())
        .map_err(|e| anyhow::anyhow!("{}", crate::f2!("FIDO-устройство не открылось: {e}", "the FIDO device did not open: {e}")))
}

/// Сводка без PIN: (версии CTAP, resident поддерживаются, PIN задан).
pub fn summary() -> Result<(Vec<String>, bool, Option<bool>)> {
    let d = dev()?;
    let i = d.get_info()?;
    let opt = |k: &str| i.options.iter().find(|(n, _)| n == k).map(|(_, v)| *v);
    Ok((i.versions.clone(), opt("rk") == Some(true), opt("clientPin")))
}

/// Сводка без PIN: версии CTAP, вместимость, задан ли PIN.
pub fn info() -> Result<()> {
    let (versions, rk, pin) = summary()?;
    println!("CTAP: {}", versions.join(" "));
    println!(
        "resident-ключи: {} · PIN FIDO2: {}",
        if rk { "поддерживаются" } else { "нет поддержки" },
        match pin {
            Some(true) => "задан",
            Some(false) => "НЕ задан (инвентарь недоступен, пока не зададите)",
            None => "неизвестно",
        }
    );
    Ok(())
}

/// Полный инвентарь: сколько занято/свободно и список по сайтам.
pub fn list(pin: &str) -> Result<()> {
    let d = dev()?;
    let meta = d
        .credential_management_get_creds_metadata(Some(pin))
        .context(t2("не пустил к инвентарю (PIN FIDO2 верный? прошивка 5.2+?)", "refused access to the inventory (is the FIDO2 PIN right? firmware 5.2+?)"))?;
    println!(
        "resident-ключей: {} · свободных мест: {}",
        meta.existing_resident_credentials_count,
        meta.max_possible_remaining_resident_credentials_count
    );
    if meta.existing_resident_credentials_count == 0 {
        println!("на токене нет resident-passkey — вход по ним с этого ключа не настроен нигде");
        return Ok(());
    }
    let rps = d.credential_management_enumerate_rps(Some(pin))?;
    for rp in rps {
        let e = &rp.public_key_credential_rp_entity;
        println!("\n{}{}", e.id, if e.name.is_empty() { String::new() } else { format!(" · {}", e.name) });
        match d.credential_management_enumerate_credentials(Some(pin), &rp.rpid_hash) {
            Ok(creds) => {
                for c in creds {
                    let u = &c.public_key_credential_user_entity;
                    println!(
                        "  {} {}",
                        if u.name.is_empty() { "(без имени)" } else { &u.name },
                        if u.display_name.is_empty() || u.display_name == u.name {
                            String::new()
                        } else {
                            format!("· {}", u.display_name)
                        }
                    );
                }
            }
            Err(e) => println!("  (не перечислились: {e})"),
        }
    }
    println!("\nЧестная граница: НЕрезидентные passkey на токене не хранятся и здесь не видны.");
    Ok(())
}

/// Предъявить passkey: настоящая ассерция WebAuthn по resident-ключу.
///
/// Первый рабочий кусок «xFloat как поставщик passkey»
///: та же операция, которую у нас будет
/// просить расширение автозаполнения macOS, когда появится профиль
/// Apple Developer. Пока — из терминала, чтобы проверить путь на живом
/// ключе: PIN FIDO2 → касание → подпись.
///
/// ВАЖНО про хеш: библиотека сама считает SHA-256 от `challenge`, то
/// есть на вход идёт СЫРОЙ clientDataJSON, а не его хеш. Расширению
/// macOS система отдаёт уже готовый clientDataHash — для него этот путь
/// не годится, нужен обход хеширования (create_payload в библиотеке
/// открыт — соберём запрос сами). Записано в плане, чтобы не искать
/// заново.
pub fn assert_rp(rpid: &str, pin: &str) -> Result<()> {
    use ctap_hid_fido2::fidokey::GetAssertionArgsBuilder;
    let d = dev()?;
    // Живой проверке хватает случайного challenge: цель — увидеть, что
    // ключ находит resident-запись, просит касание и возвращает подпись.
    let challenge = ctap_hid_fido2::verifier::create_challenge();
    let args = GetAssertionArgsBuilder::new(rpid, &challenge).pin(pin).build();
    println!("Ищу resident-passkey для «{rpid}» — потребуется касание ключа…");
    let asserts = d
        .get_assertion_with_args(&args)
        .context(t2("ассерция не прошла (PIN FIDO2 верный? есть ли passkey для этого сайта?)",
            "assertion failed (right FIDO2 PIN? is there a passkey for this site?)"))?;
    for a in &asserts {
        let u = &a.user;
        println!(
            "подпись получена: {} байт · аккаунт {} · счётчик {}",
            a.signature.len(),
            if u.name.is_empty() { "(без имени)" } else { &u.name },
            a.sign_count
        );
    }
    Ok(())
}
