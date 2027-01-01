//! Разрешения системы: что нужно, что есть, куда идти включать.
//!
//! Правило простое: не молчать и не притворяться. Если чего-то нет —
//! сказать прямо и открыть тот самый раздел настроек, а не отправлять
//! человека искать его самому.

use anyhow::Result;
use std::process::Command;

pub struct Need {
    pub key: &'static str,
    pub title: &'static str,
    pub why: &'static str,
    /// Раздел «Настроек», который открывается ссылкой. None — если
    /// переключателя не существует и нужен другой путь.
    pub pane: Option<&'static str>,
    pub how: &'static str,
}

pub const NEEDS: &[Need] = &[
    Need {
        key: "smartcard",
        title: "Доступ к смарт-карте",
        why: "без него не поговорить с ключом",
        pane: None,
        how: "выдаётся системой при первом обращении",
    },
    Need {
        key: "memlock",
        title: "Закрепление памяти",
        why: "не даёт ключу уйти в файл подкачки",
        pane: None,
        how: "переключателя нет: нужен системный помощник, ставится один раз с паролем администратора",
    },
    Need {
        key: "accessibility",
        title: "Универсальный доступ",
        why: "подстановка в окна приложений без своего канала — 1С, Winbox",
        // URL раздела настроек существует только на macOS; на Linux
        // концепции «Universal Access для подстановки в окна» нет вовсе.
        #[cfg(target_os = "macos")]
        pane: Some("x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"),
        #[cfg(not(target_os = "macos"))]
        pane: None,
        how: "включить агента в списке",
    },
];

/// Открыть нужный раздел настроек. Ничего не включает сам — человек
/// принимает решение в системном окне, а не мы за него.
pub fn open_pane(key: &str) -> Result<bool> {
    let Some(need) = NEEDS.iter().find(|n| n.key == key) else {
        println!("нет такого разрешения: {key}");
        return Ok(false);
    };
    match need.pane {
        Some(url) => {
            #[cfg(target_os = "macos")]
            Command::new("open").arg(url).status()?;
            #[cfg(target_os = "linux")]
            Command::new("xdg-open").arg(url).status()?;
            #[cfg(windows)]
            Command::new("explorer").arg(url).status()?;
            println!("открыл раздел «{}» в Настройках", need.title);
            Ok(true)
        }
        None => {
            println!("«{}»: {}", need.title, need.how);
            Ok(false)
        }
    }
}

/// Что со средой прямо сейчас. Опора для окна первичной настройки.
pub fn doctor(mem_locked: bool) -> Result<()> {
    println!("Среда\n");

    let key_ok = crate::token::present();
    line("Ключ подключён", key_ok, if key_ok { "да" } else { "нет" });

    let sc = crate::token::open().is_ok();
    line("Доступ к смарт-карте", sc, if sc { "работает" } else { "нет доступа" });

    // Диск и своп: проверяем средствами конкретной ОС, не притворяемся.
    #[cfg(target_os = "macos")]
    {
        let swap = Command::new("sysctl").arg("-n").arg("vm.swapusage").output().ok();
        let enc = swap
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("encrypted"))
            .unwrap_or(false);
        line("Файл подкачки зашифрован", enc, if enc { "да" } else { "не подтверждено" });

        let fv = Command::new("fdesetup").arg("status").output().ok();
        let fv_on = fv
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("On"))
            .unwrap_or(false);
        line("FileVault", fv_on, if fv_on { "включён" } else { "выключен" });
    }
    #[cfg(target_os = "linux")]
    {
        // Шифрование диска — LUKS: есть ли активные crypt-тома.
        let luks = Command::new("lsblk").args(["-o", "TYPE", "-n"]).output().ok();
        let has_luks = luks
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("crypt"))
            .unwrap_or(false);
        line("Шифрование диска (LUKS)", has_luks,
            if has_luks { "есть crypt-том" } else { "не обнаружено" });
    }

    line(
        "Память закреплена",
        mem_locked,
        if mem_locked {
            "да"
        } else if cfg!(windows) {
            "нет — Windows так не умеет"
        } else {
            "нет — нужен системный помощник"
        },
    );

    #[cfg(windows)]
    if !mem_locked {
        println!(
            "\nПро закрепление памяти честно: закрепить всю память процесса Windows\n\
             не даёт. Взамен служба запрещает класть свою память в отчёты об ошибках\n\
             и закрыта от других программ пользователя списком доступа."
        );
    }
    #[cfg(not(windows))]
    if !mem_locked {
        println!(
            "\nПро закрепление памяти честно: переключателя в Настройках для него нет.\n\
             Нужен системный помощник, который ставится один раз с паролем администратора.\n\
             При включённых FileVault и шифровании подкачки риск невелик: даже если\n\
             страница уйдёт на диск, она уйдёт туда зашифрованной."
        );
    }

    println!("\nРазрешения, которые понадобятся дальше:");
    for n in NEEDS.iter().filter(|n| n.pane.is_some()) {
        println!("  {} — {}\n    открыть: agent perms {}", n.title, n.why, n.key);
    }
    Ok(())
}

fn line(name: &str, ok: bool, note: &str) {
    println!("  {} {:<28} {}", if ok { "✓" } else { "✗" }, name, note);
}
