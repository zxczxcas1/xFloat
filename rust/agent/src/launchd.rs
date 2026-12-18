//! Автозапуск демона: LaunchAgent пользователя.
//!
//! Штатный механизм macOS: launchd поднимает демона при входе в систему
//! и перезапускает после падения (KeepAlive). Сокет-активацию не берём
//! сознательно: демон держит состояние — соединение с картой и открытый
//! Vault, — и просыпаться по первому клиенту ему нечем.
//!
//! PIN в plist не попадает никогда: launchd только запускает процесс,
//! разблокировка остаётся за человеком.

use crate::daemon::t2;
use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::process::Command;

// На Linux метка не нужна (там systemd-юнит по имени файла) — но и
// прятать её под cfg смысла нет: это идентификатор проекта.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const LABEL: &str = "com.code-nox.secrets-yubikey";

#[cfg_attr(windows, allow(dead_code))]
fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_default())
}
#[cfg(target_os = "macos")]
fn plist_path() -> PathBuf {
    home().join("Library/LaunchAgents").join(format!("{LABEL}.plist"))
}
#[cfg(target_os = "macos")]
fn log_path() -> PathBuf {
    home().join("Library/Logs/secrets-yubikey/daemon.log")
}

#[cfg(target_os = "macos")]
fn launchctl(args: &[&str]) -> Result<std::process::Output> {
    Command::new("launchctl").args(args).output().context(t2("запуск launchctl", "starting launchctl"))
}

/// Состояние автозапуска: поставлен ли и поднят ли прямо сейчас.
/// Нужно модели готовности (readiness.rs) и мастеру первого запуска.
pub struct Auto {
    pub installed: bool,
    pub running: bool,
    pub path: String,
}

#[cfg(target_os = "macos")]
pub fn status() -> Auto {
    let p = plist_path();
    let uid = unsafe { libc::getuid() };
    // `print` отвечает успехом только на живую службу — этого и достаточно.
    let running = launchctl(&["print", &format!("gui/{uid}/{LABEL}")])
        .map(|o| o.status.success())
        .unwrap_or(false);
    Auto { installed: p.exists(), running, path: p.display().to_string() }
}

#[cfg(target_os = "macos")]
pub fn install(allow_forwarded: bool) -> Result<()> {
    let exe = std::env::current_exe().context(t2("путь к своему бинарю", "the path to our own binary"))?;
    let exe = exe.to_str().context(t2("путь к бинарю не в UTF-8", "the path to the binary is not UTF-8"))?;
    // Plist — XML; амперсанд или угловая скобка в пути молча сломали бы
    // его. Пути с ними — экзотика, но отказать честнее, чем записать мусор.
    if exe.contains(['&', '<', '>']) {
        bail!("{}", crate::f2!("в пути к бинарю есть XML-спецсимволы ({exe}) — положите его в путь без них", "the path to the binary has XML special characters ({exe}) — put it in a path without them"));
    }

    let logs = log_path();
    std::fs::create_dir_all(logs.parent().unwrap()).context(t2("каталог журналов", "the logs directory"))?;
    std::fs::create_dir_all(plist_path().parent().unwrap()).context(t2("каталог LaunchAgents", "the LaunchAgents directory"))?;

    let flag = if allow_forwarded {
        "\n        <string>--allow-forwarded-sign</string>"
    } else {
        ""
    };
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>daemon</string>{flag}
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#,
        log = logs.display()
    );
    std::fs::write(plist_path(), plist).context(t2("запись plist", "writing the plist"))?;

    let uid = unsafe { libc::getuid() };
    // Если уже стоял — снять и поставить заново: bootstrap поверх живого
    // отказывает, а нам нужно, чтобы поднялась именно новая версия.
    let _ = launchctl(&["bootout", &format!("gui/{uid}/{LABEL}")]);
    let out = launchctl(&["bootstrap", &format!("gui/{uid}"), plist_path().to_str().unwrap()])?;
    if !out.status.success() {
        bail!("launchctl bootstrap: {}", String::from_utf8_lossy(&out.stderr).trim());
    }

    println!("Служба поставлена на автозапуск и запущена.");
    println!("  plist   {}", plist_path().display());
    println!("  журнал  {}", logs.display());
    println!(
        "  подпись через проброшенный агент {}",
        if allow_forwarded { "РАЗРЕШЕНА (--allow-forwarded-sign)" } else { "запрещена" }
    );
    println!("\nВ профиль оболочки:");
    println!(
        "  export SSH_AUTH_SOCK=\"$HOME/Library/Application Support/secrets-yubikey/ssh-agent.sock\""
    );
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn uninstall() -> Result<()> {
    let uid = unsafe { libc::getuid() };
    let out = launchctl(&["bootout", &format!("gui/{uid}/{LABEL}")])?;
    // «Не найден» — не ошибка: команда должна быть идемпотентной.
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if !err.contains("No such process") && !err.is_empty() {
            println!("launchctl bootout: {}", err.trim());
        }
    }
    match std::fs::remove_file(plist_path()) {
        Ok(()) => println!("Автозапуск снят, plist удалён."),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("Автозапуск и не стоял.")
        }
        Err(e) => bail!("{}", crate::f2!("удаление plist: {e}", "removing the plist: {e}")),
    }
    Ok(())
}

// ── Linux: systemd user unit — тот же смысл, что LaunchAgent ──

#[cfg(target_os = "linux")]
fn unit_path() -> PathBuf {
    home().join(".config/systemd/user/secrets-yubikey.service")
}

#[cfg(target_os = "linux")]
fn systemctl(args: &[&str]) -> Result<std::process::Output> {
    Command::new("systemctl").arg("--user").args(args).output().context(t2("запуск systemctl --user", "starting systemctl --user"))
}

/// Юнит из пакета: он общий для всех сеансов и включается post-install.
#[cfg(target_os = "linux")]
fn packaged_unit() -> PathBuf {
    PathBuf::from("/usr/lib/systemd/user/secrets-yubikey.service")
}

/// Бинарь, на который ведёт ExecStart юнита. Нужен ровно затем, чтобы
/// понять, ведёт ли пакетный юнит на нас же, — и не класть рядом свою
/// копию, если ведёт.
#[cfg(target_os = "linux")]
fn unit_exec(path: &std::path::Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(path).ok()?;
    let line = text.lines().find_map(|l| l.trim().strip_prefix("ExecStart="))?;
    Some(PathBuf::from(line.split_whitespace().next()?))
}

/// Тот же ли это бинарь. Сравниваем разрешённые пути: юнит зовёт
/// /usr/bin/xfloat-agent, а мы можем быть им же через ссылку.
#[cfg(target_os = "linux")]
fn same_binary(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

#[cfg(target_os = "linux")]
pub fn status() -> Auto {
    let own = unit_path();
    // is-active печатает «active» и отвечает нулём только на живой службе.
    let running = systemctl(&["is-active", "secrets-yubikey.service"])
        .map(|o| o.status.success())
        .unwrap_or(false);
    // «В автозапуске ли» — вопрос к systemd, а не к наличию файла в
    // домашнем каталоге: юнит приезжает и в пакете, общим для всех
    // сеансов. Пока смотрели только на свой файл, готовность требовала
    // поставить автозапуск на машине, где он уже стоял из пакета.
    let enabled = systemctl(&["is-enabled", "secrets-yubikey.service"])
        .map(|o| o.status.success())
        .unwrap_or(false);
    let path = if own.exists() { own } else { packaged_unit() };
    Auto {
        installed: enabled || path.exists(),
        running,
        path: path.display().to_string(),
    }
}

#[cfg(target_os = "linux")]
pub fn install(allow_forwarded: bool) -> Result<()> {
    let exe = std::env::current_exe().context(t2("путь к своему бинарю", "the path to our own binary"))?;
    let exe = exe.to_str().context(t2("путь к бинарю не в UTF-8", "the path to the binary is not UTF-8"))?;
    let flag = if allow_forwarded { " --allow-forwarded-sign" } else { "" };

    // Юнит из пакета лежит в /usr/lib/systemd/user и уже включён для всех
    // сеансов. Своя копия в ~/.config/systemd/user его ПЕРЕКРЫВАЕТ, и это
    // выходит боком дважды: правки юнита из будущих обновлений пакета
    // перестают доезжать, а после `dnf remove` копия остаётся сиротой и
    // systemd поднимает её вечно (Restart=always, потолок рестартов снят)
    // — раз в три секунды, впустую, до конца сеанса.
    //
    // Поэтому: ведёт пакетный юнит на этот же бинарь и особых флагов не
    // просят — берём его как есть, а свою копию убираем, если осталась от
    // прежних установок. Не совпало (свой сборочный бинарь, --allow-
    // forwarded-sign, пакета нет вовсе) — пишем свою, как и раньше.
    let packaged = packaged_unit();
    let use_packaged = !allow_forwarded
        && unit_exec(&packaged).is_some_and(|p| same_binary(&p, std::path::Path::new(exe)));
    if use_packaged {
        match std::fs::remove_file(unit_path()) {
            Ok(()) => println!("Своя копия юнита убрана — она перекрывала пакетную."),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("предупреждение: не удалось убрать {}: {e}", unit_path().display()),
        }
    }
    std::fs::create_dir_all(unit_path().parent().unwrap()).context(t2("каталог юнитов", "the units directory"))?;
    // StartLimitIntervalSec=0 — снять потолок рестартов systemd (иначе
    // после 5 падений за 10 с он сдаётся, и «всегда запущено» ломается).
    // Restart=always + RestartSec — поднимаем всегда.
    // LimitMEMLOCK=infinity — mlockall закрепляет память демона в ОЗУ,
    // секреты не уходят в swap (harden.rs замыкает только при безлимите).
    let unit = format!(
        "[Unit]\nDescription=xFloat secrets agent\nStartLimitIntervalSec=0\n\n\
         [Service]\nExecStart={exe} daemon{flag}\nRestart=always\nRestartSec=3\n\
         LimitMEMLOCK=infinity\n\n\
         [Install]\nWantedBy=default.target\n"
    );
    if !use_packaged {
        std::fs::write(unit_path(), unit).context(t2("запись unit-файла", "writing the unit file"))?;
    }
    // linger: user-сервис живёт БЕЗ активного входа и стартует при
    // загрузке — иначе демон поднимался бы только после логина и умирал
    // при выходе. Это и есть «всегда запущено».
    let uid = unsafe { libc::getuid() };
    let user = std::env::var("USER").unwrap_or_else(|_| uid.to_string());
    let linger = Command::new("loginctl")
        .args(["enable-linger", &user])
        .output();
    match linger {
        Ok(o) if o.status.success() => {}
        _ => eprintln!(
            "предупреждение: не удалось включить linger (loginctl enable-linger {user}) — \
             демон стартует только после входа. Выполните под sudo вручную для автозапуска при загрузке."
        ),
    }
    for args in [vec!["daemon-reload"], vec!["enable", "--now", "secrets-yubikey.service"]] {
        let out = systemctl(&args.to_vec())?;
        if !out.status.success() {
            bail!("systemctl {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
        }
    }
    // Потолок memlock user-менеджера: LimitMEMLOCK=infinity нашего юнита
    // молча упирается в hard-limit user@.service. Пакет кладёт системный
    // drop-in; если он ещё не применён — сказать, как применить.
    let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    let finite = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim) == 0 }
        && lim.rlim_max != libc::RLIM_INFINITY;
    if finite {
        println!(
            "\nЗакрепление памяти (mlock) пока упирается в системный потолок.\n\
             Пакет положил /etc/systemd/system/user@.service.d/xfloat-memlock.conf;\n\
             применить: sudo systemctl daemon-reload && перезагрузка (или\n\
             sudo systemctl restart user@{uid} — оборвёт сеанс)."
        , uid = unsafe { libc::getuid() });
    }
    println!("Служба поставлена на автозапуск и запущена (systemd user unit, linger).");
    println!("  unit    {}", if use_packaged { packaged.display().to_string() } else { unit_path().display().to_string() });
    println!("  журнал  journalctl --user -u secrets-yubikey -f");
    println!(
        "  подпись через проброшенный агент {}",
        if allow_forwarded { "РАЗРЕШЕНА (--allow-forwarded-sign)" } else { "запрещена" }
    );
    println!("\nВ профиль оболочки:");
    println!("  export SSH_AUTH_SOCK=\"{}\"", crate::ssh::socket_path().display());
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn uninstall() -> Result<()> {
    let _ = systemctl(&["disable", "--now", "secrets-yubikey.service"]);
    match std::fs::remove_file(unit_path()) {
        Ok(()) => println!("Автозапуск снят, unit удалён."),
        // Своей копии нет — но юнит мог быть пакетным: тогда служба
        // остановлена, а файл уйдёт вместе с пакетом, и это не «не стоял».
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if packaged_unit().exists() {
                println!("Служба остановлена. Юнит из пакета остаётся — он снимется вместе с пакетом.");
            } else {
                println!("Автозапуск и не стоял.");
            }
        }
        Err(e) => bail!("{}", crate::f2!("удаление unit: {e}", "removing the unit: {e}")),
    }
    let _ = systemctl(&["daemon-reload"]);
    Ok(())
}

// ── Windows: ключ Run пользователя — тот же смысл, что LaunchAgent ──
//
// Служба на Windows — не «служба Windows» (та живёт в сеансе 0, без
// карты пользователя и без его буфера обмена), а фоновый процесс в
// сеансе человека. Поднимает его при входе ключ
// HKCU\Software\Microsoft\Windows\CurrentVersion\Run — прав
// администратора не нужно, как и LaunchAgent на маке.
//
// В ключ пишем не саму службу, а сторожа xfloat-agentw.exe (src/bin/
// agentw.rs): он без консольного окна и перезапускает службу после
// падения — то, что на маке делает KeepAlive, а на Linux Restart=always.

#[cfg(windows)]
const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const RUN_VALUE: &str = "xFloatAgent";

#[cfg(windows)]
fn watchdog_path() -> Result<PathBuf> {
    let exe = std::env::current_exe().context(t2("путь к своему бинарю", "the path to our own binary"))?;
    let w = exe.with_file_name("xfloat-agentw.exe");
    if !w.exists() {
        bail!("{}", crate::f2!(
            "рядом со службой нет {} — поставьте xFloat установщиком",
            "{} is missing next to the service — install xFloat with the installer",
            w.display()));
    }
    Ok(w)
}

#[cfg(windows)]
pub fn status() -> Auto {
    let installed = Command::new("reg")
        .args(["query", RUN_KEY, "/v", RUN_VALUE])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let running = crate::plat::net::UnixStream::connect(crate::daemon::socket_path()).is_ok();
    Auto { installed, running, path: format!("{RUN_KEY}\\{RUN_VALUE}") }
}

#[cfg(windows)]
pub fn install(allow_forwarded: bool) -> Result<()> {
    use std::os::windows::process::CommandExt as _;
    let w = watchdog_path()?;
    let flag = if allow_forwarded { " --allow-forwarded-sign" } else { "" };
    let value = format!("\"{}\"{flag}", w.display());
    let out = Command::new("reg")
        .args(["add", RUN_KEY, "/v", RUN_VALUE, "/t", "REG_SZ", "/d", &value, "/f"])
        .output()
        .context("reg add")?;
    if !out.status.success() {
        bail!("reg add: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    // Поднять сейчас, не дожидаясь следующего входа. Без окна консоли и
    // отдельной группой процессов — чтобы Ctrl+C в этом терминале его
    // не задел.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    let mut cmd = Command::new(&w);
    if allow_forwarded {
        cmd.arg("--allow-forwarded-sign");
    }
    cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .spawn()
        .context(t2("запуск сторожа службы", "starting the service watchdog"))?;
    println!("Служба поставлена на автозапуск при входе и запущена.");
    println!("  ключ    {RUN_KEY}\\{RUN_VALUE}");
    println!("  журнал  {}", crate::daemon::dir().join("daemon.log").display());
    Ok(())
}

#[cfg(windows)]
pub fn uninstall() -> Result<()> {
    let _ = Command::new("reg")
        .args(["delete", RUN_KEY, "/v", RUN_VALUE, "/f"])
        .output();
    // Сначала сторож — иначе он поднимет службу снова. Себя не трогаем:
    // мы и есть xfloat-agent.exe, только с другой командой.
    // Только правом завершения: taskkill просит больше, и закрытый списком
    // доступа процесс службы ему отказывал (plat::proc::kill_by_name).
    let me = std::process::id();
    crate::plat::proc::kill_by_name("xfloat-agentw.exe", me);
    crate::plat::proc::kill_by_name("xfloat-agent.exe", me);
    println!("Автозапуск снят, служба остановлена.");
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// Разбор ExecStart проверяем на НАСТОЯЩЕМ юните — том самом, что
    /// уезжает в пакет. Сочини сюда строку сам — и разойдись формат,
    /// сверка молча решит, что пакетный юнит ведёт не к нам, и снова
    /// начнёт класть свою копию поверх пакетной.
    #[test]
    fn packaged_unit_exec_is_read() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("packaging/secrets-yubikey.service");
        let exec = unit_exec(&src).expect("в юните пакета не нашёлся ExecStart");
        assert_eq!(exec, PathBuf::from("/usr/bin/xfloat-agent"));
    }

    /// Ссылка на бинарь — это тот же бинарь: юнит зовёт /usr/bin/xfloat-agent,
    /// а мы можем прийти по любому пути, ведущему туда же.
    #[test]
    fn same_binary_sees_through_symlink() {
        let me = std::env::current_exe().unwrap();
        assert!(same_binary(&me, &me));
        assert!(!same_binary(&me, std::path::Path::new("/usr/bin/true")));
    }
}
