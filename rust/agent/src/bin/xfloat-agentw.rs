//! Сторож службы на Windows: поднять `xfloat-agent.exe daemon` без окна
//! консоли и перезапускать после падения.
//!
//! Зачем отдельный бинарь. Служба — консольная программа (она же CLI и
//! MCP-сервер по stdio), и запуск её из ключа Run при входе показывал бы
//! чёрное окно. Этот бинарь собран с подсистемой «windows»: окна у него
//! нет, а дочернюю службу он запускает с CREATE_NO_WINDOW. Он же и
//! KeepAlive: служба упала — через три секунды поднимается снова, как
//! launchd на маке и Restart=always на Linux.
//!
//! Вывод службы — в `%LOCALAPPDATA%\xFloat\daemon.log` (дописываем,
//! прошлое не затираем; файл режем, когда он перерос 5 МБ).
//!
//! На macOS и Linux это пустышка: там сторожит launchd/systemd.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    use std::os::windows::process::CommandExt as _;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const LOG_CAP: u64 = 5 * 1024 * 1024;

    let me = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return,
    };
    let agent = ["xfloat-agent.exe", "agent.exe"]
        .iter()
        .map(|n| me.with_file_name(n))
        .find(|p| p.exists());
    let Some(agent) = agent else { return };
    let dir = std::env::var("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("xFloat");
    let _ = std::fs::create_dir_all(&dir);
    let log = dir.join("daemon.log");
    // Флаги службы (например --allow-forwarded-sign) — как дали нам.
    let extra: Vec<String> = std::env::args().skip(1).collect();

    loop {
        if std::fs::metadata(&log).map(|m| m.len() > LOG_CAP).unwrap_or(false) {
            let _ = std::fs::rename(&log, dir.join("daemon.log.1"));
        }
        let out = std::fs::OpenOptions::new().create(true).append(true).open(&log);
        let (o, e) = match out.as_ref().map(|f| (f.try_clone(), f.try_clone())) {
            Ok((Ok(a), Ok(b))) => (Stdio::from(a), Stdio::from(b)),
            _ => (Stdio::null(), Stdio::null()),
        };
        let started = std::time::Instant::now();
        let st = Command::new(&agent)
            .arg("daemon")
            .args(&extra)
            .stdin(Stdio::null())
            .stdout(o)
            .stderr(e)
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        // Служба вышла сама и чисто (например, её место уже занято
        // другой копией) — не крутимся впустую: ждём дольше.
        let pause = match st {
            Ok(s) if s.success() && started.elapsed() < Duration::from_secs(5) => 60,
            _ => 3,
        };
        std::thread::sleep(Duration::from_secs(pause));
    }
}
