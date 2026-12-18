
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

/// Куда пакет ставит окно (scripts/pack-linux-full.sh).
pub const APP_EXE: &str = "/opt/xfloat/xfloat";

/// Что служба узнала о процессе — входные данные для решения.
#[derive(Default, Debug, Clone)]
pub struct Facts {
    /// Путь исполняемого файла (`/proc/pid/exe`).
    pub exe: String,
    /// Исполняемый файл и его каталог принадлежат root и не пишутся
    /// группой и прочими.
    pub exe_root_only: bool,
    /// В окружении есть переменные подгрузки библиотек.
    pub ld_env: bool,
    /// К процессу подключён отладчик.
    pub traced: bool,
    /// Исполняемые участки памяти, чьи файлы НЕ принадлежат root или
    /// пишутся не только root. Пусто — всё чисто.
    pub foreign_code: Vec<String>,
}

/// Окно ли это. Чистая логика — покрыта тестами.
pub fn is_window(f: &Facts) -> bool {
    f.exe == APP_EXE && f.exe_root_only && !f.ld_env && !f.traced && f.foreign_code.is_empty()
}

/// Почему не окно — для журнала службы, одной строкой.
pub fn why_not(f: &Facts) -> String {
    let mut v = Vec::new();
    if f.exe != APP_EXE {
        v.push(format!("программа {}", if f.exe.is_empty() { "?" } else { &f.exe }));
    }
    if f.exe == APP_EXE && !f.exe_root_only {
        v.push("файлы окна правит не только root".to_string());
    }
    if f.ld_env {
        v.push("в окружении LD_PRELOAD/LD_LIBRARY_PATH".to_string());
    }
    if f.traced {
        v.push("к процессу подключён отладчик".to_string());
    }
    if let Some(x) = f.foreign_code.first() {
        v.push(format!("чужой код в памяти: {x}"));
    }
    v.join("; ")
}

#[cfg(target_os = "linux")]
pub fn facts(pid: i32) -> Facts {
    use std::os::unix::fs::MetadataExt;
    let root_only = |p: &std::path::Path| {
        std::fs::metadata(p).map(|m| m.uid() == 0 && m.mode() & 0o022 == 0).unwrap_or(false)
    };
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let exe_path = std::path::Path::new(&exe);
    let exe_root_only = !exe.is_empty()
        && root_only(exe_path)
        && exe_path.parent().is_some_and(root_only);
    let ld_env = std::fs::read(format!("/proc/{pid}/environ"))
        .map(|raw| {
            raw.split(|b| *b == 0).any(|kv| {
                ["LD_PRELOAD=", "LD_LIBRARY_PATH=", "LD_AUDIT="]
                    .iter()
                    .any(|k| kv.starts_with(k.as_bytes()) && kv.len() > k.len())
            })
        })
        // Окружение не читается — значит, не наш пользователь или процесс
        // ушёл: окном такого не признаём.
        .unwrap_or(true);
    let traced = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("TracerPid:"))
                .map(|v| v.trim() != "0")
                .unwrap_or(true)
        })
        .unwrap_or(true);
    let mut foreign_code = Vec::new();
    if let Ok(maps) = std::fs::read_to_string(format!("/proc/{pid}/maps")) {
        let mut seen = std::collections::HashSet::new();
        for line in maps.lines() {
            // адрес права смещение устройство inode путь
            let mut it = line.split_whitespace();
            let perms = it.nth(1).unwrap_or("");
            if !perms.contains('x') {
                continue;
            }
            let path = it.nth(3).unwrap_or("");
            // [vdso], [vsyscall] и безымянный код (JIT движка) — не файлы.
            if !path.starts_with('/') || !seen.insert(path.to_string()) {
                continue;
            }
            if !root_only(std::path::Path::new(path)) {
                foreign_code.push(path.to_string());
            }
        }
    } else {
        foreign_code.push("карта памяти не читается".into());
    }
    Facts { exe, exe_root_only, ld_env, traced, foreign_code }
}

/// Стенд разработчика: окно из сборочной папки остаётся окном.
pub fn dev_window() -> bool {
    std::env::var("XFLOAT_DEV_WINDOW").as_deref() == Ok("1")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window() -> Facts {
        Facts { exe: APP_EXE.into(), exe_root_only: true, ..Facts::default() }
    }

    #[test]
    fn okno_uznayotsya_tolko_tseloe() {
        assert!(is_window(&window()));
        let mut f = window();
        f.exe = "/home/u/xfloat".into();
        assert!(!is_window(&f), "копия окна в домашней папке — не окно");
        let mut f = window();
        f.exe_root_only = false;
        assert!(!is_window(&f), "файлы окна правит пользователь");
        let mut f = window();
        f.ld_env = true;
        assert!(!is_window(&f), "настоящее окно с подложенной библиотекой");
        let mut f = window();
        f.traced = true;
        assert!(!is_window(&f), "под отладчиком");
        let mut f = window();
        f.foreign_code = vec!["/tmp/evil.so".into()];
        assert!(!is_window(&f), "чужой код в памяти");
        assert!(why_not(&f).contains("/tmp/evil.so"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn svoy_protsess_ne_okno() {
        // Тестовый бинарь лежит в сборочной папке пользователя: окном он
        // быть не может, а сведения о себе служба читает.
        let f = facts(std::process::id() as i32);
        assert!(!f.exe.is_empty());
        assert!(!is_window(&f));
    }
}
