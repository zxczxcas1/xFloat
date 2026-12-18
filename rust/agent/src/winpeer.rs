
// На unix модуль живёт ради тестов чистой логики.
#![cfg_attr(not(windows), allow(dead_code))]

use crate::gate::Peer;

/// Имя окна в каталоге установки.
pub const APP_EXE: &str = "xfloat.exe";
/// Имя файла отпечатков в каталоге установки.
pub const PINS_FILE: &str = "xfloat-pins.txt";

/// Отпечатки файлов установки: относительный путь (нижний регистр,
/// обратные косые) → sha256 строчными hex.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pins(pub Vec<(String, String)>);

impl Pins {
    pub fn get(&self, rel: &str) -> Option<&str> {
        let k = norm(rel);
        self.0.iter().find(|(p, _)| *p == k).map(|(_, h)| h.as_str())
    }
}

/// Путь к виду для сравнения: нижний регистр (NTFS по умолчанию не
/// различает регистр), косые — обратные, без префикса `\\?\`, без
/// хвостовой косой.
pub fn norm(p: &str) -> String {
    let s = p.replace('/', "\\");
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    s.trim_end_matches('\\').to_lowercase()
}

/// Разобрать `xfloat-pins.txt`: строки `<sha256> *<путь>` или
/// `<sha256>  <путь>` (вывод sha256sum), `#` — комментарий. Путь только
/// относительный и без `..`: файл отпечатков не должен уводить сверку
/// за пределы каталога установки.
pub fn parse_pins(text: &str) -> Result<Pins, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let l = line.trim_start_matches('\u{feff}').trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let (h, rest) = l.split_once(char::is_whitespace)
            .ok_or_else(|| format!("строка {}: нет пути", i + 1))?;
        let h = h.to_ascii_lowercase();
        if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("строка {}: не sha256", i + 1));
        }
        let p = rest.trim_start().trim_start_matches('*').trim();
        let n = norm(p);
        if n.is_empty() || n.starts_with('\\') || n.contains(':')
            || n.split('\\').any(|c| c == ".." || c.is_empty())
        {
            return Err(format!("строка {}: путь «{p}» не внутри установки", i + 1));
        }
        if out.iter().any(|(q, _)| *q == n) {
            return Err(format!("строка {}: «{p}» повторяется", i + 1));
        }
        out.push((n, h));
    }
    if out.is_empty() {
        return Err("пустой список".into());
    }
    Ok(Pins(out))
}

/// Решение по фактам.
///
/// * `exe` — путь exe клиента (QueryFullProcessImageNameW);
/// * `own_exe` — путь exe самой службы (её каталог — каталог установки);
/// * `intact` — сверка файлов установки с отпечатками: `Some(true)` —
///   совпали, `Some(false)` — подмена, `None` — файла отпечатков нет
///   (сборка разработчика): тогда только путь, и в журнале это видно;
/// * `browser_parent` — родитель (или дед через cmd.exe) — браузер из
///   Program Files (codesign::browser_parent).
pub fn classify(exe: &str, own_exe: &str, intact: Option<bool>, browser_parent: bool) -> Peer {
    let own = norm(own_exe);
    let Some((dir, _)) = own.rsplit_once('\\') else { return Peer::Other };
    let exe = norm(exe);
    if intact == Some(false) {
        return Peer::Other;
    }
    if exe == format!("{dir}\\{APP_EXE}") {
        return Peer::App;
    }
    if exe == own {
        return if browser_parent { Peer::Browser } else { Peer::Agent };
    }
    Peer::Other
}

/// Браузеры, которым позволено запускать мост: имя exe → ключ в
/// browser.rs. Сам файл обязан лежать в Program Files (см.
/// `browser_exe_ok`).
pub const BROWSER_EXES: &[(&str, &str)] = &[
    ("chrome.exe", "chrome"),
    ("msedge.exe", "edge"),
    ("firefox.exe", "firefox"),
    ("brave.exe", "brave"),
];

/// Браузер ли это и лежит ли он там, куда пишет только администратор.
///
/// Program Files — единственное место на машине, куда программа того же
/// пользователя без UAC файл не положит. Chrome, поставленный «только
/// для меня» (в %LOCALAPPDATA%), сюда не проходит: его exe может
/// подменить кто угодно под этим пользователем — мост от такого браузера
/// получит ответ «агент», а не «браузер».
pub fn browser_exe_ok(exe: &str, program_dirs: &[String]) -> Option<&'static str> {
    let e = norm(exe);
    let (dir, name) = e.rsplit_once('\\')?;
    let key = BROWSER_EXES.iter().find(|(n, _)| *n == name)?.1;
    program_dirs
        .iter()
        .map(|d| norm(d))
        .filter(|d| !d.is_empty())
        .any(|d| dir.starts_with(&format!("{d}\\")))
        .then_some(key)
}

/// Каталоги Program Files этой машины (из окружения службы — его задаёт
/// система при входе; запасной путь — стандартный).
#[cfg(windows)]
pub fn program_dirs() -> Vec<String> {
    let mut v: Vec<String> = ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .filter(|s| !s.is_empty())
        .collect();
    if v.is_empty() {
        v = vec![r"C:\Program Files".into(), r"C:\Program Files (x86)".into()];
    }
    v
}

#[cfg(windows)]
mod live {
    use super::*;
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};

    /// Каталог установки = каталог exe службы.
    pub fn install_dir() -> Option<PathBuf> {
        std::env::current_exe().ok()?.parent().map(Path::to_path_buf)
    }

    /// Отпечатки — один раз за жизнь службы: подмена файла отпечатков
    /// вступает в силу только с перезапуском, а не на лету.
    pub fn pins() -> Option<&'static Pins> {
        static P: OnceLock<Option<Pins>> = OnceLock::new();
        P.get_or_init(|| {
            let dir = install_dir()?;
            let text = std::fs::read_to_string(dir.join(PINS_FILE)).ok()?;
            match parse_pins(&text) {
                Ok(p) => {
                    println!("отпечатки установки: {} файлов ({})", p.0.len(), dir.join(PINS_FILE).display());
                    Some(p)
                }
                Err(e) => {
                    // Битый файл — не «разработчик»: считаем установку
                    // подменённой, а не доверяем по одному пути.
                    eprintln!("!! {PINS_FILE} не разобран: {e} — окно не будет признано владельцем");
                    Some(Pins(vec![("\u{0}битый".into(), String::new())]))
                }
            }
        })
        .as_ref()
    }

    fn sha256_file(f: &mut std::fs::File) -> Option<String> {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = f.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        let d: [u8; 32] = h.finalize().into();
        Some(d.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// Открыть файл, запретив запись и удаление, пока он открыт, и
    /// сверить его sha256 с отпечатком. Держите возвращённый файл, пока
    /// пользуетесь содержимым (LoadLibrary): между сверкой и загрузкой
    /// его не подменить.
    pub fn open_verified(path: &Path, want: &str) -> Result<std::fs::File, String> {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ = 1: другим — только читать.
        let mut f = std::fs::OpenOptions::new().read(true).share_mode(1).open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let got = sha256_file(&mut f).ok_or_else(|| format!("{}: не прочитан", path.display()))?;
        if got != want {
            return Err(format!("{}: sha256 {}… не совпал с отпечатком установки {}…",
                path.display(), &got[..12], &want[..want.len().min(12)]));
        }
        Ok(f)
    }

    /// Все файлы из отпечатков на месте и совпадают. Сверенное кэшируем
    /// по (размер, время изменения): окно спрашивает службу постоянно, а
    /// читать десятки мегабайт на каждое соединение незачем.
    pub fn install_intact() -> Option<bool> {
        let pins = pins()?;
        let dir = install_dir()?;
        static CACHE: OnceLock<Mutex<HashMap<String, (u64, u128, bool)>>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        for (rel, want) in &pins.0 {
            if want.is_empty() {
                return Some(false); // битый файл отпечатков
            }
            let p = dir.join(rel);
            let Ok(m) = std::fs::metadata(&p) else {
                eprintln!("!! установка: нет файла {rel}");
                return Some(false);
            };
            let stamp = (m.len(), m.modified().ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos()).unwrap_or(0));
            if let Some((l, t, ok)) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(rel) {
                if (*l, *t) == stamp {
                    if !ok {
                        return Some(false);
                    }
                    continue;
                }
            }
            let ok = match open_verified(&p, want) {
                Ok(_) => true,
                Err(e) => {
                    eprintln!("!! установка подменена: {e}");
                    false
                }
            };
            cache.lock().unwrap_or_else(|e| e.into_inner()).insert(rel.clone(), (stamp.0, stamp.1, ok));
            if !ok {
                return Some(false);
            }
        }
        Some(true)
    }
}

#[cfg(windows)]
pub use live::{install_intact, open_verified, pins};

#[cfg(test)]
mod tests {
    use super::*;

    const H1: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const H2: &str = "BB00000000000000000000000000000000000000000000000000000000000002";

    #[test]
    fn otpechatki_razbor() {
        let p = parse_pins(&format!(
            "\u{feff}# сборка 0.5.0\n{H1} *xfloat.exe\n{H2}  data/app.so\n\n")).unwrap();
        assert_eq!(p.0.len(), 2);
        assert_eq!(p.get("XFLOAT.EXE"), Some(H1));
        assert_eq!(p.get(r"data\app.so"), Some(&*H2.to_lowercase()));
        assert_eq!(p.get("tdjson.dll"), None);
    }

    #[test]
    fn otpechatki_tolko_vnutri_ustanovki() {
        for bad in [
            format!("{H1} *..\\evil.dll"),
            format!("{H1} *C:\\Windows\\x.dll"),
            format!("{H1} *\\\\server\\share\\x.dll"),
            format!("{H1} *a\\..\\..\\x"),
            "zz *x.exe".to_string(),
            H1.to_string(),
            format!("{H1} *a.exe\n{H1} *A.EXE"),
            String::new(),
        ] {
            assert!(parse_pins(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn lichnost_po_puti_i_otpechatkam() {
        let own = r"C:\Users\U\AppData\Local\Programs\xFloat\xfloat-agent.exe";
        let app = r"c:\users\u\appdata\local\programs\xfloat\XFLOAT.EXE";
        assert_eq!(classify(app, own, Some(true), false), Peer::App);
        assert_eq!(classify(&format!(r"\\?\{app}"), own, Some(true), false), Peer::App);
        // Без файла отпечатков (сборка разработчика) — по пути.
        assert_eq!(classify(app, own, None, false), Peer::App);
        // Подмена — никто, ни окно, ни агент.
        assert_eq!(classify(app, own, Some(false), false), Peer::Other);
        assert_eq!(classify(own, own, Some(false), true), Peer::Other);
        // Свой бинарь: браузер-родитель — мост, иначе агент.
        assert_eq!(classify(own, own, Some(true), false), Peer::Agent);
        assert_eq!(classify(own, own, Some(true), true), Peer::Browser);
        // То же имя в другом каталоге — никто.
        assert_eq!(classify(r"C:\Temp\xfloat.exe", own, Some(true), false), Peer::Other);
        assert_eq!(classify(r"C:\Temp\xfloat-agent.exe", own, Some(true), true), Peer::Other);
        assert_eq!(classify(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", own, Some(true), false), Peer::Other);
        assert_eq!(classify(app, "xfloat-agent.exe", Some(true), false), Peer::Other);
    }

    #[test]
    fn brauzer_tolko_iz_program_files() {
        let dirs = vec![r"C:\Program Files".to_string(), r"C:\Program Files (x86)".to_string()];
        assert_eq!(browser_exe_ok(r"C:\Program Files\Google\Chrome\Application\chrome.exe", &dirs), Some("chrome"));
        assert_eq!(browser_exe_ok(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", &dirs), Some("edge"));
        assert_eq!(browser_exe_ok(r"c:\program files\mozilla firefox\FIREFOX.EXE", &dirs), Some("firefox"));
        // Установка «только для меня» и подделки — нет.
        assert_eq!(browser_exe_ok(r"C:\Users\U\AppData\Local\Google\Chrome\Application\chrome.exe", &dirs), None);
        assert_eq!(browser_exe_ok(r"C:\Program Files Evil\chrome.exe", &dirs), None);
        assert_eq!(browser_exe_ok(r"C:\Program Files\Google\Chrome\Application\python.exe", &dirs), None);
        assert_eq!(browser_exe_ok(r"C:\Program Files\chrome.exe", &[String::new()]), None);
    }
}
