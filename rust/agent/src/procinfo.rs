//! Что ядро говорит о процессе: когда он запущен, кто родитель, в какой
//! папке работает, какие файлы у него отображены в память.
//!
//! Служба спрашивает это САМА, по номеру процесса из audit-токена сокета
//! (macOS) или SO_PEERCRED (Linux), — а не верит тому, что процесс сказал
//! о себе в запросе. На этом стоят:
//!
//! * привязка доступа ИИ к живому процессу MCP (`aibind.rs`): номер +
//!   время запуска переживают exec (перезапуск MCP в новую версию после
//!   обновления), но не переживают новый процесс;
//! * проверенная папка агента — её показывает окно в запросе доступа;
//! * строгая проверка бандла окна (`codesign::app_bundle_ok`): какие файлы
//!   процесс на самом деле отобразил в память.

/// Процесс глазами ядра.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// Время запуска: микросекунды эпохи (macOS) или тики с загрузки
    /// (Linux). Только для сравнения «тот же процесс или нет».
    pub start: u64,
    pub ppid: i32,
    /// Текущая папка процесса — полный путь.
    pub cwd: String,
    /// Короткое имя программы (`claude`, `node`, `codex`).
    pub name: String,
}

#[cfg(target_os = "macos")]
pub fn facts(pid: i32) -> Option<Facts> {
    if pid <= 0 {
        return None;
    }
    let mut bsd: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let n = unsafe {
        libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, &mut bsd as *mut _ as *mut libc::c_void, size)
    };
    if n != size {
        return None;
    }
    let start = bsd.pbi_start_tvsec.saturating_mul(1_000_000).saturating_add(bsd.pbi_start_tvusec);
    let mut vp: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
    let vsize = std::mem::size_of::<libc::proc_vnodepathinfo>() as libc::c_int;
    let vn = unsafe {
        libc::proc_pidinfo(pid, libc::PROC_PIDVNODEPATHINFO, 0, &mut vp as *mut _ as *mut libc::c_void, vsize)
    };
    let cwd = if vn == vsize { c_path(&vp.pvi_cdir.vip_path) } else { String::new() };
    Some(Facts { start, ppid: bsd.pbi_ppid as i32, cwd, name: name_of(pid) })
}

#[cfg(target_os = "macos")]
fn c_path(raw: &[[libc::c_char; 32]; 32]) -> String {
    // vip_path в libc — массив 32×32 (MAXPATHLEN = 1024) одной строкой C.
    let bytes: Vec<u8> = raw.iter().flatten().map(|c| *c as u8).take_while(|b| *b != 0).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Имя программы: последний компонент пути исполняемого файла (имя
/// процесса в ядре обрезано до 16 знаков и его меняет кто хочет).
#[cfg(target_os = "macos")]
fn name_of(pid: i32) -> String {
    let mut buf = vec![0u8; 4096];
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if n <= 0 {
        return String::new();
    }
    buf.truncate(n as usize);
    let p = String::from_utf8_lossy(&buf).into_owned();
    p.rsplit('/').next().unwrap_or("").to_string()
}

/// Полный путь исполняемого файла процесса.
#[cfg(target_os = "macos")]
pub fn exe_path(pid: i32) -> Option<String> {
    let mut buf = vec![0u8; 4096];
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(target_os = "linux")]
pub fn facts(pid: i32) -> Option<Facts> {
    if pid <= 0 {
        return None;
    }
    let st = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Имя в скобках может содержать пробелы и скобки — режем по последней.
    let rest = st.rsplit_once(')')?.1;
    let f: Vec<&str> = rest.split_whitespace().collect();
    // После «)»: [0]=state [1]=ppid … [19]=starttime (поле 22 в man proc).
    let ppid = f.get(1)?.parse().ok()?;
    let start = f.get(19)?.parse().ok()?;
    let cwd = std::fs::read_link(format!("/proc/{pid}/cwd"))
        .map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let name = std::fs::read_link(format!("/proc/{pid}/exe")).ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default();
    Some(Facts { start, ppid, cwd, name })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn facts(_pid: i32) -> Option<Facts> {
    None
}

/// Значение переменной окружения ДРУГОГО процесса — от ядра.
///
/// Нужна одна: `CLAUDE_CODE_HOST_SESSION_ID`, номер чата, с которым
/// Claude Code запустил процесс MCP (aibind.rs: «тот же чат после
/// перезапуска»). Окружение пишет тот, кто запускал процесс, поэтому это
/// признак, а не пропуск: служба верит ему только вместе с папкой, именем
/// и мёртвым прежним процессом. Читается лишь процесс своего пользователя.
#[cfg(target_os = "macos")]
pub fn env_of(pid: i32, key: &str) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    // KERN_PROCARGS2: argc (i32), путь к программе, нули, argv, env.
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size: libc::size_t = 0;
    // SAFETY: запрос размера — буфер не передаём.
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, std::ptr::null_mut(), &mut size, std::ptr::null_mut(), 0) } != 0 || size < 4 {
        return None;
    }
    let mut buf = vec![0u8; size];
    // SAFETY: буфер ровно того размера, что назвало ядро.
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &mut size, std::ptr::null_mut(), 0) } != 0 {
        return None;
    }
    buf.truncate(size);
    let argc = i32::from_ne_bytes(buf[..4].try_into().ok()?).max(0) as usize;
    let mut parts = buf[4..].split(|b| *b == 0).filter(|x| !x.is_empty());
    parts.next()?; // путь к программе
    let rest: Vec<&[u8]> = parts.skip(argc).collect();
    env_pick(&rest, key)
}

#[cfg(target_os = "linux")]
pub fn env_of(pid: i32, key: &str) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    let raw = std::fs::read(format!("/proc/{pid}/environ")).ok()?;
    let parts: Vec<&[u8]> = raw.split(|b| *b == 0).filter(|x| !x.is_empty()).collect();
    env_pick(&parts, key)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn env_of(_pid: i32, _key: &str) -> Option<String> {
    None
}

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
fn env_pick(parts: &[&[u8]], key: &str) -> Option<String> {
    let pre = format!("{key}=");
    parts.iter().find_map(|p| {
        let s = std::str::from_utf8(p).ok()?;
        s.strip_prefix(&pre).map(|v| v.chars().take(80).collect())
    })
}

/// Файл, отображённый в память процесса: путь, устройство, inode и
/// исполняемый ли это участок.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapped {
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub exec: bool,
}

/// struct proc_regioninfo из <sys/proc_info.h> — в libc её нет.
#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct RegionInfo {
    pri_protection: u32,
    pri_max_protection: u32,
    pri_inheritance: u32,
    pri_flags: u32,
    pri_offset: u64,
    pri_behavior: u32,
    pri_user_wired_count: u32,
    pri_user_tag: u32,
    pri_pages_resident: u32,
    pri_pages_shared_now_private: u32,
    pri_pages_swapped_out: u32,
    pri_pages_dirtied: u32,
    pri_ref_count: u32,
    pri_shadow_depth: u32,
    pri_share_mode: u32,
    pri_private_pages_resident: u32,
    pri_shared_pages_resident: u32,
    pri_obj_id: u32,
    pri_depth: u32,
    pri_address: u64,
    pri_size: u64,
}

/// struct proc_regionwithpathinfo.
#[cfg(target_os = "macos")]
#[repr(C)]
struct RegionWithPath {
    prinfo: RegionInfo,
    vip: libc::vnode_info_path,
}

#[cfg(target_os = "macos")]
const PROC_PIDREGIONPATHINFO: libc::c_int = 8;

/// Все файлы, отображённые в память процесса (по одному на файл; `exec` —
/// хоть один участок файла исполняемый). Системные библиотеки живут в
/// общем кэше dyld и сюда не попадают — только файлы с диска.
#[cfg(target_os = "macos")]
pub fn mapped_files(pid: i32) -> Option<Vec<Mapped>> {
    let mut out: Vec<Mapped> = Vec::new();
    let mut addr: u64 = 0;
    let size = std::mem::size_of::<RegionWithPath>() as libc::c_int;
    // Потолок против вечного цикла: у окна Flutter ~1,5 тыс. участков.
    for _ in 0..200_000 {
        let mut ri: RegionWithPath = unsafe { std::mem::zeroed() };
        let n = unsafe {
            libc::proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, addr, &mut ri as *mut _ as *mut libc::c_void, size)
        };
        if n <= 0 {
            break;
        }
        let path = c_path(&ri.vip.vip_path);
        if !path.is_empty() {
            let st = &ri.vip.vip_vi.vi_stat;
            let exec = ri.prinfo.pri_protection & (libc::VM_PROT_EXECUTE as u32) != 0;
            match out.iter_mut().find(|m| m.path == path) {
                Some(m) => m.exec |= exec,
                None => out.push(Mapped { path, dev: st.vst_dev as u64, ino: st.vst_ino, exec }),
            }
        }
        let next = ri.prinfo.pri_address.saturating_add(ri.prinfo.pri_size);
        if next <= addr {
            break;
        }
        addr = next;
    }
    if out.is_empty() { None } else { Some(out) }
}

/// (устройство, inode) файла на диске сейчас — по пути, без перехода по
/// последней ссылке (симлинк вместо файла — уже подмена).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn dev_ino(path: &str) -> Option<(u64, u64)> {
    use crate::plat::fs::MetadataExt;
    let m = std::fs::symlink_metadata(path).ok()?;
    // dev_t на macOS — 32 бита со знаком; ядро в карте памяти отдаёт его
    // без знака. Сравниваем нижние 32 бита.
    Some((m.dev() as u32 as u64, m.ino()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn svoy_protsess_viden() {
        let me = std::process::id() as i32;
        let f = facts(me).expect("о себе ядро отвечает");
        assert!(f.start > 0);
        assert!(f.ppid > 0);
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(std::path::Path::new(&f.cwd).canonicalize().unwrap(), cwd.canonicalize().unwrap());
        // Время запуска стабильно: тот же процесс — то же число.
        assert_eq!(facts(me).unwrap().start, f.start);
        assert!(facts(-1).is_none());
    }

    /// Подручный процесс для теста окружения: просто ждёт.
    #[test]
    #[ignore]
    fn spit_dlya_testa() {
        std::thread::sleep(std::time::Duration::from_secs(5));
    }

    #[test]
    fn okruzhenie_drugogo_protsessa() {
        // Дочерний процесс со своей переменной: читаем её через ядро.
        // Не `sleep`: у системных программ macOS прячет окружение (SIP),
        // поэтому запускаем сам тестовый бинарь — он, как и Claude Code,
        // не системный.
        let mut ch = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "procinfo::tests::spit_dlya_testa"])
            .env("XF_TEST_SESSION", "local_test123")
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let pid = ch.id() as i32;
        let got = env_of(pid, "XF_TEST_SESSION");
        let none = env_of(pid, "XF_NO_SUCH_VAR");
        let _ = ch.kill();
        let _ = ch.wait();
        if cfg!(any(target_os = "macos", target_os = "linux")) {
            assert_eq!(got.as_deref(), Some("local_test123"));
        }
        assert!(none.is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn svoi_fayly_v_pamyati() {
        let me = std::process::id() as i32;
        let list = mapped_files(me).expect("свои участки видны");
        let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
        let mine = list.iter().find(|m| std::path::Path::new(&m.path) == exe).expect("свой бинарь");
        assert!(mine.exec);
        assert_eq!(dev_ino(&mine.path), Some((mine.dev, mine.ino)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn razmer_kak_v_yadre() {
        // sizeof(struct proc_regionwithpathinfo) в <sys/proc_info.h>.
        assert_eq!(std::mem::size_of::<RegionWithPath>(), 1272);
    }
}
