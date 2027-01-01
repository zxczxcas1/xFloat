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

/// Пусковая обёртка, а не клиент. Приложение Claude запускает и сервер
/// MCP, и каждую сессию через свой `disclaimer`: у процесса MCP родитель —
/// обёртка, а сессия с её терминалом живёт в соседней ветке под самим
/// приложением. Клиент в таком дереве — тот, кто над обёрткой.
pub fn is_launcher(name: &str) -> bool {
    name == "disclaimer"
}

/// Клиент процесса MCP: родитель, а если родитель — пусковая обёртка, то
/// тот, кто её запустил. `look` — родитель и короткое имя процесса.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn client_above(pid: i32, look: impl Fn(i32) -> Option<(i32, String)>) -> Option<i32> {
    let (mut p, _) = look(pid)?;
    for _ in 0..3 {
        if p <= 1 {
            return None;
        }
        let (above, name) = look(p)?;
        if !is_launcher(&name) {
            return Some(p);
        }
        p = above;
    }
    None
}

/// Соединение TCP процесса: чем узнать его у другого процесса. Сокет
/// переходит к потомкам как есть — с теми же адресами и портами; так
/// находится ssh, ушедший в фон (ControlPersist) под новым номером.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Tcp {
    /// «свой адрес:порт>чужой адрес:порт» — в записи системы, без разбора.
    pub id: String,
    /// Порт той стороны.
    pub rport: u16,
}

/// Раскладка `struct socket_fdinfo` (sys/proc_info.h) — в libc её нет.
/// Числа сняты с SDK программой на C; тест `svoyo_soedinenie_tcp_vidno`
/// падает, если они разойдутся с системой.
#[cfg(target_os = "macos")]
mod sockfd {
    pub const SIZE: usize = 792;
    pub const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    pub const SOCKINFO_TCP: i32 = 2;
    pub const KIND: usize = 256;
    pub const FPORT: usize = 264;
    pub const LPORT: usize = 268;
    pub const FADDR: usize = 296;
    pub const LADDR: usize = 312;
}

/// Установленные соединения TCP процесса (слушающие — не в счёт).
#[cfg(target_os = "macos")]
pub fn tcp_conns(pid: i32) -> Vec<Tcp> {
    use std::fmt::Write;
    let one = std::mem::size_of::<libc::proc_fdinfo>();
    // SAFETY: пустой буфер — система только сообщает нужный размер.
    let need = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if pid <= 0 || need <= 0 {
        return Vec::new();
    }
    // Запас: между двумя вызовами процесс мог открыть ещё.
    let cap = need as usize / one + 16;
    let mut fds: Vec<libc::proc_fdinfo> = Vec::with_capacity(cap);
    // SAFETY: буфер на `cap` записей, система пишет не больше переданного
    // размера и возвращает, сколько байт заполнила.
    let got = unsafe {
        libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, fds.as_mut_ptr() as *mut libc::c_void, (cap * one) as libc::c_int)
    };
    if got <= 0 {
        return Vec::new();
    }
    // SAFETY: заполнено `got` байт — целое число записей из простых чисел.
    unsafe { fds.set_len((got as usize / one).min(cap)) };
    let mut out = Vec::new();
    for f in fds.iter().filter(|f| f.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32) {
        let mut b = [0u8; sockfd::SIZE];
        // SAFETY: буфер ровно под структуру; система пишет не больше.
        let n = unsafe {
            libc::proc_pidfdinfo(pid, f.proc_fd, sockfd::PROC_PIDFDSOCKETINFO, b.as_mut_ptr() as *mut libc::c_void,
                sockfd::SIZE as libc::c_int)
        };
        let kind = i32::from_ne_bytes([b[sockfd::KIND], b[sockfd::KIND + 1], b[sockfd::KIND + 2], b[sockfd::KIND + 3]]);
        if n != sockfd::SIZE as libc::c_int || kind != sockfd::SOCKINFO_TCP {
            continue;
        }
        // Порты — в сетевом порядке, в младших байтах числа.
        let port = |at: usize| u16::from_be_bytes([b[at], b[at + 1]]);
        let (lport, rport) = (port(sockfd::LPORT), port(sockfd::FPORT));
        if rport == 0 {
            continue;
        }
        let mut id = String::new();
        for x in &b[sockfd::LADDR..sockfd::LADDR + 16] {
            let _ = write!(id, "{x:02x}");
        }
        let _ = write!(id, ":{lport}>");
        for x in &b[sockfd::FADDR..sockfd::FADDR + 16] {
            let _ = write!(id, "{x:02x}");
        }
        let _ = write!(id, ":{rport}");
        out.push(Tcp { id, rport });
    }
    out
}

#[cfg(target_os = "linux")]
pub fn tcp_conns(pid: i32) -> Vec<Tcp> {
    // Сокеты процесса — по номерам inode; какие из них TCP и куда — из
    // таблицы соединений его сетевого пространства.
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { return Vec::new() };
    let inodes: std::collections::HashSet<String> = dir.flatten()
        .filter_map(|e| std::fs::read_link(e.path()).ok())
        .filter_map(|l| l.to_str().and_then(|s| s.strip_prefix("socket:[")).and_then(|s| s.strip_suffix(']')).map(String::from))
        .collect();
    if inodes.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for table in ["tcp", "tcp6"] {
        let text = std::fs::read_to_string(format!("/proc/{pid}/net/{table}")).unwrap_or_default();
        out.extend(text.lines().skip(1).filter_map(|l| tcp_line(l, &inodes)));
    }
    out
}

/// Строка /proc/net/tcp: «N: свой:порт чужой:порт состояние … uid … inode».
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn tcp_line(line: &str, inodes: &std::collections::HashSet<String>) -> Option<Tcp> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 10 || !inodes.contains(f[9]) {
        return None;
    }
    let rport = u16::from_str_radix(f[2].rsplit(':').next()?, 16).ok()?;
    (rport != 0).then(|| Tcp { id: format!("{}>{}", f[1], f[2]), rport })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn tcp_conns(_pid: i32) -> Vec<Tcp> {
    Vec::new()
}

/// Номера всех процессов, какие видно.
#[cfg(target_os = "macos")]
pub fn all_pids() -> Vec<i32> {
    // SAFETY: пустой буфер — система возвращает число процессов.
    let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if n <= 0 {
        return Vec::new();
    }
    let cap = n as usize + 64;
    let mut v: Vec<libc::pid_t> = Vec::with_capacity(cap);
    // SAFETY: буфер на `cap` номеров; система пишет не больше размера и
    // возвращает, сколько номеров записала.
    let got = unsafe {
        libc::proc_listallpids(v.as_mut_ptr() as *mut libc::c_void, (cap * std::mem::size_of::<libc::pid_t>()) as libc::c_int)
    };
    if got <= 0 {
        return Vec::new();
    }
    // SAFETY: записано `got` номеров.
    unsafe { v.set_len((got as usize).min(cap)) };
    v.into_iter().filter(|p| *p > 0).collect()
}

#[cfg(target_os = "linux")]
pub fn all_pids() -> Vec<i32> {
    std::fs::read_dir("/proc").map(|d| d.flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse().ok()))
        .collect()).unwrap_or_default()
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn all_pids() -> Vec<i32> {
    Vec::new()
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

/// Аргументы командной строки ДРУГОГО процесса — от ядра, по одному,
/// без склейки (в путях бывают пробелы: «Application Support»).
///
/// Нужны помощнику `ssh-route`: понять, не выключил ли агент общее
/// соединение опциями `ControlPath=none` / `-S none` (mcp_route.rs).
#[cfg(target_os = "macos")]
pub fn args_of(pid: i32) -> Option<Vec<String>> {
    if pid <= 0 {
        return None;
    }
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
    args_parse(&buf)
}

/// Разбор KERN_PROCARGS2: argc (i32), путь к программе, нули-набивка,
/// затем argv по одному через ноль (пустой аргумент — два нуля подряд).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn args_parse(buf: &[u8]) -> Option<Vec<String>> {
    let argc = i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?).max(0) as usize;
    let rest = &buf[4..];
    // Путь к программе и набивка нулями до первого аргумента.
    let exe_end = rest.iter().position(|b| *b == 0)?;
    let mut i = exe_end;
    while i < rest.len() && rest[i] == 0 {
        i += 1;
    }
    let mut out = Vec::with_capacity(argc);
    for part in rest[i..].split(|b| *b == 0).take(argc) {
        out.push(String::from_utf8_lossy(part).into_owned());
    }
    (out.len() == argc).then_some(out)
}

#[cfg(target_os = "linux")]
pub fn args_of(pid: i32) -> Option<Vec<String>> {
    if pid <= 0 {
        return None;
    }
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let mut parts: Vec<&[u8]> = raw.split(|b| *b == 0).collect();
    // Строка кончается нулём — последний кусок пустой.
    if parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    Some(parts.iter().map(|p| String::from_utf8_lossy(p).into_owned()).collect())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn args_of(_pid: i32) -> Option<Vec<String>> {
    None
}

/// Полный путь исполняемого файла процесса.
#[cfg(target_os = "linux")]
pub fn exe_path(pid: i32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned())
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

    /// Своё соединение TCP видно — и по нему находится процесс. Заодно
    /// сторожит раскладку системной структуры на macOS.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn svoyo_soedinenie_tcp_vidno() {
        let srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        let me = std::process::id() as i32;
        assert!(!tcp_conns(me).iter().any(|c| c.rport == port), "слушающий сокет — не соединение");
        let c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (_peer, _) = srv.accept().unwrap();
        let mine: Vec<Tcp> = tcp_conns(me).into_iter().filter(|x| x.rport == port).collect();
        assert_eq!(mine.len(), 1, "{:?}", tcp_conns(me));
        assert!(all_pids().contains(&me));
        // Тот же сокет у «другого» держателя (копия дескриптора) — то же
        // соединение: прежний закрыт, а находится по-прежнему. Сколько раз
        // оно встретится, зависит от системы (macOS считает дескрипторы,
        // Linux — сами сокеты), и служба на это не опирается.
        let twin = c.try_clone().unwrap();
        drop(c);
        assert!(tcp_conns(me).contains(&mine[0]));
        drop(twin);
    }

    #[test]
    fn stroka_tablitsy_tcp() {
        let ino: std::collections::HashSet<String> = ["4242".to_string()].into();
        let l = "   3: 0100007F:C3A0 0100007F:0899 01 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0000000000000000 20 4 30 10 -1";
        assert_eq!(tcp_line(l, &ino), Some(Tcp { id: "0100007F:C3A0>0100007F:0899".into(), rport: 2201 }));
        // Чужой сокет и слушающий — мимо.
        assert_eq!(tcp_line(&l.replace(" 4242 ", " 4243 "), &ino), None);
        assert_eq!(tcp_line(&l.replace("0100007F:0899", "00000000:0000"), &ino), None);
        assert_eq!(tcp_line("sl  local_address rem_address", &ino), None);
    }

    #[test]
    fn argumenty_iz_bufera_yadra() {
        // argc=3, путь, набивка нулями, argv (второй аргумент с пробелом,
        // третий пустой), дальше окружение — в аргументы не попадает.
        let mut b = 3i32.to_ne_bytes().to_vec();
        b.extend_from_slice(b"/usr/bin/ssh\0\0\0ssh\0-oUserKnownHostsFile=/a b/c\0\0HOME=/x\0");
        assert_eq!(args_parse(&b), Some(vec!["ssh".to_string(), "-oUserKnownHostsFile=/a b/c".to_string(), String::new()]));
        // Обрезанный буфер — не выдумываем аргументы.
        assert_eq!(args_parse(&3i32.to_ne_bytes()), None);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn svoi_argumenty_vidny() {
        let a = args_of(std::process::id() as i32).expect("аргументы своего процесса");
        assert!(!a.is_empty());
        assert_eq!(a, std::env::args().collect::<Vec<_>>());
    }


    #[cfg(any(target_os = "macos", target_os = "linux"))]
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
