//! Платформенный слой: чем Windows отличается от unix, собрано в одном
//! месте.
//!
//! На macOS и Linux здесь НИЧЕГО нового: модули просто переэкспортируют
//! `std::os::unix::*`, и код служб ведёт себя ровно как раньше — это
//! условие порта, а не пожелание.
//!
//! На Windows те же имена дают заглушки-переходники, чтобы остальной код
//! не пестрел `#[cfg]` на каждой строке:
//!
//! * `fs::*Ext` — права 0600/0700 там выражаются не битами, а списком
//!   доступа (ACL). Каталог службы лежит в `%LOCALAPPDATA%`, и ACL он
//!   наследует от профиля: читать его могут сам человек, SYSTEM и
//!   администраторы. Ровно то, что на unix давал бы 0700, — поэтому
//!   `mode()` здесь ничего не делает, и это не дыра, а другой механизм.
//! * `net::UnixListener/UnixStream` — Dart на Windows не умеет сокеты
//!   AF_UNIX, а окно должно говорить со службой. Поэтому служба слушает
//!   127.0.0.1 на случайном порту, а «файл сокета» хранит порт и
//!   одноразовый (на запуск службы) токен. Клиент первым делом шлёт
//!   токен; кто не знает токена — не прочёл файл в профиле человека,
//!   то есть он не этот человек (и не администратор). Подробности и
//!   компромиссы

#[cfg(unix)]
pub mod fs {
    pub use std::os::unix::fs::{
        symlink, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt,
    };
}

#[cfg(windows)]
pub mod fs {
    //! Переходники unix-расширений `std::fs` для Windows. Права — ACL
    //! каталога в профиле (см. шапку модуля), биты режима не значат
    //! ничего.

    /// Права «как на unix». Создать `Permissions` с нуля std на Windows
    /// не даёт — берём их у собственного exe и снимаем «только чтение».
    #[allow(dead_code)]
    pub trait PermissionsExt {
        fn from_mode(mode: u32) -> Self;
        fn mode(&self) -> u32;
        fn set_mode(&mut self, mode: u32);
    }

    impl PermissionsExt for std::fs::Permissions {
        fn from_mode(mode: u32) -> Self {
            let mut p = std::env::current_exe()
                .and_then(std::fs::metadata)
                .map(|m| m.permissions())
                .expect("права собственного exe");
            p.set_readonly(mode & 0o200 == 0);
            p
        }
        fn mode(&self) -> u32 {
            if self.readonly() { 0o400 } else { 0o600 }
        }
        fn set_mode(&mut self, mode: u32) {
            self.set_readonly(mode & 0o200 == 0);
        }
    }

    #[allow(dead_code)]
    pub trait OpenOptionsExt {
        fn mode(&mut self, mode: u32) -> &mut Self;
        fn custom_flags(&mut self, flags: i32) -> &mut Self;
    }

    impl OpenOptionsExt for std::fs::OpenOptions {
        fn mode(&mut self, _mode: u32) -> &mut Self {
            self
        }
        fn custom_flags(&mut self, _flags: i32) -> &mut Self {
            self
        }
    }

    #[allow(dead_code)]
    pub trait DirBuilderExt {
        fn mode(&mut self, mode: u32) -> &mut Self;
    }

    impl DirBuilderExt for std::fs::DirBuilder {
        fn mode(&mut self, _mode: u32) -> &mut Self {
            self
        }
    }

    /// Номера устройства и inode у Windows в стабильном std нет
    /// (`file_index` за фичей). Отдаём нули, и ВСЕ сравнения «тот же ли
    /// файл» на Windows обязаны идти другой дорогой — вызывающие это
    /// знают (см. procinfo::dev_ino).
    #[allow(dead_code)]
    pub trait MetadataExt {
        fn dev(&self) -> u64;
        fn ino(&self) -> u64;
        fn mode(&self) -> u32;
        fn uid(&self) -> u32;
    }

    impl MetadataExt for std::fs::Metadata {
        fn dev(&self) -> u64 {
            0
        }
        fn ino(&self) -> u64 {
            0
        }
        fn mode(&self) -> u32 {
            if self.permissions().readonly() { 0o400 } else { 0o600 }
        }
        fn uid(&self) -> u32 {
            0
        }
    }

    /// Ссылка на файл. На Windows без режима разработчика её создаёт
    /// только администратор — вызывающий обязан пережить отказ.
    #[allow(dead_code)]
    pub fn symlink<P: AsRef<std::path::Path>, Q: AsRef<std::path::Path>>(
        src: P,
        dst: Q,
    ) -> std::io::Result<()> {
        std::os::windows::fs::symlink_file(src, dst)
    }
}

#[cfg(unix)]
pub mod net {
    pub use std::os::unix::net::{UnixListener, UnixStream};
}

#[cfg(windows)]
pub mod net {
    //! «Сокет» службы на Windows: TCP на 127.0.0.1 + токен из файла.
    //!
    //! Файл по пути сокета — три строки: метка формата, адрес, токен.
    //! Токен новый на каждый запуск службы. Клиент шлёт его первой
    //! строкой; служба сверяет за постоянное время и молча закрывает
    //! соединение при несовпадении.
    //!
    //! Почему не именованный канал: Dart (окно) не умеет их без FFI, а
    //! TCP в нём есть из коробки. Кто на том конце, служба узнаёт по
    //! таблице TCP-соединений (peer.rs) — тот же pid, что дал бы канал.

    use std::io::{self, Read, Write};
    use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::path::Path;
    use std::time::Duration;

    const MAGIC: &str = "xfloat-tcp 1";
    /// Сколько ждём токен от клиента. Больше — повод держать accept.
    const HANDSHAKE: Duration = Duration::from_secs(3);

    pub struct UnixListener {
        inner: TcpListener,
        token: String,
    }

    pub struct UnixStream {
        inner: std::sync::Arc<TcpStream>,
    }

    fn fresh_token() -> String {
        use rand::RngCore;
        let mut b = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut b);
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Прочесть строку до '\n' побайтно: буфер прочёл бы и начало
    /// запроса, а оно принадлежит уже не нам.
    fn read_line_raw(s: &mut TcpStream, max: usize) -> io::Result<String> {
        let mut out = Vec::new();
        let mut b = [0u8; 1];
        while out.len() < max {
            if s.read(&mut b)? == 0 {
                break;
            }
            if b[0] == b'\n' {
                break;
            }
            out.push(b[0]);
        }
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    fn same(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }

    impl UnixListener {
        pub fn bind<P: AsRef<Path>>(path: P) -> io::Result<Self> {
            let inner = TcpListener::bind(("127.0.0.1", 0))?;
            let port = inner.local_addr()?.port();
            let token = fresh_token();
            let p = path.as_ref();
            let tmp = p.with_extension("tmp");
            std::fs::write(&tmp, format!("{MAGIC}\n127.0.0.1:{port}\n{token}\n"))?;
            std::fs::rename(&tmp, p)?;
            Ok(Self { inner, token })
        }

        pub fn accept(&self) -> io::Result<(UnixStream, SocketAddr)> {
            loop {
                let (mut s, a) = self.inner.accept()?;
                if !a.ip().is_loopback() {
                    continue;
                }
                let _ = s.set_read_timeout(Some(HANDSHAKE));
                let ok = read_line_raw(&mut s, 128)
                    .map(|t| same(t.as_bytes(), self.token.as_bytes()))
                    .unwrap_or(false);
                let _ = s.set_read_timeout(None);
                if ok {
                    return Ok((UnixStream { inner: std::sync::Arc::new(s) }, a));
                }
                let _ = s.shutdown(Shutdown::Both);
            }
        }

        pub fn incoming(&self) -> impl Iterator<Item = io::Result<UnixStream>> + '_ {
            std::iter::from_fn(move || Some(self.accept().map(|(s, _)| s)))
        }

        pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
            self.inner.set_nonblocking(on)
        }
    }

    impl UnixStream {
        pub fn connect<P: AsRef<Path>>(path: P) -> io::Result<Self> {
            let text = std::fs::read_to_string(path)?;
            let mut lines = text.lines();
            if lines.next() != Some(MAGIC) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "не файл службы xFloat"));
            }
            let addr: SocketAddr = lines
                .next()
                .and_then(|a| a.trim().parse().ok())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "нет адреса службы"))?;
            if !addr.ip().is_loopback() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "адрес службы не локальный"));
            }
            let token = lines.next().unwrap_or_default().trim().to_string();
            let mut inner = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
            let _ = inner.set_nodelay(true);
            inner.write_all(format!("{token}\n").as_bytes())?;
            Ok(Self { inner: std::sync::Arc::new(inner) })
        }

        pub fn try_clone(&self) -> io::Result<Self> {
            Ok(Self { inner: std::sync::Arc::clone(&self.inner) })
        }
        pub fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
            self.inner.set_read_timeout(d)
        }
        pub fn set_write_timeout(&self, d: Option<Duration>) -> io::Result<()> {
            self.inner.set_write_timeout(d)
        }
        pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
            self.inner.set_nonblocking(on)
        }
        pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
            self.inner.shutdown(how)
        }
        /// Сам TCP-поток — для поиска pid собеседника (peer.rs).
        pub fn tcp(&self) -> &TcpStream {
            &self.inner
        }
    }

    impl Read for UnixStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            (&*self.inner).read(buf)
        }
    }
    impl Read for &UnixStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            (&*self.inner).read(buf)
        }
    }
    impl Write for UnixStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            (&*self.inner).write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            (&*self.inner).flush()
        }
    }
    impl Write for &UnixStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            (&*self.inner).write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            (&*self.inner).flush()
        }
    }
}

#[cfg(windows)]
pub mod proc {
    //! Процессы на Windows: кто на том конце TCP-соединения службы, где
    //! лежит его exe и кто его родитель. Всё — системными вызовами, без
    //! WMI и PowerShell: служба спрашивает это на каждом соединении.

    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;

    pub fn tcp_peer_pid(s: &std::net::TcpStream) -> Option<u32> {
        let (std::net::SocketAddr::V4(peer), std::net::SocketAddr::V4(me)) =
            (s.peer_addr().ok()?, s.local_addr().ok()?)
        else {
            return None;
        };
        let mut size: u32 = 0;
        unsafe {
            GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET as u32,
                                TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        }
        // Таблица может подрасти между двумя вызовами — берём с запасом.
        let mut buf = vec![0u8; size as usize + 4096];
        let mut size = buf.len() as u32;
        let rc = unsafe {
            GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, AF_INET as u32,
                                TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
        };
        if rc != 0 {
            return None;
        }
        let n = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
        let rows = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().add(4).cast::<MIB_TCPROW_OWNER_PID>(), n)
        };
        // Адреса в таблице — в сетевом порядке, порты — в младших 16
        // битах, тоже в сетевом.
        let ip = |a: &std::net::SocketAddrV4| u32::from_ne_bytes(a.ip().octets());
        let port = |p: u32| u16::from_be(p as u16);
        rows.iter()
            .find(|r| {
                r.dwLocalAddr == ip(&peer)
                    && port(r.dwLocalPort) == peer.port()
                    && r.dwRemoteAddr == ip(&me)
                    && port(r.dwRemotePort) == me.port()
            })
            .map(|r| r.dwOwningPid)
    }

    /// Тот же ли сеанс входа, что у нас: на сервере терминалов рядом
    /// сидят чужие люди, и знать токен они не должны бы — но проверка
    /// дешёвая, а цена ошибки высока.
    pub fn same_session(pid: u32) -> bool {
        let (mut a, mut b) = (0u32, 0u32);
        unsafe {
            ProcessIdToSessionId(std::process::id(), &mut a) != 0
                && ProcessIdToSessionId(pid, &mut b) != 0
                && a == b
        }
    }

    pub fn exe_of(pid: u32) -> Option<PathBuf> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 32768];
            let mut n = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut n);
            CloseHandle(h);
            if ok == 0 {
                return None;
            }
            Some(PathBuf::from(String::from_utf16_lossy(&buf[..n as usize])))
        }
    }

    pub fn kill_by_name(image: &str, except: u32) -> usize {
        use windows_sys::Win32::System::Threading::{TerminateProcess, PROCESS_TERMINATE};
        let want = image.to_lowercase();
        let mut pids = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return 0;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut more = Process32FirstW(snap, &mut e) != 0;
            while more {
                let len = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(e.szExeFile.len());
                let name = String::from_utf16_lossy(&e.szExeFile[..len]).to_lowercase();
                if name == want && e.th32ProcessID != except {
                    pids.push(e.th32ProcessID);
                }
                more = Process32NextW(snap, &mut e) != 0;
            }
            CloseHandle(snap);
        }
        let mut n = 0;
        for pid in pids {
            unsafe {
                let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if !h.is_null() {
                    if TerminateProcess(h, 0) != 0 {
                        n += 1;
                    }
                    CloseHandle(h);
                }
            }
        }
        n
    }

    /// Родитель и имя exe процесса — снимком списка процессов.
    pub fn parent_of(pid: u32) -> Option<(u32, String)> {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut found = None;
            let mut more = Process32FirstW(snap, &mut e) != 0;
            while more {
                if e.th32ProcessID == pid {
                    found = Some(e.th32ParentProcessID);
                    break;
                }
                more = Process32NextW(snap, &mut e) != 0;
            }
            CloseHandle(snap);
            let ppid = found?;
            let name = exe_of(ppid)
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_lowercase()))
                .unwrap_or_default();
            Some((ppid, name))
        }
    }

    /// Командная строка процесса (для журнала: «куда идёт ssh»).
    /// Windows 8.1+: NtQueryInformationProcess(ProcessCommandLineInformation)
    /// с правом PROCESS_QUERY_LIMITED_INFORMATION.
    pub fn cmdline(pid: u32) -> Option<String> {
        use windows_sys::Wdk::System::Threading::{
            NtQueryInformationProcess, ProcessCommandLineInformation,
        };
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            // Буфер: UNICODE_STRING {u16 Length, u16 Max, *u16 Buffer}, за
            // ним сами символы. Выравнивание — по u64.
            let mut buf = vec![0u64; 4096];
            let mut got = 0u32;
            let st = NtQueryInformationProcess(h, ProcessCommandLineInformation,
                buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut got);
            CloseHandle(h);
            if st < 0 {
                return None;
            }
            let base = buf.as_ptr() as *const u8;
            let len = *(base as *const u16) as usize / 2;
            let ptr = *(base.add(8) as *const *const u16);
            let lo = base as usize;
            let hi = lo + buf.len() * 8;
            // Указатель обязан смотреть внутрь нашего же буфера.
            if ptr.is_null() || (ptr as usize) < lo || (ptr as usize) + len * 2 > hi {
                return None;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len)))
        }
    }

    /// Идёт ли процесс от команды модели: среди его предков (до 16 шагов,
    /// каждый родитель старше ребёнка — иначе цепочка порвана номером,
    /// который Windows отдала другому) есть PowerShell, запущенный НАШИМ
    /// exe (MCP запускает команды модели только так — mcp::confined_shell).
    ///
    /// Это не стена: процесс пользователя может отцепиться от цепочки
    /// (WMI, планировщик). Но обычный `ssh host` из xfloat_run подписи
    /// ключом xFloat не получит — как на маке, где сокет агента закрыт
    /// песочницей.
    pub fn under_model_shell(pid: u32) -> bool {
        let own = match std::env::current_exe() {
            Ok(p) => crate::winpeer::norm(&p.to_string_lossy()),
            Err(_) => return false,
        };
        let shell = crate::winpeer::norm(&crate::mcp::powershell_exe());
        let mut child = pid;
        for _ in 0..16 {
            let Some((parent, _)) = parent_of(child) else { return false };
            if parent == 0 || parent == 4 {
                return false;
            }
            match (created(parent), created(child)) {
                (Some(a), Some(b)) if a <= b => {}
                _ => return false,
            }
            let is_shell = exe_of(child).is_some_and(|e| crate::winpeer::norm(&e.to_string_lossy()) == shell);
            if is_shell && exe_of(parent).is_some_and(|e| crate::winpeer::norm(&e.to_string_lossy()) == own) {
                return true;
            }
            child = parent;
        }
        false
    }

    /// Время создания процесса (FILETIME, сотни наносекунд). Нужно против
    /// переиспользования номера: «родитель», родившийся ПОЗЖЕ ребёнка, —
    /// это чужой процесс с освободившимся pid, а не родитель.
    pub fn created(pid: u32) -> Option<u64> {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::GetProcessTimes;
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
            let (mut c, mut e, mut k, mut u) = (z, z, z, z);
            let ok = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u);
            CloseHandle(h);
            (ok != 0).then(|| ((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
        }
    }

    /// sha256 файла exe — здешний аналог cdhash (как на Linux).
    pub fn exe_hash(path: &std::path::Path) -> Option<String> {
        use sha2::{Digest, Sha256};
        let bytes = std::fs::read(path).ok()?;
        let h: [u8; 32] = Sha256::digest(&bytes).into();
        Some(h.iter().map(|b| format!("{b:02x}")).collect())
    }
}

/// Хвост имени канала ssh-agent на Windows: имя пользователя, где всё,
/// кроме букв, цифр, `_`, `.` и `-`, заменено на `_`. Буквы — любые
/// (кириллица в именах пользователей Windows — обычное дело), пробелов и
/// обратных косых нет: путь канала потом пишется в ssh_config без кавычек.
/// Та же функция — в окне (platform.dart::_pipeUser); разъедутся — окно
/// пропишет в ssh_config не тот канал.
#[allow(dead_code)]
pub fn pipe_user_suffix(user: &str) -> String {
    let s: String = user
        .trim()
        .chars()
        .map(|c| if c.is_alphanumeric() || matches!(c, '_' | '.' | '-') { c } else { '_' })
        .collect();
    if s.is_empty() { "user".into() } else { s }
}

/// Путь канала для ssh_config: `\\.\pipe\x` → `//./pipe/x`. ssh_config
/// разбирает обратную косую в кавычках как экранирование (`\\` → `\`),
/// а Windows принимает прямые косые в пути устройства так же.
#[allow(dead_code)]
pub fn pipe_cfg_form(p: &str) -> String {
    match p.strip_prefix(r"\\.\pipe\") {
        Some(rest) => format!("//./pipe/{rest}"),
        None => p.to_string(),
    }
}

#[cfg(windows)]
pub mod sec {
    //! Кто я и кто он: SID пользователя по токену процесса.

    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe fn sid_of_process(h: HANDLE) -> Option<String> {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(h, TOKEN_QUERY, &mut tok) == 0 {
            return None;
        }
        let mut need = 0u32;
        GetTokenInformation(tok, TokenUser, std::ptr::null_mut(), 0, &mut need);
        // Выравнивание под TOKEN_USER: буфер из u64.
        let mut buf = vec![0u64; (need as usize).div_ceil(8).max(8)];
        let ok = GetTokenInformation(tok, TokenUser, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut need);
        CloseHandle(tok);
        if ok == 0 {
            return None;
        }
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut w: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(tu.User.Sid, &mut w) == 0 || w.is_null() {
            return None;
        }
        let mut n = 0;
        while *w.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(w, n));
        LocalFree(w.cast());
        Some(s)
    }

    /// SID пользователя этого процесса строкой («S-1-5-21-…»).
    pub fn my_sid() -> Option<String> {
        unsafe { sid_of_process(GetCurrentProcess()) }
    }

    /// SID пользователя чужого процесса. `None` — не открыть (чужой
    /// пользователь или повышенный процесс: токен закрыт от нас).
    pub fn sid_of(pid: u32) -> Option<String> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let s = sid_of_process(h);
            CloseHandle(h);
            s
        }
    }
}

#[cfg(windows)]
pub mod pipe {
    //! Именованный канал — транспорт ssh-agent для Win32-OpenSSH.
    //!
    //! `ssh.exe` на Windows ищет агента по SSH_AUTH_SOCK или
    //! `IdentityAgent` как путь `\\.\pipe\…`. Штатный канал
    //! `openssh-ssh-agent` занят службой Windows — у нас свой.
    //!
    //! Защита канала:
    //! * DACL — ТОЛЬКО SID этого пользователя (`D:P(A;;GA;;;S-…)`, без
    //!   наследования): ни другой пользователь, ни сеть, ни «Все»;
    //! * `PIPE_REJECT_REMOTE_CLIENTS` — подключения по сети отвергает ядро;
    //! * первый экземпляр — с `FILE_FLAG_FIRST_PIPE_INSTANCE`: если имя
    //!   уже занято (кто-то сел на него раньше службы), мы НЕ поднимаемся
    //!   молча рядом, а падаем с понятной ошибкой;
    //! * pid клиента — `GetNamedPipeClientProcessId` (его пишет ядро при
    //!   подключении), дальше — проверка пользователя и сеанса (peer.rs).
    //!
    //! Без overlapped-ввода: поток на соединение, как у unix-сокета.

    use std::io::{self, Read, Write};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_NO_DATA,
        ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Дескриптор безопасности «только этот пользователь».
    struct Sd(PSECURITY_DESCRIPTOR);
    impl Drop for Sd {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0) };
        }
    }
    unsafe impl Send for Sd {}

    fn only_me() -> io::Result<Sd> {
        let sid = super::sec::my_sid()
            .ok_or_else(|| io::Error::other("не узнать SID пользователя"))?;
        let sddl = wide(&format!("D:P(A;;GA;;;{sid})"));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Sd(sd))
    }

    pub struct PipeListener {
        name: Vec<u16>,
        sd: Sd,
        /// Экземпляр, ждущий следующего клиента.
        pending: HANDLE,
    }
    unsafe impl Send for PipeListener {}

    impl PipeListener {
        fn instance(name: &[u16], sd: &Sd, first: bool) -> io::Result<HANDLE> {
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: 0,
            };
            let open = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
            let h = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(), open,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES, 64 * 1024, 64 * 1024, 0, &sa)
            };
            if h == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            Ok(h)
        }

        /// Занять канал `\\.\pipe\…`. Имя занято — ошибка (см. шапку).
        pub fn bind(path: &str) -> io::Result<Self> {
            let name = wide(path);
            let sd = only_me()?;
            let pending = Self::instance(&name, &sd, true)?;
            Ok(Self { name, sd, pending })
        }

        /// Ждать клиента. Новый экземпляр заводим СРАЗУ после подключения,
        /// до возврата: окно, когда канал никого не ждёт, — микросекунды.
        pub fn accept(&mut self) -> io::Result<PipeStream> {
            let ok = unsafe { ConnectNamedPipe(self.pending, std::ptr::null_mut()) };
            if ok == 0 {
                let e = unsafe { GetLastError() };
                // Клиент успел подключиться между CreateNamedPipe и
                // ConnectNamedPipe — это успех, а не ошибка.
                if e != ERROR_PIPE_CONNECTED {
                    // Сломанный экземпляр меняем на свежий, иначе цикл
                    // accept крутился бы на нём вечно.
                    let err = io::Error::from_raw_os_error(e as i32);
                    unsafe {
                        DisconnectNamedPipe(self.pending);
                        CloseHandle(self.pending);
                    }
                    self.pending = Self::instance(&self.name, &self.sd, false)?;
                    return Err(err);
                }
            }
            let next = Self::instance(&self.name, &self.sd, false)?;
            let h = std::mem::replace(&mut self.pending, next);
            Ok(PipeStream { h, server: true })
        }

        pub fn incoming(&mut self) -> impl Iterator<Item = io::Result<PipeStream>> + '_ {
            std::iter::from_fn(move || Some(self.accept()))
        }
    }

    impl Drop for PipeListener {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.pending) };
        }
    }

    pub struct PipeStream {
        h: HANDLE,
        server: bool,
    }
    unsafe impl Send for PipeStream {}

    impl PipeStream {
        /// Подключиться клиентом (разбудить свой же accept, проверки).
        pub fn connect(path: &str) -> io::Result<Self> {
            let name = wide(path);
            let h = unsafe {
                CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(),
                            OPEN_EXISTING, 0, std::ptr::null_mut())
            };
            if h == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { h, server: false })
        }

        /// pid клиента — его записало ядро при подключении.
        pub fn client_pid(&self) -> Option<u32> {
            let mut pid = 0u32;
            (unsafe { GetNamedPipeClientProcessId(self.h, &mut pid) } != 0).then_some(pid)
        }
    }

    impl Read for PipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut n = 0u32;
            let len = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe { ReadFile(self.h, buf.as_mut_ptr(), len, &mut n, std::ptr::null_mut()) };
            if ok == 0 {
                let e = unsafe { GetLastError() };
                // Клиент закрыл свой конец — это конец потока.
                if e == ERROR_BROKEN_PIPE || e == ERROR_NO_DATA {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(e as i32));
            }
            Ok(n as usize)
        }
    }

    impl Write for PipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut n = 0u32;
            let len = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe { WriteFile(self.h, buf.as_ptr(), len, &mut n, std::ptr::null_mut()) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        }
        fn flush(&mut self) -> io::Result<()> {
            // FlushFileBuffers на канале ждёт, пока клиент ВСЁ прочтёт, —
            // висящий клиент повесил бы поток. Данные и так в ядре.
            Ok(())
        }
    }

    impl Drop for PipeStream {
        fn drop(&mut self) {
            unsafe {
                if self.server {
                    DisconnectNamedPipe(self.h);
                }
                CloseHandle(self.h);
            }
        }
    }
}

#[cfg(windows)]
pub mod job {
    //! Задание (Job Object) для команд, которые пишет модель.
    //!
    //! Песочницы уровня sandbox-exec на Windows без прав администратора
    //! нет. Что даёт задание (и чего НЕ даёт):
    //! * KILL_ON_JOB_CLOSE — по пределу времени или выходу вызывающего
    //!   гибнет всё дерево, а не только первый процесс; выйти из задания
    //!   (BREAKAWAY) нельзя — флагов на это мы не ставим;
    //! * до 64 процессов и 4 ГБ памяти на всё дерево;
    //! * без буфера обмена (чтение и запись): секрет, который окно только
    //!   что положило в буфер, команде модели не виден;
    //! * без чужих оконных дескрипторов, глобальных атомов, смены рабочего
    //!   стола, системных параметров и выхода из Windows;
    //! * DIE_ON_UNHANDLED_EXCEPTION — без окна «программа не отвечает».
    //! Доступ к файлам и сети — как у самого пользователя.

    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
        JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
        JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
        JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS,
        JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
        JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    };
    use windows_sys::Win32::System::Threading::{
        OpenThread, ResumeThread, CREATE_NO_WINDOW, CREATE_SUSPENDED, THREAD_SUSPEND_RESUME,
    };

    const MAX_PROCS: u32 = 64;
    const MAX_MEM: usize = 4 << 30;

    /// Задание живо, пока живо это значение; сброс убивает всё дерево.
    pub struct Job(HANDLE);
    unsafe impl Send for Job {}
    impl Drop for Job {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn new_job() -> std::io::Result<Job> {
        unsafe {
            let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if h.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let job = Job(h);
            let mut lim: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
                | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_JOB_MEMORY;
            lim.BasicLimitInformation.ActiveProcessLimit = MAX_PROCS;
            lim.JobMemoryLimit = MAX_MEM;
            if SetInformationJobObject(h, JobObjectExtendedLimitInformation,
                (&lim as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: JOB_OBJECT_UILIMIT_READCLIPBOARD
                    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                    | JOB_OBJECT_UILIMIT_HANDLES
                    | JOB_OBJECT_UILIMIT_GLOBALATOMS
                    | JOB_OBJECT_UILIMIT_DESKTOP
                    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                    | JOB_OBJECT_UILIMIT_EXITWINDOWS,
            };
            if SetInformationJobObject(h, JobObjectBasicUIRestrictions,
                (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
                std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(job)
        }
    }

    /// Разбудить все потоки процесса (он создан приостановленным).
    fn resume(pid: u32) -> bool {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snap == INVALID_HANDLE_VALUE {
                return false;
            }
            let mut e: THREADENTRY32 = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            let mut any = false;
            let mut more = Thread32First(snap, &mut e) != 0;
            while more {
                if e.th32OwnerProcessID == pid {
                    let t = OpenThread(THREAD_SUSPEND_RESUME, 0, e.th32ThreadID);
                    if !t.is_null() {
                        any |= ResumeThread(t) != u32::MAX;
                        CloseHandle(t);
                    }
                }
                more = Thread32Next(snap, &mut e) != 0;
            }
            CloseHandle(snap);
            any
        }
    }

    /// Запустить команду внутри нового задания. Процесс создаётся
    /// приостановленным и просыпается уже в задании — его дети не успеют
    /// родиться вне его. Не вышло поместить — процесс убиваем: команда
    /// модели без задания не идёт.
    pub fn spawn(cmd: &mut Command) -> std::io::Result<(Child, Job)> {
        let job = new_job()?;
        cmd.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
        let mut child = cmd.spawn()?;
        let ok = unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle() as HANDLE) } != 0;
        if !ok {
            let e = std::io::Error::last_os_error();
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        if !resume(child.id()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::other("процесс не проснулся в задании"));
        }
        Ok((child, job))
    }
}

#[cfg(windows)]
pub mod reg {
    //! Ключи HKCU — манифесты моста браузера (NativeMessagingHosts).

    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegGetValueW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Записать значение по умолчанию ключа HKCU\<subkey> (строка).
    pub fn set_default(subkey: &str, value: &str) -> std::io::Result<()> {
        unsafe {
            let mut k: HKEY = std::ptr::null_mut();
            let rc = RegCreateKeyExW(HKEY_CURRENT_USER, wide(subkey).as_ptr(), 0, std::ptr::null(),
                REG_OPTION_NON_VOLATILE, KEY_WRITE, std::ptr::null(), &mut k, std::ptr::null_mut());
            if rc != ERROR_SUCCESS {
                return Err(std::io::Error::from_raw_os_error(rc as i32));
            }
            let v = wide(value);
            let rc = RegSetValueExW(k, std::ptr::null(), 0, REG_SZ, v.as_ptr().cast(), (v.len() * 2) as u32);
            RegCloseKey(k);
            if rc != ERROR_SUCCESS {
                return Err(std::io::Error::from_raw_os_error(rc as i32));
            }
            Ok(())
        }
    }

    /// Значение по умолчанию ключа HKCU\<subkey>; нет ключа — `None`.
    pub fn get_default(subkey: &str) -> Option<String> {
        unsafe {
            let sk = wide(subkey);
            let mut n: u32 = 0;
            if RegGetValueW(HKEY_CURRENT_USER, sk.as_ptr(), std::ptr::null(), RRF_RT_REG_SZ,
                            std::ptr::null_mut(), std::ptr::null_mut(), &mut n) != ERROR_SUCCESS {
                return None;
            }
            let mut buf = vec![0u16; (n as usize).div_ceil(2) + 1];
            let mut n = (buf.len() * 2) as u32;
            if RegGetValueW(HKEY_CURRENT_USER, sk.as_ptr(), std::ptr::null(), RRF_RT_REG_SZ,
                            std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut n) != ERROR_SUCCESS {
                return None;
            }
            let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
            Some(String::from_utf16_lossy(&buf[..end]))
        }
    }

    /// Удалить ключ HKCU\<subkey> со всем содержимым. Нет ключа — не ошибка.
    pub fn delete(subkey: &str) -> std::io::Result<bool> {
        let rc = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(subkey).as_ptr()) };
        match rc {
            ERROR_SUCCESS => Ok(true),
            2 => Ok(false), // ERROR_FILE_NOT_FOUND
            e => Err(std::io::Error::from_raw_os_error(e as i32)),
        }
    }
}

/// «Не на этой платформе» — одной строкой и одинаково везде, чтобы
/// человек видел честный отказ, а не падение.
#[allow(dead_code)]
pub fn unsupported(what: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{}",
        crate::f2!(
            "{}: на этой ОС пока не сделано ()",
            "{}: not implemented on this OS yet",
            what
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kanal_ssh_imya_polzovatelya() {
        assert_eq!(pipe_user_suffix("anna"), "anna");
        assert_eq!(pipe_user_suffix("Анна Б"), "Анна_Б");
        assert_eq!(pipe_user_suffix(r"DOM\user"), "DOM_user");
        assert_eq!(pipe_user_suffix("a.b-c_d"), "a.b-c_d");
        assert_eq!(pipe_user_suffix("  "), "user");
        assert_eq!(pipe_user_suffix("x\"y'z"), "x_y_z");
    }

    #[test]
    fn kanal_v_ssh_config_pryamymi_kosymi() {
        assert_eq!(pipe_cfg_form(r"\\.\pipe\xfloat-ssh-agent-anna"), "//./pipe/xfloat-ssh-agent-anna");
        assert_eq!(pipe_cfg_form("/tmp/a.sock"), "/tmp/a.sock");
    }
}
