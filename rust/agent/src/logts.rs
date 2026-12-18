//! Время в журнале службы.
//!
//! Служба пишет в stdout/stderr, а их перенаправляет в `daemon.log`
//! launchd (Mac) или сторож `xfloat-agentw` (Windows). Без времени в
//! строках журнал не сопоставить ни с журналом событий системы, ни с
//! рассказом человека «в два часа всё встало» — об этом попросил Пётр,
//! разбирая утечку дескрипторов на Windows.
//!
//! Как: свои stdout и stderr подменяем трубой, а поток внутри службы
//! читает её построчно и дописывает в прежний файл с меткой времени.
//! Поток живёт в том же процессе, поэтому «сторож умер — служба упала
//! на записи в оборванную трубу» здесь случиться не может.
//!
//! На Linux не включаем: там журнал ведёт systemd, и время в нём уже есть.
//! В терминале — тоже: человек и так видит, когда что напечаталось.

/// Включить метки времени. Вызывать один раз, в начале службы.
pub fn install() {
    #[cfg(any(target_os = "macos", windows))]
    imp::install();
}

/// «2026-12-17 14:03:05» — местное время.
#[cfg(any(target_os = "macos", windows))]
fn now() -> String {
    #[cfg(unix)]
    {
        let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
        unsafe { libc::gettimeofday(&mut tv, std::ptr::null_mut()) };
        let t = tv.tv_sec as libc::time_t;
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        unsafe { libc::localtime_r(&t, &mut tm) };
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }
    #[cfg(windows)]
    {
        let mut st: windows_sys::Win32::Foundation::SYSTEMTIME = unsafe { std::mem::zeroed() };
        unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut st) };
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        )
    }
}

/// Прежний вывод (файл журнала): в него пишет поток-переписчик и, мимо
/// трубы, обработчик паники.
#[cfg(any(target_os = "macos", windows))]
static OUT: std::sync::OnceLock<std::sync::Mutex<std::fs::File>> = std::sync::OnceLock::new();

#[cfg(any(target_os = "macos", windows))]
fn write_out(bytes: &[u8]) {
    use std::io::Write;
    if let Some(m) = OUT.get() {
        let mut f = m.lock().unwrap_or_else(|e| e.into_inner());
        let _ = f.write_all(bytes);
    }
}

/// Переписывать строки из трубы в файл, ставя время в начало каждой.
#[cfg(any(target_os = "macos", windows))]
fn start(r: std::fs::File, w: std::fs::File) {
    let _ = OUT.set(std::sync::Mutex::new(w));
    // Паника — последнее, что служба скажет перед смертью, и самое
    // нужное в журнале. Через трубу она могла не успеть: процесс умирает
    // раньше, чем поток её перепишет. Поэтому — прямо в файл.
    std::panic::set_hook(Box::new(|info| {
        let th = std::thread::current();
        let name = th.name().unwrap_or("?");
        write_out(format!("{} паника в потоке «{name}»: {info}\n", now()).as_bytes());
    }));
    let _ = std::thread::Builder::new()
        .name("log-stamp".into())
        .spawn(move || pump(r));
}

#[cfg(any(target_os = "macos", windows))]
fn pump(r: std::fs::File) {
    use std::io::{BufRead, BufReader};
    let mut r = BufReader::new(r);
    let mut line = Vec::new();
    loop {
        line.clear();
        match r.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let mut out = format!("{} ", now()).into_bytes();
        out.extend_from_slice(&line);
        if !out.ends_with(b"\n") {
            out.push(b'\n');
        }
        write_out(&out);
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::os::fd::FromRawFd;

    static READ_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

    extern "C" fn drain() {
        let fd = READ_FD.load(std::sync::atomic::Ordering::Relaxed);
        if fd < 0 {
            return;
        }
        // Rust сбрасывает свой буфер stdout раньше atexit не всегда.
        use std::io::Write;
        let _ = std::io::stdout().flush();
        for _ in 0..30 {
            let mut n: libc::c_int = 0;
            if unsafe { libc::ioctl(fd, libc::FIONREAD, &mut n) } != 0 || n == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // Последнюю строку поток мог прочитать, но ещё не записать.
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    pub fn install() {
        unsafe {
            if libc::isatty(1) == 1 {
                return;
            }
            let mut fds = [0i32; 2];
            if libc::pipe(fds.as_mut_ptr()) != 0 {
                return;
            }
            let out = libc::dup(1);
            if out < 0 {
                libc::close(fds[0]);
                libc::close(fds[1]);
                return;
            }
            // Дочерним программам (ssh, помощники) ни чтение трубы, ни
            // сам файл журнала не нужны.
            libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(out, libc::F_SETFD, libc::FD_CLOEXEC);
            if libc::dup2(fds[1], 1) < 0 || libc::dup2(fds[1], 2) < 0 {
                // Не вышло — возвращаем как было и живём без меток.
                libc::dup2(out, 1);
                libc::dup2(out, 2);
                libc::close(fds[0]);
                libc::close(fds[1]);
                libc::close(out);
                return;
            }
            libc::close(fds[1]);
            // Выход службы (`process::exit`): дать потоку дописать хвост,
            // иначе последние строки — обычно причина выхода — пропали бы.
            READ_FD.store(fds[0], std::sync::atomic::Ordering::Relaxed);
            libc::atexit(drain);
            let r = std::fs::File::from_raw_fd(fds[0]);
            let w = std::fs::File::from_raw_fd(out);
            super::start(r, w);
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Console::{
        GetStdHandle, SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;

    pub fn install() {
        unsafe {
            let out: HANDLE = GetStdHandle(STD_OUTPUT_HANDLE);
            // Нет вывода (запуск без сторожа) или это консоль — не трогаем.
            if out.is_null() || out == INVALID_HANDLE_VALUE {
                return;
            }
            let mut mode = 0u32;
            if windows_sys::Win32::System::Console::GetConsoleMode(out, &mut mode) != 0 {
                return;
            }
            let (mut r, mut w): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
            if CreatePipe(&mut r, &mut w, std::ptr::null(), 64 * 1024) == 0 {
                return;
            }
            // Rust берёт описатель вывода у системы на каждой записи, так
            // что println!/eprintln! сразу пойдут в трубу.
            if SetStdHandle(STD_OUTPUT_HANDLE, w) == 0 {
                windows_sys::Win32::Foundation::CloseHandle(r);
                windows_sys::Win32::Foundation::CloseHandle(w);
                return;
            }
            SetStdHandle(STD_ERROR_HANDLE, w);
            let rf = std::fs::File::from_raw_handle(r as _);
            let wf = std::fs::File::from_raw_handle(out as _);
            super::start(rf, wf);
        }
    }
}
