//! Буфер обмена. Наполняет ДЕМОН — секрет не пересекает сокет.
//! macOS — pbcopy/pbpaste; Linux — wl-copy (Wayland), откат на xclip (X11);
//! Windows — системные вызовы с запретом истории и облака.

#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::process::{Command, Stdio};

#[cfg(unix)]
fn pipe_in(cmd: &str, args: &[&str], text: &str) -> std::io::Result<()> {
    let mut ch = Command::new(cmd).args(args).stdin(Stdio::piped()).spawn()?;
    ch.stdin.take().expect("piped").write_all(text.as_bytes())?;
    let st = ch.wait()?;
    if !st.success() {
        return Err(std::io::Error::other(format!("{cmd}: код {st}")));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn copy(text: &str) -> std::io::Result<()> {
    pipe_in("pbcopy", &[], text)
}

#[cfg(target_os = "macos")]
pub fn paste() -> Option<Vec<u8>> {
    Command::new("pbpaste").output().ok().map(|o| o.stdout)
}

#[cfg(target_os = "linux")]
pub fn copy(text: &str) -> std::io::Result<()> {
    // Wayland первым: на нём xclip бесполезен; на X11 wl-copy честно упадёт.
    if pipe_in("wl-copy", &[], text).is_ok() {
        return Ok(());
    }
    pipe_in("xclip", &["-selection", "clipboard"], text)
}

#[cfg(target_os = "linux")]
pub fn paste() -> Option<Vec<u8>> {
    for (cmd, args) in [
        ("wl-paste", vec!["--no-newline"]),
        ("xclip", vec!["-selection", "clipboard", "-o"]),
    ] {
        if let Ok(o) = Command::new(cmd).args(&args).output() {
            if o.status.success() {
                return Some(o.stdout);
            }
        }
    }
    None
}

/// Windows: свои вызовы, а не clip.exe. clip.exe кладёт текст в историю
/// буфера (Win+V) и в облачный буфер — секрет пережил бы и очистку, и
/// саму машину. Помечаем данные тремя форматами, которые история и
/// облако обязаны уважать.
#[cfg(windows)]
pub fn copy(text: &str) -> std::io::Result<()> {
    win::copy(text)
}

#[cfg(windows)]
pub fn paste() -> Option<Vec<u8>> {
    win::paste()
}

#[cfg(windows)]
mod win {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard,
        RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Кусок глобальной памяти с данными — буфер обмена забирает его
    /// себе, освобождать после SetClipboardData нельзя.
    unsafe fn global(bytes: &[u8]) -> Option<HANDLE> {
        let h = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1));
        if h.is_null() {
            return None;
        }
        let p = GlobalLock(h) as *mut u8;
        if p.is_null() {
            return None;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
        GlobalUnlock(h);
        Some(h)
    }

    pub fn copy(text: &str) -> std::io::Result<()> {
        let utf16: Vec<u8> = wide(text).iter().flat_map(|u| u.to_le_bytes()).collect();
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            EmptyClipboard();
            let ok = match global(&utf16) {
                Some(h) => !SetClipboardData(CF_UNICODETEXT as u32, h).is_null(),
                None => false,
            };
            // Не в историю, не в облако, не наблюдателям буфера.
            for (name, val) in [
                ("ExcludeClipboardContentFromMonitorProcessing", 0u32),
                ("CanIncludeInClipboardHistory", 0u32),
                ("CanUploadToCloudClipboard", 0u32),
            ] {
                let f = RegisterClipboardFormatW(wide(name).as_ptr());
                if f != 0 {
                    if let Some(h) = global(&val.to_le_bytes()) {
                        SetClipboardData(f, h);
                    }
                }
            }
            CloseClipboard();
            if ok { Ok(()) } else { Err(std::io::Error::last_os_error()) }
        }
    }

    pub fn paste() -> Option<Vec<u8>> {
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return None;
            }
            let h = GetClipboardData(CF_UNICODETEXT as u32);
            let out = if h.is_null() {
                None
            } else {
                let p = GlobalLock(h) as *const u16;
                if p.is_null() {
                    None
                } else {
                    let mut n = 0usize;
                    while *p.add(n) != 0 {
                        n += 1;
                    }
                    let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
                    GlobalUnlock(h);
                    Some(s.into_bytes())
                }
            };
            CloseClipboard();
            out
        }
    }
}
