//! Меры против попадания секретов на диск и в чужие руки.
//!
//! Ничего не притворяется: каждая мера сообщает, применилась она или нет.
//! Молча «включённая» защита хуже отсутствующей — на неё рассчитывают.

use crate::daemon::t2;
use anyhow::{Context, Result};
use zeroize::Zeroizing;

/// Что удалось включить при старте.
pub struct Hardening {
    pub no_core: bool,
    pub mlock: bool,
}

/// Запретить дампы памяти и попробовать закрепить страницы в ОЗУ.
///
/// mlockall на macOS требует прав root и обычно не проходит у обычного
/// пользователя — это ожидаемо и не ошибка. Возвращаем честный результат,
/// а не делаем вид, что всё в порядке.
#[cfg(unix)]
pub fn apply(lock: bool) -> Hardening {
    // Ядровый дамп сохранил бы всю память процесса на диск вместе с ключами.
    let no_core = unsafe {
        let lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &lim) == 0
    };

    let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    let roomy = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim) == 0 }
        && (lim.rlim_cur == libc::RLIM_INFINITY || lim.rlim_cur >= 128 * 1024 * 1024);
    let mlock = lock
        && roomy
        && unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) == 0 };

    Hardening { no_core, mlock }
}

/// Windows: дамп службы — без кучи.
///
/// Запретить дамп целиком из самого процесса Windows не даёт: локальные
/// дампы (WER LocalDumps) включает политика машины. Но можно сказать
/// системе отчётов об ошибках не класть в дамп кучу — а секреты лежат
/// именно в ней (`WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP)`, только
/// для этого процесса, в реестр ничего не пишется). И не показывать
/// окно «программа не отвечает» с предложением отправить отчёт.
///
/// Закрепления страниц в ОЗУ здесь нет: VirtualLock работает по
/// диапазонам и в пределах квоты рабочего набора, а секреты разбросаны
/// по куче. Честно говорим «не закреплено».
#[cfg(windows)]
pub fn apply(_lock: bool) -> Hardening {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
    };
    use windows_sys::Win32::System::ErrorReporting::{WerSetFlags, WER_FAULT_REPORTING_FLAG_NOHEAP};
    let no_core = unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) >= 0
    };
    Hardening { no_core, mlock: false }
}

impl Hardening {
    pub fn report(&self) {
        if !self.no_core {
            #[cfg(windows)]
            eprintln!("предупреждение: не удалось убрать кучу из дампов памяти");
            #[cfg(unix)]
            eprintln!("предупреждение: не удалось запретить дампы памяти");
        }
        if !self.mlock {
            // macOS шифрует файл подкачки по умолчанию (vm.swapusage:
            // «(encrypted)») — незакреплённая страница уйдёт на диск
            // ШИФРОВАННОЙ. Это другой класс риска, и говорить о нём
            // надо другими словами, а не пугать одинаково.
            #[cfg(target_os = "macos")]
            {
                let swap_encrypted = std::process::Command::new("/usr/sbin/sysctl")
                    .arg("vm.swapusage")
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).contains("(encrypted)"))
                    .unwrap_or(false);
                if swap_encrypted {
                    eprintln!(
                        "заметка: страницы не закреплены в ОЗУ, но подкачка macOS \
                         шифруется системой — на диск секрет попадёт только шифрованным"
                    );
                } else {
                    eprintln!(
                        "предупреждение: страницы не закреплены в ОЗУ, и подкачка \
                         НЕ шифруется — секрет может попасть на диск открытым"
                    );
                }
            }
            #[cfg(target_os = "linux")]
            eprintln!(
                "предупреждение: страницы не закреплены в ОЗУ — RLIMIT_MEMLOCK конечен; \
                 в systemd-юните демона поможет LimitMEMLOCK=infinity (или ulimit -l unlimited); \
                 agent install-daemon новой версии ставит его сам"
            );
        }
    }
}

/// Закрыть память процесса от чужих программ ТОГО ЖЕ пользователя.
///
/// Пока Vault открыт, расшифрованные секреты лежат в памяти службы.
/// Права на сокет от этого не спасают: сосед по учётной записи не стучится
/// в сокет — он цепляется отладчиком к живому процессу и читает память
/// напрямую. Проверено на живой машине: процесс, настроенный ровно как
/// наша служба (RLIMIT_CORE=0), отдавался отладчику без единого запроса
/// прав; с этим флагом — «Operation not permitted».
///
/// Что закрывается: чтение /proc/PID/mem и maps, путь к бинарю, ptrace.
/// Что НЕ меняется: сама служба работает как работала — выдаёт секреты
/// по сокету, кладёт в буфер, печатает, ходит в браузер и в чат. Флаг
/// запрещает лезть внутрь, а не отдавать наружу.
///
/// Цена — своя же отладка: `gdb -p` и `strace -p` по живой службе без
/// root перестают работать. Запуск ПОД отладчиком (`gdb ./agent`) — нет.
///
/// Ставится ТОЛЬКО службе. Поставь мы это и клиентам, служба перестала бы
/// читать их /proc/PID/exe — а оттуда берётся строка журнала «кто
/// подключался», единственное, что осталось от белого списка на Linux.
pub fn hide_memory() -> bool {
    // PR_SET_DUMPABLE = 4. Ноль снимает признак «этот процесс можно
    // выгружать и разглядывать», и ядро перестаёт пускать к нему всех,
    // у кого нет CAP_SYS_PTRACE.
    #[cfg(target_os = "linux")]
    {
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 }
    }
    #[cfg(windows)]
    {
        win_lock_process()
    }
    // На маке отдельного флага нет: там от чужого отладчика защищает сама
    // система (для подписанного процесса без get-task-allow задача чужому
    // процессу не отдаётся). Врать про «включено» не будем.
    #[cfg(target_os = "macos")]
    {
        false
    }
}

#[cfg(windows)]
fn win_lock_process() -> bool {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        SetKernelObjectSecurity, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let Some(sid) = crate::plat::sec::my_sid() else {
        return false;
    };
    let sddl = format!("D:P(A;;0x101401;;;OW)(A;;0x101401;;;{sid})(A;;GA;;;SY)");
    let w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            return false;
        }
        let ok = SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, sd) != 0;
        LocalFree(sd);
        ok
    }
}

/// Спросить PIN, не показывая его и не пуская в аргументы командной строки.
/// Аргументы видны любому процессу через ps, поэтому секретам там не место.
pub fn ask_pin(prompt: &str) -> Result<Zeroizing<String>> {
    if let Ok(v) = std::env::var("AGENT_PIN") {
        // Для скриптов и тестов. Переменные окружения тоже не идеальны,
        // но их не видно в списке процессов у соседей.
        return Ok(Zeroizing::new(v));
    }
    let p = rpassword::prompt_password(prompt).context(t2("не удалось прочитать PIN", "could not read the PIN"))?;
    Ok(Zeroizing::new(p))
}
