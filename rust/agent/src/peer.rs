//! Кто на том конце сокета.
//!
//! Права 0600 на сокете отсекают чужих пользователей, но НЕ отсекают
//! программы, запущенные под тобой же. Поэтому спрашиваем ядро, кто пир,
//! и сверяем — это защита в глубину, а не замена правам.
//!
//! Проверка подписи процесса — следующий слой, она отсечёт и «свои»
//! программы, которым мы не доверяли.

use crate::daemon::t2;
use anyhow::{bail, Result};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use crate::plat::net::UnixStream;

pub struct Peer {
    pub uid: u32,
    pub pid: i32,
}

/// Ядро само говорит, кто на другом конце — подделать нельзя.
/// Linux: SO_PEERCRED отдаёт uid и pid одним вызовом.
#[cfg(target_os = "linux")]
pub fn of(stream: &UnixStream) -> Result<Peer> {
    let fd = stream.as_raw_fd();
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        bail!("{}", t2("не удалось узнать владельца соединения", "could not find out who owns the connection"));
    }
    Ok(Peer { uid: cred.uid, pid: cred.pid })
}

/// Ядро само говорит, кто на другом конце — подделать нельзя.
#[cfg(target_os = "macos")]
pub fn of(stream: &UnixStream) -> Result<Peer> {
    let fd = stream.as_raw_fd();

    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        bail!("{}", t2("не удалось узнать владельца соединения", "could not find out who owns the connection"));
    }

    let mut pid: libc::pid_t = 0;
    let mut plen = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            &mut pid as *mut _ as *mut libc::c_void,
            &mut plen,
        );
    }

    Ok(Peer { uid: cred.cr_uid, pid })
}

/// Windows: соединение — TCP на 127.0.0.1 с токеном из профиля (см.
/// plat::net), и знание токена уже говорит «тот же человек или
/// администратор». pid берём из таблицы TCP ядра; uid в смысле unix у
/// Windows нет — ставим 0, проверку пользователя заменяет токен плюс
/// сверка сеанса входа.
#[cfg(windows)]
pub fn of(stream: &UnixStream) -> Result<Peer> {
    let Some(pid) = crate::plat::proc::tcp_peer_pid(stream.tcp()) else {
        bail!("{}", t2("не удалось узнать владельца соединения", "could not find out who owns the connection"));
    };
    Ok(Peer { uid: 0, pid: pid as i32 })
}

#[cfg(windows)]
pub fn check(stream: &UnixStream) -> Result<Peer> {
    let p = of(stream)?;
    if !crate::plat::proc::same_session(p.pid as u32) {
        bail!("{}", t2("соединение из чужого сеанса входа, отклонено", "a connection from another logon session, refused"));
    }
    Ok(p)
}

/// Клиент именованного канала (ssh-agent на Windows). DACL канала уже
/// пускает только этого пользователя; здесь — второй слой: pid от ядра,
/// тот же сеанс входа и, если токен клиента открывается, тот же SID.
/// Не открылся токен (повышенный `ssh.exe` того же человека: его токен
/// закрыт от процесса со средним уровнем) — решает DACL, и это пишем.
#[cfg(windows)]
pub fn check_pipe(s: &crate::plat::pipe::PipeStream) -> Result<Peer> {
    let Some(pid) = s.client_pid() else {
        bail!("{}", t2("не удалось узнать владельца соединения", "could not find out who owns the connection"));
    };
    if !crate::plat::proc::same_session(pid) {
        bail!("{}", t2("соединение из чужого сеанса входа, отклонено", "a connection from another logon session, refused"));
    }
    match (crate::plat::sec::sid_of(pid), crate::plat::sec::my_sid()) {
        (Some(a), Some(b)) if a != b => {
            bail!("{}", crate::f2!("соединение от чужого пользователя ({}), отклонено", "a connection from another user ({}), refused", a));
        }
        (None, _) => eprintln!("ssh: токен клиента pid {pid} не открыть — пускает DACL канала (только этот пользователь)"),
        _ => {}
    }
    // Команды модели (xfloat_run, secret_cmd) подписи не получают: на маке
    // сокет агента закрыт им песочницей, здесь — по цепочке родителей.
    if crate::plat::proc::under_model_shell(pid) {
        bail!("{}", t2("ssh-agent xFloat не подписывает командам модели — серверы через xfloat_ssh",
                       "the xFloat ssh-agent does not sign for model commands — use xfloat_ssh for servers"));
    }
    Ok(Peer { uid: 0, pid: pid as i32 })
}

/// Отвечаем только процессам того же пользователя.
#[cfg(unix)]
pub fn check(stream: &UnixStream) -> Result<Peer> {
    let p = of(stream)?;
    let us = unsafe { libc::geteuid() };
    if p.uid != us {
        bail!("{}", crate::f2!("соединение от чужого пользователя (uid {}), отклонено", "a connection from another user (uid {}), refused", p.uid));
    }
    Ok(p)
}
