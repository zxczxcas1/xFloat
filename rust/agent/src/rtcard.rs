//! Одна сессия с Рутокеном на весь процесс — то же, чем для YubiKey
//! служит [`crate::card`].
//!
//! Разница только в том, ГДЕ живёт сессия. У PIV это соединение PC/SC
//! внутри нашего процесса; у Рутокена — процесс-помощник, потому что
//! вендорской библиотеке в адресном пространстве демона не место (см.
//! rthelper.rs). Смысл же общий: состояние «PIN проверен» живёт в
//! сессии, умирает вместе с ней и никогда не восстанавливается молча.
//!
//! Сам PIN здесь, как и у карты, не хранится нигде.

use crate::rthelper::Helper;
use anyhow::{bail, Result};
use std::sync::{Mutex, MutexGuard, OnceLock};

/// PIN не вводили вовсе.
const PIN_NEVER: &str = "PIN на этой сессии не вводился — сначала разблокируйте агент";
/// Сессия была, но помощник умер: токен вынули или библиотека упала.
const PIN_GONE: &str = "связь с токеном потеряна — вставьте токен и введите PIN снова";

static RT: OnceLock<Mutex<Option<Helper>>> = OnceLock::new();

fn cell() -> MutexGuard<'static, Option<Helper>> {
    RT.get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Открыть сессию PIN'ом. Уже открытую не переоткрываем: вход стоит
/// попытки PIN, а лишние попытки — это ровно то, чем запирают токен.
pub fn open(slot: Option<&str>, pin: &str) -> Result<String> {
    let mut g = cell();
    if let Some(h) = g.as_mut() {
        if h.alive() {
            return Ok(h.serial.clone());
        }
    }
    let h = Helper::open(slot, pin)?;
    let serial = h.serial.clone();
    *g = Some(h);
    Ok(serial)
}

/// Операция на уже открытой сессии. Помощник умер — честный отказ, а не
/// тихая попытка вслепую.
pub fn with_verified<T>(f: impl FnOnce(&mut Helper) -> Result<T>) -> Result<T> {
    let mut g = cell();
    let Some(h) = g.as_mut() else {
        bail!("{PIN_NEVER}");
    };
    if !h.alive() {
        drop(g);
        forget();
        bail!("{PIN_GONE}");
    }
    f(h)
}

/// Открыть сессию, если её нет, и выполнить операцию.
pub fn with_pin<T>(slot: Option<&str>, pin: &str, f: impl FnOnce(&mut Helper) -> Result<T>) -> Result<T> {
    open(slot, pin)?;
    with_verified(f)
}

/// Жива ли сессия НА САМОМ ДЕЛЕ — с пробой помощника. Признак, который
/// показывают человеку, обязан быть настоящим: помощник мог умереть
/// вместе с выдернутым токеном, и «открыто» пережило бы сессию.
pub fn still_verified() -> bool {
    let mut g = cell();
    let Some(h) = g.as_mut() else { return false };
    if h.alive() {
        return true;
    }
    *g = None;
    false
}

/// Проверен ли PIN — по памяти, без похода к токену.
pub fn verified() -> bool {
    cell().is_some()
}

/// То же, но не дожидаясь занятого токена: `None` — с ним идёт операция.
pub fn verified_now() -> Option<bool> {
    let g = RT.get_or_init(|| Mutex::new(None)).try_lock().ok()?;
    Some(g.is_some())
}

/// Серийник токена открытой сессии.
pub fn serial() -> Option<String> {
    cell().as_ref().map(|h| h.serial.clone())
}

/// Сменить PIN токена. Работаем по живой сессии, если она есть: тогда
/// текущий PIN уже проверен и попытка на неверном не тратится второй
/// раз. Сессии нет (мастер выдачи на чистом токене) — открываем свою.
pub fn set_pin(slot: Option<&str>, old_pin: &str, new_pin: &str) -> Result<String> {
    let mut g = cell();
    if let Some(h) = g.as_mut() {
        // Живую сессию берём, ТОЛЬКО если она про тот самый токен.
        // Мастер выдачи настраивает вторую железку, и молчаливое «ну,
        // сессия же открыта» сменило бы PIN не тому токену — причём
        // успешно, так что человек узнал бы об этом много позже.
        let ours = match slot {
            None => true,
            Some(want) => want.eq_ignore_ascii_case(&h.serial),
        };
        if ours && h.alive() {
            h.set_pin(old_pin, new_pin)?;
            return Ok(h.serial.clone());
        }
    }
    drop(g);
    let mut h = Helper::open(slot, old_pin)?;
    h.set_pin(old_pin, new_pin)?;
    Ok(h.serial.clone())
}

/// Забыть сессию: токен вынут либо агент заблокирован. Помощник при
/// этом убивается (его Drop), то есть сессия с токеном закрывается.
pub fn forget() {
    *cell() = None;
}
