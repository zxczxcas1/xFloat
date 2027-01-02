//! Одна сессия с картой на весь процесс.
//!
//! Зачем: состояние «PIN проверен» живёт в PC/SC-соединении, а не на карте.
//! Крейт при уничтожении хендла отключается с ResetCard, и проверка PIN
//! пропадает. Раньше каждая операция открывала карту заново — это было
//! терпимо, пока PIN спрашивали на каждую команду.
//!
//! ssh-agent так не может: подпись нужна молча, посреди `git push`, а PIN
//! в памяти мы держать не хотим. Поэтому соединение живёт, пока живёт
//! разблокировка, и подпись опирается на PIN, введённый при `unlock`.
//! Вынули ключ — сессию забываем, и следующая подпись честно отказывает.

use anyhow::{bail, Context, Result};
use std::sync::{Mutex, MutexGuard, OnceLock};
use yubikey::YubiKey;

struct Session {
    yk: YubiKey,
    /// PIN проверен в ЭТОМ соединении. Сам PIN не сохраняем нигде.
    pin_ok: bool,
    /// PIN был проверен, но соединение забрал чужой процесс. Отличать
    /// это от «PIN не вводился вовсе» обязательно: человеку, который PIN
    /// вводил, второе — неправда, и оно не подсказывает, что делать.
    pin_lost: bool,
    /// Когда связь последний раз проверяли обращением к карте.
    seen: Option<std::time::Instant>,
}

/// Как часто признак «связь жива» проверяется самим ключом. Состояние
/// спрашивают окно и расширение раз в секунду-полторы, и каждый вопрос
/// доходил до карты: ключ мигал круглые сутки. Операции проверяют связь
/// сами, поэтому опоздание признака ничего не открывает и не ломает.
const PROBE_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Пора ли снова спросить сам ключ.
fn probe_due(seen: Option<std::time::Instant>) -> bool {
    seen.is_none_or(|t| t.elapsed() >= PROBE_EVERY)
}

/// PIN не вводили вовсе — надо разблокировать агент.
const PIN_NEVER: &str = "PIN на этой сессии не вводился — сначала разблокируйте агент";
/// PIN вводили, но соединение с картой забрал чужой процесс.
const PIN_LOST: &str = "связь с ключом забрал другой процесс — введите PIN снова";
/// Ключ вынимали: прежнее соединение мертво, попытка PIN не тратилась.
const PIN_GONE: &str = "ключ вынимали — соединение потеряно. Повторите: попытка не потрачена";

static CARD: OnceLock<Mutex<Option<Session>>> = OnceLock::new();

fn cell() -> MutexGuard<'static, Option<Session>> {
    CARD.get_or_init(|| Mutex::new(None))
        .lock()
        // Паника в чужом потоке не повод терять карту: состояние здесь —
        // просто соединение, инвариантов, которые она могла порвать, нет.
        .unwrap_or_else(|e| e.into_inner())
}

fn opened(slot: &mut Option<Session>) -> Result<&mut Session> {
    if let Some(s) = slot.as_ref() {
        if !s.pin_ok {
            if let Some(want) = crate::token::primary_serial() {
                if s.yk.serial().0 != want
                    && crate::token::serials_in_ports().contains(&want)
                {
                    *slot = None;
                }
            }
        }
    }
    if slot.is_none() {
        // Единая точка открытия — она же уважает AGENT_SERIAL и внятно
        // сообщает про «несколько ключей в портах» (см. token::open).
        let yk = crate::token::open()?;
        *slot = Some(Session { yk, pin_ok: false, pin_lost: false, seen: None });
    }
    Ok(slot.as_mut().expect("только что положили"))
}

/// Стороннее приложение (ykman, менеджер карт ОС) может забрать карту —
/// наш хендл становится нерабочим, хотя ключ в порту. Тогда ЛЮБАЯ операция
/// падала с чужой по смыслу ошибкой: «нет заголовка — ключ не подготовлен»,
/// и человек делал единственный возможный вывод — Vault погиб.
///
/// Проверяем связь ТОЛЬКО на пути ошибки: в счастливом пути лишних APDU не
/// платим. Если переподключение удалось — значит связь и была причиной;
/// говорим это прямо и просим повторить. Проверку PIN не наследуем: карту
/// в это время трогал кто-то ещё, и молча продолжать было бы нечестно.
/// Сама операция НЕ повторяется автоматически — у неё могли быть побочные
/// действия, и вслепую делать их дважды опаснее, чем попросить человека.
/// Была ли связь потеряна — и восстановлена ли она.
///
/// Одного успешного reconnect мало: он проходит и на ЖИВОЙ сессии,
/// поэтому по нему одному мы подменяли бы настоящую ошибку операции
/// рассказом про связь — хуже, чем молчать. Признак тройной: проба не
/// прошла, переподключение помогло, и после него проба прошла. Только
/// это значит «виновата была связь».
///
/// Проба — чтение объекта заголовка: на живой карте оно проходит всегда
/// и ничего не меняет. На ключе без Vault она не пройдёт, и тогда мы
/// честно скажем «нет», а вызывающий вернёт исходную ошибку — это верно,
/// там и правда «ключ не подготовлен».
/// Что со связью: цела, была потеряна и восстановлена, или мертва.
///
/// Третий случай — не выдумка: ключ ВЫНУЛИ и вставили обратно, и старое
/// соединение указывает в никуда. Раньше он сливался со вторым и наружу
/// шло «PIN не принят» — на верном PIN, при нетронутом счётчике попыток.
enum Link {
    Alive,
    Recovered,
    Dead,
}

fn link_state(s: &mut Session) -> Link {
    if s.yk.fetch_object(crate::token::OBJ_HEADER).is_ok() {
        return Link::Alive; // связь цела — причина в самой операции
    }
    if s.yk.reconnect().is_err() {
        return Link::Dead;
    }
    if s.yk.fetch_object(crate::token::OBJ_HEADER).is_err() {
        return Link::Dead;
    }
    // Новое соединение — своё состояние PIN, и оно пустое.
    s.pin_lost = s.pin_ok;
    s.pin_ok = false;
    Link::Recovered
}

fn link_recovered(s: &mut Session) -> bool {
    matches!(link_state(s), Link::Recovered)
}

fn explain_if_link_lost(s: &mut Session, e: anyhow::Error) -> anyhow::Error {
    if !link_recovered(s) {
        return e;
    }
    anyhow::anyhow!(
        "связь с ключом была потеряна — её мог забрать другой процесс \
         (ykman, менеджер карт). Соединение восстановлено: повторите \
         операцию, при необходимости введите PIN заново. Vault цел."
    )
}

/// Когда карта последний раз отвергла PIN (секунды эпохи). Окно сверяет
/// это с моментом, когда подставило PIN из Touch ID: копия устарела —
/// её надо выбросить сразу, а не жечь ею попытки (их всего три).
pub static PIN_FAIL_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn note_pin_fail() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    PIN_FAIL_AT.store(now, std::sync::atomic::Ordering::Relaxed);
}

// ───────── последняя попытка PIN: только с явного согласия в окне ─────────
//
// Остаток попыток служба узнаёт из ответов самой карты (неверный PIN
// говорит, сколько осталось) и из перечисления ключей на воротах. Отдельно
// спрашивать карту нельзя: `get_pin_retries` делает re-select апплета и
// гасит проверку PIN у живой сессии (см. backup::list_cards).
//
// Когда осталась ОДНА попытка, PIN к карте не несём, пока человек в окне
// xFloat явно не согласился её потратить (`gate::may_submit_pin`). Тогда
// третий неверный PIN не случится сам собой — ни от устаревшей копии под
// Touch ID, ни от PIN доступа ИИ, ни от системного диалога.

/// Последний известный остаток попыток по серийнику ключа. Нет записи —
/// не знаем (или PIN только что принят и счётчик полон).
static TRIES: Mutex<std::collections::BTreeMap<u32, u8>> = Mutex::new(std::collections::BTreeMap::new());

thread_local! {
    /// Человек в окне согласился потратить последнюю попытку — на время
    /// ТЕКУЩЕГО запроса (поток на соединение). Ставит служба: из запроса
    /// окна (`last_try`) или из ответа окна на запрос PIN.
    static LAST_TRY_OK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Отказ без похода к карте. Образец для errcode: «последняя попытка PIN».
pub const PIN_LAST_TRY: &str = "на ключе осталась последняя попытка PIN — неверный ввод запрёт его. \
Введите PIN в окне xFloat и подтвердите последнюю попытку";
const PIN_LAST_TRY_EN: &str = "only one PIN attempt is left on the key — a wrong entry will block it. \
Enter the PIN in the xFloat window and confirm the last attempt";

/// Запомнить остаток (None — забыть: PIN принят, счётчик полон).
pub fn note_tries(serial: u32, tries: Option<u8>) {
    let mut m = TRIES.lock().unwrap_or_else(|e| e.into_inner());
    match tries {
        Some(n) => { m.insert(serial, n); }
        None => { m.remove(&serial); }
    }
}

/// Последний известный остаток попыток ключа.
pub fn tries_left(serial: u32) -> Option<u8> {
    TRIES.lock().unwrap_or_else(|e| e.into_inner()).get(&serial).copied()
}

/// Есть ли ключ, у которого осталась одна попытка: окно предупреждает и
/// не зовёт Touch ID само.
pub fn any_last_try() -> bool {
    TRIES.lock().unwrap_or_else(|e| e.into_inner()).values().any(|n| *n == 1)
}

/// Согласие человека на последнюю попытку — на текущий запрос.
pub fn allow_last_try(on: bool) {
    LAST_TRY_OK.with(|c| c.set(on));
}

/// Пустить ли PIN к этой карте. Отказ — без единого APDU.
pub fn guard(serial: u32) -> Result<()> {
    let ok = LAST_TRY_OK.with(|c| c.get());
    if !crate::gate::may_submit_pin(tries_left(serial), ok) {
        bail!("{}", crate::daemon::t2(PIN_LAST_TRY, PIN_LAST_TRY_EN));
    }
    Ok(())
}

/// VERIFY с учётом остатка: ответ карты обновляет счётчик.
pub fn verify_counted(yk: &mut YubiKey, pin: &[u8]) -> std::result::Result<(), yubikey::Error> {
    let serial = yk.serial().0;
    let r = yk.verify_pin(pin);
    match &r {
        Ok(()) => note_tries(serial, None),
        Err(yubikey::Error::WrongPin { tries }) => note_tries(serial, Some(*tries)),
        Err(yubikey::Error::PinLocked) => note_tries(serial, Some(0)),
        Err(_) => {}
    }
    r
}


/// Операция, которой PIN не нужен: чтение объектов, метаданные, серийник.
pub fn with<T>(f: impl FnOnce(&mut YubiKey) -> Result<T>) -> Result<T> {
    let mut g = cell();
    let s = opened(&mut g)?;
    match f(&mut s.yk) {
        Ok(v) => Ok(v),
        Err(e) => Err(explain_if_link_lost(s, e)),
    }
}

/// Операция с PIN. Повторно карту не дёргаем: политика слотов — PIN Once,
/// одной проверки на соединение достаточно.
pub fn with_pin<T>(pin: &str, f: impl FnOnce(&mut YubiKey) -> Result<T>) -> Result<T> {
    let mut g = cell();
    let s = opened(&mut g)?;
    if !s.pin_ok {
        guard(s.yk.serial().0)?;
        let first = verify_counted(&mut s.yk, pin.as_bytes());
        if first.is_err() {
            match link_state(s) {
                // Связь цела — значит PIN и правда не тот, отдаём как есть.
                Link::Alive => {
                    note_pin_fail();
                    first.context("PIN не принят")?
                }
                // Связь была потеряна, но восстановлена: до карты попытка
                // не дошла, счётчик не тронут. Повторяем САМИ — просить
                // человека ввести PIN заново из-за чужого процесса значит
                // перекладывать на него нашу проблему, а лишний ввод
                // здесь и есть источник блокировок.
                Link::Recovered => {
                    guard(s.yk.serial().0)?;
                    verify_counted(&mut s.yk, pin.as_bytes()).context("PIN не принят")?;
                }
                // Соединения больше нет вовсе: ключ вынимали. Старое
                // указывает в никуда, и чинить его нечем — забываем, чтобы
                // следующая попытка открыла карту заново. Говорить тут
                // «PIN не принят» — прямая ложь: попытка не тратилась.
                Link::Dead => {
                    drop(g);
                    forget();
                    bail!("{PIN_GONE}");
                }
            }
        }
        s.pin_ok = true;
        s.pin_lost = false;
    }
    match f(&mut s.yk) {
        Ok(v) => Ok(v),
        Err(e) => Err(explain_if_link_lost(s, e)),
    }
}

/// Операция с PIN там, где спросить его неоткуда — подпись для ssh-agent.
/// Опирается на PIN, введённый при разблокировке. Не введён — отказ,
/// а не тихая попытка вслепую.
pub fn with_verified<T>(f: impl FnOnce(&mut YubiKey) -> Result<T>) -> Result<T> {
    let mut g = cell();
    let s = opened(&mut g)?;
    if !s.pin_ok {
        bail!("{}", if s.pin_lost { PIN_LOST } else { PIN_NEVER });
    }
    // Память могла устареть: карту мог забрать чужой процесс уже ПОСЛЕ
    // ввода PIN. Подписывать вслепую нельзя, а сказать «PIN не вводился»
    // человеку, который его вводил, — значит соврать о причине.
    if s.yk.fetch_object(crate::token::OBJ_HEADER).is_err() {
        let _ = s.yk.reconnect();
        s.pin_lost = true;
        s.pin_ok = false;
        bail!("{PIN_LOST}");
    }
    match f(&mut s.yk) {
        Ok(v) => Ok(v),
        Err(e) => Err(explain_if_link_lost(s, e)),
    }
}

/// Проверен ли PIN в текущем соединении — ПО ПАМЯТИ, без похода к карте.
/// Для решений внутри операции этого достаточно: если память врёт, сама
/// операция тут же и упрётся.
pub fn verified() -> bool {
    matches!(&*cell(), Some(s) if s.pin_ok)
}

/// То же, но не дожидаясь занятой карты: `None` — с картой прямо сейчас
/// идёт операция (сторожевой цикл на ней стоять не должен).
pub fn verified_now() -> Option<bool> {
    let g = CARD.get_or_init(|| Mutex::new(None)).try_lock().ok()?;
    Some(matches!(&*g, Some(s) if s.pin_ok))
}

/// То же, но с настоящей пробой карты — для признака, который показывают
/// человеку.
///
/// `verified()` отвечает последним, что мы знали. Когда карту забирает
/// чужой процесс, узнать об этом можно только на ошибке — и до первой
/// ошибки признак «открыто» переживает соединение, к которому относится.
/// Признак, который врёт ровно тогда, когда он важен, хуже отсутствующего,
/// поэтому здесь платим обращением к карте — не чаще [`PROBE_EVERY`].
///
/// Проба не прошла — соединение больше не наше, и «PIN проверен» мы
/// утверждать не вправе, что бы ни было причиной. Переподключаемся сразу,
/// чтобы следующая операция не спотыкалась; проверку PIN новое соединение
/// НЕ наследует.
pub fn still_verified() -> bool {
    let mut g = cell();
    let Some(s) = g.as_mut() else { return false };
    if !s.pin_ok {
        return false;
    }
    if !probe_due(s.seen) {
        return true;
    }
    if s.yk.fetch_object(crate::token::OBJ_HEADER).is_ok() {
        s.seen = Some(std::time::Instant::now());
        return true;
    }
    s.seen = None;
    let _ = s.yk.reconnect();
    s.pin_lost = true;
    s.pin_ok = false;
    false
}

/// Забыть соединение: ключ вынут либо агент заблокирован.
pub fn forget() {
    *cell() = None;
}

#[cfg(test)]
mod tests {
    #[test]
    fn svyaz_proveryaem_ne_chashche_polminuty() {
        use std::time::{Duration, Instant};
        assert!(super::probe_due(None));
        assert!(!super::probe_due(Some(Instant::now())));
        if let Some(old) = Instant::now().checked_sub(super::PROBE_EVERY + Duration::from_secs(1)) {
            assert!(super::probe_due(Some(old)));
        }
    }
}
