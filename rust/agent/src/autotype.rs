//! Автоввод: напечатать секрет в чужое окно вместо человека.
//!
//! Коротко: ввести можно везде, а вот УЗНАТЬ, какое окно в фокусе,
//! нельзя на Wayland. Значит окно выбирает человек, а не программа:
//! он ставит курсор в поле, мы отсчитываем секунды и печатаем.
//!
//! Условия оттуда же, и они не рекомендации, а границы:
//!
//! * печатаем СИМВОЛАМИ, а не кодами клавиш. Код клавиши — это позиция
//!   на клавиатуре: при русской раскладке `file` даёт «ашду». Ровно так
//!   в прошлой сессии уехал адрес репозитория, и ровно так шесть цифр
//!   ушли в чужое окно браузера;
//! * PIN и доказательство присутствия спрашиваются ДО печати — их
//!   спрашивает обычная выдача, через которую мы и берём значение;
//! * перед печатью человек видит отсчёт: секрет уедет туда, где фокус
//!   в этот момент, и он должен успеть понять куда;
//! * только по явному нажатию. Никакого «сам увидел поле и заполнил».
//!
//! Своего Secure Input мы НЕ включаем никогда. Он залипает, если
//! программа включила его и ушла в фон, и тогда ломаются горячие
//! клавиши у всех остальных — этим славятся как раз менеджеры паролей.

use anyhow::{bail, Result};

/// Почему печатать сейчас нельзя.
///
/// На линуксе живёт только `Unsupported` — остальные там некому
/// построить, пока автоввода нет; отсюда и `allow` на каждой системе
/// про свои варианты. Каждая причина — с ответом человеку,
/// что сделать; «не сработало» без объяснения здесь недопустимо: человек
/// смотрит в поле, где ничего не появилось, и других сведений у него нет.
pub enum Blocked {
    /// Система не даёт печатать в чужие окна вообще. На маке такого
    /// не бывает — потому и `allow`: вариант живёт ради других систем.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Unsupported,
    /// Нет разрешения «Универсальный доступ».
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    NoPermission,
    /// Приложение впереди защищает своё поле, и синтетический ввод в
    /// него не пройдёт — это защита ОС, а не наша поломка.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    SecureInput,
}

impl Blocked {
    pub fn why(&self) -> String {
        match self {
            Blocked::Unsupported => crate::daemon::t2(
                "автоввод пока только на macOS",
                "autotype works on macOS only for now",
            )
            .to_string(),
            Blocked::NoPermission => crate::daemon::t2(
                "нет разрешения «Универсальный доступ» — выдайте его службе xFloat в \
                 Настройках → Конфиденциальность и безопасность → Универсальный доступ",
                "the Accessibility permission is missing — grant it to the xFloat service in \
                 Settings → Privacy & Security → Accessibility",
            )
            .to_string(),
            Blocked::SecureInput => crate::daemon::t2(
                "окно впереди защищает ввод (Secure Input) — в такое поле система не пускает \
                 никого, кроме клавиатуры. Скопируйте и вставьте",
                "the window in front protects its input (Secure Input) — the system lets nothing \
                 but the keyboard into such a field. Copy and paste instead",
            )
            .to_string(),
        }
    }
}

/// Готовы ли печатать. `ask` — можно ли показать человеку системное
/// окно с просьбой о разрешении: спрашивать имеет право только то, что
/// человек сам нажал, а не проверка состояния в фоне.
pub fn check(ask: bool) -> Result<(), Blocked> {
    imp::check(ask)
}

/// Напечатать строку в то окно, где фокус.
///
/// Проверку делаем ЗДЕСЬ ЖЕ, а не полагаемся на вызывающего: между его
/// проверкой и печатью человек успевает переключить окно.
pub fn type_text(text: &str) -> Result<()> {
    check(false).map_err(|b| anyhow::anyhow!("{}", b.why()))?;
    if text.is_empty() {
        bail!("{}", crate::daemon::t2("печатать нечего", "there is nothing to type"));
    }
    imp::type_text(text)
}

/// Tab — перейти к следующему полю формы.
///
/// Клавиша, а не символ: `\t` в поле ввода означает не «дальше», а
/// табуляцию, и часть полей её просто съест. Поэтому здесь код клавиши —
/// единственное место, где он уместен: у Tab и Enter нет раскладки, они
/// на одном месте у всех.
pub fn tab() -> Result<()> {
    check(false).map_err(|b| anyhow::anyhow!("{}", b.why()))?;
    imp::key(imp::KEY_TAB)
}

/// Enter — отправить форму.
pub fn enter() -> Result<()> {
    check(false).map_err(|b| anyhow::anyhow!("{}", b.why()))?;
    imp::key(imp::KEY_RETURN)
}

/// Как строка ложится в события клавиатуры.
///
/// Режет здесь, а не в маковой части: тест на неё общий и гоняется на
/// обеих системах. На линуксе печатать пока некому — оттого и `allow`.
///
/// Событие несёт короткую строку: длинную часть систем обрезает молча, и
/// пароль уехал бы в поле наполовину — а человек увидел бы «введено» и
/// не понял, почему сервис ругается. Поэтому режем сами, по границам
/// символов UTF-16 (суррогатную пару разрывать нельзя — из неё выйдет
/// мусор вместо буквы).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn chunks(text: &str) -> Vec<Vec<u16>> {
    const MAX: usize = 16;
    let mut out: Vec<Vec<u16>> = Vec::new();
    let mut cur: Vec<u16> = Vec::new();
    for ch in text.chars() {
        let mut buf = [0u16; 2];
        let enc = ch.encode_utf16(&mut buf);
        if cur.len() + enc.len() > MAX {
            out.push(std::mem::take(&mut cur));
        }
        cur.extend_from_slice(enc);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{chunks, Blocked};
    use anyhow::Result;

    type CFTypeRef = *const std::ffi::c_void;
    type CFStringRef = CFTypeRef;
    type CFDictionaryRef = CFTypeRef;
    type CGEventRef = *mut std::ffi::c_void;
    type CGEventSourceRef = *mut std::ffi::c_void;

    #[link(name = "ApplicationServices", kind = "framework")]
    extern "C" {
        /// Доверена ли программа для управления чужими окнами. С
        /// параметром может показать системное окно с просьбой.
        fn AXIsProcessTrustedWithOptions(options: CFDictionaryRef) -> bool;
        static kAXTrustedCheckOptionPrompt: CFStringRef;

        fn CGEventSourceCreate(state: i32) -> CGEventSourceRef;
        fn CGEventCreateKeyboardEvent(
            source: CGEventSourceRef,
            keycode: u16,
            keydown: bool,
        ) -> CGEventRef;
        fn CGEventKeyboardSetUnicodeString(event: CGEventRef, len: usize, string: *const u16);
        fn CGEventSetFlags(event: CGEventRef, flags: u64);
        fn CGEventPost(tap: u32, event: CGEventRef);
    }

    #[link(name = "Carbon", kind = "framework")]
    extern "C" {
        /// Включена ли защита ввода кем-то в системе. Своей мы её не
        /// включаем никогда — только смотрим, не мешает ли чужая.
        fn IsSecureEventInputEnabled() -> bool;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFDictionaryCreate(
            allocator: CFTypeRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            count: isize,
            key_callbacks: CFTypeRef,
            value_callbacks: CFTypeRef,
        ) -> CFDictionaryRef;
        fn CFRelease(cf: CFTypeRef);
        static kCFBooleanTrue: CFTypeRef;
        static kCFTypeDictionaryKeyCallBacks: std::ffi::c_void;
        static kCFTypeDictionaryValueCallBacks: std::ffi::c_void;
    }

    pub(super) fn check(ask: bool) -> Result<(), Blocked> {
        let trusted = unsafe {
            if ask {
                let keys = [kAXTrustedCheckOptionPrompt];
                let values = [kCFBooleanTrue];
                let opts = CFDictionaryCreate(
                    std::ptr::null(),
                    keys.as_ptr(),
                    values.as_ptr(),
                    1,
                    &kCFTypeDictionaryKeyCallBacks as *const _ as CFTypeRef,
                    &kCFTypeDictionaryValueCallBacks as *const _ as CFTypeRef,
                );
                let r = AXIsProcessTrustedWithOptions(opts);
                CFRelease(opts);
                r
            } else {
                AXIsProcessTrustedWithOptions(std::ptr::null())
            }
        };
        if !trusted {
            return Err(Blocked::NoPermission);
        }
        if unsafe { IsSecureEventInputEnabled() } {
            return Err(Blocked::SecureInput);
        }
        Ok(())
    }

    /// Позиции клавиш на маковой клавиатуре. Tab и Enter от раскладки
    /// не зависят — потому по кодам их слать и можно.
    pub(super) const KEY_TAB: u16 = 48;
    pub(super) const KEY_RETURN: u16 = 36;

    /// Нажать и отпустить одну клавишу.
    pub(super) fn key(code: u16) -> Result<()> {
        const PRIVATE_STATE: i32 = 1;
        const HID_TAP: u32 = 0;
        unsafe {
            let src = CGEventSourceCreate(PRIVATE_STATE);
            for down in [true, false] {
                let ev = CGEventCreateKeyboardEvent(src, code, down);
                if ev.is_null() {
                    continue;
                }
                CGEventSetFlags(ev, 0);
                CGEventPost(HID_TAP, ev);
                CFRelease(ev as CFTypeRef);
            }
            if !src.is_null() {
                CFRelease(src as CFTypeRef);
            }
        }
        // Форме нужен миг, чтобы перевести фокус: без паузы следующие
        // символы уезжают в поле, которое уже теряет фокус, — половина
        // логина остаётся в одном поле, половина в другом.
        std::thread::sleep(std::time::Duration::from_millis(60));
        Ok(())
    }

    pub(super) fn type_text(text: &str) -> Result<()> {
        // Источник «частного состояния»: наши нажатия не подмешиваются к
        // настоящей клавиатуре и не оставляют залипших модификаторов.
        const PRIVATE_STATE: i32 = 1;
        // Точка вставки — та же, куда попадает настоящая клавиатура.
        const HID_TAP: u32 = 0;
        unsafe {
            let src = CGEventSourceCreate(PRIVATE_STATE);
            for part in chunks(text) {
                for down in [true, false] {
                    let ev = CGEventCreateKeyboardEvent(src, 0, down);
                    if ev.is_null() {
                        continue;
                    }
                    // Флаги гасим: человек мог всё ещё держать ту самую
                    // горячую клавишу, которой вызвал автоввод, и Cmd на
                    // букве превратил бы печать в чужую команду.
                    CGEventSetFlags(ev, 0);
                    CGEventKeyboardSetUnicodeString(ev, part.len(), part.as_ptr());
                    CGEventPost(HID_TAP, ev);
                    CFRelease(ev as CFTypeRef);
                }
                // Пауза между событиями: без неё поля с обработчиками на
                // каждый символ (маски карт, поиск на лету) теряют часть
                // ввода — они не успевают за нами.
                std::thread::sleep(std::time::Duration::from_millis(12));
            }
            if !src.is_null() {
                CFRelease(src as CFTypeRef);
            }
        }
        Ok(())
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::Blocked;
    use anyhow::Result;

    /// На Linux автоввод пока не начат: X11 — мелочь (XTEST), Wayland —
    /// отдельный заход через два портала и libei, и проверять его можно
    /// только на живом рабочем столе.
    pub(super) fn check(_ask: bool) -> Result<(), Blocked> {
        Err(Blocked::Unsupported)
    }

    pub(super) fn type_text(_text: &str) -> Result<()> {
        anyhow::bail!("{}", Blocked::Unsupported.why())
    }

    pub(super) const KEY_TAB: u16 = 0;
    pub(super) const KEY_RETURN: u16 = 0;

    pub(super) fn key(_code: u16) -> Result<()> {
        anyhow::bail!("{}", Blocked::Unsupported.why())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Длинную строку режем сами — и по границам символов: разорванная
    /// суррогатная пара дала бы в поле мусор вместо буквы.
    #[test]
    fn chunks_keep_characters_whole() {
        let text = "Пароль-с-эмодзи-🔐-и-длинным-хвостом-1234567890";
        let parts = chunks(text);
        assert!(parts.iter().all(|p| p.len() <= 16), "кусок длиннее события");
        let back = parts
            .iter()
            .map(|p| String::from_utf16(p).expect("кусок не собрался обратно"))
            .collect::<String>();
        assert_eq!(back, text, "склейка кусков должна дать исходную строку");
    }

    #[test]
    fn chunks_of_empty_is_empty() {
        assert!(chunks("").is_empty());
    }
}
