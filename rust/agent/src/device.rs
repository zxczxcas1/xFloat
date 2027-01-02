//! Носитель Vault — одна работа, две железки.
//!
//! YubiKey говорит PIV, Рутокен — PKCS#11; у первого обёртка DEK
//! строится на ECDH, у второго на RSA-OAEP; у первого сессия живёт в
//! соединении PC/SC, у второго в процессе-помощнике. Всё остальное —
//! ОДНО И ТО ЖЕ: развернуть обычный DEK, расшифровать Vault, поменять,
//! зашифровать, положить обратно.
//!
//! Здесь это «одно и то же» и живёт. Вызывающий (демон, провижининг)
//! больше не знает, какая железка под ним: он просит открыть Vault и
//! сохранить Vault. Так и задумано планом фазы 7 — «реестр способностей»,
//! но абстракция написана ПОСЛЕ того, как обе железки доказаны на
//! живом стенде, а не до: иначе она была бы про воображаемое устройство.
//!
//! Чего здесь СОЗНАТЕЛЬНО нет: подписи SSH, TOTP, passkey. Это не общая
//! часть, а способности конкретной железки, и притворяться, будто они
//! одинаковы, значит врать вызывающему.

use crate::daemon::t2;
use crate::vault::{Recovery, Vault};
use crate::wrap::Tier;
use anyhow::{Context, Result};
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

/// Какая железка несёт Vault.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Yubi,
    Rt,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Yubi => "yubikey",
            Kind::Rt => "rutoken",
        }
    }
    pub fn noun(self) -> &'static str {
        match self {
            Kind::Yubi => "ключ",
            Kind::Rt => "токен",
        }
    }
    /// Может ли железка ФИЗИЧЕСКИ доказать присутствие человека.
    ///
    /// У YubiKey это кнопка: касание на развороте ключа Vault —
    /// то, чего вредонос за человека не сделает. У Рутокена ЭЦП 2.0
    /// кнопки нет ВООБЩЕ (у 2.0 Touch и 3.0 есть, но их мы пока не
    /// различаем — обещать касание там, где его может не быть, нельзя).
    /// Значит на токене критичная запись защищена ровно PIN'ом, и
    /// присутствие должен брать на себя второй канал.
    pub fn has_touch(self) -> bool {
        match self {
            Kind::Yubi => true,
            Kind::Rt => false,
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "yubikey" | "yubi" | "piv" => Some(Kind::Yubi),
            "rutoken" | "rt" | "pkcs11" => Some(Kind::Rt),
            _ => None,
        }
    }
}

/// Носитель Vault с проверенным PIN.
/// Пара ключей Vault: обычный и критичный.
pub type Deks = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

pub trait Carrier {

    /// Оба DEK (обычный, критичный).
    ///
    /// Одной операцией на устройстве, если устройство так умеет:
    /// у PIV это один ECDH (то есть одно касание), и разбивать его на два
    /// значило бы просить касание дважды.
    fn deks(&mut self) -> Result<Deks>;

    /// Шифротекст Vault: зеркало с самой железки либо копия вне её,
    /// если на железке только обёртка.
    fn blob(&mut self) -> Result<Vec<u8>>;

    /// Записать шифротекст Vault, сохранив прежний заголовок.
    fn write(&mut self, blob: &[u8]) -> Result<()>;

    /// Есть ли на железке зеркало Vault (иначе — «только обёртка»).
    fn mirror(&mut self) -> Result<bool>;

    /// Заведён ли получатель-фраза.
    fn recovery(&mut self) -> Result<Option<Recovery>>;

    /// Перевыпуск: завернуть НОВЫЕ DEK под ключ этой железки и записать
    /// Vault целиком. Заголовок пересобирается с нуля, ключ на борту
    /// (9D у PIV, пара RSA у токена) остаётся ПРЕЖНИМ — иначе рассыпались
    /// бы и уцелевшие резервы.
    fn rewrap(
        &mut self,
        v: &Vault,
        new_n: &[u8; 32],
        new_c: &[u8; 32],
        recovery: Option<Recovery>,
    ) -> Result<()>;

    /// Завести, сменить или снять получателя-фразу. Меняется ЗАГОЛОВОК;
    /// шифротекст Vault остаётся прежним — фраза разворачивает те же DEK.
    fn set_recovery(&mut self, rec: Option<Recovery>) -> Result<()>;

    /// Обычный DEK. По умолчанию — через [`Carrier::deks`]: устройству,
    /// которому дешевле взять один, стоит переопределить.
    fn dek(&mut self, tier: Tier) -> Result<Zeroizing<[u8; 32]>> {
        let (n, c) = self.deks()?;
        Ok(match tier {
            Tier::Norm => n,
            Tier::Crit => c,
        })
    }

    /// Открыть Vault и вернуть ОБА ключа.
    ///
    /// Обычным Vault расшифрован и им же запечатывается обратно.
    /// Критичный нужен разблокировке, чтобы достать с борта то, что
    /// закрыто им, — секрет присутствия (`presence_totp`). Достать его
    /// позже нельзя: проверка присутствия идёт ДО траты PIN, и лезть за
    /// ним к железке в этот момент значило бы ломать сам порядок.
    ///
    /// Лишней операции это не стоит: `deks` и так отдаёт оба одним
    /// действием — у PIV это один ECDH, то есть одно касание. Раньше
    /// критичный просто выбрасывался.
    fn open_vault(&mut self) -> Result<(Vault, Deks)> {
        let (n, c) = self.deks()?;
        let blob = self.blob()?;
        Ok((Vault::open(&n, &blob)?, (n, c)))
    }

    /// Запечатать Vault обычным DEK и положить на место.
    fn persist(&mut self, v: &Vault, dek_n: &[u8; 32]) -> Result<()> {
        let mut nonce = [0u8; 12];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
        let blob = v.seal(dek_n, &nonce)?;
        self.write(&blob)
    }
}

// —————————————————— какая железка у сессии ——————————————————

/// Железка ОТКРЫТОЙ сессии. Ставится при разблокировке и снимается
/// замком. Пока Vault заперт, «текущей» железки нет вовсе: гадать, к чему
/// относится операция, — верный способ обратиться не к тому устройству.
static CURRENT: OnceLock<Mutex<Option<Kind>>> = OnceLock::new();

fn slot() -> std::sync::MutexGuard<'static, Option<Kind>> {
    CURRENT
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

pub fn current() -> Option<Kind> {
    *slot()
}

pub fn set_current(k: Kind) {
    *slot() = Some(k);
}

/// Забыть железку сессии и закрыть обе сессии. Замок обязан гасить обе:
/// иначе, сменив железку, человек оставил бы позади живую сессию с
/// прежней — то есть замок был бы наполовину декорацией.
pub fn forget() {
    crate::vault::header_changed();
    *slot() = None;
    crate::card::forget();
    crate::rtcard::forget();
}

/// Жива ли сессия сейчас — с настоящей пробой железки.
pub fn still_verified() -> bool {
    match current() {
        Some(Kind::Yubi) => crate::card::still_verified(),
        Some(Kind::Rt) => crate::rtcard::still_verified(),
        None => false,
    }
}

pub fn preferred() -> Kind {
    current().unwrap_or_else(crate::daemon::primary_device)
}

/// Операция с PIN: сессию откроем, если её ещё нет.
pub fn with_pin<T>(pin: &str, f: impl FnOnce(&mut dyn Carrier) -> Result<T>) -> Result<T> {
    match preferred() {
        Kind::Yubi => crate::card::with_pin(pin, |yk| f(&mut Yubi(yk, Some(pin)))),
        Kind::Rt => {
            let slot = crate::daemon::primary_rt();
            crate::rtcard::with_pin(slot.as_deref(), pin, |h| f(&mut Rt(h)))
        }
    }
}

/// Операция, которой PIN не нужен, — чтение заголовка, серийник.
///
/// У ключа такая операция обходится без сессии вовсе (объекты PIV
/// публичны). У токена приватные объекты без входа не прочитать, и
/// придумывать «вход на минутку» здесь нельзя: он стоил бы попытки PIN.
/// Поэтому на токене это работает только при открытой сессии — и честно
/// отказывает, когда её нет.
pub fn with<T>(f: impl FnOnce(&mut dyn Carrier) -> Result<T>) -> Result<T> {
    match preferred() {
        Kind::Yubi => crate::card::with(|yk| f(&mut Yubi(yk, None))),
        Kind::Rt => crate::rtcard::with_verified(|h| f(&mut Rt(h))),
    }
}

/// Проверен ли PIN — по памяти, без похода к железке.
pub fn verified() -> bool {
    match preferred() {
        Kind::Yubi => crate::card::verified(),
        Kind::Rt => crate::rtcard::verified(),
    }
}

/// То же для сторожевого цикла: не ждёт, пока железка занята операцией.
/// `None` — занята, судить о проверке PIN сейчас нельзя.
pub fn verified_now() -> Option<bool> {
    match preferred() {
        Kind::Yubi => crate::card::verified_now(),
        Kind::Rt => crate::rtcard::verified_now(),
    }
}

/// Операция на открытой сессии текущей железки.
pub fn with_verified<T>(f: impl FnOnce(&mut dyn Carrier) -> Result<T>) -> Result<T> {
    match current() {
        // Сессии нет вовсе. Раньше такого случая быть не могло — железка
        // была одна и подразумевалась; теперь молчаливое «наверное,
        // YubiKey» отправило бы операцию к чужому устройству.
        None => crate::card::with_verified(|yk| f(&mut Yubi(yk, None))),
        Some(Kind::Yubi) => crate::card::with_verified(|yk| f(&mut Yubi(yk, None))),
        Some(Kind::Rt) => crate::rtcard::with_verified(|h| f(&mut Rt(h))),
    }
}

// —————————————————— YubiKey ——————————————————

/// Второе поле — PIN текущей операции, если он известен (путь `with_pin`).
/// Он нужен ECDH-развороту DEK на слоте 9D под `PinPolicy::Always`: карта
/// требует свежий VERIFY вплотную к приватной операции. На путях без PIN
/// (`with`/`with_verified`) здесь `None` — ECDH под Always тогда упрётся в
/// 6982, и устойчивая обёртка переспросит PIN окном.
pub struct Yubi<'a>(pub &'a mut yubikey::YubiKey, pub Option<&'a str>);

impl Carrier for Yubi<'_> {
    fn deks(&mut self) -> Result<Deks> {
        let h = crate::vault::read_header(self.0)?;
        let shared = crate::provision::card_ecdh(self.0, &h, self.1)?;
        Ok((
            crate::wrap::open_dek(h.curve, &shared, Tier::Norm, &h.n_nonce, &h.n_wrapped)?,
            crate::wrap::open_dek(h.curve, &shared, Tier::Crit, &h.c_nonce, &h.c_wrapped)?,
        ))
    }
    fn blob(&mut self) -> Result<Vec<u8>> {
        let h = crate::vault::read_header(self.0)?;
        crate::vault::read_payload(self.0, &h)
    }
    /// Ключ-зеркало — на карту (нужен mgmt); ключ-«только обёртка» — в
    /// копию вне ключа. Копия освежается и у зеркала, если заведён
    /// получатель-фраза: иначе восстановление вернуло бы вчерашний Vault.
    fn write(&mut self, blob: &[u8]) -> Result<()> {
        let h = crate::vault::read_header(self.0)?;
        let mgm = crate::provision::mgm_key(self.0)?;
        self.0
            .authenticate(mgm)
            .map_err(|e| anyhow::anyhow!("{}", crate::f2!("аутентификация management-ключом: {e}", "authentication with the management key: {e}")))?;
        if h.chunks == 0 {
            // «Только обёртка»: сам Vault живёт файлом вне ключа, но
            // ЗАГОЛОВОК (обёртки DEK) живёт на карте — и он может
            // меняться, например при перевыпуске ключей. Раньше здесь
            // писался только файл: перевыпуск шифровал его НОВЫМ DEK, а
            // на карте оставались СТАРЫЕ обёртки, и Vault не открывался уже
            // ничем — ни картой, ни фразой, — притом что операция
            // рапортовала успех.
            //
            // Порядок: сначала карта, потом файл. Оба несоответствия
            // одинаково фатальны, но при отказе записи на карту (частый
            // случай — вынули ключ) файл ещё не тронут, и прежнее
            // состояние цело.
            crate::vault::write_blob(self.0, &[], &h)?;
            crate::recovery::save_backup(blob)?;
        } else {
            crate::vault::write_blob(self.0, blob, &h)?;
            if h.recovery.is_some() {
                crate::recovery::save_backup(blob)?;
            }
        }
        Ok(())
    }
    fn mirror(&mut self) -> Result<bool> {
        Ok(crate::vault::read_header(self.0)?.chunks > 0)
    }
    fn recovery(&mut self) -> Result<Option<Recovery>> {
        Ok(crate::vault::read_header(self.0)?.recovery)
    }
    fn rewrap(
        &mut self,
        v: &Vault,
        new_n: &[u8; 32],
        new_c: &[u8; 32],
        recovery: Option<Recovery>,
    ) -> Result<()> {
        let h = crate::vault::read_header(self.0)?;
        // Открытая точка 9D — заворачиваем новые DEK под ТОТ ЖЕ слот.
        let meta = yubikey::piv::metadata(self.0, crate::token::SLOT_VAULT)
            .context(t2("метаданные слота 9D", "the metadata of slot 9D"))?;
        let spki = meta.public.context(t2("карта не отдала открытый ключ 9D", "the card did not return the public key of 9D"))?;
        let point = spki
            .subject_public_key
            .as_bytes()
            .context("в SPKI нет открытой точки")?
            .to_vec();
        // Перевыпуск НЕ трогает ключ в 9D, значит кривая остаётся та же.
        let (eph_point, n_nonce, n_wrapped, c_nonce, c_wrapped) =
            crate::wrap::seal_deks(h.curve, &point, new_n, new_c)?;
        let nh = crate::vault::Header {
            chunks: h.chunks,
            curve: h.curve,
            eph_point,
            n_nonce,
            n_wrapped,
            c_nonce,
            c_wrapped,
            recovery,
        };
        let mut nonce = [0u8; 12];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
        let blob = v.seal(new_n, &nonce)?;
        let mgm = crate::provision::mgm_key(self.0)?;
        self.0
            .authenticate(mgm)
            .map_err(|e| anyhow::anyhow!("{}", crate::f2!("аутентификация management-ключом: {e}", "authentication with the management key: {e}")))?;
        if nh.chunks == 0 {
            crate::vault::write_blob(self.0, &[], &nh)?;
            crate::recovery::save_backup(&blob)?;
        } else {
            crate::vault::write_blob(self.0, &blob, &nh)?;
            if nh.recovery.is_some() {
                crate::recovery::save_backup(&blob)?;
            }
        }
        Ok(())
    }
    fn set_recovery(&mut self, rec: Option<Recovery>) -> Result<()> {
        let mut h = crate::vault::read_header(self.0)?;
        h.recovery = rec;
        // Чанки не трогаем — перекладываем их как есть под новый заголовок.
        let blob = crate::vault::read_payload(self.0, &h)?;
        let mgm = crate::provision::mgm_key(self.0)?;
        self.0
            .authenticate(mgm)
            .map_err(|e| anyhow::anyhow!("{}", crate::f2!("аутентификация mgmt: {e}", "mgmt authentication: {e}")))?;
        crate::vault::write_blob(self.0, if h.chunks == 0 { &[] } else { &blob }, &h)?;
        crate::recovery::save_backup(&blob)?;
        Ok(())
    }
}

// —————————————————— Рутокен ——————————————————

pub struct Rt<'a>(pub &'a mut crate::rthelper::Helper);

impl Carrier for Rt<'_> {
    fn deks(&mut self) -> Result<Deks> {
        let h = self.0.read_header()?;
        self.0.open_deks(&h)
    }
    fn blob(&mut self) -> Result<Vec<u8>> {
        let h = self.0.read_header()?;
        if h.chunks > 0 {
            return self.0.read_blob(h.chunks);
        }
        std::fs::read(crate::recovery::backup_path())
            .context(t2("на токене только обёртка, а копии Vault вне токена нет", "the token has only the wrap, and there is no copy of the vault outside the token"))
    }
    /// То же, что у ключа, и порядок тот же: сперва железка, потом файл.
    fn write(&mut self, blob: &[u8]) -> Result<()> {
        let h = self.0.read_header()?;
        if h.chunks == 0 {
            self.0.write_vault(&[], &h)?;
            crate::recovery::save_backup(blob)?;
        } else {
            self.0.write_vault(blob, &h)?;
            if h.recovery.is_some() {
                crate::recovery::save_backup(blob)?;
            }
        }
        Ok(())
    }
    fn mirror(&mut self) -> Result<bool> {
        Ok(self.0.read_header()?.chunks > 0)
    }
    fn recovery(&mut self) -> Result<Option<Recovery>> {
        Ok(self.0.read_header()?.recovery)
    }
    fn rewrap(
        &mut self,
        v: &Vault,
        new_n: &[u8; 32],
        new_c: &[u8; 32],
        recovery: Option<Recovery>,
    ) -> Result<()> {
        let old = self.0.read_header()?;
        // Перевыпуск заодно переводит токен на сильнейшую обёртку: DEK
        // всё равно новые, терять нечего.
        let nh = crate::vault::RtHeader {
            chunks: old.chunks,
            wrap: self.0.seal_deks(new_n, new_c)?,
            recovery,
        };
        let mut nonce = [0u8; 12];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
        let blob = v.seal(new_n, &nonce)?;
        if nh.chunks == 0 {
            self.0.write_vault(&[], &nh)?;
            crate::recovery::save_backup(&blob)?;
        } else {
            self.0.write_vault(&blob, &nh)?;
            if nh.recovery.is_some() {
                crate::recovery::save_backup(&blob)?;
            }
        }
        Ok(())
    }
    fn set_recovery(&mut self, rec: Option<Recovery>) -> Result<()> {
        let mut h = self.0.read_header()?;
        let blob = self.blob()?;
        h.recovery = rec;
        self.0.write_vault(if h.chunks == 0 { &[] } else { &blob }, &h)?;
        crate::recovery::save_backup(&blob)?;
        Ok(())
    }
}
