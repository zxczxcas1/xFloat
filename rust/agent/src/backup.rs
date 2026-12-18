//! Резервная железка: тот же Vault на втором устройстве.
//!
//! Устройства симметричны (ARCHITECTURE §7): криптографически «главного»
//! нет, есть получатели DEK. Второе устройство получает собственный ключ
//! Vault (9D у YubiKey, пара RSA у Рутокена), обёртки ТЕХ ЖЕ двух
//! DEK под него и — по выбору — полный шифротекст (зеркало) либо только
//! обёртку. У железки-«только обёртки» на борту нечего расшифровывать:
//! украли и знают PIN — не прочитали.
//!
//! Порода железок совпадать НЕ обязана: резервом ключа может быть токен,
//! резервом токена — ключ. Семья держится на общих DEK, а не на виде
//! устройства; получатель-фраза копируется как есть, она разворачивает
//! те же DEK. Формат заголовка у каждой железки свой (v2/v3 на PIV,
//! XFR1 на PKCS#11) — потому что разные механизмы обёртки, а не потому
//! что разные Vault.
//!
//! ВАЖНО про PC/SC: Drop крейта `yubikey` отключается с ResetCard, а сброс
//! карты глобален и убил бы проверку PIN в живой сессии демона. Поэтому
//! все временные соединения здесь закрываются явно, с LeaveCard.

use crate::daemon::t2;
use crate::token::{OBJ_HEADER, SLOT_VAULT};
use crate::vault::{self, Header};
use crate::wrap;
use anyhow::{anyhow, bail, Context, Result};
use yubikey::piv;
use yubikey::{PinPolicy, Serial, TouchPolicy, YubiKey};
use zeroize::Zeroizing;

/// Временное соединение, которое НЕ сбрасывает карту при закрытии.
/// Сброс глобален для карты: он снял бы проверку PIN и у сессии демона,
/// если это соединение случайно смотрит на тот же ключ.
pub(crate) struct Gentle(Option<YubiKey>);

impl Gentle {
    pub(crate) fn get(&mut self) -> &mut YubiKey {
        self.0.as_mut().expect("соединение живо до drop")
    }
}

impl Drop for Gentle {
    fn drop(&mut self) {
        if let Some(yk) = self.0.take() {
            let _ = yk.disconnect(pcsc::Disposition::LeaveCard);
        }
    }
}

pub struct CardInfo {
    pub serial: u32,
    pub version: String,
    pub has_vault: bool,
    /// Чем закрыт ключ Vault на этой карте. Читается из заголовка, БЕЗ
    /// PIN — человеку надо видеть стойкость каждой железки, а не только
    /// той, что открыта.
    pub curve: Option<crate::wrap::Curve>,
    /// Сколько попыток PIN осталось. Читается БЕЗ траты попытки.
    pub pin_retries: Option<u8>,
    /// Код управления ещё заводской? По нему судим и обо всей тройке:
    /// мастер меняет PIN, PUK и mgmt разом. `None` — не спросили
    /// (у ключа занята сессия, лезть к нему мимо неё нельзя).
    pub mgm_factory: Option<bool>,
    /// Что лежит в слотах: ключ Vault и ключ SSH. `None` — не
    /// спрашивали (ключ занят нашей же сессией).
    pub slot_vault: Option<bool>,
    pub slot_ssh: Option<bool>,
}

pub fn list_cards(session_of: Option<u32>) -> Result<Vec<CardInfo>> {
    let mut ctx = yubikey::reader::Context::open().context("PC/SC недоступен")?;
    let mut out = Vec::new();
    for reader in ctx.iter().context(t2("перечисление считывателей", "listing the readers"))? {
        // Чужие считыватели даже не открываем: Рутокен на open() всё
        // равно откажет, а сама попытка стоит соединения с картой — и на
        // машине с четырьмя токенами это роняло проверку PIN у живой
        // сессии. Отличить их можно по имени, ничего не трогая.
        if !crate::token::is_yubikey(&reader.name()) {
            continue;
        }
        let Ok(yk) = reader.open() else { continue };
        let mut g = Gentle(Some(yk));
        let yk = g.get();
        let ours = Some(yk.serial().0) == session_of;
        let (pin_retries, mgm_factory) = if ours {
            (None, None)
        } else {
            // Ноль из этого API двусмыслен: крейт отдаёт 0 и когда
            // попытки кончились, и когда PIN на карте уже проверен (у
            // него в коде на этот счёт стоит собственный TODO). Показать
            // «0 / 3» человеку, у которого на ключе честные 3 из 3, —
            // напугать его без причины, поэтому ноль считаем «не знаем».
            // Настоящую блокировку он увидит там, где она важна: при
            // попытке воспользоваться ключом, отдельным текстом.
            let r = yk.get_pin_retries().ok().filter(|n| *n > 0);
            // Остаток — и сторожу последней попытки (card::guard): ворота
            // спрашивают ключи до разблокировки, и предупреждение «осталась
            // одна» встаёт ещё до первого неверного ввода в этой службе.
            if let Some(n) = r {
                crate::card::note_tries(yk.serial().0, Some(n));
            }
            let f = yubikey::MgmKey::from_bytes(crate::provision::DEFAULT_MGM)
                .ok()
                .map(|k| yk.authenticate(k).is_ok());
            (r, f)
        };
        // Метаданные слотов на СВОЁМ ключе тоже не трогаем: демон
        // спросит их у живой сессии, не открывая второго соединения.
        let (slot_vault, slot_ssh) = if ours {
            (None, None)
        } else {
            (Some(piv::metadata(yk, SLOT_VAULT).is_ok()),
             Some(piv::metadata(yk, crate::token::SLOT_SSH).is_ok()))
        };
        let header = yk.fetch_object(OBJ_HEADER).ok();
        out.push(CardInfo {
            serial: yk.serial().0,
            version: yk.version().to_string(),
            has_vault: header.is_some(),
            curve: header
                .as_deref()
                .and_then(|b| vault::decode_header(b).ok())
                .map(|h| h.curve),
            pin_retries,
            mgm_factory,
            slot_vault,
            slot_ssh,
        });
    }
    Ok(out)
}

/// Считыватели, за которыми стоит железка, с которой мы работать НЕ
/// умеем. Прятать их нельзя: человек видит устройство в порту, а
/// программа молчит — и он делает вывод, что она сломана.
///
/// Рутокены сюда больше не попадают: они полноценные устройства и
/// перечисляются наравне с ключами.
///
/// Карты здесь НЕ открываем — см. `is_yubikey`.
pub fn other_readers() -> Vec<String> {
    let Ok(mut ctx) = yubikey::reader::Context::open() else {
        return Vec::new();
    };
    let Ok(iter) = ctx.iter() else { return Vec::new() };
    iter.map(|r| r.name().to_string())
        .filter(|n| !crate::token::is_yubikey(n) && !crate::token::is_rutoken(n))
        .collect()
}

pub(crate) fn open_target(serial: u32) -> Result<Gentle> {
    let yk = YubiKey::open_by_serial(Serial(serial))
        .with_context(|| format!("ключ {serial} не найден — вставлен ли он"))?;
    Ok(Gentle(Some(yk)))
}

/// Что писать на второй ключ.
pub struct Plan<'a> {
    /// Оба DEK — те же, что развернула основная сессия.
    pub dek_n: &'a [u8; 32],
    pub dek_c: &'a [u8; 32],
    /// Получатель-фраза основного ключа — копируется как есть.
    pub recovery: Option<vault::Recovery>,
    /// Полный шифротекст Vault для зеркала; None — «только обёртка».
    pub blob: Option<&'a [u8]>,
    pub touch: bool,
    pub force: bool,
    /// PIN второго ключа — нужен, только если его mgmt уже не заводской
    /// (лежит в PIN-защищённом объекте).
    pub pin: Option<&'a str>,
}

/// Подготовить второй ключ: свой P-256 в 9D, обёртки тех же DEK, Vault
/// целиком или без него. Возвращает (серийник, чанков записано).
pub fn provision_target(main_serial: u32, target_serial: u32, plan: &Plan<'_>) -> Result<(u32, usize)> {
    if target_serial == main_serial {
        bail!("{}", crate::f2!("это тот же ключ {main_serial} — резервным должен быть другой", "this is the same key {main_serial} — the backup must be a different one"));
    }
    let mut g = open_target(target_serial)?;
    let yk = g.get();

    if vault::read_header(yk).is_ok() && !plan.force {
        bail!("{}", crate::f2!("на ключе {target_serial} уже есть Vault; повторить с force — старое пропадёт", "key {target_serial} already has a vault; repeat with force — the old one is gone"));
    }

    if let Some(pin) = plan.pin {
        yk.verify_pin(pin.as_bytes()).context("PIN второго ключа не принят")?;
    }
    let mgm = crate::provision::mgm_key(yk)?;
    yk.authenticate(mgm)
        .context(t2("аутентификация mgmt второго ключа (если он не заводской — нужен его PIN)", "mgmt authentication of the second key (if it is not factory — its PIN is needed)"))?;

    // Крит-слот 9D резервного ключа — ТА ЖЕ политика, что у основного
    // (`provision_on`): PIN и касание ВСЕГДА, не «однажды/кэш». Иначе
    // дыра SEC-1 оставалась бы ровно на запасных ключах, на которых и
    // держится защита от потери основного: касание кэшируется 15 c, и
    // крит-слот резерва можно было бы вычерпать без нового PIN и касания.
    // SSH-слота (9A) резерв не несёт — тихую подпись git это не задевает.
    let policy = if plan.touch { TouchPolicy::Always } else { TouchPolicy::Never };
    // Резервный ключ заводится на ПОТОЛКЕ железки, как и основной.
    let curve = crate::provision::vault_curve();
    let spki = piv::generate(
        yk,
        SLOT_VAULT,
        crate::provision::alg_of(curve),
        PinPolicy::Always,
        policy,
    )
    .context(t2("генерация ключа Vault в 9D второго ключа", "generating the vault key in 9D of the second key"))?;
    let point = spki
        .subject_public_key
        .as_bytes()
        .context("в SPKI нет открытой точки")?
        .to_vec();
    if point.len() != curve.point_len() {
        bail!("{}", crate::f2!("ожидалась несжатая точка {} байт, получено {}", "expected an uncompressed point of {} bytes, got {}", curve.point_len(), point.len()));
    }

    let (eph_point, n_nonce, n_wrapped, c_nonce, c_wrapped) =
        wrap::seal_deks(curve, &point, plan.dek_n, plan.dek_c)?;
    let h = Header {
        chunks: 0, // write_blob посчитает сам
        curve,
        eph_point,
        n_nonce,
        n_wrapped,
        c_nonce,
        c_wrapped,
        recovery: plan.recovery.clone(),
    };
    let blob = plan.blob.unwrap_or(&[]);
    let chunks = vault::write_blob(yk, blob, &h)?;
    Ok((target_serial, chunks))
}

/// Подготовить резервный РУТОКЕН: те же два DEK под его собственный
/// ключ-обёртку, Vault целиком или только обёртка.
///
/// Семья ключей от вида железки не зависит: DEK общие, получатель-фраза
/// копируется как есть. Поэтому резервом ключа может быть токен, а
/// резервом токена — ключ; спрашивать «а той же ли они породы» не о чем.
///
/// `plan.touch` здесь не при чём: у Рутокена ЭЦП 2.0 кнопки нет вовсе,
/// и присутствие подтверждается вторым каналом (ARCHITECTURE §2).
/// Молча принять «касание включено» значило бы пообещать несуществующее.
pub fn provision_rt_target(target: &str, plan: &Plan<'_>) -> Result<(String, usize)> {
    let pin = plan
        .pin
        .ok_or_else(|| anyhow!("{}", t2("нужен PIN резервного Рутокена — общего PIN с ключом у него нет",
                         "the backup token's PIN is required — it does not share a PIN with the key")))?;
    let mut h = crate::rthelper::Helper::open(Some(target), pin)?;
    let serial = h.serial.clone();
    if h.read_header().is_ok() && !plan.force {
        bail!("{}", crate::f2!("на токене {serial} уже есть Vault; повторить с force — старое пропадёт", "token {serial} already has a vault; repeat with force — the old one is gone"));
    }
    let head = crate::vault::RtHeader {
        chunks: 0,
        wrap: h.seal_deks(plan.dek_n, plan.dek_c)?,
        recovery: plan.recovery.clone(),
    };
    let chunks = h.write_vault(plan.blob.unwrap_or(&[]), &head)?;
    Ok((serial, chunks))
}

/// Прочитать Vault РЕЗЕРВНОГО ТОКЕНА его собственным путём: его PIN, его
/// ключ-обёртка, его заголовок. Возвращает Vault и критичный DEK — как и
/// у ключа, второй нужен для сверки семьи (см. [`read_target_vault`]).
pub fn read_rt_target_vault(
    target: &str,
    pin: &str,
) -> Result<(vault::Vault, Zeroizing<[u8; 32]>)> {
    let mut h = crate::rthelper::Helper::open(Some(target), pin)?;
    let head = h.read_header()?;
    if head.chunks == 0 {
        bail!("{}", crate::f2!("у токена {} только обёртка — собственного Vault нет, сливать нечего", "token {} has only the wrap — there is no vault of its own, nothing to merge", h.serial));
    }
    let (dek_n, dek_c) = h.open_deks(&head)?;
    let blob = h.read_blob(head.chunks)?;
    let v = vault::Vault::open(&dek_n, &blob)?;
    Ok((v, dek_c))
}

/// Записать сведённый Vault на резервный токен: шифруем ЕГО обычным DEK,
/// заголовок цели не меняется.
pub fn write_rt_target_vault(target: &str, pin: &str, v: &vault::Vault) -> Result<usize> {
    let mut h = crate::rthelper::Helper::open(Some(target), pin)?;
    let head = h.read_header()?;
    let (dek_n, _) = h.open_deks(&head)?;
    let mut nonce = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
    let blob = v.seal(&dek_n, &nonce)?;
    h.write_vault(&blob, &head)
}

/// Проверка резервного ТОКЕНА его собственным путём: его PIN, его
/// ключ-обёртка, Vault с него (зеркало) или из копии вне железки.
/// Возвращает (записей, зеркало ли).
pub fn verify_rt_target(target: &str, pin: &str) -> Result<(usize, bool)> {
    let mut h = crate::rthelper::Helper::open(Some(target), pin)?;
    let head = h.read_header()?;
    let (dek_n, dek_c) = h.open_deks(&head)?;
    let mirror = head.chunks > 0;
    let blob = if mirror {
        h.read_blob(head.chunks)?
    } else {
        std::fs::read(crate::recovery::backup_path())
            .context(t2("у токена только обёртка, а копии Vault вне него нет", "the token has only the wrap, and there is no copy of the vault outside it"))?
    };
    let v = vault::Vault::open(&dek_n, &blob)?;
    // Критичный DEK тоже обязан разворачиваться — иначе резерв
    // неполный; он и развернулся выше, вместе с обычным.
    drop(dek_c);
    Ok((v.records.len(), mirror))
}

/// Прочитать Vault ЦЕЛЕВОГО ключа его собственным путём (его PIN, ECDH
/// на его 9D). Для синхронизации: «место встречи — оба ключа воткнуты».
/// Ключ-«только обёртка» собственного расходящегося Vault не имеет —
/// честный отказ, сливать нечего.
///
/// Возвращает вместе с Vault КРИТИЧНЫЙ DEK цели. Он нужен вызывающему
/// не для расшифровки, а для сверки: второй слой критичных записей
/// (`sealed`, `prev_sealed`, `blob`) переносится между ключами байт в
/// байт и читается критичным DEK. Пока ключи одной семьи, DEK общий и
/// это верно. После `rekey` семьи расходятся — и слияние молча вписало бы
/// в Vault записи, которые уже никогда не открыть.
pub fn read_target_vault(
    target_serial: u32,
    pin: &str,
) -> Result<(vault::Vault, Zeroizing<[u8; 32]>)> {
    let mut g = open_target(target_serial)?;
    let yk = g.get();
    // Заголовок — публичный объект: читаем ДО PIN. Под PinPolicy::Always
    // VERIFY обязан стоять ВПЛОТНУЮ к ECDH — промежуточный GET DATA сбросил
    // бы условие PIN, и decrypt_data упал бы 6982 уже после касания.
    let h = vault::read_header(yk)?;
    if h.chunks == 0 {
        bail!("{}", crate::f2!("у ключа {target_serial} только обёртка — собственного Vault нет, сливать нечего", "key {target_serial} has only the wrap — there is no vault of its own, nothing to merge"));
    }
    yk.verify_pin(pin.as_bytes()).context("PIN второго ключа не принят")?;
    let shared = piv::decrypt_data(yk, &h.eph_point, crate::provision::alg_of(h.curve), SLOT_VAULT)
        .context("ECDH на втором ключе не прошёл — коснитесь его, если касание включено")?;
    let dek_n = wrap::open_dek(h.curve, &shared, wrap::Tier::Norm, &h.n_nonce, &h.n_wrapped)?;
    let dek_c = wrap::open_dek(h.curve, &shared, wrap::Tier::Crit, &h.c_nonce, &h.c_wrapped)?;
    let v = vault::Vault::open(&dek_n, &vault::read_blob(yk, h.chunks)?)?;
    Ok((v, dek_c))
}

/// Записать сведённый Vault на целевой ключ: шифруем ЕГО обычным DEK
/// (у резерва DEK те же, но полагаться на это нельзя — разворачиваем
/// честно через его заголовок), заголовок цели не меняется.
pub fn write_target_vault(target_serial: u32, pin: &str, v: &vault::Vault) -> Result<usize> {
    let mut g = open_target(target_serial)?;
    let yk = g.get();
    // Заголовок ДО PIN: VERIFY вплотную к ECDH (PinPolicy::Always).
    let h = vault::read_header(yk)?;
    yk.verify_pin(pin.as_bytes()).context("PIN второго ключа не принят")?;
    let shared = piv::decrypt_data(yk, &h.eph_point, crate::provision::alg_of(h.curve), SLOT_VAULT)
        .context("ECDH на втором ключе не прошёл")?;
    let dek_n = wrap::open_dek(h.curve, &shared, wrap::Tier::Norm, &h.n_nonce, &h.n_wrapped)?;

    let mut nonce = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
    let blob = v.seal(&dek_n, &nonce)?;
    let mgm = crate::provision::mgm_key(yk)?;
    yk.authenticate(mgm)
        .context(t2("аутентификация mgmt второго ключа", "mgmt authentication of the second key"))?;
    vault::write_blob(yk, &blob, &h)
}

/// Проверка резервного ключа ЕГО собственным путём: PIN второго ключа,
/// ECDH на его 9D, свой заголовок, Vault с него (зеркало) или из копии
/// вне ключа (только обёртка). Основная сессия не участвует — это и есть
/// доказательство, что резерв самодостаточен. Возвращает число записей.
pub fn verify_target(target_serial: u32, pin: &str) -> Result<(usize, bool)> {
    let mut g = open_target(target_serial)?;
    let yk = g.get();
    // Заголовок ДО PIN: VERIFY вплотную к ECDH (PinPolicy::Always).
    let h = vault::read_header(yk)?;
    yk.verify_pin(pin.as_bytes()).context("PIN второго ключа не принят")?;
    let shared = piv::decrypt_data(yk, &h.eph_point, crate::provision::alg_of(h.curve), SLOT_VAULT)
        .context("ECDH на втором ключе не прошёл — коснитесь его, если касание включено")?;
    let dek_n = wrap::open_dek(h.curve, &shared, wrap::Tier::Norm, &h.n_nonce, &h.n_wrapped)?;

    let mirror = h.chunks > 0;
    let blob = if mirror {
        vault::read_blob(yk, h.chunks)?
    } else {
        std::fs::read(crate::recovery::backup_path())
            .context(t2("у ключа только обёртка, а копии Vault вне ключа нет", "the key has only the wrap, and there is no copy of the vault outside it"))?
    };
    let v = vault::Vault::open(&dek_n, &blob)?;

    // Критичный DEK тоже обязан разворачиваться — иначе резерв неполный.
    let dek_c: Zeroizing<[u8; 32]> =
        wrap::open_dek(h.curve, &shared, wrap::Tier::Crit, &h.c_nonce, &h.c_wrapped)
            .map_err(|_| anyhow!("критичный DEK не разворачивается на втором ключе"))?;
    drop(dek_c);

    Ok((v.records.len(), mirror))
}
