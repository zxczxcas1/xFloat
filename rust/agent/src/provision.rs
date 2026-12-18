//! Провижининг, разблокировка и выдача секретов.
//!
//! Провижининг сам по себе ключ НЕ стирает: слот Vault и так пуст.
//! Но у выдачи ключа человеку есть отдельный шаг — [`wipe_card`], полный
//! сброс PIV. Он нужен там, где текущий PIN неизвестен: угадывать его
//! нельзя (три ошибки запирают ключ), а спрашивать бессмысленно, если
//! ключ чужой, забытый или достался «по наследству». Сброс — единственная
//! отправная точка, которая не зависит от догадок.

use crate::daemon::t2;
use crate::card;
use crate::device::{Carrier, Kind};
use crate::token::{SLOT_SSH, SLOT_VAULT};
use crate::vault::{self, Header, Record, Sealed, Vault};
use crate::wrap::{self, Tier};
use anyhow::{bail, Context, Result};
use rand::RngCore;
use yubikey::piv::{self, AlgorithmId};
use yubikey::{MgmKey, PinPolicy, TouchPolicy, YubiKey};
use zeroize::Zeroizing;

/// Заводские значения PIV. Публично документированы, секретом не являются.
const DEFAULT_PIN: &[u8] = b"123456";
pub(crate) const DEFAULT_MGM: [u8; 24] =
    [1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8];

/// Кривая для НОВЫХ ключей — потолок YubiKey для этой задачи: 192 бита
/// против 128 у P-256. Проверено на живом железе (`agent ecdh-probe`) на
/// прошивке 5.4.3: карта заводит ключ и считает согласование, результат
/// сходится с хостовым байт в байт.
///
/// Эллиптика безопасна на всех прошивках: в слоте Vault мы делаем
/// ECDH, а EUCLEAK (YSA-2024-03) затрагивает только ECDSA-подпись.
pub(crate) const VAULT_CURVE: wrap::Curve = wrap::Curve::P384;

/// Кривая для новых ключей. По умолчанию потолок; `AGENT_VAULT_CURVE=p256`
/// оставлен для стенда — им проверяют, что ключ, заведённый прежней
/// сборкой, продолжает открываться и усиливается на месте.
pub(crate) fn vault_curve() -> wrap::Curve {
    match std::env::var("AGENT_VAULT_CURVE").ok().as_deref() {
        Some("p256") | Some("P-256") => wrap::Curve::P256,
        _ => VAULT_CURVE,
    }
}

/// Усилить обёртку ключа Vault: перевести ключ в 9D на сильнейшую
/// кривую, СОХРАНИВ ключи Vault.
///
/// Почему это безопасно для всего остального: DEK не меняются, значит
/// резервные железки, копия вне ключа и резервный код продолжают
/// работать без единой правки — у каждого получателя своя обёртка ТЕХ
/// ЖЕ ключей. Меняется ровно одно: чем закрыт ключ Vault НА ЭТОЙ
/// железке.
///
/// Политику касания и PIN снимаем со старого ключа и переносим на
/// новый: молча выключить касание при «усилении защиты» — обмануть.
pub fn upgrade_wrap(pin: &str) -> Result<(String, String, u16)> {
    match crate::device::preferred() {
        Kind::Yubi => {
            let (was, now) = upgrade_curve(pin)?;
            Ok((was.name().to_string(), now.name().to_string(), now.bits()))
        }
        Kind::Rt => upgrade_rt(pin),
    }
}

/// То же для токена: RSA-обёртку меняем на ГОСТ-согласование. Ключи
/// Vault не трогаем — значит резервы, копия вне токена и резервный код
/// продолжают работать, ровно как у ключа.
fn upgrade_rt(pin: &str) -> Result<(String, String, u16)> {
    let slot = crate::daemon::primary_rt();
    crate::rtcard::with_pin(slot.as_deref(), pin, |h| {
        let head = h.read_header()?;
        if head.wrap.at_ceiling() {
            bail!("{}", crate::f2!("обёртка уже на {} — усиливать нечего", "the wrap is already at {} — nothing to strengthen", head.wrap.name()));
        }
        let was = head.wrap.name().to_string();
        // Ключи Vault берём ДО того, как трогаем заголовок.
        let (dek_n, dek_c) = h.open_deks(&head)?;
        let blob = if head.chunks > 0 {
            h.read_blob(head.chunks)?
        } else {
            std::fs::read(crate::recovery::backup_path())
                .context(t2("у токена только обёртка, а копии Vault вне него нет", "the token has only the wrap, and there is no copy of the vault outside it"))?
        };
        // Vault обязан открыться ДО перехода: иначе мы заменим
        // единственное, чем он открывается, ради содержимого, которого,
        // может быть, и нет.
        let v = Vault::open(&dek_n, &blob)?;
        let n = v.records.len();
        drop(v);

        let nh = crate::vault::RtHeader {
            chunks: head.chunks,
            wrap: h.seal_deks(&dek_n, &dek_c)?,
            recovery: head.recovery.clone(),
        };
        h.write_vault(if head.chunks == 0 { &[] } else { &blob }, &nh)?;
        let now = nh.wrap.name().to_string();
        let bits = nh.wrap.bits();
        println!("обёртка усилена: {was} → {now} · записей {n}");
        Ok((was, now, bits))
    })
}

fn upgrade_curve(pin: &str) -> Result<(wrap::Curve, wrap::Curve)> {
    let want = vault_curve();
    card::with_pin(pin, |yk| {
        let h = vault::read_header(yk)?;
        if h.curve == want {
            bail!("{}", crate::f2!("обёртка уже на {} — усиливать нечего", "the wrap is already at {} — nothing to strengthen", want.name()));
        }
        // Ключи Vault берём ДО того, как тронем слот: если что-то пойдёт
        // не так дальше, Vault останется читаемым прежним ключом.
        let shared = card_ecdh(yk, &h, Some(pin))?;
        let dek_n = wrap::open_dek(h.curve, &shared, Tier::Norm, &h.n_nonce, &h.n_wrapped)?;
        let dek_c = wrap::open_dek(h.curve, &shared, Tier::Crit, &h.c_nonce, &h.c_wrapped)?;
        let blob = vault::read_payload(yk, &h)?;
        // Vault обязан открыться ДО перевыпуска ключа: иначе мы заменим
        // единственное, чем он открывается, ради содержимого, которого,
        // может быть, и нет.
        let v = Vault::open(&dek_n, &blob)?;
        let n = v.records.len();
        drop(v);

        let policy = piv::metadata(yk, SLOT_VAULT)
            .ok()
            .and_then(|m| m.policy)
            .unwrap_or((PinPolicy::Once, TouchPolicy::Never));

        let mgm = mgm_key(yk)?;
        yk.authenticate(mgm).context(t2("аутентификация management-ключом", "authentication with the management key"))?;
        let spki = piv::generate(yk, SLOT_VAULT, alg_of(want), policy.0, policy.1)
            .context(t2("генерация нового ключа в 9D", "generating a new key in 9D"))?;
        let point = spki
            .subject_public_key
            .as_bytes()
            .context("в SPKI нет открытой точки")?
            .to_vec();
        let (eph_point, n_nonce, n_wrapped, c_nonce, c_wrapped) =
            wrap::seal_deks(want, &point, &dek_n, &dek_c)?;
        let nh = Header {
            chunks: h.chunks,
            curve: want,
            eph_point,
            n_nonce,
            n_wrapped,
            c_nonce,
            c_wrapped,
            // Получатель-фраза разворачивает ТЕ ЖЕ ключи — переносим как есть.
            recovery: h.recovery.clone(),
        };
        vault::write_blob(yk, if h.chunks == 0 { &[] } else { &blob }, &nh)?;
        println!("обёртка усилена: {} → {} · записей {n}", h.curve.name(), want.name());
        Ok((h.curve, want))
    })
}

/// Что было на ключе до сброса — чтобы мастер сказал человеку правду.
pub struct WipeReport {
    pub had_vault: bool,
    pub had_slots: Vec<&'static str>,
}

/// Исчерпать PIN заведомо неверными значениями.
///
/// Звучит дико, но иначе нельзя: PIV разрешает сброс, ТОЛЬКО когда
/// исчерпаны и PIN, и PUK. Так же поступает `block_puk` самого крейта.
/// Если очередная попытка вдруг оказалась верной — меняем значение, а не
/// радуемся: наша задача именно исчерпать счётчик.
fn block_pin(yk: &mut YubiKey) -> Result<()> {
    let mut guess = *b"00000000";
    // Потолок против вечного цикла на неожиданной прошивке: попыток
    // всего три, десяти хватит с большим запасом.
    for _ in 0..10 {
        match yk.verify_pin(&guess) {
            Ok(()) => guess[0] = guess[0].wrapping_add(1),
            Err(yubikey::Error::WrongPin { tries: 0 }) | Err(yubikey::Error::PinLocked) => {
                return Ok(())
            }
            Err(yubikey::Error::WrongPin { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    bail!("{}", t2("не удалось исчерпать попытки PIN — сброс небезопасен, прервано", "could not exhaust the PIN attempts — a reset is unsafe, aborted"))
}

/// ПОЛНЫЙ СБРОС PIV: ключ возвращается к заводскому состоянию.
///
/// СТИРАЕТ ВСЁ: ключи слотов (подпись SSH, вход в ОС), сертификаты и
/// Vault на ключе. Vault переживёт это только там, где он есть ещё —
/// на резервном ключе или в копии, которую открывает резервный код.
/// Вызывающий ОБЯЗАН предупредить человека и получить согласие: отсюда
/// пути назад нет.
///
/// После сброса ключ в известном состоянии: PIN 123456, PUK 12345678,
/// management заводской, слоты пусты. Дальше мастер ведёт обычным путём
/// и уже ничего не угадывает.
pub fn wipe_card(serial: u32) -> Result<WipeReport> {
    let mut g = crate::backup::open_target(serial)?;
    let yk = g.get();

    // Сначала расскажем, что теряется, — отчёт уйдёт человеку.
    let had_vault = vault::read_header(yk).is_ok();
    let mut had_slots = Vec::new();
    for (slot, name) in [
        (SLOT_SSH, "9A (подпись SSH и вход в ОС)"),
        (SLOT_VAULT, "9D (ключ Vault)"),
    ] {
        if piv::metadata(yk, slot).is_ok() {
            had_slots.push(name);
        }
    }

    block_pin(yk).context(t2("подготовка к сбросу: PIN", "preparing for the reset: PIN"))?;
    yk.block_puk().context(t2("подготовка к сбросу: PUK", "preparing for the reset: PUK"))?;
    yk.reset_device().context(t2("сброс PIV", "resetting PIV"))?;

    // Проверяем ЗАПУСКОМ, а не верим: заводской PIN должен приниматься.
    yk.verify_pin(DEFAULT_PIN)
        .context(t2("после сброса заводской PIN не принялся — ключ в неясном состоянии", "after the reset the factory PIN was not accepted — the key is in an unclear state"))?;

    Ok(WipeReport { had_vault, had_slots })
}

fn rand32() -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(k.as_mut());
    k
}
fn rand12() -> [u8; 12] {
    let mut n = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut n);
    n
}

/// Management-ключ: после первичной настройки он случайный и лежит на
/// карте в PIN-защищённом объекте (схема ykman); на заводском ключе —
/// известная константа. Пробуем защищённый, честно падаем на заводской.
pub(crate) fn mgm_key(yk: &mut YubiKey) -> Result<MgmKey> {
    if let Ok(k) = MgmKey::get_protected(yk) {
        return Ok(k);
    }
    Ok(MgmKey::from_bytes(DEFAULT_MGM)?)
}

/// Общий секрет с карты. Здесь и срабатывает политика касания.
pub(crate) fn card_ecdh(yk: &mut YubiKey, h: &Header, pin: Option<&str>) -> Result<yubikey::Buffer> {
    if let Some(pin) = pin {
        crate::card::guard(yk.serial().0)?;
        if let Err(e) = crate::card::verify_counted(yk, pin.as_bytes()) {
            crate::card::note_pin_fail();
            return Err(anyhow::Error::new(e)
                .context(t2("PIN перед ECDH не принят", "the PIN before the ECDH was not accepted")));
        }
    }
    piv::decrypt_data(yk, &h.eph_point, alg_of(h.curve), SLOT_VAULT).map_err(|e| {
        anyhow::anyhow!(crate::f2!(
            "ECDH на карте не прошёл: {e}. Если ключ ждёт касания — коснитесь площадки и повторите",
            "the ECDH on the card failed: {e}. If the key is waiting for a touch — touch the pad and retry"))
    })
}

/// Кривая в терминах PIV. ГОСТ-кривой у PIV нет и быть не может —
/// сюда с ней не приходят, и молчаливо подставить P-256 было бы худшим
/// исходом: карта отдала бы «не тот» общий секрет вместо отказа.
pub(crate) fn alg_of(c: wrap::Curve) -> AlgorithmId {
    match c {
        wrap::Curve::P256 => AlgorithmId::EccP256,
        wrap::Curve::P384 => AlgorithmId::EccP384,
        wrap::Curve::Gost512 => {
            unreachable!("ГОСТ-кривая не бывает на PIV — заголовок ключа перепутан с токеном")
        }
    }
}

/// Провижининг НА КОНКРЕТНОМ ключе — по серийнику, а не «на основном».
///
/// Так мастер выдачи не трогает настройку «основной ключ»: раньше ему
/// приходилось переключать её на выдаваемый ключ (иначе Vault лёг
/// бы не туда) и возвращать обратно — лишний механизм, который человеку
/// приходилось объяснять.
pub fn provision_serial(serial: u32, touch: bool, force: bool) -> Result<()> {
    let mut g = crate::backup::open_target(serial)?;
    provision_on(g.get(), touch, force)
}

pub fn provision(touch: bool, force: bool) -> Result<()> {
    card::with(|yk| provision_on(yk, touch, force))
}

fn provision_on(yk: &mut YubiKey, touch: bool, force: bool) -> Result<()> {
    {
        println!("Ключ {} · прошивка {}", yk.serial(), yk.version());

        if vault::read_header(yk).is_ok() && !force {
            bail!("{}", t2("на ключе уже есть Vault. --force перезапишет его — старые записи пропадут", "the key already has a vault. --force overwrites it — the old records are gone"));
        }

        yk.authenticate(MgmKey::from_bytes(DEFAULT_MGM)?)
            .context(t2("аутентификация management-ключом", "authentication with the management key"))?;
        yk.verify_pin(DEFAULT_PIN).context("PIN не принят")?;

        // Крит-слот Vault: PIN и касание — ВСЕГДА, не «однажды/кэш». Иначе
        // критичную запись можно вытащить в 15-секундном окне кэша касания
        // без нового PIN и касания (дыра против вредоноса, дёргающего сокет).
        // Одно обращение к ключу (`deks`) — один ECDH, значит один PIN + одно
        // касание на всю операцию (показ или сохранение пачки), а не на
        // запись. Обычные секреты читаются из памяти, слот не дёргают —
        // их это не касается.
        let policy = if touch { TouchPolicy::Always } else { TouchPolicy::Never };
        let curve = vault_curve();
        println!(
            "Генерирую ключ Vault в 9D: {}, PIN всегда, касание {}",
            curve.name(),
            if touch { "всегда" } else { "выключено" }
        );
        let spki = piv::generate(yk, SLOT_VAULT, alg_of(curve), PinPolicy::Always, policy)
            .context(t2("генерация ключа в 9D", "generating the key in 9D"))?;

        let point =
            spki.subject_public_key.as_bytes().context("в SPKI нет открытой точки")?.to_vec();
        if point.len() != curve.point_len() {
            bail!("{}", crate::f2!("ожидалась несжатая точка {} байт, получено {}", "expected an uncompressed point of {} bytes, got {}",
                curve.point_len(),
                point.len()
            ));
        }

        // Два независимых DEK: обычный будет кэшироваться, критичный — нет.
        let dek_n = rand32();
        let dek_c = rand32();
        let (eph_point, n_nonce, n_wrapped, c_nonce, c_wrapped) =
            wrap::seal_deks(curve, &point, &dek_n, &dek_c)?;

        let v = Vault { schema: 2, records: Vec::new(), graves: Vec::new(), presence_totp: None };
        let blob = v.seal(&dek_n, &rand12())?;
        let h = Header {
        chunks: 0, curve, eph_point, n_nonce, n_wrapped, c_nonce, c_wrapped,
        recovery: None,
    };
        let n = vault::write_blob(yk, &blob, &h)?;

        println!("Vault создан: пусто, {n} чанк(ов), {} байт", blob.len());
        println!("\nPIN и management-ключ пока ЗАВОДСКИЕ — смена отдельным шагом.");
        Ok(())
    }
}

/// Завести Vault на Рутокене — то же, что [`provision`] для ключа.
///
/// Ключ-обёртка родится на борту (RSA-2048, приватная часть не
/// извлекается), два новых DEK лягут под него, Vault создастся пустым.
/// `mirror` — держать ли на токене само зеркало Vault: запись идёт
/// 3 КБ/с, и на большом Vault это заметно человеку, поэтому выбор
/// сознательный, а не молчаливый.
pub fn provision_rt(slot: Option<&str>, pin: &str, mirror: bool, force: bool) -> Result<String> {
    let mut h = crate::rthelper::Helper::open(slot, pin)?;
    let serial = h.serial.clone();
    if h.read_header().is_ok() && !force {
        bail!(
            "{}",
            crate::f2!(
                "на токене {serial} уже есть Vault. --force перезапишет его — \
                 старые записи пропадут",
                "token {serial} already has a vault. --force overwrites it — \
                 the old records are gone"
            )
        );
    }
    let dek_n = rand32();
    let dek_c = rand32();
    let head = crate::vault::RtHeader {
        chunks: 0,
        wrap: h.seal_deks(&dek_n, &dek_c)?,
        recovery: None,
    };
    let v = Vault { schema: 2, records: Vec::new(), graves: Vec::new(), presence_totp: None };
    let blob = v.seal(&dek_n, &rand12())?;
    let n = h.write_vault(if mirror { &blob } else { &[] }, &head)?;
    if !mirror {
        crate::recovery::save_backup(&blob)?;
    }
    println!(
        "Vault на токене {serial}: пусто, {}",
        if mirror {
            format!("зеркало на борту — {n} чанк(ов), {} байт", blob.len())
        } else {
            "только обёртка — Vault живёт копией вне токена".to_string()
        }
    );
    println!("\nPIN токена пока ЗАВОДСКОЙ — смена отдельным шагом.");
    Ok(serial)
}

/// Открыть Vault на Рутокене. Та же логика, что у [`unlock`]: если
/// прошлая запись оборвалась, сперва откат по журналу, потом попытка
/// снова, и только доказанно открывшийся Vault снимает журнал.
pub fn unlock_rt(slot: Option<&str>, pin: &str) -> Result<(Vault, crate::device::Deks)> {
    crate::rtcard::with_pin(slot, pin, |h| {
        match crate::device::Rt(h).open_vault() {
            Ok(x) => {
                crate::vault::rt_rollback_done();
                Ok(x)
            }
            Err(e) if crate::vault::rt_rollback_pending() => {
                h.rollback()
                    .with_context(|| format!("Vault не открылся ({e}), и откат не удался"))?;
                let x = crate::device::Rt(h).open_vault().context(
                    t2("Vault не открылся даже после отката — состояние токена повреждено",
                     "the vault did not open even after the rollback — the token state is damaged"),
                )?;
                crate::vault::rt_rollback_done();
                Ok(x)
            }
            Err(e) => Err(e),
        }
    })
}

/// Разблокировка той железкой, которую выбрали. Ставит «текущее
/// устройство» сессии — по нему дальше маршрутизируются все операции.
pub fn unlock_on(
    kind: Kind,
    slot: Option<&str>,
    pin: &str,
) -> Result<(Vault, crate::device::Deks)> {
    let out = match kind {
        Kind::Yubi => unlock(pin),
        Kind::Rt => unlock_rt(slot, pin),
    }?;
    crate::device::set_current(kind);
    Ok(out)
}

/// Открыть Vault обычным ключом. Требует одного ECDH — то есть касания,
/// если политика его требует. Дальше обычный DEK можно держать в памяти.
pub fn unlock(pin: &str) -> Result<(Vault, crate::device::Deks)> {
    card::with_pin(pin, |yk| {
        let open = |yk: &mut yubikey::YubiKey| -> Result<(Vault, crate::device::Deks)> {
            let h = vault::read_header(yk)?;
            // Один ECDH — оба ключа: критичный разворачивается из того же
            // общего секрета и второго касания не стоит.
            let shared = card_ecdh(yk, &h, Some(pin))?;
            let dek = wrap::open_dek(h.curve, &shared, Tier::Norm, &h.n_nonce, &h.n_wrapped)?;
            let dek_c = wrap::open_dek(h.curve, &shared, Tier::Crit, &h.c_nonce, &h.c_wrapped)?;
            let v = Vault::open(&dek, &vault::read_payload(yk, &h)?)?;
            Ok((v, (dek, dek_c)))
        };
        match open(yk) {
            Ok(x) => {
                // Vault открылся — состояние согласовано. Журнал прежней
                // записи (если остался от давно завершённой) больше не
                // нужен: держать его значило бы откатывать рабочий Vault.
                vault::rollback_done();
                Ok(x)
            }
            // Vault не открывается, а журнал на месте — запись оборвали
            // между заголовком и чанками. Возвращаем прежнее состояние
            // и пробуем снова; журнал снимаем только после успеха.
            Err(e) if vault::rollback_pending() => {
                let mgm = mgm_key(yk)?;
                yk.authenticate(mgm)
                    .map_err(|x| anyhow::anyhow!("{}", crate::f2!("аутентификация mgmt для отката: {x}", "mgmt authentication for the rollback: {x}")))?;
                vault::rollback(yk).with_context(|| {
                    format!("Vault не открылся ({e}), и откат не удался")
                })?;
                let x = open(yk).context(
                    t2("Vault не открылся даже после отката — состояние ключа повреждено",
                     "the vault did not open even after the rollback — the key state is damaged"),
                )?;
                vault::rollback_done();
                Ok(x)
            }
            Err(e) => Err(e),
        }
    })
}

/// Выдать критичный секрет. Ключ для него НЕ кэшируется нигде: каждая
/// выдача — новый ECDH на карте, то есть новое касание.
pub fn reveal_crit(pin: &str, name: &str) -> Result<Zeroizing<String>> {
    crate::device::with_pin(pin, |d| {
        let (dek_n, dek_c) = d.deks()?;
        let v = Vault::open(&dek_n, &d.blob()?)?;
        let r = v.records.iter().find(|r| r.name == name).context("запись не найдена")?;
        let sealed = r.sealed.as_ref().context(t2("у записи нет значения", "the record has no value"))?;
        sealed.open(&dek_c, &r.name)
    })
}

/// Показать критичный секрет КОНКРЕТНОГО доступа (v2): как `reveal_crit`,
/// но открываем `creds[i].sealed` под AAD = id доступа, а не имя записи.
pub fn reveal_crit_access(pin: &str, name: &str, access: &str) -> Result<Zeroizing<String>> {
    crate::device::with_pin(pin, |d| {
        let (dek_n, dek_c) = d.deks()?;
        let v = Vault::open(&dek_n, &d.blob()?)?;
        let r = v.records.iter().find(|r| r.name == name).context("запись не найдена")?;
        let a = r
            .creds
            .iter()
            .find(|a| a.id == access)
            .context(t2("доступ не найден", "the access was not found"))?;
        let sealed = a
            .sealed
            .as_ref()
            .context(t2("у доступа нет значения", "the access has no value"))?;
        sealed.open(&dek_c, &a.id)
    })
}

/// Доказательство, что уровни разведены по-настоящему: критичный секрет
/// НЕ должен открываться обычным ключом. Иначе кэширование обычного DEK
/// сделало бы касание на критичных записях декорацией.
pub fn verify_tiers(pin: &str) -> Result<()> {
    let (dek_n, dek_c, v) = crate::device::with_pin(pin, |d| {
        let (dek_n, dek_c) = d.deks()?;
        let v = Vault::open(&dek_n, &d.blob()?)?;
        Ok((dek_n, dek_c, v))
    })?;

    let crit = v
        .records
        .iter()
        .find(|r| r.tier == "crit")
        .context(t2("в Vault нет критичных записей — добавьте одну", "there are no critical records in the vault — add one"))?;

    if !crit.secret.is_empty() {
        bail!("{}", t2("критичная запись хранит секрет открыто внутри Vault", "a critical record keeps its secret in the clear inside the vault"));
    }
    let sealed = crit.sealed.as_ref().context(t2("у критичной записи нет второго слоя", "the critical record has no second layer"))?;

    // Обычным ключом открыть не должно.
    if sealed.open(&dek_n, &crit.name).is_ok() {
        bail!("{}", t2("критичный секрет открылся ОБЫЧНЫМ ключом — уровни не разведены", "a critical secret opened with the ORDINARY key — the tiers are not separated"));
    }
    println!("  обычным ключом критичный секрет не открывается");

    // Своим — должно.
    let s = sealed.open(&dek_c, &crit.name)?;
    if s.is_empty() {
        bail!("{}", t2("критичный секрет пуст", "the critical secret is empty"));
    }
    println!("  своим ключом открывается · длина {} символов", s.len());

    // И чужой AAD не должен подходить: секрет привязан к имени записи.
    if sealed.open(&dek_c, "другое-имя").is_ok() {
        bail!("{}", t2("секрет открылся с чужим AAD — привязка к записи не работает", "the secret opened with a foreign AAD — binding to the record does not work"));
    }
    println!("  подмена имени записи отвергается (AAD)");
    Ok(())
}

/// Дописать запись. Критичная получает второй слой шифрования.
pub fn add(pin: &str, mut r: Record, secret: &str) -> Result<usize> {
    crate::device::with_pin(pin, |d| {
        let (dek_n, dek_c) = d.deks()?;

        // Критичное — вторым слоем под некэшируемым ключом. Обычное — внутри
        // общего шифротекста: отдельный слой стоил бы 28 байт на запись и не
        // влез бы в ключ, а выигрыша почти не дал бы.
        if r.tier == "crit" {
            r.sealed = Some(Sealed::seal(&dek_c, secret, &r.name)?);
            r.secret.clear();
        } else {
            r.secret = secret.to_string();
        }

        let mut v = Vault::open(&dek_n, &d.blob()?)?;
        v.records.push(r);
        d.persist(&v, &dek_n)?;
        Ok(v.records.len())
    })
}

/// Ключ SSH в слоте 9A. RSA-2048: здесь именно подпись, а ECDSA на
/// прошивках до 5.7 задета EUCLEAK (YSA-2024-03).
///
/// Ed25519 крейт `yubikey` 0.8 не умеет вовсе — ни на какой прошивке.
/// Поэтому на 5.7+ здесь пока тоже RSA: лучше честная RSA, чем обещание
/// эллиптики, которое нечем выполнить.
///
/// Касание — `Cached`: одно касание на 15 секунд. Касание на КАЖДУЮ
/// подпись ломает VS Code Remote и Ansible, где подписей десятки подряд;
/// именно из-за этого dev-стек и не поехал на FIDO2.
/// Завести ключ SSH на РУТОКЕНЕ: пара RSA-2048 под ярлыком `xfloat-ssh`.
///
/// Отдельным путём от `ssh_init`, а не флагом внутри него, по той же
/// причине, по которой у мастера выдачи два пути: у токена нет ни слотов,
/// ни management-ключа, ни политики касания. Общего кода тут ровно
/// столько, сколько его есть на самом деле, — то есть нисколько.
///
/// `force` не поддержан намеренно: перегенерация сменила бы открытый
/// ключ, и человек потерял бы доступ ко ВСЕМ серверам разом. Сменить
/// ключ — это `agent rutoken wipe` и заведение заново, с ясной головой.
pub fn ssh_init_rt(slot: Option<&str>, pin: &str) -> Result<()> {
    crate::rtcard::with_pin(slot, pin, |h| ssh_init_rt_on(h).map(|_| ()))
}

/// То же на УЖЕ ОТКРЫТОЙ сессии — так это делает служба.
///
/// Разделено вот почему. Кнопка «Завести ключ SSH» в мастере запускала
/// отдельный процесс `agent ssh-init`, а у него своя сессия с картой, и
/// PIN в ней никто не вводил. Человек, только что открывший Vault,
/// получал «PIN на этой сессии не вводился» — правду про тот процесс и
/// неправду про себя. Теперь работу делает служба, у которой сессия
/// открыта, а этот вход остаётся для терминала.
pub fn ssh_init_rt_on(h: &mut crate::rthelper::Helper) -> Result<String> {
    {
        println!("Токен {}", h.serial);
        if h.has_ssh_key()? {
            println!("Ключ SSH на токене уже есть — оставляю как есть.");
        } else {
            println!(
                "Генерирую ключ SSH: RSA-2048, приватная часть не покидает токен. \
                 RSA генерируется небыстро — это нормально."
            );
        }
        let (n, e) = h.ssh_init()?;
        use base64::Engine as _;
        let line = format!(
            "ssh-rsa {} xfloat rutoken {}",
            base64::engine::general_purpose::STANDARD
                .encode(crate::ssh::blob_from_parts(&n, &e)),
            h.serial
        );
        println!("\nОткрытый ключ — в authorized_keys на серверах:\n{line}");
        Ok(line)
    }
}

pub fn ssh_init(pin: &str, touch: bool, force: bool) -> Result<()> {
    card::with_pin(pin, |yk| ssh_init_on(yk, touch, force).map(|_| ()))
}

/// То же на УЖЕ ОТКРЫТОЙ сессии — так это делает служба. Пояснение,
/// зачем разделено, — у ssh_init_rt_on.
pub fn ssh_init_on(yk: &mut YubiKey, touch: bool, force: bool) -> Result<String> {
    {
        println!("Ключ {} · прошивка {}", yk.serial(), yk.version());

        if let Ok(m) = piv::metadata(yk, SLOT_SSH) {
            if !force {
                bail!(
                    "{}",
                    crate::f2!(
                        "в слоте 9A уже есть ключ ({:?}). --force заменит его — \
                         всё, что доверяло старому ключу, перестанет пускать",
                        "slot 9A already holds a key ({:?}). --force replaces it — \
                         everything that trusted the old key stops letting you in",
                        m.algorithm
                    )
                );
            }
            println!("Слот 9A занят ({:?}) — перезаписываю по --force", m.algorithm);
        }

        // Тот же урок: заводской mgmt здесь означал бы, что ключ SSH
        // можно завести ТОЛЬКО на незащищённом ключе. А порядок работ
        // обратный — сначала свои PIN/PUK/mgmt, потом SSH, — и в нём
        // команда падала «аутентификация management-ключом».
        let mgm = mgm_key(yk)?;
        yk.authenticate(mgm)
            .context(t2("аутентификация management-ключом", "authentication with the management key"))?;

        let policy = if touch { TouchPolicy::Cached } else { TouchPolicy::Never };
        println!(
            "Генерирую ключ SSH в 9A: RSA-2048, PIN однажды, касание {}. \
             RSA генерируется небыстро — это нормально.",
            if touch { "раз в 15 с" } else { "выключено" }
        );
        piv::generate(yk, SLOT_SSH, crate::ssh::SSH_ALG, PinPolicy::Once, policy)
            .context(t2("генерация ключа в 9A", "generating the key in 9A"))?;

        let line = crate::ssh::pub_line_from(yk)?;
        println!("\nОткрытый ключ — в authorized_keys на серверах:\n{line}");
        Ok(line)
    }
}

/// СТЕНДОВАЯ команда: вернуть креды к заводским. Нужны текущие PIN и PUK
/// (после мастера PUK — с бумаги). Боевому ключу такое не делают —
/// команда существует, чтобы стенд и запасные ключи можно было гонять
/// по мастеру многократно.
pub fn creds_factory(cur_pin: &str, cur_puk: &str) -> Result<()> {
    card::with(|yk| {
        yk.change_pin(cur_pin.as_bytes(), b"123456").context(t2("возврат PIN", "restoring the PIN"))?;
        yk.verify_pin(b"123456").context(t2("заводской PIN не принялся", "the factory PIN was not accepted"))?;
        let current = mgm_key(yk)?;
        yk.authenticate(current).context(t2("аутентификация mgmt", "mgmt authentication"))?;
        MgmKey::from_bytes(DEFAULT_MGM)?
            .set_protected(yk)
            .context(t2("возврат mgmt", "restoring mgmt"))?;
        // PUK — best-effort: не зная текущего, сменить нельзя. Не валим
        // весь возврат из-за PUK — он на стенде важен лишь при блокировке.
        match yk.change_puk(cur_puk.as_bytes(), b"12345678") {
            Ok(_) => println!("PIN 123456, PUK 12345678, mgmt по умолчанию."),
            Err(_) => println!(
                "PIN 123456 и mgmt возвращены. PUK НЕ сменён (неверный текущий) — \
                 остаётся прежним; на стенде это не мешает."
            ),
        }
        Ok(())
    })
}

/// Какие кривые ECDH карта ВЫДЕРЖИВАЕТ на самом деле — проверка на
/// железе, а не по таблице совместимости.
///
/// Заводит в слоте Vault ключ нужной кривой, считает общий секрет
/// хостом и картой и сверяет байт в байт. Это ровно то, на чём держится
/// обёртка ключа Vault: если сверка сошлась, кривую можно брать.
///
/// **Ключ в 9D перезаписывается**, поэтому серийник обязателен: гадать,
/// над каким устройством ставить опыт, здесь нельзя.
pub fn ecdh_probe(serial: u32) -> Result<()> {
    let mut g = crate::backup::open_target(serial)?;
    let yk = g.get();
    println!("ключ {} · прошивка {}", yk.serial(), yk.version());
    yk.authenticate(MgmKey::from_bytes(DEFAULT_MGM)?)
        .context(t2("аутентификация management-ключом (ключ должен быть с заводскими кодами)", "authentication with the management key (the key must have factory codes)"))?;
    yk.verify_pin(DEFAULT_PIN).context("PIN не принят (ожидается заводской)")?;

    for (alg, name, want) in [
        (AlgorithmId::EccP256, "P-256", 32usize),
        (AlgorithmId::EccP384, "P-384", 48),
    ] {
        print!("{name}: ");
        let spki = match piv::generate(yk, SLOT_VAULT, alg, PinPolicy::Once, TouchPolicy::Never) {
            Ok(s) => s,
            Err(e) => {
                println!("карта не завела ключ — {e}");
                continue;
            }
        };
        let point = spki
            .subject_public_key
            .as_bytes()
            .context("в SPKI нет открытой точки")?
            .to_vec();
        println!("ключ заведён, открытая точка {} байт", point.len());

        // Хост считает общий секрет эфемерным ключом, карта — своим.
        // Сходятся — механизм работает целиком.
        let (eph_pub, host_secret) = match alg {
            AlgorithmId::EccP256 => {
                use p256::ecdh::EphemeralSecret;
                use p256::{EncodedPoint, PublicKey};
                let card = PublicKey::from_sec1_bytes(&point)
                    .map_err(|_| anyhow::anyhow!("{}", t2("точка не на P-256", "the point is not on P-256")))?;
                let eph = EphemeralSecret::random(&mut rand::thread_rng());
                let pubp = EncodedPoint::from(eph.public_key()).as_bytes().to_vec();
                let sec = eph.diffie_hellman(&card).raw_secret_bytes().to_vec();
                (pubp, sec)
            }
            _ => {
                use p384::ecdh::EphemeralSecret;
                use p384::{EncodedPoint, PublicKey};
                let card = PublicKey::from_sec1_bytes(&point)
                    .map_err(|_| anyhow::anyhow!("{}", t2("точка не на P-384", "the point is not on P-384")))?;
                let eph = EphemeralSecret::random(&mut rand::thread_rng());
                let pubp = EncodedPoint::from(eph.public_key()).as_bytes().to_vec();
                let sec = eph.diffie_hellman(&card).raw_secret_bytes().to_vec();
                (pubp, sec)
            }
        };
        match piv::decrypt_data(yk, &eph_pub, alg, SLOT_VAULT) {
            Ok(card_secret) => {
                let ok = card_secret.as_slice() == host_secret.as_slice();
                println!(
                    "  общий секрет: карта {} Б, хост {} Б — {}",
                    card_secret.len(),
                    host_secret.len(),
                    if ok { "СОВПАЛ" } else { "НЕ СОВПАЛ" }
                );
                if ok && card_secret.len() != want {
                    println!("  ВНИМАНИЕ: ожидалось {want} Б");
                }
            }
            Err(e) => println!("  карта отказалась считать ECDH: {e}"),
        }
    }
    println!("\nслот 9D остался с последним заведённым ключом — сотрите ключ, если он не рабочий");
    Ok(())
}
