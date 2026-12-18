//! Разговор с ключом: обнаружение, инвентарь, объекты данных.
//!
//! Всё через PC/SC. Приватные ключи слотов не читаются в принципе — наружу
//! выходит только результат операции, поэтому здесь их и не пытаемся достать.

use anyhow::{bail, Context, Result};
use yubikey::{piv, Serial, YubiKey};

/// Объекты данных, где живёт Vault. Диапазон 0x5f0000–0x5fffff открыт
/// для записи; читаются такие объекты БЕЗ PIN, поэтому кладём туда только
/// шифротекст, включая метаданные.
pub const OBJ_HEADER: u32 = 0x005f_0100;
pub const OBJ_CHUNK0: u32 = 0x005f_0001;

/// Замерено на живом железе: в объект влезает 3046 байт, документированные
/// 3052 включают TLV-обёртку. Пишем с запасом.
pub const CHUNK: usize = 3000;

/// Слоты, которые нас касаются.
pub const SLOT_VAULT: piv::SlotId = piv::SlotId::KeyManagement; // 9D — разворот DEK
/// 9A — подпись SSH.
pub const SLOT_SSH: piv::SlotId = piv::SlotId::Authentication;

/// Ключ в порту? Дешёвая проверка: перечисляем считыватели, PIV не трогаем.
/// Дёргать open() раз в полторы секунды было бы слишком дорого и мешало бы
/// операциям, которые идут в это время.
/// Наш ли это считыватель — по имени. Единственный другой способ узнать
/// это — открыть карту, а открытие стоит дорого и на живой сессии
/// небезопасно (см. backup::list_cards).
pub fn is_yubikey(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("yubikey") || n.contains("yubico")
}

/// За считывателем Рутокен (или KazToken — та же «Актив»)?
///
/// По имени, ничего не открывая: открытие чужой карты стоит соединения
/// с нашей и однажды уже уронило проверку PIN у живой сессии демона
/// (см. backup::list_cards). Имена с живого мака: «Aktiv Rutoken ECP»,
/// «Aktiv Rutoken ECP 01».
pub fn is_rutoken(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("rutoken") || n.contains("aktiv") || n.contains("kaztoken")
}

/// Считыватели, за которыми стоит железка нужного вида.
fn readers_matching(pred: fn(&str) -> bool) -> Vec<String> {
    reader_names().into_iter().filter(|n| pred(n)).collect()
}

/// Имена всех считывателей. В службе — из памяти наблюдателя
/// ([`watch_readers`]), без нового контекста PC/SC; в командах CLI и
/// пока наблюдатель не успел посмотреть — прямым перечислением.
fn reader_names() -> Vec<String> {
    if let Some(v) = readers::cached() {
        return v;
    }
    let Ok(mut ctx) = yubikey::reader::Context::open() else {
        return Vec::new();
    };
    match ctx.iter() {
        Ok(it) => it.map(|r| r.name().to_string()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Запустить наблюдателя за считывателями (только служба, один раз).
pub fn watch_readers() {
    readers::start();
}

/// Один контекст PC/SC на всю службу и список считывателей в памяти.
///
/// Раньше каждый вопрос «ключ на месте?» открывал и закрывал свой
/// контекст: сторож раз в полторы секунды, плюс окно, которое с той же
/// частотой спрашивает состояние (а это ещё четыре перечисления). На
/// Windows каждое открытие-закрытие контекста оставляет в процессе
/// объекты-события, и они не освобождаются: Пётр (Windows 10 LTSC,
/// 0.4.57) намерил ~80 в минуту, за пару часов набегало 10 000, и
/// система переставала перечислять сеансы — `quser` падал с «отказано
/// в доступе», выключение пугало «другими пользователями».
///
/// Теперь контекст один и живёт, пока жива служба. На Windows и Linux
/// поток спит в `SCardGetStatusChange` на особом считывателе
/// `\\?PnP?\Notification` и просыпается, только когда считыватель
/// воткнули или вынули. На macOS такого уведомления нет — там тот же
/// единственный контекст опрашивается дважды в секунду: перечисление на
/// открытом контексте ничего не создаёт.
mod readers {
    use std::sync::{Mutex, Once};
    use std::time::Duration;

    static CACHE: Mutex<Option<Vec<String>>> = Mutex::new(None);
    static START: Once = Once::new();

    pub(super) fn cached() -> Option<Vec<String>> {
        CACHE.lock().ok()?.clone()
    }

    fn put(v: Vec<String>) {
        if let Ok(mut c) = CACHE.lock() {
            *c = Some(v);
        }
    }

    pub(super) fn start() {
        START.call_once(|| {
            let _ = std::thread::Builder::new()
                .name("pcsc-readers".into())
                .spawn(run);
        });
    }

    /// Перечислить считыватели на открытом контексте. `Ok(пусто)` —
    /// считывателей нет; `Err` — контекст больше не годится.
    fn list(ctx: &pcsc::Context) -> Result<Vec<String>, pcsc::Error> {
        match ctx.list_readers_owned() {
            Ok(v) => Ok(v
                .into_iter()
                .map(|c| c.to_string_lossy().into_owned())
                .collect()),
            Err(pcsc::Error::NoReadersAvailable) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    fn run() {
        loop {
            let ctx = match pcsc::Context::establish(pcsc::Scope::User) {
                Ok(c) => c,
                Err(_) => {
                    // Службы смарт-карт нет — значит, и считывателей нет.
                    // Windows сама гасит её, когда вынут последний
                    // считыватель, и поднимает при вставке: ждём этого
                    // сигнала, а не стучимся в закрытую дверь.
                    put(Vec::new());
                    wait_service();
                    continue;
                }
            };
            #[cfg(not(target_os = "macos"))]
            let mut pnp = vec![pcsc::ReaderState::new(
                pcsc::PNP_NOTIFICATION(),
                pcsc::State::UNAWARE,
            )];
            #[allow(unused_mut)]
            let mut pnp_ok = cfg!(not(target_os = "macos"));
            // Сколько раз подряд «ожидание» вернулось мгновенно. Если
            // уведомление сломано и отвечает сразу, без этого поток
            // крутился бы вхолостую.
            #[allow(unused_mut, unused_variables)]
            let mut quick = 0u32;
            #[allow(clippy::while_let_loop)] // на macOS ветка ожидания выключена
            loop {
                match list(&ctx) {
                    Ok(v) => put(v),
                    Err(_) => break,
                }
                if pnp_ok {
                    #[cfg(not(target_os = "macos"))]
                    let t0 = std::time::Instant::now();
                    #[cfg(not(target_os = "macos"))]
                    match ctx.get_status_change(Duration::from_secs(60), &mut pnp) {
                        // Изменилось — синхронизируемся и перечитываем.
                        Ok(()) => {
                            for r in pnp.iter_mut() {
                                r.sync_current_state();
                            }
                            if t0.elapsed() < Duration::from_millis(50) {
                                quick += 1;
                                if quick >= 5 {
                                    pnp_ok = false;
                                }
                            } else {
                                quick = 0;
                            }
                        }
                        // Минута без событий — перечитаем на всякий случай.
                        Err(pcsc::Error::Timeout) => {}
                        // Служба остановилась (вынут последний
                        // считыватель) — контекст мёртв, открываем заново.
                        Err(pcsc::Error::ServiceStopped)
                        | Err(pcsc::Error::NoService)
                        | Err(pcsc::Error::InvalidHandle) => break,
                        // Уведомления не поддержаны — переходим на опрос
                        // того же контекста.
                        Err(_) => pnp_ok = false,
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    /// Дождаться, пока служба смарт-карт заработает.
    #[cfg(windows)]
    fn wait_service() {
        #[link(name = "winscard")]
        extern "system" {
            fn SCardAccessStartedEvent() -> *mut core::ffi::c_void;
        }
        // Событие одно на процесс (винда считает ссылки); держим его до
        // конца жизни службы — так оно не плодится.
        static EV: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let h = *EV.get_or_init(|| unsafe { SCardAccessStartedEvent() } as usize);
        if h == 0 {
            std::thread::sleep(Duration::from_secs(2));
            return;
        }
        unsafe {
            windows_sys::Win32::System::Threading::WaitForSingleObject(h as _, 30_000);
        }
        // Событие поднимается раньше, чем служба готова принять контекст.
        std::thread::sleep(Duration::from_millis(300));
    }

    #[cfg(not(windows))]
    fn wait_service() {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Рутокен в порту? Дёшево и без вендорской библиотеки: PKCS#11 для
/// ответа «железка на месте» не нужен, а грузить её ради сторожа,
/// который срабатывает раз в полторы секунды, — тем более.
pub fn rt_present() -> bool {
    !readers_matching(is_rutoken).is_empty()
}

/// Сколько Рутокенов видно — признак «набор железок поменялся».
pub fn rt_reader_count() -> usize {
    readers_matching(is_rutoken).len()
}

pub fn present() -> bool {
    reader_names().iter().any(|n| is_yubikey(n))
}

/// Сколько считывателей видно. Дёшево: карты НЕ открываем, только
/// перечисляем — как в [`present`].
///
/// Нужно для признака «набор ключей поменялся». Приложение спрашивает
/// серийники редко (открытие карты дорого), и без этого счётчика оно не
/// замечало подмену: воткнули второй ключ, вынули первый — на экране
/// оставался серийник вынутого, и человеку показывали, что PIN уйдёт не
/// туда, куда он уйдёт на самом деле.
pub fn reader_count() -> usize {
    // Считаем только СВОИ: признак «набор ключей поменялся» не должен
    // дёргаться оттого, что рядом воткнули Рутокен.
    reader_names().iter().filter(|n| is_yubikey(n)).count()
}

/// Какой ключ считать основным, когда в портах несколько YubiKey —
/// например основной с резервным на время резервирования или синка, а на
/// доке иначе и не воткнуть. Крейт `yubikey` в open() НАМЕРЕННО отказывает
/// в этом случае («multiple YubiKeys», Error::PcscError), гадать он не берётся.
///
/// Порядок: переменная AGENT_SERIAL (скрипты, стенд) → выбор человека,
/// сохранённый приложением в политиках демона → нет выбора. Резервный
/// ключ этого не касается: он всегда открывается по серийнику
/// (backup::open_by_serial).
pub(crate) fn primary_serial() -> Option<u32> {
    if let Some(n) = std::env::var("AGENT_SERIAL")
        .ok()
        .and_then(|s| s.trim().parse().ok())
    {
        return Some(n);
    }
    crate::daemon::primary_serial()
}

/// Серийники всех YubiKey в портах. Каждый открывается на мгновение и
/// закрывается LeaveCard — глобального сброса карты не делаем (он снял бы
/// проверку PIN у живой сессии демона, см. card.rs и backup.rs).
pub fn serials_in_ports() -> Vec<u32> {
    let Ok(mut ctx) = yubikey::reader::Context::open() else {
        return Vec::new();
    };
    let Ok(readers) = ctx.iter() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for reader in readers {
        if let Ok(yk) = reader.open() {
            out.push(yk.serial().0);
            let _ = yk.disconnect(pcsc::Disposition::LeaveCard);
        }
    }
    out
}

/// Серийники ключей, на которых ЕСТЬ заголовок Vault. Заголовок публичен,
/// PIN не нужен; открытие мгновенное с LeaveCard, так что проверка PIN
/// живой сессии не сбрасывается. Чужие считыватели (Рутокен и прочие) не
/// открываем вовсе: сама попытка стоит соединения с картой (см. backup.rs).
fn serials_with_vault_in_ports() -> Vec<u32> {
    let Ok(mut ctx) = yubikey::reader::Context::open() else {
        return Vec::new();
    };
    let Ok(readers) = ctx.iter() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for reader in readers {
        if !is_yubikey(&reader.name()) {
            continue;
        }
        if let Ok(mut yk) = reader.open() {
            if yk.fetch_object(OBJ_HEADER).is_ok() {
                out.push(yk.serial().0);
            }
            let _ = yk.disconnect(pcsc::Disposition::LeaveCard);
        }
    }
    out
}

pub fn open() -> Result<YubiKey> {
    // Назвали основной серийник — открываем именно его, не полагаясь на то,
    // сколько ещё ключей в портах.
    if let Some(serial) = primary_serial() {
        match YubiKey::open_by_serial(Serial(serial)) {
            Ok(yk) => return Ok(yk),
            Err(e) => {
                // Основного нет в портах. Если воткнут РОВНО ОДИН ключ —
                // работаем им: выбор «основного» существует только чтобы
                // разрешить спор между несколькими ключами, а спорить не
                // с кем. Прежнее поведение (жёсткий отказ) заводило в
                // тупик: приложение отказывалось работать ключом, который
                // человек только что вставил, и отправляло менять
                // настройку — в раздел, куда без разблокировки не попасть.
                let here = serials_in_ports();
                if let [only] = here.as_slice() {
                    return YubiKey::open_by_serial(Serial(*only)).with_context(|| {
                        format!("ключ {only} подключён, но открыть не удалось — не занят ли PC/SC другим процессом")
                    });
                }
                if here.is_empty() {
                    return Err(e).with_context(|| {
                        format!("ключ {serial} не найден — вставлен ли он и свободен ли PC/SC")
                    });
                }
                // Основного нет, воткнуто несколько — но если Vault ровно
                // на одном из них, работать можно только им: спора нет,
                // и спрашивать не о чем (тот же довод, что и про
                // единственный воткнутый ключ выше).
                let with_vault = serials_with_vault_in_ports();
                if let [only] = with_vault.as_slice() {
                    return YubiKey::open_by_serial(Serial(*only)).with_context(|| {
                        format!("ключ {only} подключён, но открыть не удалось — не занят ли PC/SC другим процессом")
                    });
                }
                // Спорные — те, что с Vault; без Vault ключу PIN нести
                // некуда. Нет Vault ни на одном — перечисляем всё как есть.
                let quarrel = if with_vault.is_empty() { &here } else { &with_vault };
                bail!(
                    "{}",
                    crate::f2!(
                        "основным выбран ключ {serial}, но он не подключён, \
                         а подключено несколько ключей ({}) — выберите, каким работать",
                        "key {serial} is chosen as the main one but it is not in the ports, \
                         and several keys are plugged in ({}) — pick which one to work with",
                        quarrel.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
                    )
                );
            }
        }
    }
    // Иначе прежнее поведение: один ключ открываем, при нескольких крейт
    // откажет. Разбираем случай ради внятного сообщения вместо «PC/SC error».
    match YubiKey::open() {
        Ok(yk) => Ok(yk),
        Err(_) => match serials_in_ports().as_slice() {
            [] => bail!("ключ не найден — вставлен ли он и свободен ли PC/SC"),
            [s] => bail!("{}", crate::f2!("ключ {s} подключён, но открыть не удалось — не занят ли PC/SC другим процессом", "key {s} is in the port but could not be opened — is PC/SC busy with another process?")),
            many => {
                let with_vault = serials_with_vault_in_ports();
                if let [only] = with_vault.as_slice() {
                    return YubiKey::open_by_serial(Serial(*only)).with_context(|| {
                        format!("ключ {only} подключён, но открыть не удалось — не занят ли PC/SC другим процессом")
                    });
                }
                let quarrel = if with_vault.is_empty() { many } else { with_vault.as_slice() };
                bail!(
                    "подключено несколько ключей ({}) — выберите в приложении, каким \
                     работать (для скриптов: AGENT_SERIAL=СЕРИЙНИК)",
                    quarrel.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
                )
            }
        },
    }
}

/// Что на ключе прямо сейчас. Ничего не меняет.
pub fn probe() -> Result<()> {
    crate::card::with(probe_on)
}

fn probe_on(yk: &mut YubiKey) -> Result<()> {
    println!("Ключ");
    println!("  серийник      {}", yk.serial());
    println!("  прошивка PIV  {}", yk.version());
    // НОЛЬ ЗДЕСЬ ДВУСМЫСЛЕН, и это не наша выдумка: крейт спрашивает
    // счётчик пустой проверкой PIN, а карта на уже проверенном PIN
    // отвечает «проверка не нужна» вместо числа попыток — крейт
    // возвращает 0 (у него самого там стоит TODO). Печатать «0 попыток»
    // значит объявить исправный ключ заблокированным: ровно это и
    // случилось на живом стенде, где ykman показывал 3 из 3.
    match yk.get_pin_retries() {
        Ok(0) => println!(
            "  попыток PIN   не определить — 0 означает либо блокировку, либо \
             что PIN уже проверен в открытой сессии (демон её и держит).\n\
             {:16}точный ответ даёт `ykman piv info`, но он оборвёт сессию демона",
            ""
        ),
        Ok(n) => println!("  попыток PIN   {n}"),
        Err(e) => println!("  попыток PIN   — ({e})"),
    }

    // EUCLEAK (YSA-2024-03) бьёт только по ECDSA-ПОДПИСИ. Слот Vault
    // делает ECDH, а не подпись, — там эллиптика безопасна на любой прошивке.
    // А вот SSH — это подпись, и до 5.7 её надо уводить с ECDSA.
    let v = yk.version();
    let modern = (v.major, v.minor) >= (5, 7);
    // Кривую читаем с карты, а не пишем по памяти: жёсткое «P-256»
    // врало, когда Vault закрыт P-384 (та же болезнь была в слоте 9D).
    let wrap = crate::vault::read_header(yk)
        .map(|h| h.curve.name().to_string())
        .unwrap_or_else(|_| "ECC".into());
    println!("  Vault     {wrap}, ECDH — безопасно на всех прошивках");
    println!(
        "  подпись SSH   {}",
        if modern {
            "RSA-2048 · Ed25519 крейт `yubikey` не умеет ни на одной прошивке"
        } else {
            "RSA-2048 — ECDSA до 5.7 задета EUCLEAK"
        }
    );

    println!("\nСлоты");
    for (slot, name) in [
        (piv::SlotId::Authentication, "9A  вход и SSH"),
        (piv::SlotId::Signature, "9C  подпись"),
        (SLOT_VAULT, "9D  ключ Vault"),
        (piv::SlotId::CardAuthentication, "9E  карточная аутентификация"),
    ] {
        match piv::metadata(yk, slot) {
            Ok(m) => {
                let policy = m
                    .policy
                    .map(|(pin, touch)| format!("PIN {pin:?}, касание {touch:?}"))
                    .unwrap_or_else(|| "—".into());
                println!("  {name}: {:?}, {policy}", m.algorithm);
            }
            Err(_) => println!("  {name}: пусто"),
        }
    }

    println!("\nVault");
    match yk.fetch_object(OBJ_HEADER) {
        Ok(b) => println!("  заголовок     {} байт", b.len()),
        Err(_) => println!("  заголовок     нет — ключ ещё не подготовлен"),
    }
    let mut chunks = 0usize;
    let mut bytes = 0usize;
    for i in 0..16u32 {
        match yk.fetch_object(OBJ_CHUNK0 + i) {
            Ok(b) if !b.is_empty() => {
                chunks += 1;
                bytes += b.len();
            }
            _ => break,
        }
    }
    println!("  чанков        {chunks} ({bytes} байт)");

    Ok(())
}
