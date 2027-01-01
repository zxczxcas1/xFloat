
use crate::daemon::t2;
use anyhow::{anyhow, bail, Context, Result};

type CkRv = std::ffi::c_ulong;
type CkUlong = std::ffi::c_ulong;

/// Структура PKCS#11: на Windows упакована по байту, как в pkcs11.h.
macro_rules! ffi {
    ($(#[$m:meta])* struct $($rest:tt)*) => {
        $(#[$m])*
        #[cfg_attr(windows, repr(C, packed(1)))]
        #[cfg_attr(not(windows), repr(C))]
        struct $($rest)*
    };
}
const CKR_OK: CkRv = 0;
const CKF_TOKEN_PRESENT: CkUlong = 1;

ffi! {
#[derive(Clone, Copy)]
struct CkVersion {
    major: u8,
    minor: u8,
}
}

ffi! {
struct CkInfo {
    cryptoki_version: CkVersion,
    manufacturer_id: [u8; 32],
    flags: CkUlong,
    library_description: [u8; 32],
    library_version: CkVersion,
}
}

ffi! {
struct CkTokenInfo {
    label: [u8; 32],
    manufacturer_id: [u8; 32],
    model: [u8; 16],
    serial_number: [u8; 16],
    flags: CkUlong,
    ul_max_session_count: CkUlong,
    ul_session_count: CkUlong,
    ul_max_rw_session_count: CkUlong,
    ul_rw_session_count: CkUlong,
    ul_max_pin_len: CkUlong,
    ul_min_pin_len: CkUlong,
    ul_total_public_memory: CkUlong,
    ul_free_public_memory: CkUlong,
    ul_total_private_memory: CkUlong,
    ul_free_private_memory: CkUlong,
    hardware_version: CkVersion,
    firmware_version: CkVersion,
    utc_time: [u8; 16],
}
}

ffi! {
/// Атрибут объекта: тип, значение, длина. Шаблон — массив таких.
struct CkAttribute {
    kind: CkUlong,
    value: *mut std::ffi::c_void,
    len: CkUlong,
}
}

// Классы и атрибуты, которыми пользуемся (PKCS#11 v2.40).
const CKO_DATA: CkUlong = 0;
const CKA_CLASS: CkUlong = 0x0000;
const CKA_TOKEN: CkUlong = 0x0001;
const CKA_PRIVATE: CkUlong = 0x0002;
const CKA_LABEL: CkUlong = 0x0003;
const CKA_VALUE: CkUlong = 0x0011;
const CKO_PUBLIC_KEY: CkUlong = 2;
const CKO_PRIVATE_KEY: CkUlong = 3;
const CKA_KEY_TYPE: CkUlong = 0x0100;
const CKA_ID: CkUlong = 0x0102;
const CKA_SENSITIVE: CkUlong = 0x0103;
const CKA_ENCRYPT: CkUlong = 0x0104;
const CKA_DECRYPT: CkUlong = 0x0105;
const CKA_MODULUS: CkUlong = 0x0120;
const CKA_MODULUS_BITS: CkUlong = 0x0121;
const CKA_SIGN: CkUlong = 0x0108;
const CKA_VERIFY: CkUlong = 0x010a;
const CKA_PUBLIC_EXPONENT: CkUlong = 0x0122;
const CKA_EXTRACTABLE: CkUlong = 0x0162;
const CKK_RSA: CkUlong = 0x0000;
const CKM_RSA_PKCS_KEY_PAIR_GEN: CkUlong = 0x0000;
/// Подпись RSA с набивкой PKCS#1 v1.5: на вход идёт готовый DigestInfo,
/// набивку токен добавляет сам. Номер сверен по заголовкам вендора.
const CKM_RSA_PKCS: CkUlong = 0x0001;
const CKM_RSA_PKCS_OAEP: CkUlong = 0x0009;
const CKM_SHA256: CkUlong = 0x0250;
const CKG_MGF1_SHA256: CkUlong = 0x0002;
const CKZ_DATA_SPECIFIED: CkUlong = 0x0001;
// ГОСТ: механизмы, атрибуты и паранаборы. Вендорские номера взяты из
// заголовков библиотеки (rtpkcs11t.h), а не угаданы: подписать не тем
// именем механизм, которым закрывается ключ Vault, — худшее, что можно
// сделать в этом файле.
const CKM_GOSTR3410_512_KEY_PAIR_GEN: CkUlong = 0xd432_1005;
const CKM_GOSTR3410_2012_DERIVE: CkUlong = 0xd432_1007;
const CKA_GOSTR3410_PARAMS: CkUlong = 0x0250;
const CKA_GOSTR3411_PARAMS: CkUlong = 0x0251;
const CKK_GOSTR3410_512: CkUlong = 0xd432_1003;
const CKO_SECRET_KEY: CkUlong = 4;
/// Функция диверсификации для VKO-2012 — ИМЕННО она, а не `CKD_NULL`.
/// Взято из примера вендорского SDK (`VKO-GOST34.10-2012-256With…512.c`).
const CKM_KDF_GOSTR3411_2012_256: CkUlong = 0xd432_1026;
const CKK_GOST28147: CkUlong = 0x0032;
const CKA_MODIFIABLE: CkUlong = 0x0170;
const CKM_GOSTR3410_KEY_PAIR_GEN: CkUlong = 0x1200;
const CKK_GOSTR3410_256: CkUlong = 0x0030;
/// Паранабор КриптоПро A (ГОСТ Р 34.10-2001) — 1.2.643.2.2.35.1. Токен
/// может требовать именно его: механизм генерации 256-битной пары в
/// стандарте описан как «2001», а 2012 живёт поверх него.
const OID_CP_A_2001: [u8; 9] =
    [0x06, 0x07, 0x2a, 0x85, 0x03, 0x02, 0x02, 0x23, 0x01];
/// Паранабор хеша КриптоПро (ГОСТ Р 34.11-94) — 1.2.643.2.2.30.1.
const OID_CP_HASH_94: [u8; 9] =
    [0x06, 0x07, 0x2a, 0x85, 0x03, 0x02, 0x02, 0x1e, 0x01];
/// ГОСТ Р 34.10-2012, 512 бит, paramSetA — OID 1.2.643.7.1.2.1.2.1.
const OID_GOST12_512_A: [u8; 11] =
    [0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01, 0x02, 0x01];
/// ГОСТ Р 34.11-2012, 512 бит — OID 1.2.643.7.1.1.2.3.
const OID_GOST12_HASH_512: [u8; 10] =
    [0x06, 0x08, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x01, 0x02, 0x03];

const CKF_RW_SESSION: CkUlong = 0x0002;
const CKF_SERIAL_SESSION: CkUlong = 0x0004;
const CKU_USER: CkUlong = 1;
const CK_TRUE: u8 = 1;

ffi! {
/// Что токен умеет данным механизмом и с какими длинами ключа.
struct CkMechInfo {
    min_key_size: CkUlong,
    max_key_size: CkUlong,
    flags: CkUlong,
}
}

ffi! {
/// Механизм операции: что делаем и с какими параметрами.
struct CkMechanism {
    mechanism: CkUlong,
    parameter: *mut std::ffi::c_void,
    parameter_len: CkUlong,
}
}

ffi! {
/// Параметры RSA-OAEP. Хеш и MGF задаём явно: молчаливый выбор вендора —
/// последнее, на что стоит полагаться в шифровании ключа от Vault.
struct CkOaepParams {
    hash_alg: CkUlong,
    mgf: CkUlong,
    source: CkUlong,
    source_data: *mut std::ffi::c_void,
    source_data_len: CkUlong,
}
}

fn oaep_sha256() -> CkOaepParams {
    CkOaepParams {
        hash_alg: CKM_SHA256,
        mgf: CKG_MGF1_SHA256,
        source: CKZ_DATA_SPECIFIED,
        source_data: std::ptr::null_mut(),
        source_data_len: 0,
    }
}

ffi! {
/// Префикс CK_FUNCTION_LIST: версия + указатели строго в порядке стандарта.
/// Объявлены все до последней НУЖНОЙ нам функции; те, что не зовём,
/// оставлены непрозрачными указателями — так сдвиг не соврёт, а ложных
/// сигнатур в коде не появляется.
struct FnList {
    version: CkVersion,
    c_initialize: unsafe extern "C" fn(*mut std::ffi::c_void) -> CkRv,
    c_finalize: unsafe extern "C" fn(*mut std::ffi::c_void) -> CkRv,
    c_get_info: unsafe extern "C" fn(*mut CkInfo) -> CkRv,
    c_get_function_list: unsafe extern "C" fn(*mut *mut FnList) -> CkRv,
    c_get_slot_list: unsafe extern "C" fn(u8, *mut CkUlong, *mut CkUlong) -> CkRv,
    c_get_slot_info: unsafe extern "C" fn(CkUlong, *mut std::ffi::c_void) -> CkRv,
    c_get_token_info: unsafe extern "C" fn(CkUlong, *mut CkTokenInfo) -> CkRv,
    c_get_mechanism_list:
        unsafe extern "C" fn(CkUlong, *mut CkUlong, *mut CkUlong) -> CkRv,
    c_get_mechanism_info: unsafe extern "C" fn(CkUlong, CkUlong, *mut CkMechInfo) -> CkRv,
    _c_init_token: *mut std::ffi::c_void,
    _c_init_pin: *mut std::ffi::c_void,
    // Смена PIN на токене. У Рутокена нет отдельного «кода управления»,
    // как management-ключ у PIV: правом записи распоряжается этот же PIN.
    c_set_pin: unsafe extern "C" fn(CkUlong, *const u8, CkUlong, *const u8, CkUlong) -> CkRv,
    c_open_session: unsafe extern "C" fn(
        CkUlong,
        CkUlong,
        *mut std::ffi::c_void,
        *mut std::ffi::c_void,
        *mut CkUlong,
    ) -> CkRv,
    c_close_session: unsafe extern "C" fn(CkUlong) -> CkRv,
    _c_close_all_sessions: *mut std::ffi::c_void,
    _c_get_session_info: *mut std::ffi::c_void,
    _c_get_operation_state: *mut std::ffi::c_void,
    _c_set_operation_state: *mut std::ffi::c_void,
    c_login: unsafe extern "C" fn(CkUlong, CkUlong, *const u8, CkUlong) -> CkRv,
    c_logout: unsafe extern "C" fn(CkUlong) -> CkRv,
    c_create_object:
        unsafe extern "C" fn(CkUlong, *const CkAttribute, CkUlong, *mut CkUlong) -> CkRv,
    _c_copy_object: *mut std::ffi::c_void,
    c_destroy_object: unsafe extern "C" fn(CkUlong, CkUlong) -> CkRv,
    _c_get_object_size: *mut std::ffi::c_void,
    c_get_attribute_value:
        unsafe extern "C" fn(CkUlong, CkUlong, *mut CkAttribute, CkUlong) -> CkRv,
    _c_set_attribute_value: *mut std::ffi::c_void,
    c_find_objects_init: unsafe extern "C" fn(CkUlong, *const CkAttribute, CkUlong) -> CkRv,
    c_find_objects: unsafe extern "C" fn(CkUlong, *mut CkUlong, CkUlong, *mut CkUlong) -> CkRv,
    c_find_objects_final: unsafe extern "C" fn(CkUlong) -> CkRv,
    // Дальше — до C_GenerateKeyPair. Порядок строго по v2.40: ошибка в
    // одном указателе сдвинет все следующие, и вызов уйдёт не туда.
    c_encrypt_init: unsafe extern "C" fn(CkUlong, *const CkMechanism, CkUlong) -> CkRv,
    c_encrypt:
        unsafe extern "C" fn(CkUlong, *const u8, CkUlong, *mut u8, *mut CkUlong) -> CkRv,
    _c_encrypt_update: *mut std::ffi::c_void,
    _c_encrypt_final: *mut std::ffi::c_void,
    c_decrypt_init: unsafe extern "C" fn(CkUlong, *const CkMechanism, CkUlong) -> CkRv,
    c_decrypt:
        unsafe extern "C" fn(CkUlong, *const u8, CkUlong, *mut u8, *mut CkUlong) -> CkRv,
    _c_decrypt_update: *mut std::ffi::c_void,
    _c_decrypt_final: *mut std::ffi::c_void,
    _c_digest_init: *mut std::ffi::c_void,
    _c_digest: *mut std::ffi::c_void,
    _c_digest_update: *mut std::ffi::c_void,
    _c_digest_key: *mut std::ffi::c_void,
    _c_digest_final: *mut std::ffi::c_void,
    c_sign_init: unsafe extern "C" fn(CkUlong, *const CkMechanism, CkUlong) -> CkRv,
    c_sign: unsafe extern "C" fn(CkUlong, *const u8, CkUlong, *mut u8, *mut CkUlong) -> CkRv,
    _c_sign_update: *mut std::ffi::c_void,
    _c_sign_final: *mut std::ffi::c_void,
    _c_sign_recover_init: *mut std::ffi::c_void,
    _c_sign_recover: *mut std::ffi::c_void,
    _c_verify_init: *mut std::ffi::c_void,
    _c_verify: *mut std::ffi::c_void,
    _c_verify_update: *mut std::ffi::c_void,
    _c_verify_final: *mut std::ffi::c_void,
    _c_verify_recover_init: *mut std::ffi::c_void,
    _c_verify_recover: *mut std::ffi::c_void,
    _c_digest_encrypt_update: *mut std::ffi::c_void,
    _c_decrypt_digest_update: *mut std::ffi::c_void,
    _c_sign_encrypt_update: *mut std::ffi::c_void,
    _c_decrypt_verify_update: *mut std::ffi::c_void,
    _c_generate_key: *mut std::ffi::c_void,
    c_generate_key_pair: unsafe extern "C" fn(
        CkUlong,
        *const CkMechanism,
        *const CkAttribute,
        CkUlong,
        *const CkAttribute,
        CkUlong,
        *mut CkUlong,
        *mut CkUlong,
    ) -> CkRv,
    // Дальше по v2.40: обёртка ключа, разворот ключа, выработка общего.
    // Первые два не зовём — оставлены непрозрачными, чтобы сдвиг не соврал.
    _c_wrap_key: *mut std::ffi::c_void,
    _c_unwrap_key: *mut std::ffi::c_void,
    c_derive_key: unsafe extern "C" fn(
        CkUlong,
        *const CkMechanism,
        CkUlong,
        *const CkAttribute,
        CkUlong,
        *mut CkUlong,
    ) -> CkRv,
}
}

/// Где искать вендорскую библиотеку. Порядок — от штатного к экзотике;
/// AGENT_PKCS11 побеждает всё (путь к любой PKCS#11, хоть KazToken).
fn library_paths() -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(p) = std::env::var("AGENT_PKCS11") {
        out.push(p.into());
    }
    #[cfg(target_os = "macos")]
    for p in ["/usr/local/lib/librtpkcs11ecp.dylib", "/Library/Frameworks/rtPKCS11ECP.framework/rtPKCS11ECP"] {
        out.push(p.into());
    }
    #[cfg(target_os = "linux")]
    {
        // Свой каталог пользователя — первым: положить библиотеку рядом с
        // собой можно без root, а вендорский пакет ставится не везде.
        if let Ok(home) = std::env::var("HOME") {
            out.push(format!("{home}/.local/lib/librtpkcs11ecp.so").into());
        }
        for p in [
            "/usr/lib/librtpkcs11ecp.so",
            "/usr/lib64/librtpkcs11ecp.so",
            "/usr/lib/x86_64-linux-gnu/librtpkcs11ecp.so",
            "/usr/lib/aarch64-linux-gnu/librtpkcs11ecp.so",
        ] {
            out.push(p.into());
        }
    }
    // Windows: «Драйверы Рутокен» кладут модуль в System32 (64-бит) —
    // туда же, куда его ищут КриптоПро и браузерные плагины.
    #[cfg(windows)]
    {
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        out.push(format!(r"{sys}\System32\rtPKCS11ECP.dll").into());
    }
    out
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim_end().to_string()
}

/// Загрузить вендорскую библиотеку и инициализировать Cryptoki.
/// Библиотека остаётся в памяти до конца процесса: выгрузка после
/// C_Finalize формально безопасна, но вендорские модули этим славятся.
/// То же, что [`load_fl`], но молча: машинный вывод не должен смешиваться
/// с человеческими строчками про путь к библиотеке.
fn load_fl_quiet() -> Result<&'static FnList> {
    let saved = std::env::var("AGENT_RT_QUIET").ok();
    unsafe { std::env::set_var("AGENT_RT_QUIET", "1") };
    let r = load_fl();
    match saved {
        Some(v) => unsafe { std::env::set_var("AGENT_RT_QUIET", v) },
        None => unsafe { std::env::remove_var("AGENT_RT_QUIET") },
    }
    r
}

fn load_fl() -> Result<&'static FnList> {
    let path = library_paths()
        .into_iter()
        .find(|p| p.exists())
        .ok_or_else(|| anyhow!(
            "{}",
            t2(
                "библиотека PKCS#11 не найдена — поставьте librtpkcs11ecp \
                 (rutoken.ru → Поддержка → Драйверы) или укажите путь: \
                 AGENT_PKCS11=/путь/к/библиотеке agent rutoken",
                "the PKCS#11 library was not found — install librtpkcs11ecp \
                 (rutoken.ru → Support → Drivers) or give the path: \
                 AGENT_PKCS11=/path/to/library agent rutoken"
            )
        ))?;
    if std::env::var("AGENT_RT_QUIET").is_err() {
        println!("библиотека: {}", path.display());
    }

    let lib = unsafe { libloading::Library::new(&path) }
        .with_context(|| format!("загрузка {}", path.display()))?;
    let get_list: libloading::Symbol<unsafe extern "C" fn(*mut *mut FnList) -> CkRv> =
        unsafe { lib.get(b"C_GetFunctionList") }.context("в библиотеке нет C_GetFunctionList")?;

    let fl: &'static FnList = unsafe {
        let mut p: *mut FnList = std::ptr::null_mut();
        if get_list(&mut p) != CKR_OK || p.is_null() {
            bail!("C_GetFunctionList отказал");
        }
        let rv = ((*p).c_initialize)(std::ptr::null_mut());
        // 0x191 = CKR_CRYPTOKI_ALREADY_INITIALIZED — не ошибка.
        if rv != CKR_OK && rv != 0x191 {
            bail!("C_Initialize: 0x{rv:x}");
        }
        &*p
    };
    std::mem::forget(lib);
    Ok(fl)
}

/// Слоты с присутствующим токеном.
fn slots(fl: &FnList) -> Result<Vec<CkUlong>> {
    unsafe {
        // Сначала количество, потом список — двухтактный протокол стандарта.
        let mut n: CkUlong = 0;
        let rv = (fl.c_get_slot_list)(1, std::ptr::null_mut(), &mut n);
        if rv != CKR_OK {
            bail!("C_GetSlotList: 0x{rv:x}");
        }
        if n == 0 {
            return Ok(Vec::new());
        }
        let mut v = vec![0 as CkUlong; n as usize];
        (fl.c_get_slot_list)(1, v.as_mut_ptr(), &mut n);
        v.truncate(n as usize);
        Ok(v)
    }
}

/// Разведка: библиотека → слоты → токены. Только чтение, PIN не нужен.
/// То же, что [`probe`], но машинным JSON — для интерфейса.
///
/// Зовётся ОТДЕЛЬНЫМ процессом, а не из демона: вендорская библиотека —
/// чужой код, и грузить его в адресное пространство, где живут ключи
/// шифрования Vault, мы не станем. Демон запускает себя же с этой
/// командой и читает ответ.
pub fn probe_json() -> Result<()> {
    let fl = load_fl_quiet()?;
    let mut items: Vec<String> = Vec::new();
    unsafe {
        for &slot in &slots(fl)? {
            let mut ti = std::mem::zeroed::<CkTokenInfo>();
            if (fl.c_get_token_info)(slot, &mut ti) != CKR_OK
                || ti.flags & CKF_TOKEN_PRESENT == 0
            {
                continue;
            }
            let facts = vault_facts_public(fl, slot);
            let num = |v: CkUlong| -> String {
                if v == CkUlong::MAX { "null".into() } else { v.to_string() }
            };
            items.push(format!(
                r#"{{"slot":{slot},"label":{},"model":{},"vendor":{},"serial":{},"fw":"{}.{}","hw":"{}.{}","mem_free":{},"mem_total":{},"has_vault":{},"recovery":{},"curve":{},"bits":{},"at_ceiling":{},"pin_min":{},"pin_max":{}}}"#,
                json_str(&text(&ti.label)),
                json_str(&text(&ti.model)),
                json_str(&text(&ti.manufacturer_id)),
                json_str(&text(&ti.serial_number)),
                ti.firmware_version.major, ti.firmware_version.minor,
                ti.hardware_version.major, ti.hardware_version.minor,
                num(ti.ul_free_public_memory),
                num(ti.ul_total_public_memory),
                facts.0,
                facts.1,
                json_str(facts.2),
                facts.3,
                facts.4,
                num(ti.ul_min_pin_len),
                num(ti.ul_max_pin_len),
            ));
        }
        (fl.c_finalize)(std::ptr::null_mut());
    }
    println!("{{\"ok\":true,\"tokens\":[{}]}}", items.join(","));
    Ok(())
}

/// Что на токене есть без PIN: (наш Vault, получатель-фраза, чем закрыт
/// ключ Vault и его ли это потолок).
///
/// Заголовок мы кладём публичным объектом ровно для этого: список
/// железок должен отвечать «здесь Vault есть», не спрашивая кода.
/// Вход не делаем: он стоил бы попытки PIN на каждый показ списка.
/// Заодно оттуда же читается, заведён ли резервный код, — он часть
/// заголовка, и оценка готовности узнаёт это, не трогая PIN.
fn vault_facts_public(fl: &FnList, slot: CkUlong) -> (bool, bool, &'static str, u16, bool) {
    unsafe {
        let mut sess: CkUlong = 0;
        if (fl.c_open_session)(
            slot,
            CKF_SERIAL_SESSION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sess,
        ) != CKR_OK
        {
            return (false, false, "", 0, true);
        }
        let raw = find_labeled(fl, sess, CKO_DATA, VAULT_H_LABEL)
            .ok()
            .flatten()
            .and_then(|h| read_value(fl, sess, h).ok());
        (fl.c_close_session)(sess);
        match raw.as_deref().map(crate::vault::decode_rt_header) {
            Some(Ok(h)) => (
                true,
                h.recovery.is_some(),
                h.wrap.name(),
                h.wrap.bits(),
                h.wrap.at_ceiling(),
            ),
            // Объект есть, а разобрать не вышло — считаем, что Vault
            // нашего тут нет: врать «есть» опаснее, чем промолчать.
            _ => (false, false, "", 0, true),
        }
    }
}

/// Экранирование строки в JSON: метки токенов приходят от вендора, и
/// кавычка в них не должна ломать ответ.
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn probe() -> Result<()> {
    let fl = load_fl()?;
    println!("PKCS#11 v{}.{}", fl.version.major, fl.version.minor);

    unsafe {
        let mut info = std::mem::zeroed::<CkInfo>();
        if (fl.c_get_info)(&mut info) == CKR_OK {
            println!(
                "производитель: {} · {}",
                text(&info.manufacturer_id),
                text(&info.library_description)
            );
        }

        let list = slots(fl)?;
        if list.is_empty() {
            println!("токен не подключён — подключите Рутокен/KazToken и повторите");
            (fl.c_finalize)(std::ptr::null_mut());
            return Ok(());
        }

        for &slot in &list {
            let mut ti = std::mem::zeroed::<CkTokenInfo>();
            let rv = (fl.c_get_token_info)(slot, &mut ti);
            if rv != CKR_OK {
                println!("слот {slot}: токен не читается (0x{rv:x})");
                continue;
            }
            if ti.flags & CKF_TOKEN_PRESENT == 0 {
                continue;
            }
            println!("\nслот {slot}:");
            println!("  метка     {}", text(&ti.label));
            println!("  модель    {} · {}", text(&ti.model), text(&ti.manufacturer_id));
            println!("  серийник  {}", text(&ti.serial_number));
            println!(
                "  прошивка  {}.{} · железо {}.{}",
                ti.firmware_version.major, ti.firmware_version.minor,
                ti.hardware_version.major, ti.hardware_version.minor
            );
            println!("  PIN       {}–{} символов", { ti.ul_min_pin_len }, { ti.ul_max_pin_len });
            let cap = |v: CkUlong| -> String {
                // CK_UNAVAILABLE_INFORMATION = !0 — токен не сообщает.
                if v == CkUlong::MAX { "—".into() } else { format!("{v} байт") }
            };
            println!(
                "  память    публичная {} (свободно {}) · приватная {} (свободно {})",
                cap(ti.ul_total_public_memory), cap(ti.ul_free_public_memory),
                cap(ti.ul_total_private_memory), cap(ti.ul_free_private_memory)
            );
        }
        (fl.c_finalize)(std::ptr::null_mut());
    }
    println!("\nразведка прошла · замер ёмкости: agent rutoken spike [СЛОТ]");
    Ok(())
}

/// Свободная память токена (публичная, приватная) — для замера «до/после».
fn free_memory(fl: &FnList, slot: CkUlong) -> (CkUlong, CkUlong) {
    unsafe {
        let mut ti = std::mem::zeroed::<CkTokenInfo>();
        if (fl.c_get_token_info)(slot, &mut ti) != CKR_OK {
            return (CkUlong::MAX, CkUlong::MAX);
        }
        (ti.ul_free_public_memory, ti.ul_free_private_memory)
    }
}

/// Метка наших объектов: спайк убирает за собой только своё, чужие
/// объекты на токене не трогает никогда.
const SPIKE_LABEL: &[u8] = b"xfloat-spike";

/// Создать приватный CKO_DATA нашей меткой. Возвращает хендл объекта.
fn create_data(fl: &FnList, sess: CkUlong, value: &[u8]) -> Result<CkUlong, CkRv> {
    let class = CKO_DATA;
    let yes = CK_TRUE;
    let tpl = [
        CkAttribute { kind: CKA_CLASS, value: &class as *const _ as *mut _, len: std::mem::size_of::<CkUlong>() as CkUlong },
        CkAttribute { kind: CKA_TOKEN, value: &yes as *const _ as *mut _, len: 1 },
        CkAttribute { kind: CKA_PRIVATE, value: &yes as *const _ as *mut _, len: 1 },
        CkAttribute {
            kind: CKA_LABEL,
            value: SPIKE_LABEL.as_ptr() as *mut _,
            len: SPIKE_LABEL.len() as CkUlong,
        },
        CkAttribute {
            kind: CKA_VALUE,
            value: value.as_ptr() as *mut _,
            len: value.len() as CkUlong,
        },
    ];
    let mut h: CkUlong = 0;
    let rv = unsafe { (fl.c_create_object)(sess, tpl.as_ptr(), tpl.len() as CkUlong, &mut h) };
    if rv == CKR_OK {
        Ok(h)
    } else {
        Err(rv)
    }
}

/// Убрать ВСЕ объекты с нашей меткой (в том числе осиротевшие с прошлых
/// прогонов, если процесс прервали). Возвращает, сколько снесено.
fn sweep_spike(fl: &FnList, sess: CkUlong) -> usize {
    let tpl = [CkAttribute {
        kind: CKA_LABEL,
        value: SPIKE_LABEL.as_ptr() as *mut _,
        len: SPIKE_LABEL.len() as CkUlong,
    }];
    let mut killed = 0usize;
    unsafe {
        // Стандарт запрещает менять объекты при живом поиске: сначала
        // собираем ВСЕ хендлы одним проходом, закрываем поиск, потом
        // удаляем. Прежний вариант переоткрывал поиск после каждой пачки
        // и, если удаление не удавалось, находил те же объекты вечно.
        if (fl.c_find_objects_init)(sess, tpl.as_ptr(), 1) != CKR_OK {
            return 0;
        }
        let mut all: Vec<CkUlong> = Vec::new();
        loop {
            let mut buf = [0 as CkUlong; 64];
            let mut got: CkUlong = 0;
            if (fl.c_find_objects)(sess, buf.as_mut_ptr(), 64, &mut got) != CKR_OK || got == 0 {
                break;
            }
            all.extend_from_slice(&buf[..got as usize]);
        }
        (fl.c_find_objects_final)(sess);
        for h in all {
            if (fl.c_destroy_object)(sess, h) == CKR_OK {
                killed += 1;
            }
        }
    }
    killed
}

/// Открыть сессию и войти PIN'ом. Общее для замера и уборки.
fn session(fl: &FnList, slot: CkUlong, pin: &str) -> Result<CkUlong> {
    unsafe {
        let mut sess: CkUlong = 0;
        let rv = (fl.c_open_session)(
            slot,
            CKF_SERIAL_SESSION | CKF_RW_SESSION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sess,
        );
        if rv != CKR_OK {
            bail!("C_OpenSession: 0x{rv:x}");
        }
        let rv = (fl.c_login)(sess, CKU_USER, pin.as_ptr(), pin.len() as CkUlong);
        // 0x100 = CKR_USER_ALREADY_LOGGED_IN — не ошибка.
        if rv != CKR_OK && rv != 0x100 {
            (fl.c_close_session)(sess);
            // Человеку — причина словами, без кода механизма: код он
            // никуда не денет, а «PIN не принят» подсказывает, что
            // делать. Непонятный ответ токена — единственный случай,
            // когда код полезен: с ним можно прийти к нам.
            match rv {
                0xa0 => bail!("PIN не принят"),
                // CKR_PIN_LEN_RANGE: длина вне границ токена — до сверки
                // дело не дошло, попытка цела.
                0xa2 => bail!(
                    "{}",
                    t2(
                        "PIN такой длины этот токен не принимает — попытка не потрачена",
                        "the token does not take a PIN of this length — no attempt was spent"
                    )
                ),
                0xa4 => bail!(
                    "{}",
                    t2(
                        "токен заблокирован: попытки PIN исчерпаны. \
                         Разблокировать может только администратор токена своим кодом",
                        "the token is locked: the PIN attempts are exhausted. \
                         Only the token administrator can unlock it with their own code"
                    )
                ),
                _ => bail!("{}", crate::f2!("токен не пустил (код 0x{rv:x})", "the token refused (code 0x{rv:x})")),
            }
        }
        Ok(sess)
    }
}

/// Выбрать токен: по номеру слота — ровно тому, что печатает разведка, —
/// или по серийнику. Номер и серийник берутся из одного и того же списка,
/// поэтому увиденное человеком число всегда принимается; позиция в списке
/// не годится: она с номером слота не совпадает.
/// Без аргумента — первый токен в портах.
fn pick_slot(fl: &FnList, want: Option<&str>) -> Result<CkUlong> {
    let list = slots(fl)?;
    if list.is_empty() {
        bail!("{}", t2("токен не подключён", "no token is connected"));
    }
    let want = want.map(str::trim).filter(|w| !w.is_empty());
    let Some(want) = want else {
        return Ok(list[0]);
    };
    for &slot in &list {
        if want == slot.to_string() || want.eq_ignore_ascii_case(&serial(fl, slot)) {
            return Ok(slot);
        }
    }
    let have: Vec<String> = list
        .iter()
        .map(|&s| format!("{s} · {}", serial(fl, s)))
        .collect();
    bail!("{}", crate::f2!("нет ни слота, ни серийника «{want}» — подключены: {}", "neither a slot nor a serial “{want}” — in the ports: {}",
        have.join(", ")
    ))
}

/// Серийник токена в слоте; пусто, если токен не читается.
fn serial(fl: &FnList, slot: CkUlong) -> String {
    unsafe {
        let mut ti = std::mem::zeroed::<CkTokenInfo>();
        if (fl.c_get_token_info)(slot, &mut ti) != CKR_OK {
            return String::new();
        }
        text(&ti.serial_number)
    }
}

/// Границы длины PIN, которые сообщает сам токен: (min, max).
/// `CkUlong::MAX` — токен не сказал.
fn pin_limits(fl: &FnList, slot: CkUlong) -> (CkUlong, CkUlong) {
    unsafe {
        let mut ti = std::mem::zeroed::<CkTokenInfo>();
        if (fl.c_get_token_info)(slot, &mut ti) != CKR_OK {
            return (CkUlong::MAX, CkUlong::MAX);
        }
        (ti.ul_min_pin_len, ti.ul_max_pin_len)
    }
}

/// Ярлык нашей пары ключей на токене. Ищем по нему, а не по номеру:
/// номера объектов живут только внутри сессии.
const WRAP_LABEL: &[u8] = b"xfloat-wrap";

/// Найти объект нужного класса по ярлыку. Возвращает `None`, если его
/// ещё нет, — это не ошибка, а «надо завести».
fn find_labeled(
    fl: &FnList,
    sess: CkUlong,
    class: CkUlong,
    want_label: &[u8],
) -> Result<Option<CkUlong>> {
    unsafe {
        let mut cls = class;
        let mut label = want_label.to_vec();
        let tmpl = [
            CkAttribute {
                kind: CKA_CLASS,
                value: (&raw mut cls).cast(),
                len: std::mem::size_of::<CkUlong>() as CkUlong,
            },
            CkAttribute {
                kind: CKA_LABEL,
                value: label.as_mut_ptr().cast(),
                len: label.len() as CkUlong,
            },
        ];
        let rv = (fl.c_find_objects_init)(sess, tmpl.as_ptr(), tmpl.len() as CkUlong);
        if rv != CKR_OK {
            bail!("C_FindObjectsInit: 0x{rv:x}");
        }
        let mut h: CkUlong = 0;
        let mut n: CkUlong = 0;
        let rv = (fl.c_find_objects)(sess, &mut h, 1, &mut n);
        (fl.c_find_objects_final)(sess);
        if rv != CKR_OK {
            bail!("C_FindObjects: 0x{rv:x}");
        }
        Ok((n > 0).then_some(h))
    }
}

/// Ключ-обёртка на борту: RSA-2048, приватная часть НЕ извлекается.
///
/// Смысл ровно тот же, что у слота 9D на YubiKey: ключ, которым
/// разворачивается ключ Vault, физически не покидает железку. Разница
/// только в механизме — у PIV это ECDH на P-256, здесь RSA-OAEP, потому
/// что ECDH у Рутокена идёт по ГОСТ-кривым, а не по P-256.
///
/// Если пара уже есть — возвращаем её, не трогая: перегенерация сделала бы
/// прежние обёртки нечитаемыми, то есть потеряла бы доступ к Vault.
fn ensure_wrap_key(fl: &FnList, sess: CkUlong) -> Result<(CkUlong, CkUlong)> {
    if let (Some(pubk), Some(privk)) = (
        find_labeled(fl, sess, CKO_PUBLIC_KEY, WRAP_LABEL)?,
        find_labeled(fl, sess, CKO_PRIVATE_KEY, WRAP_LABEL)?,
    ) {
        return Ok((pubk, privk));
    }
    unsafe {
        let mech = CkMechanism {
            mechanism: CKM_RSA_PKCS_KEY_PAIR_GEN,
            parameter: std::ptr::null_mut(),
            parameter_len: 0,
        };
        let mut t = CK_TRUE;
        let mut f = 0u8;
        let mut bits: CkUlong = 2048;
        let mut exp = [0x01u8, 0x00, 0x01]; // 65537
        let mut kt = CKK_RSA;
        let mut cls_pub = CKO_PUBLIC_KEY;
        let mut cls_priv = CKO_PRIVATE_KEY;
        let mut label = WRAP_LABEL.to_vec();
        let mut id = WRAP_LABEL.to_vec();

        let a = |kind: CkUlong, p: *mut std::ffi::c_void, len: usize| CkAttribute {
            kind,
            value: p,
            len: len as CkUlong,
        };
        let pub_t = [
            a(CKA_CLASS, (&raw mut cls_pub).cast(), std::mem::size_of::<CkUlong>()),
            a(CKA_KEY_TYPE, (&raw mut kt).cast(), std::mem::size_of::<CkUlong>()),
            a(CKA_TOKEN, (&raw mut t).cast(), 1),
            a(CKA_LABEL, label.as_mut_ptr().cast(), label.len()),
            a(CKA_ID, id.as_mut_ptr().cast(), id.len()),
            a(CKA_ENCRYPT, (&raw mut t).cast(), 1),
            a(CKA_MODULUS_BITS, (&raw mut bits).cast(), std::mem::size_of::<CkUlong>()),
            a(CKA_PUBLIC_EXPONENT, exp.as_mut_ptr().cast(), exp.len()),
        ];
        let priv_t = [
            a(CKA_CLASS, (&raw mut cls_priv).cast(), std::mem::size_of::<CkUlong>()),
            a(CKA_KEY_TYPE, (&raw mut kt).cast(), std::mem::size_of::<CkUlong>()),
            a(CKA_TOKEN, (&raw mut t).cast(), 1),
            a(CKA_PRIVATE, (&raw mut t).cast(), 1),
            a(CKA_LABEL, label.as_mut_ptr().cast(), label.len()),
            a(CKA_ID, id.as_mut_ptr().cast(), id.len()),
            a(CKA_DECRYPT, (&raw mut t).cast(), 1),
            a(CKA_SENSITIVE, (&raw mut t).cast(), 1),
            // Главное свойство: приватная часть не выгружается наружу.
            a(CKA_EXTRACTABLE, (&raw mut f).cast(), 1),
        ];
        let mut pubk: CkUlong = 0;
        let mut privk: CkUlong = 0;
        let rv = (fl.c_generate_key_pair)(
            sess,
            &mech,
            pub_t.as_ptr(),
            pub_t.len() as CkUlong,
            priv_t.as_ptr(),
            priv_t.len() as CkUlong,
            &mut pubk,
            &mut privk,
        );
        if rv != CKR_OK {
            bail!(
                "C_GenerateKeyPair: 0x{rv:x} — {}",
                match rv {
                    0x70 => "механизм RSA этим токеном не поддержан",
                    0x12 => "токен не принял шаблон ключа",
                    _ => "не получилось",
                }
            );
        }
        Ok((pubk, privk))
    }
}

/// Обернуть данные публичной частью: RSA-OAEP/SHA-256.
fn wrap_with(fl: &FnList, sess: CkUlong, pubk: CkUlong, plain: &[u8]) -> Result<Vec<u8>> {
    unsafe {
        let mut params = oaep_sha256();
        let mech = CkMechanism {
            mechanism: CKM_RSA_PKCS_OAEP,
            parameter: (&raw mut params).cast(),
            parameter_len: std::mem::size_of::<CkOaepParams>() as CkUlong,
        };
        let rv = (fl.c_encrypt_init)(sess, &mech, pubk);
        if rv != CKR_OK {
            bail!("C_EncryptInit: 0x{rv:x}");
        }
        // Двухтактный протокол: сперва длина, потом сами байты.
        let mut len: CkUlong = 0;
        let rv = (fl.c_encrypt)(
            sess,
            plain.as_ptr(),
            plain.len() as CkUlong,
            std::ptr::null_mut(),
            &mut len,
        );
        if rv != CKR_OK {
            bail!("{}", crate::f2!("C_Encrypt (длина): 0x{rv:x}", "C_Encrypt (length): 0x{rv:x}"));
        }
        let mut out = vec![0u8; len as usize];
        let rv = (fl.c_encrypt)(
            sess,
            plain.as_ptr(),
            plain.len() as CkUlong,
            out.as_mut_ptr(),
            &mut len,
        );
        if rv != CKR_OK {
            bail!("C_Encrypt: 0x{rv:x}");
        }
        out.truncate(len as usize);
        Ok(out)
    }
}

/// Развернуть приватной частью — она с токена не уходит, операция идёт
/// на борту.
fn unwrap_with(
    fl: &FnList,
    sess: CkUlong,
    privk: CkUlong,
    blob: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    unsafe {
        let mut params = oaep_sha256();
        let mech = CkMechanism {
            mechanism: CKM_RSA_PKCS_OAEP,
            parameter: (&raw mut params).cast(),
            parameter_len: std::mem::size_of::<CkOaepParams>() as CkUlong,
        };
        let rv = (fl.c_decrypt_init)(sess, &mech, privk);
        if rv != CKR_OK {
            bail!("C_DecryptInit: 0x{rv:x}");
        }
        let mut len: CkUlong = 0;
        let rv = (fl.c_decrypt)(
            sess,
            blob.as_ptr(),
            blob.len() as CkUlong,
            std::ptr::null_mut(),
            &mut len,
        );
        if rv != CKR_OK {
            bail!("{}", crate::f2!("C_Decrypt (длина): 0x{rv:x}", "C_Decrypt (length): 0x{rv:x}"));
        }
        let mut out = zeroize::Zeroizing::new(vec![0u8; len as usize]);
        let rv = (fl.c_decrypt)(
            sess,
            blob.as_ptr(),
            blob.len() as CkUlong,
            out.as_mut_ptr(),
            &mut len,
        );
        if rv != CKR_OK {
            bail!("C_Decrypt: 0x{rv:x}");
        }
        out.truncate(len as usize);
        Ok(out)
    }
}

/// Шаг 2 плана на живом железе: завести ключ-обёртку и доказать, что он
/// работает — обернуть случайные 32 байта (размер нашего DEK) и развернуть
/// обратно. Ничего чужого не трогаем и Vault не подключаем: сперва
/// механизм, потом уже интеграция.
const SSH_LABEL: &[u8] = b"xfloat-ssh";

/// Пара для подписи SSH на борту токена: RSA-2048, приватная часть НЕ
/// извлекается.
///
/// Почему RSA-2048 и почему это не суррогат. У YubiKey ключ SSH живёт в
/// слоте 9A, и там ровно та же RSA-2048 (`ssh::SSH_ALG`): на прошивках до
/// 5.7 ECDSA задета EUCLEAK, поэтому подписываем RSA. У Рутокена ЭЦП 2.0
/// кривых NIST нет вовсе, а ГОСТ-механизмы OpenSSH не понимает. Значит
/// RSA-2048 здесь — и потолок железки, и в точности то же, что на ключе:
/// паритет настоящий, а не «похоже».
///
/// Место на борту освободилось не само. Пока ключ Vault заворачивался
/// RSA-OAEP, единственная RSA-пара была занята им — отсюда и запись в
/// плане, что подпись SSH на токене невозможна. С переездом обёртки на
/// ГОСТ Р 34.10-2012 (512) RSA освободилась. На токенах ПРЕЖНЕЙ сборки
/// обёртка так и осталась RSA — там просто заводится ВТОРАЯ пара под
/// своим ярлыком: PKCS#11 это позволяет, а 2 КБ на неё есть всегда.
///
/// Пара уже есть — возвращаем её нетронутой: перегенерация сменила бы
/// открытый ключ, и человек потерял бы доступ ко всем серверам разом.
fn ensure_ssh_key(fl: &FnList, sess: CkUlong) -> Result<(CkUlong, CkUlong)> {
    if let (Some(pubk), Some(privk)) = (
        find_labeled(fl, sess, CKO_PUBLIC_KEY, SSH_LABEL)?,
        find_labeled(fl, sess, CKO_PRIVATE_KEY, SSH_LABEL)?,
    ) {
        return Ok((pubk, privk));
    }
    unsafe {
        let mech = CkMechanism {
            mechanism: CKM_RSA_PKCS_KEY_PAIR_GEN,
            parameter: std::ptr::null_mut(),
            parameter_len: 0,
        };
        let mut t = CK_TRUE;
        let mut f = 0u8;
        let mut bits: CkUlong = 2048;
        let mut exp = [0x01u8, 0x00, 0x01]; // 65537
        let mut kt = CKK_RSA;
        let mut cls_pub = CKO_PUBLIC_KEY;
        let mut cls_priv = CKO_PRIVATE_KEY;
        let mut label = SSH_LABEL.to_vec();
        let mut id = SSH_LABEL.to_vec();

        let a = |kind: CkUlong, p: *mut std::ffi::c_void, len: usize| CkAttribute {
            kind,
            value: p,
            len: len as CkUlong,
        };
        // Ключ ПОДПИСИ, а не шифрования: разводим назначения, чтобы пара
        // SSH не могла быть использована как обёртка Vault и наоборот.
        let pub_t = [
            a(CKA_CLASS, (&raw mut cls_pub).cast(), std::mem::size_of::<CkUlong>()),
            a(CKA_KEY_TYPE, (&raw mut kt).cast(), std::mem::size_of::<CkUlong>()),
            a(CKA_TOKEN, (&raw mut t).cast(), 1),
            a(CKA_LABEL, label.as_mut_ptr().cast(), label.len()),
            a(CKA_ID, id.as_mut_ptr().cast(), id.len()),
            a(CKA_VERIFY, (&raw mut t).cast(), 1),
            a(CKA_MODULUS_BITS, (&raw mut bits).cast(), std::mem::size_of::<CkUlong>()),
            a(CKA_PUBLIC_EXPONENT, exp.as_mut_ptr().cast(), exp.len()),
        ];
        let priv_t = [
            a(CKA_CLASS, (&raw mut cls_priv).cast(), std::mem::size_of::<CkUlong>()),
            a(CKA_KEY_TYPE, (&raw mut kt).cast(), std::mem::size_of::<CkUlong>()),
            a(CKA_TOKEN, (&raw mut t).cast(), 1),
            a(CKA_PRIVATE, (&raw mut t).cast(), 1),
            a(CKA_LABEL, label.as_mut_ptr().cast(), label.len()),
            a(CKA_ID, id.as_mut_ptr().cast(), id.len()),
            a(CKA_SIGN, (&raw mut t).cast(), 1),
            a(CKA_SENSITIVE, (&raw mut t).cast(), 1),
            // Главное свойство: приватная часть не выгружается наружу.
            a(CKA_EXTRACTABLE, (&raw mut f).cast(), 1),
        ];
        let mut pubk: CkUlong = 0;
        let mut privk: CkUlong = 0;
        let rv = (fl.c_generate_key_pair)(
            sess,
            &mech,
            pub_t.as_ptr(),
            pub_t.len() as CkUlong,
            priv_t.as_ptr(),
            priv_t.len() as CkUlong,
            &mut pubk,
            &mut privk,
        );
        if rv != CKR_OK {
            bail!(
                "C_GenerateKeyPair (SSH): 0x{rv:x} — {}",
                match rv {
                    0x70 => "механизм RSA этим токеном не поддержан",
                    0x12 => "токен не принял шаблон ключа подписи",
                    0x31 => "на токене не хватило места под ещё одну пару",
                    _ => "не получилось",
                }
            );
        }
        Ok((pubk, privk))
    }
}

/// Открытая часть ключа SSH: модуль и экспонента.
///
/// PKCS#11 отдаёт их отдельными атрибутами, и это проще, чем на PIV: там
/// приходится разбирать DER-структуру SPKI руками.
fn ssh_parts(fl: &FnList, sess: CkUlong, pubk: CkUlong) -> Result<(Vec<u8>, Vec<u8>)> {
    let n = read_attr(fl, sess, pubk, CKA_MODULUS).context(t2("модуль ключа SSH", "the SSH key modulus"))?;
    let e = read_attr(fl, sess, pubk, CKA_PUBLIC_EXPONENT).context(t2("экспонента ключа SSH", "the SSH key exponent"))?;
    Ok((n, e))
}

/// Подписать готовый DigestInfo ключом SSH.
///
/// `CKM_RSA_PKCS` в режиме подписи САМ добавляет набивку PKCS#1 v1.5 и
/// ждёт на входе именно DigestInfo — тот самый, что `ssh.rs` уже собирает
/// для PIV. На PIV карта делает голое возведение в степень, и набивку мы
/// собираем руками; здесь этого не нужно, и одинаковый вход у обоих путей
/// — приятное следствие, а не совпадение.
fn ssh_sign_with(
    fl: &FnList,
    sess: CkUlong,
    privk: CkUlong,
    digest_info: &[u8],
) -> Result<Vec<u8>> {
    unsafe {
        let mech = CkMechanism {
            mechanism: CKM_RSA_PKCS,
            parameter: std::ptr::null_mut(),
            parameter_len: 0,
        };
        let rv = (fl.c_sign_init)(sess, &mech, privk);
        if rv != CKR_OK {
            bail!("C_SignInit: 0x{rv:x}");
        }
        let mut len: CkUlong = 0;
        let rv = (fl.c_sign)(
            sess,
            digest_info.as_ptr(),
            digest_info.len() as CkUlong,
            std::ptr::null_mut(),
            &mut len,
        );
        if rv != CKR_OK {
            bail!("{}", crate::f2!("C_Sign (длина): 0x{rv:x}", "C_Sign (length): 0x{rv:x}"));
        }
        let mut out = vec![0u8; len as usize];
        let rv = (fl.c_sign)(
            sess,
            digest_info.as_ptr(),
            digest_info.len() as CkUlong,
            out.as_mut_ptr(),
            &mut len,
        );
        if rv != CKR_OK {
            bail!("C_Sign: 0x{rv:x}");
        }
        out.truncate(len as usize);
        Ok(out)
    }
}

pub fn wrap_selftest(pin: &str, want_slot: Option<&str>) -> Result<()> {
    let fl = load_fl()?;
    let slot = pick_slot(fl, want_slot)?;
    let sess = session(fl, slot, pin)?;
    let out = (|| -> Result<()> {
        let (pubk, privk) = ensure_wrap_key(fl, sess)?;
        println!("ключ-обёртка на борту: RSA-2048, приватная часть не извлекается");

        let mut dek = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut dek);
        let blob = wrap_with(fl, sess, pubk, &dek)?;
        println!("обёрнуто: {} байт → {} байт шифротекста", dek.len(), blob.len());

        let back = unwrap_with(fl, sess, privk, &blob)?;
        if back.as_slice() != dek {
            bail!("{}", t2("развернулось НЕ ТО — механизм соврал, интеграцию не начинать", "the unwrap produced the WRONG thing — the mechanism lied, do not start the integration"));
        }
        println!("развернулось байт в байт — шаг 2 доказан на железе");

        // Порча шифротекста должна ломать разворот, иначе «проверка»
        // ничего не проверяет.
        let mut bad = blob.clone();
        bad[0] ^= 0xff;
        match unwrap_with(fl, sess, privk, &bad) {
            Ok(_) => bail!("{}", t2("испорченный шифротекст развернулся — это не OAEP", "a corrupted ciphertext unwrapped — this is not OAEP")),
            Err(_) => println!("испорченный шифротекст отвергнут, как и должно"),
        }
        Ok(())
    })();
    unsafe {
        (fl.c_logout)(sess);
        (fl.c_close_session)(sess);
        (fl.c_finalize)(std::ptr::null_mut());
    }
    out
}

/// Убрать наши объекты, ничего не записывая. Нужна, если замер прервали
/// на полпути: свои следы снимаем, чужие объекты не трогаем.
pub fn clean(pin: &str, want_slot: Option<&str>) -> Result<()> {
    let fl = load_fl()?;
    let slot = pick_slot(fl, want_slot)?;
    let sess = session(fl, slot, pin)?;
    let (p0, v0) = free_memory(fl, slot);
    let killed = sweep_spike(fl, sess);
    let (p1, v1) = free_memory(fl, slot);
    println!("слот {slot}: снято объектов {killed}");
    println!("свободно: было публичная {p0} / приватная {v0} → стало {p1} / {v1}");
    unsafe {
        (fl.c_logout)(sess);
        (fl.c_close_session)(sess);
        (fl.c_finalize)(std::ptr::null_mut());
    }
    Ok(())
}

/// Замер Vault Рутокена — шаг 3 плана: влезет ли
/// зеркало Vault и каким размером чанка его резать. Пишем CKO_DATA до
/// отказа, потом убираем за собой. Цифры — с живого токена, не из бумаг.
pub fn spike(pin: &str, want_slot: Option<&str>) -> Result<()> {
    let fl = load_fl()?;
    let slot = pick_slot(fl, want_slot)?;
    let sess = session(fl, slot, pin)?;

    unsafe {
        let (pub0, priv0) = free_memory(fl, slot);
        println!("\nслот {slot} · свободно до: публичная {pub0} · приватная {priv0} байт");

        // Прибрать хвосты прошлых прогонов, чтобы замер был честным.
        let old = sweep_spike(fl, sess);
        if old > 0 {
            println!("убрано осиротевших объектов прошлых прогонов: {old}");
        }

        // 1. Максимальный размер ОДНОГО объекта — бисекция, как на PIV.
        let (mut lo, mut hi) = (1usize, 65536usize);
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            match create_data(fl, sess, &vec![0xa5u8; mid]) {
                Ok(h) => {
                    (fl.c_destroy_object)(sess, h);
                    lo = mid;
                }
                Err(_) => hi = mid - 1,
            }
        }
        println!("максимум одного объекта: {lo} байт");

        // 2. Суммарная ёмкость объектами по 3000 байт (чанк как на PIV).
        const CHUNK: usize = 3000;
        let mut made = Vec::new();
        let mut total = 0usize;
        loop {
            match create_data(fl, sess, &vec![0x5au8; CHUNK]) {
                Ok(h) => {
                    made.push(h);
                    total += CHUNK;
                    if made.len() > 64 {
                        break; // хватит: Vault кратно меньше
                    }
                }
                Err(rv) => {
                    println!("отказ на {}-м объекте: 0x{rv:x}", made.len() + 1);
                    break;
                }
            }
        }
        let (pub1, priv1) = free_memory(fl, slot);
        println!(
            "записано объектов по {CHUNK} Б: {} · суммарно {total} байт ({:.1} КБ)",
            made.len(),
            total as f64 / 1024.0
        );
        println!("свободно после: публичная {pub1} · приватная {priv1} байт");

        // 3. Убрать за собой — токен должен вернуться как был.
        let killed = sweep_spike(fl, sess);
        let (pub2, priv2) = free_memory(fl, slot);
        println!("прибрано объектов: {killed} · свободно снова: публичная {pub2} · приватная {priv2}");
        if pub2 < pub0 || priv2 < priv0 {
            println!("ВНИМАНИЕ: память вернулась не полностью — проверьте токен вручную");
        }

        (fl.c_logout)(sess);
        (fl.c_close_session)(sess);
        (fl.c_finalize)(std::ptr::null_mut());
    }
    Ok(())
}

// ————————————————————————————————————————————————————————————————
// Vault Vault на токене
//
// Раскладка та же по смыслу, что на YubiKey: объект-заголовок с
// обёртками DEK и объекты-чанки с шифротекстом. Разница в носителе —
// вместо объектов данных PIV здесь CKO_DATA, и они крупнее: замер на
// живом токене дал 32 997 байт на
// объект против 3 046 у PIV.
// ————————————————————————————————————————————————————————————————

/// Ярлык объекта-заголовка. Ищем объекты по ярлыку, а не по номеру:
/// номера (хендлы) живут только внутри сессии.
const VAULT_H_LABEL: &[u8] = b"xfloat-vault-h";

/// Ярлык чанка. Номер в ярлыке, а не в отдельном атрибуте: искать по
/// ярлыку токен умеет сам, и порядок восстанавливается без догадок.
fn chunk_label(i: usize) -> Vec<u8> {
    format!("xfloat-vault-{i}").into_bytes()
}

pub const RT_CHUNK: usize = 15_000;
pub const RT_MAX_CHUNKS: usize = 3;

/// Прочитать CKA_VALUE объекта.
fn read_value(fl: &FnList, sess: CkUlong, obj: CkUlong) -> Result<Vec<u8>> {
    read_attr(fl, sess, obj, CKA_VALUE)
}

/// Прочитать любой атрибут объекта. Протокол двухтактный: сперва длина,
/// потом байты.
fn read_attr(fl: &FnList, sess: CkUlong, obj: CkUlong, kind: CkUlong) -> Result<Vec<u8>> {
    unsafe {
        let mut a = [CkAttribute { kind, value: std::ptr::null_mut(), len: 0 }];
        let rv = (fl.c_get_attribute_value)(sess, obj, a.as_mut_ptr(), 1);
        if rv != CKR_OK {
            bail!("C_GetAttributeValue (длина): 0x{rv:x}");
        }
        let mut buf = vec![0u8; a[0].len as usize];
        a[0].value = buf.as_mut_ptr().cast();
        let rv = (fl.c_get_attribute_value)(sess, obj, a.as_mut_ptr(), 1);
        if rv != CKR_OK {
            bail!("C_GetAttributeValue: 0x{rv:x}");
        }
        buf.truncate(a[0].len as usize);
        Ok(buf)
    }
}

/// Создать CKO_DATA с нашим ярлыком.
///
/// `private` — нужен ли вход PIN'ом, чтобы объект ПРОЧИТАТЬ. Заголовок
/// оставляем публичным, как на PIV: в нём только обёрнутые ключи, а
/// читать его надо и до входа — чтобы ответить «на этой железке Vault
/// есть». Чанки, наоборот, приватные: на PIV они публичны вынужденно
/// (объекты данных PIV читаются без PIN), здесь же токен умеет закрыть
/// их сам. Ослаблять то, что железка даёт даром, незачем.
fn create_labeled(
    fl: &FnList,
    sess: CkUlong,
    label: &[u8],
    value: &[u8],
    private: bool,
) -> Result<CkUlong> {
    let class = CKO_DATA;
    let yes = CK_TRUE;
    let no = 0u8;
    let priv_flag: *const u8 = if private { &yes } else { &no };
    let tpl = [
        CkAttribute { kind: CKA_CLASS, value: &class as *const _ as *mut _, len: std::mem::size_of::<CkUlong>() as CkUlong },
        CkAttribute { kind: CKA_TOKEN, value: &yes as *const _ as *mut _, len: 1 },
        CkAttribute { kind: CKA_PRIVATE, value: priv_flag as *mut _, len: 1 },
        CkAttribute { kind: CKA_LABEL, value: label.as_ptr() as *mut _, len: label.len() as CkUlong },
        CkAttribute { kind: CKA_VALUE, value: value.as_ptr() as *mut _, len: value.len() as CkUlong },
    ];
    let mut h: CkUlong = 0;
    let rv = unsafe { (fl.c_create_object)(sess, tpl.as_ptr(), tpl.len() as CkUlong, &mut h) };
    if rv != CKR_OK {
        bail!("{}", crate::f2!("C_CreateObject ({} байт): 0x{rv:x} — {}", "C_CreateObject ({} bytes): 0x{rv:x} — {}",
            value.len(),
            match rv {
                0xd0 => "токен не принял шаблон объекта",
                0x82 => "на токене кончилось место",
                _ => "не записалось",
            }
        ));
    }
    Ok(h)
}

/// Снести все объекты с этим ярлыком. Своё убираем, чужое не трогаем.
fn destroy_labeled(fl: &FnList, sess: CkUlong, label: &[u8]) -> usize {
    let tpl = [CkAttribute {
        kind: CKA_LABEL,
        value: label.as_ptr() as *mut _,
        len: label.len() as CkUlong,
    }];
    let mut killed = 0usize;
    unsafe {
        if (fl.c_find_objects_init)(sess, tpl.as_ptr(), 1) != CKR_OK {
            return 0;
        }
        // Стандарт запрещает менять объекты при живом поиске: сперва
        // собираем хендлы, закрываем поиск, потом удаляем.
        let mut all: Vec<CkUlong> = Vec::new();
        loop {
            let mut buf = [0 as CkUlong; 32];
            let mut got: CkUlong = 0;
            if (fl.c_find_objects)(sess, buf.as_mut_ptr(), 32, &mut got) != CKR_OK || got == 0 {
                break;
            }
            all.extend_from_slice(&buf[..got as usize]);
        }
        (fl.c_find_objects_final)(sess);
        for h in all {
            if (fl.c_destroy_object)(sess, h) == CKR_OK {
                killed += 1;
            }
        }
    }
    killed
}

/// Записать объект с ярлыком, заменив прежний. Замены «на месте» в
/// PKCS#11 нет: сносим старый и создаём новый.
fn put_labeled(
    fl: &FnList,
    sess: CkUlong,
    label: &[u8],
    value: &[u8],
    private: bool,
) -> Result<()> {
    destroy_labeled(fl, sess, label);
    create_labeled(fl, sess, label, value, private)?;
    Ok(())
}

/// Живая сессия с токеном: слот, соединение, выполненный вход.
///
/// Это ровно то же, чем для YubiKey служит `card::Session`: состояние
/// «PIN проверен» живёт в соединении, а не на железке, и умирает вместе
/// с ним. Сессия НЕ зовёт C_Finalize при закрытии — библиотека остаётся
/// инициализированной на процесс, иначе следующая сессия в том же
/// процессе получила бы мёртвую таблицу функций.
pub struct Session {
    fl: &'static FnList,
    slot: CkUlong,
    sess: CkUlong,
}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            (self.fl.c_logout)(self.sess);
            (self.fl.c_close_session)(self.sess);
        }
    }
}

impl Session {
    /// Открыть сессию и войти PIN'ом.
    pub fn open(want_slot: Option<&str>, pin: &str) -> Result<Session> {
        let fl = load_fl_quiet()?;
        let slot = pick_slot(fl, want_slot)?;
        let sess = session(fl, slot, pin)?;
        Ok(Session { fl, slot, sess })
    }

    pub fn serial(&self) -> String {
        serial(self.fl, self.slot)
    }

    // На unix CkUlong и есть u64, на Windows — u32: приведение нужно там.
    #[allow(clippy::unnecessary_cast)]
    pub fn slot(&self) -> u64 {
        self.slot as u64
    }

    /// Завести ключ-обёртку, если его ещё нет. Возвращает (публичный,
    /// приватный) хендлы.
    fn keys(&self) -> Result<(CkUlong, CkUlong)> {
        ensure_wrap_key(self.fl, self.sess)
    }

    /// Есть ли на токене наш ключ-обёртка. Не заводит его.
    pub fn has_wrap_key(&self) -> Result<bool> {
        Ok(find_labeled(self.fl, self.sess, CKO_PRIVATE_KEY, WRAP_LABEL)?.is_some())
    }

    /// Обернуть DEK ключом токена. Публичной части хватило бы и без
    /// токена, но брать её всё равно у него: так исключён случай
    /// «обернули не тем ключом».
    pub fn wrap_dek(&self, dek: &[u8; 32]) -> Result<Vec<u8>> {
        let (pubk, _) = self.keys()?;
        wrap_with(self.fl, self.sess, pubk, dek)
    }

    /// Развернуть DEK на борту токена.
    pub fn unwrap_dek(&self, wrapped: &[u8]) -> Result<zeroize::Zeroizing<[u8; 32]>> {
        let (_, privk) = self.keys()?;
        let out = unwrap_with(self.fl, self.sess, privk, wrapped)
            .context("DEK не разворачивается — не тот токен или битый заголовок")?;
        if out.len() != 32 {
            bail!("развернулось {} байт вместо 32 — это не наш DEK", out.len());
        }
        let mut dek = zeroize::Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(&out);
        Ok(dek)
    }

    /// Постоянная ГОСТ-пара на борту; заводится, если её ещё нет.
    /// Возвращает открытую часть — она нужна для выработки.
    pub fn ensure_gost_key(&self) -> Result<Vec<u8>> {
        let pubk = match find_labeled(self.fl, self.sess, CKO_PUBLIC_KEY, GOST_LABEL)? {
            Some(h) => h,
            None => {
                // Пары нет — заводим. Перегенерация существующей сделала
                // бы прежние обёртки нечитаемыми, то есть потеряла бы
                // доступ к Vault, поэтому ищем перед тем, как создавать.
                let (pubk, _) = gost_keypair(
                    self.fl,
                    self.sess,
                    GOST_LABEL,
                    true,
                    512,
                    &OID_GOST12_512_A,
                    &OID_GOST12_HASH_512,
                )?;
                pubk
            }
        };
        read_value(self.fl, self.sess, pubk)
    }

    /// Есть ли на токене наша ГОСТ-пара. Не заводит её.
    pub fn has_gost_key(&self) -> Result<bool> {
        Ok(find_labeled(self.fl, self.sess, CKO_PRIVATE_KEY, GOST_LABEL)?.is_some())
    }

    /// Есть ли на токене ключ SSH. Не заводит его: «ключа нет» — обычное
    /// состояние, а не поломка, и заводить его молча нельзя (это две
    /// секунды генерации и новый открытый ключ, который надо разнести
    /// по серверам).
    pub fn has_ssh_key(&self) -> Result<bool> {
        Ok(find_labeled(self.fl, self.sess, CKO_PRIVATE_KEY, SSH_LABEL)?.is_some())
    }

    /// Завести ключ SSH, если его нет, и отдать открытую часть (n, e).
    pub fn ensure_ssh_key(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let (pubk, _privk) = ensure_ssh_key(self.fl, self.sess)?;
        ssh_parts(self.fl, self.sess, pubk)
    }

    /// Открытая часть ключа SSH (n, e). Ключа нет — так и говорим,
    /// а не заводим втихую.
    pub fn ssh_pubkey(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let pubk = find_labeled(self.fl, self.sess, CKO_PUBLIC_KEY, SSH_LABEL)?
            .context(t2("на токене нет ключа SSH — сделайте `agent ssh-init`", "the token has no SSH key — run `agent ssh-init`"))?;
        ssh_parts(self.fl, self.sess, pubk)
    }

    /// Подписать DigestInfo ключом SSH токена.
    pub fn ssh_sign(&self, digest_info: &[u8]) -> Result<Vec<u8>> {
        let privk = find_labeled(self.fl, self.sess, CKO_PRIVATE_KEY, SSH_LABEL)?
            .context(t2("на токене нет ключа SSH — сделайте `agent ssh-init`", "the token has no SSH key — run `agent ssh-init`"))?;
        ssh_sign_with(self.fl, self.sess, privk, digest_info)
    }

    /// Выработать общий секрет ДЛЯ ЗАПИСИ: эфемерная пара заводится на
    /// борту, согласуется с постоянной, приватная часть эфемерной тут же
    /// уничтожается. Наружу уходят открытая часть, UKM и сам секрет —
    /// ровно то же, что даёт ECDH на карте.
    pub fn gost_seal(&self) -> Result<GostAgreed> {
        use rand::RngCore;
        let stat_pub = self.ensure_gost_key()?;
        // Прибираем следы прерванной прошлой попытки: иначе поиск по
        // ярлыку найдёт чужую эфемерную пару.
        destroy_labeled(self.fl, self.sess, GOST_EPH);
        destroy_labeled(self.fl, self.sess, GOST_SECRET);
        let (eph_pub, eph_priv) = gost_keypair(
            self.fl,
            self.sess,
            GOST_EPH,
            true,
            512,
            &OID_GOST12_512_A,
            &OID_GOST12_HASH_512,
        )?;
        let out = (|| -> Result<GostAgreed> {
            let eph_val = read_value(self.fl, self.sess, eph_pub)?;
            let mut ukm = [0u8; 8];
            rand::thread_rng().fill_bytes(&mut ukm);
            let shared = gost_derive(
                self.fl,
                self.sess,
                eph_priv,
                &stat_pub,
                &ukm,
                CKM_KDF_GOSTR3411_2012_256,
            )?;
            Ok((eph_val, ukm, shared))
        })();
        // Эфемерная пара мертва в любом случае — и на успехе, и на
        // ошибке: оставить её на токене значит оставить второй ключ к
        // тому же секрету.
        destroy_labeled(self.fl, self.sess, GOST_EPH);
        destroy_labeled(self.fl, self.sess, GOST_SECRET);
        out
    }

    /// Тот же секрет ДЛЯ ЧТЕНИЯ: постоянная пара плюс открытая часть
    /// эфемерной из заголовка.
    pub fn gost_open(&self, eph_pub: &[u8], ukm: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let privk = find_labeled(self.fl, self.sess, CKO_PRIVATE_KEY, GOST_LABEL)?
            .ok_or_else(|| anyhow!("{}", t2("на токене нет ключа Vault — он подготовлен не нами", "the token has no vault key — it was not prepared by us")))?;
        destroy_labeled(self.fl, self.sess, GOST_SECRET);
        let out = gost_derive(
            self.fl,
            self.sess,
            privk,
            eph_pub,
            ukm,
            CKM_KDF_GOSTR3411_2012_256,
        );
        destroy_labeled(self.fl, self.sess, GOST_SECRET);
        out
    }

    /// Заголовок Vault с токена — сырыми байтами. Разбор формата живёт
    /// в одном месте (vault.rs), и через трубу помощника заголовок едет
    /// как есть, не пересобираясь по дороге.
    pub fn read_header_raw(&self) -> Result<Vec<u8>> {
        let h = find_labeled(self.fl, self.sess, CKO_DATA, VAULT_H_LABEL)?
            .ok_or_else(|| anyhow!("{}", t2("нет заголовка — токен ещё не подготовлен", "no header — the token is not prepared yet")))?;
        read_value(self.fl, self.sess, h)
    }

    /// Заголовок Vault с токена.
    pub fn read_header(&self) -> Result<crate::vault::RtHeader> {
        crate::vault::decode_rt_header(&self.read_header_raw()?)
    }

    /// Есть ли на токене наш Vault. Ошибку чтения считаем за «нет»:
    /// признак показывают человеку, и «не знаю» ему бесполезно.
    pub fn has_vault(&self) -> bool {
        self.read_header().is_ok()
    }

    /// Собрать шифротекст Vault из чанков.
    pub fn read_blob(&self, n: usize) -> Result<Vec<u8>> {
        let mut blob = Vec::new();
        for i in 0..n {
            let label = chunk_label(i);
            let h = find_labeled(self.fl, self.sess, CKO_DATA, &label)?
                .ok_or_else(|| anyhow!("чанк {i} отсутствует"))?;
            blob.extend_from_slice(&read_value(self.fl, self.sess, h)?);
        }
        Ok(blob)
    }

    /// Записать Vault: чанки и заголовок. Возвращает число чанков.
    ///
    /// Порядок — чанки, потом заголовок: заголовок несёт их число, и
    /// пока он старый, старым остаётся и всё описание Vault. Обрыв
    /// посередине этим не лечится (чанки уже перезаписаны), поэтому
    /// снаружи есть журнал отката — тот же, что у PIV.
    pub fn write_vault(&self, blob: &[u8], h: &crate::vault::RtHeader) -> Result<usize> {
        let parts: Vec<&[u8]> = blob.chunks(RT_CHUNK).collect();
        if parts.len() > RT_MAX_CHUNKS {
            bail!(
                "Vault не влезает: {} байт при пределе {} — потолок общий у всех железок, \
                 чтобы Vault всегда ложился на любую из них",
                blob.len(),
                RT_CHUNK * RT_MAX_CHUNKS
            );
        }
        // Снимок ПЕРЕД первой записью. Заголовок и чанки — разные объекты
        // токена, а запись идёт секундами (3 КБ/с): выдернули посреди —
        // и остались бы новые чанки при старом заголовке, то есть Vault,
        // не читаемый ничем.
        self.snapshot()?;
        for (i, part) in parts.iter().enumerate() {
            put_labeled(self.fl, self.sess, &chunk_label(i), part, true)
                .with_context(|| format!("запись чанка {i}"))?;
        }
        // Хвост прежнего Vault: Vault мог укоротиться, а у токена-«только
        // обёртки» чанков не остаётся вовсе. Прежние объекты открылись бы
        // тем же обычным DEK — то есть зеркало продолжало бы лежать на
        // железке, про которую обещано обратное.
        for i in parts.len()..RT_MAX_CHUNKS {
            destroy_labeled(self.fl, self.sess, &chunk_label(i));
        }
        let header = crate::vault::encode_rt_header(parts.len() as u8, h);
        put_labeled(self.fl, self.sess, VAULT_H_LABEL, &header, false)
            .context(t2("запись заголовка на токен", "writing the header to the token"))?;
        // Дошли до конца — состояние на токене согласовано.
        crate::vault::rt_rollback_done();
        Ok(parts.len())
    }

    /// То же, но заголовок пришёл сырыми байтами (через помощника).
    /// Число чанков в них не смотрим: его знает только тот, кто пишет.
    pub fn write_vault_raw(&self, blob: &[u8], header: &[u8]) -> Result<usize> {
        let h = crate::vault::decode_rt_header(header)?;
        self.write_vault(blob, &h)
    }

    /// Сменить PIN. Длину проверяет токен (у Rutoken ECP 6–249),
    /// но пустой и совпадающий со старым отсекаем сами: первое токен
    /// отвергнет невнятной ошибкой, второе примет молча, и человек
    /// будет уверен, что код сменил.
    pub fn set_pin(&self, old_pin: &str, new_pin: &str) -> Result<()> {
        if new_pin.trim().is_empty() {
            bail!("новый PIN пуст");
        }
        if new_pin == old_pin {
            bail!("{}", t2("новый PIN совпадает со старым", "the new PIN is the same as the old one"));
        }
        // Своя граница длины у токена: её задаёт политика, и у сброшенного
        // утилитой «Актива» она обычно 6. Говорим это словами ДО вызова —
        // иначе человек получил бы голый код 0xa1 и не понял бы, что делать.
        let (min, max) = pin_limits(self.fl, self.slot);
        let n = new_pin.chars().count() as CkUlong;
        if min != CkUlong::MAX && n < min {
            bail!("{}", crate::f2!(
                "этот Рутокен требует PIN не короче {min} цифр — так настроен сам токен",
                "this Rutoken needs a PIN of at least {min} digits — the token itself is set up so"
            ));
        }
        if max != CkUlong::MAX && max > 0 && n > max {
            bail!("{}", crate::f2!(
                "этот Рутокен принимает PIN не длиннее {max} цифр",
                "this Rutoken takes a PIN of at most {max} digits"
            ));
        }
        let rv = unsafe {
            (self.fl.c_set_pin)(
                self.sess,
                old_pin.as_ptr(),
                old_pin.len() as CkUlong,
                new_pin.as_ptr(),
                new_pin.len() as CkUlong,
            )
        };
        if rv != CKR_OK {
            bail!(
                "C_SetPIN: 0x{rv:x} — {}",
                match rv {
                    0xa0 => "текущий PIN не принят",
                    0xa1 => "новый PIN не подходит по длине или составу",
                    0xa4 => "PIN заблокирован",
                    _ => "токен отказал",
                }
            );
        }
        Ok(())
    }

    /// Снимок прежнего состояния в журнал отката.
    fn snapshot(&self) -> Result<()> {
        let header = self.read_header_raw().ok();
        let mut chunks = Vec::new();
        if let Some(raw) = &header {
            if let Ok(h) = crate::vault::decode_rt_header(raw) {
                for i in 0..h.chunks {
                    match find_labeled(self.fl, self.sess, CKO_DATA, &chunk_label(i)) {
                        Ok(Some(obj)) => chunks.push(read_value(self.fl, self.sess, obj)?),
                        // Чанка нет — состояние и так неполное, снимать
                        // дальше нечего: журнал опишет то, что есть.
                        _ => break,
                    }
                }
            }
        }
        crate::vault::rt_save_rollback(header.as_deref(), &chunks)
    }

    /// Вернуть токен к состоянию до оборванной записи. Журнал НЕ убираем:
    /// снимается он только когда Vault доказанно открылся — иначе обрыв
    /// уже посреди отката оставил бы нас без сети.
    pub fn rollback(&self) -> Result<()> {
        let (header, chunks) = crate::vault::rt_rollback_frames()?;
        for (i, ch) in chunks.iter().enumerate() {
            put_labeled(self.fl, self.sess, &chunk_label(i), ch, true)
                .with_context(|| format!("восстановление чанка {i}"))?;
        }
        for i in chunks.len()..RT_MAX_CHUNKS {
            destroy_labeled(self.fl, self.sess, &chunk_label(i));
        }
        put_labeled(self.fl, self.sess, VAULT_H_LABEL, &header, false)
            .context(t2("восстановление заголовка на токене", "restoring the header on the token"))?;
        Ok(())
    }

    /// Снять с токена ВСЁ наше: заголовок, чанки, ключ-обёртка.
    /// Чужие объекты не трогаем — на токене может жить чужая ЭЦП.
    pub fn wipe(&self) -> usize {
        let mut n = destroy_labeled(self.fl, self.sess, VAULT_H_LABEL);
        for i in 0..RT_MAX_CHUNKS {
            n += destroy_labeled(self.fl, self.sess, &chunk_label(i));
        }
        n += destroy_labeled(self.fl, self.sess, WRAP_LABEL);
        n += destroy_labeled(self.fl, self.sess, GOST_LABEL);
        n += destroy_labeled(self.fl, self.sess, SSH_LABEL);
        n += destroy_labeled(self.fl, self.sess, GOST_EPH);
        n += destroy_labeled(self.fl, self.sess, GOST_SECRET);
        // Следы спайков — они тоже наши, и оставлять их на токене,
        // который человек уносит, незачем.
        for l in [SPIKE_LABEL, VKO_STATIC, VKO_EPH, VKO_SECRET] {
            n += destroy_labeled(self.fl, self.sess, l);
        }
        n
    }
}

/// Круг по Vault на живом токене: завести ключ, обернуть два DEK,
/// записать Vault из случайных байт, прочитать обратно и сверить.
/// Ничего чужого не трогает и убирает за собой ровно то, что записала.
pub fn vault_selftest(pin: &str, want_slot: Option<&str>) -> Result<()> {
    use rand::RngCore;
    let s = Session::open(want_slot, pin)?;
    println!("токен {} · слот {}", s.serial(), s.slot());

    if s.has_vault() {
        bail!(
            "{}",
            t2(
                "на токене уже есть Vault — проверка его не тронет, но и не полезет: \
                 возьмите чистый токен или снимите Vault сознательно (agent rutoken clean)",
                "the token already has a vault — the check will neither touch it nor poke into it: \
                 take a clean token or remove the vault deliberately (agent rutoken clean)"
            )
        );
    }

    let mut dek_n = [0u8; 32];
    let mut dek_c = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut dek_n);
    rand::thread_rng().fill_bytes(&mut dek_c);
    // Спайк носителя проверяет VAULT, поэтому обёртка здесь самая
    // простая из рабочих — RSA: согласование ГОСТ доказывается отдельной
    // командой, и мешать два предмета в одной проверке незачем.
    let h = crate::vault::RtHeader {
        chunks: 0,
        wrap: crate::vault::RtWrap::Rsa {
            n: s.wrap_dek(&dek_n)?,
            c: s.wrap_dek(&dek_c)?,
        },
        recovery: None,
    };
    println!("обёртки DEK заведены");

    // Пишем СРАЗУ ПОТОЛОК — 45 000 байт: и нарезка проверена, и ответ на
    // главный вопрос («влезет ли Vault целиком») получен на железе, а не
    // выведен из чисел замера. Заодно видно, сколько это занимает
    // времени: запись на токен идёт через USB и APDU, и «влезает» без
    // «за сколько» — половина ответа.
    let mut blob = vec![0u8; RT_CHUNK * RT_MAX_CHUNKS];
    rand::thread_rng().fill_bytes(&mut blob);
    let t0 = std::time::Instant::now();
    let chunks = s.write_vault(&blob, &h)?;
    let took = t0.elapsed();
    println!(
        "записано чанков: {chunks} ({} байт) за {:.1} с",
        blob.len(),
        took.as_secs_f64()
    );

    let back = s.read_header()?;
    if back.chunks != chunks {
        bail!("заголовок говорит про {} чанков вместо {chunks}", back.chunks);
    }
    let t1 = std::time::Instant::now();
    let got = s.read_blob(back.chunks)?;
    println!("прочитано за {:.1} с", t1.elapsed().as_secs_f64());
    if got != blob {
        bail!("{}", t2("Vault прочитался НЕ байт в байт — носитель врёт, интеграцию не начинать", "the vault did not read back byte for byte — the medium lies, do not start the integration"));
    }
    println!("Vault прочитан байт в байт");

    let crate::vault::RtWrap::Rsa { n, c } = &back.wrap else {
        bail!("заголовок вернулся не тем, чем записан");
    };
    let open_n = s.unwrap_dek(n)?;
    let open_c = s.unwrap_dek(c)?;
    if open_n.as_slice() != dek_n || open_c.as_slice() != dek_c {
        bail!("DEK развернулись не те");
    }
    println!("оба DEK развернулись на борту");

    let n = s.wipe();
    println!("прибрано объектов: {n} — токен вернулся как был");
    Ok(())
}

/// Снять с токена наш Vault целиком: заголовок, чанки, ключ-обёртка.
/// Отправная точка выдачи токена человеку — то же, что `wipe_card` для
/// PIV, только чужого на токене не трогаем: там может жить ЭЦП, к
/// которой мы отношения не имеем.
pub fn wipe_vault(pin: &str, want_slot: Option<&str>) -> Result<()> {
    let s = Session::open(want_slot, pin)?;
    let had = s.has_vault();
    let n = s.wipe();
    println!(
        "токен {}: снято объектов {n}{}",
        s.serial(),
        if had { " — Vault удалён" } else { " (Vault не было)" }
    );
    Ok(())
}

/// Что железка умеет НА САМОМ ДЕЛЕ: список механизмов и допустимые длины
/// ключей. Нужна ровно для одного вопроса — «взяли ли мы самое сильное,
/// что есть у этого токена». Отвечать на него по документации вендора
/// нельзя: документация описывает семейство, а в руках конкретная модель
/// с конкретной прошивкой.
///
/// Только чтение, PIN не нужен.
pub fn mechanisms(want_slot: Option<&str>) -> Result<()> {
    let fl = load_fl()?;
    let slot = pick_slot(fl, want_slot)?;
    println!("токен {} · слот {slot}", serial(fl, slot));
    unsafe {
        let mut n: CkUlong = 0;
        let rv = (fl.c_get_mechanism_list)(slot, std::ptr::null_mut(), &mut n);
        if rv != CKR_OK {
            bail!("C_GetMechanismList: 0x{rv:x}");
        }
        let mut list = vec![0 as CkUlong; n as usize];
        (fl.c_get_mechanism_list)(slot, list.as_mut_ptr(), &mut n);
        list.truncate(n as usize);
        println!("механизмов всего: {}", list.len());

        // Имена — только тем, что нас касается: чем можно завернуть ключ
        // Vault и чем подписать. Остальное печатаем номером: врать
        // названием того, чего мы не проверяли, незачем.
        let name = |m: CkUlong| -> Option<&'static str> {
            Some(match m {
                0x0000 => "CKM_RSA_PKCS_KEY_PAIR_GEN",
                0x0001 => "CKM_RSA_PKCS — шифрование/подпись",
                0x0003 => "CKM_RSA_X_509",
                0x0009 => "CKM_RSA_PKCS_OAEP — им и заворачиваем ключ Vault",
                0x0006 => "CKM_SHA1_RSA_PKCS",
                0x000d => "CKM_RSA_PKCS_PSS",
                0x0040 => "CKM_SHA256_RSA_PKCS",
                0x0041 => "CKM_SHA384_RSA_PKCS",
                0x0042 => "CKM_SHA512_RSA_PKCS",
                // Номера — по PKCS#11 v2.40, §2.9 (ГОСТ). Подписать не тем
                // именем здесь особенно вредно: по этому выводу решают,
                // каким механизмом заворачивать ключ Vault.
                0x1200 => "CKM_GOSTR3410_KEY_PAIR_GEN — генерация пары ГОСТ Р 34.10-2012",
                0x1201 => "CKM_GOSTR3410 — подпись",
                0x1202 => "CKM_GOSTR3410_WITH_GOSTR3411 — подпись с хешем",
                0x1203 => "CKM_GOSTR3410_KEY_WRAP — обёртка ключа",
                0x1204 => "CKM_GOSTR3410_DERIVE — VKO, СОГЛАСОВАНИЕ КЛЮЧА",
                0x1210 => "CKM_GOSTR3411 — хеш ГОСТ Р 34.11-2012",
                0x1220 => "CKM_GOST28147_KEY_GEN",
                0x1221 => "CKM_GOST28147_ECB",
                0x1222 => "CKM_GOST28147",
                0x1223 => "CKM_GOST28147_MAC",
                0x1224 => "CKM_GOST28147_KEY_WRAP — обёртка ключа симметрикой",
                0x1040 => "CKM_EC_KEY_PAIR_GEN — генерация пары на кривой NIST",
                0x1041 => "CKM_ECDSA — подпись",
                0x1050 => "CKM_ECDH1_DERIVE — ECDH, как на PIV",
                _ => return None,
            })
        };
        for m in list {
            let mut info = std::mem::zeroed::<CkMechInfo>();
            let sizes = if (fl.c_get_mechanism_info)(slot, m, &mut info) == CKR_OK
                && info.max_key_size > 0
            {
                format!(" · ключ {}–{} бит", { info.min_key_size }, { info.max_key_size })
            } else {
                String::new()
            };
            match name(m) {
                Some(n) => println!("  0x{m:04x}  {n}{sizes}"),
                None => println!("  0x{m:04x}{sizes}"),
            }
        }
        (fl.c_finalize)(std::ptr::null_mut());
    }
    Ok(())
}

/// Согласованный секрет для записи: открытая часть эфемерной пары, UKM
/// и сам секрет — ровно то же, что даёт ECDH на карте.
pub type GostAgreed = (Vec<u8>, [u8; 8], zeroize::Zeroizing<Vec<u8>>);

/// Постоянная ГОСТ-пара токена: то же назначение, что у слота 9D и у
/// RSA-пары, — ею разворачивается ключ Vault, и наружу она не выходит.
const GOST_LABEL: &[u8] = b"xfloat-wrap-gost";
/// Эфемерная пара живёт ровно на одну выработку. Сессионным объектом
/// токен ГОСТ-ключи держать отказывается, поэтому время её жизни держим
/// мы: завели — выработали — снесли.
const GOST_EPH: &[u8] = b"xfloat-wrap-eph";
/// Выведенный общий секрет как объект токена — тоже на один раз.
const GOST_SECRET: &[u8] = b"xfloat-wrap-secret";

/// Ярлыки объектов спайка VKO — чтобы прибрать за собой ровно своё.
const VKO_STATIC: &[u8] = b"xfloat-vko-static";
const VKO_EPH: &[u8] = b"xfloat-vko-eph";
const VKO_SECRET: &[u8] = b"xfloat-vko-secret";
const CKA_DERIVE: CkUlong = 0x010c;

/// Завести пару ГОСТ Р 34.10-2012 (512) — статическую на токене либо
/// эфемерную в сессии. Возвращает (публичный, приватный).
fn gost_keypair(
    fl: &FnList,
    sess: CkUlong,
    label: &[u8],
    on_token: bool,
    bits: u16,
    params_oid: &[u8],
    hash_oid: &[u8],
) -> Result<(CkUlong, CkUlong)> {
    unsafe {
        let mech = CkMechanism {
            mechanism: if bits == 512 {
                CKM_GOSTR3410_512_KEY_PAIR_GEN
            } else {
                CKM_GOSTR3410_KEY_PAIR_GEN
            },
            parameter: std::ptr::null_mut(),
            parameter_len: 0,
        };
        let mut t = CK_TRUE;
        let mut f = 0u8;
        let mut tok = if on_token { CK_TRUE } else { 0u8 };
        let mut kt = if bits == 512 { CKK_GOSTR3410_512 } else { CKK_GOSTR3410_256 };
        let mut cls_pub = CKO_PUBLIC_KEY;
        let mut cls_priv = CKO_PRIVATE_KEY;
        let mut lab = label.to_vec();
        let mut params = params_oid.to_vec();
        let mut hash = hash_oid.to_vec();
        let a = |kind: CkUlong, p: *mut std::ffi::c_void, len: usize| CkAttribute {
            kind,
            value: p,
            len: len as CkUlong,
        };
        let u = std::mem::size_of::<CkUlong>();
        let pub_t = [
            a(CKA_CLASS, (&raw mut cls_pub).cast(), u),
            a(CKA_KEY_TYPE, (&raw mut kt).cast(), u),
            a(CKA_TOKEN, (&raw mut tok).cast(), 1),
            a(CKA_LABEL, lab.as_mut_ptr().cast(), lab.len()),
            a(CKA_GOSTR3410_PARAMS, params.as_mut_ptr().cast(), params.len()),
            a(CKA_GOSTR3411_PARAMS, hash.as_mut_ptr().cast(), hash.len()),
        ];
        let priv_t = [
            a(CKA_CLASS, (&raw mut cls_priv).cast(), u),
            a(CKA_KEY_TYPE, (&raw mut kt).cast(), u),
            a(CKA_TOKEN, (&raw mut tok).cast(), 1),
            a(CKA_PRIVATE, (&raw mut t).cast(), 1),
            a(CKA_LABEL, lab.as_mut_ptr().cast(), lab.len()),
            a(CKA_SENSITIVE, (&raw mut t).cast(), 1),
            a(CKA_EXTRACTABLE, (&raw mut f).cast(), 1),
            // Главное свойство для VKO: этим ключом разрешено вырабатывать
            // общий секрет. Без него токен откажет уже на C_DeriveKey.
            a(CKA_DERIVE, (&raw mut t).cast(), 1),
            a(CKA_GOSTR3410_PARAMS, params.as_mut_ptr().cast(), params.len()),
            a(CKA_GOSTR3411_PARAMS, hash.as_mut_ptr().cast(), hash.len()),
        ];
        let mut pubk: CkUlong = 0;
        let mut privk: CkUlong = 0;
        let rv = (fl.c_generate_key_pair)(
            sess,
            &mech,
            pub_t.as_ptr(),
            pub_t.len() as CkUlong,
            priv_t.as_ptr(),
            priv_t.len() as CkUlong,
            &mut pubk,
            &mut privk,
        );
        if rv != CKR_OK {
            bail!("{}", crate::f2!("C_GenerateKeyPair (ГОСТ {bits}): 0x{rv:x}", "C_GenerateKeyPair (GOST {bits}): 0x{rv:x}"));
        }
        Ok((pubk, privk))
    }
}

/// Выработать общий секрет: наш приватный ключ + открытая часть
/// встречной стороны (VKO ГОСТ Р 34.10-2012).
///
/// **Параметры механизма — плоский массив байт, а не структура**, и
/// именно на этом всё и спотыкалось: `CK_GOSTR3410_DERIVE_PARAMS` из
/// заголовков описывает ГОСТ-2001, а у 2012 раскладка своя, нигде не
/// описанная — «ни в стандарте, ни в расширениях», как отвечает сам
/// «Актив». Раскладка взята из примера их SDK:
///
/// | смещение | что |
/// |---|---|
/// | 0 | функция диверсификации, 4 байта, младшим байтом вперёд |
/// | 4 | длина открытой части, 4 байта |
/// | 8 | открытая часть как есть (64 байта у 256-битной пары, 128 у 512-битной) |
/// | 8+len | длина UKM, 4 байта |
/// | 12+len | UKM |
///
/// Выведенный ключ просим ГОСТ-28147 и НЕ секретным: только так его
/// значение можно забрать на хост и продолжить нашим HKDF + AES-256-GCM,
/// то есть тем же путём, что и на YubiKey.
fn gost_derive(
    fl: &FnList,
    sess: CkUlong,
    base_priv: CkUlong,
    peer_pub_value: &[u8],
    ukm: &[u8],
    kdf_kind: CkUlong,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    unsafe {
        let le = |v: CkUlong| -> [u8; 4] { (v as u32).to_le_bytes() };
        let mut params = Vec::with_capacity(12 + peer_pub_value.len() + ukm.len());
        params.extend_from_slice(&le(kdf_kind));
        params.extend_from_slice(&le(peer_pub_value.len() as CkUlong));
        params.extend_from_slice(peer_pub_value);
        params.extend_from_slice(&le(ukm.len() as CkUlong));
        params.extend_from_slice(ukm);

        let mech = CkMechanism {
            mechanism: CKM_GOSTR3410_2012_DERIVE,
            parameter: params.as_mut_ptr().cast(),
            parameter_len: params.len() as CkUlong,
        };
        let mut cls = CKO_SECRET_KEY;
        let mut kt = CKK_GOST28147;
        let mut t = CK_TRUE;
        let mut f = 0u8;
        let mut lab = VKO_SECRET.to_vec();
        let u = std::mem::size_of::<CkUlong>();
        let a = |kind: CkUlong, p: *mut std::ffi::c_void, l: usize| CkAttribute {
            kind,
            value: p,
            len: l as CkUlong,
        };
        let tmpl = [
            a(CKA_CLASS, (&raw mut cls).cast(), u),
            a(CKA_KEY_TYPE, (&raw mut kt).cast(), u),
            a(CKA_TOKEN, (&raw mut f).cast(), 1),
            a(CKA_MODIFIABLE, (&raw mut t).cast(), 1),
            a(CKA_PRIVATE, (&raw mut t).cast(), 1),
            a(CKA_LABEL, lab.as_mut_ptr().cast(), lab.len()),
            // Значение задаёт токен — место под него пустое.
            a(CKA_VALUE, std::ptr::null_mut(), 0),
            a(CKA_EXTRACTABLE, (&raw mut t).cast(), 1),
            a(CKA_SENSITIVE, (&raw mut f).cast(), 1),
        ];
        let mut key: CkUlong = 0;
        let rv = (fl.c_derive_key)(
            sess,
            &mech,
            base_priv,
            tmpl.as_ptr(),
            tmpl.len() as CkUlong,
            &mut key,
        );
        if rv != CKR_OK {
            bail!(
                "C_DeriveKey (VKO): 0x{rv:x} — {}",
                match rv {
                    0x70 => "механизм не поддержан",
                    0x71 => "токен не принял параметры механизма",
                    0x12 => "токен не принял шаблон выведенного ключа",
                    0x68 => "ключ не годится для выработки общего секрета",
                    0x1b9 => "токен не принял открытую часть встречной стороны",
                    _ => "не получилось",
                }
            );
        }
        Ok(zeroize::Zeroizing::new(read_value(fl, sess, key)?))
    }
}

/// Спайк ГОСТ-VKO: самое сильное, что этот токен может дать обёртке
/// ключа Vault.
///
/// Проверяем ровно то, от чего зависит замысел: (1) заводится ли пара
/// ГОСТ Р 34.10-2012 на 512 бит, (2) работает ли выработка общего ключа
/// ОБЕИМИ сторонами — эфемерной и статической, (3) сходятся ли секреты
/// байт в байт, (4) отдаёт ли токен выведенный секрет наружу. Последнее
/// решает архитектуру: отдаёт — дальше наш обычный HKDF + AES-256-GCM,
/// один путь кода с YubiKey; не отдаёт — пришлось бы заворачивать DEK
/// симметрикой на борту.
///
/// Эфемерная пара живёт В СЕССИИ и умирает вместе с ней; за собой
/// прибираем всё.
pub fn vko_selftest(pin: &str, want_slot: Option<&str>) -> Result<()> {
    use rand::RngCore;
    let s = Session::open(want_slot, pin)?;
    println!("токен {} · слот {}", s.serial(), s.slot());
    let (fl, sess) = (s.fl, s.sess);
    for l in [VKO_STATIC, VKO_EPH, VKO_SECRET] {
        destroy_labeled(fl, sess, l);
    }

    // Описания механизма ГОСТ-2012 нет ни в стандарте, ни в расширениях
    // (это прямой ответ «Актива» на их форуме), а SDK с примерами у нас
    // нет. Значит перебираем то, что вообще может отличаться: длину
    // ключа и способ диверсификации. Перебор — по одному разу каждый,
    // и всё убирается за собой.
    // Перебирать больше нечего: раскладка параметров взята из примера
    // вендорского SDK. Осталось доказать, что она работает на нашем
    // железе — и что секрет выходит наружу, иначе замысел «дальше как на
    // YubiKey» не состоится.
    let mut best: Option<(u16, &str, &str)> = None;
    let sets: [(u16, &str, &[u8], &[u8]); 2] = [
        (512, "2012-512-A", &OID_GOST12_512_A, &OID_GOST12_HASH_512),
        (256, "КриптоПро-A (2001)", &OID_CP_A_2001, &OID_CP_HASH_94),
    ];
    for (bits, set_name, poid, hoid) in sets {
        for (kdf, kdf_name) in [(CKM_KDF_GOSTR3411_2012_256, "KDF ГОСТ Р 34.11-2012-256")] {
            print!("ГОСТ {bits} · {set_name} · {kdf_name}: ");
            let r = (|| -> Result<usize> {
                let (spub, spriv) = gost_keypair(fl, sess, VKO_STATIC, true, bits, poid, hoid)?;
                let sval = read_value(fl, sess, spub)?;
                let (epub, epriv) = gost_keypair(fl, sess, VKO_EPH, true, bits, poid, hoid)?;
                let eval = read_value(fl, sess, epub)?;
                let mut ukm = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut ukm);
                let a = gost_derive(fl, sess, epriv, &sval, &ukm, kdf)?;
                destroy_labeled(fl, sess, VKO_SECRET);
                let b = gost_derive(fl, sess, spriv, &eval, &ukm, kdf)?;
                if a.as_slice() != b.as_slice() {
                    bail!("{}", t2("секреты НЕ совпали", "the secrets did NOT match"));
                }
                if a.iter().all(|&x| x == 0) {
                    bail!("{}", t2("секрет из одних нулей", "the secret is all zeros"));
                }
                Ok(a.len())
            })();
            for l in [VKO_STATIC, VKO_EPH, VKO_SECRET] {
                destroy_labeled(fl, sess, l);
            }
            match r {
                Ok(n) => {
                    println!("СОШЛОСЬ, общий секрет {n} байт, извлекается");
                    if best.is_none() {
                        best = Some((bits, set_name, kdf_name));
                    }
                }
                Err(e) => println!("{e}"),
            }
        }
    }
    match best {
        Some((bits, set_name, kdf)) => println!(
            "\nитог: сильнейшее рабочее согласование — ГОСТ {bits} бит, паранабор {set_name}, {kdf}"
        ),
        None => println!("\nитог: согласование не заработало ни в одном сочетании"),
    }
    Ok(())
}

/// Раскладка структур — против pkcs11.h. Ошибка здесь не видна ни
/// компилятору, ни тестам с железом на маке: на Windows она жила с
/// первого дня и роняла помощника на первом же вызове.
#[cfg(test)]
mod layout {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    #[cfg(windows)]
    fn windows_pack1_ulong32() {
        assert_eq!(size_of::<CkUlong>(), 4);
        assert_eq!(offset_of!(FnList, c_initialize), 2);
        assert_eq!(size_of::<CkTokenInfo>(), 160);
        assert_eq!(size_of::<CkInfo>(), 72);
        assert_eq!(size_of::<CkAttribute>(), 16);
        assert_eq!(size_of::<CkMechanism>(), 16);
        assert_eq!(size_of::<CkMechInfo>(), 12);
        assert_eq!(size_of::<CkOaepParams>(), 24);
    }

    #[test]
    #[cfg(all(unix, target_pointer_width = "64"))]
    fn unix_natural_ulong64() {
        assert_eq!(size_of::<CkUlong>(), 8);
        assert_eq!(offset_of!(FnList, c_initialize), 8);
        assert_eq!(size_of::<CkTokenInfo>(), 208);
        assert_eq!(size_of::<CkInfo>(), 88);
        assert_eq!(size_of::<CkAttribute>(), 24);
        assert_eq!(size_of::<CkMechanism>(), 24);
        assert_eq!(size_of::<CkMechInfo>(), 24);
        assert_eq!(size_of::<CkOaepParams>(), 40);
    }
}
