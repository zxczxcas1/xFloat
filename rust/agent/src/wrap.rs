//! Обёртка ключа Vault: ECIES на слоте 9D.
//!
//! Карта делает ECDH своим неизвлекаемым ключом; из общего секрета через
//! HKDF получается ключ-обёртка, которым закрыт DEK. Набивки нет вовсе —
//! значит нечего реализовывать вручную и негде ошибиться с постоянным
//! временем, как это было бы с RSA-OAEP.
//!
//! Кривых две. **P-384 — потолок YubiKey для этой задачи**, и новые
//! ключи заводятся на ней: 192 бита против 128 у P-256. Сильнее на PIV
//! не будет ни на какой прошивке — X25519 (5.7+) это те же 128, а
//! RSA-4096 слабее P-384 и всё равно не поддержан крейтом. P-256
//! остаётся, потому что на ней живут уже настроенные ключи, и ломать их
//! ради единообразия нельзя.
//!
//! EUCLEAK (YSA-2024-03) затрагивает только ECDSA-подпись; выработка
//! общего ключа не задета, поэтому эллиптика здесь безопасна и на 5.4.

use crate::daemon::t2;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{anyhow, bail, Result};
use hkdf::Hkdf;
use p256::ecdh::EphemeralSecret;
use p256::{EncodedPoint, PublicKey};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Два ключа-обёртки из ОДНОГО ECDH, разведённые строкой контекста.
/// Обычный кэшируется после разблокировки, критичный — никогда: иначе
/// касание на критичных записях было бы декорацией, ведь кэшированным
/// ключом расшифровывается всё подряд.
const INFO_NORM: &[u8] = b"secrets-yubikey/vault-kek/norm/v1";
const INFO_CRIT: &[u8] = b"secrets-yubikey/vault-kek/crit/v1";
/// Для P-384 строки контекста ДРУГИЕ. Строка HKDF привязывает ключ к
/// кривой: один и тот же общий секрет на разных кривых не даст один и
/// тот же KEK, и перепутать их нельзя даже по ошибке в коде. У P-256
/// строки оставлены прежними — иначе настроенные ключи перестали бы
/// открываться.
const INFO_NORM_384: &[u8] = b"secrets-yubikey/vault-kek/norm/p384/v1";
const INFO_CRIT_384: &[u8] = b"secrets-yubikey/vault-kek/crit/p384/v1";
/// То же для ГОСТ-согласования на Рутокене: общий секрет приходит с
/// токена, а дальше путь ОДИН И ТОТ ЖЕ — HKDF и AES-256-GCM.
const INFO_NORM_GOST: &[u8] = b"secrets-yubikey/vault-kek/norm/gost512/v1";
const INFO_CRIT_GOST: &[u8] = b"secrets-yubikey/vault-kek/crit/gost512/v1";

/// Кривая, на которой построена обёртка ключа Vault.
///
/// Первые две — NIST, живут на YubiKey; третья — ГОСТ, живёт на
/// Рутокене. Общее у всех одно: из согласованного секрета через HKDF
/// выводятся два ключа-обёртки, и DEK закрыты AES-256-GCM. Разница
/// только в том, ЧЕМ считается общий секрет и где.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Curve {
    P256,
    P384,
    /// ГОСТ Р 34.10-2012, 512 бит. Согласование (VKO) считает сам
    /// токен: ГОСТ-математики на хосте у нас нет и не заводится.
    Gost512,
}

impl Curve {
    /// Длина несжатой точки: 1 байт признака + две координаты.
    pub fn point_len(self) -> usize {
        match self {
            Curve::P256 => 65,
            Curve::P384 => 97,
            // У ГОСТ-ключа открытая часть — две координаты по 64 байта,
            // без байта-признака: так её отдаёт токен.
            Curve::Gost512 => 128,
        }
    }
    /// Признак в заголовке v4.
    pub fn tag(self) -> u8 {
        match self {
            Curve::P256 => 1,
            Curve::P384 => 2,
            Curve::Gost512 => 3,
        }
    }
    pub fn from_tag(t: u8) -> Result<Curve> {
        match t {
            1 => Ok(Curve::P256),
            2 => Ok(Curve::P384),
            3 => Ok(Curve::Gost512),
            _ => bail!("{}", crate::f2!("кривая {t} нам незнакома — ключ подготовлен другой сборкой", "curve {t} is unknown to us — the key was prepared by another build")),
        }
    }
    /// Как называть человеку.
    pub fn name(self) -> &'static str {
        match self {
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
            Curve::Gost512 => "ГОСТ Р 34.10-2012 (512)",
        }
    }
    /// Стойкость в битах — то, чем эта кривая закрывает ключ Vault.
    pub fn bits(self) -> u16 {
        match self {
            Curve::P256 => 128,
            Curve::P384 => 192,
            Curve::Gost512 => 256,
        }
    }
    fn info(self, tier: Tier) -> &'static [u8] {
        match (self, tier) {
            (Curve::P256, Tier::Norm) => INFO_NORM,
            (Curve::P256, Tier::Crit) => INFO_CRIT,
            (Curve::P384, Tier::Norm) => INFO_NORM_384,
            (Curve::P384, Tier::Crit) => INFO_CRIT_384,
            (Curve::Gost512, Tier::Norm) => INFO_NORM_GOST,
            (Curve::Gost512, Tier::Crit) => INFO_CRIT_GOST,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Tier {
    Norm,
    Crit,
}
const AAD: &[u8] = b"dek-wrap-v1";

/// Точка эфемерного ключа P-256 — её длина зашита в заголовках v2 и v3,
/// где кривая одна и не названа. В v4 длина пишется явно.
pub const POINT_LEN: usize = 65;

/// Результат обёртки двух DEK: (точка эфемерного, nonce+ct обычного,
/// nonce+ct критичного).
pub type SealedDeks = (Vec<u8>, [u8; 12], Vec<u8>, [u8; 12], Vec<u8>);

/// То же без точки — там, где согласование считает сама железка.
pub type WrappedDeks = ([u8; 12], Vec<u8>, [u8; 12], Vec<u8>);

fn kek(curve: Curve, shared: &[u8], tier: Tier) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, shared);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(curve.info(tier), out.as_mut()).expect("32 байта всегда влезают");
    out
}

/// Закрыть оба DEK ГОТОВЫМ общим секретом. Там, где согласование
/// считает сама железка (Рутокен), эфемерной пары на хосте нет вовсе —
/// а дальше всё то же: HKDF, два ключа-обёртки, AES-256-GCM.
pub fn seal_deks_with_shared(
    curve: Curve,
    shared: &[u8],
    norm: &[u8; 32],
    crit: &[u8; 32],
) -> Result<WrappedDeks> {
    use rand::RngCore;
    let one = |tier: Tier, dek: &[u8; 32]| -> Result<([u8; 12], Vec<u8>)> {
        let k = kek(curve, shared, tier);
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ct = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(k.as_ref()))
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: dek, aad: AAD })
            .map_err(|_| anyhow!("обёртка DEK"))?;
        Ok((nonce, ct))
    };
    let (n1, c1) = one(Tier::Norm, norm)?;
    let (n2, c2) = one(Tier::Crit, crit)?;
    Ok((n1, c1, n2, c2))
}

/// Закрыть DEK для этого ключа. Считает эфемерный ECDH на хосте —
/// карта при этом не нужна, хватает её открытой точки.
/// Возвращает (точка эфемерного ключа, nonce, шифротекст DEK).
pub fn seal_deks(
    curve: Curve,
    card_point: &[u8],
    norm: &[u8; 32],
    crit: &[u8; 32],
) -> Result<SealedDeks> {
    // Общий секрет считаем на нужной кривой; дальше всё одинаково.
    let (eph_point, shared): (Vec<u8>, Zeroizing<Vec<u8>>) = match curve {
        // Согласование ГОСТ считает токен, а не хост: сюда с этой
        // кривой не приходят вовсе.
        Curve::Gost512 => bail!("{}", t2("ГОСТ-согласование считает токен, а не хост", "the GOST agreement is computed by the token, not the host")),
        Curve::P256 => {
            let point = EncodedPoint::from_bytes(card_point)
                .map_err(|_| anyhow!("{}", t2("открытая точка ключа неразборна", "the public point of the key cannot be parsed")))?;
            let card_pub = PublicKey::from_sec1_bytes(point.as_bytes())
                .map_err(|_| anyhow!("{}", t2("точка не лежит на кривой P-256", "the point does not lie on curve P-256")))?;
            let eph = EphemeralSecret::random(&mut rand::thread_rng());
            let p = EncodedPoint::from(eph.public_key()).as_bytes().to_vec();
            let s = eph.diffie_hellman(&card_pub);
            (p, Zeroizing::new(s.raw_secret_bytes().to_vec()))
        }
        Curve::P384 => {
            use p384::ecdh::EphemeralSecret as Eph384;
            use p384::{EncodedPoint as Point384, PublicKey as Pub384};
            let point = Point384::from_bytes(card_point)
                .map_err(|_| anyhow!("{}", t2("открытая точка ключа неразборна", "the public point of the key cannot be parsed")))?;
            let card_pub = Pub384::from_sec1_bytes(point.as_bytes())
                .map_err(|_| anyhow!("{}", t2("точка не лежит на кривой P-384", "the point does not lie on curve P-384")))?;
            let eph = Eph384::random(&mut rand::thread_rng());
            let p = Point384::from(eph.public_key()).as_bytes().to_vec();
            let s = eph.diffie_hellman(&card_pub);
            (p, Zeroizing::new(s.raw_secret_bytes().to_vec()))
        }
    };
    let (n1, c1, n2, c2) = seal_deks_with_shared(curve, &shared, norm, crit)?;
    Ok((eph_point, n1, c1, n2, c2))
}

/// Раскрыть DEK. `shared` приходит с карты — она посчитала ECDH своим
/// закрытым ключом, который наружу не выходит.
pub fn open_dek(
    curve: Curve,
    shared: &[u8],
    tier: Tier,
    nonce: &[u8; 12],
    ct: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let k = kek(curve, shared, tier);
    let pt = Zeroizing::new(
        Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(k.as_ref()))
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: AAD })
            .map_err(|_| anyhow!("DEK не разворачивается — не тот ключ или битый заголовок"))?,
    );
    if pt.len() != 32 {
        bail!("DEK неверной длины: {}", pt.len());
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&pt);
    Ok(dek)
}
