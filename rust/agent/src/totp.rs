//! TOTP (RFC 6238): коды двухфакторки из секретов Vault.
//!
//! Секрет записи — base32-строка, как её выдают сервисы, либо целиком
//! `otpauth://totp/...` URI (из QR-кода). SHA-1 здесь — требование
//! стандарта TOTP, к криптографии хранения отношения не имеет.

use crate::daemon::t2;
use anyhow::{anyhow, bail, Result};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use zeroize::Zeroizing;

pub struct Params {
    pub secret: Vec<u8>,
    pub digits: u32,
    pub period: u64,
}

/// Новый секрет для НАШЕГО второго фактора: 160 бит, как рекомендует
/// RFC 4226 §4 для HMAC-SHA1.
///
/// Base32 без набивки — в этом виде его понимают все аутентификаторы и
/// в этом же виде он ложится в otpauth-ссылку под QR.
pub fn new_secret() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 20]);
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut *raw);
    Zeroizing::new(data_encoding::BASE32_NOPAD.encode(&*raw))
}

/// Разобрать секрет: голый base32 (пробелы и регистр прощаем) или
/// otpauth-URI с параметрами secret/digits/period.
pub fn parse(raw: &str) -> Result<Params> {
    let raw = raw.trim();
    let (b32, digits, period) = if raw.starts_with("otpauth://") {
        let q = raw.split('?').nth(1).ok_or_else(|| anyhow!("{}", t2("otpauth без параметров", "otpauth without parameters")))?;
        let mut secret = None;
        let mut digits = 6u32;
        let mut period = 30u64;
        for kv in q.split('&') {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            match k {
                "secret" => secret = Some(v.to_string()),
                "digits" => digits = v.parse().map_err(|_| anyhow!("{}", t2("digits не число", "digits is not a number")))?,
                "period" => period = v.parse().map_err(|_| anyhow!("{}", t2("period не число", "period is not a number")))?,
                _ => {}
            }
        }
        (secret.ok_or_else(|| anyhow!("{}", t2("в otpauth нет secret", "otpauth has no secret")))?, digits, period)
    } else {
        (raw.to_string(), 6, 30)
    };
    let norm: String = b32.chars().filter(|c| !c.is_whitespace()).collect::<String>()
        .to_uppercase().trim_end_matches('=').to_string();
    let secret = data_encoding::BASE32_NOPAD
        .decode(norm.as_bytes())
        .map_err(|_| anyhow!("{}", t2("секрет не base32 — TOTP-сервисы выдают base32 или otpauth://", "the secret is not base32 — TOTP services give base32 or otpauth://")))?;
    if secret.is_empty() {
        bail!("{}", t2("секрет пуст", "the secret is empty"));
    }
    if !(6..=8).contains(&digits) || !(15..=120).contains(&period) {
        bail!("digits 6–8, period 15–120");
    }
    Ok(Params { secret, digits, period })
}

/// Код на момент `unix` и сколько секунд он ещё живёт.
pub fn code(raw_secret: &str, unix: u64) -> Result<(String, u64)> {
    let p = parse(raw_secret)?;
    let counter = unix / p.period;
    let left = p.period - unix % p.period;

    let mut mac = Hmac::<Sha1>::new_from_slice(&p.secret)
        .map_err(|_| anyhow!("hmac"))?;
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    // Динамическое усечение (RFC 4226 §5.3).
    let off = (h[19] & 0x0f) as usize;
    let bin = ((h[off] as u32 & 0x7f) << 24)
        | ((h[off + 1] as u32) << 16)
        | ((h[off + 2] as u32) << 8)
        | (h[off + 3] as u32);
    let modulo = 10u32.pow(p.digits);
    Ok((format!("{:0width$}", bin % modulo, width = p.digits as usize), left))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Тест-векторы RFC 6238 (SHA-1, секрет "12345678901234567890").
    const RFC_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_vectors() {
        // 8-значные коды из приложения B, обрезанные до наших 6 знаков
        // (усечение по модулю — младшие цифры совпадают).
        for (t, want8) in [
            (59u64, "94287082"),
            (1111111109, "07081804"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
        ] {
            let (c, _) = code(RFC_B32, t).unwrap();
            assert_eq!(c, &want8[2..], "T={t}");
        }
    }

    #[test]
    fn otpauth_uri_and_period() {
        let uri = format!("otpauth://totp/x?secret={RFC_B32}&digits=8&period=30");
        let (c, left) = code(&uri, 59).unwrap();
        assert_eq!(c, "94287082");
        assert_eq!(left, 1); // 59 % 30 = 29 → жить 1 секунду
    }

    #[test]
    fn garbage_rejected() {
        assert!(code("не base32!!!", 0).is_err());
        assert!(code("otpauth://totp/x?digits=6", 0).is_err());
    }

    #[test]
    fn spaces_and_case_forgiven() {
        // Сервисы показывают секрет группами в нижнем регистре.
        let (a, _) = code("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", 59).unwrap();
        let (b, _) = code(RFC_B32, 59).unwrap();
        assert_eq!(a, b);
    }
}
