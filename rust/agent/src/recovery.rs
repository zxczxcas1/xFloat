//! Восстановление по резервном коде — второй получатель DEK для случая
//! одного ключа. 24 слова (256 бит), Argon2id сверху → ключ-обёртка,
//! которым закрыты те же DEK (обычный и критичный), что и на карте.
//!
//! Профиль риска фразы иной, чем у мастер-пароля: не вводится в
//! повседневной работе, не живёт на диске, длинная — набирается раз в
//! несколько лет. Печатается один раз и проверяется вводом обратно;
//! непроверенный бэкап бэкапом не считается.
//!
//! Копия шифротекста обязана лежать ВНЕ ключа: с одним ключом Vault
//! умирает вместе с железкой. Кладём рядом с настройками.

use crate::daemon::t2;
use crate::wrap::Tier;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use bip39::Mnemonic;
use rand::RngCore;
use zeroize::Zeroizing;

const AAD: &[u8] = b"recovery-wrap-v1";
pub const SALT_LEN: usize = 16;

/// Argon2id, осознанно тяжёлый: фраза набирается раз в годы, а стойкость
/// к перебору украденной пары «фраза-соль + копия Vault» тем выше, чем
/// дороже одна попытка. 256 МБ, 3 прохода.
pub(crate) fn phrase_key(phrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    recovery_key(phrase, salt)
}

fn recovery_key(phrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(256 * 1024, 3, 1, Some(32))
        .map_err(|e| anyhow!("{}", crate::f2!("параметры argon2: {e}", "argon2 parameters: {e}")))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    // Нормализуем фразу как bip39: одиночные пробелы, нижний регистр.
    let norm = phrase.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    a2.hash_password_into(norm.as_bytes(), salt, out.as_mut())
        .map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(out)
}

/// Новая фраза: 24 слова из системной энтропии.
pub fn new_phrase() -> Result<Zeroizing<String>> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(entropy.as_mut());
    let m = Mnemonic::from_entropy(entropy.as_ref()).map_err(|e| anyhow!("{}", crate::f2!("мнемоника: {e}", "mnemonic: {e}")))?;
    Ok(Zeroizing::new(m.to_string()))
}

/// Проверить, что строка — валидная фраза из списка (ловит опечатки и
/// неразличимые символы ещё до попытки расшифровки).
pub fn validate(phrase: &str) -> Result<()> {
    let norm = phrase.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    Mnemonic::parse(&norm).map_err(|e| anyhow!("фраза не проходит проверку списка слов: {e}"))?;
    Ok(())
}

/// Обёртки DEK для получателя-фразы. Возвращает (соль, n_nonce, n_ct, c_nonce, c_ct).
#[allow(clippy::type_complexity)]
pub fn wrap_deks(
    phrase: &str,
    dek_n: &[u8; 32],
    dek_c: &[u8; 32],
) -> Result<([u8; SALT_LEN], [u8; 12], Vec<u8>, [u8; 12], Vec<u8>)> {
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    let base = recovery_key(phrase, &salt)?;

    let one = |tier: Tier, dek: &[u8; 32]| -> Result<([u8; 12], Vec<u8>)> {
        let k = subkey(&base, tier);
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ct = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(k.as_ref()))
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: dek, aad: AAD })
            .map_err(|_| anyhow!("обёртка DEK фразой"))?;
        Ok((nonce, ct))
    };
    let (n1, c1) = one(Tier::Norm, dek_n)?;
    let (n2, c2) = one(Tier::Crit, dek_c)?;
    Ok((salt, n1, c1, n2, c2))
}

/// Раскрыть один DEK фразой.
pub fn open_dek(
    phrase: &str,
    salt: &[u8],
    tier: Tier,
    nonce: &[u8; 12],
    ct: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let base = recovery_key(phrase, salt)?;
    let k = subkey(&base, tier);
    let pt = Zeroizing::new(
        Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(k.as_ref()))
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: AAD })
            .map_err(|_| anyhow!("DEK не разворачивается фразой — неверная фраза или битые данные"))?,
    );
    if pt.len() != 32 {
        bail!("DEK неверной длины");
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&pt);
    Ok(dek)
}

/// Обычный и критичный ключи разводятся, как и на карте, — строкой контекста.
fn subkey(base: &[u8; 32], tier: Tier) -> Zeroizing<[u8; 32]> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let info: &[u8] = match tier {
        Tier::Norm => b"secrets-yubikey/recovery/norm/v1",
        Tier::Crit => b"secrets-yubikey/recovery/crit/v1",
    };
    let hk = Hkdf::<Sha256>::new(None, base);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut()).expect("32 байта влезают");
    out
}

/// Копия шифротекста Vault вне ключа: с одним ключом это единственный
/// экземпляр данных, переживающий потерю железки.
pub fn backup_path() -> std::path::PathBuf {
    crate::daemon::dir().join("vault-backup.bin")
}

pub fn save_backup(blob: &[u8]) -> Result<()> {
    // 0600 явно, как у всех секретосодержащих файлов: это шифротекст,
    // но единый инвариант «не 0644» держим и здесь (каталог 0700 —
    // второй рубеж, не единственный).
    use std::io::Write as _;
    use crate::plat::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(backup_path())
        .context(t2("сохранение копии Vault", "saving the copy of the vault"))?;
    // .mode() действует только при СОЗДАНИИ. Файл, заведённый прежней
    // версией, так и оставался 0644 — на живой машине это и обнаружилось.
    // Поэтому право выставляем каждый раз, а не надеемся на создание.
    use crate::plat::fs::PermissionsExt as _;
    let _ = std::fs::set_permissions(
        backup_path(),
        std::fs::Permissions::from_mode(0o600),
    );
    f.write_all(blob).context(t2("запись копии Vault", "writing the copy of the vault"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phrase_roundtrip() {
        // Реальные параметры argon2 (медленно, но честно): фраза
        // разворачивает оба DEK, неверная — нет.
        let dek_n = [1u8; 32];
        let dek_c = [2u8; 32];
        let phrase = new_phrase().unwrap();
        validate(&phrase).unwrap();

        let (salt, nn, nw, cn, cw) = wrap_deks(&phrase, &dek_n, &dek_c).unwrap();
        let got_n = open_dek(&phrase, &salt, Tier::Norm, &nn, &nw).unwrap();
        let got_c = open_dek(&phrase, &salt, Tier::Crit, &cn, &cw).unwrap();
        assert_eq!(&*got_n, &dek_n);
        assert_eq!(&*got_c, &dek_c);

        // Неверная фраза не разворачивает.
        let other = new_phrase().unwrap();
        assert!(open_dek(&other, &salt, Tier::Norm, &nn, &nw).is_err());
    }

    #[test]
    fn garbage_phrase_rejected() {
        assert!(validate("not a real mnemonic at all").is_err());
    }
}
