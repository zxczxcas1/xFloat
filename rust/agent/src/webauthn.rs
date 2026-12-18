
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// Софтовый пасскей — то, что лежит секретом записи Vault (JSON).
#[derive(Serialize, Deserialize)]
pub struct SoftKey {
    /// Отличаем свой JSON от чужого секрета: расширение может позвать
    /// подпись на записи, куда человек положил обычный пароль.
    pub kind: String, // "passkey"
    pub rpid: String,
    /// Идентификатор, который сайт хранит у себя и присылает обратно.
    /// Не секрет по спецификации.
    pub cred_id: String, // base64
    /// user.id сайта — им сайт узнаёт аккаунт при discoverable-входе.
    pub user_id: String, // base64
    pub user_name: String,
    /// Приватный скаляр P-256. Вот ради него всё и шифруется.
    pub key: String, // base64, 32 байта
}

impl SoftKey {
    pub fn parse(secret: &str) -> Result<SoftKey> {
        let k: SoftKey = serde_json::from_str(secret)
            .context(crate::daemon::t2("секрет записи — не софтовый пасскей", "the record secret is not a software passkey"))?;
        if k.kind != "passkey" {
            bail!("{}", crate::daemon::t2("секрет записи — не софтовый пасскей", "the record secret is not a software passkey"));
        }
        Ok(k)
    }

    fn signing_key(&self) -> Result<SigningKey> {
        let raw = Zeroizing::new(
            b64().decode(&self.key).context("ключ пасскея не base64")?,
        );
        SigningKey::from_slice(&raw)
            .map_err(|e| anyhow!("{}", crate::f2!("ключ пасскея не читается: {e}", "the passkey key does not parse: {e}")))
    }
}

// ── крошечный CBOR ──────────────────────────────────────────────────────
// Ровно те три формы, что нужны WebAuthn: текст, байты, карта с
// заранее известными ключами в каноническом порядке. Библиотека CBOR
// ради них — лишняя зависимость в криптокоде.

fn cbor_text(out: &mut Vec<u8>, s: &str) {
    debug_assert!(s.len() < 24);
    out.push(0x60 | s.len() as u8);
    out.extend_from_slice(s.as_bytes());
}

fn cbor_bytes(out: &mut Vec<u8>, b: &[u8]) {
    match b.len() {
        0..=23 => out.push(0x40 | b.len() as u8),
        24..=255 => {
            out.push(0x58);
            out.push(b.len() as u8);
        }
        _ => {
            out.push(0x59);
            out.extend_from_slice(&(b.len() as u16).to_be_bytes());
        }
    }
    out.extend_from_slice(b);
}

/// Открытый ключ в COSE (EC2, ES256): {1:2, 3:-7, -1:1, -2:x, -3:y}.
/// Порядок ключей канонический — так требует CTAP2.
fn cose_pubkey(vk: &VerifyingKey) -> Vec<u8> {
    let p = vk.to_encoded_point(false);
    let mut out = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
    cbor_bytes(&mut out, p.x().expect("x"));
    out.push(0x22);
    cbor_bytes(&mut out, p.y().expect("y"));
    out
}

/// authData регистрации: hash(rpid) · флаги UP|UV|AT · счётчик 0 ·
/// aaguid из нулей (аноним, как у аттестации none) · credId · COSE-ключ.
fn auth_data_create(rpid: &str, cred_id: &[u8], vk: &VerifyingKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(&Sha256::digest(rpid.as_bytes()));
    // UP|UV|BE|BS|AT: BE/BS обязательны — мы СИНХРОНИЗИРУЕМЫЙ провайдер
    // (пасскей живёт в вольте с резервом, а не в одной железке). BE по
    // спеке W3C постоянен для пасскея; Bitwarden регистрирует с BE=1, и
    // строгий RP (GitHub) отвергает вход, когда BE вдруг «меняется» —
    // ровно так и падал вход импортированными («Security key
    // authentication failed» при криптографически верной подписи).
    out.push(0x5D); // UP | UV | BE | BS | AT
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&[0u8; 16]); // aaguid
    out.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    out.extend_from_slice(cred_id);
    out.extend_from_slice(&cose_pubkey(vk));
    out
}

/// Ответ регистрации: ключ записи, attestationObject, отдельный authData
/// и SPKI открытого ключа — в этом порядке.
pub type Registered = (SoftKey, Vec<u8>, Vec<u8>, Vec<u8>);

/// Завести пасскей: пара, идентификаторы, attestationObject для ответа
/// сайту. Секрет записи — JSON `SoftKey`.
/// Возвращает ключ, attestationObject, отдельный authData и SPKI
/// открытого ключа: страница обязана отдавать их в ответе регистрации
/// (getAuthenticatorData/getPublicKey и toJSON по W3C L3) — без них
/// часть сайтов валит регистрацию, а разбирать CBOR в браузере незачем.
pub fn create(
    rpid: &str,
    user_name: &str,
    user_id: Option<&[u8]>,
) -> Result<Registered> {
    use rand::RngCore;
    if rpid.is_empty() {
        bail!("{}", crate::daemon::t2("нужен rpid — домен сайта", "rpid — the site domain — is required"));
    }
    let sk = SigningKey::random(&mut rand::rngs::OsRng);
    let mut cred_id = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut cred_id);
    // Сайт может дать свой user.id — его и вернём при входе; не дал —
    // придумываем: пустым он быть не должен (discoverable-вход по нему
    // узнаёт аккаунт).
    let uid: Vec<u8> = match user_id {
        Some(u) if !u.is_empty() => u.to_vec(),
        _ => {
            let mut u = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut u);
            u.to_vec()
        }
    };

    let auth_data = auth_data_create(rpid, &cred_id, sk.verifying_key());
    // attestationObject: {"fmt":"none","attStmt":{},"authData":…} —
    // канонический порядок текстовых ключей: короткие раньше.
    let mut att = vec![0xa3];
    cbor_text(&mut att, "fmt");
    cbor_text(&mut att, "none");
    cbor_text(&mut att, "attStmt");
    att.push(0xa0);
    cbor_text(&mut att, "authData");
    cbor_bytes(&mut att, &auth_data);

    let key = SoftKey {
        kind: "passkey".into(),
        rpid: rpid.into(),
        cred_id: b64().encode(cred_id),
        user_id: b64().encode(&uid),
        user_name: user_name.into(),
        key: b64().encode(sk.to_bytes()),
    };
    use p256::pkcs8::EncodePublicKey;
    let spki = sk
        .verifying_key()
        .to_public_key_der()
        .map_err(|e| anyhow!("SPKI: {e}"))?
        .as_bytes()
        .to_vec();
    Ok((key, att, auth_data, spki))
}

/// URL-safe base64 без набивки — в этом виде Bitwarden кладёт ключ и
/// идентификаторы пасскея в своём экспорте.
fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .context("не base64url")
}

pub fn import_pkcs8(
    rpid: &str,
    user_name: &str,
    user_handle_b64url: &str,
    cred_id_b64url: &str,
    key_pkcs8_b64url: &str,
) -> Result<SoftKey> {
    use p256::pkcs8::DecodePrivateKey;
    let der = Zeroizing::new(b64url_decode(key_pkcs8_b64url)?);
    let sk = SigningKey::from_pkcs8_der(&der)
        .map_err(|e| anyhow!("{}", crate::f2!("ключ пасскея из Bitwarden не читается: {e}", "the Bitwarden passkey key does not parse: {e}")))?;
    // Идентификаторы переносим как есть, но в наше внутреннее кодирование
    // (обычный base64) — расширение читает только его. Bitwarden отдаёт
    // `credentialId` UUID-СТРОКОЙ, а не base64url: декодировать её как
    // base64url значило класть 27 байт мусора (дефис в алфавите валиден,
    // ошибка не всплывала), и вход со списком allowCredentials не
    // совпадал никогда. UUID-строку парсим в 16 байт — ровно то, что
    // Bitwarden отдавал сайту при регистрации.
    let cred_id = match uuid_to_16(cred_id_b64url) {
        Some(u) => u.to_vec(),
        None => b64url_decode(cred_id_b64url)?,
    };
    let uid = b64url_decode(user_handle_b64url).unwrap_or_default();
    Ok(SoftKey {
        kind: "passkey".into(),
        rpid: rpid.into(),
        cred_id: b64().encode(&cred_id),
        user_id: b64().encode(&uid),
        user_name: user_name.into(),
        key: b64().encode(sk.to_bytes()),
    })
}

/// 16 байт UUID из строки «xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx», иначе
/// None. Дефисы обязаны стоять на местах UUID — иначе это не он, а
/// случайная строка, совпавшая по символам.
fn uuid_to_16(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 36 { return None; }
    for (i, &c) in b.iter().enumerate() {
        let dash = i == 8 || i == 13 || i == 18 || i == 23;
        if dash {
            if c != b'-' { return None; }
        } else if !c.is_ascii_hexdigit() {
            return None;
        }
    }
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn cred_id_for_site(cred_id_std_b64: &str) -> String {
    use base64::Engine;
    let std = base64::engine::general_purpose::STANDARD;
    let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let bytes = std.decode(cred_id_std_b64).unwrap_or_default();
    let restored = url.encode(&bytes);
    match uuid_to_16(&restored) {
        Some(u) => url.encode(u),
        None => restored,
    }
}

/// Ассерция входа: authData и DER-подпись над authData‖clientDataHash.
pub fn assert(key: &SoftKey, client_data_hash: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if client_data_hash.len() != 32 {
        bail!("{}", crate::daemon::t2("clientDataHash должен быть 32 байта", "clientDataHash must be 32 bytes"));
    }
    let sk = key.signing_key()?;
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&Sha256::digest(key.rpid.as_bytes()));
    auth_data.push(0x1D); // UP | UV | BE | BS — как при регистрации (BE постоянен)
    auth_data.extend_from_slice(&0u32.to_be_bytes());

    let mut msg = auth_data.clone();
    msg.extend_from_slice(client_data_hash);
    let sig: DerSignature = sk.sign(&msg);
    Ok((auth_data, sig.as_bytes().to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;

    #[test]
    fn uuid_cred_id_chinitsya_na_letu() {
        use base64::Engine;
        let std = base64::engine::general_purpose::STANDARD;
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        // Так импорт ИСПОРТИЛ cred_id: UUID-строку Bitwarden декодировал
        // как base64url (дефис валиден → 27 байт мусора) и сохранил.
        let uuid = "4c53dbff-db51-497b-a77c-b547b8b49c16";
        let junk = b64url_decode(uuid).unwrap();
        assert_eq!(junk.len(), 27);
        let stored = std.encode(&junk);
        // На лету сайту должны уйти 16 байт настоящего UUID.
        let want = url.encode([
            0x4c, 0x53, 0xdb, 0xff, 0xdb, 0x51, 0x49, 0x7b,
            0xa7, 0x7c, 0xb5, 0x47, 0xb8, 0xb4, 0x9c, 0x16,
        ]);
        assert_eq!(cred_id_for_site(&stored), want);
        // Правильный импорт (UUID распознан) даёт те же 16 байт.
        assert_eq!(uuid_to_16(uuid).unwrap().len(), 16);
        assert_eq!(url.encode(uuid_to_16(uuid).unwrap()), want);
        // Родной пасскей create: 16 СЛУЧАЙНЫХ байт, не UUID-текст —
        // не трогаем, отдаём как есть.
        let raw16 = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let stored2 = std.encode(raw16);
        assert_eq!(cred_id_for_site(&stored2), url.encode(raw16));
        // Строка, похожая на UUID длиной, но с дефисом не на месте — не UUID.
        assert!(uuid_to_16("4c53dbff-db51-497b-a77c-b547b8b49c1-").is_none());
        assert!(uuid_to_16("нет").is_none());
    }

    #[test]
    fn krug_zavel_podpisal_proveril() {
        let (key, att, _ad, _pk) = create("example.com", "ivan", None).unwrap();
        // Секрет читается обратно тем же разбором, что у демона.
        let json = serde_json::to_string(&key).unwrap();
        let back = SoftKey::parse(&json).unwrap();

        let hash = Sha256::digest(b"clientDataJSON");
        let (auth_data, der) = assert(&back, &hash).unwrap();

        // Подпись обязана сходиться у проверяющего — то есть у сайта.
        let vk = back.signing_key().unwrap().verifying_key().to_owned();
        let mut msg = auth_data.clone();
        msg.extend_from_slice(&hash);
        let sig = p256::ecdsa::Signature::from_der(&der).unwrap();
        vk.verify(&msg, &sig).unwrap();

        // authData входа: hash(rpid)·флаги·счётчик, флаги UP|UV.
        assert_eq!(auth_data.len(), 37);
        assert_eq!(auth_data[32], 0x1D);
        assert_eq!(&auth_data[..32], Sha256::digest(b"example.com").as_slice());

        // attestationObject начинается картой из трёх и содержит fmt none.
        assert_eq!(att[0], 0xa3);
        assert!(att.windows(5).any(|w| w == [0x63, b'f', b'm', b't', 0x64]));
    }

    #[test]
    fn perenos_iz_bitwarden_krug() {
        use p256::pkcs8::EncodePrivateKey;
        use base64::Engine;
        // Готовим то, что Bitwarden кладёт в выгрузку: PKCS#8 base64url.
        let (orig, _, _, _) = create("example.com", "ivan", None).unwrap();
        let sk = orig.signing_key().unwrap();
        let pkcs8 = sk.to_pkcs8_der().unwrap();
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let key_b64url = url.encode(pkcs8.as_bytes());
        let cred_b64url = url.encode(url.decode("").unwrap_or_default().is_empty()
            .then(|| b"cred-id".to_vec()).unwrap());
        let uid_b64url = url.encode(b"user-handle");

        let imported = import_pkcs8("example.com", "ivan",
            &uid_b64url, &cred_b64url, &key_b64url).unwrap();

        // Тот же приватный ключ — значит та же подпись под тем же хешем.
        let hash = Sha256::digest(b"cdj");
        let a = assert(&orig, &hash).unwrap().1;
        let b = assert(&imported, &hash).unwrap().1;
        // ECDSA рандомизирована, поэтому сравниваем не байты подписи, а
        // что обе проверяются одним и тем же открытым ключом.
        use p256::ecdsa::signature::Verifier;
        let vk = sk.verifying_key().to_owned();
        let mut msg = assert(&imported, &hash).unwrap().0;
        msg.extend_from_slice(&hash);
        vk.verify(&msg, &p256::ecdsa::Signature::from_der(&b).unwrap()).unwrap();
        let _ = a;
        assert_eq!(imported.user_name, "ivan");
    }

    #[test]
    fn chuzhoy_sekret_ne_prinimaetsya() {
        assert!(SoftKey::parse("обычный пароль").is_err());
        assert!(SoftKey::parse("{\"kind\":\"password\"}").is_err());
    }

    #[test]
    fn hash_ne_toy_dliny_otklonyaetsya() {
        let (key, _, _, _) = create("example.com", "ivan", None).unwrap();
        assert!(assert(&key, b"short").is_err());
    }
}
