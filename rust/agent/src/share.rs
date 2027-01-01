
use anyhow::{anyhow, bail, Context, Result};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use bip39::Mnemonic;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::daemon::t2;

const MAGIC: &[u8; 4] = b"XFS1";
const AAD: &[u8] = b"share-v1";
/// Файл с секретами, закрытый фразой: передача или полный экспорт.
/// Агентам такие не отдаём ни из почты, ни из Telegram.
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC) || bytes.starts_with(MAGIC_FULL)
}

/// v2 — карточка со всеми входами. Версия входит и в AAD: подменить байт
/// версии в файле (выдать v2 за v1 и наоборот) — значит сломать подпись.
const AAD_V2: &[u8] = b"share-v2";
/// Самая новая версия файла передачи, которую эта сборка понимает.
pub const SHARE_VERSION: u8 = 2;
const SALT_LEN: usize = 16;

#[derive(Serialize, Deserialize)]
pub struct ShareRec {
    pub name: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub auth: Vec<String>,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub note: String,
    /// Семя 2FA — едет с карточкой: делимся карточкой целиком, а не
    /// половиной. `default` держит совместимость со старыми файлами.
    #[serde(default)]
    pub totp: String,
    /// Пасскей-слот (JSON SoftKey) — тоже часть карточки. Получатель
    /// сможет входить тем же пасскеем: делятся общим аккаунтом осознанно.
    #[serde(default)]
    pub passkey: String,
    /// v2: входы карточки — каждый со своим логином, адресом, уровнем,
    /// секретом, кодом 2FA и закрытым ключом SSH. Пусто — запись плоская
    /// (v1), секрет в `secret`. Пустое не пишется: файл с одними плоскими
    /// записями остаётся v1 и читается прежними сборками.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub creds: Vec<ShareAccess>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct ShareAccess {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub auth: Vec<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub addr: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    /// «Ходить через»: имя карточки промежуточного хоста у отправителя.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub jump: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub totp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub passkey: String,
    /// Закрытый ключ SSH (OpenSSH, без пароля). На диск вне файла
    /// передачи не пишется нигде — ни у отправителя, ни у получателя.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sshkey: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pw_backend: String,
    /// Основной вход карточки (что заполнять по умолчанию).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub primary: bool,
}

#[derive(Serialize, Deserialize)]
struct ShareFile {
    /// Версия содержимого (v2 и новее); у v1 поля нет.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    v: Option<u8>,
    records: Vec<ShareRec>,
}

/// Какой версией писать: v2 — только если есть что терять в v1 (входы
/// карточки). Плоские записи едут v1 — их примет и прежняя сборка.
pub fn version_for(records: &[ShareRec]) -> u8 {
    if records.iter().any(|r| !r.creds.is_empty()) { 2 } else { 1 }
}

fn aad_of(version: u8) -> &'static [u8] {
    if version >= 2 { AAD_V2 } else { AAD }
}


const MAGIC_FULL: &[u8; 4] = b"XFV1";
const AAD_FULL: &[u8] = b"vault-export-v1";

/// Запись полного экспорта: рабочие поля + ВСЕ секреты открытым текстом
/// (внутри шифротекста под фразой). Файл `.p12` — base64.
#[derive(Serialize, Deserialize, Default)]
pub struct FullRec {
    pub name: String,
    #[serde(default)] pub category: String,
    #[serde(default)] pub tag: Option<String>,
    #[serde(default)] pub tier: String,
    #[serde(default)] pub auth: Vec<String>,
    #[serde(default)] pub username: String,
    #[serde(default)] pub addr: String,
    #[serde(default)] pub desc: String,
    #[serde(default)] pub note: String,
    /// Секрет (пароль/пасскей прежнего вида) открытым текстом.
    #[serde(default)] pub secret: String,
    /// Семя 2FA открытым текстом.
    #[serde(default)] pub totp: String,
    /// Пасскей-слот (JSON SoftKey) открытым текстом.
    #[serde(default)] pub passkey: String,
    /// Файл ЭЦП (.p12), base64 сырых байт.
    #[serde(default)] pub blob_b64: String,
}

#[derive(Serialize, Deserialize)]
struct FullFile {
    /// Когда собран, unix-секунды — для честного отчёта при импорте.
    created: u64,
    records: Vec<FullRec>,
}

/// Собрать полный экспорт → brotli не нужен (файл разовый), AES под фразой.
/// Формат: MAGIC(4) | версия(1) | соль(16) | nonce(12) | шифротекст.
pub fn encode_full(records: Vec<FullRec>, phrase: &str, created: u64) -> Result<Vec<u8>> {
    if records.is_empty() {
        bail!("{}", t2("экспортировать нечего — Vault пуст", "nothing to export — the vault is empty"));
    }
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    let key = crate::recovery::phrase_key(phrase, &salt)?;
    let mut json = serde_json::to_vec(&FullFile { created, records })
        .context(t2("сериализация экспорта", "serialising the export"))?;
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ct = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_ref()))
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &json, aad: AAD_FULL })
        .map_err(|_| anyhow!("{}", t2("шифрование экспорта", "encrypting the export")))?;
    json.zeroize();
    let mut out = Vec::with_capacity(4 + 1 + SALT_LEN + 12 + ct.len());
    out.extend_from_slice(MAGIC_FULL);
    out.push(1);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Разобрать полный экспорт фразой.
pub fn decode_full(bytes: &[u8], phrase: &str) -> Result<Vec<FullRec>> {
    if bytes.len() < 4 + 1 + SALT_LEN + 12 + 16 || &bytes[..4] != MAGIC_FULL {
        bail!("{}", t2("это не файл экспорта xFloat", "this is not an xFloat export file"));
    }
    if bytes[4] != 1 {
        bail!("{}", crate::f2!(
            "файл экспорта новее этой программы (версия {}) — обновите xFloat",
            "the export file is newer than this build (version {}) — update xFloat", bytes[4]));
    }
    let salt = &bytes[5..5 + SALT_LEN];
    let nonce = &bytes[5 + SALT_LEN..5 + SALT_LEN + 12];
    let ct = &bytes[5 + SALT_LEN + 12..];
    let key = crate::recovery::phrase_key(phrase, salt)?;
    let mut json = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_ref()))
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: AAD_FULL })
        .map_err(|_| anyhow!("{}", t2(
            "не расшифровалось: фраза не та или файл повреждён",
            "did not decrypt: wrong phrase or a damaged file")))?;
    let parsed: FullFile = serde_json::from_slice(&json)
        .context(t2("чтение экспорта", "reading the export"))?;
    json.zeroize();
    Ok(parsed.records)
}

/// Фраза передачи: 12 слов из системной энтропии.
pub fn new_phrase() -> Result<Zeroizing<String>> {
    let mut entropy = Zeroizing::new([0u8; 16]);
    rand::thread_rng().fill_bytes(entropy.as_mut());
    let m = Mnemonic::from_entropy(entropy.as_ref())
        .map_err(|e| anyhow!("{}", crate::f2!("мнемоника: {e}", "mnemonic: {e}")))?;
    Ok(Zeroizing::new(m.to_string()))
}

/// Собрать файл передачи: JSON → AES-256-GCM под ключом из фразы.
/// Формат: MAGIC(4) | версия(1) | соль(16) | nonce(12) | шифротекст.
pub fn encode(records: Vec<ShareRec>, phrase: &str) -> Result<Vec<u8>> {
    if records.is_empty() {
        bail!("{}", t2("нечего передавать — записи не выбраны", "nothing to share — no records selected"));
    }
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    let key = crate::recovery::phrase_key(phrase, &salt)?;

    let version = version_for(&records);
    let mut json = serde_json::to_vec(&ShareFile { v: (version >= 2).then_some(version), records })
        .context(t2("сериализация передачи", "serialising the share"))?;
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ct = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_ref()))
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &json, aad: aad_of(version) })
        .map_err(|_| anyhow!("{}", t2("шифрование передачи", "encrypting the share")))?;
    json.zeroize();

    let mut out = Vec::with_capacity(4 + 1 + SALT_LEN + 12 + ct.len());
    out.extend_from_slice(MAGIC);
    out.push(version);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Обратное к [`encode`]. Неверная фраза отказывает честно и одинаково
/// с испорченным файлом: AES-GCM не различает, и различать нечего.
/// Фраза, как её вставили: из письма копируется сетка целиком — с
/// номерами, переносами, точками («1 wealth 2 photo…»). Оставляем только
/// слова из латинских букв в нижнем регистре через один пробел.
pub fn clean_phrase(p: &str) -> zeroize::Zeroizing<String> {
    let mut out = zeroize::Zeroizing::new(String::new());
    for w in p.split(|c: char| !c.is_ascii_alphabetic()) {
        if w.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&w.to_ascii_lowercase());
    }
    out
}

pub fn decode(bytes: &[u8], phrase: &str) -> Result<Vec<ShareRec>> {
    if bytes.len() < 4 + 1 + SALT_LEN + 12 + 16 || &bytes[..4] != MAGIC {
        bail!("{}", t2("это не файл передачи xFloat", "this is not an xFloat share file"));
    }
    let version = bytes[4];
    if version == 0 || version > SHARE_VERSION {
        bail!("{}", crate::f2!(
            "файл передачи новее этой программы (версия {}) — обновите xFloat",
            "the share file is newer than this build (version {}) — update xFloat",
            version));
    }
    let salt = &bytes[5..5 + SALT_LEN];
    let nonce = &bytes[5 + SALT_LEN..5 + SALT_LEN + 12];
    let ct = &bytes[5 + SALT_LEN + 12..];
    let phrase = clean_phrase(phrase);
    let key = crate::recovery::phrase_key(&phrase, salt)?;
    let mut json = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_ref()))
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: aad_of(version) })
        .map_err(|_| anyhow!("{}", t2(
            "не расшифровалось: фраза не та или файл повреждён",
            "did not decrypt: wrong phrase or a damaged file")))?;
    let parsed: ShareFile = serde_json::from_slice(&json)
        .context(t2("чтение передачи", "reading the share"))?;
    json.zeroize();
    // v1 с входами внутри быть не может: такой файл собран не нами.
    if version < 2 && parsed.records.iter().any(|r| !r.creds.is_empty()) {
        bail!("{}", t2("файл передачи испорчен: версия не та", "the share file is damaged: wrong version"));
    }
    Ok(parsed.records)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(name: &str, secret: &str) -> ShareRec {
        ShareRec {
            name: name.into(), category: "web".into(), tag: None,
            tier: "norm".into(), auth: vec!["pass".into()],
            secret: secret.into(), username: "u".into(),
            addr: String::new(), desc: String::new(), note: String::new(),
            totp: String::new(), passkey: String::new(), creds: Vec::new(),
        }
    }

    /// Расшифровщик прежней сборки (до v2) — как он был, байт в байт по
    /// смыслу: версия только 1, AAD «share-v1», JSON без входов. Нужен,
    /// чтобы проверить, ЧТО увидит у себя человек со старым xFloat.
    fn old_decode(bytes: &[u8], phrase: &str) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct OldRec { name: String, #[serde(default)] secret: String }
        #[derive(Deserialize)]
        struct OldFile { records: Vec<OldRec> }
        if bytes[4] != 1 {
            bail!("{}", crate::f2!(
                "файл передачи новее этой программы (версия {}) — обновите xFloat",
                "the share file is newer than this build (version {}) — update xFloat", bytes[4]));
        }
        let key = crate::recovery::phrase_key(phrase, &bytes[5..5 + SALT_LEN])?;
        let json = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_ref()))
            .decrypt(Nonce::from_slice(&bytes[5 + SALT_LEN..5 + SALT_LEN + 12]),
                     Payload { msg: &bytes[5 + SALT_LEN + 12..], aad: AAD })
            .map_err(|_| anyhow!("decrypt"))?;
        let f: OldFile = serde_json::from_slice(&json)?;
        Ok(f.records.into_iter().map(|r| format!("{}={}", r.name, r.secret)).collect())
    }

    fn card() -> ShareRec {
        let mut r = rec("Plesk", "");
        r.auth = vec!["pass".into(), "ssh".into()];
        r.creds = vec![
            ShareAccess { kind: "web".into(), auth: vec!["pass".into(), "totp".into()], username: "admin".into(),
                addr: "plesk.example:8443".into(), tier: "norm".into(), label: "панель".into(),
                secret: "webpw".into(), totp: "JBSWY3DPEHPK3PXP".into(), primary: true, ..Default::default() },
            ShareAccess { kind: "ssh".into(), auth: vec!["ssh".into()], username: "root".into(),
                tier: "crit".into(), label: "прод".into(), jump: "Бастион".into(),
                secret: "rootpw".into(), sshkey: "-----BEGIN OPENSSH PRIVATE KEY-----\nX\n-----END OPENSSH PRIVATE KEY-----\n".into(),
                ..Default::default() },
        ];
        r
    }

    /// v2: карточка едет со ВСЕМИ входами — у каждого свой логин, адрес,
    /// уровень, подпись, «через», секрет, 2FA и закрытый ключ.
    #[test]
    fn v2_kartochka_so_vsemi_vhodami() {
        let phrase = new_phrase().expect("фраза");
        let bytes = encode(vec![card(), rec("flat", "s")], &phrase).expect("encode");
        assert_eq!(bytes[4], 2, "с входами — версия 2");
        let back = decode(&bytes, &phrase).expect("decode");
        assert_eq!(back.len(), 2);
        let c = &back[0].creds;
        assert_eq!(c.len(), 2);
        assert!(c[0].primary && !c[1].primary);
        assert_eq!((c[0].kind.as_str(), c[0].username.as_str(), c[0].addr.as_str()), ("web", "admin", "plesk.example:8443"));
        assert_eq!((c[0].secret.as_str(), c[0].totp.as_str(), c[0].label.as_str()), ("webpw", "JBSWY3DPEHPK3PXP", "панель"));
        assert_eq!((c[1].tier.as_str(), c[1].jump.as_str(), c[1].secret.as_str()), ("crit", "Бастион", "rootpw"));
        assert!(c[1].sshkey.contains("OPENSSH PRIVATE KEY"));
        // Плоская запись рядом осталась плоской.
        assert!(back[1].creds.is_empty());
        assert_eq!(back[1].secret, "s");
    }

    /// Одни плоские записи — файл v1: его откроет и прежняя сборка.
    #[test]
    fn v1_dlya_ploskih_chitaet_i_staraya_sborka() {
        let phrase = new_phrase().expect("фраза");
        let bytes = encode(vec![rec("a", "s1")], &phrase).expect("encode");
        assert_eq!(bytes[4], 1);
        assert_eq!(old_decode(&bytes, &phrase).expect("старая сборка"), vec!["a=s1".to_string()]);
        assert_eq!(decode(&bytes, &phrase).expect("новая")[0].secret, "s1");
    }

    /// Прежняя сборка на файле v2 — честное «обновите xFloat», а не
    /// карточка без половины входов.
    #[test]
    fn v2_v_staroy_sborke_prosit_obnovit() {
        let phrase = new_phrase().expect("фраза");
        let bytes = encode(vec![card()], &phrase).expect("encode");
        let e = old_decode(&bytes, &phrase).unwrap_err().to_string();
        assert!(e.contains("обновите xFloat") || e.contains("update xFloat"), "{e}");
    }

    /// Файл старой сборки (JSON без новых полей) читается новой.
    #[test]
    fn staryy_fayl_chitaetsya() {
        let phrase = new_phrase().expect("фраза");
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = crate::recovery::phrase_key(&phrase, &salt).unwrap();
        let json = br#"{"records":[{"name":"old","category":"web","tier":"crit","auth":["pass"],"secret":"pw","username":"u"}]}"#;
        let nonce = [7u8; 12];
        let ct = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_ref()))
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: json, aad: AAD }).unwrap();
        let mut bytes = MAGIC.to_vec();
        bytes.push(1);
        bytes.extend_from_slice(&salt);
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&ct);
        let back = decode(&bytes, &phrase).expect("decode");
        assert_eq!((back[0].name.as_str(), back[0].tier.as_str(), back[0].secret.as_str()), ("old", "crit", "pw"));
        assert!(back[0].creds.is_empty());
        // Подмена байта версии (v1 → v2) ломает подпись: версия в AAD.
        bytes[4] = 2;
        assert!(decode(&bytes, &phrase).is_err());
        // Версия из будущего — «обновите», без попытки расшифровать.
        bytes[4] = 9;
        let e = decode(&bytes, &phrase).err().expect("отказ").to_string();
        assert!(e.contains("обновите xFloat") || e.contains("update xFloat"), "{e}");
    }

    /// Карточка едет ЦЕЛИКОМ: 2FA и пасскей переживают передачу.
    #[test]
    fn share_carries_totp_and_passkey() {
        let phrase = new_phrase().expect("фраза");
        let mut r = rec("gh", "pw");
        r.totp = "SEED2FA".into();
        r.passkey = "{\"kind\":\"passkey\"}".into();
        let bytes = encode(vec![r], &phrase).expect("encode");
        let back = decode(&bytes, &phrase).expect("decode");
        assert_eq!(back[0].totp, "SEED2FA");
        assert_eq!(back[0].passkey, "{\"kind\":\"passkey\"}");
    }

    /// Туда и обратно с настоящим argon2 — медленно, но честно.
    #[test]
    fn share_roundtrip() {
        let phrase = new_phrase().expect("фраза");
        assert_eq!(phrase.split_whitespace().count(), 12);
        let bytes = encode(vec![rec("a", "s1"), rec("b", "s2")], &phrase).expect("encode");
        let back = decode(&bytes, &phrase).expect("decode");
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].name, "a");
        assert_eq!(back[1].secret, "s2");
    }

    /// Чужая фраза и порча файла отказывают, а не отдают мусор.
    #[test]
    fn share_wrong_phrase_or_tamper_fails() {
        let phrase = new_phrase().expect("фраза");
        let other = new_phrase().expect("фраза");
        let mut bytes = encode(vec![rec("a", "s")], &phrase).expect("encode");
        assert!(decode(&bytes, &other).is_err());
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert!(decode(&bytes, &phrase).is_err());
    }

    /// Пустой выбор — честный отказ ещё до криптографии.
    #[test]
    fn share_empty_refused() {
        let phrase = new_phrase().expect("фраза");
        assert!(encode(Vec::new(), &phrase).is_err());
    }

    /// Полный экспорт: ВСЕ поля (2FA, пасскей, файл) переживают цикл под
    /// 24-словной фразой — иначе бэкап терял бы часть секретов молча.
    #[test]
    fn full_export_roundtrip() {
        let phrase = new_phrase().expect("фраза");
        let mut fr = FullRec { name: "gmail".into(), ..Default::default() };
        fr.tier = "crit".into();
        fr.auth = vec!["pass".into(), "totp".into()];
        fr.secret = "p@ss".into();
        fr.totp = "JBSWY3DPEHPK3PXP".into();
        fr.passkey = "{\"kind\":\"passkey\"}".into();
        fr.blob_b64 = "AAECAwQ=".into();
        let bytes = encode_full(vec![fr], &phrase, 123).expect("encode");
        let back = decode_full(&bytes, &phrase).expect("decode");
        assert_eq!(back.len(), 1);
        let g = &back[0];
        assert_eq!(g.name, "gmail");
        assert_eq!(g.tier, "crit");
        assert_eq!(g.secret, "p@ss");
        assert_eq!(g.totp, "JBSWY3DPEHPK3PXP");
        assert_eq!(g.passkey, "{\"kind\":\"passkey\"}");
        assert_eq!(g.blob_b64, "AAECAwQ=");
        // Чужая фраза не открывает.
        let other = new_phrase().expect("фраза");
        assert!(decode_full(&bytes, &other).is_err());
    }

    #[test]
    fn fraza_iz_setki_pisma() {
        let pasted = " 1\u{a0}wealth  2 photo\n 3 weird\t4. horse 5 GIFT 6 galaxy\n7 ocean 8 version 9 divorce\n10 behave 11 modify 12 wrong ";
        assert_eq!(clean_phrase(pasted).as_str(),
            "wealth photo weird horse gift galaxy ocean version divorce behave modify wrong");
        assert_eq!(clean_phrase("a b").as_str(), "a b");
    }

}
