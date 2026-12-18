
use crate::daemon::t2;
use crate::card;
use crate::provision::mgm_key;
use crate::token::SLOT_SSH;
use anyhow::{bail, Context, Result};
use std::str::FromStr;
use yubikey::certificate::yubikey_signer::{Rsa2048, YubiRsa};
use yubikey::certificate::Certificate;
use yubikey::{CardId, CccId, ChuId};
use yubikey::piv::{self, ManagementAlgorithmId};
use yubikey::MgmKey;

/// CHUID по SP-800-73-4, Прил. A, Табл. 9: FASC-N (фиксирован), GUID
/// (байты 29..45, заполняем случайным), срок до 2030-01-01, пустые
/// подпись и EDC. Значения — стандарт, не секрет.
const CHUID_TEMPLATE: [u8; 59] = [
    0x30, 0x19, 0xd4, 0xe7, 0x39, 0xda, 0x73, 0x9c, 0xed, 0x39, 0xce, 0x73, 0x9d, 0x83, 0x68, 0x58,
    0x21, 0x08, 0x42, 0x10, 0x84, 0x21, 0xc8, 0x42, 0x10, 0xc3, 0xeb, 0x34, 0x10, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x35, 0x08, 0x32,
    0x30, 0x33, 0x30, 0x30, 0x31, 0x30, 0x31, 0x3e, 0x00, 0xfe, 0x00,
];

/// CCC по SP-800-73-4: AID-префикс фиксирован, CardId (байты 9..23)
/// случайный. Значения — стандарт.
const CCC_TEMPLATE: [u8; 51] = [
    0xf0, 0x15, 0xa0, 0x00, 0x00, 0x01, 0x16, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf1, 0x01, 0x21, 0xf2, 0x01, 0x21, 0xf3, 0x00, 0xf4,
    0x01, 0x00, 0xf5, 0x01, 0x10, 0xf6, 0x00, 0xf7, 0x00, 0xfa, 0x00, 0xfb, 0x00, 0xfc, 0x00, 0xfd,
    0x00, 0xfe, 0x00,
];

/// Записать самоподписанный cert в 9A. Требует разблокированной сессии
/// (подпись ключом слота) и mgmt-ключа (запись объекта cert).
/// Прочитать cert из слота 9A и отдать в PEM — для pam_pkcs11 на Linux
/// (кладётся в доверенные /etc/pam_pkcs11/cacerts).
pub fn read_cert_pem() -> Result<String> {
    card::with(|yk| {
        let cert = Certificate::read(yk, SLOT_SSH)
            .context(t2("в слоте 9A нет cert — сделайте os-cert", "slot 9A has no cert — run os-cert"))?;
        use der::Encode;
        let der = cert.cert.to_der().context("cert → DER")?;
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        Ok(pem)
    })
}

pub fn provision_cert() -> Result<String> {
    card::with_verified(|yk| {
        // Убедимся, что в 9A именно RSA-2048 — под него собираем cert.
        let m = piv::metadata(yk, SLOT_SSH).context("слот 9A пуст — сделайте ssh-init")?;
        if !matches!(m.algorithm, ManagementAlgorithmId::Asymmetric(piv::AlgorithmId::Rsa2048)) {
            bail!("{}", t2("в 9A не RSA-2048 — cert для входа в ОС собираем под этот ключ", "9A is not RSA-2048 — the OS-login cert is built for that key"));
        }
        let spki = m.public.context(t2("карта не отдала открытый ключ 9A", "the card did not return the public key of 9A"))?;

        // Для записи объектов (CHUID/CCC/cert) нужен mgmt-ключ.
        let mgm: MgmKey = mgm_key(yk)?;
        yk.authenticate(mgm).context(t2("аутентификация mgmt", "mgmt authentication"))?;

        // CHUID и CCC: без них нативный драйвер macOS pivtoken карту как
        // PIV не признаёт (проверено: cert есть, а sc_auth пуст, пока нет
        // CHUID). Шаблон CHUID — стандарт NIST SP-800-73-4, GUID случайный.
        if ChuId::get(yk).is_err() {
            let mut b = CHUID_TEMPLATE;
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut b[29..45]);
            ChuId(b).set(yk).context(t2("запись CHUID", "writing the CHUID"))?;
        }
        if CccId::get(yk).is_err() {
            let mut c = CCC_TEMPLATE;
            c[9..23].copy_from_slice(&CardId::generate().0);
            CccId(c).set(yk).context(t2("запись CCC", "writing the CCC"))?;
        }

        let serial = x509_cert::serial_number::SerialNumber::from(rand::random::<u32>());
        let validity = x509_cert::time::Validity::from_now(std::time::Duration::from_secs(
            10 * 365 * 24 * 60 * 60, // 10 лет: набирается редко
        ))
        .context(t2("срок действия cert", "the cert validity period"))?;
        let subject =
            x509_cert::name::Name::from_str(&format!("CN=secrets-yubikey OS login {}", yk.serial()))
                .context("subject cert")?;

        // Без расширений: macOS хватает базового cert. Обходной приём
        // типизации из документации крейта — пустое замыкание.
        let cert = Certificate::generate_self_signed::<_, YubiRsa<Rsa2048>>(
            yk,
            SLOT_SSH,
            serial,
            validity,
            subject,
            spki,
            |_builder| Ok(()),
        )
        .context(t2("генерация самоподписанного cert в 9A", "generating a self-signed cert in 9A"))?;

        Ok(cert.subject())
    })
}

/// Снять cert с 9A (обратимость). Ключ и подпись SSH остаются.
pub fn delete_cert() -> Result<()> {
    card::with_verified(|yk| {
        let mgm = mgm_key(yk)?;
        yk.authenticate(mgm).context(t2("аутентификация mgmt", "mgmt authentication"))?;
        Certificate::delete(yk, SLOT_SSH).context(t2("удаление cert из 9A", "removing the cert from 9A"))?;
        Ok(())
    })
}
