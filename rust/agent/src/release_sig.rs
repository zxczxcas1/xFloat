
use crate::daemon::t2;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const NAMESPACE: &str = "xfloat-release";
pub const MANIFEST: &str = "xfloat-release.json";
pub const SIGNATURE: &str = "xfloat-release.json.sig";

/// Открытый ключ (или ключи — на время смены) подписи релизов. Строки
/// формата OpenSSH; пустые и с `#` пропускаются.
const PINNED: &str = include_str!("../packaging/release-signing.pub");

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Manifest {
    /// Версия без «v»: 0.4.54.
    pub version: String,
    /// Тег релиза: v0.4.54.
    pub tag: String,
    pub files: Vec<FileEntry>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FileEntry {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

/// Ключи из сборки. Только Ed25519: RSA и ECDSA здесь не нужны, а
/// каждый лишний алгоритм — лишняя поверхность.
pub fn pinned() -> Vec<ssh_key::PublicKey> {
    keys_from(PINNED)
}

fn keys_from(text: &str) -> Vec<ssh_key::PublicKey> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| ssh_key::PublicKey::from_openssh(l).ok())
        .filter(|k| k.algorithm() == ssh_key::Algorithm::Ed25519)
        .collect()
}

/// Есть ли в сборке ключ подписи. Нет — установка обновлений закрыта.
pub fn have_key() -> bool {
    !pinned().is_empty()
}

/// Проверить подпись манифеста ключами из сборки и разобрать его.
pub fn verify(manifest: &[u8], sig: &str) -> Result<Manifest> {
    verify_with(&pinned(), manifest, sig)
}

pub fn verify_with(keys: &[ssh_key::PublicKey], manifest: &[u8], sig: &str) -> Result<Manifest> {
    if keys.is_empty() {
        bail!("{}", t2(
            "в этой сборке нет ключа подписи релизов — обновление ставьте вручную со страницы релиза",
            "this build has no release-signing key — install the update by hand from the release page"));
    }
    let sig = ssh_key::SshSig::from_pem(sig.trim())
        .map_err(|_| anyhow::anyhow!("{}", t2("подпись релиза повреждена", "the release signature is damaged")))?;
    if !keys.iter().any(|k| k.verify(NAMESPACE, manifest, &sig).is_ok()) {
        bail!("{}", t2(
            "подпись релиза НЕ сошлась с ключом владельца — обновление отклонено",
            "the release signature does NOT match the owner's key — the update is refused"));
    }
    let m: Manifest = serde_json::from_slice(manifest)
        .context(t2("манифест релиза не читается", "the release manifest cannot be read"))?;
    for f in &m.files {
        if f.sha256.len() != 64 || !f.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("{}", crate::f2!("в манифесте кривая сумма у {}", "the manifest has a crooked checksum for {}", f.name));
        }
    }
    Ok(m)
}

/// Манифест относится к ЭТОМУ релизу и несёт версию новее нашей.
pub fn check_release(m: &Manifest, tag: &str, current: &str) -> Result<()> {
    if m.tag != tag {
        bail!("{}", crate::f2!(
            "манифест от релиза {}, а ставим {} — отклонено",
            "the manifest is from release {}, but we are installing {} — refused", m.tag, tag));
    }
    if m.tag.trim_start_matches('v') != m.version {
        bail!("{}", t2("в манифесте тег и версия расходятся", "the manifest's tag and version disagree"));
    }
    if !crate::update::newer(&m.version, current) {
        bail!("{}", crate::f2!(
            "версия {} не новее стоящей {} — откат не ставим",
            "version {} is not newer than the installed {} — no downgrades", m.version, current));
    }
    Ok(())
}

/// Сверить скачанный файл с манифестом. Отдаёт его sha256.
pub fn check_file(m: &Manifest, name: &str, path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read as _;
    let Some(e) = m.files.iter().find(|f| f.name == name) else {
        bail!("{}", crate::f2!("файла {} нет в подписанном манифесте", "file {} is not in the signed manifest", name));
    };
    let mut f = std::fs::File::open(path).context(t2("скачанный файл", "the downloaded file"))?;
    let mut h = Sha256::new();
    let mut n = 0u64;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            break;
        }
        n += k as u64;
        h.update(&buf[..k]);
    }
    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if n != e.size || !got.eq_ignore_ascii_case(&e.sha256) {
        bail!("{}", crate::f2!(
            "файл {} не совпал с подписанным манифестом — обновление отклонено",
            "file {} does not match the signed manifest — the update is refused", name));
    }
    Ok(got)
}

/// `xfloat-agent verify-update ФАЙЛ МАНИФЕСТ ПОДПИСЬ` — для помощника
/// установки, который работает от root (packaging/xfloat-install-update).
/// Сверяет всё то же, что служба, но на копии в каталоге root: между
/// проверкой службы и установкой файл мог подменить кто угодно под
/// пользователем.
///
/// Версию сверяет с СОБОЙ: этот бинарь — /usr/bin/xfloat-agent,
/// принадлежащий root, то есть стоящая сейчас версия.
pub fn cli_verify(args: &[String]) -> Result<()> {
    let [file, manifest, sig] = args else {
        bail!("{}", t2("verify-update ФАЙЛ МАНИФЕСТ ПОДПИСЬ", "verify-update FILE MANIFEST SIGNATURE"));
    };
    let m = verify(
        &std::fs::read(manifest).context(t2("манифест", "the manifest"))?,
        &std::fs::read_to_string(sig).context(t2("подпись", "the signature"))?,
    )?;
    check_release(&m, &m.tag.clone(), crate::update::current())?;
    let name = Path::new(file)
        .file_name()
        .and_then(|n| n.to_str())
        .context(t2("имя файла", "the file name"))?;
    let sum = check_file(&m, name, Path::new(file))?;
    println!("ok {} {sum}", m.version);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::{rand_core::OsRng, Algorithm, HashAlg, LineEnding, PrivateKey};

    fn signed(k: &PrivateKey, body: &[u8]) -> String {
        k.sign(NAMESPACE, HashAlg::Sha512, body).unwrap().to_pem(LineEnding::LF).unwrap()
    }

    fn manifest(tag: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let m = Manifest {
            version: tag.trim_start_matches('v').into(),
            tag: tag.into(),
            files: files
                .iter()
                .map(|(n, b)| FileEntry {
                    name: (*n).into(),
                    sha256: Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect(),
                    size: b.len() as u64,
                })
                .collect(),
        };
        serde_json::to_vec(&m).unwrap()
    }

    #[test]
    fn owner_signature_is_accepted_and_others_are_not() {
        let owner = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let thief = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let keys = vec![owner.public_key().clone()];
        let body = manifest("v9.0.0", &[("xfloat_9.0.0_amd64.deb", b"pkg")]);

        assert!(verify_with(&keys, &body, &signed(&owner, &body)).is_ok());
        // Чужой ключ — отказ, даже с верным содержимым.
        assert!(verify_with(&keys, &body, &signed(&thief, &body)).is_err());
        // Подпись от другого содержимого — отказ.
        let other = manifest("v9.0.0", &[("xfloat_9.0.0_amd64.deb", b"evil")]);
        assert!(verify_with(&keys, &other, &signed(&owner, &body)).is_err());
        // Ключей в сборке нет — закрыто, а не «пропускаем».
        assert!(verify_with(&[], &body, &signed(&owner, &body)).is_err());
    }

    /// Подпись из ЧУЖОГО пространства имён (тем же ключом подписан,
    /// скажем, git-коммит) за подпись релиза не сойдёт.
    #[test]
    fn other_namespace_is_refused() {
        let owner = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let body = manifest("v9.0.0", &[]);
        let git = owner.sign("git", HashAlg::Sha512, &body).unwrap().to_pem(LineEnding::LF).unwrap();
        assert!(verify_with(&[owner.public_key().clone()], &body, &git).is_err());
    }

    #[test]
    fn rollback_and_foreign_release_are_refused() {
        let m: Manifest = serde_json::from_slice(&manifest("v0.4.10", &[])).unwrap();
        assert!(check_release(&m, "v0.4.10", "0.4.9").is_ok());
        assert!(check_release(&m, "v0.4.10", "0.4.10").is_err(), "та же версия — не обновление");
        assert!(check_release(&m, "v0.4.10", "0.4.53").is_err(), "откат");
        assert!(check_release(&m, "v0.4.11", "0.4.9").is_err(), "манифест чужого релиза");
    }

    #[test]
    fn file_must_match_the_manifest() {
        let dir = std::env::temp_dir().join(format!("xfloat-sig-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("xfloat_9.0.0_amd64.deb");
        std::fs::write(&p, b"pkg").unwrap();
        let m: Manifest =
            serde_json::from_slice(&manifest("v9.0.0", &[("xfloat_9.0.0_amd64.deb", b"pkg")])).unwrap();
        assert!(check_file(&m, "xfloat_9.0.0_amd64.deb", &p).is_ok());
        std::fs::write(&p, b"pkG").unwrap();
        assert!(check_file(&m, "xfloat_9.0.0_amd64.deb", &p).is_err(), "подмена того же размера");
        assert!(check_file(&m, "xfloat-9.0.0-1.x86_64.rpm", &p).is_err(), "файла нет в манифесте");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Файл ключа в дереве читается: строки-комментарии не ломают
    /// разбор, а мусор не превращается в ключ.
    #[test]
    fn pinned_file_parses() {
        let _ = pinned();
        assert!(keys_from("# только комментарий\n\n").is_empty());
        assert!(keys_from("ssh-ed25519 мусор").is_empty());
        let k = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let line = k.public_key().to_openssh().unwrap();
        assert_eq!(keys_from(&format!("# ключ\n{line}\n")).len(), 1);
    }
}
