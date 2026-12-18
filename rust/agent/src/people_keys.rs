//! Ключи людей на серверах: чьи строки лежат в authorized_keys и где у
//! кого из «Людей» есть вход.
//!
//! Узнаём строку по САМОМУ ключу (тип + тело), а не по комментарию:
//! комментарий на сервере правят руками, а ключ — нет. Кто есть кто:
//! наш ключ (слот 9A), ключи резервных YubiKey, открытые ключи людей из
//! справочника (people.rs `ssh_pubkey`), остальное — «неизвестный».
//!
//! «Где у человека доступ» держим отдельным файлом рядом со справочником,
//! а не в журнале: журнал крутится при 2 МБ, а вопрос «куда пускаем
//! Ивана» задают при его увольнении через год. Файл сверяется с фактами
//! при каждом чтении сервера (`reconcile`): выдача мимо xFloat появится,
//! отозванное руками — исчезнет. Ключей тут нет, только отпечатки.

use crate::daemon::t2;
use crate::people::Person;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use ssh_key::{HashAlg, PublicKey};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Чей ключ.
#[derive(Clone, Debug, PartialEq)]
pub enum Who {
    Ours,
    /// Резервный YubiKey: серийник.
    Backup(String),
    /// Человек из справочника: id и имя.
    Person(String, String),
    Unknown,
}

impl Who {
    pub fn kind(&self) -> &'static str {
        match self {
            Who::Ours => "ours",
            Who::Backup(_) => "backup",
            Who::Person(..) => "person",
            Who::Unknown => "unknown",
        }
    }
    pub fn name(&self) -> String {
        match self {
            Who::Backup(sn) => sn.clone(),
            Who::Person(_, n) => n.clone(),
            _ => String::new(),
        }
    }
}

/// Известные ключи — сравнение по данным ключа.
pub struct Known(Vec<(Who, ssh_key::public::KeyData)>);

pub(crate) fn key_of(line: &str) -> Option<PublicKey> {
    // Опции перед типом (expiry-time="…" ssh-ed25519 …) отбрасываем.
    let l = line.trim();
    let start = ["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"]
        .iter()
        .filter_map(|p| l.find(p))
        .min()?;
    PublicKey::from_openssh(&l[start..]).ok()
}

/// Открытые ключи человека — строками, как в справочнике.
pub fn person_keys(p: &Person) -> Vec<(String, PublicKey)> {
    p.ssh_pubkey.lines().filter_map(|l| key_of(l).map(|k| (l.trim().to_string(), k))).collect()
}

impl Known {
    /// `ours` — строка нашего ключа; `backups` — (серийник, строка).
    pub fn new(ours: Option<String>, backups: &[(String, String)], people: &[Person]) -> Known {
        let mut v = Vec::new();
        if let Some(k) = ours.as_deref().and_then(key_of) {
            v.push((Who::Ours, k.key_data().clone()));
        }
        for (sn, l) in backups {
            if let Some(k) = key_of(l) {
                v.push((Who::Backup(sn.clone()), k.key_data().clone()));
            }
        }
        for p in people {
            for (_, k) in person_keys(p) {
                v.push((Who::Person(p.id.clone(), p.name.clone()), k.key_data().clone()));
            }
        }
        Known(v)
    }

    pub fn who(&self, line: &str) -> Who {
        let Some(k) = key_of(line) else { return Who::Unknown };
        self.0.iter().find(|(_, d)| d == k.key_data()).map(|(w, _)| w.clone()).unwrap_or(Who::Unknown)
    }
}

/// Строка для authorized_keys: тип и тело ключа человека, комментарий —
/// его имя (на сервере видно, чей это ключ, без xFloat под рукой).
pub fn grant_line(line: &str, name: &str) -> String {
    let mut it = line.split_whitespace();
    let (kind, body) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
    let label: String = name.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>()
        .split_whitespace().collect::<Vec<_>>().join(" ").chars().take(60).collect();
    if label.is_empty() { format!("{kind} {body}") } else { format!("{kind} {body} {label}") }
}

pub fn fingerprint(k: &PublicKey) -> String {
    k.fingerprint(HashAlg::Sha256).to_string()
}

/// Вход человека на сервер: где, под каким аккаунтом, какими ключами.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Grant {
    pub person: String,
    /// Имя на момент выдачи — читается и после удаления карточки.
    #[serde(default)]
    pub name: String,
    pub host: String,
    #[serde(default)]
    pub port: u16,
    pub login: String,
    /// Запись Секретов, через которую выдали (если через неё).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub record: String,
    #[serde(default)]
    pub fps: Vec<String>,
    #[serde(default)]
    pub ts: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub by: String,
}

#[derive(Serialize, Deserialize, Default, Debug)]
struct Store {
    #[serde(default)]
    grants: Vec<Grant>,
}

static LOCK: Mutex<()> = Mutex::new(());

fn path() -> PathBuf {
    crate::daemon::dir().join("server-access.json")
}

fn same_host(g: &Grant, host: &str, port: u16) -> bool {
    g.host.eq_ignore_ascii_case(host) && (g.port == port || g.port == 0)
}

fn with_store_at<T>(p: &Path, f: impl FnOnce(&mut Store) -> T) -> Result<T> {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut s: Store = std::fs::read_to_string(p).ok()
        .and_then(|x| serde_json::from_str(&x).ok()).unwrap_or_default();
    let out = f(&mut s);
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).ok();
    }
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&s)?).context(t2("запись доступов людей", "writing people access"))?;
    use crate::plat::fs::PermissionsExt;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).ok();
    std::fs::rename(&tmp, p).context(t2("запись доступов людей", "writing people access"))?;
    Ok(out)
}

/// Выдали: запомнить (повтор той же выдачи — обновить, не дублировать).
pub fn note_grant_at(p: &Path, g: Grant) -> Result<()> {
    with_store_at(p, |s| {
        s.grants.retain(|x| !(x.person == g.person && same_host(x, &g.host, g.port) && x.login == g.login));
        s.grants.push(g);
    })
}

/// Отозвали у человека на сервере (`login` пустой — у всех аккаунтов).
pub fn note_revoke_at(p: &Path, person: &str, host: &str, port: u16, login: &str) -> Result<()> {
    with_store_at(p, |s| {
        s.grants.retain(|x| !(x.person == person && same_host(x, host, port) && (login.is_empty() || x.login == login)));
    })
}

/// Сверить с тем, что сервер показал. `seen` — (аккаунт, id человека,
/// имя, отпечаток) по прочитанным файлам; `logins` — какие аккаунты
/// прочитаны (выдачу на непрочитанном аккаунте не трогаем: «не видели»
/// не значит «нет»).
pub fn reconcile_at(p: &Path, host: &str, port: u16, logins: &[String],
                    seen: &[(String, String, String, String)], ts: u64) -> Result<()> {
    with_store_at(p, |s| {
        s.grants.retain(|g| !(same_host(g, host, port) && logins.contains(&g.login)
            && !seen.iter().any(|(l, pid, _, _)| *l == g.login && *pid == g.person)));
        for (login, pid, name, fp) in seen {
            match s.grants.iter_mut().find(|g| g.person == *pid && same_host(g, host, port) && g.login == *login) {
                Some(g) => {
                    if !g.fps.contains(fp) {
                        g.fps.push(fp.clone());
                    }
                }
                None => s.grants.push(Grant {
                    person: pid.clone(), name: name.clone(), host: host.to_string(), port,
                    login: login.clone(), record: String::new(), fps: vec![fp.clone()], ts, by: String::new(),
                }),
            }
        }
    })
}

pub fn grants_at(p: &Path) -> Vec<Grant> {
    std::fs::read_to_string(p).ok()
        .and_then(|x| serde_json::from_str::<Store>(&x).ok())
        .map(|s| s.grants).unwrap_or_default()
}

pub fn note_grant(g: Grant) -> Result<()> { note_grant_at(&path(), g) }
pub fn note_revoke(person: &str, host: &str, port: u16, login: &str) -> Result<()> {
    note_revoke_at(&path(), person, host, port, login)
}
pub fn reconcile(host: &str, port: u16, logins: &[String], seen: &[(String, String, String, String)], ts: u64) -> Result<()> {
    reconcile_at(&path(), host, port, logins, seen, ts)
}
pub fn grants() -> Vec<Grant> { grants_at(&path()) }

/// Для окна: выдачи по людям.
pub fn grants_json() -> Value {
    json!({"ok": true, "grants": grants().iter().map(|g| json!({
        "person": g.person, "name": g.name, "host": g.host, "port": g.port,
        "login": g.login, "record": g.record, "fps": g.fps, "ts": g.ts, "by": g.by,
    })).collect::<Vec<_>>()})
}

#[cfg(test)]
mod tests {
    use super::*;

    const IVAN: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHqf2O7bXujFj+LCTfB1+0dzBBzSEX83tBSP3/AyzcfY ivan@laptop";
    const OURS: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJuS8gnoKlEeWxJ6nVHZ+zS8KnL1UnyIKrRWIkdNIJqB x";
    const SPARE: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINgYZwIRFh5Vbq/Omn0LhVuvSzj8hcO3kXEcE5AvWR7j y";

    fn ivan() -> Person {
        Person { id: "p-1".into(), name: "Иван Петров".into(), ssh_pubkey: IVAN.into(), ..Default::default() }
    }

    #[test]
    fn uznaem_po_klyuchu_a_ne_po_kommentariyu() {
        let k = Known::new(Some(OURS.into()), &[("123".into(), SPARE.into())], &[ivan()]);
        // Комментарий на сервере другой, перед ключом — опция срока.
        let body = IVAN.split_whitespace().nth(1).unwrap();
        assert_eq!(k.who(&format!("expiry-time=\"20270101000000Z\" ssh-ed25519 {body} кто-то")),
                   Who::Person("p-1".into(), "Иван Петров".into()));
        assert_eq!(k.who(OURS), Who::Ours);
        assert_eq!(k.who(SPARE), Who::Backup("123".into()));
        assert_eq!(k.who("ssh-rsa AAAA garbage"), Who::Unknown);
        assert_eq!(k.who("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBAhMMgbe/Ly0Lrhglms27DZ5EY24hg8CcD4OqQFizo/ z"), Who::Unknown);
    }

    #[test]
    fn stroka_vydachi_s_imenem() {
        let l = grant_line(IVAN, "Иван\nПетров  ");
        assert!(l.ends_with(" Иван Петров"), "{l}");
        assert!(!l.contains("laptop"));
        assert!(key_of(&l).is_some(), "строка остаётся ключом OpenSSH");
    }

    #[test]
    fn uchet_vydach_i_sverka() {
        let d = std::env::temp_dir().join(format!("xf-pk-{}", rand::random::<u32>()));
        let p = d.join("a.json");
        let g = Grant { person: "p-1".into(), name: "Иван".into(), host: "Srv.Example".into(), port: 22,
                        login: "ivan".into(), fps: vec!["SHA256:a".into()], ts: 1, ..Default::default() };
        note_grant_at(&p, g.clone()).unwrap();
        note_grant_at(&p, g.clone()).unwrap();
        assert_eq!(grants_at(&p).len(), 1, "повтор не дублирует");
        // Сервер прочитан: у ivan ключа Ивана нет — выдача снята; у root
        // нашёлся (выдали руками) — появилась.
        reconcile_at(&p, "srv.example", 22, &["ivan".into(), "root".into()],
                     &[("root".into(), "p-1".into(), "Иван".into(), "SHA256:b".into())], 2).unwrap();
        let all = grants_at(&p);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].login, "root");
        // Непрочитанный аккаунт не трогаем.
        note_grant_at(&p, g).unwrap();
        reconcile_at(&p, "srv.example", 22, &["root".into()],
                     &[("root".into(), "p-1".into(), "Иван".into(), "SHA256:b".into())], 3).unwrap();
        assert_eq!(grants_at(&p).len(), 2);
        note_revoke_at(&p, "p-1", "SRV.example", 22, "").unwrap();
        assert!(grants_at(&p).is_empty());
        let raw = std::fs::read_to_string(&p).unwrap();
        assert!(!raw.contains("AAAA"), "ключей в файле нет — только отпечатки");
        let _ = std::fs::remove_dir_all(&d);
    }
}
