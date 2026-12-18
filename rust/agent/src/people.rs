
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::daemon::t2;

/// Сколько передач помним: старые уходят первыми.
const KEEP_SHARES: usize = 1000;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct TgContact {
    #[serde(default)]
    pub account: String,
    /// id чата строкой: у групп он отрицательный и длинный, а точное
    /// название тоже годится — служба разрешит его при отправке.
    #[serde(default)]
    pub chat: String,
    /// Как чат называется — для показа, решает `chat`.
    #[serde(default)]
    pub title: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Person {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub position: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram: Option<TgContact>,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub note: String,
    /// Логин человека в Git (Forgejo/GitHub) — чтобы выдавать доступ к
    /// репозиториям по имени, а не искать его каждый раз.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub git_login: String,
    /// Открытые SSH-ключи человека, по строке на ключ. Раздача их на
    /// серверы — отдельная задача: она возьмёт ключи отсюда (тем же путём,
    /// что `ssh_spread` раздаёт ключи резервов).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh_pubkey: String,
    #[serde(default)]
    pub created: u64,
}

impl Person {
    /// «Иван Петров — бухгалтер».
    pub fn label(&self) -> String {
        if self.position.trim().is_empty() {
            self.name.clone()
        } else {
            format!("{} — {}", self.name, self.position)
        }
    }
}

/// Одна передача: кому, что, какими каналами, чем кончилось.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Shared {
    pub ts: u64,
    /// id человека.
    #[serde(default)]
    pub person: String,
    /// Подпись человека на момент передачи: история читается и после
    /// того, как карточку удалили или переименовали.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub records: Vec<String>,
    /// Канал файла и фразы: вид (`tg` | `mail`) и словами для показа.
    #[serde(default)]
    pub file_kind: String,
    #[serde(default)]
    pub file_via: String,
    #[serde(default)]
    pub phrase_kind: String,
    #[serde(default)]
    pub phrase_via: String,
    /// Файл и пароль ушли одним письмом (`together`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub together: bool,
    pub ok: bool,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub by: String,
}

#[derive(Serialize, Deserialize, Default, Debug)]
pub struct Store {
    #[serde(default)]
    pub people: Vec<Person>,
    #[serde(default)]
    pub shares: Vec<Shared>,
}

/// Чтение-правка-запись под одним замком: окно и агент могут писать
/// одновременно, и вторая запись не должна стирать первую.
static LOCK: Mutex<()> = Mutex::new(());

pub fn path() -> PathBuf {
    crate::daemon::dir().join("people.json")
}

pub fn load_from(p: &Path) -> Store {
    std::fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Через временный файл: оборванная запись не должна оставить
/// полфайла вместо справочника.
pub fn save_to(p: &Path, s: &Store) -> Result<()> {
    use std::io::Write as _;
    use crate::plat::fs::OpenOptionsExt;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).ok();
    }
    let tmp = p.with_extension("json.tmp");
    let raw = serde_json::to_vec_pretty(s).context(t2("сериализация справочника людей", "serialising the people list"))?;
    let mut f = std::fs::OpenOptions::new()
        .create(true).write(true).truncate(true).mode(0o600)
        .open(&tmp)
        .context(t2("запись справочника людей", "writing the people list"))?;
    f.write_all(&raw).context(t2("запись справочника людей", "writing the people list"))?;
    f.sync_all().ok();
    std::fs::rename(&tmp, p).context(t2("запись справочника людей", "writing the people list"))?;
    Ok(())
}

fn with_store<T>(f: impl FnOnce(&mut Store) -> Result<T, String>, write: bool) -> Result<T, String> {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let p = path();
    let mut s = load_from(&p);
    let out = f(&mut s)?;
    if write {
        save_to(&p, &s).map_err(|e| format!("{e:#}"))?;
    }
    Ok(out)
}

pub fn list() -> Vec<Person> {
    with_store(|s| Ok(s.people.clone()), false).unwrap_or_default()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(max).collect()
}

/// Похоже ли на адрес почты: что-то@что-то.что-то, без пробелов.
pub fn email_ok(e: &str) -> bool {
    let e = e.trim();
    let Some((user, host)) = e.split_once('@') else { return false };
    !user.is_empty() && host.contains('.') && !host.starts_with('.') && !host.ends_with('.')
        && !e.chars().any(|c| c.is_whitespace() || c.is_control() || c == ',' || c == ';')
}

/// Строка похожа на открытый ключ OpenSSH: тип, base64, необязательный
/// комментарий. Закрытый ключ сюда вставить нельзя — у него другой вид.
pub fn ssh_key_ok(line: &str) -> bool {
    let mut it = line.split_whitespace();
    let (Some(kind), Some(body)) = (it.next(), it.next()) else { return false };
    let known = matches!(kind, "ssh-ed25519" | "ssh-rsa" | "ssh-dss")
        || kind.starts_with("ecdsa-sha2-")
        || kind.starts_with("sk-");
    known && body.len() >= 16
        && body.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
}

/// Проверить и причесать карточку. id пустой — новая карточка.
pub fn validate(mut p: Person, existing: &[Person]) -> Result<Person, String> {
    p.name = clean(&p.name, 120);
    p.position = clean(&p.position, 120);
    p.email = clean(&p.email, 200);
    p.note = p.note.chars().take(2000).collect();
    if p.name.is_empty() {
        return Err(t2("нужно ФИО", "a name is required").into());
    }
    p.git_login = clean(&p.git_login, 100);
    if p.git_login.chars().any(char::is_whitespace) {
        return Err(t2("логин в Git — одним словом, без пробелов", "the Git login is one word, no spaces").into());
    }
    let keys: Vec<String> = p.ssh_pubkey.lines().map(str::trim).filter(|l| !l.is_empty())
        .map(str::to_string).collect();
    if let Some(bad) = keys.iter().find(|k| !ssh_key_ok(k)) {
        let head: String = bad.chars().take(24).collect();
        return Err(crate::f2!("это не открытый ключ SSH: «{}…» — нужна строка вида ssh-ed25519 AAAA…",
            "this is not an SSH public key: “{}…” — expected a line like ssh-ed25519 AAAA…", head));
    }
    p.ssh_pubkey = keys.join("\n");
    if !p.email.is_empty() && !email_ok(&p.email) {
        return Err(crate::f2!("адрес почты «{}» не разобрать", "the email address “{}” cannot be parsed", p.email));
    }
    if let Some(tg) = &mut p.telegram {
        tg.account = clean(&tg.account, 40);
        tg.chat = clean(&tg.chat, 200);
        tg.title = clean(&tg.title, 200);
        if tg.chat.is_empty() {
            p.telegram = None;
        } else if tg.account.is_empty() {
            return Err(t2("у контакта Telegram нужен аккаунт, через который писать",
                          "the Telegram contact needs the account to write from").into());
        }
    }
    if p.id.is_empty() {
        let taken: Vec<&str> = existing.iter().map(|x| x.id.as_str()).collect();
        loop {
            let id = format!("p-{:08x}", rand::random::<u32>());
            if !taken.contains(&id.as_str()) {
                p.id = id;
                break;
            }
        }
        p.created = now();
    } else if !existing.iter().any(|x| x.id == p.id) {
        return Err(crate::f2!("человека «{}» нет в справочнике", "no person “{}” in the list", p.id));
    } else if let Some(old) = existing.iter().find(|x| x.id == p.id) {
        p.created = old.created;
    }
    Ok(p)
}

/// Человек по id или ТОЧНОМУ ФИО (без учёта регистра). Похожих не
/// угадываем: отправить секреты «не тому» хуже, чем переспросить.
pub fn resolve<'a>(list: &'a [Person], key: &str) -> Result<&'a Person, String> {
    let key = key.trim();
    if key.is_empty() {
        return Err(t2("не указан получатель", "no recipient given").into());
    }
    if let Some(p) = list.iter().find(|p| p.id == key) {
        return Ok(p);
    }
    let low = key.to_lowercase();
    let hits: Vec<&Person> = list.iter().filter(|p| p.name.to_lowercase() == low).collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] => Err(crate::f2!("человека «{}» нет в справочнике xFloat — возьми id из ответа или заведи нового (new_person)",
            "no person “{}” in the xFloat list — use an id from the answer or add a new one (new_person)", key)),
        many => Err(crate::f2!("людей «{}» несколько — укажи id: {}", "several people “{}” — give the id: {}", key,
            many.iter().map(|p| p.id.clone()).collect::<Vec<_>>().join(", "))),
    }
}

/// Завести или поправить карточку. Ok — сохранённая карточка.
pub fn save(p: Person) -> Result<Person, String> {
    with_store(|s| {
        let p = validate(p, &s.people)?;
        match s.people.iter_mut().find(|x| x.id == p.id) {
            Some(slot) => *slot = p.clone(),
            None => s.people.push(p.clone()),
        }
        Ok(p)
    }, true)
}

/// Убрать карточку. История передач остаётся: она про то, что уже
/// ушло, и удаление карточки этого не отменяет.
pub fn delete(id: &str) -> Result<(), String> {
    with_store(|s| {
        let before = s.people.len();
        s.people.retain(|p| p.id != id);
        if s.people.len() == before {
            return Err(crate::f2!("человека «{}» нет в справочнике", "no person “{}” in the list", id));
        }
        Ok(())
    }, true)
}

/// Записать передачу в историю.
pub fn note_share(sh: Shared) {
    let r = with_store(|s| {
        s.shares.push(sh);
        let extra = s.shares.len().saturating_sub(KEEP_SHARES);
        s.shares.drain(..extra);
        Ok(())
    }, true);
    if let Err(e) = r {
        eprintln!("люди: история передачи не записалась: {e}");
    }
}

/// Справочник для окна: люди и история (новые первыми).
pub fn list_json() -> Value {
    match with_store(|s| Ok((s.people.clone(), s.shares.clone())), false) {
        Ok((people, mut shares)) => {
            shares.reverse();
            json!({"ok": true, "people": people, "shares": shares})
        }
        Err(e) => json!({"ok": false, "error": e}),
    }
}

/// Действия окна: список, сохранить, удалить.
pub fn app_op(action: &str, req: &Value) -> Value {
    match action {
        "people_list" => list_json(),
        "people_save" => {
            let Some(raw) = req.get("person") else {
                return json!({"ok": false, "error": t2("нужна карточка человека", "a person card is required")});
            };
            let p: Person = match serde_json::from_value(raw.clone()) {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": crate::f2!(
                    "карточку не разобрать: {e}", "the card cannot be parsed: {e}")}),
            };
            match save(p) {
                Ok(p) => json!({"ok": true, "person": p}),
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        "people_delete" => {
            let id = req.get("id").and_then(Value::as_str).unwrap_or("");
            match delete(id) {
                Ok(()) => json!({"ok": true}),
                Err(e) => json!({"ok": false, "error": e}),
            }
        }
        _ => json!({"ok": false, "error": format!("op: {action}")}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ivan() -> Person {
        Person { name: "  Иван Петров ".into(), position: "бухгалтер".into(), ..Default::default() }
    }

    #[test]
    fn novaya_kartochka_poluchaet_id_i_prichyosana() {
        let p = validate(ivan(), &[]).expect("годится");
        assert!(p.id.starts_with("p-"));
        assert_eq!(p.name, "Иван Петров");
        assert_eq!(p.label(), "Иван Петров — бухгалтер");
        assert!(p.created > 0);
    }

    #[test]
    fn bez_imeni_i_s_krivym_adresom_otkaz() {
        assert!(validate(Person::default(), &[]).is_err());
        let mut p = ivan();
        p.email = "ivan at example".into();
        assert!(validate(p, &[]).is_err());
        let mut p = ivan();
        p.email = "ivan@example.com".into();
        assert!(validate(p, &[]).is_ok());
    }

    #[test]
    fn telegram_bez_akkaunta_otkaz_pustoy_chat_snimaet_kontakt() {
        let mut p = ivan();
        p.telegram = Some(TgContact { account: "".into(), chat: "42".into(), title: "Иван".into() });
        assert!(validate(p, &[]).is_err());
        let mut p = ivan();
        p.telegram = Some(TgContact { account: "main".into(), chat: " ".into(), title: "".into() });
        assert!(validate(p, &[]).expect("годится").telegram.is_none());
    }

    #[test]
    fn git_i_klyuchi_ssh() {
        let mut p = ivan();
        p.git_login = "ipetrov".into();
        p.ssh_pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq ivan@laptop\n\n  ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY= \n".into();
        let ok = validate(p, &[]).expect("годится");
        assert_eq!(ok.ssh_pubkey.lines().count(), 2, "пустые строки и поля вычищены");
        let mut p = ivan();
        p.ssh_pubkey = "-----BEGIN OPENSSH PRIVATE KEY-----".into();
        assert!(validate(p, &[]).is_err(), "закрытый ключ — отказ");
        let mut p = ivan();
        p.git_login = "i petrov".into();
        assert!(validate(p, &[]).is_err());
        assert!(ssh_key_ok("sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5"));
        assert!(!ssh_key_ok("ssh-ed25519 not*base64*at*all"));
    }

    #[test]
    fn chuzhoy_id_ne_zavoditsya_molcha() {
        let mut p = ivan();
        p.id = "p-deadbeef".into();
        assert!(validate(p, &[]).is_err());
    }

    #[test]
    fn poisk_po_id_i_tochnomu_imeni() {
        let a = validate(ivan(), &[]).expect("a");
        let mut b = validate(Person { name: "Анна Смирнова".into(), ..Default::default() }, &[]).expect("b");
        b.id = "p-b".into();
        let list = vec![a.clone(), b];
        assert_eq!(resolve(&list, &a.id).expect("по id").name, "Иван Петров");
        assert_eq!(resolve(&list, "иван петров").expect("по имени").id, a.id);
        assert!(resolve(&list, "Иван").is_err(), "похожее не угадываем");
        let mut twin = a.clone();
        twin.id = "p-twin".into();
        let list = vec![a, twin];
        assert!(resolve(&list, "Иван Петров").is_err(), "двое с одним именем — переспросить");
    }

    #[test]
    fn spravochnik_perezhivaet_perezapis() {
        let dir = std::env::temp_dir().join(format!("xfloat-people-{}", rand::random::<u32>()));
        let p = dir.join("people.json");
        let mut s = Store::default();
        s.people.push(validate(ivan(), &[]).expect("годится"));
        s.shares.push(Shared { ts: 1, person: s.people[0].id.clone(), name: "Иван Петров".into(),
            records: vec!["Банк".into()], file_kind: "tg".into(), phrase_kind: "mail".into(),
            ok: true, status: "sent".into(), ..Default::default() });
        save_to(&p, &s).expect("запись");
        let back = load_from(&p);
        assert_eq!(back.people, s.people);
        assert_eq!(back.shares, s.shares);
        use crate::plat::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&p).expect("файл").permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
