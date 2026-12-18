
use crate::vault::{Access, Record};
use serde::Serialize;

/// Одна запись-логин в открытом виде.
pub struct OpenRec {
    pub folder: String,
    pub name: String,
    pub username: String,
    pub password: String,
    pub uri: String,
    pub totp: String,
    pub notes: String,
}

/// Развернуть записи волта в открытые логины ВЕЕРОМ: плоская (v1) запись —
/// один `OpenRec`, как раньше; v2-карточка (`creds` непусты) — по одному
/// `OpenRec` на КАЖДЫЙ парольный доступ.
///
/// Секреты открываются прямо здесь (файл для того и есть — под касание):
/// критичный разворачивается под `dek_c` тем же способом, что
/// `reveal_crit`/`reveal_crit_access` (AAD записи — имя, доступа — id).
/// Не-парольные доступы (чистый ssh-ключ/сертификат без пароля) и записи
/// пропускаются per-access/per-record, как в `pwhealth::is_password_*`.
/// Заметка карточки идёт ТОЛЬКО на первый эмитнутый доступ — не дублируем
/// её в каждой строке веера.
pub fn fan_out(records: &[Record], dek_c: &[u8; 32]) -> anyhow::Result<Vec<OpenRec>> {
    let mut out = Vec::new();
    for r in records {
        if r.creds.is_empty() {
            // v1: плоская запись — один OpenRec из плоских полей.
            if !crate::pwhealth::is_password_record(r) {
                continue;
            }
            out.push(OpenRec {
                folder: r.category.clone(),
                name: r.name.clone(),
                username: r.username.clone(),
                password: open_flat(r, dek_c)?,
                uri: r.addr.clone(),
                totp: r.totp.clone(),
                notes: r.note.clone(),
            });
        } else {
            // v2: карточка — по OpenRec на каждый парольный доступ.
            let mut first = true;
            for a in &r.creds {
                if !crate::pwhealth::is_password_access(a) {
                    continue;
                }
                out.push(OpenRec {
                    folder: r.category.clone(),
                    name: access_name(r, a),
                    username: a.username.clone(),
                    password: open_access(a, dek_c)?,
                    uri: r.addr.clone(),
                    totp: a.totp.clone(),
                    // Заметка карточки — только на первой строке веера.
                    notes: if first { r.note.clone() } else { String::new() },
                });
                first = false;
            }
        }
    }
    Ok(out)
}

/// Пароль плоской записи: критичный — из `sealed` под AAD = имя (как
/// `reveal_crit`), иначе обычный `secret`.
fn open_flat(r: &Record, dek_c: &[u8; 32]) -> anyhow::Result<String> {
    if r.tier == "crit" {
        match &r.sealed {
            Some(s) => Ok(s.open(dek_c, &r.name)?.to_string()),
            None => Ok(r.secret.clone()),
        }
    } else {
        Ok(r.secret.clone())
    }
}

/// Пароль доступа v2: критичный — из `sealed` под AAD = id доступа (как
/// `reveal_crit_access`), иначе обычный `secret`.
fn open_access(a: &Access, dek_c: &[u8; 32]) -> anyhow::Result<String> {
    if a.tier == "crit" {
        match &a.sealed {
            Some(s) => Ok(s.open(dek_c, &a.id)?.to_string()),
            None => Ok(a.secret.clone()),
        }
    } else {
        Ok(a.secret.clone())
    }
}

/// Имя строки веера: карточка + метод + логин, чтобы доступы одной карточки
/// различались и в чужом менеджере читались осмысленно («host · SSH ·
/// deploy»). Пустые части не вставляем — нет метода/логина, просто имя.
fn access_name(r: &Record, a: &Access) -> String {
    let mut s = r.name.clone();
    if !a.kind.is_empty() {
        s.push_str(" · ");
        s.push_str(&a.kind.to_uppercase());
    }
    if !a.username.is_empty() {
        s.push_str(" · ");
        s.push_str(&a.username);
    }
    s
}

/// Экранирование поля CSV по RFC 4180: если есть запятая, кавычка или
/// перенос — берём в кавычки, внутренние кавычки удваиваем.
fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// CSV в колонках выгрузки Bitwarden. Первая строка — заголовок.
pub fn to_csv(recs: &[OpenRec]) -> String {
    let mut out = String::new();
    out.push_str(
        "folder,favorite,type,name,notes,fields,reprompt,\
         login_uri,login_username,login_password,login_totp\n",
    );
    for r in recs {
        let row = [
            csv_field(&r.folder),
            "0".into(),
            "login".into(),
            csv_field(&r.name),
            csv_field(&r.notes),
            String::new(), // fields
            "0".into(),    // reprompt
            csv_field(&r.uri),
            csv_field(&r.username),
            csv_field(&r.password),
            csv_field(&r.totp),
        ];
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

// ── Bitwarden JSON ──
// Минимальная, но валидная для импорта форма: encrypted=false, папки и
// массив items с type=1 (login).

#[derive(Serialize)]
struct BwUri {
    #[serde(rename = "match")]
    match_: Option<u8>,
    uri: String,
}
#[derive(Serialize)]
struct BwLogin {
    uris: Vec<BwUri>,
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
}
#[derive(Serialize)]
struct BwItem {
    #[serde(rename = "type")]
    type_: u8,
    name: String,
    notes: Option<String>,
    favorite: bool,
    login: BwLogin,
}
#[derive(Serialize)]
struct BwExport {
    encrypted: bool,
    folders: Vec<()>,
    items: Vec<BwItem>,
}

fn opt(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// Bitwarden JSON (unencrypted export). Годится для их «Import → Bitwarden
/// (json)».
pub fn to_bw_json(recs: &[OpenRec]) -> String {
    let items = recs
        .iter()
        .map(|r| BwItem {
            type_: 1,
            name: r.name.clone(),
            notes: opt(&r.notes),
            favorite: false,
            login: BwLogin {
                uris: if r.uri.is_empty() {
                    Vec::new()
                } else {
                    vec![BwUri { match_: None, uri: r.uri.clone() }]
                },
                username: opt(&r.username),
                password: opt(&r.password),
                totp: opt(&r.totp),
            },
        })
        .collect();
    let exp = BwExport { encrypted: false, folders: Vec::new(), items };
    // pretty — файл человек может открыть и прочитать глазами.
    serde_json::to_string_pretty(&exp).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<OpenRec> {
        vec![
            OpenRec {
                folder: "web".into(),
                name: "GitHub".into(),
                username: "user@example.com".into(),
                password: "p@ss,w\"rd".into(), // запятая и кавычка — проверка экранирования
                uri: "https://github.com".into(),
                totp: "JBSWY3DPEHPK3PXP".into(),
                notes: "строка1\nстрока2".into(),
            },
            OpenRec {
                folder: String::new(),
                name: "Роутер".into(),
                username: "admin".into(),
                password: "simple".into(),
                uri: "10.0.0.1".into(),
                totp: String::new(),
                notes: String::new(),
            },
        ]
    }

    #[test]
    fn csv_has_header_and_escapes() {
        let csv = to_csv(&sample());
        let lines: Vec<&str> = csv.lines().collect();
        assert!(lines[0].starts_with("folder,favorite,type,name"));
        // Пароль с запятой и кавычкой обязан быть в кавычках с удвоением.
        assert!(csv.contains("\"p@ss,w\"\"rd\""));
        // Заметка с переносом — тоже в кавычках (одна логическая строка,
        // но с \n внутри поля), поэтому строк-записей ровно 2 + заголовок
        // здесь не проверяем построчно: перенос внутри поля это ломает.
        assert!(csv.contains("login,GitHub") || csv.contains(",GitHub,"));
    }

    #[test]
    fn bw_json_valid_and_omits_empty() {
        let js = to_bw_json(&sample());
        let v: serde_json::Value = serde_json::from_str(&js).unwrap();
        assert_eq!(v["encrypted"], false);
        assert_eq!(v["items"].as_array().unwrap().len(), 2);
        assert_eq!(v["items"][0]["type"], 1);
        assert_eq!(v["items"][0]["login"]["username"], "user@example.com");
        // У роутера нет TOTP — поле должно отсутствовать (None → пропуск).
        assert!(v["items"][1]["login"]["totp"].is_null());
        // Пароль с кавычкой корректно сериализовался.
        assert_eq!(v["items"][0]["login"]["password"], "p@ss,w\"rd");
    }

    // ── Веер экспорта ──
    // Минимальные конструкторы: только поля, влияющие на фильтр, открытие и
    // имя строки; остальное — пустышки через Default.
    use crate::vault::{Access, Record, Sealed};

    // Все поля перечислены явно: Record/Access — ZeroizeOnDrop (Drop), и
    // `..Default::default()` тут не проходит (нельзя вынести поле из Drop).
    fn rec(name: &str, category: &str, note: &str) -> Record {
        Record {
            mtime: 0,
            name: name.into(),
            category: category.into(),
            tag: None,
            tier: String::new(),
            auth: Vec::new(),
            secret: String::new(),
            sealed: None,
            username: String::new(),
            addr: String::new(),
            desc: String::new(),
            note: note.into(),
            changed: 0,
            verified: 0,
            prev_secret: None,
            prev_sealed: None,
            prev_changed: 0,
            totp: String::new(),
            passkey: String::new(),
            blob: None,
            creds: Vec::new(),
            primary: String::new(),
        }
    }

    fn acc(id: &str, kind: &str, user: &str, auth: &[&str], tier: &str, secret: &str) -> Access {
        Access {
            id: id.into(),
            kind: kind.into(),
            auth: auth.iter().map(|s| s.to_string()).collect(),
            username: user.into(),
            addr: String::new(),
            tier: tier.into(),
            secret: secret.into(),
            sealed: None,
            totp: String::new(),
            passkey: String::new(),
            blob: None,
            changed: 0,
            prev_secret: None,
            prev_sealed: None,
            prev_changed: 0,
            label: String::new(),
            jump: String::new(),
            change_by: 0, rotate_days: 0, used_in: Vec::new(),
            pw_backend: String::new(),
            sshkey: String::new(),
            sshkey_sealed: None,
            sshkey_fp: String::new(),
        }
    }

    #[test]
    fn fan_out_v1_flat_is_one_openrec() {
        let dek = [3u8; 32];
        // Плоская запись-пароль (creds пуст) — как раньше, один OpenRec.
        let mut r = rec("GitHub", "web", "заметка");
        r.username = "user".into();
        r.addr = "https://github.com".into();
        r.auth = vec!["pass".into()];
        r.secret = "flatpw".into();
        r.totp = "SEED".into();
        let recs = fan_out(&[r], &dek).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].name, "GitHub"); // без веерного суффикса
        assert_eq!(recs[0].password, "flatpw");
        assert_eq!(recs[0].totp, "SEED");
        assert_eq!(recs[0].notes, "заметка");
    }

    #[test]
    fn fan_out_v2_card_emits_per_access_and_opens_crit() {
        let dek = [7u8; 32];
        // v2-карточка: обычный веб + критичный ssh (запечатан под dek с
        // AAD = id доступа, как это делает демон) + чистый cert без пароля.
        let mut card = rec("host", "servers", "общая заметка");
        card.addr = "10.0.0.1".into();
        let mut ssh_crit = acc("aa11", "ssh", "root", &["ssh", "pass"], "crit", "");
        ssh_crit.sealed = Some(Sealed::seal(&dek, "Cr1t$RootPw9", "aa11").unwrap());
        let mut web = acc("bb22", "web", "admin", &["pass"], "norm", "Web$Pass1");
        web.totp = "WEBSEED".into();
        card.creds = vec![
            web,
            ssh_crit,
            acc("cc33", "ssh", "svc", &["ssh"], "norm", ""), // чистый ключ — не пароль
        ];
        card.primary = "bb22".into();

        let recs = fan_out(&[card], &dek).unwrap();

        // Два парольных доступа → два OpenRec; cert-доступ отфильтрован.
        assert_eq!(recs.len(), 2);

        // Имя строки различает доступы: карточка · МЕТОД · логин.
        assert_eq!(recs[0].name, "host · WEB · admin");
        assert_eq!(recs[1].name, "host · SSH · root");

        // Общие поля берутся с карточки, логин/пароль/totp — с доступа.
        assert_eq!(recs[0].folder, "servers");
        assert_eq!(recs[0].uri, "10.0.0.1");
        assert_eq!(recs[0].username, "admin");
        assert_eq!(recs[0].password, "Web$Pass1"); // обычный из secret
        assert_eq!(recs[0].totp, "WEBSEED");

        // Критичный доступ расшифрован верно под dek с AAD = id.
        assert_eq!(recs[1].password, "Cr1t$RootPw9");
        assert_eq!(recs[1].totp, ""); // у ssh-доступа totp нет

        // Заметка карточки — только на первой строке веера, без дубля.
        assert_eq!(recs[0].notes, "общая заметка");
        assert_eq!(recs[1].notes, "");
    }
}
