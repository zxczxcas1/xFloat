
use crate::vault::{Access, Record};
use serde_json::{json, Value};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Service {
    Cloudflare,
    GitHub,
    Forgejo,
    Telegram,
}

/// Чем закончилась проверка.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Verdict {
    Alive,
    Dead(String),
    /// Сервис не ответил понятно (сеть, 5xx) — ни «жив», ни «мёртв».
    Unknown(String),
}

/// Схема и хост из адреса: `https://git.example.com/x` → (https, git.example.com).
/// Адрес без схемы — https.
fn scheme_host(addr: &str) -> Option<(String, String)> {
    let a = addr.trim();
    if a.is_empty() {
        return None;
    }
    let (scheme, rest) = match a.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("https".to_string(), a),
    };
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    // Логин в адресе («user@host») — не часть хоста.
    let host = host.rsplit('@').next().unwrap_or("").to_ascii_lowercase();
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c == '"' || c == '\\') {
        return None;
    }
    Some((scheme, host))
}

/// Какой сервис у токена и куда спрашивать. `None` — проверить нечем.
pub fn service(r: &Record, a: &Access) -> Option<(Service, String)> {
    if !a.is_token() {
        return None;
    }
    let addr = if a.addr.trim().is_empty() { r.addr.as_str() } else { a.addr.as_str() };
    let sh = scheme_host(addr);
    let host = sh.as_ref().map(|(_, h)| h.as_str()).unwrap_or("");
    let name = r.name.to_lowercase();
    // Назначение входа и описание записи тоже говорят, чей токен:
    // «git на стенде (Forgejo…)», «Бот Renovate в Forgejo».
    let about = format!("{name} {} {} {}", a.label.to_lowercase(), r.desc.to_lowercase(),
                        a.used_in.join(" ").to_lowercase());
    let bare = host.split(':').next().unwrap_or("");
    if bare == "api.telegram.org" || bare == "t.me" || name.contains("telegram") {
        return Some((Service::Telegram, "https://api.telegram.org".into()));
    }
    if bare == "cloudflare.com" || bare.ends_with(".cloudflare.com")
        || (host.is_empty() && name.contains("cloudflare"))
    {
        return Some((Service::Cloudflare, "https://api.cloudflare.com/client/v4".into()));
    }
    if bare == "github.com" || bare.ends_with(".github.com")
        || (host.is_empty() && name.contains("github"))
    {
        return Some((Service::GitHub, "https://api.github.com".into()));
    }
    if let Some((scheme, host)) = &sh {
        let forge = about.contains("forgejo") || about.contains("gitea")
            || bare.starts_with("git.") || bare.contains("forgejo") || bare.contains("gitea");
        if forge {
            return Some((Service::Forgejo, format!("{scheme}://{host}")));
        }
    }
    None
}

/// Похоже ли значение на токен этого сервиса. Защита от ложной красной
/// метки: в карточке «GitHub» рядом с настоящим токеном лежит пароль
/// подписи — по адресу он «гитхабовский», но спрашивать о нём GitHub
/// значило бы получить 401 и объявить мёртвым то, что токеном не было.
pub fn shape_ok(svc: Service, v: &str) -> bool {
    let v = v.trim();
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    match svc {
        Service::GitHub => ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"].iter().any(|p| v.starts_with(p)),
        Service::Cloudflare => v.len() >= 37 && v.len() <= 128 && v.chars().all(word),
        Service::Forgejo => v.len() == 40 && v.chars().all(|c| c.is_ascii_hexdigit()),
        Service::Telegram => match v.split_once(':') {
            Some((id, key)) => id.len() >= 5 && id.chars().all(|c| c.is_ascii_digit())
                && key.len() >= 30 && key.chars().all(word),
            None => false,
        },
    }
}

/// GET через curl: (код, тело). Значение токена — только в stdin.
fn get(url: &str, header: &str) -> Option<(u16, String)> {
    use std::io::Write as _;
    let mut cmd = std::process::Command::new("curl")
        .args(["-s", "--max-time", "15", "-K", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    {
        let stdin = cmd.stdin.as_mut()?;
        writeln!(stdin, "url = \"{url}\"").ok()?;
        writeln!(stdin, "header = \"{header}\"").ok()?;
        writeln!(stdin, "header = \"User-Agent: xFloat\"").ok()?;
        writeln!(stdin, "write-out = \"\\n%{{http_code}}\"").ok()?;
    }
    let out = cmd.wait_with_output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let (body, code) = text.rsplit_once('\n')?;
    let code: u16 = code.trim().parse().ok()?;
    if code == 0 {
        return None;
    }
    Some((code, body.to_string()))
}

/// Значение можно передать в конфиг curl как есть: без кавычек, слэшей и
/// управляющих символов. Токены такими не бывают; если бывают — не шлём.
fn clean(token: &str) -> Option<&str> {
    let t = token.trim();
    (!t.is_empty() && t.len() <= 4096
        && !t.chars().any(|c| c.is_control() || c == '"' || c == '\\' || c.is_whitespace()))
        .then_some(t)
}

fn cf_errors(body: &str) -> Vec<String> {
    serde_json::from_str::<Value>(body).ok()
        .and_then(|v| v.get("errors").and_then(Value::as_array).cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|e| e.get("message").and_then(Value::as_str).map(str::to_string))
        .collect()
}

/// Разбор ответов Cloudflare — отдельно, чтобы проверить тестом без сети.
pub fn cf_verdict(verify: Option<(u16, String)>, zones: impl FnOnce() -> Option<(u16, String)>) -> Verdict {
    use crate::daemon::t2;
    if let Some((200, body)) = &verify {
        let st = serde_json::from_str::<Value>(body).ok()
            .and_then(|v| v.pointer("/result/status").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_default();
        return if st == "active" {
            Verdict::Alive
        } else {
            Verdict::Dead(crate::f2!("Cloudflare: токен {st}", "Cloudflare: token {st}"))
        };
    }
    match zones() {
        Some((200, _)) => Verdict::Alive,
        Some((code, body)) => {
            let errs = cf_errors(&body).join("; ").to_lowercase();
            if errs.contains("invalid access token") || errs.contains("invalid api token")
                || errs.contains("invalid format for authorization")
            {
                Verdict::Dead(t2("Cloudflare не принимает токен", "Cloudflare does not accept the token").into())
            } else if errs.contains("unauthorized to access requested resource") {
                // Токен принят, прав на зоны просто нет.
                Verdict::Alive
            } else {
                Verdict::Unknown(crate::f2!("Cloudflare ответил {code}", "Cloudflare answered {code}"))
            }
        }
        None => Verdict::Unknown(t2("Cloudflare не ответил", "Cloudflare did not answer").into()),
    }
}

/// Код ответа → вердикт для GitHub и Forgejo.
pub fn code_verdict(svc: Service, r: Option<(u16, String)>) -> Verdict {
    let who = match svc {
        Service::GitHub => "GitHub",
        Service::Telegram => "Telegram",
        _ => "Forgejo",
    };
    match r {
        Some((200, _)) => Verdict::Alive,
        // Forgejo: «у токена нет нужной области» — значит, токен принят.
        Some((403, _)) if svc == Service::Forgejo => Verdict::Alive,
        Some((401, _)) => Verdict::Dead(crate::f2!("{who} не принимает токен", "{who} does not accept the token")),
        Some((code, _)) => Verdict::Unknown(crate::f2!("{who} ответил {code}", "{who} answered {code}")),
        None => Verdict::Unknown(crate::f2!("{who} не ответил", "{who} did not answer")),
    }
}

/// Спросить у сервиса, жив ли токен.
pub fn check(svc: Service, base: &str, token: &str) -> Verdict {
    let Some(t) = clean(token) else {
        return Verdict::Unknown(crate::daemon::t2("в значении лишние символы — проверить нельзя",
            "the value has stray characters — cannot check").into());
    };
    match svc {
        Service::Cloudflare => {
            let h = format!("Authorization: Bearer {t}");
            cf_verdict(get(&format!("{base}/user/tokens/verify"), &h),
                       || get(&format!("{base}/zones?per_page=1"), &h))
        }
        Service::GitHub => code_verdict(svc, get(&format!("{base}/rate_limit"), &format!("Authorization: Bearer {t}"))),
        Service::Forgejo => code_verdict(svc, get(&format!("{base}/api/v1/user"), &format!("Authorization: token {t}"))),
        // Bot API берёт токен в адресе; адрес тоже идёт в stdin-конфиг.
        Service::Telegram => code_verdict(svc, get(&format!("{base}/bot{t}/getMe"), "Accept: application/json")),
    }
}

// ── результаты ──────────────────────────────────────────────────────────

/// Файл вердиктов: id входа → {at, state, note}. Секретов нет.
pub fn path() -> std::path::PathBuf {
    crate::daemon::dir().join("token-checks.json")
}

pub fn load() -> serde_json::Map<String, Value> {
    std::fs::read_to_string(path()).ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

pub fn save(id: &str, v: &Verdict, now: u64) {
    let (state, note) = match v {
        Verdict::Alive => ("ok", String::new()),
        Verdict::Dead(n) => ("dead", n.clone()),
        Verdict::Unknown(n) => ("unknown", n.clone()),
    };
    let id = id.to_string();
    let entry = json!({"at": now, "state": state, "note": note});
    crate::daemon::state_update(&path(), move |m| {
        if !m.is_object() {
            *m = json!({});
        }
        let known = m.get(&id).and_then(|e| e.get("state")).and_then(Value::as_str)
            .is_some_and(|s| s == "ok" || s == "dead");
        if state == "unknown" && known {
            m[&id]["tried"] = json!(now);
        } else {
            m[id] = entry;
        }
    });
}

/// Сутки — как часто служба проверяет сама.
pub const EVERY: u64 = 24 * 3600;

/// Мёртвые токены для «Готовности»: (id входа, имя записи · назначение, заметка).
pub fn dead<'a>(records: impl Iterator<Item = &'a Record>) -> Vec<(String, String, String)> {
    let m = load();
    let mut out = Vec::new();
    for r in records {
        for a in r.creds.iter().filter(|a| a.is_token()) {
            let Some(e) = m.get(&a.id) else { continue };
            // Правили после проверки — вердикт про старое значение.
            if e.get("at").and_then(Value::as_u64).unwrap_or(0) < a.changed {
                continue;
            }
            if e.get("state").and_then(Value::as_str) == Some("dead") {
                let label = a.label.trim();
                let name = if label.is_empty() { r.name.clone() } else { format!("{} · {label}", r.name) };
                out.push((a.id.clone(), name,
                          e.get("note").and_then(Value::as_str).unwrap_or("").to_string()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(name: &str, addr: &str) -> (Record, Access) {
        let mut r = Record::default();
        r.name = name.into();
        let mut a = Access::default();
        a.kind = "token".into();
        a.addr = addr.into();
        (r, a)
    }

    #[test]
    fn service_is_found_by_address_or_name() {
        let (r, a) = rec("Cloudflare — DNS", "");
        assert_eq!(service(&r, &a).map(|x| x.0), Some(Service::Cloudflare));
        let (r, a) = rec("Что-то", "https://api.cloudflare.com/client/v4");
        assert_eq!(service(&r, &a).map(|x| x.0), Some(Service::Cloudflare));
        let (r, a) = rec("Выпуски", "https://github.com/acme/x");
        assert_eq!(service(&r, &a).map(|x| x.0), Some(Service::GitHub));
        let (r, a) = rec("Токены · Forge", "https://git.example.com");
        assert_eq!(service(&r, &a), Some((Service::Forgejo, "https://git.example.com".into())));
        let (r, a) = rec("Кэш", "http://192.0.2.5:3000/api");
        assert_eq!(service(&r, &a), None);
        // Forgejo по «где используется».
        let (r, mut a) = rec("Стенд", "http://192.0.2.5:3030");
        a.used_in = vec!["Forgejo: токен у owner".into()];
        assert_eq!(service(&r, &a).map(|x| x.0), Some(Service::Forgejo));
        // Forgejo по назначению входа, а не по имени записи.
        let (r, mut a) = rec("Стенд", "http://192.0.2.5:3030");
        a.label = "git на стенде (Forgejo)".into();
        assert_eq!(service(&r, &a), Some((Service::Forgejo, "http://192.0.2.5:3030".into())));
        let (r, a) = rec("Telegram — бот", "https://t.me/x_bot");
        assert_eq!(service(&r, &a).map(|x| x.0), Some(Service::Telegram));
        let (r, a) = rec("Forgejo стенд", "http://192.0.2.5:3000/x");
        assert_eq!(service(&r, &a), Some((Service::Forgejo, "http://192.0.2.5:3000".into())));
        // Чужой хост, похожий на github, — не GitHub.
        let (r, a) = rec("x", "https://evil-github.com.example.org/");
        assert_eq!(service(&r, &a), None);
        // Не токен — не проверяем.
        let (r, mut a) = rec("Cloudflare", "");
        a.kind = "web".into();
        assert_eq!(service(&r, &a), None);
    }

    #[test]
    fn cloudflare_answers_are_read_right() {
        let ok = Some((200, r#"{"success":true,"result":{"status":"active"}}"#.to_string()));
        assert_eq!(cf_verdict(ok, || None), Verdict::Alive);
        let bad = Some((401, r#"{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]}"#.to_string()));
        let dead = Some((400, r#"{"success":false,"errors":[{"code":6003,"message":"Invalid access token"}]}"#.to_string()));
        assert!(matches!(cf_verdict(bad.clone(), || dead), Verdict::Dead(_)));
        // Токен аккаунта без прав на зоны — жив.
        let noperm = Some((403, r#"{"success":false,"errors":[{"code":9109,"message":"Unauthorized to access requested resource"}]}"#.to_string()));
        assert_eq!(cf_verdict(bad.clone(), || noperm), Verdict::Alive);
        assert_eq!(cf_verdict(bad.clone(), || Some((200, "{}".into()))), Verdict::Alive);
        assert!(matches!(cf_verdict(bad, || None), Verdict::Unknown(_)));
        let off = Some((200, r#"{"success":true,"result":{"status":"disabled"}}"#.to_string()));
        assert!(matches!(cf_verdict(off, || None), Verdict::Dead(_)));
    }

    #[test]
    fn code_answers_are_read_right() {
        assert_eq!(code_verdict(Service::GitHub, Some((200, String::new()))), Verdict::Alive);
        assert!(matches!(code_verdict(Service::GitHub, Some((401, String::new()))), Verdict::Dead(_)));
        assert!(matches!(code_verdict(Service::GitHub, Some((403, String::new()))), Verdict::Unknown(_)));
        assert_eq!(code_verdict(Service::Forgejo, Some((403, String::new()))), Verdict::Alive);
        assert!(matches!(code_verdict(Service::Forgejo, None), Verdict::Unknown(_)));
    }

    #[test]
    fn only_token_shaped_values_are_checked() {
        assert!(shape_ok(Service::GitHub, "ghp_abc"));
        assert!(shape_ok(Service::GitHub, "github_pat_11AA"));
        assert!(!shape_ok(Service::GitHub, "MyPassw0rd!"));
        assert!(shape_ok(Service::Forgejo, &"0123456789abcdef".repeat(3)[..40]));
        assert!(!shape_ok(Service::Forgejo, "short"));
        // Образцы собираются на ходу: буквальная строка вида токена — это
        // ложная находка для сканеров секретов в публичной копии.
        assert!(shape_ok(Service::Cloudflare, &format!("cfut_{}", "x".repeat(45))));
        assert!(!shape_ok(Service::Cloudflare, "pass word"));
        assert!(shape_ok(Service::Telegram, &format!("{}:{}", "1".repeat(9), "x".repeat(35))));
        assert!(!shape_ok(Service::Telegram, "36345742"));
    }

    #[test]
    fn value_with_quotes_never_reaches_curl() {
        assert!(clean("abc\"\nurl = x").is_none());
        assert!(clean("a b").is_none());
        assert_eq!(clean(" cfut_abc123 "), Some("cfut_abc123"));
    }
}
