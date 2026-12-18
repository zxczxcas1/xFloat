
use crate::vault::{Access, Record, Sealed};
use serde::Serialize;
use sha1::Digest as _;

/// Запись-пароль: помечена `auth="pass"` ИЛИ (старая запись без тегов
/// auth, но с секретом — до появления тегов это почти всегда пароль).
/// Ключи SSH, токены, сертификаты и файлы ЭЦП сюда не попадают: их
/// «секрет» человек не выбирал, слабость/повторы на них — шум.
pub fn is_password_record(r: &Record) -> bool {
    r.auth.iter().any(|a| a == "pass")
        || (r.auth.is_empty() && (!r.secret.is_empty() || r.sealed.is_some()))
}

/// То же для ДОСТУПА v2-карточки: пароль ли он. Логика зеркалит запись —
/// `auth="pass"` либо (без тегов, но с секретом). Ssh-ключи/сертификаты
/// доступа (auth без "pass") сюда не попадают: их «секрет» не выбирали.
pub fn is_password_access(a: &Access) -> bool {
    a.auth.iter().any(|x| x == "pass")
        || (a.auth.is_empty() && (!a.secret.is_empty() || a.sealed.is_some()))
}

/// Открыть секрет уровня `tier` (обычный из `secret`, критичный из `sealed`
/// под `dek_c` с заданным `aad`). Для записи `aad` — имя, для доступа — id
/// (как в [`crate::provision::reveal_crit`] и `reveal_crit_access`).
/// `None` — критичный секрет, но ключа нет: молча пропускаем (вызывающий
/// передаёт ключ, когда [`needs_touch`]).
fn open_secret(
    tier: &str,
    secret: &str,
    sealed: &Option<Sealed>,
    aad: &str,
    dek_c: Option<&[u8; 32]>,
) -> anyhow::Result<Option<String>> {
    if tier == "crit" {
        match (sealed, dek_c) {
            (Some(s), Some(k)) => Ok(Some(s.open(k, aad)?.to_string())),
            (Some(_), None) => Ok(None),
            (None, _) => Ok(Some(secret.to_string())),
        }
    } else {
        Ok(Some(secret.to_string()))
    }
}

/// Нужен ли dek_c (то есть касание): да, если среди паролей есть
/// критичные — их секрет лежит под некэшируемым ключом. Нет критичных —
/// проверка идёт целиком из кэша, без касания. У v2-карточки уровень —
/// на КАЖДОМ доступе, поэтому критичный ssh-доступ рядом с обычным вебом
/// требует касания так же, как критичная плоская запись.
pub fn needs_touch(records: &[Record]) -> bool {
    records.iter().any(|r| {
        if r.creds.is_empty() {
            is_password_record(r) && r.tier == "crit"
        } else {
            r.creds
                .iter()
                .any(|a| is_password_access(a) && a.tier == "crit")
        }
    })
}

/// Собрать `(имя, пароль)` из записей-паролей. Критичные открываются
/// только под `dek_c`; без него (None) молча пропускаются — вызывающий
/// передаёт ключ, когда [`needs_touch`]. Пустые пароли отбрасываем.
///
/// v2-карточка (`creds` непусты): секрет живёт в КАЖДОМ доступе, критичный
/// слой — под AAD = id доступа. Берём пароли доступов, а плоские поля
/// карточки НЕ трогаем: после лифта они копия `creds[0]` и дали бы ложный
/// «повтор» сам с собой. Плоская (v1) запись — как было.
pub fn collect_passwords(
    records: &[Record],
    dek_c: Option<&[u8; 32]>,
) -> anyhow::Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for r in records {
        if r.creds.is_empty() {
            if !is_password_record(r) {
                continue;
            }
            if let Some(pw) = open_secret(&r.tier, &r.secret, &r.sealed, &r.name, dek_c)? {
                if !pw.is_empty() {
                    out.push((r.name.clone(), pw));
                }
            }
        } else {
            for a in &r.creds {
                if !is_password_access(a) {
                    continue;
                }
                if let Some(pw) = open_secret(&a.tier, &a.secret, &a.sealed, &a.id, dek_c)? {
                    if !pw.is_empty() {
                        out.push((access_label(r, a), pw));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Имя доступа для отчёта: карточка плюс логин, если он есть, — чтобы среди
/// нескольких доступов одной карточки человек понял, у которого проблема.
fn access_label(r: &Record, a: &Access) -> String {
    if a.username.is_empty() {
        r.name.clone()
    } else {
        format!("{} · {}", r.name, a.username)
    }
}

/// Вердикт по одной записи. Пустой (всё false, pwned 0) — пароль здоров.
#[derive(Serialize, Default)]
pub struct Issue {
    pub name: String,
    /// Слаб по длине/разнообразию.
    pub weak: bool,
    /// Тот же пароль встречается у другой записи.
    pub reused: bool,
    /// Сколько раз пароль встречался в утечках (HIBP). 0 — чисто или не
    /// проверяли. `None` в JSON не отдаём — 0 читается так же.
    pub pwned: u64,
    /// Человеку — коротко, чем плох (без самого пароля).
    pub why: Vec<String>,
}

/// Слаб ли пароль и почему. Оценка через zxcvbn: score 0..4, где стойкий
/// пароль набирает 3–4. Слабым считаем score ≤ 2 — тот же порог, что у
/// Bitwarden. Причину берём из фидбэка zxcvbn и переводим на русский;
/// сам пароль в вердикт НЕ попадает.
pub fn weakness(pw: &str) -> (bool, Vec<String>) {
    let est = zxcvbn::zxcvbn(pw, &[]);
    let score: u8 = est.score().into();
    if score >= 3 {
        return (false, Vec::new());
    }
    let mut why = Vec::new();
    if let Some(w) = est.feedback().and_then(|f| f.warning()) {
        why.push(warning_ru(w));
    }
    if why.is_empty() {
        why.push(t("слабый — легко подобрать перебором", "weak — easy to guess"));
    }
    (true, why)
}

/// Перевод предупреждения zxcvbn на русский. Все варианты v3 перечислены
/// явно, без catch-all: новый вариант в будущей версии уронит сборку — и
/// это правильно, тогда мы допишем перевод, а не покажем английский.
fn warning_ru(w: zxcvbn::feedback::Warning) -> String {
    use zxcvbn::feedback::Warning as W;
    match w {
        W::StraightRowsOfKeysAreEasyToGuess | W::ShortKeyboardPatternsAreEasyToGuess => {
            t("клавиатурный ряд — легко подбирается", "keyboard row — easy to guess")
        }
        W::RepeatsLikeAaaAreEasyToGuess
        | W::RepeatsLikeAbcAbcAreOnlySlightlyHarderToGuess => {
            t("повторяющиеся символы", "repeated characters")
        }
        W::SequencesLikeAbcAreEasyToGuess => {
            t("последовательность (abc, 6543)", "a sequence (abc, 6543)")
        }
        W::RecentYearsAreEasyToGuess | W::DatesAreOftenEasyToGuess => {
            t("похоже на дату/год", "looks like a date/year")
        }
        W::ThisIsATop10Password | W::ThisIsATop100Password => {
            t("один из самых частых паролей", "one of the most common passwords")
        }
        W::ThisIsACommonPassword | W::ThisIsSimilarToACommonlyUsedPassword => {
            t("похож на частый пароль из утечек", "similar to a commonly used password")
        }
        W::AWordByItselfIsEasyToGuess => {
            t("одно словарное слово", "a single dictionary word")
        }
        W::NamesAndSurnamesByThemselvesAreEasyToGuess
        | W::CommonNamesAndSurnamesAreEasyToGuess => {
            t("имя или фамилия подбираются легко", "names are easy to guess")
        }
    }
}

fn t(ru: &'static str, en: &'static str) -> String {
    crate::daemon::t2(ru, en).to_string()
}

/// SHA-1 в ВЕРХНЕМ hex — формат, которого ждёт HIBP.
pub fn sha1_hex_upper(pw: &str) -> String {
    let d = sha1::Sha1::digest(pw.as_bytes());
    let mut s = String::with_capacity(40);
    for b in d {
        s.push_str(&format!("{b:02X}"));
    }
    s
}

/// SHA-256 пароля — ключ для сверки повторов, чтобы не держать в памяти
/// два одинаковых открытых пароля дольше необходимого.
pub fn dedup_key(pw: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(pw.as_bytes()).into()
}

#[derive(Serialize, Default)]
pub struct Report {
    /// Только проблемные записи. Здоровые в отчёт не попадают.
    pub issues: Vec<Issue>,
    /// Сколько записей-паролей всего проверили.
    pub total: usize,
    pub weak: usize,
    pub reused: usize,
    pub pwned: usize,
    /// Запускали ли сетевую проверку HIBP.
    pub hibp_ran: bool,
    /// Хоть один HIBP-запрос не прошёл (нет сети/curl). Тогда «утечки» по
    /// части паролей неизвестны — честно говорим, а не выдаём за «чисто».
    pub hibp_error: bool,
}

/// Прогнать набор `(имя, пароль)` через все проверки. Пароли уже открыты
/// вызывающим; наружу из функции уходит только [`Report`] без паролей.
/// `hibp=false` — обе офлайн-проверки; `true` — плюс сетевой HIBP, причём
/// одинаковые пароли спрашиваем ОДИН раз (кэш по SHA-256).
pub fn analyze(pws: &[(String, String)], hibp: bool) -> Report {
    use std::collections::HashMap;
    // Карта повторов: сколько записей делят один и тот же пароль.
    let mut counts: HashMap<[u8; 32], usize> = HashMap::new();
    for (_, p) in pws {
        *counts.entry(dedup_key(p)).or_default() += 1;
    }
    // Кэш HIBP по паролю: один и тот же пароль наружу спрашиваем однажды.
    let mut pwned_cache: HashMap<[u8; 32], Option<u64>> = HashMap::new();
    let mut rep = Report { total: pws.len(), hibp_ran: hibp, ..Default::default() };
    for (name, p) in pws {
        let key = dedup_key(p);
        let (weak, mut why) = weakness(p);
        let reused = counts.get(&key).copied().unwrap_or(0) > 1;
        let pwned = if hibp {
            match *pwned_cache.entry(key).or_insert_with(|| hibp_count(p)) {
                Some(n) => n,
                None => {
                    rep.hibp_error = true;
                    0
                }
            }
        } else {
            0
        };
        if reused {
            why.push(t(
                "повтор — тот же пароль у другой записи",
                "reused — same password on another entry",
            ));
        }
        if pwned > 0 {
            why.push(crate::f2!(
                "в утечках: {} раз — сменить",
                "seen in breaches: {} times — change it",
                pwned
            ));
        }
        if weak {
            rep.weak += 1;
        }
        if reused {
            rep.reused += 1;
        }
        if pwned > 0 {
            rep.pwned += 1;
        }
        if weak || reused || pwned > 0 {
            rep.issues.push(Issue { name: name.clone(), weak, reused, pwned, why });
        }
    }
    rep
}

/// Сколько раз пароль засветился в утечках по HIBP. `None` — не удалось
/// спросить (нет сети/curl); это НЕ «чисто», и вызывающий не должен
/// путать. Наружу уходит только 5-символьный префикс SHA-1.
pub fn hibp_count(pw: &str) -> Option<u64> {
    let hash = sha1_hex_upper(pw);
    let (prefix, suffix) = hash.split_at(5);
    // curl — тем же путём, что update/telegram: своего HTTP-стека у нас
    // нет, а тянуть его ради одной проверки незачем. Заголовок
    // Add-Padding честно просят у HIBP, чтобы длина ответа не выдавала.
    let out = std::process::Command::new("curl")
        .args([
            "-sf", "--max-time", "10",
            "-H", "Add-Padding: true",
            &format!("https://api.pwnedpasswords.com/range/{prefix}"),
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let body = String::from_utf8_lossy(&out.stdout);
    for line in body.lines() {
        let mut it = line.trim().splitn(2, ':');
        let suf = it.next().unwrap_or("");
        let cnt = it.next().unwrap_or("0");
        if suf.eq_ignore_ascii_case(suffix) {
            let n: u64 = cnt.trim().parse().unwrap_or(0);
            // Паддинг HIBP добавляет строки с count 0 — их не считаем.
            return Some(n);
        }
    }
    Some(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_covers_short_common_and_patterns() {
        assert!(weakness("abc").0); // короткий
        assert!(weakness("password").0); // топ-словарь
        assert!(weakness("qwerty").0); // клавиатурный ряд
        assert!(weakness("12345678").0); // последовательность
        // Длинный случайный пароль — zxcvbn ставит 3–4, слабым не считаем.
        assert!(!weakness("Xy7$kqP2mn4wZ").0);
    }

    #[test]
    fn sha1_matches_known_hibp_vector() {
        // "password" → SHA1 5BAA6... — канонический вектор HIBP.
        assert!(sha1_hex_upper("password").starts_with("5BAA6"));
    }

    #[test]
    fn dedup_key_stable_and_distinct() {
        assert_eq!(dedup_key("a"), dedup_key("a"));
        assert_ne!(dedup_key("a"), dedup_key("b"));
    }

    #[test]
    fn analyze_offline_flags_weak_and_reuse() {
        let pws = vec![
            ("gmail".into(), "password".into()),        // слабый
            ("bank".into(), "Xy7$kqP2mn4wZ".into()),    // стойкий, уникальный
            ("shop".into(), "Xy7$kqP2mn4wZ".into()),    // повтор стойкого
        ];
        let r = analyze(&pws, false); // без сети
        assert_eq!(r.total, 3);
        assert_eq!(r.weak, 1);
        assert_eq!(r.reused, 2); // обе записи с общим паролем
        assert!(!r.hibp_ran && !r.hibp_error);
        // Стойкий-но-повторённый попал в отчёт как reused, но не weak.
        let shop = r.issues.iter().find(|i| i.name == "shop").unwrap();
        assert!(shop.reused && !shop.weak);
    }

    // Минимальная запись для тестов сбора: только поля, что влияют на
    // фильтр и открытие. Остальное — пустышки.
    fn rec(name: &str, auth: &[&str], tier: &str, secret: &str) -> Record {
        Record {
            mtime: 0,
            name: name.into(),
            category: String::new(),
            tag: None,
            tier: tier.into(),
            auth: auth.iter().map(|s| s.to_string()).collect(),
            secret: secret.into(),
            sealed: None,
            username: String::new(),
            addr: String::new(),
            desc: String::new(),
            note: String::new(),
            changed: 0,
            verified: 0,
            prev_secret: None,
            prev_sealed: None,
            prev_changed: 0,
            totp: String::new(),
            passkey: String::new(),
            blob: None,
            creds: Vec::new(), primary: String::new(),
        }
    }

    #[test]
    fn collect_filters_and_opens_crit_without_hardware() {
        let dek = [9u8; 32]; // синтетический ключ — железо не нужно
        // Критичная запись-пароль: секрет запечатан под dek с aad = имя,
        // ровно как это делает демон; secret при этом пуст.
        let mut crit = rec("bank", &["pass"], "crit", "");
        crit.sealed = Some(crate::vault::Sealed::seal(&dek, "S3aled$Crit9", "bank").unwrap());
        let records = vec![
            rec("gmail", &["pass"], "norm", "password"), // слабый
            rec("shop", &["pass"], "norm", "Xy7$kqP2mn4wZ"),
            rec("shop2", &["pass"], "norm", "Xy7$kqP2mn4wZ"), // повтор
            rec("srv", &["ssh"], "norm", "ssh-private-key-blob"), // НЕ пароль
            rec("legacy", &[], "norm", "Zq9#mVn2pL7wX"), // без тегов, но с секретом → пароль
            rec("empty", &["pass"], "norm", ""), // пустой → отбросить
            crit,
        ];

        // Есть критичный пароль → нужен ключ.
        assert!(needs_touch(&records));

        // Без ключа критичный молча пропускается (5 обычных, минус пустой,
        // минус ssh = gmail, shop, shop2, legacy).
        let no_key = collect_passwords(&records, None).unwrap();
        let names_nk: Vec<&str> = no_key.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names_nk, ["gmail", "shop", "shop2", "legacy"]);

        // С ключом добавляется распечатанный критичный пароль.
        let with_key = collect_passwords(&records, Some(&dek)).unwrap();
        let bank = with_key.iter().find(|(n, _)| n == "bank").unwrap();
        assert_eq!(bank.1, "S3aled$Crit9");
        assert_eq!(with_key.len(), 5);

        // Прогон через анализ: слабый (gmail) и повтор (shop+shop2).
        let r = analyze(&with_key, false);
        assert_eq!(r.weak, 1);
        assert_eq!(r.reused, 2);
    }

    // Доступ v2 для тестов сбора: id — он же AAD критичного слоя.
    fn acc(id: &str, user: &str, auth: &[&str], tier: &str, secret: &str) -> Access {
        Access {
            id: id.into(),
            kind: String::new(),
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
    fn collect_reads_v2_access_secrets() {
        let dek = [7u8; 32];
        // v2-карточка: два ssh-доступа (разные логины) + веб. Критичный
        // доступ запечатан под dek с AAD = id доступа, как это делает демон.
        let mut card = rec("host", &["ssh"], "norm", "");
        let mut ssh_crit = acc("aa11", "root", &["ssh", "pass"], "crit", "");
        ssh_crit.sealed =
            Some(crate::vault::Sealed::seal(&dek, "Cr1t$RootPw9", "aa11").unwrap());
        card.creds = vec![
            acc("bb22", "deploy", &["ssh", "pass"], "norm", "Xy7$kqP2mn4wZ"),
            ssh_crit,
            acc("cc33", "admin", &["cert"], "norm", "ignored-cert-blob"), // не пароль
        ];
        card.primary = "bb22".into();
        // Плоские поля карточки — пустышка при непустых creds; в v1-путь не
        // уходит, повтора самой с собой не будет.
        let records = vec![card];

        // Критичный доступ требует ключа.
        assert!(needs_touch(&records));

        // Без ключа критичный доступ пропущен: остаётся только обычный ssh.
        let no_key = collect_passwords(&records, None).unwrap();
        let nk: Vec<&str> = no_key.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(nk, ["host · deploy"]);

        // С ключом добавляется распечатанный критичный пароль доступа.
        let with_key = collect_passwords(&records, Some(&dek)).unwrap();
        assert_eq!(with_key.len(), 2); // cert-доступ отфильтрован
        let root = with_key.iter().find(|(n, _)| n == "host · root").unwrap();
        assert_eq!(root.1, "Cr1t$RootPw9");
    }

    #[test]
    fn report_json_contract_matches_ui() {
        // GUI читает ровно эти ключи — фиксируем контракт сериализации.
        let pws = vec![("x".to_string(), "password".to_string())];
        let v = serde_json::to_value(analyze(&pws, false)).unwrap();
        for k in ["issues", "total", "weak", "reused", "pwned", "hibp_ran", "hibp_error"] {
            assert!(v.get(k).is_some(), "нет ключа {k} в отчёте");
        }
        let issue = &v["issues"][0];
        for k in ["name", "weak", "reused", "pwned", "why"] {
            assert!(issue.get(k).is_some(), "нет ключа {k} в проблеме");
        }
    }
}
