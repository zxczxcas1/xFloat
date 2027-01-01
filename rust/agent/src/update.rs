
use crate::daemon::t2;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Как часто ходить в сеть сами: раз в сутки. Чаще незачем — релизы
/// не ежечасные, а каждый поход тратит лимит сервера на ровном месте.
const EVERY: i64 = 24 * 3600;

#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    /// Адрес репозитория. Пусто — проверка выключена.
    #[serde(default)]
    pub repo: String,
    /// Запись Vault с токеном чтения. Пусто — репозиторий публичный.
    ///
    /// По умолчанию НЕ пусто, и это главное, что делает проверку
    /// работающей сразу после установки. Сам токен в пакет не кладётся
    /// никогда — он лежит записью в Vault, а Vault переезжает на новую
    /// машину git-синком. Значит на свежей установке запись уже на
    /// месте, конфиг уже смотрит на неё, и настраивать нечего.
    ///
    /// Записи нет — фоновая проверка молча не удаётся, готовность
    /// по-прежнему говорит «ещё не проверяли», а в настройках имя уже
    /// подставлено, и кнопка «Ввести токен» заводит её сама.
    #[serde(default = "default_record")]
    pub token_record: String,
    /// Проверять самим. Выключено — только кнопкой «Проверить сейчас».
    #[serde(default = "yes")]
    pub auto: bool,
    /// Версия, которую человек решил пропустить: про неё больше молчим.
    #[serde(default)]
    pub skip: String,
    /// Последний ответ сервера — чтобы не ходить в сеть на каждый опрос
    /// готовности (её спрашивают часто).
    #[serde(default)]
    pub last: Option<Latest>,
    #[serde(default)]
    pub checked: i64,
    #[serde(default)]
    pub error: String,
    /// Ставить самим, без кнопки, — только где установка не требует
    /// прав администратора (Windows) и только на запертом Vault.
    #[serde(default = "yes")]
    pub auto_install: bool,
}

fn yes() -> bool {
    true
}

/// Имя записи с токеном по умолчанию. Заводит его кнопка «Ввести
/// токен», и оно же прописано в свежем конфиге — чтобы две половины
/// сошлись без участия человека.
fn default_record() -> String {
    "update-bot".into()
}

pub const PUBLIC_REPO: &str = "https://github.com/zxczxcas1/xFloat";

/// Прежний канал по умолчанию — закрытый репозиторий с токеном в пакете.
/// Настройку, где он записан как был (никто его не менял), переводим
/// на открытый канал при чтении. Здесь только сумма адреса: программа
/// публичная, и адрес внутреннего сервера ей знать незачем.
const OLD_DEFAULT_REPO_SHA256: &str = "b4b03dde3f3129aa53cac4bfe098cb01b76a7ebc5a751f841a9421931632524c";

/// Записан ли в настройке прежний закрытый канал.
fn is_old_default(repo: &str) -> bool {
    use sha2::{Digest, Sha256};
    let r = repo.trim_end_matches('/').trim_end_matches(".git");
    Sha256::digest(r.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>() == OLD_DEFAULT_REPO_SHA256
}

/// Репозиторий на GitHub: релизы открыты, токен туда не отправляем
/// никогда — ни из записи, ни из пакета.
pub fn public_repo(repo: &str) -> bool {
    url_host(repo) == "github.com"
}

/// Хост адреса: без схемы, порта и пути, строчными.
fn url_host(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    rest.split(['/', ':']).next().unwrap_or("").to_ascii_lowercase()
}

/// Файл с GitHub (сам релиз или его хранилище): токен туда не идёт.
fn github_url(url: &str) -> bool {
    let h = url_host(url);
    h == "github.com" || h.ends_with(".github.com") || h.ends_with(".githubusercontent.com")
}

impl Default for Config {
    fn default() -> Self {
        Self {
            repo: PUBLIC_REPO.into(),
            token_record: default_record(),
            auto: true,
            skip: String::new(),
            last: None,
            checked: 0,
            error: String::new(),
            auto_install: true,
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Latest {
    pub tag: String,
    pub name: String,
    /// Описание релиза — оно же чейнджлог, который человек увидит.
    pub body: String,
    pub url: String,
    /// Файлы релиза. Старые настройки их не знают — оттого `default`:
    /// сохранённая проверка со времён «только посмотреть» должна
    /// читаться, а не ронять разбор.
    #[serde(default)]
    pub assets: Vec<Asset>,
}

/// Файл, приложенный к релизу.
#[derive(Serialize, Deserialize, Clone)]
pub struct Asset {
    pub name: String,
    pub url: String,
    /// Сколько байт обещал сервер. Ноль — не сказал.
    #[serde(default)]
    pub size: u64,
}

/// Что стоит из пакетов и чем это ставить.
pub struct Installed {
    /// Имя пакета: `xfloat` — окно со службой, `xfloat-agent` — служба
    /// одна, так ставят на сервере, где окна нет.
    pub pkg: String,
    /// Версия глазами менеджера пакетов. Она может отставать от
    /// запущенной: файлы подменились, а процессы ещё старые.
    pub version: String,
    /// `rpm` или `deb`. От него и имя файла в релизе, и чем ставить.
    pub fmt: &'static str,
}

/// Спросить программу и вернуть её ответ, если она вообще есть и
/// ответила успехом. Отсутствующий `dpkg-query` на Fedora — обычное
/// дело, а не ошибка.
fn ask_bin(bin: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(bin).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Из какого пакета мы поставлены. Пусто — значит ни из какого: сборка
/// из исходников, распакованный архив, мак. Кнопки «Обновить» тогда не
/// будет, и это правильно: подменять файлы мимо менеджера пакетов —
/// верный способ получить систему, которая про себя врёт.
pub fn installed() -> Option<Installed> {
    // Windows: «из пакета» — значит поставлено установщиком: рядом с
    // exe лежит его деинсталлятор. Версия — наша собственная: реестр
    // установленных программ спрашивать незачем, exe и есть установка.
    if cfg!(windows) {
        let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
        return dir.join("unins000.exe").exists().then(|| Installed {
            pkg: "xfloat".into(),
            version: current().into(),
            fmt: "exe",
        });
    }
    if !cfg!(target_os = "linux") {
        return None;
    }
    // Полный пакет ищем первым: служба входит в него, и обновлять надо
    // именно его. Порядок тут не косметика — на машине с окном стоят
    // оба имени в одном пакете, и начни мы с «xfloat-agent», окно
    // осталось бы старым.
    for pkg in ["xfloat", "xfloat-agent"] {
        if let Some(v) = ask_bin("rpm", &["-q", "--qf", "%{VERSION}", pkg]) {
            return Some(Installed { pkg: pkg.into(), version: v, fmt: "rpm" });
        }
    }
    for pkg in ["xfloat", "xfloat-agent"] {
        if let Some(v) = ask_bin("dpkg-query", &["-W", "-f=${Version}", pkg]) {
            // У deb версия бывает с ревизией: «0.4.48-1» → «0.4.48».
            let v = v.split('-').next().unwrap_or(&v).to_string();
            return Some(Installed { pkg: pkg.into(), version: v, fmt: "deb" });
        }
    }
    None
}

/// Как архитектуру зовёт наш формат пакета: rpm говорит «x86_64», deb
/// про то же железо — «amd64».
fn arch_for(fmt: &str) -> &'static str {
    match (fmt, std::env::consts::ARCH) {
        ("deb", "x86_64") => "amd64",
        ("deb", "aarch64") => "arm64",
        (_, a) => a,
    }
}

/// Найти в релизе НАШ файл.
///
/// Совпадения по началу имени мало: рядом лежат «xfloat-0.4.48-1.x86_64
/// .rpm» и «xfloat-agent-0.4.48-1.x86_64.rpm», и первое имя — начало
/// второго. Поэтому требуем, чтобы сразу за именем пакета и
/// разделителем шла цифра версии. Без этого полный пакет «обновился» бы
/// служебным: служба новая, окна нет вовсе.
pub fn pick<'a>(assets: &'a [Asset], inst: &Installed) -> Option<&'a Asset> {
    let (head, tail) = if inst.fmt == "deb" {
        (format!("{}_", inst.pkg), format!("_{}.deb", arch_for("deb")))
    } else if inst.fmt == "exe" {
        // xFloat-Setup-0.4.54-x64.exe — имя задаёт installer/xfloat.iss.
        ("xFloat-Setup-".to_string(), "-x64.exe".to_string())
    } else {
        (format!("{}-", inst.pkg), format!(".{}.rpm", arch_for("rpm")))
    };
    assets.iter().find(|a| {
        a.name.starts_with(&head)
            && a.name.ends_with(&tail)
            && a.name[head.len()..].starts_with(|c: char| c.is_ascii_digit())
    })
}

/// Версия расширения браузера: та, что оно само назвало в последнем
/// опросе статуса. Своим ходом её не узнать — расширение обновляет
/// БРАУЗЕР, молча и по своему расписанию, и разойтись с окном оно может
/// на несколько версий.
///
/// В ПАМЯТИ, а не в файле, и это осознанно. Записью в update.json мы
/// завели бы третьего писателя к файлу, который и так правят проверка и
/// настройка: невезучее совпадение стёрло бы результат проверки или
/// выбор «эту версию не предлагать». А главное — сохранённая строка
/// пережила бы само расширение и уверяла бы, что снесённое стоит.
/// Пусто после перезапуска — это честный ответ: браузер ещё не
/// отзывался.
static EXT: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// Запомнить версию расширения. Строка едет из браузера — берём только
/// то, что похоже на версию, а не что попало.
pub fn note_ext(v: &str) {
    let v = v.trim();
    if v.is_empty() || v.len() > 32 || !v.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return;
    }
    if let Ok(mut g) = EXT.lock() {
        if *g != v {
            g.clear();
            g.push_str(v);
        }
    }
}

pub fn ext() -> String {
    EXT.lock().map(|g| g.clone()).unwrap_or_default()
}

fn packaged_token() -> Option<Zeroizing<String>> {
    let mut places = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            // Рядом с бинарём (бандл macOS) и на шаг выше (/usr/bin).
            places.push(d.join("update-token"));
            places.push(d.join("../Resources/update-token"));
        }
    }
    places.push(PathBuf::from("/usr/share/xfloat/update-token"));
    for p in places {
        let Ok(raw) = std::fs::read_to_string(&p) else { continue };
        if let Some(t) = usable_token(&raw) {
            return Some(Zeroizing::new(t));
        }
    }
    None
}

/// Похоже ли прочитанное на токен.
///
/// Проверка не формальность: файл кладут скриптом сборки, и туда легко
/// попадает пустая заготовка, строка «${SECRET}», не подставленная CI,
/// или кусок текста с переводами строк. Всё это ушло бы в заголовок
/// запроса — а сломанный заголовок сервер отвергает так же, как
/// неверный токен, и разбираться пришлось бы долго.
fn usable_token(raw: &str) -> Option<String> {
    let t = raw.trim();
    ((20..=200).contains(&t.len())
        && t.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)))
    .then(|| t.to_string())
}

/// Есть ли общий токен. Отдельно от чтения — чтобы спрашивать «сможем
/// ли проверить на замке», не таская саму строку по коду.
pub fn has_packaged_token() -> bool {
    packaged_token().is_some()
}

/// Токен для похода к серверу, когда записи Vault нет или он заперт.
pub fn fallback_token() -> Option<Zeroizing<String>> {
    packaged_token()
}

fn path() -> PathBuf {
    crate::daemon::dir().join("update.json")
}

pub fn load() -> Config {
    let mut c: Config = std::fs::read_to_string(path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    if is_old_default(&c.repo) {
        c.repo = PUBLIC_REPO.into();
    }
    c
}

pub fn save(c: &Config) -> Result<()> {
    std::fs::write(path(), serde_json::to_string_pretty(c)?)
        .context(t2("запись настройки обновлений", "writing the update settings"))?;
    Ok(())
}

/// `https://host/owner/name` → `https://host/api/v1/repos/owner/name/releases/latest`
fn api_url(repo: &str) -> Result<String> {
    let repo = repo.trim_end_matches('/').trim_end_matches(".git");
    let rest = repo
        .strip_prefix("https://")
        .or_else(|| repo.strip_prefix("http://"))
        .context(t2("адрес репозитория должен начинаться с https://", "the repository address must start with https://"))?;
    let mut parts = rest.splitn(2, '/');
    let host = parts.next().unwrap_or_default();
    let owner_name = parts.next().context(t2("в адресе нет владельца и имени", "the address has no owner and name"))?;
    if host.is_empty() || owner_name.split('/').count() != 2 {
        bail!("{}", t2("ожидался адрес вида https://сервер/владелец/репозиторий", "expected an address like https://server/owner/repository"));
    }
    if host.eq_ignore_ascii_case("github.com") {
        return Ok(format!("https://api.github.com/repos/{owner_name}/releases/latest"));
    }
    let scheme = if repo.starts_with("https://") { "https" } else { "http" };
    Ok(format!("{scheme}://{host}/api/v1/repos/{owner_name}/releases/latest"))
}

/// Спросить сервер. Токен уходит только в stdin-конфиг curl — в списке
/// процессов его не видно (тот же приём, что во втором канале).
pub fn fetch(repo: &str, token: Option<&str>) -> Result<Latest> {
    use std::io::Write as _;
    let url = api_url(repo)?;
    let token = if public_repo(repo) { None } else { token };
    let mut cmd = std::process::Command::new("curl")
        .args(["-s", "--max-time", "20", "-K", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context(t2("запуск curl", "starting curl"))?;
    {
        let stdin = cmd.stdin.as_mut().context("stdin curl")?;
        writeln!(stdin, "url = \"{url}\"")?;
        // GitHub API без User-Agent отвечает отказом.
        writeln!(stdin, "user-agent = \"xFloat-updater\"")?;
        if let Some(t) = token {
            let clean: String = t.chars().filter(|c| !c.is_control() && *c != '"').collect();
            writeln!(stdin, "header = \"Authorization: token {clean}\"")?;
        }
    }
    let out = cmd.wait_with_output().context("curl")?;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)
        .context(t2("ответ сервера не JSON — есть ли сеть и верен ли адрес?", "the server reply is not JSON — is there a network and is the address right?"))?;
    if let Some(msg) = v.get("message").and_then(|m| m.as_str()) {
        let low = msg.to_lowercase();
        if low.contains("signed in") || low.contains("token") || low.contains("unauthorized") {
            bail!("{}", crate::daemon::t2(
                "сервер обновлений не пустил: нет токена обновлений",
                "the update server refused: no update token"));
        }
        bail!("{}", crate::f2!("сервер: {msg}", "server: {msg}"));
    }
    let tag = v["tag_name"].as_str().context(t2("в ответе нет тега релиза", "the reply has no release tag"))?;
    Ok(Latest {
        tag: tag.to_string(),
        name: v["name"].as_str().unwrap_or(tag).to_string(),
        body: v["body"].as_str().unwrap_or_default().to_string(),
        url: v["html_url"].as_str().unwrap_or_default().to_string(),
        assets: v["assets"]
            .as_array()
            .map(|xs| {
                xs.iter()
                    .filter_map(|a| {
                        Some(Asset {
                            name: a["name"].as_str()?.to_string(),
                            url: a["browser_download_url"].as_str()?.to_string(),
                            size: a["size"].as_u64().unwrap_or(0),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default(),
    })
}

/// Куда кладём скачанное. Отдельная папка, чтобы вычищать её целиком:
/// прошлый пакет на 15 МБ лежать вечно не должен.
fn spool() -> PathBuf {
    crate::daemon::dir().join("updates")
}

/// Скачать файл релиза и убедиться, что это он.
///
/// Токен уходит тем же путём, что и при проверке, — конфигом в stdin
/// curl, а не аргументом: в списке процессов его так не видно.
///
/// Проверок две, и нужны обе. Размер ловит обрыв на середине. Первые
/// байты ловят другое и более подлое: приватный Gitea при неудачной
/// авторизации отдаёт не ошибку, а СТРАНИЦУ ВХОДА — кодом 200 и с виду
/// успешно. Скормить её менеджеру пакетов было бы куда обиднее, чем
/// честно сказать «не пустил».
pub fn download(a: &Asset, token: Option<&str>) -> Result<PathBuf> {
    use std::io::{Read as _, Write as _};
    let dir = spool();
    // Чистим ПЕРЕД скачиванием, а не после: после — значит после
    // удачного, а бросить мусор норовит как раз неудачное.
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).context(t2("папка для загрузки", "the download folder"))?;
    // Имя из ответа сервера в путь не подставляем как есть: «../» в нём
    // увёл бы запись куда угодно. Берём только последний кусок.
    let safe = a.name.rsplit(['/', '\\']).next().unwrap_or("update.pkg");
    if safe.is_empty() || safe.starts_with('.') {
        bail!("{}", t2("странное имя файла в релизе", "a strange file name in the release"));
    }
    let dest = dir.join(safe);
    // Адрес тоже едет из ответа сервера, а ложится в КОНФИГ curl — где
    // строки и есть настройки. Кавычка закрыла бы значение, перевод
    // строки открыл бы новую настройку, и curl послушно выполнил бы
    // чужое «output = …». Свой Gitea по TLS такого не пришлёт, но
    // менеджер секретов не то место, где стоит полагаться на «не
    // пришлёт»: проверка стоит одну строку.
    if !a.url.starts_with("https://")
        || a.url.chars().any(|c| c.is_control() || c == '"' || c == '\\')
    {
        bail!("{}", t2("странный адрес файла в релизе", "a strange file address in the release"));
    }

    let mut cmd = std::process::Command::new("curl")
        .args(["-sL", "--fail", "--max-time", "600", "-o"])
        .arg(&dest)
        .args(["-K", "-"])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context(t2("запуск curl", "starting curl"))?;
    {
        let stdin = cmd.stdin.as_mut().context("stdin curl")?;
        writeln!(stdin, "url = \"{}\"", a.url)?;
        // Файлы открытых релизов GitHub токена не просят: туда не шлём.
        let token = if github_url(&a.url) { None } else { token };
        if let Some(t) = token {
            let clean: String = t.chars().filter(|c| !c.is_control() && *c != '"').collect();
            writeln!(stdin, "header = \"Authorization: token {clean}\"")?;
        }
    }
    let st = cmd.wait().context("curl")?;
    if !st.success() {
        bail!("{}", t2("скачать не удалось — есть ли сеть и пускает ли токен?", "the download failed — is there a network and does the token let us in?"));
    }

    // Порядок проверок НЕ произволен. Сначала первые байты: самый
    // частый отказ — непринятый токен, а на него приватный Gitea
    // отвечает страницей входа, и она короче пакета. Проверяй мы
    // сперва длину, человек читал бы «файл дошёл не целиком» и чинил
    // бы сеть вместо прав токена.
    let mut head = [0u8; 8];
    let n = std::fs::File::open(&dest)
        .and_then(|mut f| f.read(&mut head))
        .unwrap_or(0);
    if !is_package(&head[..n]) {
        let _ = std::fs::remove_file(&dest);
        bail!("{}", t2("скачался не пакет: вероятнее всего сервер не принял токен и отдал страницу входа", "what arrived is not a package: most likely the server refused the token and returned a login page"));
    }
    // А теперь длина — она ловит обрыв на середине, и обрезанный пакет
    // начинается ровно так же, как целый.
    let got = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
    if a.size > 0 && got != a.size {
        let _ = std::fs::remove_file(&dest);
        bail!("{}", crate::f2!(
            "файл дошёл не целиком: {got} байт вместо {}",
            "the file arrived incomplete: {got} bytes instead of {}", a.size));
    }
    Ok(dest)
}

/// Пакет ли это по первым байтам. rpm начинается своей меткой, deb —
/// обычный архив `ar`.
fn is_package(head: &[u8]) -> bool {
    head.starts_with(&[0xed, 0xab, 0xee, 0xdb]) || head.starts_with(b"!<arch>")
        // Установщик Windows — обычный PE: «MZ».
        || head.starts_with(b"MZ")
}

/// Скачать маленький файл релиза (манифест, подпись) в память. Предел —
/// мегабайт: манифест на десяток файлов весит сотни байт, и всё, что
/// крупнее, — не он.
fn fetch_small(a: &Asset, token: Option<&str>) -> Result<Vec<u8>> {
    use std::io::Write as _;
    if !a.url.starts_with("https://")
        || a.url.chars().any(|c| c.is_control() || c == '"' || c == '\\')
    {
        bail!("{}", t2("странный адрес файла в релизе", "a strange file address in the release"));
    }
    let mut cmd = std::process::Command::new("curl")
        .args(["-sL", "--fail", "--max-time", "60", "--max-filesize", "1048576", "-K", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context(t2("запуск curl", "starting curl"))?;
    {
        let stdin = cmd.stdin.as_mut().context("stdin curl")?;
        writeln!(stdin, "url = \"{}\"", a.url)?;
        // Файлы открытых релизов GitHub токена не просят: туда не шлём.
        let token = if github_url(&a.url) { None } else { token };
        if let Some(t) = token {
            let clean: String = t.chars().filter(|c| !c.is_control() && *c != '"').collect();
            writeln!(stdin, "header = \"Authorization: token {clean}\"")?;
        }
    }
    let out = cmd.wait_with_output().context("curl")?;
    if !out.status.success() {
        bail!("{}", crate::f2!("не скачался {}", "could not download {}", a.name));
    }
    Ok(out.stdout)
}

/// Подписанный манифест релиза — до того, как качать сам пакет.
///
/// Отдаёт манифест и сырые байты обоих файлов: их кладём рядом с
/// пакетом, чтобы помощник установки от root проверил всё заново.
pub fn signed_manifest(l: &Latest, token: Option<&str>)
    -> Result<(crate::release_sig::Manifest, Vec<u8>, Vec<u8>)>
{
    use crate::release_sig::{MANIFEST, SIGNATURE};
    let find = |n: &str| l.assets.iter().find(|a| a.name == n);
    let (Some(m), Some(s)) = (find(MANIFEST), find(SIGNATURE)) else {
        bail!("{}", crate::f2!(
            "релиз {} не подписан владельцем — поставьте вручную со страницы релиза",
            "release {} is not signed by the owner — install it by hand from the release page", l.tag));
    };
    let body = fetch_small(m, token)?;
    let sig = fetch_small(s, token)?;
    let man = crate::release_sig::verify(&body, &String::from_utf8_lossy(&sig))?;
    crate::release_sig::check_release(&man, &l.tag, current())?;
    Ok((man, body, sig))
}

/// Положить манифест и подпись рядом со скачанным пакетом — их читает
/// помощник установки (Linux) уже от root.
pub fn keep_proof(pkg: &std::path::Path, body: &[u8], sig: &[u8]) -> Result<()> {
    let dir = pkg.parent().context(t2("папка загрузки", "the download folder"))?;
    std::fs::write(dir.join(crate::release_sig::MANIFEST), body)?;
    std::fs::write(dir.join(crate::release_sig::SIGNATURE), sig)?;
    Ok(())
}

/// Наша версия — из Cargo.toml на этапе сборки.
pub fn current() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Числовое сравнение по частям: «0.10.0» новее «0.9.9», а строкой — нет.
fn parts(v: &str) -> Vec<u64> {
    v.trim_start_matches(['v', 'V'])
        .split(['.', '-', '+'])
        .map(|p| p.parse::<u64>().unwrap_or(0))
        .collect()
}

pub fn newer(tag: &str, than: &str) -> bool {
    let (a, b) = (parts(tag), parts(than));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    false
}

/// Пора ли ходить в сеть самим.
pub fn due(c: &Config, now: i64) -> bool {
    c.auto && !c.repo.is_empty() && now - c.checked >= EVERY
}

/// Есть ли что показать человеку: новее нашей и не пропущено им.
pub fn pending(c: &Config) -> Option<&Latest> {
    let l = c.last.as_ref()?;
    if !newer(&l.tag, current()) || c.skip == l.tag {
        return None;
    }
    Some(l)
}

#[cfg(test)]
mod tests {
    #[test]
    fn github_channel_never_gets_a_token() {
        // Открытый канал: API GitHub, и никакой токен туда не уходит —
        // ни для проверки, ни для файлов (хранилище GitHub тоже).
        assert!(public_repo("https://github.com/acme/xFloat"));
        assert!(public_repo("https://GitHub.com/acme/xFloat.git/"));
        assert!(!public_repo("https://git.example.com/acme/xFloat"));
        assert_eq!(api_url("https://github.com/acme/xFloat").unwrap(),
            "https://api.github.com/repos/acme/xFloat/releases/latest");
        assert!(github_url("https://github.com/acme/xFloat/releases/download/v1/x.deb"));
        assert!(github_url("https://objects.githubusercontent.com/a/b"));
        assert!(!github_url("https://evil-github.com.example.org/x"));
        assert!(!github_url("https://git.example.com/x.deb"));
    }

    use super::*;

    #[test]
    fn versions_compare_numerically() {
        assert!(newer("v0.10.0", "0.9.9"));
        assert!(newer("0.1.1", "0.1.0"));
        assert!(!newer("v0.1.0", "0.1.0"));
        assert!(!newer("0.0.9", "0.1.0"));
    }

    #[test]
    fn api_url_built_from_repo() {
        assert_eq!(
            api_url("https://git.example.com/owner/xFloat").unwrap(),
            "https://git.example.com/api/v1/repos/owner/xFloat/releases/latest"
        );
        assert_eq!(
            api_url("https://git.example.com/owner/xFloat.git/").unwrap(),
            "https://git.example.com/api/v1/repos/owner/xFloat/releases/latest"
        );
        assert!(api_url("git@host:owner/repo").is_err());
    }

    fn asset(n: &str) -> Asset {
        Asset { name: n.into(), url: String::new(), size: 0 }
    }

    #[test]
    fn full_package_is_not_confused_with_agent() {
        let assets = vec![
            asset("xfloat-agent-0.4.48-1.x86_64.rpm"),
            asset("xfloat-0.4.48-1.x86_64.rpm"),
            asset("xfloat_0.4.48_amd64.deb"),
            asset("xfloat-agent_0.4.48-1_amd64.deb"),
            asset("xfloat-0.4.4-signed.xpi"),
        ];
        let rpm = |p: &str| Installed { pkg: p.into(), version: "0.4.47".into(), fmt: "rpm" };
        let deb = |p: &str| Installed { pkg: p.into(), version: "0.4.47".into(), fmt: "deb" };
        if std::env::consts::ARCH != "x86_64" {
            return; // имена файлов в наборе — только для x86_64
        }
        assert_eq!(pick(&assets, &rpm("xfloat")).unwrap().name, "xfloat-0.4.48-1.x86_64.rpm");
        assert_eq!(pick(&assets, &rpm("xfloat-agent")).unwrap().name, "xfloat-agent-0.4.48-1.x86_64.rpm");
        assert_eq!(pick(&assets, &deb("xfloat")).unwrap().name, "xfloat_0.4.48_amd64.deb");
        assert_eq!(pick(&assets, &deb("xfloat-agent")).unwrap().name, "xfloat-agent_0.4.48-1_amd64.deb");
        // Расширение подписано и лежит рядом — пакетом его считать нельзя.
        assert!(pick(&[asset("xfloat-0.4.4-signed.xpi")], &rpm("xfloat")).is_none());
    }

    /// Адрес ложится в конфиг curl, где строки — это настройки: кавычка
    /// и перевод строки там не украшение, а способ подсунуть свою.
    #[test]
    fn crooked_asset_address_is_refused() {
        let bad = [
            "http://git.example.com/x.rpm",                   // не TLS
            "https://git/x.rpm\"\noutput = \"/etc/passwd",      // вторая настройка
            "https://git/x\u{0}.rpm",                          // управляющий символ
        ];
        for u in bad {
            let a = Asset { name: "xfloat-1.0-1.x86_64.rpm".into(), url: u.into(), size: 0 };
            assert!(download(&a, None).is_err(), "пропустили адрес: {u:?}");
        }
    }

    /// Windows: установщик находится по своему имени, и манифест с
    /// подписью за пакет не принимаются.
    #[test]
    fn windows_installer_is_picked() {
        let assets = vec![
            asset("xfloat-release.json"),
            asset("xfloat-release.json.sig"),
            asset("xFloat-Setup-0.4.54-x64.exe"),
            asset("xfloat_0.4.54_amd64.deb"),
        ];
        let exe = Installed { pkg: "xfloat".into(), version: "0.4.53".into(), fmt: "exe" };
        assert_eq!(pick(&assets, &exe).unwrap().name, "xFloat-Setup-0.4.54-x64.exe");
        assert!(is_package(b"MZ\x90\x00"));
    }

    /// Страница входа вместо пакета — то, чем отвечает приватный Gitea
    /// на непринятый токен: кодом 200 и с виду успешно.
    #[test]
    fn login_page_is_not_a_package() {
        assert!(is_package(&[0xed, 0xab, 0xee, 0xdb, 0x00]));
        assert!(is_package(b"!<arch>\n"));
        assert!(!is_package(b"<!DOCTYPE"));
        assert!(!is_package(b""));
    }

    /// Свежая установка должна проверять обновления сама: конфига ещё
    /// нет, а имя записи уже известно — токен приедет в Vault синком.
    #[test]
    fn fresh_config_already_points_at_the_token_record() {
        let c = Config::default();
        assert_eq!(c.token_record, "update-bot");
        assert!(!c.repo.is_empty() && c.auto);
        // «Ещё не проверяли» — это checked = 0, то есть 1970 год: любое
        // настоящее «сейчас» старше суток, и первый же опрос идёт в сеть.
        assert!(due(&c, 1_789_000_000), "проверка обязана ходить сразу после установки");
        // Старый конфиг без поля читается и получает то же имя.
        let old: Config = serde_json::from_str(r#"{"repo":"https://x/y/z"}"#).unwrap();
        assert_eq!(old.token_record, "update-bot");
    }

    /// Настройка, где записан прежний закрытый канал, переезжает на открытый,
    /// а чужой адрес остаётся как есть.
    #[test]
    fn old_channel_is_known_by_its_hash() {
        assert_eq!(OLD_DEFAULT_REPO_SHA256.len(), 64);
        assert!(!is_old_default(PUBLIC_REPO));
        assert!(!is_old_default("https://git.example.net/acme/xFloat"));
        assert!(!is_old_default(""));
    }

    /// Файл с общим токеном кладёт скрипт сборки, и мусор туда попадает
    /// куда легче, чем кажется.
    #[test]
    fn only_a_real_token_is_taken_from_the_package() {
        let good = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(usable_token(&format!("{good}\n")).as_deref(), Some(good));
        assert_eq!(usable_token(&format!("  {good}  ")).as_deref(), Some(good));
        for bad in [
            "",                       // пустой файл
            "\n",                     // только перевод строки
            "${UPDATE_TOKEN}",        // CI не подставил секрет
            "коротко",                // слишком мало
            "token with spaces here and there",
            "abcdef0123456789abcdef\nabcdef0123456789abcdef", // две строки
        ] {
            assert!(usable_token(bad).is_none(), "приняли мусор: {bad:?}");
        }
    }

    #[test]
    fn skipped_version_stays_silent() {
        let mut c = Config { skip: "v9.9.9".into(), ..Default::default() };
        c.last = Some(Latest {
            tag: "v9.9.9".into(), name: "x".into(), body: String::new(),
            url: String::new(), assets: Vec::new(),
        });
        assert!(pending(&c).is_none());
        c.skip.clear();
        assert!(pending(&c).is_some());
    }
}
