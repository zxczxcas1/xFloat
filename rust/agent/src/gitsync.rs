
use crate::daemon::t2;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Имя файла переноса в репозитории.
pub const FILE: &str = "workspace.xfb";

/// Настройка синка: адрес репозитория и имя записи Vault с токеном.
/// Секретов здесь нет — файл хранится открыто в каталоге демона.
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Config {
    pub url: String,
    /// Пусто — без токена (file:// или ssh:// с ключом агента).
    #[serde(default)]
    pub token_record: String,
    /// Автосинк: правка уходит через пару секунд, свежее забирается при
    /// разблокировке и раз в 5 минут, пока сессия разблокирована.
    #[serde(default)]
    pub auto: bool,
    /// Возить ли общие настройки рабочего места (серверы, категории,
    /// теги, реестр «чем открывать», второй канал). Тема, масштаб, язык
    /// и политики машины не ездят никогда — они про этот компьютер.
    /// По умолчанию ДА: человек настроил один раз и ждёт увидеть это на
    /// другой машине, ради чего синхронизацию и включают.
    #[serde(default = "yes")]
    pub settings: bool,
}

fn config_path() -> PathBuf {
    crate::daemon::dir().join("sync-git.json")
}

/// Разрешаем только безопасные транспорты. git умеет `ext::sh -c …` и
/// прочие remote-helper'ы, дающие выполнение команд, а URL, начинающийся
/// с `-`, git примет за опцию — оба закрываем здесь. URL приходит по
/// сокету (git_sync_config), поэтому проверка обязательна.
fn yes() -> bool {
    true
}

pub fn check_url(url: &str) -> Result<()> {
    if url.starts_with('-') {
        bail!("{}", t2("адрес не может начинаться с «-»", "the address cannot start with “-”"));
    }
    let ok = ["https://", "http://", "ssh://", "git://", "file://"]
        .iter()
        .any(|p| url.starts_with(p));
    if !ok {
        bail!("{}", crate::f2!("разрешены только https/http/ssh/git/file — адрес «{url}» отклонён \
               (scp-подобный user@host и ext:: не принимаются)",
                               "only https/http/ssh/git/file are allowed — the address “{url}” was rejected \
               (scp-like user@host and ext:: are not accepted)"));
    }
    Ok(())
}

pub fn load() -> Option<Config> {
    let raw = std::fs::read_to_string(config_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save(cfg: &Config) -> Result<()> {
    std::fs::write(config_path(), serde_json::to_string_pretty(cfg)?)
        .context(t2("запись настройки синхронизации", "writing the sync settings"))?;
    Ok(())
}

/// Забыть синк: настройка и рабочий каталог клона уходят с диска.
///
/// Настроив синк, отказаться от него было нечем — только удалив
/// `sync-git.json` руками. Настройка, из которой нет выхода, — это
/// ловушка, а не настройка.
///
/// Репозиторий мы НЕ трогаем: он в чужой власти, и стирать его молча,
/// когда человек всего лишь отвязывает эту машину, недопустимо. Ровно
/// это и говорим на кнопке.
pub fn forget() -> Result<()> {
    let cfg = config_path();
    if cfg.exists() {
        std::fs::remove_file(&cfg).context(t2("удаление настройки синхронизации", "removing the sync settings"))?;
    }
    // Клон — временный рабочий каталог; без настройки он мусор.
    let _ = std::fs::remove_dir_all(repo_dir());
    Ok(())
}

fn repo_dir() -> PathBuf {
    crate::daemon::dir().join("sync-repo")
}

/// git с учётом урезанного PATH launchd — тот же урок, что с ansible.
fn git_bin() -> Result<PathBuf> {
    for p in ["/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git"] {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Ok(pb);
        }
    }
    bail!("git не найден");
}

/// Запуск git. Токен — только через окружение: в командной строке его
/// видел бы весь ps, в .git/config он остался бы на диске.
fn run(dir: Option<&std::path::Path>, token: Option<&str>, args: &[&str]) -> Result<String> {
    let mut cmd = std::process::Command::new(git_bin()?);
    if let Some(d) = dir {
        cmd.current_dir(d);
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.args(["-c", "user.name=xFloat", "-c", "user.email=xfloat@local"]);
    cmd.args(["-c", "credential.helper="]);
    if let Some(t) = token {
        cmd.env("GIT_TOKEN", t);
        cmd.args([
            "-c",
            "credential.helper=!f() { echo username=oauth2; echo \"password=$GIT_TOKEN\"; }; f",
        ]);
    }
    cmd.args(args);
    let out = cmd.output().context(t2("запуск git", "starting git"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        // Хвоста достаточно, чтобы понять причину; токен в вывод git
        // не попадает (он в env, не в URL).
        let tail: String = text.chars().rev().take(500).collect::<Vec<_>>()
            .into_iter().rev().collect();
        bail!("git {}: {}", args.first().unwrap_or(&"?"), tail.trim());
    }
    Ok(text)
}

/// Подходит ли токен к этому адресу.
///
/// `ls-remote` — самая безобидная проверка из возможных: она ничего не
/// скачивает и ничего не меняет, но проходит ровно тот путь, что и синк,
/// включая учётку. Ошибиться токеном не страшно, и узнать об ошибке надо
/// СЕЙЧАС, а не первым синком, когда причину уже не видно за слиянием.
pub fn probe(url: &str, token: &str) -> Result<()> {
    check_url(url)?;
    run(None, Some(token), &["ls-remote", "--", url])?;
    Ok(())
}

/// Свежий клон репозитория; возвращает байты файла переноса, если он
/// там уже есть (None — репозиторий пуст, будет первый пуш).
pub fn fetch(cfg: &Config, token: Option<&str>) -> Result<Option<Vec<u8>>> {
    check_url(&cfg.url)?;
    let rd = repo_dir();
    let _ = std::fs::remove_dir_all(&rd);
    run(None, token, &["clone", "--depth", "1", "--", &cfg.url,
        rd.to_str().ok_or_else(|| anyhow!("{}", t2("путь клона не UTF-8", "the clone path is not UTF-8")))?])?;
    match std::fs::read(rd.join(FILE)) {
        Ok(b) => Ok(Some(b)),
        Err(_) => Ok(None),
    }
}

/// ВСЯ история файла переноса, от новых к старым: (коммит, байты).
/// Для восстановления того, что пропало в более поздних версиях. Клон
/// полный и временный — в отдельном каталоге, синку он не мешает.
pub fn history(cfg: &Config, token: Option<&str>) -> Result<Vec<(String, Vec<u8>)>> {
    check_url(&cfg.url)?;
    let rd = crate::daemon::dir().join("sync-history");
    let _ = std::fs::remove_dir_all(&rd);
    let path = rd.to_str().ok_or_else(|| anyhow!("{}", t2("путь клона не UTF-8", "the clone path is not UTF-8")))?;
    run(None, token, &["clone", "--no-checkout", "--", &cfg.url, path])?;
    let log = run(Some(&rd), None, &["log", "--format=%H", "--", FILE])?;
    let mut out = Vec::new();
    for h in log.lines().map(str::trim).filter(|h| h.len() == 40) {
        let o = std::process::Command::new(git_bin()?)
            .current_dir(&rd)
            .args(["show", &format!("{h}:{FILE}")])
            .output()
            .context(t2("чтение версии из истории", "reading a version from history"))?;
        if o.status.success() {
            out.push((h.to_string(), o.stdout));
        }
    }
    let _ = std::fs::remove_dir_all(&rd);
    Ok(out)
}

/// Положить свежий перенос в клон, закоммитить и отправить.
/// Вызывается после [`fetch`] того же синка — клон ещё на месте.
pub fn publish(bytes: &[u8], token: Option<&str>) -> Result<()> {
    let rd = repo_dir();
    if !rd.join(".git").exists() {
        bail!("{}", t2("клона нет — publish без fetch", "there is no clone — publish without fetch"));
    }
    std::fs::write(rd.join(FILE), bytes).context(t2("запись переноса в клон", "writing the bundle into the clone"))?;
    run(Some(&rd), None, &["add", FILE])?;
    let host = std::process::Command::new("hostname")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    run(Some(&rd), None, &["commit", "-m", &format!("sync from {host}")])?;
    run(Some(&rd), token, &["push", "origin", "HEAD"])?;
    // Клон отработал — стирать не обязательно, следующий fetch снесёт;
    // но и держать рабочую копию с шифротекстом смысла нет.
    let _ = std::fs::remove_dir_all(&rd);
    Ok(())
}

/// «Одно и то же рабочее место»: содержимое совпадает с точностью до
/// служебных полей (created/host меняются каждым экспортом — не повод
/// пушить). Сравнение по JSON: перешифровка того же Vault даёт другие
/// байты файла, а вот открытые структуры стабильны.
pub fn same_content(a: &crate::bundle::Bundle, b: &crate::bundle::Bundle) -> bool {
    let key = |x: &crate::bundle::Bundle| {
        (
            serde_json::to_value(&x.vault).ok(),
            serde_json::to_value(&x.playbooks).ok(),
            serde_json::to_value(&x.runs).ok(),
            x.settings.clone(),
        )
    };
    key(a) == key(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_transport_gate() {
        assert!(check_url("https://git.example.com/you/x.git").is_ok());
        assert!(check_url("ssh://git@host/x.git").is_ok());
        assert!(check_url("file:///srv/x.git").is_ok());
        // Опасные транспорты и опция-как-URL — отклонены.
        assert!(check_url("ext::sh -c 'id'").is_err(), "ext:: даёт выполнение команды");
        assert!(check_url("-oProxyCommand=id").is_err(), "URL-опция");
        assert!(check_url("git@host:you/x.git").is_err(), "scp-подобный не проходит");
    }
}
