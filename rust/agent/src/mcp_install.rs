
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::daemon::t2;

const NAME: &str = "xfloat";

fn home() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from).unwrap_or_default()
}

/// Где искать `claude`: PATH и обычные места установки.
fn claude_cli() -> Option<PathBuf> {
    let exe = if cfg!(windows) { "claude.exe" } else { "claude" };
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    let h = home();
    dirs.extend([h.join(".local/bin"), h.join(".claude/local"), h.join(".npm-global/bin"),
        PathBuf::from("/opt/homebrew/bin"), PathBuf::from("/usr/local/bin"), PathBuf::from("/usr/bin")]);
    if cfg!(windows) {
        if let Some(a) = std::env::var_os("APPDATA") {
            dirs.push(PathBuf::from(a).join("npm"));
        }
        dirs.push(h.join(".local").join("bin"));
    }
    for d in dirs {
        for n in [exe, "claude.cmd"] {
            let p = d.join(n);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Вписать `mcpServers.xfloat` в JSON-файл настроек: резервная копия,
/// запись во временный файл и замена — чтобы не оставить файл битым.
pub fn put_server(file: &Path, exe: &str) -> Result<bool> {
    let mut v: Value = match std::fs::read(file) {
        Ok(b) if !b.is_empty() => serde_json::from_slice(&b)
            .with_context(|| format!("{} — {}", file.display(), t2("не JSON, не трогаю", "not JSON, leaving it alone")))?,
        _ => json!({}),
    };
    let want = json!({"type": "stdio", "command": exe, "args": ["mcp"], "env": {}});
    if v.pointer(&format!("/mcpServers/{NAME}")) == Some(&want) {
        return Ok(false);
    }
    if !v.is_object() {
        anyhow::bail!("{} — {}", file.display(), t2("неожиданный формат", "unexpected format"));
    }
    if !v["mcpServers"].is_object() {
        v["mcpServers"] = json!({});
    }
    v["mcpServers"][NAME] = want;
    if file.exists() {
        let _ = std::fs::copy(file, file.with_extension("json.bak-xfloat"));
    }
    if let Some(d) = file.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = file.with_extension("json.tmp-xfloat");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&v)?)?;
    std::fs::rename(&tmp, file)?;
    Ok(true)
}

fn desktop_config() -> Option<PathBuf> {
    let dir = if cfg!(target_os = "macos") {
        home().join("Library/Application Support/Claude")
    } else if cfg!(windows) {
        PathBuf::from(std::env::var_os("APPDATA")?).join("Claude")
    } else {
        home().join(".config/Claude")
    };
    dir.is_dir().then(|| dir.join("claude_desktop_config.json"))
}

/// Подключить. Ответ — строки для человека: что сделано и что дальше.
/// `gui` — зовёт окно: «Дальше: …» там говорит своя подсказка.
pub fn run(gui: bool) -> Result<String> {
    let exe = std::env::current_exe().context(t2("путь к xFloat", "the path to xFloat"))?;
    let exe = exe.canonicalize().unwrap_or(exe).to_string_lossy().into_owned();
    let mut out = Vec::new();
    // Claude Code.
    let via_cli = claude_cli().and_then(|cli| {
        let _ = Command::new(&cli).args(["mcp", "remove", "-s", "user", NAME]).output();
        let o = Command::new(&cli).args(["mcp", "add", "-s", "user", NAME, "--", &exe, "mcp"]).output().ok()?;
        o.status.success().then_some(())
    });
    if via_cli.is_some() {
        out.push(t2("Claude Code: xFloat подключён (claude mcp add).", "Claude Code: xFloat connected (claude mcp add).").to_string());
    } else {
        let f = home().join(".claude.json");
        match put_server(&f, &exe) {
            Ok(true) => out.push(t2("Claude Code: xFloat прописан в ~/.claude.json.", "Claude Code: xFloat added to ~/.claude.json.").to_string()),
            Ok(false) => out.push(t2("Claude Code: xFloat уже подключён.", "Claude Code: xFloat is already connected.").to_string()),
            Err(e) => out.push(format!("Claude Code: {e:#}")),
        }
    }
    // Claude Desktop — если стоит.
    if let Some(f) = desktop_config() {
        match put_server(&f, &exe) {
            Ok(true) => out.push(t2("Claude Desktop: xFloat подключён — перезапустите Claude.", "Claude Desktop: xFloat connected — restart Claude.").to_string()),
            Ok(false) => out.push(t2("Claude Desktop: xFloat уже подключён.", "Claude Desktop: xFloat is already connected.").to_string()),
            Err(e) => out.push(format!("Claude Desktop: {e:#}")),
        }
    }
    if !gui {
    out.push(t2(
        "Дальше: откройте новый сеанс Claude Code и напишите «помоги настроить xFloat» — агент увидит, что осталось сделать, и проведёт по шагам.",
        "Next: open a new Claude Code session and say “help me set up xFloat” — the agent sees what is left and walks you through it.").to_string());
    }
    out.push(format!("{}: {exe} mcp", t2("Другим агентам (Codex, Cursor…) — команда сервера MCP", "For other agents (Codex, Cursor…) — the MCP server command")));
    Ok(out.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn propisyvaet_i_ne_lomaet_chuzhoe() {
        let d = std::env::temp_dir().join(format!("xf-mcpi-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("c.json");
        std::fs::write(&f, r#"{"theme":"dark","mcpServers":{"other":{"command":"x"}}}"#).unwrap();
        assert!(put_server(&f, "/opt/xfloat/agent").unwrap());
        let v: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        assert_eq!(v["theme"], "dark");
        assert_eq!(v["mcpServers"]["other"]["command"], "x");
        assert_eq!(v["mcpServers"]["xfloat"]["args"][0], "mcp");
        assert!(!put_server(&f, "/opt/xfloat/agent").unwrap(), "повтор — без изменений");
        std::fs::write(&f, "not json").unwrap();
        assert!(put_server(&f, "/x").is_err(), "битый чужой файл не трогаем");
        let _ = std::fs::remove_dir_all(&d);
    }
}
