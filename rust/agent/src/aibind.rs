
/// Процесс: номер + время запуска. Номер переиспользуется после смерти
/// процесса, пара — нет. exec время запуска не меняет.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProcId {
    pub pid: i32,
    pub start: u64,
}

/// MCP-процесс глазами службы.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpPeer {
    pub proc: ProcId,
    /// Клиент MCP — родитель процесса (Claude Code, Codex…).
    pub parent: Option<ProcId>,
    /// Имя программы родителя по пути её файла (`claude`, `node`).
    pub parent_name: String,
    /// Папка процесса MCP — полный путь, от ядра.
    pub cwd: String,
    /// Как клиент назвался в `initialize` (clientInfo.name, причёсанное).
    /// Единственное здесь, что пишет сам процесс, — поэтому это только
    /// подпись для человека, а не ключ доступа.
    pub client: String,
    /// Номер чата, с которым клиент запустил процесс MCP
    /// (`CLAUDE_CODE_HOST_SESSION_ID`, читает служба у ядра). Пусто —
    /// клиент его не ставит. Окружение задаёт запускающий, поэтому это
    /// примета, а не пропуск: работает только вместе с именем, папкой и
    /// мёртвым прежним процессом.
    pub session: String,
    /// Клиент за пусковой обёрткой (`disclaimer` приложения Claude) —
    /// только вместе с `signer`.
    pub root: Option<ProcId>,
    /// Чем подписан этот клиент — «издатель/программа», если подпись цела
    /// и издатель нам известен (codesign::agent_client). Пусто — не
    /// проверено. Со слов процесса сюда не попадает ничего.
    pub signer: String,
}

/// Конец `signer` у приложения Claude (codesign::AGENT_APPS).
const DESKTOP: &str = "/com.anthropic.claudefordesktop";

/// Подпись приложения Claude (а не Claude Code)?
pub fn is_app(signer: &str) -> bool {
    signer.ends_with(DESKTOP)
}

/// Процесс, которого не бывает: доступ выдан приложению или Claude Code
/// целиком, процесс MCP ещё не приходил (просьба пришла через обычный ssh).
pub const NO_PROC: ProcId = ProcId { pid: -1, start: 1 };

impl McpPeer {
    /// Клиент — приложение Claude: доступ общий на все его чаты.
    pub fn app(&self) -> bool {
        self.root.is_some() && is_app(&self.signer)
    }

    /// Папка чата — для журнала, когда доступ общий. У процессов самого
    /// приложения папки нет (`/`).
    pub fn chat(&self) -> &str {
        self.cwd.trim_end_matches('/').rsplit('/').next().unwrap_or("")
    }

    /// Имя агента для человека: «Claude Code · Project». Папка — из ядра,
    /// а не со слов процесса.
    pub fn who(&self) -> String {
        let dir = self.chat();
        let client = if self.client.is_empty() { crate::daemon::t2("ИИ-агент", "AI agent") } else { self.client.as_str() };
        let name = if dir.is_empty() { client.to_string() } else { format!("{client} · {dir}") };
        name.chars().take(80).collect()
    }
}

/// Причесать имя клиента из запроса: без управляющих и bidi-символов
/// (подмена текста в окне), без разделителя « · » (им служба приклеивает
/// папку), не длиннее 40 знаков. Старый MCP присылает только `agent`
/// («Клиент · папка») — берём часть до разделителя.
pub fn clean_client(client: Option<&str>, agent: Option<&str>) -> String {
    let raw = client
        .filter(|c| !c.trim().is_empty())
        .map(str::to_string)
        .or_else(|| agent.map(|a| a.split(" · ").next().unwrap_or("").to_string()))
        .unwrap_or_default();
    let s: String = raw
        .chars()
        .filter(|c| !c.is_control() && !matches!(*c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'))
        .collect::<String>()
        .replace('·', "-");
    s.trim().chars().take(40).collect()
}

/// Кем приходится процесс выданному доступу.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bind {
    /// Тот самый процесс (в том числе после exec в новую версию).
    Holder,
    Resume,
    /// Второй процесс MCP того же живого клиента: держит доступ вместе с
    /// первым, привязка не меняется.
    Sibling,
    Reconnect,
    /// Чужой для этого доступа: только обычный запрос с PIN.
    Stranger,
}

/// Решение по одному доступу.
///
/// * `bound` — кому доступ выдан (`None` — выдан без процесса: из окна по
///   имени или по просьбе, пришедшей через ssh-agent);
/// * `grant_who` — имя доступа;
/// * `me` — процесс текущего запроса;
/// * `holder_alive` — жив ли ещё процесс, которому доступ выдан;
/// * `root_alive` — живо ли приложение над ним (`McpPeer::root`).
pub fn judge(bound: Option<&McpPeer>, grant_who: &str, me: &McpPeer, holder_alive: bool, root_alive: bool) -> Bind {
    if let Some(b) = bound {
        if b.proc == me.proc {
            return Bind::Holder;
        }
        // Приложение Claude — один агент, как бы ни назвался его процесс.
        if b.app() && me.app() && b.signer == me.signer {
            return if b.root == me.root {
                if holder_alive { Bind::Sibling } else { Bind::Resume }
            } else if root_alive {
                // Запущен второй экземпляр приложения, а первый работает.
                Bind::Stranger
            } else {
                Bind::Resume
            };
        }
    }
    if grant_who != me.who() {
        return Bind::Stranger;
    }
    let Some(b) = bound else {
        return if me.signer.is_empty() { Bind::Reconnect } else { Bind::Resume };
    };
    if b.cwd != me.cwd {
        return Bind::Stranger;
    }
    let same_client = b.parent.is_some() && b.parent == me.parent;
    let same_chat = !b.session.is_empty() && b.session == me.session;
    let same_app = !b.signer.is_empty() && b.signer == me.signer;
    if same_client || (!holder_alive && (same_chat || same_app)) {
        Bind::Resume
    } else if same_app && b.root.is_some() && b.root == me.root {
        Bind::Sibling
    } else if !holder_alive {
        Bind::Reconnect
    } else {
        // Прежний процесс жив, а клиент другой: это ВТОРОЙ агент с тем же
        // именем в той же папке, а не переподключение.
        Bind::Stranger
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(pid: i32, start: u64, parent: i32, cwd: &str, client: &str) -> McpPeer {
        McpPeer {
            proc: ProcId { pid, start },
            parent: Some(ProcId { pid: parent, start: 7 }),
            parent_name: "claude".into(),
            cwd: cwd.into(),
            client: client.into(),
            session: String::new(),
            root: None,
            signer: String::new(),
        }
    }

    /// Процесс MCP приложения: над ним обёртка `launcher`, над ней — `root`.
    fn signed(pid: i32, launcher: i32, root: i32, signer: &str) -> McpPeer {
        McpPeer {
            root: Some(ProcId { pid: root, start: 7 }),
            signer: signer.into(),
            ..peer(pid, pid as u64, launcher, "/", "local-agent-mode-xfloat")
        }
    }

    #[test]
    fn claude_perezapushchen_dostup_molcha() {
        const APP: &str = "T/com.anthropic.claudefordesktop";
        let holder = signed(10, 5, 2, APP);
        let who = holder.who();
        // Приложение перезапущено: всё дерево новое, подпись та же.
        let again = signed(30, 29, 20, APP);
        assert_eq!(judge(Some(&holder), &who, &again, false, false), Bind::Resume);
        // Прежнее приложение ЖИВО, а это — другой экземпляр: чужой.
        assert_eq!(judge(Some(&holder), &who, &again, true, true), Bind::Stranger);
        for s in ["", "T/com.anthropic.claude-code"] {
            assert_eq!(judge(Some(&holder), &who, &signed(30, 29, 20, s), false, false), Bind::Reconnect, "{s}");
        }
        // У прежнего подпись не проверена — пустое с пустым не совпадает.
        let bare = signed(10, 5, 2, "");
        assert_eq!(judge(Some(&bare), &who, &signed(30, 29, 20, ""), false, false), Bind::Reconnect);
        // Имя и папка приложению не важны: оно — один агент.
        let mut other = again.clone();
        other.cwd = "/p/Project".into();
        other.client = "Claude Code".into();
        assert_eq!(judge(Some(&holder), &who, &other, false, false), Bind::Resume);
        // Claude Code в терминале — не приложение: имя и папка важны.
        const CODE: &str = "T/com.anthropic.claude-code";
        let term = signed(10, 5, 2, CODE);
        let mut next = signed(30, 29, 20, CODE);
        assert_eq!(judge(Some(&term), &term.who(), &next, false, false), Bind::Resume);
        next.cwd = "/tmp".into();
        assert_eq!(judge(Some(&term), &term.who(), &next, false, false), Bind::Stranger);
    }

    #[test]
    fn prilozhenie_claude_odin_agent() {
        const APP: &str = "T/com.anthropic.claudefordesktop";
        let holder = signed(10, 5, 2, APP);
        let mut chat = signed(40, 39, 2, APP);
        chat.cwd = "/p/OpsPortal".into();
        chat.client = "Claude Code".into();
        // Имя доступа — любое: чат того же живого приложения.
        assert_eq!(judge(Some(&holder), "x", &chat, true, true), Bind::Sibling);
        // Чат, которому выдали, закрыт — доступ остаётся у приложения.
        assert_eq!(judge(Some(&holder), "x", &chat, false, true), Bind::Resume);
        // Второй экземпляр приложения при живом первом — чужой.
        let mut second = chat.clone();
        second.root = Some(ProcId { pid: 77, start: 7 });
        assert_eq!(judge(Some(&holder), &second.who(), &second, false, true), Bind::Stranger);
        // Назвался так же, но подписи нет (или это Claude Code из
        // терминала) — чужой.
        for s in ["", "T/com.anthropic.claude-code", "T/com.evil.claudefordesktop"] {
            let mut fake = chat.clone();
            fake.signer = s.into();
            assert_eq!(judge(Some(&holder), "x", &fake, true, true), Bind::Stranger, "{s}");
        }
        // Просьба пришла через обычный ssh: процесса MCP ещё не было.
        let asked = McpPeer { proc: NO_PROC, parent: None, ..holder.clone() };
        assert_eq!(judge(Some(&asked), "x", &chat, false, true), Bind::Resume);
    }

    /// Доступ выдан по имени: подписанному Claude — сразу, прочим — вопрос.
    #[test]
    fn vydan_po_imeni() {
        let me = signed(10, 5, 2, "T/com.anthropic.claude-code");
        assert_eq!(judge(None, &me.who(), &me, false, false), Bind::Resume);
        assert_eq!(judge(None, "другое имя", &me, false, false), Bind::Stranger);
        let bare = signed(10, 5, 2, "");
        assert_eq!(judge(None, &bare.who(), &bare, false, false), Bind::Reconnect);
    }

    #[test]
    fn vtoroy_protsess_togo_zhe_prilozheniya() {
        const APP: &str = "T/com.anthropic.claudefordesktop";
        let holder = signed(10, 5, 2, APP);
        // Своя обёртка, то же живое приложение.
        assert_eq!(judge(Some(&holder), &holder.who(), &signed(11, 6, 2, APP), true, true), Bind::Sibling);
        // Без проверенной подписи — чужой, пока первый жив.
        assert_eq!(judge(Some(&holder), &holder.who(), &signed(11, 6, 2, ""), true, true), Bind::Stranger);
    }

    #[test]
    fn imya_iz_papki_yadra() {
        let p = peer(10, 1, 5, "/Users/user/projects/Project", "Claude Code");
        assert_eq!(p.who(), "Claude Code · Project");
        let p = peer(10, 1, 5, "/Users/user/projects/Project/", "");
        assert!(p.who().ends_with(" · Project"), "без имени клиента — общее слово и папка");
        let p = peer(10, 1, 5, "", "Codex");
        assert_eq!(p.who(), "Codex");
    }

    #[test]
    fn imya_klienta_prichesano() {
        assert_eq!(clean_client(Some("Claude Code"), None), "Claude Code");
        assert_eq!(clean_client(None, Some("Claude Code · Project")), "Claude Code");
        assert_eq!(clean_client(Some(""), Some("Codex · x")), "Codex");
        assert_eq!(clean_client(Some("a\u{202e}b\nc"), None), "abc");
        assert_eq!(clean_client(Some("X · Y"), None), "X - Y", "разделитель папки — только у службы");
        assert_eq!(clean_client(Some(&"я".repeat(100)), None).chars().count(), 40);
        assert_eq!(clean_client(None, None), "");
    }

    #[test]
    fn tot_zhe_protsess_i_posle_exec() {
        let holder = peer(10, 100, 5, "/p/Project", "Claude Code");
        // exec в новую версию: номер и время запуска те же.
        let after_exec = holder.clone();
        assert_eq!(judge(Some(&holder), &holder.who(), &after_exec, true, true), Bind::Holder);
        // Даже если имя клиента в новом процессе иное — процесс тот же.
        let mut renamed = holder.clone();
        renamed.client = "Другое".into();
        assert_eq!(judge(Some(&holder), &holder.who(), &renamed, true, true), Bind::Holder);
    }

    #[test]
    fn samozvanets_ne_poluchaet_chuzhoy_dostup() {
        let holder = peer(10, 100, 5, "/p/Project", "Claude Code");
        // Другой агент назвался тем же именем из той же папки, но
        // прежний процесс жив и клиент (родитель) другой.
        let thief = peer(20, 200, 6, "/p/Project", "Claude Code");
        assert_eq!(judge(Some(&holder), &holder.who(), &thief, true, true), Bind::Stranger);
        // Другая папка с тем же последним именем — чужой даже при мёртвом.
        let other_dir = peer(20, 200, 5, "/tmp/Project", "Claude Code");
        assert_eq!(judge(Some(&holder), &holder.who(), &other_dir, false, false), Bind::Stranger);
        // Другое имя — чужой.
        let codex = peer(20, 200, 5, "/p/Project", "Codex");
        assert_eq!(judge(Some(&holder), &holder.who(), &codex, false, false), Bind::Stranger);
        // Номер тот же, а время запуска другое — это НОВЫЙ процесс.
        let reused = peer(10, 999, 6, "/p/Project", "Claude Code");
        assert_eq!(judge(Some(&holder), &holder.who(), &reused, true, true), Bind::Stranger);
    }

    #[test]
    fn perepodklyuchenie_tolko_s_da_vladeltsa() {
        let holder = peer(10, 100, 5, "/p/Project", "Claude Code");
        // Клиент перезапустил сервер MCP: тот же родитель — тот же чат,
        // доступ переходит молча.
        let restarted = peer(11, 150, 5, "/p/Project", "Claude Code");
        assert_eq!(judge(Some(&holder), &holder.who(), &restarted, true, true), Bind::Resume);
        // Claude Code перезапущен целиком: родитель новый, прежний процесс умер.
        let new_session = peer(30, 300, 9, "/p/Project", "Claude Code");
        assert_eq!(judge(Some(&holder), &holder.who(), &new_session, false, false), Bind::Reconnect);
        // Доступ выдан без процесса (по имени) — тоже только с «да».
        assert_eq!(judge(None, &holder.who(), &new_session, false, false), Bind::Reconnect);
        assert_eq!(judge(None, "Codex · x", &new_session, false, false), Bind::Stranger);
    }

    #[test]
    fn tot_zhe_chat_posle_perezapuska() {
        let mut holder = peer(10, 100, 5, "/p/Project", "Claude Code");
        holder.session = "local_abc".into();
        // Claude Code перезапущен: родитель новый, прежний процесс умер,
        // номер чата тот же — молча.
        let mut again = peer(30, 300, 9, "/p/Project", "Claude Code");
        again.session = "local_abc".into();
        assert_eq!(judge(Some(&holder), &holder.who(), &again, false, false), Bind::Resume);
        // Номер чата тот же, но прежний процесс ЖИВ и клиент другой —
        // это второй процесс, не переподключение.
        assert_eq!(judge(Some(&holder), &holder.who(), &again, true, true), Bind::Stranger);
        let mut other = again.clone();
        other.session = "local_xyz".into();
        assert_eq!(judge(Some(&holder), &holder.who(), &other, false, false), Bind::Reconnect);
        // Номера чата нет ни там, ни там — тоже с «да».
        let mut bare = again.clone();
        bare.session.clear();
        let mut h2 = holder.clone();
        h2.session.clear();
        assert_eq!(judge(Some(&h2), &h2.who(), &bare, false, false), Bind::Reconnect);
        // Другая папка — чужой даже с тем же номером чата.
        let mut elsewhere = peer(31, 301, 9, "/tmp/Project", "Claude Code");
        elsewhere.session = "local_abc".into();
        assert_eq!(judge(Some(&holder), &holder.who(), &elsewhere, false, false), Bind::Stranger);
    }
}
