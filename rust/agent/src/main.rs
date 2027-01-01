//! xFloat — аппаратный агент секретов.
//!
//! С PIV говорим напрямую по PC/SC (крейт `yubikey`), а не через PKCS#11:
//! на macOS это снимает зависимость от вендорского модуля, которого в
//! системе по умолчанию нет.
mod aibind;
mod audit;
mod autotype;
mod authkeys;
mod backup;
mod browser;
mod bundle;
mod card;
mod clip;
mod codesign;
mod daemon;
mod device;
mod errcode;
mod gate;
// Сторож двуязычности службы: только тест, в сборку не идёт.
#[cfg(test)]
mod i18n_debt;
mod gitsync;
mod google;
mod google_api;
mod harden;
mod logts;
mod linpeer;
mod harden_ssh;
mod launchd;
mod mail;
mod mail_ews;
mod mail_html;
mod mail_org;
mod mcp;
mod mcp_install;
mod nmhost;
mod openexport;
mod os_login;
mod pass;
mod passkeys;
mod people;
mod peer;
mod perms;
mod plat;
mod playbooks;
mod presence;
mod procinfo;
mod provision;
mod pwhealth;
mod pwlife;
mod readiness;
mod remind;
mod recovery;
mod release_sig;
mod rtcard;
mod rthelper;
mod rutoken;
mod share;
mod share_send;
mod ssh;
mod sshkey;
mod people_keys;
mod telegram;
mod tg_bot;
mod tg_files;
mod tg_fmt;
mod tg_user;
mod tokcheck;
mod token;
mod totp;
mod update;
mod vault;
mod webauthn;
mod winpeer;
mod wrap;

use anyhow::{bail, Context, Result};

/// unix-секунды → «дд.мм чч:мм» локального пояса, без внешних крейтов:
/// журналу хватает минутной точности, а chrono ради неё — лишний груз.
fn chrono_like(ts: u64) -> String {
    if ts == 0 {
        return "—".into();
    }
    local_stamp(ts)
}

#[cfg(unix)]
fn local_stamp(ts: u64) -> String {
    let t = ts as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&t, &mut tm) };
    format!(
        "{:02}.{:02} {:02}:{:02}",
        tm.tm_mday,
        tm.tm_mon + 1,
        tm.tm_hour,
        tm.tm_min
    )
}

/// Windows: без часового пояса — журналу пока хватает UTC, так и
/// подписываем, чтобы время не читали как местное.
#[cfg(windows)]
fn local_stamp(ts: u64) -> String {
    let days = (ts / 86400) as i64;
    let (h, m) = ((ts % 86400) / 3600, (ts % 3600) / 60);
    // Дни от 1970-01-01 → число и месяц (алгоритм Хиннанта).
    let z = days + 719_468;
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{d:02}.{mo:02} {h:02}:{m:02} UTC")
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Помощник `Match exec` из блока xFloat в ~/.ssh/config: ssh зовёт
    // его перед КАЖДЫМ подключением на этом компьютере. Секретов он не
    // видит, поэтому — до замыкания памяти и прочей подготовки: быстрый
    // выход, ни строки в stdout. Код выхода — ответ для ssh.
    #[cfg(unix)]
    if args.first().map(String::as_str) == Some("ssh-route") {
        std::process::exit(mcp::route_cli(&args[1..]));
    }
    // Процессы с вендорской библиотекой Рутокена память не замыкают.
    // mlockall(MCL_FUTURE) закрепляет и всё, что библиотека заведёт
    // потом: её потоки, стеки, арены malloc, — и на Linux такой процесс
    // упирается в RLIMIT_MEMLOCK и падает посреди разблокировки (на маке
    // замок не включается вовсе, поэтому живая проверка там молчала).
    // Помощник держит DEK доли секунды, Vault у него не бывает — цена
    // меньше, чем у токена, который не открывается.
    let vendor = matches!(args.first().map(String::as_str), Some("rt-helper" | "rutoken"));
    let hard = harden::apply(!vendor);
    let machine = match args.first().map(String::as_str) {
        Some("rt-helper") => true,
        // MCP-сервер: stdout — JSON-RPC целиком.
        Some("mcp") => true,
        Some("rutoken") => args.iter().any(|a| a == "--json"),
        _ => false,
    };
    // Служба: время в каждой строке её журнала — до первой же строки.
    if args.first().map(String::as_str) == Some("daemon") {
        logts::install();
    }
    if !machine {
        hard.report();
    }
    // Браузер запускает нас как мост native messaging и аргументы выбирает
    // сам — до разбора команд. Свои команды на такие аргументы не похожи.
    if nmhost::spawned_by_browser(&args) {
        return nmhost::run(&args);
    }
    match args.first().map(String::as_str).unwrap_or("probe") {
        // Серийник аргументом: `agent probe 12345678`. Раньше он молча
        // игнорировался, и при двух ключах в портах команда отвечала
        // «выберите основной», хотя человек его только что и назвал.
        "probe" => {
            if let Some(serial) = args.get(1) {
                if serial.parse::<u32>().is_ok() {
                    // SAFETY: однопоточно, до старта чего-либо ещё.
                    unsafe { std::env::set_var("AGENT_SERIAL", serial) };
                } else {
                    bail!("серийник — число: agent probe [СЕРИЙНИК]");
                }
            }
            token::probe()
        }
        "daemon" => {
            let extra = args
                .iter()
                .position(|a| a == "--extra-socket")
                .and_then(|i| args.get(i + 1))
                .map(std::path::PathBuf::from);
            daemon::run(args.iter().any(|a| a == "--allow-forwarded-sign"), extra)
        }
        // Помощник Рутокена. Запускает его демон, сам собой человек не
        // пользуется: в stdout протокол, а не текст. Живёт ровно столько,
        // сколько живёт разблокировка (см. rthelper.rs).
        "rt-helper" => rthelper::run(),
        // MCP-сервер для Claude и других ИИ-клиентов (см. mcp.rs):
        // `claude mcp add xfloat -- <agent> mcp`.
        "mcp" => mcp::run(),
        "mcp-install" => {
            println!("{}", mcp_install::run(args.iter().any(|a| a == "--gui"))?);
            Ok(())
        }
        // Полный экспорт волта под 24-словной фразой (все секреты) и приём
        // его. Работают через службу (волт должен быть открыт). Фраза
        // вводится ВИДИМО (её пишут на бумагу) или из AGENT_PHRASE.
        "vault-export" | "vault-import" => {
            let cmd = args.first().map(String::as_str).unwrap_or("");
            let path = args.get(1).context("нужен путь: agent vault-export|vault-import ФАЙЛ")?;
            let phrase = match std::env::var("AGENT_PHRASE") {
                Ok(p) => p,
                Err(_) => {
                    use std::io::Write as _;
                    print!("Резервная фраза (24 слова): ");
                    std::io::stdout().flush().ok();
                    let mut s = String::new();
                    std::io::stdin().read_line(&mut s)?;
                    s.trim().to_string()
                }
            };
            let action = if cmd == "vault-export" { "vault_export_full" } else { "vault_import_full" };
            let r = daemon::call(serde_json::json!({"action": action, "path": path, "phrase": phrase}))?;
            if r.get("ok") == Some(&serde_json::Value::Bool(true)) {
                if cmd == "vault-export" {
                    println!("✓ Экспортировано записей: {} → {path}", r.get("records").and_then(|v| v.as_u64()).unwrap_or(0));
                } else {
                    println!("✓ Импортировано: добавлено {}, пропущено {} (уже были)",
                        r.get("added").and_then(|v| v.as_u64()).unwrap_or(0),
                        r.get("skipped").and_then(|v| v.as_u64()).unwrap_or(0));
                }
                Ok(())
            } else {
                bail!("{}", r.get("error").and_then(|v| v.as_str()).unwrap_or("не удалось"))
            }
        }
        // Какие кривые ECDH карта выдерживает НА САМОМ ДЕЛЕ. Ключ в 9D
        // перезаписывается, поэтому серийник обязателен.
        "ecdh-probe" => match args.get(1).and_then(|s| s.parse::<u32>().ok()) {
            Some(sn) => provision::ecdh_probe(sn),
            None => bail!("нужен серийник: agent ecdh-probe СЕРИЙНИК (ключ в 9D будет перезаписан)"),
        },
        // Усилить обёртку ключа Vault до потолка железки.
        "upgrade-wrap" => {
            let pin = harden::ask_pin("PIN: ")?;
            provision::upgrade_wrap(&pin).map(|_| ())
        }
        // Проверка автоввода БЕЗ Vault: печатает то, что дали, туда,
        // где через четыре секунды окажется курсор. Нужна затем же, зачем
        // `qr-check`, — увидеть механизм своими глазами, не заводя ради
        // этого запись с секретом.
        "autotype-check" => {
            match crate::autotype::check(true) {
                Err(b) => bail!("{}", b.why()),
                Ok(()) => println!("разрешение есть, защиты ввода нет"),
            }
            let words: Vec<&String> =
                args.iter().skip(1).filter(|a| !a.starts_with("--")).collect();
            let (first, second) = match words.as_slice() {
                [] => {
                    println!("что напечатать: agent autotype-check ТЕКСТ [ВТОРОЕ_ПОЛЕ] [--enter] [--now]");
                    return Ok(());
                }
                [one] => (*one, None),
                [one, two, ..] => (*one, Some(*two)),
            };
            // `--now` — для стенда, который сам вывел мишень вперёд и
            // сам её проверил. Отсчёт там не защита, а дыра: за четыре
            // секунды впереди может оказаться чужое окно, и печать уедет
            // в него. Так у меня и уехало — дважды.
            if !args.iter().any(|a| a == "--now") {
                println!("ставьте курсор в поле — печатаю через 4 с");
                std::thread::sleep(std::time::Duration::from_secs(4));
            }
            crate::autotype::type_text(first)?;
            // Два слова — это проверка формы входа целиком: логин, Tab,
            // пароль. Тем же путём, что ходит `autotype` в службе.
            if let Some(two) = second {
                crate::autotype::tab()?;
                crate::autotype::type_text(two)?;
            }
            if args.iter().any(|a| a == "--enter") {
                crate::autotype::enter()?;
            }
            Ok(())
        }
        // Сверка обновления для помощника установки (от root): подпись
        // манифеста ключом из сборки, версия новее нашей, сумма файла.
        "verify-update" => release_sig::cli_verify(&args[1..]),
        "install-daemon" => launchd::install(args.iter().any(|a| a == "--allow-forwarded-sign")),
        "uninstall-daemon" => launchd::uninstall(),
        "install-browser" => browser::install(args.get(1).map(String::as_str).unwrap_or("all")),
        "uninstall-browser" => browser::uninstall(),
        // Мост руками — для проверки протокола без браузера.
        "native-host" => nmhost::run(&args[1..]),
        "doctor" => perms::doctor(hard.mlock),
        // Готовность рабочего места. Работает БЕЗ демона — этим и ценна:
        // на чистой машине приложению больше не во что упереться, оно
        // запускает нас подпроцессом и получает список того, что осталось.
        "readiness" => {
            let rep = readiness::scan(None, None);
            if args.iter().any(|a| a == "--json") {
                println!("{}", rep.to_json());
            } else {
                readiness::print(&rep);
            }
            Ok(())
        }
        "perms" => {
            perms::open_pane(args.get(1).map(String::as_str).unwrap_or(""))?;
            Ok(())
        }
        "ask" => {
            // Клиент для проверок: agent ask '{"action":"status"}'
            let raw = args.get(1).cloned().unwrap_or_else(|| r#"{"action":"status"}"#.into());
            let req: serde_json::Value = serde_json::from_str(&raw)?;
            println!("{}", daemon::call(req)?);
            Ok(())
        }
        "selftest" => selftest(),
        // Фаза 7: разведка Рутокена/KazToken по PKCS#11 (только чтение).
        "rutoken" => match args.get(1).map(String::as_str) {
            // Машинный ответ для интерфейса. Демон зовёт эту команду
            // ОТДЕЛЬНЫМ процессом: вендорская библиотека — чужой код, и
            // в адресном пространстве, где живут ключи Vault, ему не место.
            Some("--json") => rutoken::probe_json(),
            // Замер Vault на живом токене (шаг 3 плана): пишет свои
            // CKO_DATA до отказа и убирает за собой. PIN Рутокена — свой,
            // в PIN-путь YubiKey не подмешивается.
            Some("spike") => {
                let slot = args.get(2).map(String::as_str);
                let pin = harden::ask_pin("PIN Рутокена: ")?;
                rutoken::spike(&pin, slot)
            }
            // Шаг 2 плана: завести на токене ключ-обёртку (RSA-2048,
            // приватная часть не извлекается) и доказать механизм —
            // обернуть 32 байта и развернуть обратно, плюс убедиться,
            // что испорченный шифротекст отвергается. Vault не трогаем:
            // сперва механизм на железе, потом интеграция.
            Some("wrap-test") => {
                let slot = args.get(2).map(String::as_str);
                let pin = harden::ask_pin("PIN Рутокена: ")?;
                rutoken::wrap_selftest(&pin, slot)
            }
            // Круг по VAULT на токене: обёртки DEK, запись Vault,
            // чтение обратно, разворот DEK, уборка. Доказывает носитель
            // целиком — до того, как на него ляжет настоящий Vault.
            Some("vault-test") => {
                let slot = args.get(2).map(String::as_str);
                let pin = harden::ask_pin("PIN Рутокена: ")?;
                rutoken::vault_selftest(&pin, slot)
            }
            // Завести Vault на токене — то же, что provision для
            // ключа. Зеркало на борту по умолчанию, «--wrap-only» —
            // профиль «только обёртка» (запись идёт 3 КБ/с, и на
            // большом Vault это заметно человеку).
            Some("init") => {
                let slot = args.iter().skip(2).find(|a| !a.starts_with("--")).map(String::as_str);
                let pin = harden::ask_pin("PIN Рутокена: ")?;
                provision::provision_rt(
                    slot,
                    &pin,
                    !args.iter().any(|a| a == "--wrap-only"),
                    args.iter().any(|a| a == "--force"),
                )
                .map(|_| ())
            }
            // Что железка умеет на самом деле: механизмы и длины ключей.
            // Только чтение, PIN не нужен.
            Some("mechs") => rutoken::mechanisms(args.get(2).map(String::as_str)),
            // Спайк ГОСТ-VKO: доказать на железе, что согласование ключа
            // работает и секрет извлекается. Свои объекты убирает.
            Some("vko-test") => {
                let slot = args.get(2).map(String::as_str);
                let pin = harden::ask_pin("PIN Рутокена: ")?;
                rutoken::vko_selftest(&pin, slot)
            }
            // Снять с токена НАШЕ Vault целиком — отправная точка
            // выдачи токена человеку. Чужие объекты не трогаем.
            Some("wipe") => {
                let slot = args.get(2).map(String::as_str);
                let pin = harden::ask_pin("PIN Рутокена: ")?;
                rutoken::wipe_vault(&pin, slot)
            }
            // Снять свои объекты, если замер прервали на полпути.
            Some("clean") => {
                let slot = args.get(2).map(String::as_str);
                let pin = harden::ask_pin("PIN Рутокена: ")?;
                rutoken::clean(&pin, slot)
            }
            _ => rutoken::probe(),
        },
        // Инвентарь passkey с токена. Без аргумента — сводка (PIN не
        // нужен); с PIN FIDO2 (он отдельный от PIV) — полный список.
        // Разведчик passkey для СЛУЖБЫ: печатает JSON и выходит.
        // Отдельный процесс нарочно — hidapi на части Apple Silicon
        // роняет процесс аппаратной ловушкой, и служба не должна падать
        // вместе с ним (см. passkeys::probe_json).
        "passkeys-probe" => {
            println!("{}", passkeys::probe_json());
            Ok(())
        }
        "passkeys" => {
            if args.get(1).map(String::as_str) == Some("assert") {
                let rpid = args.get(2).map(String::as_str).unwrap_or("");
                if rpid.is_empty() {
                    bail!("нужно: agent passkeys assert <rpid> — например, github.com");
                }
                let pin = harden::ask_pin("PIN FIDO2: ")?;
                return passkeys::assert_rp(rpid, pin.trim());
            }
            passkeys::info()?;
            // Нет терминала или пустой ввод — сводки достаточно.
            match harden::ask_pin("PIN FIDO2 (Enter — только сводка): ") {
                Ok(pin) if !pin.trim().is_empty() => passkeys::list(pin.trim()),
                _ => Ok(()),
            }
        }
        // Аудит: последние события (что/когда/кому выдавалось). Чтение
        // требует разблокировки — имена записей тоже сведения о Vault.
        "audit" => {
            let n = args.get(1).and_then(|a| a.parse::<u64>().ok()).unwrap_or(30);
            let r = daemon::call(serde_json::json!({"action": "audit", "n": n}))?;
            if r["ok"] != true {
                bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
            }
            let events = r["events"].as_array().cloned().unwrap_or_default();
            if events.is_empty() {
                println!("журнал пуст");
            }
            for e in events {
                let ts = e["ts"].as_u64().unwrap_or(0);
                println!(
                    "{}  {:<14} {:<24} {} {}",
                    chrono_like(ts),
                    e["ev"].as_str().unwrap_or("?"),
                    e["target"].as_str().unwrap_or(""),
                    e["client"].as_str().unwrap_or(""),
                    if e["ok"] == true { "" } else { "· ОТКАЗ" },
                );
            }
            Ok(())
        }
        // Второй канал (Telegram): уведомления и подтверждение критичных
        // выдач. Токен бота — обычная запись Vault.
        "telegram" => {
            match args.get(1).map(String::as_str) {
                Some("setup") => {
                    let (Some(chat), Some(rec)) = (args.get(2), args.get(3)) else {
                        bail!("нужно: agent telegram setup CHAT_ID ЗАПИСЬ-С-ТОКЕНОМ [--notify crit|all|off] [--confirm]");
                    };
                    let notify = args.iter().position(|a| a == "--notify")
                        .and_then(|i| args.get(i + 1)).cloned()
                        .unwrap_or_else(|| "crit".into());
                    let r = daemon::call(serde_json::json!({
                        "action": "telegram_config", "chat_id": chat,
                        "token_record": rec, "notify": notify,
                        "confirm_crit": args.iter().any(|a| a == "--confirm"),
                    }))?;
                    if r["ok"] != true {
                        bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
                    }
                    println!("сохранено; проверка: agent telegram test");
                }
                Some("test") => {
                    let r = daemon::call(serde_json::json!({"action": "telegram_test"}))?;
                    if r["ok"] != true {
                        bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
                    }
                    println!("отправлено — проверьте чат с ботом");
                }
                Some("show") | None => {
                    let r = daemon::call(serde_json::json!({"action": "telegram_config"}))?;
                    println!(
                        "chat_id: {} · запись с токеном: {} · уведомления: {} · подтверждение критичных: {}",
                        r["chat_id"].as_str().unwrap_or(""),
                        r["token_record"].as_str().unwrap_or(""),
                        r["notify"].as_str().unwrap_or("off"),
                        if r["confirm_crit"] == true { "да" } else { "нет" },
                    );
                }
                Some(x) => bail!("agent telegram [setup …|test|show], не «{x}»"),
            }
            Ok(())
        }
        // Резервный ключ. Всё через демона: DEK разворачивает его живая
        // сессия, второй PC/SC-виток к основному ключу не нужен.
        // Белый список клиентов сокета по cdhash (без Apple Developer ID).
        // Порядок: открыть приложение и/или сделать любой `agent ask`,
        // затем `agent trust seen` (доверить виденных), затем `agent trust
        // on`. Аварийно выключить: удалить trust.json в каталоге демона.
        // Обновления: посмотреть состояние и спросить сервер.
        "update" => {
            let force = args.get(1).map(String::as_str) == Some("check");
            let r = daemon::call(serde_json::json!({
                "action": if force { "update_check" } else { "update" }
            }))?;
            if r["ok"] != true {
                bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
            }
            let u = &r["update"];
            println!("установлено: {}", u["current"].as_str().unwrap_or("?"));
            if u["available"] == true {
                println!("вышло:       {}", u["tag"].as_str().unwrap_or("?"));
                println!("страница:    {}", u["url"].as_str().unwrap_or(""));
                let notes = u["notes"].as_str().unwrap_or("");
                if !notes.is_empty() {
                    println!("\nчто изменилось:");
                    for line in notes.lines().take(20) {
                        println!("  {line}");
                    }
                }
            } else if u["checked"].as_i64().unwrap_or(0) == 0 {
                println!("ещё не проверяли: agent update check");
            } else {
                println!("это последняя версия");
            }
            Ok(())
        }
        "trust" => {
            let op = args.get(1).map(String::as_str).unwrap_or("list");
            let action = match op {
                "list" => "list",
                // Доверять поимённо. Пачкой — только с явным --all: одной
                // кнопкой в список однажды попал посторонний клиент,
                // стучавшийся ради проверки.
                "allow" => "allow",
                "seen" if args.get(2).map(String::as_str) == Some("--all") => "trust_seen",
                "seen" => bail!(
                    "agent trust allow CDHASH — доверять одному (хеши целиком видны в `agent trust list`)\n\
                     agent trust seen --all — доверять ВСЕМ, кто стучался с запуска демона: среди них может \
                     оказаться чужой"
                ),
                "on" => "enforce",
                "off" => "off",
                "forget" => "forget",
                // Доверие по TeamID подписи: переживает обновления бинаря.
                "team" => "team",
                _ => bail!("agent trust [list|allow CDHASH|seen --all|on|off|forget CDHASH|team TEAMID [МЕТКА]]"),
            };
            let mut req = serde_json::json!({"action": "trust", "op": action});
            if op == "forget" || op == "allow" {
                req["cdhash"] = serde_json::json!(args.get(2).cloned().unwrap_or_default());
            }
            if op == "team" {
                req["team"] = serde_json::json!(args.get(2).cloned().unwrap_or_default());
                if let Some(l) = args.get(3) {
                    req["label"] = serde_json::json!(l);
                }
            }
            let r = daemon::call(req)?;
            if r["ok"] != true {
                bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
            }
            if op == "list" {
                println!("режим: {}", if r["enforce"] == true { "ENFORCE (чужие отклоняются)" } else { "off (только журнал)" });
                if let Some(a) = r.get("allow").and_then(|v| v.as_object()) {
                    println!("доверенные ({}):", a.len());
                    // Хеш печатаем ЦЕЛИКОМ: `trust forget` требует полный,
                    // и с обрезанным до 16 знаков убрать увиденное было
                    // нельзя — приходилось лезть в trust.json руками.
                    for (h, l) in a { println!("  {h} · {}", l.as_str().unwrap_or("")); }
                }
                if let Some(sn) = r.get("seen").and_then(|v| v.as_object()) {
                    println!("виденные с последнего старта ({}):", sn.len());
                    for (h, l) in sn { println!("  {h} · {}", l.as_str().unwrap_or("")); }
                }
            } else {
                println!("готово");
            }
            Ok(())
        }
        // Выдача ключа человеку начинается со сброса: текущий PIN
        // неизвестен, а угадывать его нельзя — три ошибки запирают ключ.
        "wipe-key" => {
            let serial = args.get(1).cloned().unwrap_or_default();
            if serial.parse::<u32>().is_err() {
                bail!("нужен серийник: agent wipe-key СЕРИЙНИК --yes");
            }
            if !args.iter().any(|a| a == "--yes") {
                bail!(
                    "СТИРАЕТ ВСЁ на ключе {serial}: ключи слотов (SSH, вход в ОС), \n\
                     сертификаты и Vault. Vault уцелеет только там, где он есть ещё \n\
                     (резервный ключ, копия под резервным кодом).\n\
                     Пути назад нет. Повторите с --yes, если согласны."
                );
            }
            let r = daemon::call(serde_json::json!({
                "action": "wipe_key", "serial": serial, "confirm": true,
            }))?;
            if r["ok"] != true {
                bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
            }
            println!("ключ {serial} сброшен к заводскому состоянию");
            println!("  было Vault: {}", if r["had_vault"] == true { "да" } else { "нет" });
            if let Some(s) = r["had_slots"].as_array() {
                for x in s {
                    println!("  стёрт слот: {}", x.as_str().unwrap_or("?"));
                }
            }
            println!("  теперь: PIN 123456, PUK 12345678, management заводской");
            Ok(())
        }
        "backup-list" => {
            let r = daemon::call(serde_json::json!({"action": "backup_targets"}))?;
            let Some(cards) = r.get("cards").and_then(|c| c.as_array()) else {
                bail!("{}", r.get("error").and_then(|e| e.as_str()).unwrap_or("служба не ответила"));
            };
            for c in cards {
                println!(
                    "  {} · прошивка {} · {}{}",
                    c["serial"].as_str().unwrap_or("?"),
                    c["fw"].as_str().unwrap_or("?"),
                    if c["has_vault"] == true { "Vault есть" } else { "пустой" },
                    if c["current"] == true { " · ЭТОТ разблокирован" } else { "" },
                );
            }
            Ok(())
        }
        "backup-key" => {
            let serial = args.get(1).cloned().unwrap_or_default();
            if serial.parse::<u32>().is_err() {
                bail!("нужен серийник второго ключа: agent backup-key СЕРИЙНИК [--wrap-only] [--touch] [--force]");
            }
            let r = daemon::call(serde_json::json!({
                "action": "add_backup_key", "serial": serial,
                "mirror": !args.iter().any(|a| a == "--wrap-only"),
                "touch": args.iter().any(|a| a == "--touch"),
                "force": args.iter().any(|a| a == "--force"),
            }))?;
            if r["ok"] == true {
                println!(
                    "резервный ключ {} готов · {}",
                    r["serial"].as_str().unwrap_or("?"),
                    if r["mirror"] == true {
                        format!("зеркало, {} чанк(ов)", r["chunks"])
                    } else {
                        "только обёртка — на борту нечего читать".into()
                    }
                );
                println!("проверьте его: agent backup-verify {serial}");
            } else {
                bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
            }
            Ok(())
        }
        "backup-verify" => {
            let serial = args.get(1).cloned().unwrap_or_default();
            if serial.parse::<u32>().is_err() {
                bail!("нужен серийник: agent backup-verify СЕРИЙНИК");
            }
            let pin = harden::ask_pin("PIN второго ключа: ")?;
            let r = daemon::call(serde_json::json!({
                "action": "verify_backup", "serial": serial, "pin": &*pin,
            }))?;
            if r["ok"] == true {
                println!(
                    "резерв рабочий: {} записей · {}",
                    r["records"],
                    if r["mirror"] == true { "зеркало на борту" } else { "обёртка + копия вне ключа" }
                );
            } else {
                bail!("{}", r["error"].as_str().unwrap_or("проверка не прошла"));
            }
            Ok(())
        }
        // Перенос рабочего места: Vault + плейбуки + журнал + настройки
        // одним файлом под обычным DEK. Открывается только машиной, где
        // вставлен ключ той же семьи.
        "export" | "import" => {
            let cmd = args[0].clone();
            let path = args.get(1).cloned().unwrap_or_default();
            if path.is_empty() {
                bail!("нужно: agent {cmd} ФАЙЛ{}", if cmd == "import" { " [--settings]" } else { "" });
            }
            // Демон живёт с другим cwd — путь абсолютизируем здесь.
            let abs = std::env::current_dir()
                .map(|d| d.join(&path))
                .unwrap_or_else(|_| std::path::PathBuf::from(&path));
            let abs = abs.to_string_lossy().to_string();
            if cmd == "export" {
                let r = daemon::call(serde_json::json!({"action": "export_bundle", "path": abs}))?;
                if r["ok"] != true {
                    bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
                }
                println!(
                    "перенос собран: {} записей · {} плейбуков · {} строк журнала · настройки: {} · {} байт",
                    r["records"], r["playbooks"], r["runs"],
                    if r["settings"] == true { "да" } else { "нет" }, r["bytes"]
                );
                println!("на новой машине: agent import ФАЙЛ (ключ должен быть вставлен)");
            } else {
                let mut req = serde_json::json!({
                    "action": "import_bundle", "path": abs,
                    "settings": args.iter().any(|a| a == "--settings"),
                });
                let mut r = daemon::call(req.clone())?;
                if r["need"] == "pin" {
                    let pin = harden::ask_pin("PIN: ")?;
                    req["pin"] = serde_json::json!(&*pin);
                    r = daemon::call(req)?;
                }
                if r["ok"] != true {
                    bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
                }
                println!(
                    "перенос применён (с {} ): {} записей · взято из переноса: {}",
                    r["from_host"].as_str().unwrap_or("?"), r["records"], r["took_theirs"]
                );
                println!(
                    "плейбуки: +{} новых, {} обновлено · журнал: +{} строк · настройки: {}",
                    r["playbooks_added"], r["playbooks_updated"], r["runs_added"],
                    if r["settings_written"] == true { "записаны" } else { "не тронуты" }
                );
                if let Some(c) = r.get("conflicts").and_then(|c| c.as_array()) {
                    if !c.is_empty() {
                        println!("КОНФЛИКТЫ (в Vault наш вариант; решить: agent ask '{{\"action\":\"sync_resolve\",\"name\":\"…\",\"take\":\"theirs\"}}'):");
                        for n in c {
                            println!("  {}", n.as_str().unwrap_or("?"));
                        }
                    }
                }
            }
            Ok(())
        }
        "gitsync" => {
            match args.get(1).map(String::as_str) {
                Some("setup") => {
                    let url = args.get(2).cloned().unwrap_or_default();
                    if url.is_empty() {
                        bail!("нужно: agent gitsync setup URL [ЗАПИСЬ-С-ТОКЕНОМ] [--auto]");
                    }
                    let r = daemon::call(serde_json::json!({
                        "action": "git_sync_config", "url": url,
                        "token_record": args.get(3)
                            .filter(|a| !a.starts_with("--")).cloned().unwrap_or_default(),
                        "auto": args.iter().any(|a| a == "--auto"),
                    }))?;
                    if r["ok"] != true {
                        bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
                    }
                    println!("сохранено; запуск: agent gitsync");
                }
                // Выход из настройки. Репозиторий не трогаем — он в чужой
                // власти, и стирать его молча нельзя; уходит только
                // привязка ЭТОЙ машины.
                Some("off") => {
                    let r = daemon::call(
                        serde_json::json!({"action": "git_sync_config", "off": true}))?;
                    if r["ok"] != true {
                        bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
                    }
                    println!("синхронизация выключена; репозиторий не тронут");
                }
                Some("show") => {
                    let r = daemon::call(serde_json::json!({"action": "git_sync_config"}))?;
                    // Пустой адрес — это «не настроена», а не настройка с
                    // пустыми полями. Раньше выключенный синк печатался
                    // строкой из прочерков, и её читали как поломку.
                    match r["url"].as_str().unwrap_or("") {
                        "" => println!("не настроена; включить: agent gitsync setup URL [ЗАПИСЬ]"),
                        url => println!("url: {} · запись с токеном: {} · автосинк: {}",
                            url,
                            r["token_record"].as_str().unwrap_or(""),
                            if r["auto"] == true { "да" } else { "нет" }),
                    }
                }
                // --reset перезаписывает репозиторий нашим состоянием.
                // Нужен после перевыпуска ключей: файл в репозитории лежит
                // под прежним DEK и не расшифровывается. Молча этого не
                // делаем — там может быть состояние другой машины.
                None | Some("--reset") => {
                    let reset = args.iter().any(|a| a == "--reset");
                    let r = daemon::call(
                        serde_json::json!({"action": "git_sync", "reset": reset}))?;
                    if r["ok"] != true {
                        bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
                    }
                    println!(
                        "сведено: {} записей · взято из репозитория: {} · плейбуки +{}/{} · журнал +{} · {}",
                        r["records"], r["took_theirs"],
                        r["playbooks_added"], r["playbooks_updated"], r["runs_added"],
                        if r["pushed"] == true { "отправлено" } else { "репозиторий уже свежий" }
                    );
                    if let Some(c) = r.get("conflicts").and_then(|c| c.as_array()) {
                        if !c.is_empty() {
                            println!("КОНФЛИКТЫ (в Vault наш вариант; решить: agent ask '{{\"action\":\"sync_resolve\",\"name\":\"…\",\"take\":\"theirs\"}}'):");
                            for n in c {
                                println!("  {}", n.as_str().unwrap_or("?"));
                            }
                        }
                    }
                }
                Some(x) => bail!("agent gitsync [setup URL [ЗАПИСЬ]|show|off|--reset], не «{x}»"),
            }
            Ok(())
        }
        // Синхронизация с другим ключом: оба воткнуты, слияние по записям.
        // Потеря ключа: перевыпустить ключи шифрования Vault. Утраченный
        // ключ несёт обёртки СТАРЫХ DEK — к новому шифротексту (и ко всему,
        // что после этого уедет в git-синк или перенос) они не подойдут.
        // Снимок, который на нём уже лежит, не отзывается ничем — секреты
        // из него меняются на самих сервисах, и агент об этом напоминает.
        "rekey" => {
            let lost = args.get(1).cloned().unwrap_or_default();
            let mut req = serde_json::json!({"action": "rekey", "lost": lost});
            let mut r = daemon::call(req.clone())?;
            if r["need"] == "phrase" {
                let p = harden::ask_pin("Резервный код (24 слова): ")?;
                req["phrase"] = serde_json::Value::String(p.trim().to_string());
                r = daemon::call(req)?;
            }
            if r["ok"] != true {
                bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
            }
            println!("ключи шифрования перевыпущены · записей {}", r["records"]);
            println!(
                "ВАЖНО: снимок Vault на утраченном ключе читается его PIN'ом всегда.\n\
                 Секреты из него считайте утёкшими и смените на самих сервисах —\n\
                 приложение показывает, что ещё не сменено (вкладка «Смена доступов»)."
            );
            Ok(())
        }
        "sync" => {
            let serial = args.get(1).cloned().unwrap_or_default();
            if serial.parse::<u32>().is_err() {
                bail!("нужен серийник второго ключа: agent sync СЕРИЙНИК");
            }
            let pin = harden::ask_pin("PIN второго ключа: ")?;
            let r = daemon::call(serde_json::json!({
                "action": "sync_key", "serial": serial, "pin_target": &*pin,
            }))?;
            if r["ok"] != true {
                bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
            }
            println!(
                "сведено: {} записей · взято с {serial}: {}",
                r["records"], r["took_theirs"]
            );
            if let Some(c) = r.get("conflicts").and_then(|c| c.as_array()) {
                if !c.is_empty() {
                    println!("КОНФЛИКТЫ (в Vault наш вариант; решить: agent ask '{{\"action\":\"sync_resolve\",\"name\":\"…\",\"take\":\"theirs\"}}'):");
                    for n in c {
                        println!("  {}", n.as_str().unwrap_or("?"));
                    }
                }
            }
            Ok(())
        }
        // Реестр доверенных ключей сервера (фаза 4): добавить/отозвать.
        // Всё через демона — вход нашим ключом 9A.
        "keys-list" | "keys-grant" | "keys-revoke" => {
            let cmd = args[0].clone();
            let host = args.get(1).cloned().unwrap_or_default();
            let user = args.get(2).cloned().unwrap_or_else(|| "root".into());
            let port: u16 = args.get(3).and_then(|p| p.parse().ok()).unwrap_or(22);
            if host.is_empty() {
                bail!("нужно: agent {cmd} host user [port] [ключ|отпечаток]");
            }
            let mut req = serde_json::json!({
                "action": match cmd.as_str() {
                    "keys-list" => "server_keys",
                    "keys-grant" => "server_key_grant",
                    _ => "server_key_revoke",
                },
                "host": host, "user": user, "port": port,
            });
            if cmd == "keys-grant" {
                req["pubkey"] = serde_json::json!(args.get(4).cloned().unwrap_or_default());
                // Именной аккаунт и уровень прав — как в интерфейсе.
                // `agent keys-grant host user port pubkey [login] [--admin]`.
                if let Some(login) = args.get(5).filter(|a| !a.starts_with("--")) {
                    req["login"] = serde_json::json!(login);
                }
                if args.iter().any(|a| a == "--admin") {
                    req["admin"] = serde_json::json!(true);
                }
                // Временная выдача: --expiry=YYYYMMDDHHMMSSZ
                if let Some(exp) = args.iter().find_map(|a| a.strip_prefix("--expiry=")) {
                    req["expiry"] = serde_json::json!(exp);
                }
            }
            if cmd == "keys-revoke" {
                req["fingerprint"] = serde_json::json!(args.get(4).cloned().unwrap_or_default());
                req["force"] = serde_json::json!(args.iter().any(|a| a == "--force"));
                // agent keys-revoke host user port fp [login]
                if let Some(login) = args.get(5).filter(|a| !a.starts_with("--")) {
                    req["login"] = serde_json::json!(login);
                }
            }
            let r = daemon::call(req)?;
            if r["ok"] != true {
                bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
            }
            if let Some(keys) = r.get("keys").and_then(|k| k.as_array()) {
                for k in keys {
                    println!(
                        "  {} {} {}{}",
                        k["alg"].as_str().unwrap_or("?"),
                        k["fingerprint"].as_str().unwrap_or("—"),
                        k["comment"].as_str().unwrap_or(""),
                        if k["ours"] == true { " · ЭТОТ агент" } else { "" },
                    );
                }
            } else if let Some(fp) = r.get("fingerprint").and_then(|f| f.as_str()) {
                println!("добавлен: {fp}");
            } else {
                println!("отозван");
            }
            Ok(())
        }
        // ЭЦП (.p12): импорт в Vault, выдача на диск по PIN+касанию, отзыв.
        "p12-import" => {
            let name = args.get(1).cloned().unwrap_or_default();
            let path = args.get(2).cloned().unwrap_or_default();
            if name.is_empty() || path.is_empty() {
                bail!("нужно: agent p12-import ИМЯ ПУТЬ (пароль контейнера — AGENT_P12PASS или скрытый ввод)");
            }
            let pw = std::env::var("AGENT_P12PASS")
                .map(zeroize::Zeroizing::new)
                .or_else(|_| harden::ask_pin("Пароль контейнера (Enter — не хранить): "))?;
            let r = daemon::call(serde_json::json!({
                "action": "p12_import", "name": name, "path": path, "password": &*pw,
            }))?;
            if r["ok"] != true {
                bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
            }
            println!("импортировано критичной записью «{name}»; исходный файл можно удалить после проверки: agent p12-issue {name}");
            Ok(())
        }
        "p12-issue" => {
            let name = args.get(1).cloned().unwrap_or_default();
            if name.is_empty() {
                bail!("нужно: agent p12-issue ИМЯ");
            }
            let pin = harden::ask_pin("PIN: ")?;
            let r = daemon::call(serde_json::json!({
                "action": "p12_issue", "name": name, "pin": &*pin,
            }))?;
            if r["ok"] != true {
                bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
            }
            println!("выдан: {} · исчезнет через {} с (или agent p12-retract {name})",
                r["path"].as_str().unwrap_or("?"), r["ttl"]);
            Ok(())
        }
        "p12-retract" => {
            let name = args.get(1).cloned().unwrap_or_default();
            if name.is_empty() {
                bail!("нужно: agent p12-retract ИМЯ");
            }
            let r = daemon::call(serde_json::json!({"action": "p12_retract", "name": name}))?;
            println!("{}", if r["note"].is_string() { "файла уже не было" } else { "затёрт" });
            Ok(())
        }
        // Стенд: вернуть PIN/PUK/mgmt к заводским (нужны текущие значения).
        "creds-factory" => {
            // Стенд: PIN — через AGENT_PIN, PUK — через AGENT_PUK.
            let pin = harden::ask_pin("Текущий PIN: ")?;
            let puk = std::env::var("AGENT_PUK")
                .map(zeroize::Zeroizing::new)
                .or_else(|_| harden::ask_pin("Текущий PUK: "))?;
            provision::creds_factory(&pin, &puk)
        }
        // Канал ssh-agent. Ключ SSH — в слоте 9A, приватная часть наружу
        // не выходит, поэтому агент умеет только перечислить и подписать.
        // Ключ SSH заводится НА ТОЙ железке, которой работают: у ключа
        // это слот 9A с политикой касания, у токена — пара под ярлыком.
        // Спрашивать «а на чём?» незачем, ответ уже есть в настройке.
        "ssh-init" if daemon::primary_device() == device::Kind::Rt => {
            let slot = args.iter().skip(1).find(|a| !a.starts_with("--")).map(String::as_str);
            provision::ssh_init_rt(slot, &harden::ask_pin("PIN Рутокена: ")?)
        }
        "ssh-init" => provision::ssh_init(
            &harden::ask_pin("PIN: ")?,
            !args.iter().any(|a| a == "--no-touch"),
            args.iter().any(|a| a == "--force"),
        ),
        "ssh-pub" => {
            // У токена объекты читаются в сессии, а сессия — это вход
            // PIN'ом. У ключа открытая часть слота отдаётся и без него.
            // Разницу не прячем: спросить PIN молча там, где вчера не
            // спрашивали, хуже, чем сказать зачем.
            if daemon::primary_device() == device::Kind::Rt && !rtcard::verified() {
                let slot = args.iter().skip(1).find(|a| !a.starts_with("--")).map(String::as_str);
                rtcard::open(slot, &harden::ask_pin("PIN Рутокена (открыть сессию): ")?)?;
            }
            println!("{}", ssh::pub_line()?);
            Ok(())
        }
        // Личность для входа в ОС: самоподписанный cert в 9A (или снять).
        "os-cert" => {
            let pin = harden::ask_pin("PIN: ")?;
            card::with_pin(&pin, |_| Ok(()))?;
            if args.iter().any(|a| a == "--delete") {
                os_login::delete_cert()?;
                println!("cert снят с 9A; ключ и подпись SSH на месте");
            } else {
                let subj = os_login::provision_cert()?;
                println!("cert записан в 9A: {subj}");
                #[cfg(target_os = "macos")]
                println!("теперь: system_profiler SPSmartCardsDataType · sc_auth identities");
                #[cfg(target_os = "linux")]
                println!(
                    "cert записан. Вход по карте на Linux — это pam_pkcs11: \
                     прогоните плейбук «Вход по карте (Linux)» (os-login-linux), \
                     он настроит sudo принимать этот ключ (пароль останется запасным)."
                );
            }
            Ok(())
        }
        // Укрепление SSH сервера. host user [port]; пароль — AGENT_SSHPASS.
        // Публичный ключ берётся из слота 9A.
        "harden-ssh" | "harden-ssh-preview" => {
            let host = args.get(1).cloned().unwrap_or_default();
            let user = args.get(2).cloned().unwrap_or_else(|| "root".into());
            let port = args.get(3).and_then(|p| p.parse().ok()).unwrap_or(22);
            let t = harden_ssh::Target { host, user, port };
            let pw = std::env::var("AGENT_SSHPASS").unwrap_or_default();
            let rep = if args[0] == "harden-ssh-preview" {
                harden_ssh::preview(&t, &pw)?
            } else {
                harden_ssh::harden(&t, &pw, &ssh::pub_line()?)?
            };
            for s in rep.steps {
                println!("  {s}");
            }
            Ok(())
        }
        "ssh-agent" => {
            // Отдельно от демона: PIN спрашиваем здесь и держим ОТКРЫТОЙ
            // сессию с картой, а не PIN в памяти. Вынули ключ — сессия
            // умирает вместе с возможностью подписывать.
            let pin = harden::ask_pin("PIN: ")?;
            card::with_pin(&pin, |_| Ok(()))?;
            drop(pin);
            ssh::serve(args.iter().any(|a| a == "--allow-forwarded-sign"))
        }
        "provision" => provision::provision(
            !args.iter().any(|a| a == "--no-touch"),
            args.iter().any(|a| a == "--force"),
        ),
        "add" => {
            let name = args.get(1).cloned().unwrap_or_else(|| "example.com".into());
            let tier = args.get(2).cloned().unwrap_or_else(|| "norm".into());
            let n = provision::add(
                &harden::ask_pin("PIN: ")?,
                vault::Record {
                    mtime: 0,
                    name: name.clone(),
                    category: "web".into(),
                    tag: Some("work".into()),
                    tier: tier.clone(),
                    auth: vec!["pass".into()],
                    secret: String::new(),
                    sealed: None,
                    username: "anna".into(),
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
                },
                &format!("s3cr3t-{name}"),
            )?;
            println!("добавлено ({tier}) · записей в Vault: {n}");
            Ok(())
        }
        "tiers" => {
            println!("Проверка разведения уровней:");
            provision::verify_tiers(&harden::ask_pin("PIN: ")?)
        }
        "reveal" => {
            let name = args.get(1).cloned().unwrap_or_default();
            let s = provision::reveal_crit(&harden::ask_pin("PIN: ")?, &name)?;
            println!("{name}: {}", *s);
            Ok(())
        }
        "unlock" => {
            let rt = daemon::primary_rt();
            let (v, _deks) = provision::unlock_on(
                daemon::primary_device(),
                rt.as_deref(),
                &harden::ask_pin("PIN: ")?,
            )?;
            println!("Разблокировано · записей: {}", v.records.len());
            for r in v.records.iter().take(5) {
                println!("  {} · {} · {}", r.name, r.category, r.tier);
            }
            Ok(())
        }
        // Смена PIN на настроенном ключе. Оба PIN — скрытым вводом;
        // для скриптов AGENT_PIN (старый) и AGENT_NEW_PIN (новый).
        "change-pin" => {
            let serial = args.get(1).cloned();
            // Zeroizing<String> с обеих сторон: PIN не должен оставаться
            // в куче после нас — ни введённый, ни взятый из окружения.
            let old = match std::env::var("AGENT_PIN") {
                Ok(p) if !p.is_empty() => zeroize::Zeroizing::new(p),
                _ => harden::ask_pin("Текущий PIN: ")?,
            };
            let new = match std::env::var("AGENT_NEW_PIN") {
                Ok(p) if !p.is_empty() => zeroize::Zeroizing::new(p),
                _ => {
                    let a = harden::ask_pin("Новый PIN (6–8 цифр): ")?;
                    let b = harden::ask_pin("Новый PIN ещё раз: ")?;
                    if a != b {
                        bail!("новый PIN введён по-разному — ничего не менял");
                    }
                    a
                }
            };
            let mut req = serde_json::json!({
                "action": "change_pin", "pin": *old, "new_pin": *new});
            if let Some(sn) = serial {
                req["serial"] = serde_json::json!(sn);
            }
            let r = daemon::call(req)?;
            if r["ok"] != true {
                bail!("{}", r["error"].as_str().unwrap_or("не получилось"));
            }
            println!("PIN сменён и проверен новым значением");
            Ok(())
        }
        // Библиотека плейбуков: что лежит на диске и свежее ли оно.
        // Файлы локальные, демон не нужен — команда работает и на замке.
        "playbooks" => {
            match args.get(1).map(String::as_str) {
                Some("update") => {
                    let (_, sync) = playbooks::list()?;
                    let targets: Vec<String> = match args.get(2).map(String::as_str) {
                        Some("--all") | None => sync.edited.clone(),
                        Some(id) => vec![id.to_string()],
                    };
                    if targets.is_empty() {
                        println!("нечего обновлять: библиотека свежая");
                        return Ok(());
                    }
                    for id in targets {
                        playbooks::take_builtin(&id)?;
                        println!("{id}: взята наша версия, прежняя рядом — {id}.yml.bak");
                    }
                    Ok(())
                }
                Some(other) => bail!("playbooks: неизвестное действие {other} (update [ИМЯ|--all])"),
                None => {
                    let (items, sync) = playbooks::list()?;
                    for id in &sync.added {
                        println!("+ {id} — новый плейбук, разложен");
                    }
                    for id in &sync.updated {
                        println!("↑ {id} — обновлён до текущей версии");
                    }
                    for it in &items {
                        let id = it["id"].as_str().unwrap_or("");
                        let name = it["meta"]["name"].as_str().unwrap_or(id);
                        let mark = if it["outdated"] == true { " · ПРАВЛЕН ВАМИ, есть свежее" } else { "" };
                        println!("  {id:<20} {name}{mark}");
                    }
                    if !sync.edited.is_empty() {
                        println!(
                            "\nСвежее есть для: {}. Взять нашу версию (ваша ляжет рядом .bak):\n  agent playbooks update --all",
                            sync.edited.join(", ")
                        );
                    }
                    Ok(())
                }
            }
        }
        other => {
            eprintln!("неизвестная команда: {other}");
            // Список собирается вручную и потому отставал: в нём не было
            // rutoken, sync, readiness, audit, gitsync, rekey, wipe-key,
            // trust, passkeys, telegram, keys-list, keys-grant, os-cert —
            // то есть половины того, чем пользуются каждый день.
            eprintln!(
                "доступно по темам:\n\
                 \x20 состояние   probe [СЕРИЙНИК], doctor, readiness [--json], selftest, tiers, perms КЛЮЧ, audit [N]\n\
                 \x20 служба      daemon [--allow-forwarded-sign] [--extra-socket ПУТЬ], install-daemon, uninstall-daemon\n\
                 \x20 браузер     install-browser [chrome|firefox|all], uninstall-browser, native-host, ask ЗАПРОС\n\
                 \x20 Vault   unlock, add ИМЯ [norm|crit], reveal ИМЯ, provision [--no-touch] [--force]\n\
                 \x20 ключи       change-pin [СЕРИЙНИК], creds-factory, wipe-key СЕРИЙНИК, rekey [СЕРИЙНИК]\n\
                 \x20 резерв      backup-list, backup-key СЕРИЙНИК [--wrap-only] [--touch] [--force], backup-verify СЕРИЙНИК, sync СЕРИЙНИК\n\
                 \x20 вход        ssh-init [--no-touch] [--force], ssh-pub, ssh-agent [--allow-forwarded-sign], os-cert, passkeys\n\
                 \x20 устройства  keys-list, keys-grant\n\
                 \x20 обмен       export ФАЙЛ, import ФАЙЛ [--settings], gitsync [setup|show|run|off]\n\
                 \x20 плейбуки     playbooks [update ИМЯ|--all]\n\
                 \x20 обновления  update [check]\n\
                 \x20 доверие     trust [list|allow CDHASH|seen --all|on|off|forget CDHASH|team TEAMID [МЕТКА]]\n\
                 \x20 другое      rutoken [--json|init|mechs|wipe|spike|wrap-test|vault-test|clean] [СЛОТ|СЕРИЙНИК], telegram [show|test]\n\
                 (PIN спрашивается скрытым вводом; для скриптов — AGENT_PIN)"
            );
            std::process::exit(2);
        }
    }
}

/// Круг вокруг Vault БЕЗ железа: упаковали, зашифровали, разобрали
/// обратно. Ловит ошибки формата и крипты до того, как трогать ключ.
fn selftest() -> Result<()> {
    use rand::Rng;
    use vault::{Record, Vault};

    // Секреты ДОЛЖНЫ быть случайными: последовательные схлопнулись бы
    // компрессором, и тест показал бы ёмкость, которой на деле нет.
    let mut rng = rand::thread_rng();
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*";
    let mut pw = |n: usize| -> String {
        (0..n).map(|_| ALPHA[rng.gen_range(0..ALPHA.len())] as char).collect()
    };
    let mk = |i: usize, secret: String| Record {
        mtime: 0,
        name: format!("host-{i:03}.example.com"),
        category: "srv".into(),
        tag: Some("infra".into()),
        tier: if i % 3 == 0 { "crit" } else { "norm" }.into(),
        auth: vec!["ssh".into()],
        secret,
        sealed: None,
        username: "root".into(),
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
    };
    let v = Vault { schema: 1, records: (0..1084).map(|i| mk(i, pw(20))).collect(),
                    graves: Vec::new(), presence_totp: None };

    let dek = [7u8; 32];
    let nonce = [3u8; 12];
    let blob = v.seal(&dek, &nonce)?;
    println!("Vault: {} записей → {} байт шифротекста", v.records.len(), blob.len());

    let chunks = blob.len().div_ceil(token::CHUNK);
    println!(
        "чанков: {chunks} из 15 доступных · запас {} байт",
        (15 * token::CHUNK).saturating_sub(blob.len())
    );
    if chunks > 15 {
        bail!("не влезает в ключ");
    }

    let back = Vault::open(&dek, &blob)?;
    if back.records.len() != v.records.len() {
        bail!("после круга потерялись записи");
    }
    if back.records[42].secret != v.records[42].secret {
        bail!("секрет не совпал");
    }
    println!("круг сошёлся: записи и секреты совпадают");

    // Чужой ключ не должен открывать.
    let mut wrong = dek;
    wrong[0] ^= 1;
    if Vault::open(&wrong, &blob).is_ok() {
        bail!("Vault открылся ЧУЖИМ ключом — AEAD не работает");
    }
    println!("чужим ключом не открывается");

    ssh::selftest_binds()
}
