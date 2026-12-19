//! Мост native messaging: браузер ↔ демон.
//!
//! Браузер запускает этот процесс сам (по манифесту нативного хоста) и
//! говорит с ним через stdin/stdout: 4 байта длины в порядке байт машины,
//! затем JSON. Мы пересылаем запросы демону в его сокет и возвращаем
//! ответы. Своей логики у моста нет нарочно: состояние — карта, Vault,
//! проверка PIN — живёт в одном месте, в демоне.
//!
//! Второй поток раз в секунду спрашивает у демона статус и ПРОТАЛКИВАЕТ
//! изменение браузеру без запроса. На этом стоит мгновенный автовыход:
//! ключ вынут → демон защёлкнулся (его опрос 1,5 с) → мост увидел (1 с)
//! → расширение получило событие. Итого секунды две-три, и это честный
//! потолок опросной схемы — push-каналов у демона пока нет.

use crate::daemon::t2;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use crate::plat::net::UnixStream;
use std::sync::Mutex;
use std::time::Duration;

/// Потолок Chrome на сообщение хосту — 4 ГБ, но наши запросы — строки
/// на десятки байт; всё сильно большее означает ошибку или атаку.
const MAX_MSG: u32 = 1024 * 1024;
const POLL: Duration = Duration::from_secs(1);

pub fn spawned_by_browser(args: &[String]) -> bool {
    args.iter().any(|a| {
        a.starts_with("chrome-extension://") || a.starts_with("moz-extension://")
    }) || (args.first().is_some_and(|a| a.ends_with(".json")) && args.len() >= 2)
}

fn read_frame(stdin: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match stdin.read_exact(&mut len) {
        Ok(()) => {}
        // Браузер закрыл порт — штатное завершение, а не ошибка.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let n = u32::from_ne_bytes(len);
    if n == 0 || n > MAX_MSG {
        bail!("{}", crate::f2!("сообщение длиной {n} — отказ", "a message of length {n} — refused"));
    }
    let mut buf = vec![0u8; n as usize];
    stdin.read_exact(&mut buf).context(t2("сообщение оборвано", "the message was cut short"))?;
    Ok(Some(buf))
}

fn write_frame(out: &Mutex<std::io::Stdout>, v: &Value) -> Result<()> {
    let body = serde_json::to_vec(v)?;
    let mut o = out.lock().unwrap_or_else(|e| e.into_inner());
    o.write_all(&(body.len() as u32).to_ne_bytes())?;
    o.write_all(&body)?;
    o.flush()?;
    Ok(())
}

/// Одна строка запроса демону — одна строка ответа. Соединение на каждый
/// запрос: запросов от человека единицы в минуту, а держать и чинить
/// постоянное соединение — код, которому нечего окупать.
fn ask_daemon(req: &Value) -> Value {
    let call = || -> Result<Value> {
        let mut s = UnixStream::connect(crate::daemon::socket_path())?;
        writeln!(s, "{req}")?;
        s.flush()?;
        let mut line = String::new();
        BufReader::new(s).read_line(&mut line)?;
        Ok(serde_json::from_str(&line)?)
    };
    call().unwrap_or_else(|_| {
        json!({"ok": false, "daemon": "down",
               "error": t2("служба не запущена — agent daemon или agent install-daemon", "the service is not running — agent daemon or agent install-daemon")})
    })
}

pub fn run(args: &[String]) -> Result<()> {
    // Кто нас запустил — в журнал (stderr браузер складывает к себе).
    // Отказа по origin пока нет — там же, где белый список клиентов сокета:
    // включится, когда появятся подписанные сборки.
    eprintln!("nmhost: запущен, аргументы: {args:?}");

    // Отметка «расширение выходило на связь». Мост запускает САМ браузер и
    // только когда расширение живо, поэтому это единственное честное
    // свидетельство его работы: следы в профиле браузера остаются и от
    // давно удалённых расширений, а Firefox временное дополнение вообще
    // нигде не записывает.
    //
    // Опознаём звонившего ТОЛЬКО по аргументам (см. browser::identify):
    // argv[0] — путь, который мы сами вписали браузеру в манифест.
    // Полный argv процесса, а не хвост после имени команды: нам нужен
    // именно нулевой аргумент.
    let browser = {
        let argv: Vec<String> = std::env::args().collect();
        let key = crate::browser::identify(&argv);
        // Windows: Chrome-семейство не называет себя в аргументах, а
        // точки входа-ссылки без режима разработчика не создать — там
        // браузер узнаём по родителю из Program Files (codesign::browser_of).
        #[cfg(windows)]
        let key = key.or_else(|| crate::codesign::browser_of(std::process::id()));
        if let Some(key) = key {
            crate::browser::note_seen(key);
        }
        key
    };
    // Какую версию расширения этот браузер назвал последней: пишем только
    // при смене, иначе каждый опрос дёргал бы файл с fsync.
    let mut ext_said = String::new();

    let stdout = Mutex::new(std::io::stdout());

    // Проталкивание состояния. Шлём сразу при старте — расширению не
    // нужно спрашивать, — и дальше при каждом изменении.
    std::thread::scope(|scope| -> Result<()> {
        scope.spawn(|| {
            let mut last = Value::Null;
            let mut quiet = 0u32;
            let stamp = || std::env::current_exe().ok()
                .and_then(|p| std::fs::metadata(p).ok())
                .map(|m| (m.len(), m.modified().ok()));
            let born = stamp();
            loop {
                if born.is_some() && stamp().is_some() && stamp() != born {
                    eprintln!("nmhost: файл моста обновлён — выхожу, браузер поднимет новый");
                    std::process::exit(0);
                }
                let st = ask_daemon(&json!({"action": "status"}));
                let key = json!([st.get("state"), st.get("present"), st.get("daemon")]);
                let frame = if key != last {
                    let mut ev = st.clone();
                    ev["event"] = "state".into();
                    last = key;
                    quiet = 0;
                    Some(ev)
                } else if quiet >= 20 {
                    // Пинг: Chrome усыпляет service worker расширения после
                    // ~30 с тишины, и порт закрывается — вместе с ним умер
                    // бы и автовыход. Редкое сообщение держит его живым.
                    quiet = 0;
                    Some(json!({"event": "ping"}))
                } else {
                    quiet += 1;
                    None
                };
                if let Some(ev) = frame {
                    if write_frame(&stdout, &ev).is_err() {
                        return; // stdout закрыт — браузер ушёл
                    }
                }
                std::thread::sleep(POLL);
            }
        });

        let mut stdin = std::io::stdin().lock();
        while let Some(msg) = read_frame(&mut stdin)? {
            let resp = match serde_json::from_slice::<Value>(&msg) {
                Ok(req) => {
                    if let (Some(key), Some(v)) = (browser, req.get("ext").and_then(Value::as_str)) {
                        if v != ext_said && crate::browser::version_like(v) {
                            crate::browser::note_ext(key, v);
                            ext_said = v.to_string();
                        }
                    }
                    ask_daemon(&req)
                }
                Err(_) => json!({"ok": false, "error": "не разобрать запрос"}),
            };
            write_frame(&stdout, &resp)?;
        }
        // stdin закрыт — выходим целиком, поток опроса умрёт с процессом.
        std::process::exit(0);
    })
}
