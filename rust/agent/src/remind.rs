//! Напоминания: приучать к порядку, но не надоедать.
//!
//! Задача узкая: человек должен вовремя узнать про непокрытый риск —
//! нет резервного ключа, нет резервного кода, полгода не менялись пароли.
//! Молчать нельзя (потеряет ключ — потеряет всё), спамить тоже нельзя
//! (научится закрывать не глядя, и следующее сообщение пропустит).
//!
//! Поэтому:
//! * список берётся ИЗ МОДЕЛИ ГОТОВНОСТИ, а не заводится отдельно —
//!   иначе два списка разъедутся и начнут противоречить друг другу;
//! * каждое напоминание можно отложить или убрать насовсем, поштучно;
//! * системные уведомления шлём НЕ ЧАЩЕ раза в сутки и только по самому
//!   важному непокрытому пункту — очередь из пяти всплывашек не
//!   информирует, а раздражает;
//! * всё это выключается целиком одной настройкой.
//!
//! Отложенное состояние живёт в `reminders.json` рядом с прочими файлами
//! состояния и пишется общим путём (замок, временный файл, fsync, rename).

use serde_json::{json, Value};

/// Насколько «важно» — тем и определяется порядок и право на уведомление.
#[derive(PartialEq, PartialOrd, Clone, Copy)]
pub enum Weight {
    /// Без этого система не работает.
    Blocking,
    /// Работает, но риск реальный: потеря ключа = потеря всего.
    Risk,
    /// Полезно, но терпит.
    Hygiene,
}

pub struct Remind {
    pub id: String,
    pub title: String,
    pub text: String,
    pub weight: Weight,
    /// Куда вести, если человек согласится: id шага готовности.
    pub fix: Option<String>,
}

fn path() -> std::path::PathBuf {
    crate::daemon::dir().join("reminders.json")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Как повод спрятан прямо сейчас: `None` — не спрятан, `Some(None)` —
/// убран насовсем, `Some(Some(ts))` — отложен до этого времени.
///
/// `blocking` — пункт, без которого система не работает (заводской PIN,
/// нет демона). Такой можно ОТЛОЖИТЬ, но не убрать навсегда: молча
/// спрятанная дыра — ровно то, чего мы не делаем. Остальные прячутся
/// насовсем: у человека может не быть второго ключа и не планироваться.
fn hide_state(state: &Value, id: &str, blocking: bool) -> Option<Option<u64>> {
    let e = state.get(id)?;
    if !blocking && e.get("off").and_then(Value::as_bool) == Some(true) {
        return Some(None);
    }
    let until = e.get("until").and_then(Value::as_u64).unwrap_or(0);
    if until > now() { Some(Some(until)) } else { None }
}

/// Отложить на `days` суток либо убрать насовсем (`days == None`).
pub fn snooze(id: &str, days: Option<u32>) {
    let id = id.to_string();
    crate::daemon::state_update(&path(), move |v| {
        if !v.is_object() {
            *v = json!({});
        }
        v[id] = match days {
            Some(d) => json!({"until": now() + u64::from(d) * 86400}),
            None => json!({"off": true}),
        };
    });
}

/// Снова показывать (человек передумал — в Настройках).
pub fn unmute_all() {
    crate::daemon::state_update(&path(), |v| *v = json!({}));
}

fn read_state() -> Value {
    std::fs::read_to_string(path())
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .unwrap_or_else(|| json!({}))
}

/// Что стоит напомнить прямо сейчас, с учётом отложенного.
///
/// `unrotated`, `incident` и `tokens` приходят от демона: он один знает
/// состояние открытого Vault, а лезть за ним на карту ради напоминания
/// незачем.
pub fn due(unrotated: usize, incident: bool, tokens: &[crate::pwlife::TokenDue]) -> Vec<Remind> {
    all(unrotated, incident, tokens).0
}

/// Отложенное и убранное: то, что человек уже видел и отодвинул. Без
/// этого списка «напомнить позже» превращается в «забыть навсегда» —
/// поводы есть, а посмотреть, что ты отодвинул, негде.
pub fn hidden(unrotated: usize, incident: bool, tokens: &[crate::pwlife::TokenDue]) -> Vec<(Remind, Option<u64>)> {
    all(unrotated, incident, tokens).1
}

/// Все поводы разом: слева — те, что пора показать, справа — отложенные
/// (со сроком) и убранные насовсем (`None`).
#[allow(clippy::type_complexity)]
fn all(unrotated: usize, incident: bool, tokens: &[crate::pwlife::TokenDue]) -> (Vec<Remind>, Vec<(Remind, Option<u64>)>) {
    let state = read_state();
    let mut out = Vec::new();
    let mut off = Vec::new();
    let how = |id: &str, blocking: bool| hide_state(&state, id, blocking);

    // Основа — модель готовности: один источник правды, иначе списки
    // разъедутся и начнут противоречить друг другу.
    let mut rep = crate::readiness::scan(None, None);
    // Сроки токенов — те же пункты, что служба добавляет в готовность
    // окна: напоминание и строка готовности говорят одной фразой.
    rep.steps.extend(crate::readiness::token_steps(tokens, now()));
    for s in &rep.steps {
        if s.state == crate::readiness::State::Ok || s.state == crate::readiness::State::Unknown {
            continue;
        }
        let weight = match s.level {
            crate::readiness::Level::Must => Weight::Blocking,
            crate::readiness::Level::Should => Weight::Risk,
            crate::readiness::Level::Option => continue, // необязательное не навязываем
        };
        let r = Remind {
            id: s.id.to_string(),
            title: s.title.to_string(),
            // Только «что сейчас». Обоснование (`why`) сюда приклеивалось
            // и удваивало длину: напоминание — это повод нажать кнопку,
            // а не место объяснять, зачем оно нужно. Кому нужно «зачем» —
            // оно раскрывается в самом пункте готовности.
            text: s.detail.clone(),
            weight,
            fix: Some(s.id.to_string()),
        };
        match how(s.id, weight == Weight::Blocking) {
            Some(until) => off.push((r, until)),
            None => out.push(r),
        }
    }

    // Ротация: этого модель готовности не знает — она считается по
    // записям открытого Vault.
    if unrotated > 0 {
        let r = Remind {
            id: "rotate".into(),
            title: "Секреты давно не менялись".into(),
            text: if incident {
                format!(
                    "После потери ключа не сменено секретов: {unrotated}. \
                     Снимок на утраченном ключе читается его PIN'ом всегда — \
                     пока секрет не сменён на самом сервисе, он остаётся у того, \
                     кто нашёл ключ."
                )
            } else {
                format!(
                    "Записей со старыми секретами: {unrotated}. Смена пароля \
                     раз в полгода — дешёвая страховка от утечки, о которой \
                     вы не узнали."
                )
            },
            weight: if incident { Weight::Risk } else { Weight::Hygiene },
            fix: None,
        };
        match how("rotate", false) {
            Some(until) => off.push((r, until)),
            None => out.push(r),
        }
    }

    // Важное — первым: человек читает сверху.
    out.sort_by(|a, b| a.weight.partial_cmp(&b.weight).unwrap_or(std::cmp::Ordering::Equal));
    (out, off)
}

pub fn to_json(list: &[Remind]) -> Value {
    json!(list
        .iter()
        .map(|r| json!({
            "id": r.id,
            "title": r.title,
            "text": r.text,
            "weight": match r.weight {
                Weight::Blocking => "blocking",
                Weight::Risk => "risk",
                Weight::Hygiene => "hygiene",
            },
            "fix": r.fix,
        }))
        .collect::<Vec<_>>())
}

// ── системные уведомления ──────────────────────────────────────────────

fn stamp_path() -> std::path::PathBuf {
    crate::daemon::dir().join("notified.json")
}

/// Показать системное уведомление о САМОМ важном непокрытом пункте.
///
/// Не чаще раза в сутки и ровно одно: очередь всплывашек не информирует,
/// а приучает закрывать их не глядя — и тогда пропустят важное.
/// Возвращает id того, о чём напомнили.
pub fn notify_if_due(unrotated: usize, incident: bool, tokens: &[crate::pwlife::TokenDue]) -> Option<String> {
    if !crate::daemon::notify_enabled() {
        return None;
    }
    let last = std::fs::read_to_string(stamp_path())
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.get("at").and_then(Value::as_u64))
        .unwrap_or(0);
    if now().saturating_sub(last) < 24 * 3600 {
        return None;
    }
    let list = due(unrotated, incident, tokens);
    let first = list.first()?;
    // Гигиену в системные уведомления не пускаем: она терпит, а всплывашка
    // — самый навязчивый канал из всех, что у нас есть.
    if first.weight == Weight::Hygiene {
        return None;
    }
    show(&first.title, &first.text);
    // И в чат — тем же поводом и в тот же раз. Всплывашка живёт, пока
    // человек за этой машиной; сообщение с кнопкой «отложить» работает
    // и тогда, когда он от неё ушёл. Разбирает нажатие постоянный
    // слушатель службы (`telegram::listen`).
    crate::telegram::remind_push(&first.id, &first.title, &first.text);
    crate::daemon::state_update(&stamp_path(), |v| *v = json!({"at": now()}));
    Some(first.id.clone())
}

#[cfg(target_os = "macos")]
pub(crate) fn show(title: &str, text: &str) {
    // Через osascript: своего бандла уведомлений у демона нет, а этот путь
    // работает без Apple Developer ID. Кавычки экранируем — в тексте
    // бывают названия записей, введённые человеком.
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "display notification \"{}\" with title \"xFloat\" subtitle \"{}\"",
        esc(text),
        esc(title)
    );
    let _ = std::process::Command::new("osascript")
        .args(["-e", &script])
        .output();
}

/// Windows: системного уведомления у службы пока нет (toast требует
/// AppUserModelID ярлыка из установщика) — напоминание видно в окне,
/// в готовности. TODO: порт Windows.
#[cfg(windows)]
pub(crate) fn show(_title: &str, _text: &str) {}

#[cfg(target_os = "linux")]
pub(crate) fn show(title: &str, text: &str) {
    // notify-send — штатный путь freedesktop. Нет его — молча пропускаем:
    // отсутствие уведомлялки не повод падать.
    let _ = std::process::Command::new("notify-send")
        .args(["-a", "xFloat", title, text])
        .output();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn muted_respects_forever_and_deadline() {
        let s = json!({
            "a": {"off": true},
            "b": {"until": now() + 3600},
            "c": {"until": now() - 3600},
        });
        assert_eq!(hide_state(&s, "a", false), Some(None), "убрано насовсем");
        assert!(matches!(hide_state(&s, "b", false), Some(Some(_))), "отложено до срока");
        assert_eq!(hide_state(&s, "c", false), None, "срок вышел — снова показываем");
        assert_eq!(hide_state(&s, "нет-такого", false), None, "про что не знаем — не молчим");
        // Блокирующее прячется только по срок: «убрать насовсем» его не
        // берёт, иначе дыру можно было бы спрятать одним нажатием.
        assert_eq!(hide_state(&s, "a", true), None, "блокирующее навсегда не прячется");
        assert!(matches!(hide_state(&s, "b", true), Some(Some(_))), "но отложить можно");
    }

    #[test]
    fn weight_orders_important_first() {
        let mut v = [Weight::Hygiene, Weight::Blocking, Weight::Risk];
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        assert!(matches!(v[0], Weight::Blocking));
        assert!(matches!(v[2], Weight::Hygiene));
    }
}
