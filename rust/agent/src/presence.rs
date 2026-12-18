
use crate::daemon::t2;
use crate::device::Kind;
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

/// Сколько ждём ответа из чата. Дольше минуты человек уже не поймёт, к
/// какому своему действию относится вопрос.
const WAIT: u64 = 60;

/// Чем доказывается присутствие на этой железке прямо сейчас.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proof {
    /// Кнопка железки. Карта спросит сама — нам делать нечего.
    Touch,
    /// Кнопка в чате второго канала.
    Channel,
    /// Код из приложения-аутентификатора.
    Totp,
    /// Нечем: критичный уровень держится на одном PIN.
    None,
}

impl Proof {
    pub fn as_str(self) -> &'static str {
        match self {
            Proof::Touch => "touch",
            Proof::Channel => "channel",
            Proof::Totp => "totp",
            Proof::None => "none",
        }
    }
}

/// Почему не пустили.
///
/// Две причины, и путать их нельзя: «человек сказал нет» — это система
/// сработала, а «канал не отвечает» — это человек упёрся в тупик не по
/// своей воле. Во втором случае ему обязаны назвать выход (резервный код
/// на 24 слова закрывает ОБА ключа Vault, включая критичный — см.
/// `recovery.rs`); в первом — не за что.
pub enum Denied {
    /// Промолчали до срока или ответили не тем. Обычное дело: отошёл,
    /// телефон в кармане, промахнулся в цифрах.
    ///
    /// Несёт с собой, ЧЕМ спрашивали: до этого любой отказ докладывался
    /// как «второй канал», и человек, отменивший ввод кода, читал про
    /// канал, которого у него может не быть вовсе.
    Refused(Proof),
    /// Нажали «Отклонить». Это НЕ отмена: человек смотрит на выдачу,
    /// которой не запрашивал, — значит за программу нажимает кто-то
    /// другой. Единственный осмысленный ответ — закрыть Vault, и
    /// сделать это до того, как выдача состоится.
    Declined,
    /// Спросить НЕЧЕМ: нет сети, бот молчит, диалога в системе нет.
    /// Это тупик, и только он — нажатая «Отмена» тупиком не является.
    Unreachable(String),
}

/// Включено ли касание в слоте Vault у ВОТКНУТОГО ключа.
///
/// `None` — спросить не удалось (ключа нет в порту, соединение забрали).
/// Тогда ответ не выдумываем: считать «касание есть» там, где мы этого
/// не проверили, — ровно тот сорт вранья, из-за которого критичный
/// уровень и оказался слабее обещанного.
///
/// ⚠ Ходит к карте, а замок сессии НЕ рекурсивный: звать только снаружи
/// `card::with*`, до входа в сессию, а не из её замыкания.
pub fn touch_enabled() -> Option<bool> {
    use yubikey::piv;
    crate::card::with(|yk| {
        Ok(piv::metadata(yk, crate::token::SLOT_VAULT)
            .ok()
            .and_then(|m| m.policy)
            .map(|(_pin, touch)| touch != yubikey::TouchPolicy::Never))
    })
    .ok()
    .flatten()
}

/// Привязка секрета присутствия к его назначению: тем же критичным
/// ключом закрыты значения записей, и без разной привязки шифротекст
/// одного можно было бы подсунуть вместо другого.
pub const TOTP_AAD: &str = "presence-totp";

/// Секрет TOTP на время сессии.
///
/// Достаётся при РАЗБЛОКИРОВКЕ, когда критичный ключ Vault и так в
/// руках, и держится в памяти до замка. Второй раз к железке за ним
/// идти нельзя: проверка присутствия идёт ДО траты PIN, и поход к карте
/// в этот момент сломал бы сам порядок, ради которого он заведён.
///
/// Наружу секрет не отдаётся ни одним действием сокета — в этом весь
/// смысл. Вредонос, который умеет дёргать сокет от имени человека,
/// не должен уметь посчитать код.
fn secret_cell() -> &'static Mutex<Option<Zeroizing<String>>> {
    static SECRET: OnceLock<Mutex<Option<Zeroizing<String>>>> = OnceLock::new();
    SECRET.get_or_init(|| Mutex::new(None))
}

/// Положить секрет на сессию (разблокировка) или забыть его (замок).
pub fn set_secret(s: Option<Zeroizing<String>>) {
    *secret_cell().lock().unwrap_or_else(|p| p.into_inner()) = s;
}

/// Заведён ли TOTP у этой сессии.
pub fn totp_armed() -> bool {
    secret_cell().lock().unwrap_or_else(|p| p.into_inner()).is_some()
}

/// Сходится ли код. Допускаем соседние окна: часы телефона и компьютера
/// расходятся на десятки секунд сплошь и рядом, и отказывать человеку,
/// который ввёл верный код, — худший способ научить его не доверять
/// защите.
pub fn totp_matches(code: &str) -> bool {
    let g = secret_cell().lock().unwrap_or_else(|p| p.into_inner());
    let Some(secret) = g.as_ref() else { return false };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let code = code.trim();
    [now.saturating_sub(30), now, now + 30].iter().any(|t| {
        crate::totp::code(secret, *t).map(|(c, _)| c == code).unwrap_or(false)
    })
}

/// Вооружён ли второй канал: настроен и включено подтверждение.
pub fn channel_armed() -> bool {
    crate::telegram::load().map(|c| c.confirm_crit).unwrap_or(false)
}

/// Чем доказывается присутствие на этой железке.
///
/// `touch_on` — что показала политика слота при разблокировке (см. поле
/// сессии в `daemon.rs`); сюда её ПЕРЕДАЮТ, а не спрашивают заново:
/// `status` опрашивают раз в секунду, и ходить за этим к карте на каждый
/// опрос значит завалить её APDU впустую.
///
/// Порядок не случаен: касание дешевле, быстрее и не требует сети, и
/// если оно работает — телефон дёргать незачем. Именно этого не хватало
/// прежнему `confirm_crit`: он был общим флагом и спрашивал чат даже у
/// ключа с исправной кнопкой.
pub fn how(dev: Kind, touch_on: Option<bool>) -> Proof {
    // Касанием считаем только ПОДТВЕРЖДЁННОЕ «включено»: у железки без
    // кнопки его нет вовсе, у ключа политику слота могли выключить при
    // выдаче (стенды так и заводят), а `None` значит «спросить не
    // удалось». Считать недоказанное доказанным — ровно тот сорт вранья,
    // из-за которого критичный уровень и оказался слабее обещанного.
    if dev.has_touch() && touch_on == Some(true) {
        return Proof::Touch;
    }
    if channel_armed() {
        return Proof::Channel;
    }
    // Код из аутентификатора: работает без сети и без кнопки. Он же
    // чинит ключ, у которого политику касания выключили при выдаче.
    if totp_armed() {
        return Proof::Totp;
    }
    Proof::None
}

pub fn require(
    dev: Kind,
    touch_on: Option<bool>,
    action: &str,
    target: &str,
) -> Result<Proof, Denied> {
    let proof = how(dev, touch_on);
    match proof {
        // Касание спросит сама карта на ECDH — здесь ждать нечего.
        Proof::Touch | Proof::None => Ok(proof),
        Proof::Totp => ask_totp(action, target),
        Proof::Channel => match crate::telegram::confirm(action, target, WAIT) {
            Ok(crate::telegram::Answer::Yes) => Ok(proof),
            Ok(crate::telegram::Answer::No) => Err(Denied::Declined),
            Ok(crate::telegram::Answer::Timeout) => Err(Denied::Refused(Proof::Channel)),
            // Канал не отвечает — не тупик, если есть код из
            // аутентификатора: он работает без сети, и ради этого
            // случая его и заводили. Тупик остаётся только там, где и
            // кода нет.
            Err(e) => {
                if totp_armed() {
                    ask_totp(action, target)
                } else {
                    Err(Denied::Unreachable(e.to_string()))
                }
            }
        },
    }
}

/// Спросить код из аутентификатора нативным окном.
///
/// Нативным, а не через клиента, ровно по той же причине, что и PIN:
/// код не должен заходить в браузер. Расширение видит имена записей и
/// значения полей — второй фактор в этот же канал класть нельзя.
fn ask_totp(action: &str, target: &str) -> Result<Proof, Denied> {
    // «Перевыпустить код присутствия «второй фактор»: код из приложения»
    // — так это читалось, пока действие и цель не развели. Фраза должна
    // складываться в предложение, а не в перечень слов.
    match crate::daemon::prompt_secret(
        &format!("{action} «{target}» — введите код из аутентификатора"),
        "Подтвердить",
    ) {
        Ok(Some(code)) if totp_matches(&code) => Ok(Proof::Totp),
        // Неверный код и нажатая «Отмена» — это ОТКАЗ, а не тупик:
        // человек здесь, просто ошибся или передумал. Пусть повторит.
        // Тупиком тут была отмена: она приезжала как presence_offline,
        // и приложение дорисовывало обходной путь на ровном месте.
        Ok(_) => Err(Denied::Refused(Proof::Totp)),
        // Тупик остаётся один — спросить нечем: в системе нет окна.
        Err(e) => Err(Denied::Unreachable(e.to_string())),
    }
}

/// Ответ сокета на отказ. `need` отделяет тупик от отказа человека:
/// интерфейс дорисовывает к первому путь через резервный код, ко
/// второму — ничего. Сам текст ошибки держим коротким и без подсказки
/// внутри: переводчик ошибок в приложении подменяет строку ЦЕЛИКОМ по
/// совпадению куска, и подсказка, вписанная сюда, потерялась бы вместе
/// с ней.
pub fn denied_json(d: Denied) -> serde_json::Value {
    match d {
        Denied::Refused(Proof::Totp) => serde_json::json!({
            "ok": false,
            "error": "код присутствия: не подтверждено"}),
        Denied::Refused(_) => serde_json::json!({
            "ok": false,
            "error": "второй канал: подтверждение не получено"}),
        // `need` говорит интерфейсу, что произошло НЕ недоразумение:
        // Vault закрыт, и человеку надо объяснить почему, а не
        // предлагать «повторить».
        Denied::Declined => serde_json::json!({
            "ok": false,
            "need": "presence_declined",
            "error": t2("выдача отклонена со второго устройства — Vault закрыт", "the request was declined from the second device — the vault is locked")}),
        Denied::Unreachable(e) => serde_json::json!({
            "ok": false,
            "need": "presence_offline",
            "error": format!("второй канал: {e}")}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// У железки без кнопки касание не может оказаться доказательством
    /// ни при каком состоянии карты.
    #[test]
    fn token_never_proves_by_touch() {
        assert!(!Kind::Rt.has_touch());
        assert_ne!(how(Kind::Rt, Some(true)), Proof::Touch);
    }

    /// Ключ с ВЫКЛЮЧЕННОЙ политикой касания доказательством не считается:
    /// это ровно та же дыра, что у токена без кнопки, и молчать о ней
    /// нельзя. `None` («спросить не удалось») — тоже не доказательство.
    #[test]
    fn key_with_touch_off_is_not_proof() {
        assert_ne!(how(Kind::Yubi, Some(false)), Proof::Touch);
        assert_ne!(how(Kind::Yubi, None), Proof::Touch);
    }

    /// Тупик и отказ человека должны различаться по проводу: интерфейс
    /// рисует по ним разное, и склеить их значит либо пугать резервным
    /// кодом на каждое «нет», либо не назвать выход там, где он нужен.
    #[test]
    fn dead_end_differs_from_refusal() {
        let refused = denied_json(Denied::Refused(Proof::Channel));
        let offline = denied_json(Denied::Unreachable("нет сети".into()));
        assert!(refused.get("need").is_none());
        assert_eq!(offline["need"], "presence_offline");
    }

    /// Отказ на КОДЕ не должен говорить про второй канал: у человека
    /// его может не быть вовсе, а читать про несуществующий канал —
    /// худший способ объяснить, что произошло.
    #[test]
    fn refusal_names_what_asked() {
        let code = denied_json(Denied::Refused(Proof::Totp));
        assert!(code["error"].as_str().unwrap().contains("код присутствия"));
        assert!(!code["error"].as_str().unwrap().contains("канал"));
        // И это по-прежнему ОТКАЗ, а не тупик.
        assert!(code.get("need").is_none());
    }

    /// «Промолчал» и «нажал Отклонить» — разные исходы по проводу.
    /// Склеить их значит либо закрывать Vault всякий раз, когда
    /// человек отошёл от телефона, либо не закрывать, когда он прямо
    /// сказал «это не я».
    #[test]
    fn decline_is_not_a_timeout() {
        assert_eq!(denied_json(Denied::Declined)["need"], "presence_declined");
        assert!(denied_json(Denied::Refused(Proof::Channel)).get("need").is_none());
    }
}
