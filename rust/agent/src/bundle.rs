
use crate::daemon::t2;
use crate::playbooks::{Meta, Run};
use crate::vault::Vault;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write as _;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 4] = b"SYB1";
const AAD: &[u8] = b"bundle-v1";

/// Один плейбук в переносе: YAML и мета как есть.
#[derive(Serialize, Deserialize)]
pub struct PlaybookItem {
    pub id: String,
    pub yaml: String,
    pub meta: Meta,
}

/// Всё содержимое переноса. Vault внутри — открытым JSON: файл целиком
/// лежит под AEAD того же DEK, что закрывал бы и копию Vault.
#[derive(Serialize, Deserialize)]
pub struct Bundle {
    /// Когда собран, unix-секунды.
    pub created: u64,
    /// Откуда собран (hostname) — для честного отчёта при импорте.
    #[serde(default)]
    pub host: String,
    pub vault: Vault,
    #[serde(default)]
    pub playbooks: Vec<PlaybookItem>,
    #[serde(default)]
    pub runs: Vec<Run>,
    /// Содержимое app-settings.json приложения, если есть.
    #[serde(default)]
    pub settings: Option<String>,
    /// Когда настройки последний раз правили на той машине, unix-секунды.
    ///
    /// Без метки синк настроек был односторонним и терял правки: чужое
    /// ОБЩЕЕ клалось поверх нашего ВСЕГДА, а собирается перенос уже
    /// после применения — значит сервер, добавленный на второй машине,
    /// затирался чужим ещё до того, как его успевали отправить. Найдено
    /// прогоном синка между двумя машинами.
    ///
    /// Правило теперь то же, что у записей Vault: старшая правка
    /// побеждает. Старые переносы метки не несут — там ноль, и наше
    /// местное считается свежее.
    #[serde(default)]
    pub settings_at: u64,
    /// Второй канал (telegram.json): чат и имя записи с токеном. Секрета
    /// в нём нет — сам токен лежит записью Vault и едет вместе с ним.
    #[serde(default)]
    pub telegram: Option<String>,
}

/// Что из настроек принадлежит РАБОЧЕМУ МЕСТУ, а что — машине.
///
/// Серверы, категории, теги и реестр «чем открывать» человек заводит
/// один раз и ждёт увидеть на любой своей машине. Тема, масштаб, вид
/// окна и язык — свойство конкретного компьютера: навязывать ноутбучную
/// тему рабочему монитору незачем.
pub const SHARED_KEYS: [&str; 7] =
    ["cats", "tags", "servers", "reg", "regOff", "regExtra", "categories"];

/// Насколько глубоко применяем настройки из переноса.
#[derive(PartialEq, Eq, Clone, Copy)]
pub enum Settings {
    /// Не трогать вовсе.
    No,
    /// Только общее рабочее место: серверы, категории, теги, реестр,
    /// второй канал. Местное (тема, масштаб, язык) остаётся своим.
    Shared,
    /// Всё целиком, включая местное — это перенос рабочего места
    /// на новую машину (`import --settings`).
    Full,
}

/// Сериализовать → brotli → AES-256-GCM(обычный DEK).
/// Формат: MAGIC(4) | версия(1) | nonce(12) | шифротекст.
pub fn encode(b: &Bundle, dek_n: &[u8; 32]) -> Result<Vec<u8>> {
    let mut json = serde_json::to_vec(b).context(t2("сериализация переноса", "serialising the bundle"))?;
    let mut packed = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut packed, 4096, 11, 22);
        w.write_all(&json).context("brotli")?;
    }
    json.zeroize();

    let mut nonce = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
    let ct = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(dek_n))
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &packed, aad: AAD })
        .map_err(|_| anyhow!("{}", t2("шифрование переноса", "encrypting the bundle")))?;
    packed.zeroize();

    let mut out = Vec::with_capacity(17 + ct.len());
    out.extend_from_slice(MAGIC);
    out.push(1);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decode(bytes: &[u8], dek_n: &[u8; 32]) -> Result<Bundle> {
    if bytes.len() < 17 + 16 || &bytes[..4] != MAGIC {
        bail!("{}", t2("это не файл переноса xFloat", "this is not an xFloat bundle file"));
    }
    if bytes[4] != 1 {
        bail!("{}", crate::f2!("версия переноса {} нам незнакома — файл собран другой сборкой", "bundle version {} is unknown to us — the file was made by another build", bytes[4]));
    }
    let (nonce, ct) = bytes[5..].split_at(12);
    let packed = Zeroizing::new(
        Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(dek_n))
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: AAD })
            .map_err(|_| anyhow!("{}", t2("перенос не расшифровать — не тот ключ или битый файл", "the bundle cannot be decrypted — wrong key or a damaged file")))?,
    );
    let mut json = Vec::new();
    {
        use std::io::Read;
        let mut r = brotli::Decompressor::new(&packed[..], 4096);
        r.read_to_end(&mut json).context("brotli decompress")?;
    }
    let json = Zeroizing::new(json);
    serde_json::from_slice(&json).context(t2("разбор переноса", "parsing the bundle"))
}

/// Настройки приложения лежат в ЕГО каталоге, а не в каталоге службы:
/// на Linux это разные места (см. `daemon::config_dir`).
fn settings_path() -> std::path::PathBuf {
    crate::daemon::config_dir().join("app-settings.json")
}

fn telegram_path() -> std::path::PathBuf {
    crate::daemon::dir().join("telegram.json")
}

/// Снимок общих настроек на момент прошлого сведения — «база».
///
/// Без него сравнивать нечего: видно только «моё» и «чужое», а кто из
/// двоих ПРАВИЛ, а кто просто не трогал — неизвестно. Живёт в каталоге
/// службы, а не приложения: это состояние синка, не настройка человека.
fn settings_base_path() -> std::path::PathBuf {
    crate::daemon::dir().join("settings-base.json")
}

fn settings_base() -> Option<Value> {
    std::fs::read_to_string(settings_base_path())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
}

/// Запомнить базу по тому, что сейчас лежит на диске.
///
/// Зовётся ПОСЛЕ удачного пуша: то, что мы отправили, и есть общее
/// согласие. Без этого база не заводилась вовсе на машине, которая
/// первой пришла в пустой репозиторий: принимать ей нечего, а значит и
/// записывать нечего — и следующее сведение снова решалось одной меткой
/// файла, то есть теряло правку по другому ключу.
pub fn remember_settings_base() {
    let mine: Value = std::fs::read_to_string(settings_path())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({}));
    save_settings_base(&mine);
}

/// Запомнить, на чём сошлись, — по общим ключам и только по ним.
fn save_settings_base(v: &Value) {
    let mut base = json!({});
    for k in SHARED_KEYS {
        if let Some(x) = v.get(k) {
            base[k] = x.clone();
        }
    }
    if let Ok(t) = serde_json::to_string(&base) {
        let _ = std::fs::write(settings_base_path(), t);
    }
}

/// Собрать перенос: Vault приходит от вызывающего (он уже открыт картой),
/// остальное читается с диска этой машины.
pub fn collect(vault: Vault) -> Result<Bundle> {
    Ok(Bundle {
        created: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        host: std::process::Command::new("hostname")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default(),
        vault,
        playbooks: crate::playbooks::export_all()?
            .into_iter()
            .map(|(id, yaml, meta)| PlaybookItem { id, yaml, meta })
            .collect(),
        runs: crate::playbooks::read_runs(None)?,
        settings: std::fs::read_to_string(settings_path()).ok(),
        settings_at: file_mtime(&settings_path()),
        telegram: std::fs::read_to_string(telegram_path()).ok(),
    })
}

/// Когда файл правили последний раз, unix-секунды. Нет файла — 0.
fn file_mtime(p: &std::path::Path) -> u64 {
    std::fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Итог применения не-Vaultой части переноса.
#[derive(Default)]
pub struct Applied {
    pub playbooks_added: usize,
    pub playbooks_updated: usize,
    pub runs_added: usize,
    pub settings_written: bool,
}

/// Применить всё, кроме Vault (им занимается демон — слияние и запись
/// через карту). Плейбуки: новый — кладём, отличающийся — перезаписываем
/// версией из переноса (это перенос рабочего места, а не двусторонний
/// синк), совпадающий — не трогаем. Журнал — дописываем недостающие
/// строки. Настройки — только если локальных нет либо просят явно.
pub fn apply(b: &Bundle, mode: Settings) -> Result<Applied> {
    let mut out = Applied::default();
    for p in &b.playbooks {
        match crate::playbooks::get(&p.id) {
            Ok((yaml, meta)) => {
                let same = yaml == p.yaml
                    && serde_json::to_value(&meta).ok() == serde_json::to_value(&p.meta).ok();
                if !same {
                    crate::playbooks::save(&p.id, Some(&p.yaml), Some(p.meta.clone()))?;
                    out.playbooks_updated += 1;
                }
            }
            Err(_) => {
                crate::playbooks::save(&p.id, Some(&p.yaml), Some(p.meta.clone()))?;
                out.playbooks_added += 1;
            }
        }
    }
    out.runs_added = crate::playbooks::import_runs(&b.runs)?;
    out.settings_written = apply_settings(b, mode)?;
    Ok(out)
}

/// Чужое ОБЩЕЕ поверх нашего; местное не трогаем вовсе. Возвращает
/// готовый файл и признак «что-то изменилось» — лишняя запись сбивала бы
/// mtime на ровном месте.
/// Слияние общих настроек ПО КАЖДОМУ КЛЮЧУ, а не всем набором сразу.
///
/// Правило одной метки на весь файл теряло правки молча, и найдено это
/// прогоном двух машин на Fedora, а не чтением. Б правит серверы, А
/// правит теги позже. У А файл свежее — значит А не берёт с сервера
/// НИЧЕГО и кладёт туда своё состояние, в котором серверов Б нет. Б
/// синхронизируется следом, видит чужое свежее и берёт его целиком —
/// вместе с пустыми серверами. Правка Б исчезает с обеих машин, и никто
/// ничего не говорит. Это та же беда, что чинили в прошлую сессию, но на
/// уровень ниже: там теряли файл, здесь — ключ.
///
/// Лечится «базой» — снимком того, на чём сошлись прошлый раз. С ней
/// видно, КТО правил:
///   * равны — брать нечего;
///   * моё совпало с базой — правил он, беру чужое;
///   * чужое совпало с базой — правил я, оставляю своё;
///   * правили оба — это настоящее расхождение, и вот ТУТ решает метка
///     файла: старшая правка побеждает, как у записей Vault.
///
/// Базы нет (первый синк после обновления) — ведём себя как раньше, по
/// метке файла: угадывать, кто что правил, не из чего.
fn merge_shared3(
    mine: &Value,
    theirs_raw: &str,
    base: Option<&Value>,
    theirs_newer: bool,
) -> (Value, bool) {
    let theirs: Value = serde_json::from_str(theirs_raw).unwrap_or_else(|_| json!({}));
    let mut out = if mine.is_object() { mine.clone() } else { json!({}) };
    let mut changed = false;
    for k in SHARED_KEYS {
        let Some(t) = theirs.get(k) else { continue };
        let m = out.get(k);
        if m == Some(t) {
            continue;
        }
        let take = match base.and_then(|b| b.get(k)) {
            // Моё не отличается от базы — я этот ключ не трогал.
            Some(b) if m == Some(b) => true,
            // Чужое не отличается от базы — не трогал он.
            Some(b) if t == b => false,
            // Правили оба либо база молчит — по метке файла.
            _ => theirs_newer,
        };
        if take {
            out[k] = t.clone();
            changed = true;
        }
    }
    (out, changed)
}

/// Настройки: что взять из переноса.
///
/// `Full` — целиком (перенос рабочего места на чистую машину). `Shared` —
/// только общие ключи, и ТОЛЬКО они: своя тема, свой масштаб и свой язык
/// остаются свойством машины, а серверы, категории, теги и реестр
/// приезжают.
///
/// Отсутствие местного файла раньше уводило `Shared` в ветку «писать
/// целиком», и на чистой машине первый же синк привозил чужую тему —
/// вопреки правилу, записанному тут же строкой выше. Найдено прогоном
/// синка между двумя машинами: у второй не было файла настроек, и она
/// перекрасилась под первую.
fn apply_settings(b: &Bundle, mode: Settings) -> Result<bool> {
    if mode == Settings::No {
        return Ok(false);
    }
    let mut wrote = false;
    if let Some(theirs) = &b.settings {
        let local = settings_path();
        // Каталог настроек может не существовать вовсе.
        //
        // Служба заводит СВОЙ каталог при старте, а на Linux настройки
        // приложения живут в другом месте — и до первого запуска окна
        // его нет. Значит на свежей машине, где окно ещё не открывали,
        // синк падал ЦЕЛИКОМ: не «настройки не приехали», а весь синк
        // с текстом «запись настроек приложения». Ровно тот случай,
        // ради которого синк и заводят — вторая машина.
        //
        // На маке каталоги совпадают, и служба создаёт его сама, —
        // поэтому там этого никогда не видели.
        if let Some(up) = local.parent() {
            std::fs::create_dir_all(up).context(t2("каталог настроек приложения", "the application settings directory"))?;
        }
        if mode == Settings::Full {
            std::fs::write(&local, theirs).context(t2("запись настроек приложения", "writing the application settings"))?;
            wrote = true;
        } else {
            // Метка файла решает ТОЛЬКО настоящее расхождение — когда
            // ключ правили с обеих сторон. Раньше она решала за весь
            // файл разом, и правка по другому ключу пропадала молча;
            // разбор — у `merge_shared3`.
            //
            // Равенство считаем в пользу чужого: у файлов, никем не
            // тронутых, метки совпадают, а слияние в этом случае всё
            // равно ничего не меняет и файла не касается.
            //
            // Нет местного файла — начинаем с пустого объекта, а не с
            // чужого целиком: тогда в него лягут ровно общие ключи.
            let mine: Value = std::fs::read_to_string(&local)
                .ok()
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_else(|| json!({}));
            let (merged, changed) = merge_shared3(
                &mine,
                theirs,
                settings_base().as_ref(),
                b.settings_at >= file_mtime(&local),
            );
            if changed {
                std::fs::write(&local, serde_json::to_string_pretty(&merged)?)
                    .context(t2("запись настроек приложения", "writing the application settings"))?;
                wrote = true;
            }
            // На чём сошлись — то и база следующего сведения. Пишем
            // ВСЕГДА, даже когда менять было нечего: «нечего менять» —
            // это тоже согласие, и без записи база не завелась бы вовсе.
            save_settings_base(&merged);
        }
    }
    if let Some(tg) = &b.telegram {
        let p = telegram_path();
        if std::fs::read_to_string(&p).ok().as_deref() != Some(tg.as_str()) {
            std::fs::write(&p, tg).context(t2("запись второго канала", "writing the second channel"))?;
            wrote = true;
        }
    }
    Ok(wrote)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::Record;

    #[test]
    fn shared_settings_travel_local_ones_stay() {
        let mine = json!({"theme": "paper", "textScale": 1.2, "servers": []});
        let theirs = json!({"theme": "term", "textScale": 0.9,
                            "servers": [{"host": "srv"}], "cats": {"web": 1}});
        let (out, changed) = merge_shared3(&mine, &theirs.to_string(), None, true);
        assert!(changed);
        assert_eq!(out["theme"], "paper", "тема осталась местной");
        assert_eq!(out["textScale"], 1.2, "масштаб остался местным");
        assert_eq!(out["servers"], theirs["servers"], "серверы приехали");
        assert_eq!(out["cats"], theirs["cats"], "категории приехали");
    }

    /// Чистая машина — тот же случай, а не исключение.
    ///
    /// Прежде отсутствие местного файла уводило синк в ветку «писать
    /// целиком», и первая же синхронизация привозила чужую тему. Найдено
    /// прогоном между двумя машинами, а не чтением: вторая перекрасилась
    /// под первую.
    #[test]
    fn clean_machine_gets_shared_only() {
        let mine = json!({});
        let theirs = json!({"theme": "midnight", "textScale": 0.9, "lang": "en",
                            "servers": [{"host": "srv"}]});
        let (out, changed) = merge_shared3(&mine, &theirs.to_string(), None, true);
        assert!(changed);
        assert_eq!(out["servers"], theirs["servers"], "серверы приехали");
        assert!(out.get("theme").is_none(), "тема осталась за той машиной");
        assert!(out.get("textScale").is_none(), "масштаб остался за той машиной");
        assert!(out.get("lang").is_none(), "язык остался за той машиной");
    }

    #[test]
    fn merge_without_changes_does_not_touch_file() {
        let mine = json!({"servers": [{"host": "srv"}], "theme": "paper"});
        let theirs = json!({"servers": [{"host": "srv"}], "theme": "term"});
        let (_, changed) = merge_shared3(&mine, &theirs.to_string(), None, true);
        assert!(!changed, "общее совпадает — писать нечего");
    }

    /// Правки по РАЗНЫМ ключам не должны затирать друг друга.
    ///
    /// Найдено прогоном двух машин на Fedora. Б правит серверы, А правит
    /// теги позже. По старому правилу у А файл свежее — значит А не
    /// берёт ничего и кладёт своё поверх, а серверов Б в нём нет. Б
    /// потом забирает это себе, и его правка исчезает с ОБЕИХ машин
    /// молча.
    #[test]
    fn edits_to_different_keys_survive_both() {
        let base = json!({"servers": [], "tags": {"work": 1}});
        // У А свежее (theirs_newer = false), но серверов А не трогала.
        let mine = json!({"servers": [], "tags": {"work": 1, "infra": 2}});
        let theirs = json!({"servers": [{"host": "srv-b"}], "tags": {"work": 1}});
        let (out, changed) =
            merge_shared3(&mine, &theirs.to_string(), Some(&base), false);
        assert!(changed);
        assert_eq!(out["servers"], theirs["servers"], "серверы Б приехали");
        assert_eq!(out["tags"], mine["tags"], "теги А остались");
    }

    /// Не трогал ключ он — моё остаётся, даже если его файл свежее.
    #[test]
    fn their_untouched_key_does_not_overwrite_mine() {
        let base = json!({"servers": [{"host": "old"}]});
        let mine = json!({"servers": [{"host": "new"}]});
        let theirs = json!({"servers": [{"host": "old"}]});
        let (out, changed) =
            merge_shared3(&mine, &theirs.to_string(), Some(&base), true);
        assert!(!changed, "он этот ключ не правил — брать нечего");
        assert_eq!(out["servers"], mine["servers"]);
    }

    /// Правили ОБА — вот тут и решает метка файла, как у записей Vault.
    #[test]
    fn real_conflict_falls_back_to_mtime() {
        let base = json!({"servers": [{"host": "old"}]});
        let mine = json!({"servers": [{"host": "mine"}]});
        let theirs = json!({"servers": [{"host": "theirs"}]});

        let (out, _) = merge_shared3(&mine, &theirs.to_string(), Some(&base), true);
        assert_eq!(out["servers"][0]["host"], "theirs", "их правка свежее");

        let (out, changed) =
            merge_shared3(&mine, &theirs.to_string(), Some(&base), false);
        assert!(!changed, "наша правка свежее — своё и оставили");
        assert_eq!(out["servers"][0]["host"], "mine");
    }

    fn rec(name: &str) -> Record {
        Record {
            mtime: 0,
            name: name.into(),
            category: "web".into(),
            addr: String::new(),
            tag: None,
            tier: "norm".into(),
            auth: vec!["pass".into()],
            secret: "s".into(),
            sealed: None,
            username: "u".into(),
            desc: String::new(),
            note: String::new(),
            changed: 1,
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

    fn sample() -> Bundle {
        Bundle {
            created: 42,
            settings_at: 0,
            host: "test-host".into(),
            vault: Vault { schema: 2, records: vec![rec("a"), rec("b")], graves: Vec::new(),
                           presence_totp: None },
            playbooks: vec![PlaybookItem {
                id: "wg".into(),
                yaml: "---\n- hosts: all\n".into(),
                meta: Meta { name: "WireGuard".into(), ..Default::default() },
            }],
            runs: vec![Run {
                ts: 7,
                id: "wg".into(),
                check: false,
                ok: true,
                rc: 0,
                hosts: vec!["h1".into()],
                tail: "ok".into(),
            }],
            settings: Some("{\"theme\":\"dark\"}".into()),
            telegram: None,
        }
    }

    #[test]
    fn bundle_roundtrip() {
        let dek = [9u8; 32];
        let bytes = encode(&sample(), &dek).unwrap();
        let back = decode(&bytes, &dek).unwrap();
        assert_eq!(back.created, 42);
        assert_eq!(back.host, "test-host");
        assert_eq!(back.vault.records.len(), 2);
        assert_eq!(back.playbooks[0].id, "wg");
        assert_eq!(back.runs[0].ts, 7);
        assert_eq!(back.settings.as_deref(), Some("{\"theme\":\"dark\"}"));
    }

    #[test]
    fn wrong_dek_rejected() {
        let dek = [9u8; 32];
        let bytes = encode(&sample(), &dek).unwrap();
        let mut wrong = dek;
        wrong[0] ^= 1;
        assert!(decode(&bytes, &wrong).is_err(), "чужой ключ не открывает перенос");
    }

    #[test]
    fn foreign_bytes_rejected() {
        let dek = [9u8; 32];
        assert!(decode(b"not a bundle at all, definitely", &dek).is_err());
        assert!(decode(&[], &dek).is_err());
        // Правильный MAGIC, но незнакомая версия.
        let mut fake = b"SYB1".to_vec();
        fake.push(9);
        fake.extend_from_slice(&[0u8; 40]);
        let e = match decode(&fake, &dek) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("незнакомая версия не должна разбираться"),
        };
        assert!(e.contains("версия"), "{e}");
    }

    #[test]
    fn tampered_ct_rejected() {
        let dek = [9u8; 32];
        let mut bytes = encode(&sample(), &dek).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert!(decode(&bytes, &dek).is_err(), "подмена байта ловится AEAD");
    }
}
