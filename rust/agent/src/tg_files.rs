
use crate::mail::{size_words, FilePart, Files, ATTACH_CAP, MAX_FILES};
use crate::daemon::t2;
use serde_json::{json, Value};

/// Больше Bot API боту не отдаёт (getFile).
pub(crate) const BOT_GET_CAP: u64 = 20 * 1024 * 1024;
/// Подпись к файлу у Telegram — до 1024 знаков UTF-16; длиннее — отдельным
/// сообщением перед файлами.
const CAPTION_CAP: usize = 1024;

/// Файл в сообщении: имя и размер видит агент, `handle` (id файла TDLib
/// или file_id Bot API) остаётся в службе.
#[derive(Clone, Debug, PartialEq, Default)]
pub(crate) struct TgFile {
    pub name: String,
    pub size: u64,
    pub handle: String,
    /// Отправитель запретил сохранять (защищённый чат, «посмотреть раз»).
    pub locked: bool,
}

impl TgFile {
    pub(crate) fn json(&self) -> Value {
        let mut v = json!({"name": self.name, "size": self.size});
        if self.locked {
            v["locked"] = json!(true);
        }
        v
    }

    fn new(name: &str, fallback: String, size: u64, handle: String) -> Option<TgFile> {
        if handle.is_empty() {
            return None;
        }
        let clean: String = name.chars().filter(|c| !c.is_control()).take(200).collect();
        let name = if clean.trim().is_empty() { fallback } else { clean.trim().to_string() };
        Some(TgFile { name, size, handle, locked: false })
    }
}

/// Имя для того, у чего своего имени нет: «фото-123.jpg».
fn plain_name(word: &str, id: i64, ext: &str) -> String {
    format!("{word}-{id}.{ext}")
}

/// Файл из сообщения TDLib (`message` целиком).
pub(crate) fn of_td(m: &Value) -> Option<TgFile> {
    let c = m.get("content")?;
    let id = m.get("id").and_then(Value::as_i64).unwrap_or(0);
    let text = |p: &str| c.pointer(p).and_then(Value::as_str).unwrap_or("");
    let (file, name, fallback) = match c.get("@type").and_then(Value::as_str)? {
        "messageDocument" => (c.pointer("/document/document"), text("/document/file_name"),
            plain_name(t2("файл", "file"), id, "bin")),
        // Размеров у фото несколько — берём самый крупный.
        "messagePhoto" => (c.pointer("/photo/sizes").and_then(Value::as_array)
            .and_then(|l| l.iter().max_by_key(|s| s["width"].as_i64().unwrap_or(0) * s["height"].as_i64().unwrap_or(0)))
            .and_then(|s| s.get("photo")), "", plain_name(t2("фото", "photo"), id, "jpg")),
        "messageVideo" => (c.pointer("/video/video"), text("/video/file_name"), plain_name(t2("видео", "video"), id, "mp4")),
        "messageAnimation" => (c.pointer("/animation/animation"), text("/animation/file_name"),
            plain_name(t2("гиф", "gif"), id, "mp4")),
        "messageAudio" => (c.pointer("/audio/audio"), text("/audio/file_name"), plain_name(t2("аудио", "audio"), id, "mp3")),
        "messageVoiceNote" => (c.pointer("/voice_note/voice"), "", plain_name(t2("голосовое", "voice"), id, "ogg")),
        "messageVideoNote" => (c.pointer("/video_note/video"), "", plain_name(t2("видеосообщение", "video-note"), id, "mp4")),
        _ => return None,
    };
    let f = file?;
    let n = |k: &str| f.get(k).and_then(Value::as_u64).unwrap_or(0);
    let size = if n("size") > 0 { n("size") } else { n("expected_size") };
    let handle = f.get("id").and_then(Value::as_i64).filter(|x| *x > 0).map(|x| x.to_string()).unwrap_or_default();
    let mut out = TgFile::new(name, fallback, size, handle)?;
    out.locked = m.get("can_be_saved").and_then(Value::as_bool) == Some(false)
        || m.get("self_destruct_type").is_some_and(|v| !v.is_null());
    Some(out)
}

/// Файл из сообщения Bot API.
pub(crate) fn of_bot(m: &Value) -> Option<TgFile> {
    let id = m.get("message_id").and_then(Value::as_i64).unwrap_or(0);
    // «animation» приходит вместе с «document» — это один и тот же файл.
    let kinds = [("animation", t2("гиф", "gif"), "mp4"), ("document", t2("файл", "file"), "bin"),
        ("video", t2("видео", "video"), "mp4"), ("audio", t2("аудио", "audio"), "mp3"),
        ("voice", t2("голосовое", "voice"), "ogg"), ("video_note", t2("видеосообщение", "video-note"), "mp4")];
    let (f, fallback) = match m.get("photo").and_then(Value::as_array) {
        Some(l) => (l.iter().max_by_key(|s| s["width"].as_i64().unwrap_or(0) * s["height"].as_i64().unwrap_or(0))?,
            plain_name(t2("фото", "photo"), id, "jpg")),
        None => kinds.iter().find_map(|(k, word, ext)| m.get(*k).map(|f| (f, plain_name(word, id, ext))))?,
    };
    let s = |k: &str| f.get(k).and_then(Value::as_str).unwrap_or("");
    let mut out = TgFile::new(s("file_name"), fallback, f.get("file_size").and_then(Value::as_u64).unwrap_or(0),
        s("file_id").to_string())?;
    out.locked = m.get("has_protected_content").and_then(Value::as_bool) == Some(true);
    Some(out)
}

/// Передача или экспорт xFloat — по имени или по первым байтам.
pub(crate) fn is_transfer(name: &str, bytes: &[u8]) -> bool {
    name.trim().to_lowercase().ends_with(".xfs") || crate::share::is_sealed(bytes)
}

pub(crate) fn transfer_refusal(name: &str) -> String {
    crate::f2!("{} — передача паролей xFloat, агентам не отдаётся: её открывает получатель",
        "{} — an xFloat password transfer, not given to agents: the recipient opens it", name)
}

/// Достать файлы сообщений под общий предел. Размер сверяется до загрузки:
/// ради отказа десятки мегабайт не качаем.
pub(crate) fn collect(files: &[TgFile], fetch: &dyn Fn(&TgFile) -> Result<Vec<u8>, String>) -> Files {
    let mut out = Files::default();
    let mut total = 0usize;
    let later = |name: &str| crate::f2!("{} — не влезло в 25 МБ за раз, запроси его отдельно по message_id",
        "{} — did not fit into 25 MB at once, ask for it separately by message_id", name);
    for f in files {
        if f.locked {
            out.skipped.push(crate::f2!("{} — отправитель запретил сохранять", "{} — the sender forbade saving it", f.name));
            continue;
        }
        if is_transfer(&f.name, &[]) {
            out.skipped.push(transfer_refusal(&f.name));
            continue;
        }
        if f.size > ATTACH_CAP as u64 {
            out.skipped.push(crate::mail::too_big(&f.name));
            continue;
        }
        if total + f.size as usize > ATTACH_CAP || out.got.len() >= MAX_FILES {
            out.skipped.push(later(&f.name));
            continue;
        }
        match fetch(f) {
            Ok(b) if is_transfer("", &b) => out.skipped.push(transfer_refusal(&f.name)),
            // Размер бывает неизвестен заранее — сверяем и по факту.
            Ok(b) if b.len() > ATTACH_CAP => out.skipped.push(crate::mail::too_big(&f.name)),
            Ok(b) if total + b.len() > ATTACH_CAP => out.skipped.push(later(&f.name)),
            Ok(b) => {
                total += b.len();
                out.got.push(FilePart { name: f.name.clone(), bytes: b });
            }
            Err(e) => out.skipped.push(format!("{} — {e}", f.name)),
        }
    }
    out
}

pub(crate) fn ask_words(files: &[FilePart]) -> String {
    crate::f2!("Файлы ({}, {}): {}", "Files ({}, {}): {}", files.len(),
        size_words(files.iter().map(|f| f.bytes.len()).sum()), crate::mail::files_words(files, 200, true))
}

/// Влезет ли текст в подпись к файлу.
pub(crate) fn fits_caption(text: &str) -> bool {
    text.encode_utf16().count() <= CAPTION_CAP
}

/// Сколько ждать передачу файла: запас плюс время на медленной сети (100 КБ/с).
pub(crate) fn secs_for(size: u64, base: u64) -> u64 {
    base + (size / (100 * 1024)).min(300)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fayl_iz_soobshcheniya_tdlib() {
        let m = |c: Value| json!({"@type": "message", "id": 7, "can_be_saved": true, "content": c});
        let f = |id: i64, n: u64| json!({"@type": "file", "id": id, "size": n, "expected_size": n + 1});
        let d = of_td(&m(json!({"@type": "messageDocument", "document": {"file_name": "a\u{0}.pdf", "document": f(3, 10)}}))).unwrap();
        assert_eq!((d.name.as_str(), d.size, d.handle.as_str(), d.locked), ("a.pdf", 10, "3", false));
        // Фото — самый крупный размер, имя — своё.
        let p = of_td(&m(json!({"@type": "messagePhoto", "photo": {"sizes": [
            {"width": 90, "height": 90, "photo": f(1, 1)}, {"width": 1280, "height": 960, "photo": f(2, 0)},
            {"width": 320, "height": 240, "photo": f(4, 5)}]}}))).unwrap();
        assert_eq!((p.name.as_str(), p.size, p.handle.as_str()), ("фото-7.jpg", 1, "2"));
        let v = of_td(&m(json!({"@type": "messageVoiceNote", "voice_note": {"voice": f(5, 9)}}))).unwrap();
        assert_eq!(v.name, "голосовое-7.ogg");
        assert!(of_td(&m(json!({"@type": "messageText", "text": {"text": "привет"}}))).is_none());
        // Запрет сохранять и «посмотреть один раз».
        let mut x = m(json!({"@type": "messageVideo", "video": {"video": f(6, 9), "file_name": "v.mp4"}}));
        x["can_be_saved"] = json!(false);
        assert!(of_td(&x).unwrap().locked);
        x["can_be_saved"] = json!(true);
        x["self_destruct_type"] = json!({"@type": "messageSelfDestructTypeImmediately"});
        assert!(of_td(&x).unwrap().locked);
    }

    #[test]
    fn fayl_iz_soobshcheniya_bota() {
        let f = of_bot(&json!({"message_id": 4, "photo": [{"file_id": "s", "width": 9, "height": 9, "file_size": 1},
            {"file_id": "b", "width": 90, "height": 90, "file_size": 8}]})).unwrap();
        assert_eq!((f.name.as_str(), f.handle.as_str(), f.size), ("фото-4.jpg", "b", 8));
        let d = of_bot(&json!({"message_id": 4, "document": {"file_id": "d", "file_name": "x.csv"}})).unwrap();
        assert_eq!((d.name.as_str(), d.size), ("x.csv", 0));
        assert!(of_bot(&json!({"message_id": 4, "photo": [{}]})).is_none());
        assert!(of_bot(&json!({"message_id": 4, "text": "x"})).is_none());
    }

    #[test]
    fn otdayotsya_tolko_mozhno_i_pod_predel() {
        const MB: u64 = 1024 * 1024;
        let f = |n: &str, size: u64| TgFile { name: n.into(), size, handle: n.into(), locked: false };
        let asked = std::cell::RefCell::new(Vec::new());
        let fetch = |x: &TgFile| {
            asked.borrow_mut().push(x.name.clone());
            match x.name.as_str() {
                "переименовали.bin" => Ok(b"XFS1....".to_vec()),
                "обрыв.bin" => Err("нет сети".to_string()),
                _ => Ok(vec![1u8; x.size as usize]),
            }
        };
        let list = [f("a.pdf", 3), TgFile { locked: true, ..f("нельзя.jpg", 3) }, f("передача.XFS", 3), f("переименовали.bin", 8),
            f("огромный.zip", 26 * MB), f("b.bin", 20 * MB), f("c.bin", 10 * MB), f("обрыв.bin", 1), f("d.txt", 1)];
        let r = collect(&list, &fetch);
        assert_eq!(r.got.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["a.pdf", "b.bin", "d.txt"]);
        assert_eq!(r.skipped.len(), 6, "{:?}", r.skipped);
        assert!(r.skipped.iter().any(|s| s.contains("c.bin") && s.contains("message_id")));
        // Заведомо не отдаваемое не качаем вовсе.
        for n in ["нельзя.jpg", "передача.XFS", "огромный.zip", "c.bin"] {
            assert!(!asked.borrow().iter().any(|x| x == n), "{n}");
        }
    }
}
