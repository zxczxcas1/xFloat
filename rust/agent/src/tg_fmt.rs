
use serde_json::{json, Value};

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Bold,
    Italic,
    /// Моноширинный кусок: в Telegram — копируется касанием.
    Code,
    /// Ссылка под словами.
    Link(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entity {
    /// Начало и длина — в единицах UTF-16.
    pub offset: usize,
    pub length: usize,
    pub kind: Kind,
}

/// Текст с разметкой. Собирается по кускам: `plain`, `bold`, `code`…
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fmt {
    pub text: String,
    pub entities: Vec<Entity>,
    /// Те же куски для HTML (Bot API) — чтобы не восстанавливать
    /// разметку по смещениям обратно.
    html: String,
}

/// В сообщении бывает пароль к файлу — стираем, уходя.
impl Drop for Fmt {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.text.zeroize();
        self.html.zeroize();
    }
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Экранирование для HTML Bot API: только эти три знака (и кавычка —
/// в атрибуте ссылки).
pub fn html_esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            c => o.push(c),
        }
    }
    o
}

impl Fmt {
    pub fn new() -> Fmt {
        Fmt::default()
    }

    fn piece(mut self, s: &str, kind: Option<Kind>) -> Fmt {
        let offset = utf16_len(&self.text);
        let length = utf16_len(s);
        self.text.push_str(s);
        let e = html_esc(s);
        match &kind {
            None => self.html.push_str(&e),
            Some(Kind::Bold) => self.html.push_str(&format!("<b>{e}</b>")),
            Some(Kind::Italic) => self.html.push_str(&format!("<i>{e}</i>")),
            Some(Kind::Code) => self.html.push_str(&format!("<code>{e}</code>")),
            Some(Kind::Link(u)) => self.html.push_str(&format!("<a href=\"{}\">{e}</a>", html_esc(u))),
        }
        if let Some(kind) = kind {
            if length > 0 {
                self.entities.push(Entity { offset, length, kind });
            }
        }
        self
    }

    pub fn plain(self, s: &str) -> Fmt {
        self.piece(s, None)
    }

    pub fn bold(self, s: &str) -> Fmt {
        self.piece(s, Some(Kind::Bold))
    }

    pub fn italic(self, s: &str) -> Fmt {
        self.piece(s, Some(Kind::Italic))
    }

    pub fn code(self, s: &str) -> Fmt {
        self.piece(s, Some(Kind::Code))
    }

    pub fn link(self, s: &str, url: &str) -> Fmt {
        self.piece(s, Some(Kind::Link(url.to_string())))
    }

    /// `formattedText` для TDLib.
    pub fn to_td(&self) -> Value {
        let ents: Vec<Value> = self
            .entities
            .iter()
            .map(|e| {
                let ty = match &e.kind {
                    Kind::Bold => json!({"@type": "textEntityTypeBold"}),
                    Kind::Italic => json!({"@type": "textEntityTypeItalic"}),
                    Kind::Code => json!({"@type": "textEntityTypeCode"}),
                    Kind::Link(u) => json!({"@type": "textEntityTypeTextUrl", "url": u}),
                };
                json!({"@type": "textEntity", "offset": e.offset, "length": e.length, "type": ty})
            })
            .collect();
        json!({"@type": "formattedText", "text": self.text, "entities": ents})
    }

    /// Текст для Bot API с `parse_mode=HTML`.
    pub fn to_html(&self) -> &str {
        &self.html
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Смещения — в UTF-16: «Ключ» — 4 единицы, «🔑» — 2, хотя байтов
    /// у них 8 и 4.
    #[test]
    fn smeshcheniya_v_utf16() {
        let f = Fmt::new().plain("🔑 ").bold("Ключ").plain(" — ").code("panic foam").plain("\n").link("сайт", "https://x.y/?a=1&b=2");
        assert_eq!(f.text, "🔑 Ключ — panic foam\nсайт");
        assert_eq!(f.entities[0], Entity { offset: 3, length: 4, kind: Kind::Bold });
        assert_eq!(f.entities[1], Entity { offset: 10, length: 10, kind: Kind::Code });
        assert_eq!(f.entities[2].offset, 21);
        assert_eq!(f.entities[2].length, 4);
        // Проверка без ручного счёта: кусок текста по смещениям UTF-16
        // — ровно то, что размечали.
        let u: Vec<u16> = f.text.encode_utf16().collect();
        let cut = |e: &Entity| String::from_utf16(&u[e.offset..e.offset + e.length]).unwrap();
        assert_eq!(cut(&f.entities[0]), "Ключ");
        assert_eq!(cut(&f.entities[1]), "panic foam");
        assert_eq!(cut(&f.entities[2]), "сайт");
        let td = f.to_td();
        assert_eq!(td["@type"], "formattedText");
        assert_eq!(td["entities"][2]["type"]["@type"], "textEntityTypeTextUrl");
        assert_eq!(td["entities"][2]["type"]["url"], "https://x.y/?a=1&b=2");
        assert_eq!(td["entities"][1]["type"]["@type"], "textEntityTypeCode");
    }

    #[test]
    fn html_dlya_bota_ekraniruetsya() {
        let f = Fmt::new().bold("A<b>&").plain(" x > y \"q\"").link("ссылка", "https://a.b/?x=1&y=\"2\"");
        assert_eq!(
            f.to_html(),
            "<b>A&lt;b&gt;&amp;</b> x &gt; y &quot;q&quot;<a href=\"https://a.b/?x=1&amp;y=&quot;2&quot;\">ссылка</a>"
        );
        assert_eq!(f.text, "A<b>& x > y \"q\"ссылка", "в самом тексте — как есть");
        assert!(Fmt::new().bold("").entities.is_empty(), "пустой кусок без сущности");
    }
}
