
use crate::daemon::t2;
use crate::f2;
use anyhow::{anyhow, Result};

/// Разрешённые теги: текст, списки, таблицы, ссылки.
const TAGS: &[&str] = &[
    "html", "head", "body", "title", "style", "meta", "div", "span", "p", "br", "hr",
    "h1", "h2", "h3", "h4", "h5", "h6", "b", "strong", "i", "em", "u", "s", "strike", "del", "ins",
    "sub", "sup", "small", "big", "font", "center", "blockquote", "pre", "code", "tt", "kbd", "samp", "var",
    "ul", "ol", "li", "dl", "dt", "dd", "table", "thead", "tbody", "tfoot", "tr", "td", "th", "caption",
    "col", "colgroup", "a", "abbr", "mark", "q", "cite", "address", "nobr", "wbr",
];

/// Разрешённые атрибуты (плюс `aria-*` и `data-*`). Ничего, что грузит
/// что-либо по адресу: ни `src`, ни `background`.
const ATTRS: &[&str] = &[
    "style", "class", "id", "title", "lang", "dir", "align", "valign", "width", "height", "bgcolor", "color",
    "border", "bordercolor", "cellpadding", "cellspacing", "colspan", "rowspan", "nowrap", "face", "size",
    "href", "target", "rel", "name", "role", "start", "type", "value", "span", "scope", "headers", "summary",
    "charset", "content", "http-equiv", "xmlns", "noshade", "clear", "compact",
];

fn refuse(why: String) -> anyhow::Error {
    anyhow!(f2!("HTML письма не принят: {why}", "the message HTML was refused: {why}"))
}

/// Почему тег не проходит — словами, по которым агент поправит письмо.
fn tag_refusal(name: &str) -> anyhow::Error {
    let why = match name {
        "script" | "iframe" | "frame" | "frameset" | "object" | "embed" | "applet" | "noscript" => {
            t2("скрипты и встроенные страницы в письмо не идут", "scripts and embedded pages are not allowed in a message")
        }
        "form" | "input" | "button" | "select" | "option" | "textarea" | "label" | "fieldset" => {
            t2("формы в письмо не идут", "forms are not allowed in a message")
        }
        "img" | "picture" | "source" | "video" | "audio" | "svg" | "image" | "link" | "base" | "bgsound" | "track" => {
            t2("картинки и файлы по ссылке письмо не подгружает — приложите файл (attach_paths)",
               "a message does not load images or files by link — attach the file (attach_paths)")
        }
        _ => t2("можно: p, br, b, i, u, a, h1–h6, ul, ol, li, table, tr, td, th, div, span, pre, blockquote",
                "allowed: p, br, b, i, u, a, h1–h6, ul, ol, li, table, tr, td, th, div, span, pre, blockquote"),
    };
    refuse(f2!("тег <{name}> — {why}", "tag <{name}> — {why}"))
}

/// Кусок письма вокруг места отказа — чтобы агент нашёл его.
fn near(html: &str, at: usize) -> String {
    let mut end = (at + 40).min(html.len());
    while !html.is_char_boundary(end) {
        end -= 1;
    }
    html[at..end].chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

fn bad_markup(html: &str, at: usize) -> anyhow::Error {
    let n = near(html, at);
    refuse(f2!("разметку не разобрать около «{n}» — пишите теги просто: <имя атрибут=\"значение\">",
               "the markup near \"{n}\" cannot be parsed — write tags plainly: <name attribute=\"value\">"))
}

/// Проверить HTML письма. Ok — его простой текст: он идёт текстовой
/// частью письма (если агент не дал своей) и в окно подтверждения.
pub fn check(html: &str) -> Result<String> {
    if html.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
        return Err(refuse(t2("в нём служебные символы", "it contains control characters").into()));
    }
    let b = html.as_bytes();
    let mut out = Text::default();
    let mut i = 0;
    while i < b.len() {
        let Some(lt) = html[i..].find('<') else {
            out.text(&html[i..]);
            break;
        };
        out.text(&html[i..i + lt]);
        i += lt;
        match b.get(i + 1).copied() {
            Some(c) if c.is_ascii_alphabetic() => i = open_tag(html, i, &mut out)?,
            Some(b'/') => i = close_tag(html, i, &mut out)?,
            Some(b'!') => i = bang(html, i)?,
            Some(b'?') => return Err(bad_markup(html, i)),
            // «a < b», «<3» — обычный текст и для почтовой программы.
            _ => {
                out.text("<");
                i += 1;
            }
        }
    }
    Ok(out.finish())
}

/// Имя тега с позиции `i`: буквы и цифры. За именем обязан идти пробел,
/// «/» или «>» — иначе это не простой тег (`o:p`, `my-tag`), отказ.
fn tag_name(html: &str, at: usize, mut i: usize) -> Result<(String, usize)> {
    let b = html.as_bytes();
    let s = i;
    while i < b.len() && b[i].is_ascii_alphanumeric() {
        i += 1;
    }
    match b.get(i) {
        Some(c) if c.is_ascii_whitespace() || *c == b'/' || *c == b'>' => {}
        _ => return Err(bad_markup(html, at)),
    }
    let name = html[s..i].to_ascii_lowercase();
    if !TAGS.contains(&name.as_str()) {
        return Err(tag_refusal(&name));
    }
    Ok((name, i))
}

/// `<имя атрибуты>` с позиции `at`. Ok — позиция после тега (для style и
/// title — после их содержимого, перед закрывающим тегом).
fn open_tag(html: &str, at: usize, out: &mut Text) -> Result<usize> {
    let b = html.as_bytes();
    let (name, mut i) = tag_name(html, at, at + 1)?;
    let mut attrs: Vec<(String, String)> = Vec::new();
    loop {
        let ws = i;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        match b.get(i) {
            Some(b'>') => {
                i += 1;
                break;
            }
            Some(b'/') if b.get(i + 1) == Some(&b'>') => {
                i += 2;
                break;
            }
            // Между атрибутами — пробел: «a="1"b="2"» читают по-разному.
            Some(c) if c.is_ascii_alphabetic() && i > ws => {
                let s = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'-') {
                    i += 1;
                }
                let an = html[s..i].to_ascii_lowercase();
                let mut j = i;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                let mut val = "";
                if b.get(j) == Some(&b'=') {
                    j += 1;
                    while j < b.len() && b[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    match b.get(j).copied() {
                        Some(q @ (b'"' | b'\'')) => {
                            let end = html[j + 1..].find(q as char).ok_or_else(|| bad_markup(html, at))?;
                            val = &html[j + 1..j + 1 + end];
                            i = j + 2 + end;
                        }
                        Some(_) => {
                            let s = j;
                            while j < b.len() && !b[j].is_ascii_whitespace() && b[j] != b'>' {
                                j += 1;
                            }
                            val = &html[s..j];
                            if val.is_empty() || val.contains(['"', '\'', '=', '`']) {
                                return Err(bad_markup(html, at));
                            }
                            i = j;
                        }
                        None => return Err(bad_markup(html, at)),
                    }
                    if val.contains(['<', '>']) {
                        return Err(refuse(f2!(
                            "в значении атрибута {an} знаки < > — пишите &lt; и &gt;",
                            "attribute {an} has < > in its value — write &lt; and &gt;")));
                    }
                }
                if attrs.iter().any(|(n, _)| *n == an) {
                    return Err(refuse(f2!("атрибут {an} у <{name}> задан дважды", "attribute {an} of <{name}> is given twice")));
                }
                attrs.push((an, val.to_string()));
            }
            _ => return Err(bad_markup(html, at)),
        }
    }
    let href = check_attrs(&name, &attrs)?;
    if name == "style" || name == "title" {
        // Содержимое этих двух — не разметка. «<» внутри не нужен ни CSS,
        // ни заголовку, а читают его программы по-разному — отказ.
        let low = html[i..].to_ascii_lowercase();
        let end = low.find(&format!("</{name}")).ok_or_else(|| {
            refuse(f2!("тег <{name}> не закрыт", "tag <{name}> is not closed"))
        })?;
        let body = &html[i..i + end];
        if body.contains('<') {
            return Err(refuse(f2!("внутри <{name}> знак <", "there is a < inside <{name}>")));
        }
        if name == "style" {
            css_ok(body)?;
        }
        return Ok(i + end);
    }
    out.open(&name, href);
    Ok(i)
}

/// `</имя>`.
fn close_tag(html: &str, at: usize, out: &mut Text) -> Result<usize> {
    let b = html.as_bytes();
    if !b.get(at + 2).is_some_and(|c| c.is_ascii_alphabetic()) {
        return Err(bad_markup(html, at));
    }
    let (name, mut i) = tag_name(html, at, at + 2)?;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    if b.get(i) != Some(&b'>') {
        return Err(bad_markup(html, at));
    }
    out.close(&name);
    Ok(i + 1)
}

/// `<!-- комментарий -->` и `<!DOCTYPE …>`. Условные комментарии Outlook
/// (`<!--[if mso]>`) — отказ: их содержимое видит только Outlook, а окно
/// подтверждения показало бы письмо без него.
fn bang(html: &str, at: usize) -> Result<usize> {
    let rest = &html[at..];
    if let Some(body) = rest.strip_prefix("<!--") {
        let end = body.find("-->").ok_or_else(|| refuse(t2("комментарий не закрыт", "a comment is not closed").into()))?;
        let c = &body[..end];
        if c.contains('[') {
            return Err(refuse(t2(
                "условные комментарии (<!--[if …]>) в письмо не идут: их видит только Outlook",
                "conditional comments (<!--[if …]>) are not allowed: only Outlook sees them").into()));
        }
        // «--!>» и «<!-->» браузер тоже считает концом комментария: без
        // знаков < > и «--» внутри конец у всех один — наш «-->».
        if c.contains(['<', '>']) || c.contains("--") || c.ends_with('-') {
            return Err(refuse(t2(
                "в комментарии знаки < > или «--» — уберите их или сам комментарий",
                "a comment contains < > or \"--\" — remove them or the comment itself").into()));
        }
        return Ok(at + 4 + end + 3);
    }
    if rest.len() >= 9 && rest.as_bytes()[..9].eq_ignore_ascii_case(b"<!doctype") {
        let end = rest.find('>').ok_or_else(|| bad_markup(html, at))?;
        if rest[1..end].contains('<') {
            return Err(bad_markup(html, at));
        }
        return Ok(at + end + 1);
    }
    Err(bad_markup(html, at))
}

/// Проверить атрибуты тега. Ok — адрес ссылки, если это `<a href>`.
fn check_attrs(tag: &str, attrs: &[(String, String)]) -> Result<Option<String>> {
    let mut href = None;
    for (n, v) in attrs {
        if n.starts_with("on") {
            return Err(refuse(f2!("атрибут {n} — скрипты в письмо не идут", "attribute {n} — scripts are not allowed in a message")));
        }
        if matches!(n.as_str(), "src" | "srcset" | "background" | "poster" | "data" | "action" | "formaction" | "ping") {
            return Err(refuse(f2!(
                "атрибут {n} — письмо ничего не подгружает по адресу; файл приложите (attach_paths)",
                "attribute {n} — a message loads nothing by address; attach the file (attach_paths)")));
        }
        if !(ATTRS.contains(&n.as_str()) || n.starts_with("aria-") || n.starts_with("data-")) {
            return Err(refuse(f2!("атрибут {n} у <{tag}> не разрешён", "attribute {n} of <{tag}> is not allowed")));
        }
        match n.as_str() {
            "href" => {
                if tag != "a" {
                    return Err(refuse(f2!("href бывает только у <a>, не у <{tag}>", "href belongs to <a> only, not <{tag}>")));
                }
                href = Some(url_ok(v)?);
            }
            "style" => css_ok(&decode(v, true)?)?,
            "charset" | "content" | "http-equiv" if tag != "meta" => {
                return Err(refuse(f2!("атрибут {n} у <{tag}> не разрешён", "attribute {n} of <{tag}> is not allowed")));
            }
            _ => {}
        }
    }
    if tag == "meta" {
        let get = |k: &str| attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.trim().to_ascii_lowercase());
        let utf8 = |v: &str| v.replace([' ', '"', '\''], "").contains("utf-8");
        // Перенаправление (http-equiv=refresh) и чужая кодировка — отказ.
        let ok = match (get("charset"), get("http-equiv")) {
            (Some(c), None) => c == "utf-8",
            (None, Some(h)) => match h.as_str() {
                "content-type" => get("content").is_some_and(|c| utf8(&c)),
                "x-ua-compatible" | "content-language" => true,
                _ => false,
            },
            (None, None) => get("name").is_some(),
            _ => false,
        };
        if !ok {
            return Err(refuse(t2(
                "тег <meta> — только кодировка utf-8 или name с content",
                "tag <meta> — only the utf-8 charset or name with content").into()));
        }
    }
    Ok(href)
}

/// Адрес ссылки: http(s), mailto, tel или якорь. Проверяется после
/// раскрытия `&#…;` и без пробельных знаков — так его читает браузер
/// («java&#9;script:» для него — javascript:).
fn url_ok(raw: &str) -> Result<String> {
    let url = decode(raw, true)?;
    let tight: String = url.chars().filter(|c| *c > ' ' && *c != '\u{7f}').collect();
    let low = tight.to_ascii_lowercase();
    let ok = low.is_empty() || ["http://", "https://", "mailto:", "tel:", "#"].iter().any(|p| low.starts_with(p));
    if !ok {
        let shown: String = tight.chars().take(60).collect();
        return Err(refuse(f2!(
            "ссылка «{shown}» — можно только https://, http://, mailto: и tel:",
            "link \"{shown}\" — only https://, http://, mailto: and tel: are allowed")));
    }
    Ok(tight)
}

/// CSS без загрузок: ни `url(...)`, ни `@import`, ни старых выражений IE.
/// Обратный слэш — отказ: им в CSS записывают те же слова в обход
/// проверки (`\75rl(`).
fn css_ok(css: &str) -> Result<()> {
    if css.contains('\\') {
        return Err(refuse(t2("в стилях обратный слэш", "there is a backslash in the styles").into()));
    }
    // Смотрим и как есть, и без комментариев: «/*» внутри строки — не
    // комментарий, и под ним нельзя прятать загрузку.
    let squeeze = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase();
    let (raw, tight) = (squeeze(css), squeeze(&no_comments(css)));
    // Текст из стилей получатель увидит, а окно подтверждения — нет.
    let adds_text = |s: &str| s.match_indices("content:").any(|(i, _)| !s[..i].ends_with('-'));
    if adds_text(&raw) || adds_text(&tight) {
        return Err(refuse(t2("в стилях «content:» — текст пишите в самом письме",
                             "the styles contain \"content:\" — put the text in the message itself").into()));
    }
    for bad in ["url(", "@import", "image-set(", "image(", "src(", "expression(", "progid:", "behavior:", "-moz-binding"] {
        if raw.contains(bad) || tight.contains(bad) {
            return Err(refuse(f2!(
                "в стилях «{bad}» — письмо ничего не подгружает по адресу; оставьте цвета, шрифты, рамки, отступы",
                "the styles contain \"{bad}\" — a message loads nothing by address; keep colours, fonts, borders, spacing")));
        }
    }
    Ok(())
}

/// CSS без комментариев — как его читает почтовик: в строке («'/*'»)
/// комментарий не начинается, а строка кончается и на переводе строки.
fn no_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut quote: Option<char> = None;
    let mut it = css.chars().peekable();
    while let Some(c) = it.next() {
        match quote {
            Some(q) => {
                if c == q || c == '\n' {
                    quote = None;
                }
            }
            None if c == '/' && it.peek() == Some(&'*') => {
                it.next();
                let mut last = ' ';
                for x in it.by_ref() {
                    if last == '*' && x == '/' {
                        break;
                    }
                    last = x;
                }
                continue;
            }
            None if c == '"' || c == '\'' => quote = Some(c),
            None => {}
        }
        out.push(c);
    }
    out
}

/// Именованные знаки, которые встречаются в письмах. Остальные в тексте
/// остаются как есть, а в ссылке и стиле — отказ (`strict`).
const NAMED: &[(&str, &str)] = &[
    ("amp", "&"), ("lt", "<"), ("gt", ">"), ("quot", "\""), ("apos", "'"), ("nbsp", " "),
    ("mdash", "—"), ("ndash", "–"), ("laquo", "«"), ("raquo", "»"), ("hellip", "…"), ("bull", "•"),
    ("middot", "·"), ("copy", "©"), ("reg", "®"), ("trade", "™"), ("times", "×"), ("deg", "°"),
    ("euro", "€"), ("rarr", "→"), ("larr", "←"), ("ensp", " "), ("emsp", " "), ("thinsp", " "),
    ("shy", ""), ("zwnj", ""), ("zwj", ""), ("lsquo", "‘"), ("rsquo", "’"), ("ldquo", "“"), ("rdquo", "”"),
    ("bdquo", "„"), ("numero", "№"), ("sect", "§"), ("plusmn", "±"), ("minus", "−"), ("frac12", "½"),
];

/// Раскрыть `&имя;` и `&#код;`. `strict` — для ссылок и стилей: там
/// годятся только amp, lt, gt, quot, apos и числовые; прочее имя — отказ
/// (`&Tab;`, `&colon;`, `&lpar;` — способ спрятать «javascript:» и «url(»).
fn decode(s: &str, strict: bool) -> Result<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(a) = rest.find('&') {
        out.push_str(&rest[..a]);
        rest = &rest[a..];
        let semi = rest[1..].find(';').filter(|n| (1..=10).contains(n));
        let name = semi.map(|n| &rest[1..1 + n]).unwrap_or("");
        let got: Option<String> = if let Some(num) = name.strip_prefix('#') {
            let code = match num.strip_prefix(['x', 'X']) {
                Some(h) => u32::from_str_radix(h, 16).ok(),
                None => num.parse().ok(),
            };
            code.and_then(char::from_u32).map(String::from)
        } else if !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric()) {
            let basic = matches!(name, "amp" | "lt" | "gt" | "quot" | "apos");
            if strict && !basic {
                return Err(refuse(f2!(
                    "в ссылке или стиле «&{name};» — пишите знак прямо",
                    "a link or style contains \"&{name};\" — write the character itself")));
            }
            NAMED.iter().find(|(n, _)| *n == name).map(|(_, v)| v.to_string())
        } else {
            None
        };
        match got {
            Some(v) => {
                out.push_str(&v);
                rest = &rest[name.len() + 2..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

#[derive(Default)]
struct Text {
    out: String,
    pre: usize,
    /// Открытые ссылки: адрес и место в `out`, где начался их текст.
    links: Vec<(String, usize)>,
    /// Номер ячейки в строке — по одной записи на вложенную таблицу.
    cells: Vec<usize>,
}

impl Text {
    fn text(&mut self, raw: &str) {
        // Раскрытие без `strict` не отказывает.
        let t = decode(raw, false).unwrap_or_else(|_| raw.to_string());
        if self.pre > 0 {
            self.out.push_str(&t.replace("\r\n", "\n"));
            return;
        }
        for c in t.chars() {
            if c.is_whitespace() {
                if !self.out.is_empty() && !self.out.ends_with([' ', '\n']) {
                    self.out.push(' ');
                }
            } else {
                self.out.push(c);
            }
        }
    }

    /// С новой строки.
    fn brk(&mut self) {
        while self.out.ends_with(' ') {
            self.out.pop();
        }
        if !self.out.is_empty() && !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }

    /// С новой строки и через пустую.
    fn para(&mut self) {
        self.brk();
        if !self.out.is_empty() && !self.out.ends_with("\n\n") {
            self.out.push('\n');
        }
    }

    fn open(&mut self, name: &str, href: Option<String>) {
        match name {
            "br" => {
                while self.out.ends_with(' ') {
                    self.out.pop();
                }
                self.out.push('\n');
            }
            "p" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "ul" | "ol" | "dl" | "blockquote" | "hr" => self.para(),
            "table" => {
                self.para();
                self.cells.push(0);
            }
            "pre" => {
                self.para();
                self.pre += 1;
            }
            "div" | "dt" | "dd" | "caption" | "address" | "center" => self.brk(),
            "tr" => {
                self.brk();
                if let Some(n) = self.cells.last_mut() {
                    *n = 0;
                }
            }
            "td" | "th" => {
                let n = match self.cells.last_mut() {
                    Some(n) => n,
                    None => {
                        self.cells.push(0);
                        self.cells.last_mut().expect("только что положили")
                    }
                };
                *n += 1;
                if *n > 1 {
                    while self.out.ends_with(' ') {
                        self.out.pop();
                    }
                    self.out.push_str(" | ");
                }
            }
            "li" => {
                self.brk();
                self.out.push_str("• ");
            }
            "a" => self.links.push((href.unwrap_or_default(), self.out.len())),
            _ => {}
        }
    }

    fn close(&mut self, name: &str) {
        match name {
            "p" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "ul" | "ol" | "dl" | "blockquote" => self.para(),
            "table" => {
                self.cells.pop();
                self.para();
            }
            "pre" => {
                self.pre = self.pre.saturating_sub(1);
                self.para();
            }
            "div" | "tr" | "li" | "dt" | "dd" | "caption" | "address" | "center" => self.brk(),
            "a" => {
                let Some((href, from)) = self.links.pop() else { return };
                if href.is_empty() || href.starts_with('#') {
                    return;
                }
                let shown = self.out.get(from..).unwrap_or("").trim().to_string();
                let bare = href.trim_start_matches("mailto:").trim_start_matches("tel:");
                if !shown.contains(bare) {
                    while self.out.ends_with(' ') {
                        self.out.pop();
                    }
                    self.out.push_str(&format!(" ({href})"));
                }
            }
            _ => {}
        }
    }

    fn finish(mut self) -> String {
        while !self.links.is_empty() {
            self.close("a");
        }
        let mut out = String::with_capacity(self.out.len());
        let mut empty = 0;
        for line in self.out.lines() {
            let line = line.trim_end();
            if line.trim().is_empty() {
                empty += 1;
                if empty > 1 {
                    continue;
                }
            } else {
                empty = 0;
            }
            out.push_str(line);
            out.push('\n');
        }
        out.trim().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stili_i_ssylki_bez_obhoda() {
        for bad in ["font-family:'/*';background:url(https://example.com/x);x:'*/'",
                    "a::after{content:\"Оплатите\"}", "a::after{ content /* */ : 'x'}",
                    "x:'/*';a{content/**/:'y'}", "background:u/**/rl(https://example.com)"] {
            assert!(css_ok(bad).is_err(), "{bad}");
        }
        assert!(css_ok("/* шапка */ td{color:#333;justify-content:center;align-content:start;font-family:'Arial'}").is_ok());
        let t = check("<p><a href=\"https://example.com/pay\">Счёт</p>").unwrap();
        assert!(format!("{t:?}").contains("https://example.com/pay"), "незакрытая ссылка видна: {t:?}");
    }

    fn no(html: &str) -> String {
        match check(html) {
            Ok(t) => panic!("должен быть отказ, а прошло: {html} → {t}"),
            Err(e) => format!("{e:#}"),
        }
    }

    /// Обычное письмо с таблицей, жирным, списком и ссылкой проходит, а
    /// его текст читается: строки таблицы — строками, у ссылки — адрес.
    #[test]
    fn pismo_s_tablitsey_prohodit_i_chitaetsya_tekstom() {
        let html = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Отчёт</title>\
<style>td{padding:4px 8px;border:1px solid #ccc} .n{text-align:right}</style></head><body>\
<p>Добрый день, <b>Иван</b>!</p>\n<p>Итоги за&nbsp;ноябрь &mdash; ниже.</p>\
<table border=\"1\" cellpadding=4 style=\"border-collapse:collapse\"><thead><tr><th>Статья</th><th>Сумма</th></tr></thead>\
<tbody><tr><td>Аренда</td><td class=\"n\">120&#160;000</td></tr><tr><td>Связь &amp; сеть</td><td class='n'>8 500</td></tr></tbody></table>\
<ul><li>первое</li><li>второе</li></ul>\
<p>Подробности <a href=\"https://example.com/report?m=11&amp;y=2026\">в отчёте</a>, вопросы — <a href=\"mailto:fin@example.com\">fin@example.com</a>.</p>\
<!-- подпись --><p style=\"color:#888;font-size:12px\">С уважением,<br/>Анна</p></body></html>";
        let t = check(html).unwrap();
        assert!(t.starts_with("Добрый день, Иван!\n\nИтоги за ноябрь — ниже."), "{t}");
        assert!(t.contains("Статья | Сумма\nАренда | 120 000\nСвязь & сеть | 8 500"), "{t}");
        assert!(t.contains("• первое\n• второе"), "{t}");
        assert!(t.contains("в отчёте (https://example.com/report?m=11&y=2026)"), "адрес ссылки виден: {t}");
        assert!(t.contains("вопросы — fin@example.com."), "адрес, равный тексту, не повторяется: {t}");
        assert!(t.ends_with("С уважением,\nАнна"), "{t}");
        assert!(!t.contains("padding") && !t.contains("Отчёт"), "стили и заголовок страницы — не текст: {t}");
        // Кусок без обёртки html/body — тоже письмо.
        assert_eq!(check("Привет, <i>мир</i>. 2 < 3 и <3").unwrap(), "Привет, мир. 2 < 3 и <3");
        assert_eq!(check("<pre>a\n  b</pre>").unwrap(), "a\n  b");
    }

    #[test]
    fn skripty_formy_i_vstroennoe_ne_prohodyat() {
        assert!(no("<p>x</p><script>alert(1)</script>").contains("<script>"));
        assert!(no("<SCRIPT SRC=//example.com/x.js></SCRIPT>").contains("<script>"));
        assert!(no("<iframe src=\"https://example.com\"></iframe>").contains("<iframe>"));
        assert!(no("<form action=\"https://example.com\"><input name=p></form>").contains("формы"));
        assert!(no("<p onclick=\"x()\">a</p>").contains("onclick"));
        assert!(no("<a href=\"https://example.com\" OnMouseOver=x>a</a>").contains("onmouseover"));
        assert!(no("<object data=x></object>").contains("<object>"));
        assert!(no("<svg><a/></svg>").contains("<svg>"));
        assert!(no("<meta http-equiv=\"refresh\" content=\"0;url=https://example.com\">").contains("<meta>"));
        assert!(no("<meta charset=\"utf-7\">").contains("<meta>"));
        assert!(check("<meta http-equiv=\"Content-Type\" content=\"text/html; charset=UTF-8\"><meta name=\"viewport\" content=\"width=device-width\">").is_ok());
    }

    #[test]
    fn nichego_ne_gruzitsya_s_chuzhogo_adresa() {
        assert!(no("<img src=\"https://example.com/p.gif?id=1\" width=1 height=1>").contains("attach_paths"));
        assert!(no("<link rel=\"stylesheet\" href=\"https://example.com/a.css\">").contains("<link>"));
        assert!(no("<td background=\"https://example.com/b.png\">x</td>").contains("background"));
        assert!(no("<p style=\"background:url(https://example.com/x.png)\">x</p>").contains("url("));
        assert!(no("<p style=\"background:URL ( 'https://example.com/x.png' )\">x</p>").contains("url("));
        assert!(no("<p style=\"background:u&#114;l(https://example.com/x)\">x</p>").contains("url("), "числовой знак раскрыт до проверки");
        assert!(no("<p style=\"background:\\75rl(https://example.com/x)\">x</p>").contains("слэш"));
        assert!(no("<p style=\"x:&lpar;\">x</p>").contains("&lpar;"));
        assert!(no("<style>@import 'https://example.com/a.css';</style>").contains("@import"));
        assert!(no("<style>p{background:url(https://example.com/x.png)}</style>").contains("url("));
        assert!(no("<style>p{color:red}</style><style><!-- a{} --></style>").contains("<style>"), "знак < внутри style");
        assert!(no("<style>p{color:red}").contains("не закрыт"));
        assert!(check("<style>/* цвета */ p{color:#333;font:14px/1.4 Arial,sans-serif}</style><p style='margin:0 0 8px'>x</p>").is_ok());
    }

    #[test]
    fn ssylki_tolko_obychnye() {
        assert!(check("<a href=\"https://example.com/a?b=1&amp;c=2#x\" target=\"_blank\">a</a>").is_ok());
        assert!(check("<a href='HTTP://example.com'>a</a> <a href=\"tel:+77010000000\">t</a> <a href=\"#top\">вверх</a>").is_ok());
        assert!(no("<a href=\"javascript:alert(1)\">a</a>").contains("javascript:"));
        assert!(no("<a href=\" JaVa\tScRiPt:alert(1)\">a</a>").contains("JaVaScRiPt:"));
        assert!(no("<a href=\"java&#9;script:alert(1)\">a</a>").contains("javascript:"));
        assert!(no("<a href=\"&#x6a;avascript:alert(1)\">a</a>").contains("javascript:"));
        assert!(no("<a href=\"java&Tab;script:alert(1)\">a</a>").contains("&Tab;"));
        assert!(no("<a href=\"data:text/html,<b>x</b>\">a</a>").contains("&lt;"), "знаки < > в значении");
        assert!(no("<a href=\"data:text/html;base64,eA==\">a</a>").contains("data:"));
        assert!(no("<a href=\"//example.com/x\">a</a>").contains("https://"));
        assert!(no("<a href=\"file:///etc/passwd\">a</a>").contains("file:"));
        assert!(no("<p href=\"https://example.com\">a</p>").contains("<a>"));
        // Куда ведёт ссылка, видно в тексте — даже если написано другое.
        let t = check("<a href=\"https://example.com/login\">https://bank.example.org</a>").unwrap();
        assert_eq!(t, "https://bank.example.org (https://example.com/login)");
    }

    /// Всё, что разные программы прочли бы по-разному, — отказ, а не догадка.
    #[test]
    fn dvusmyslennaya_razmetka_ne_prohodit() {
        assert!(no("<!--[if mso]><p>только Outlook</p><![endif]-->").contains("Outlook"));
        assert!(no("<![if !mso]><p>x</p><![endif]>").contains("не разобрать"));
        assert!(no("<!-- не закрыт").contains("не закрыт"));
        // Концы комментария, которые браузер понимает, а простой поиск «-->» — нет.
        assert!(no("<!-- a --!><script>alert(1)</script> -->").contains("комментарии"));
        assert!(no("<!--><script>alert(1)</script>-->").contains("комментарии"));
        assert!(no("<!---><script>alert(1)</script>-->").contains("комментарии"));
        assert!(no("<!-- a -- b -->").contains("комментарии"));
        assert!(no("<!-- <b>x</b> -->").contains("комментарии"));
        assert!(check("<!-- подпись, версия 2 --><p>x</p>").is_ok());
        assert!(no("<?xml version=\"1.0\"?><p>x</p>").contains("не разобрать"));
        assert!(no("<o:p>x</o:p>").contains("не разобрать"));
        assert!(no("<my-tag>x</my-tag>").contains("не разобрать"));
        assert!(no("<p class=\"a\"id=\"b\">x</p>").contains("не разобрать"), "атрибуты без пробела");
        assert!(no("<p/class=a>x</p>").contains("не разобрать"));
        assert!(no("<p class=\"a\" class=\"b\">x</p>").contains("дважды"));
        assert!(no("<p title=\"a>b\">x</p>").contains("&lt;"));
        assert!(no("<p title=\"не закрыто>x</p>").contains("не разобрать"));
        assert!(no("<p class=a`b>x</p>").contains("не разобрать"));
        assert!(no("<p").contains("не разобрать"));
        assert!(no("</ p>").contains("не разобрать"));
        assert!(no("<p>x</p\u{0}>").contains("служебные"));
        assert!(no("<blink>x</blink>").contains("<blink>"));
        assert!(no("<p xmlns:o=\"urn:x\">x</p>").contains("не разобрать"));
        assert!(no("<title>a<b>c</title>").contains("<title>"));
    }

    #[test]
    fn znaki_raskryvayutsya() {
        assert_eq!(decode("a &amp; b &lt;c&gt; &#8212; &#x2014; &laquo;x&raquo; &неизв; &unknown; & просто", false).unwrap(),
            "a & b <c> — — «x» &неизв; &unknown; & просто");
        assert_eq!(decode("?a=1&amp;b=2&c=3", true).unwrap(), "?a=1&b=2&c=3");
        assert!(decode("&colon;", true).is_err());
    }
}
