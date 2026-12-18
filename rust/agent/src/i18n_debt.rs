
use std::fs;

/// Начала конструкций, чей текст доходит до человека.
const OPENERS: &[&str] =
    &["\"error\": ", "bail!(", "anyhow!(", "context(", "with_context("];

/// Разговор программы с программой — человеку не показывается.
fn internal(s: &str) -> bool {
    const HEADS: &[&str] = &["op:", "take —", "primary —", "agent ", "stdin "];
    const ANY: &[&str] = &["confirm=true", "pin_target", "trust_seen", "не разобрать запрос"];
    const NEEDS: &[&str] = &[
        "cdhash", "serial", "team", "id", "host", "path", "token", "name",
        "record", "pin", "phrase", "secret",
    ];
    if HEADS.iter().any(|h| s.starts_with(h)) || ANY.iter().any(|a| s.contains(a)) {
        return true;
    }
    for w in ["нужен ", "нужны ", "нужно "] {
        if let Some(rest) = s.strip_prefix(w) {
            if NEEDS.iter().any(|n| rest.starts_with(n)) {
                return true;
            }
        }
    }
    false
}

fn has_cyrillic(s: &str) -> bool {
    s.chars().any(|c| ('А'..='я').contains(&c) || c == 'ё' || c == 'Ё')
}

/// Литерал, начинающийся сразу за позицией `at` (пробелы пропускаем).
/// Многострочный — не наш случай: их обрабатывают руками.
fn literal_at(src: &str, at: usize) -> Option<String> {
    let b = src.as_bytes();
    let mut i = at;
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t' || b[i] == b'\n' || b[i] == b'\r') {
        i += 1;
    }
    if i >= b.len() || b[i] != b'"' {
        return None;
    }
    let start = i + 1;
    let mut j = start;
    let mut esc = false;
    while j < b.len() {
        match b[j] {
            _ if esc => esc = false,
            b'\\' => esc = true,
            b'"' => return Some(src[start..j].to_string()),
            b'\n' => return None,
            _ => {}
        }
        j += 1;
    }
    None
}

/// Тексты, уезжающие человеку по-русски мимо словаря, — по файлам.
fn debt() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for e in fs::read_dir("src").expect("каталог исходников") {
        let p = e.expect("файл").path();
        if p.extension().and_then(|x| x.to_str()) != Some("rs") {
            continue;
        }
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if name == "main.rs" {
            continue;
        }
        if name == "i18n_debt.rs" {
            continue;
        }
        let src = fs::read_to_string(&p).expect("чтение");
        // Тесты не считаем: там русский — это описание случая.
        let cut = src.find("#[cfg(test)]").unwrap_or(src.len());
        let head = &src[..cut];
        for op in OPENERS {
            let mut from = 0;
            while let Some(k) = head[from..].find(op) {
                let at = from + k + op.len();
                if let Some(s) = literal_at(head, at) {
                    if has_cyrillic(&s)
                        && !internal(&s)
                        // Окно переведёт по коду — второй словарь не заводим.
                        && !crate::errcode::TABLE.iter().any(|(n, _)| s.contains(n))
                    {
                        out.push((name.clone(), s));
                    }
                }
                from = at;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::debt;

    /// Ноль — и пусть остаётся нулём.
    ///
    /// Здесь нет таблицы потолков, как у окна, потому что долг уже
    /// выбран до конца: 279 текстов ошибок и 116 сообщений в чат прошли
    /// через `t2`/`f2!`. Таблица понадобилась бы, чтобы разрешить
    /// остаток, — а остатка нет.
    #[test]
    fn russian_past_the_dictionary_does_not_return() {
        let d = debt();
        let list: Vec<String> =
            d.iter().map(|(f, s)| format!("{f}: {s}")).collect();
        assert!(
            d.is_empty(),
            "текст уедет человеку только по-русски. Оберните в t2(ru, en) — \
             или в crate::f2!(ru, en, …), если в строке есть подстановка:\n{}",
            list.join("\n")
        );
    }
}
