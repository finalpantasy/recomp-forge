//! String reading and name extraction from log and assert strings.

use recomp_core::{Addr, Image};

/// Read a printable NUL-terminated string (at least 4 chars, at most 512) from a non-code section.
pub fn read_cstr(img: &Image, a: u64) -> Option<&str> {
    let sec = img.section_at(Addr(a))?;
    if sec.perms.x {
        return None;
    }
    let b = img.bytes_at(Addr(a));
    let lim = b.len().min(512);
    let end = b[..lim].iter().position(|&c| c == 0)?;
    if end < 4 {
        return None;
    }
    let s = std::str::from_utf8(&b[..end]).ok()?;
    if s.chars().any(|c| (c as u32) < 0x20 && c != '\t' && c != '\n' && c != '\r') {
        return None;
    }
    Some(s)
}

/// Does this look like a log or format line (not a bare identifier or path)?
pub fn log_like(s: &str) -> bool {
    s.contains('%') || s.starts_with('[') || s.split_whitespace().count() >= 3
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// A word that is plausibly a C/C++ identifier and not English: has an underscore or a
/// lower-to-upper transition, at least 4 chars, starts with a letter or underscore.
fn identifier_like(w: &str) -> bool {
    let cs: Vec<char> = w.chars().collect();
    if cs.len() < 4 || !(cs[0].is_ascii_alphabetic() || cs[0] == '_') {
        return false;
    }
    if !cs.iter().all(|&c| is_ident_char(c)) {
        return false;
    }
    let under = cs.iter().skip(1).any(|&c| c == '_') && cs.iter().any(|c| c.is_ascii_alphabetic());
    let camel = cs.windows(2).any(|p| p[0].is_ascii_lowercase() && p[1].is_ascii_uppercase());
    let stop = ["std", "e_g", "i_e", "n_a", "http_", "utf_8"];
    (under || camel) && !stop.iter().any(|s| w.eq_ignore_ascii_case(s))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Extracted {
    pub name: String,
    pub confidence: f32,
    pub kind: &'static str,
}

fn strip_tags(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(r) = s.strip_prefix('[') {
            if let Some(e) = r.find(']') {
                if e <= 90 {
                    s = &r[e + 1..];
                    continue;
                }
            }
        }
        if let Some(r) = s.strip_prefix('<') {
            if let Some(e) = r.find('>') {
                if e <= 12 {
                    s = &r[e + 1..];
                    continue;
                }
            }
        }
        return s;
    }
}

/// Take `ident(::~?ident)*` from the start of `s`.
fn take_qualified(s: &str) -> (&str, usize) {
    let b = s.as_bytes();
    let mut i = 0;
    let mut segs = 0;
    loop {
        let st = i;
        if i < b.len() && b[i] == b'~' {
            i += 1;
        }
        let w = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
            i += 1;
        }
        if i == w {
            i = st;
            break;
        }
        segs += 1;
        if s[i..].starts_with("::") && i + 2 < b.len() && (b[i + 2].is_ascii_alphabetic() || b[i + 2] == b'_' || b[i + 2] == b'~') {
            i += 2;
            continue;
        }
        break;
    }
    (&s[..i], segs)
}

/// Pull a function name out of a log format string. `None` when nothing identifier-like is there.
pub fn extract_name(s: &str) -> Option<Extracted> {
    // "[Class::method] message": a tag that is a whole qualified name
    if let Some(r) = s.trim_start().strip_prefix('[') {
        if let Some(e) = r.find(']') {
            let (q, segs) = take_qualified(&r[..e]);
            if segs >= 2 && q.len() == e && !q.starts_with("std::") {
                return Some(Extracted { name: q.to_string(), confidence: 0.8, kind: "tag" });
            }
        }
    }
    let rest = strip_tags(s);
    let tagged = rest.len() != s.trim_start().len();
    // 1. a qualified name Class::method anywhere
    let mut best: Option<Extracted> = None;
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') && (i == 0 || !is_ident_char(bytes[i - 1] as char)) {
            let (q, segs) = take_qualified(&rest[i..]);
            if segs >= 2 && !q.starts_with("std::") && q.len() >= 5 {
                let at_start = i == 0;
                let followed = rest[i + q.len()..].trim_start();
                let paren = followed.starts_with('(') || followed.starts_with(':') || followed.is_empty();
                let before = &rest[..i];
                let cue = before.ends_with('(') || before.ends_with("- ") || before.ends_with("function ") || before.ends_with("method ");
                if !at_start && !cue {
                    i += q.len();
                    continue;
                }
                let conf = if at_start && paren { 0.8 } else if at_start { 0.7 } else { 0.55 };
                if best.as_ref().is_none_or(|b| conf > b.confidence) {
                    best = Some(Extracted { name: q.to_string(), confidence: conf, kind: "qualified" });
                }
                i += q.len();
                continue;
            }
            i += q.len().max(1);
        } else {
            i += 1;
        }
    }
    if best.is_some() {
        return best;
    }
    // 2. leading identifier followed by "(" or ":"
    let (w, _) = take_qualified(rest);
    if identifier_like(w) {
        let after = &rest[w.len()..];
        if after.starts_with("()") || after.starts_with('(') {
            return Some(Extracted { name: w.to_string(), confidence: if tagged { 0.8 } else { 0.7 }, kind: "call" });
        }
        if after.starts_with(':') {
            return Some(Extracted { name: w.to_string(), confidence: 0.6, kind: "label" });
        }
    }
    None
}

/// Parse a compiler `__PRETTY_FUNCTION__` ("void Foo::bar(int) const") or `__func__` ("bar").
pub fn pretty_function(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() || s.len() > 300 {
        return None;
    }
    let mut depth = 0i32;
    let mut paren = None;
    for (i, c) in s.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            '(' if depth <= 0 => {
                paren = Some(i);
                break;
            }
            _ => {}
        }
    }
    let head = &s[..paren.unwrap_or(s.len())];
    let mut depth = 0i32;
    let mut cut = 0;
    for (i, c) in head.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            ' ' if depth <= 0 => cut = i + 1,
            _ => {}
        }
    }
    let name = head[cut..].trim_start_matches(['*', '&']);
    if name.len() < 2 || name.contains("operator") || name.contains("lambda") {
        return None;
    }
    if !name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '~') {
        return None;
    }
    Some(name.to_string())
}

/// Turn a name into a C identifier (for lifted code comments and Ghidra).
pub fn c_ident(n: &str) -> String {
    let mut o = String::with_capacity(n.len());
    for c in n.chars() {
        match c {
            c if c.is_ascii_alphanumeric() || c == '_' => o.push(c),
            ':' => o.push('_'),
            '~' => o.push_str("dtor_"),
            _ => o.push('_'),
        }
    }
    let o = o.replace("__", "_");
    if o.starts_with(|c: char| c.is_ascii_digit()) {
        format!("_{o}")
    } else {
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_kinds() {
        let e = extract_name("[gfx] create_device(): failed with %d").unwrap();
        assert_eq!((e.name.as_str(), e.kind), ("create_device", "call"));
        let e = extract_name("Widget::update called with null").unwrap();
        assert_eq!((e.name.as_str(), e.kind), ("Widget::update", "qualified"));
        let e = extract_name("load_table: cannot open %s").unwrap();
        assert_eq!((e.name.as_str(), e.kind), ("load_table", "label"));
        assert!(extract_name("Error: something broke").is_none());
        assert!(extract_name("%s took %d ms").is_none());
        assert!(extract_name("std::vector overflow").is_none());
    }

    #[test]
    fn pretty() {
        assert_eq!(pretty_function("void Foo::bar(int, char*) const").as_deref(), Some("Foo::bar"));
        assert_eq!(pretty_function("std::map<int, int> Foo::get<int>(int)").as_deref(), Some("Foo::get<int>"));
        assert_eq!(pretty_function("plain_name").as_deref(), Some("plain_name"));
        assert!(pretty_function("bool Foo::operator==(const Foo&)").is_none());
    }

    #[test]
    fn ident() {
        assert_eq!(c_ident("A::~B"), "A_dtor_B");
        assert_eq!(c_ident("wrap_malloc"), "wrap_malloc");
    }
}

#[cfg(test)]
mod tests2 {
    use super::*;
    #[test]
    fn qualified_rules() {
        assert_eq!(extract_name("[Foo::bar_baz_qux_one_two_three_four_five_six_seven_eight] x %d").unwrap().name, "Foo::bar_baz_qux_one_two_three_four_five_six_seven_eight");
        assert!(extract_name("[bus_panel_manager_t] Error creating handle for ui::text_common").is_none());
        assert_eq!(extract_name("Unsupported method (Foo::bar)").unwrap().name, "Foo::bar");
        assert!(extract_name("Can not create instance of abstract class ui::button_group.").is_none());
    }
}
