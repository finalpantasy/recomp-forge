//! Small demangler for MSVC RTTI type names (`.?AVFoo@ns@@`), enough for classes, namespaces and
//! template instances with simple arguments. Anything unrecognized returns None (callers fall
//! back to the raw string).

struct P<'a> {
    s: &'a [u8],
    i: usize,
    names: Vec<String>,
}

impl<'a> P<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    /// Fragments up to and including the terminating `@`; returns "ns::Name" order.
    fn qualified(&mut self) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();
        loop {
            let c = self.peek()?;
            if c == b'@' {
                self.i += 1;
                break;
            }
            if c.is_ascii_digit() {
                self.i += 1;
                parts.push(self.names.get((c - b'0') as usize)?.clone());
                continue;
            }
            let frag = if c == b'?' {
                self.i += 1;
                if self.eat(b'$') {
                    let name = self.simple()?;
                    let mut sub = P {
                        s: self.s,
                        i: self.i,
                        names: Vec::new(),
                    };
                    let mut args = Vec::new();
                    while sub.peek()? != b'@' {
                        args.push(sub.arg()?);
                    }
                    sub.i += 1;
                    self.i = sub.i;
                    format!("{name}<{}>", args.join(", "))
                } else if self.eat(b'A') {
                    // ?A0x<hex>@ anonymous namespace
                    while self.peek()? != b'@' {
                        self.i += 1;
                    }
                    self.i += 1;
                    "`anonymous namespace'".to_string()
                } else {
                    return None;
                }
            } else {
                self.simple()?
            };
            if self.names.len() < 10 {
                self.names.push(frag.clone());
            }
            parts.push(frag);
        }
        parts.reverse();
        Some(parts.join("::"))
    }

    fn simple(&mut self) -> Option<String> {
        let st = self.i;
        while self.peek()? != b'@' {
            self.i += 1;
        }
        let r = std::str::from_utf8(&self.s[st..self.i]).ok()?.to_string();
        self.i += 1;
        Some(r)
    }

    fn number(&mut self) -> Option<String> {
        let neg = self.eat(b'?');
        let c = self.peek()?;
        let v: i128 = if c.is_ascii_digit() {
            self.i += 1;
            (c - b'0') as i128 + 1
        } else {
            let mut v: i128 = 0;
            while self.peek()? != b'@' {
                let d = self.peek()?;
                if !(b'A'..=b'P').contains(&d) {
                    return None;
                }
                v = v * 16 + (d - b'A') as i128;
                self.i += 1;
            }
            self.i += 1;
            v
        };
        Some(format!("{}{}", if neg { "-" } else { "" }, v))
    }

    fn arg(&mut self) -> Option<String> {
        let c = self.peek()?;
        self.i += 1;
        let prim = |s: &str| Some(s.to_string());
        match c {
            b'X' => prim("void"),
            b'C' => prim("signed char"),
            b'D' => prim("char"),
            b'E' => prim("unsigned char"),
            b'F' => prim("short"),
            b'G' => prim("unsigned short"),
            b'H' => prim("int"),
            b'I' => prim("unsigned int"),
            b'J' => prim("long"),
            b'K' => prim("unsigned long"),
            b'M' => prim("float"),
            b'N' => prim("double"),
            b'O' => prim("long double"),
            b'_' => {
                let d = self.peek()?;
                self.i += 1;
                match d {
                    b'N' => prim("bool"),
                    b'J' => prim("__int64"),
                    b'K' => prim("unsigned __int64"),
                    b'W' => prim("wchar_t"),
                    b'S' => prim("char16_t"),
                    b'U' => prim("char32_t"),
                    _ => None,
                }
            }
            b'V' | b'U' | b'T' => self.qualified(),
            b'W' => {
                if !self.eat(b'4') {
                    return None;
                }
                self.qualified()
            }
            b'$' => {
                if self.eat(b'0') {
                    self.number()
                } else {
                    None
                }
            }
            b'P' | b'A' | b'Q' | b'R' => {
                let sym = if c == b'A' { "&" } else { "*" };
                self.eat(b'E'); // __ptr64
                let cv = self.peek()?;
                self.i += 1;
                let q = match cv {
                    b'A' => "",
                    b'B' | b'D' => "const ",
                    b'C' => "volatile ",
                    _ => return None,
                };
                let inner = self.arg()?;
                Some(format!("{q}{inner}{sym}"))
            }
            _ => None,
        }
    }
}

/// Returns (display name, kind) for a TypeDescriptor name such as `.?AVFoo@ns@@`.
pub fn demangle_td(raw: &str) -> Option<(String, &'static str)> {
    let rest = raw.strip_prefix(".?A")?;
    let b = rest.as_bytes();
    let (kind, skip) = match *b.first()? {
        b'V' => ("class", 1),
        b'U' => ("struct", 1),
        b'T' => ("union", 1),
        b'W' if b.get(1) == Some(&b'4') => ("enum", 2),
        _ => return None,
    };
    let mut p = P {
        s: b,
        i: skip,
        names: Vec::new(),
    };
    let n = p.qualified()?;
    if p.peek() == Some(b'@') {
        p.i += 1;
    }
    (p.i == b.len()).then_some((n, kind))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names() {
        assert_eq!(demangle_td(".?AVFoo@@").unwrap(), ("Foo".into(), "class"));
        assert_eq!(
            demangle_td(".?AUN@ns@@").unwrap(),
            ("ns::N".into(), "struct")
        );
        assert_eq!(demangle_td(".?AU?$T1@H@ns@@").unwrap().0, "ns::T1<int>");
        assert_eq!(
            demangle_td(".?AV?$Vec@V?$Foo@H@@PEAD@a@b@@").unwrap().0,
            "b::a::Vec<Foo<int>, char*>"
        );
        assert_eq!(demangle_td(".?AVA@B@@").unwrap().0, "B::A");
    }
}
