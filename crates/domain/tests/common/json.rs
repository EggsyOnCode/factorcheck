//! Minimal JSON reader for the vector files (domain dev-dependencies are limited to proptest, NFR-04).
//! Shared by the L2b test files through `#[path]`; every item here is used by each including file.

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Str(String),
    Num(u64),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
    Other,
}

impl Json {
    pub fn get(&self, key: &str) -> &Json {
        match self {
            Json::Obj(items) => items
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .unwrap_or_else(|| panic!("missing key {key}")),
            other => panic!("not an object: {other:?}"),
        }
    }

    pub fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }

    pub fn u64(&self) -> u64 {
        match self {
            Json::Num(n) => *n,
            other => panic!("not a number: {other:?}"),
        }
    }

    pub fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("not an array: {other:?}"),
        }
    }
}

fn skip_ws(c: &[char], p: &mut usize) {
    while *p < c.len() && c[*p].is_whitespace() {
        *p += 1;
    }
}

fn read_string(c: &[char], p: &mut usize) -> String {
    assert_eq!(c[*p], '"');
    *p += 1;
    let mut out = String::new();
    while c[*p] != '"' {
        if c[*p] == '\\' {
            *p += 1;
            match c[*p] {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                other => out.push(other),
            }
        } else {
            out.push(c[*p]);
        }
        *p += 1;
    }
    *p += 1;
    out
}

fn read_value(c: &[char], p: &mut usize) -> Json {
    skip_ws(c, p);
    match c[*p] {
        '"' => Json::Str(read_string(c, p)),
        '[' => {
            *p += 1;
            let mut items = Vec::new();
            loop {
                skip_ws(c, p);
                if c[*p] == ']' {
                    *p += 1;
                    break;
                }
                items.push(read_value(c, p));
                skip_ws(c, p);
                if c[*p] == ',' {
                    *p += 1;
                }
            }
            Json::Arr(items)
        }
        '{' => {
            *p += 1;
            let mut items = Vec::new();
            loop {
                skip_ws(c, p);
                if c[*p] == '}' {
                    *p += 1;
                    break;
                }
                let k = read_string(c, p);
                skip_ws(c, p);
                assert_eq!(c[*p], ':');
                *p += 1;
                let v = read_value(c, p);
                items.push((k, v));
                skip_ws(c, p);
                if c[*p] == ',' {
                    *p += 1;
                }
            }
            Json::Obj(items)
        }
        _ => {
            let start = *p;
            while *p < c.len() && !matches!(c[*p], ',' | '}' | ']') && !c[*p].is_whitespace() {
                *p += 1;
            }
            let token: String = c[start..*p].iter().collect();
            match token.parse::<u64>() {
                Ok(n) => Json::Num(n),
                Err(_) => Json::Other,
            }
        }
    }
}

pub fn parse(text: &str) -> Json {
    let chars: Vec<char> = text.chars().collect();
    let mut pos = 0;
    read_value(&chars, &mut pos)
}

pub fn hex_decode(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "odd hex length");
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex digit"))
        .collect()
}

pub fn hex_32(text: &str) -> [u8; 32] {
    hex_decode(text).try_into().expect("32 bytes")
}
