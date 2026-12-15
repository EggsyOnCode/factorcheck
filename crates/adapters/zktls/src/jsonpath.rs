//! JSONPath subset of docs/wire/adapter-yaml.md: `$` then `.name` steps and `[n]` array indexes, and a strict
//! JSON scanner that reports byte ranges (FR-ZK-02, FR-SRC-07).

use factorcheck_ports::error::SourceError;
use std::ops::Range;

const MAX_DEPTH: usize = 64;

/// One step of a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// `.name`.
    Name(String),
    /// `[n]`.
    Index(usize),
}

/// A parsed path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonPath {
    steps: Vec<Step>,
}

/// Where a selected value sits in a body: the value itself and the span that also covers its member key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    /// The value: for a JSON string the bytes between the quotes, for a number or boolean the literal.
    pub value: Range<usize>,
    /// From the opening quote of the member key (or of the value, for an array element) to the end of the
    /// value including its closing quote.
    pub reveal: Range<usize>,
}

impl JsonPath {
    /// Parses a path; any other syntax (filters, wildcards, recursion, quotes, negative indexes) is
    /// `SourceError::ConfigInvalid`.
    pub fn parse(text: &str) -> Result<JsonPath, SourceError> {
        let rest = text.strip_prefix('$').ok_or(SourceError::ConfigInvalid)?;
        let bytes = rest.as_bytes();
        let mut steps = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'.' => {
                    let start = i + 1;
                    let mut end = start;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric()
                            || bytes[end] == b'_'
                            || bytes[end] == b'-')
                    {
                        end += 1;
                    }
                    if end == start {
                        return Err(SourceError::ConfigInvalid);
                    }
                    steps.push(Step::Name(rest[start..end].to_string()));
                    i = end;
                }
                b'[' => {
                    let start = i + 1;
                    let mut end = start;
                    while end < bytes.len() && bytes[end].is_ascii_digit() {
                        end += 1;
                    }
                    if end == start || bytes.get(end) != Some(&b']') {
                        return Err(SourceError::ConfigInvalid);
                    }
                    let index = rest[start..end]
                        .parse::<usize>()
                        .map_err(|_| SourceError::ConfigInvalid)?;
                    steps.push(Step::Index(index));
                    i = end + 1;
                }
                _ => return Err(SourceError::ConfigInvalid),
            }
        }
        if steps.is_empty() {
            return Err(SourceError::ConfigInvalid);
        }
        Ok(JsonPath { steps })
    }

    /// The last step of the path (a parsed path has at least one).
    pub fn last_step(&self) -> Option<&Step> {
        self.steps.last()
    }

    /// Byte range inside `body` of the value the path selects: for a JSON string the bytes between the
    /// quotes (quotes excluded, escapes left as written), for a number or boolean the literal. Zero or
    /// several matches (a duplicate key) is `AmbiguousField { field }`; a selected object, array or
    /// null is `RejectedField { field }`; a body that is not valid JSON is `Malformed`.
    pub fn locate(&self, body: &[u8], field: &str) -> Result<Range<usize>, SourceError> {
        self.locate_member(body, field).map(|l| l.value)
    }

    /// Like [`JsonPath::locate`], with the span that also covers the member key.
    pub fn locate_member(&self, body: &[u8], field: &str) -> Result<Located, SourceError> {
        let ambiguous = || SourceError::AmbiguousField {
            field: field.to_string(),
        };
        let root = parse_document(body)?;
        let mut node = &root;
        let mut key_start = None;
        for step in &self.steps {
            match (step, &node.kind) {
                (Step::Name(name), Kind::Object(members)) => {
                    let mut matching = members.iter().filter(|m| m.key == name.as_bytes());
                    let (Some(member), None) = (matching.next(), matching.next()) else {
                        return Err(ambiguous());
                    };
                    key_start = Some(member.key_start);
                    node = &member.node;
                }
                (Step::Index(index), Kind::Array(items)) => {
                    node = items.get(*index).ok_or_else(ambiguous)?;
                    key_start = None;
                }
                _ => return Err(ambiguous()),
            }
        }
        let value = match node.kind {
            Kind::Str => node.start + 1..node.end - 1,
            Kind::Literal => node.start..node.end,
            _ => {
                return Err(SourceError::RejectedField {
                    field: field.to_string(),
                })
            }
        };
        Ok(Located {
            value,
            reveal: key_start.unwrap_or(node.start)..node.end,
        })
    }
}

enum Kind {
    Str,
    /// Number, `true` or `false`.
    Literal,
    Null,
    Object(Vec<Member>),
    Array(Vec<Node>),
}

struct Member {
    key: Vec<u8>,
    key_start: usize,
    node: Node,
}

struct Node {
    start: usize,
    end: usize,
    kind: Kind,
}

struct Scanner<'a> {
    bytes: &'a [u8],
    at: usize,
}

fn parse_document(body: &[u8]) -> Result<Node, SourceError> {
    if std::str::from_utf8(body).is_err() {
        return Err(SourceError::Malformed);
    }
    let mut scanner = Scanner { bytes: body, at: 0 };
    scanner.skip_space();
    let root = scanner.value(0)?;
    scanner.skip_space();
    if scanner.at != body.len() {
        return Err(SourceError::Malformed);
    }
    Ok(root)
}

impl Scanner<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), SourceError> {
        if self.peek() == Some(byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(SourceError::Malformed)
        }
    }

    fn keyword(&mut self, word: &[u8]) -> Result<(), SourceError> {
        if self.bytes[self.at..].starts_with(word) {
            self.at += word.len();
            Ok(())
        } else {
            Err(SourceError::Malformed)
        }
    }

    fn value(&mut self, depth: usize) -> Result<Node, SourceError> {
        if depth > MAX_DEPTH {
            return Err(SourceError::Malformed);
        }
        let start = self.at;
        let kind = match self.peek().ok_or(SourceError::Malformed)? {
            b'{' => self.object(depth)?,
            b'[' => self.array(depth)?,
            b'"' => {
                self.string()?;
                Kind::Str
            }
            b't' => {
                self.keyword(b"true")?;
                Kind::Literal
            }
            b'f' => {
                self.keyword(b"false")?;
                Kind::Literal
            }
            b'n' => {
                self.keyword(b"null")?;
                Kind::Null
            }
            b'-' | b'0'..=b'9' => {
                self.number()?;
                Kind::Literal
            }
            _ => return Err(SourceError::Malformed),
        };
        Ok(Node {
            start,
            end: self.at,
            kind,
        })
    }

    fn object(&mut self, depth: usize) -> Result<Kind, SourceError> {
        self.expect(b'{')?;
        let mut members = Vec::new();
        self.skip_space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Kind::Object(members));
        }
        loop {
            self.skip_space();
            let key_start = self.at;
            let key = self.string()?;
            self.skip_space();
            self.expect(b':')?;
            self.skip_space();
            let node = self.value(depth + 1)?;
            members.push(Member {
                key,
                key_start,
                node,
            });
            self.skip_space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(Kind::Object(members));
                }
                _ => return Err(SourceError::Malformed),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Kind, SourceError> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_space();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(Kind::Array(items));
        }
        loop {
            self.skip_space();
            items.push(self.value(depth + 1)?);
            self.skip_space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Kind::Array(items));
                }
                _ => return Err(SourceError::Malformed),
            }
        }
    }

    /// Scans a string and returns its unescaped bytes.
    fn string(&mut self) -> Result<Vec<u8>, SourceError> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            let byte = self.peek().ok_or(SourceError::Malformed)?;
            self.at += 1;
            match byte {
                b'"' => return Ok(out),
                0..=0x1f => return Err(SourceError::Malformed),
                b'\\' => {
                    let escape = self.peek().ok_or(SourceError::Malformed)?;
                    self.at += 1;
                    match escape {
                        b'"' | b'\\' | b'/' => out.push(escape),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.at..self.at + 4)
                                .ok_or(SourceError::Malformed)?;
                            let hex =
                                std::str::from_utf8(hex).map_err(|_| SourceError::Malformed)?;
                            let code =
                                u32::from_str_radix(hex, 16).map_err(|_| SourceError::Malformed)?;
                            self.at += 4;
                            let ch = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(SourceError::Malformed),
                    }
                }
                other => out.push(other),
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }

    fn number(&mut self) -> Result<(), SourceError> {
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(SourceError::Malformed),
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            if self.digits() == 0 {
                return Err(SourceError::Malformed);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return Err(SourceError::Malformed);
            }
        }
        Ok(())
    }
}
