//! Minimal XML tree over quick-xml (FR-SRC-03). Prefixes must resolve; names are matched by local name, no entity expansion beyond the five
//! predefined entities and character references; any DOCTYPE internal subset is refused (XXE, FR-SRC-10 spirit).

use factorcheck_ports::error::SourceError;
use quick_xml::events::Event;
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;

/// Nesting limit; deeper documents are malformed (bounds recursion on hostile input).
const MAX_DEPTH: usize = 64;

/// One element: local name, attributes, children and direct text.
#[derive(Debug)]
pub(crate) struct Node {
    pub(crate) name: String,
    pub(crate) attrs: Vec<(String, String)>,
    pub(crate) children: Vec<Node>,
    pub(crate) text: String,
}

impl Node {
    /// Value of the attribute with this local name (no namespace-prefixed attributes are matched).
    pub(crate) fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Children with this local name, in document order.
    pub(crate) fn kids<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }
}

fn malformed<E>(_: E) -> SourceError {
    SourceError::Malformed
}

/// Parses one document into its root element.
pub(crate) fn parse(bytes: &[u8]) -> Result<Node, SourceError> {
    let mut reader = NsReader::from_reader(bytes);
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    loop {
        let (resolved, event) = reader.read_resolved_event().map_err(malformed)?;
        if matches!(resolved, ResolveResult::Unknown(_)) {
            return Err(SourceError::Malformed);
        }
        match event {
            Event::Start(start) => {
                if stack.len() >= MAX_DEPTH || root.is_some() {
                    return Err(SourceError::Malformed);
                }
                stack.push(element(&start)?);
            }
            Event::Empty(start) => attach(&mut stack, &mut root, element(&start)?)?,
            Event::End(_) => {
                let node = stack.pop().ok_or(SourceError::Malformed)?;
                attach(&mut stack, &mut root, node)?;
            }
            Event::Text(t) => push_text(&mut stack, &t.xml10_content())?,
            Event::CData(c) => push_text(&mut stack, &c.xml10_content())?,
            Event::GeneralRef(r) => {
                let ch = match r.resolve_char_ref().map_err(malformed)? {
                    Some(ch) => ch,
                    None => predefined(&r)?,
                };
                push_text(&mut stack, ch.encode_utf8(&mut [0u8; 4]))?;
            }
            Event::DocType(d) => {
                // An external SYSTEM id is accepted and never fetched; an internal subset is refused.
                if root.is_some() || !stack.is_empty() || d.as_ref().contains('[') {
                    return Err(SourceError::Malformed);
                }
            }
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
            Event::Eof => break,
        }
    }
    if !stack.is_empty() {
        return Err(SourceError::Malformed);
    }
    root.ok_or(SourceError::Malformed)
}

fn predefined(r: &quick_xml::events::BytesRef<'_>) -> Result<char, SourceError> {
    match r.as_ref() {
        "lt" => Ok('<'),
        "gt" => Ok('>'),
        "amp" => Ok('&'),
        "apos" => Ok('\''),
        "quot" => Ok('"'),
        _ => Err(SourceError::Malformed),
    }
}

fn element(start: &quick_xml::events::BytesStart<'_>) -> Result<Node, SourceError> {
    let name = start.local_name().as_ref().to_string();
    let mut attrs = Vec::new();
    for attr in start.attributes() {
        let attr = attr.map_err(malformed)?;
        let key = attr.key.local_name().as_ref().to_string();
        let value = attr
            .normalized_value(quick_xml::XmlVersion::default())
            .map_err(malformed)?
            .into_owned();
        attrs.push((key, value));
    }
    Ok(Node {
        name,
        attrs,
        children: Vec::new(),
        text: String::new(),
    })
}

fn attach(stack: &mut [Node], root: &mut Option<Node>, node: Node) -> Result<(), SourceError> {
    match stack.last_mut() {
        Some(parent) => parent.children.push(node),
        None if root.is_none() => *root = Some(node),
        None => return Err(SourceError::Malformed),
    }
    Ok(())
}

fn push_text(stack: &mut [Node], text: &str) -> Result<(), SourceError> {
    match stack.last_mut() {
        Some(top) => top.text.push_str(text),
        None if text.trim().is_empty() => {}
        None => return Err(SourceError::Malformed),
    }
    Ok(())
}
