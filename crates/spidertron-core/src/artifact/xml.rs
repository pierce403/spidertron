//! A small, strict XML pull reader for well-formed machine-written documents such as the
//! KeePass database XML. It supports elements, attributes, text, CDATA, comments and
//! processing instructions. Document type declarations are refused, so no entity can be
//! declared or expanded beyond the five predefined ones and character references.

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Event {
    Start { name: String, attrs: Vec<(String, String)>, empty: bool },
    End { name: String },
    Text(String),
}

pub(crate) struct Reader<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
    max_depth: usize,
    /// A self-closing element produces Start then End; the End is held here.
    pending_end: Option<String>,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(src: &'a str, max_depth: usize) -> Self {
        let src = src.strip_prefix('\u{feff}').unwrap_or(src);
        Self { src, pos: 0, depth: 0, max_depth, pending_end: None }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_past(&mut self, end: &str, what: &str) -> Result<&'a str, String> {
        let rest = self.rest();
        let i = rest.find(end).ok_or_else(|| format!("unterminated {what} at byte {}", self.pos))?;
        let inner = &rest[..i];
        self.pos += i + end.len();
        Ok(inner)
    }

    pub(crate) fn next_event(&mut self) -> Result<Option<Event>, String> {
        if let Some(name) = self.pending_end.take() {
            self.depth -= 1;
            return Ok(Some(Event::End { name }));
        }
        loop {
            let rest = self.rest();
            if rest.is_empty() {
                if self.depth != 0 {
                    return Err("the document ends inside an element".into());
                }
                return Ok(None);
            }
            if !rest.starts_with('<') {
                let end = rest.find('<').unwrap_or(rest.len());
                let raw = &rest[..end];
                self.pos += end;
                if self.depth == 0 {
                    if raw.trim().is_empty() {
                        continue;
                    }
                    return Err("text outside the root element".into());
                }
                return Ok(Some(Event::Text(decode_entities(raw)?)));
            }
            if rest.starts_with("<?") {
                self.skip_past("?>", "processing instruction")?;
                continue;
            }
            if rest.starts_with("<!--") {
                self.pos += 4;
                self.skip_past("-->", "comment")?;
                continue;
            }
            if rest.starts_with("<![CDATA[") {
                self.pos += 9;
                let text = self.skip_past("]]>", "CDATA section")?;
                if self.depth == 0 {
                    return Err("CDATA outside the root element".into());
                }
                return Ok(Some(Event::Text(text.to_string())));
            }
            if rest.starts_with("<!") {
                return Err("document type declarations are not supported".into());
            }
            if let Some(after) = rest.strip_prefix("</") {
                let end = after.find('>').ok_or("unterminated end tag")?;
                let name = after[..end].trim().to_string();
                self.pos += 2 + end + 1;
                if self.depth == 0 {
                    return Err(format!("unexpected end tag </{name}>"));
                }
                self.depth -= 1;
                return Ok(Some(Event::End { name }));
            }
            return self.start_tag().map(Some);
        }
    }

    fn start_tag(&mut self) -> Result<Event, String> {
        let bytes = self.src.as_bytes();
        let mut i = self.pos + 1;
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/' {
            i += 1;
        }
        let name = self.src[name_start..i].to_string();
        if name.is_empty() {
            return Err(format!("empty element name at byte {}", self.pos));
        }
        let mut attrs = Vec::new();
        loop {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            match bytes.get(i) {
                None => return Err(format!("unterminated start tag <{name}>")),
                Some(b'>') => {
                    i += 1;
                    break;
                }
                Some(b'/') if bytes.get(i + 1) == Some(&b'>') => {
                    self.pos = i + 2;
                    self.enter()?;
                    self.pending_end = Some(name.clone());
                    return Ok(Event::Start { name, attrs, empty: true });
                }
                Some(_) => {
                    let key_start = i;
                    while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                        i += 1;
                    }
                    let key = self.src[key_start..i].to_string();
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if bytes.get(i) != Some(&b'=') {
                        return Err(format!("attribute {key} in <{name}> has no value"));
                    }
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    let quote = *bytes.get(i).ok_or("unterminated attribute")?;
                    if quote != b'"' && quote != b'\'' {
                        return Err(format!("attribute {key} in <{name}> is not quoted"));
                    }
                    i += 1;
                    let v_start = i;
                    while i < bytes.len() && bytes[i] != quote {
                        i += 1;
                    }
                    if i >= bytes.len() {
                        return Err("unterminated attribute value".into());
                    }
                    let value = decode_entities(&self.src[v_start..i])?;
                    i += 1;
                    attrs.push((key, value));
                }
            }
        }
        self.pos = i;
        self.enter()?;
        Ok(Event::Start { name, attrs, empty: false })
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err(format!("elements nest deeper than {}", self.max_depth));
        }
        Ok(())
    }
}

/// Replace the predefined entities and character references.
pub(crate) fn decode_entities(raw: &str) -> Result<String, String> {
    if !raw.contains('&') {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let end = after.find(';').filter(|&e| e <= 12).ok_or("unterminated entity reference")?;
        let entity = &after[..end];
        match entity {
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "amp" => out.push('&'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let code = if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>().ok()
                } else {
                    None
                };
                let c = code.and_then(char::from_u32).ok_or_else(|| format!("unknown entity &{entity};"))?;
                out.push(c);
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(src: &str) -> Result<Vec<Event>, String> {
        let mut r = Reader::new(src, 16);
        let mut out = Vec::new();
        while let Some(e) = r.next_event()? {
            out.push(e);
        }
        Ok(out)
    }

    #[test]
    fn reads_elements_attributes_text_and_entities() {
        let ev = events("<?xml version=\"1.0\"?><!-- c --><a x='1&amp;2'><b/>t&lt;&#65;&#x42;<![CDATA[<raw>]]></a>").unwrap();
        assert_eq!(
            ev,
            vec![
                Event::Start { name: "a".into(), attrs: vec![("x".into(), "1&2".into())], empty: false },
                Event::Start { name: "b".into(), attrs: vec![], empty: true },
                Event::End { name: "b".into() },
                Event::Text("t<AB".into()),
                Event::Text("<raw>".into()),
                Event::End { name: "a".into() },
            ]
        );
    }

    #[test]
    fn refuses_doctype_unknown_entities_deep_nesting_and_truncation() {
        assert!(events("<!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>").unwrap_err().contains("document type"));
        assert!(events("<a>&bogus;</a>").unwrap_err().contains("unknown entity"));
        assert!(events(&"<a>".repeat(20)).unwrap_err().contains("deeper"));
        assert!(events("<a><b>").unwrap_err().contains("ends inside"));
        assert!(events("<a x=1></a>").is_err());
    }
}
