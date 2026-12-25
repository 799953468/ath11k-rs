use crate::error::{CliError, CliResult};

/// Minimal self-contained JSON value tree for reading and writing CLI manifests
/// with zero external crate dependencies.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(u64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            JsonValue::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(text) => Some(text.as_str()),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(num) => Some(*num),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        let entries = self.as_object()?;
        for (k, v) in entries {
            if k == key {
                return Some(v);
            }
        }
        None
    }

    /// Render this value as pretty-printed UTF-8 JSON with 2-space indentation.
    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out.push('\n');
        out
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        match self {
            JsonValue::Null => {
                out.push_str("null");
            }
            JsonValue::Bool(flag) => {
                if *flag {
                    out.push_str("true");
                } else {
                    out.push_str("false");
                }
            }
            JsonValue::Number(num) => {
                out.push_str(&num.to_string());
            }
            JsonValue::String(text) => {
                write_json_string(out, text);
            }
            JsonValue::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (idx, item) in items.iter().enumerate() {
                    push_indent(out, indent + 2);
                    item.write_pretty(out, indent + 2);
                    if idx + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_indent(out, indent);
                out.push(']');
            }
            JsonValue::Object(entries) => {
                if entries.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                for (idx, (key, val)) in entries.iter().enumerate() {
                    push_indent(out, indent + 2);
                    write_json_string(out, key);
                    out.push_str(": ");
                    val.write_pretty(out, indent + 2);
                    if idx + 1 < entries.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_indent(out, indent);
                out.push('}');
            }
        }
    }
}

/// Parse a JSON document into a [`JsonValue`].
pub fn parse_json(input: &str) -> CliResult<JsonValue> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(CliError::Manifest(format!(
            "unexpected trailing characters in JSON at byte offset {}",
            parser.pos
        )));
    }
    Ok(value)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> CliResult<JsonValue> {
        self.skip_ws();
        let ch = match self.peek() {
            Some(c) => c,
            None => {
                return Err(CliError::Manifest(
                    "unexpected end of JSON input".to_string(),
                ));
            }
        };

        match ch {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => {
                let s = self.parse_string()?;
                Ok(JsonValue::String(s))
            }
            b't' => {
                self.expect_literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(JsonValue::Null)
            }
            b'0'..=b'9' => self.parse_number(),
            other => Err(CliError::Manifest(format!(
                "unexpected character '{}' in JSON at byte offset {}",
                other as char, self.pos
            ))),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> CliResult<()> {
        if self.pos + lit.len() > self.bytes.len() {
            return Err(CliError::Manifest(
                "unexpected EOF while parsing JSON literal".to_string(),
            ));
        }
        if &self.bytes[self.pos..self.pos + lit.len()] != lit {
            return Err(CliError::Manifest(format!(
                "invalid JSON literal at byte offset {}",
                self.pos
            )));
        }
        self.pos += lit.len();
        Ok(())
    }

    fn parse_number(&mut self) -> CliResult<JsonValue> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| CliError::Manifest("invalid UTF-8 in JSON number".to_string()))?;
        let val = slice
            .parse::<u64>()
            .map_err(|_| CliError::Manifest(format!("invalid u64 JSON number '{}'", slice)))?;
        Ok(JsonValue::Number(val))
    }

    fn parse_string(&mut self) -> CliResult<String> {
        if self.peek() != Some(b'"') {
            return Err(CliError::Manifest(format!(
                "expected '\"' at byte offset {}",
                self.pos
            )));
        }
        self.pos += 1;

        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.pos >= self.bytes.len() {
                    return Err(CliError::Manifest(
                        "unterminated escape sequence in JSON string".to_string(),
                    ));
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(CliError::Manifest(
                                "truncated \\uXXXX escape in JSON string".to_string(),
                            ));
                        }
                        let hex_str = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| {
                                CliError::Manifest("invalid UTF-8 in \\u escape".to_string())
                            })?;
                        let code = u32::from_str_radix(hex_str, 16).map_err(|_| {
                            CliError::Manifest(format!("invalid \\u{} escape", hex_str))
                        })?;
                        self.pos += 4;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            CliError::Manifest(format!("invalid unicode scalar 0x{:04x}", code))
                        })?;
                        out.push(ch);
                    }
                    other => {
                        return Err(CliError::Manifest(format!(
                            "unsupported JSON escape '\\{}'",
                            other as char
                        )));
                    }
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                // Multi-byte UTF-8 sequence starting at self.pos - 1
                let start = self.pos - 1;
                let rest = &self.bytes[start..];
                let text = std::str::from_utf8(rest).map_err(|_| {
                    CliError::Manifest("invalid UTF-8 sequence in JSON string".to_string())
                })?;
                if let Some(ch) = text.chars().next() {
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                } else {
                    return Err(CliError::Manifest(
                        "unexpected end of UTF-8 string".to_string(),
                    ));
                }
            }
        }

        Err(CliError::Manifest("unterminated JSON string".to_string()))
    }

    fn parse_array(&mut self) -> CliResult<JsonValue> {
        self.pos += 1; // skip '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }

        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(CliError::Manifest(format!(
                        "expected ',' or ']' in JSON array at byte offset {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_object(&mut self) -> CliResult<JsonValue> {
        self.pos += 1; // skip '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }

        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(CliError::Manifest(format!(
                    "expected ':' after key '{}' at byte offset {}",
                    key, self.pos
                )));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            entries.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(CliError::Manifest(format!(
                        "expected ',' or '}}' in JSON object at byte offset {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(JsonValue::Object(entries))
    }
}

fn push_indent(out: &mut String, count: usize) {
    for _ in 0..count {
        out.push(' ');
    }
}

fn write_json_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
