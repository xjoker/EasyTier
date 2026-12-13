//! Strict, zero-dependency YAML subset parser with exact `file:line` diagnostics
//! for `cat_proxy` configuration and Clash `payload:` / `rules:` rule files.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlError {
    pub file: String,
    pub line: usize,
    pub message: String,
}

impl YamlError {
    pub fn new(file: impl Into<String>, line: usize, message: impl Into<String>) -> Self {
        Self {
            file: file.into(),
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for YamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: {}", self.file, self.line, self.message)
    }
}

impl std::error::Error for YamlError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlKey {
    pub text: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlNode {
    pub value: YamlValue,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YamlValue {
    Null,
    Bool(bool),
    Str(String),
    Seq(Vec<YamlNode>),
    Map(Vec<(YamlKey, YamlNode)>),
}

impl YamlNode {
    pub fn as_str(&self, file: &str) -> Result<&str, YamlError> {
        match &self.value {
            YamlValue::Str(s) => Ok(s.as_str()),
            _ => Err(YamlError::new(
                file,
                self.line,
                "expected string scalar",
            )),
        }
    }

    pub fn as_bool(&self, file: &str) -> Result<bool, YamlError> {
        match &self.value {
            YamlValue::Bool(b) => Ok(*b),
            _ => Err(YamlError::new(
                file,
                self.line,
                "expected boolean (true/false)",
            )),
        }
    }

    pub fn as_seq(&self, file: &str) -> Result<&[YamlNode], YamlError> {
        match &self.value {
            YamlValue::Seq(items) => Ok(items.as_slice()),
            YamlValue::Null => Ok(&[]),
            _ => Err(YamlError::new(file, self.line, "expected sequence")),
        }
    }

    pub fn as_map(&self, file: &str) -> Result<&[(YamlKey, YamlNode)], YamlError> {
        match &self.value {
            YamlValue::Map(entries) => Ok(entries.as_slice()),
            YamlValue::Null => Ok(&[]),
            _ => Err(YamlError::new(file, self.line, "expected mapping")),
        }
    }
}

#[derive(Debug, Clone)]
struct Line {
    number: usize,
    indent: usize,
    content: String,
}

/// Parse a YAML document into a `YamlNode` with exact 1-based line numbers.
pub fn parse_yaml(file: &str, input: &str) -> Result<YamlNode, YamlError> {
    let lines = preprocess_lines(file, input)?;
    if lines.is_empty() {
        return Ok(YamlNode {
            value: YamlValue::Null,
            line: 1,
        });
    }
    let mut parser = Parser {
        file,
        lines: &lines,
        pos: 0,
    };
    let node = parser.parse_block(lines[0].indent)?;
    if parser.pos < parser.lines.len() {
        let extra = &parser.lines[parser.pos];
        return Err(YamlError::new(
            file,
            extra.number,
            format!("unexpected trailing content: `{}`", extra.content),
        ));
    }
    Ok(node)
}

/// A single raw rule line extracted from a Clash `.yaml` (`payload:` / `rules:`) or `.list` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRuleLine {
    pub text: String,
    pub line: usize,
}

/// Parse a Clash rule file (`.yaml`/`.yml` with `payload:` or `rules:`, or plain `.list`/`.txt`).
pub fn parse_clash_rule_file(
    file: &str,
    input: &str,
    is_yaml: bool,
) -> Result<Vec<RawRuleLine>, YamlError> {
    if !is_yaml {
        let mut out = Vec::new();
        for (idx, raw) in input.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = strip_line_comment(raw).trim();
            if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with(';') {
                continue;
            }
            out.push(RawRuleLine {
                text: trimmed.to_owned(),
                line: line_no,
            });
        }
        return Ok(out);
    }

    let doc = parse_yaml(file, input)?;
    match doc.value {
        YamlValue::Null => Ok(Vec::new()),
        YamlValue::Seq(items) => extract_string_list(file, &items),
        YamlValue::Map(entries) => {
            let mut rules_out = Vec::new();
            let mut found_list = false;
            for (k, v) in entries {
                match k.text.as_str() {
                    "payload" | "rules" => {
                        found_list = true;
                        let items = v.as_seq(file)?;
                        rules_out.extend(extract_string_list(file, items)?);
                    }
                    other => {
                        return Err(YamlError::new(
                            file,
                            k.line,
                            format!(
                                "unsupported top-level key `{other}` in rule file (expected `payload` or `rules`)"
                            ),
                        ));
                    }
                }
            }
            if !found_list {
                return Err(YamlError::new(
                    file,
                    doc.line,
                    "rule YAML file must contain `payload:` or `rules:`",
                ));
            }
            Ok(rules_out)
        }
        _ => Err(YamlError::new(
            file,
            doc.line,
            "rule YAML file must be a mapping with `payload:`/`rules:` or a sequence",
        )),
    }
}

fn extract_string_list(file: &str, items: &[YamlNode]) -> Result<Vec<RawRuleLine>, YamlError> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let s = item.as_str(file)?;
        out.push(RawRuleLine {
            text: s.to_owned(),
            line: item.line,
        });
    }
    Ok(out)
}

fn preprocess_lines(file: &str, input: &str) -> Result<Vec<Line>, YamlError> {
    let mut out = Vec::new();
    for (idx, raw) in input.lines().enumerate() {
        let line_no = idx + 1;
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        let cleaned = strip_line_comment(raw);
        if cleaned.trim().is_empty() {
            continue;
        }
        let mut indent = 0usize;
        for ch in cleaned.chars() {
            match ch {
                ' ' => indent += 1,
                '\t' => {
                    return Err(YamlError::new(
                        file,
                        line_no,
                        "tabs are not allowed for YAML indentation",
                    ));
                }
                _ => break,
            }
        }
        let content = cleaned[indent..].trim_end().to_owned();
        if content == "---" || content == "..." {
            continue;
        }
        out.push(Line {
            number: line_no,
            indent,
            content,
        });
    }
    Ok(out)
}

fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 1;
                } else {
                    in_single = false;
                }
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'#' => {
                    if i == 0 || bytes[i - 1].is_ascii_whitespace() {
                        return &line[..i];
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    line
}

struct Parser<'a> {
    file: &'a str,
    lines: &'a [Line],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn parse_block(&mut self, expected_indent: usize) -> Result<YamlNode, YamlError> {
        let line = &self.lines[self.pos];
        if is_seq_item(&line.content) {
            self.parse_block_seq(expected_indent)
        } else if split_mapping_key(&line.content).is_some() {
            self.parse_block_map(expected_indent)
        } else {
            let line_no = line.number;
            let content = line.content.clone();
            self.pos += 1;
            parse_inline_value(self.file, line_no, &content)
        }
    }

    fn parse_block_seq(&mut self, seq_indent: usize) -> Result<YamlNode, YamlError> {
        let start_line = self.lines[self.pos].number;
        let mut items = Vec::new();
        while self.pos < self.lines.len() {
            let line = &self.lines[self.pos];
            if line.indent < seq_indent {
                break;
            }
            if line.indent > seq_indent {
                return Err(YamlError::new(
                    self.file,
                    line.number,
                    format!(
                        "unexpected indentation {} inside sequence at indent {}",
                        line.indent, seq_indent
                    ),
                ));
            }
            if !is_seq_item(&line.content) {
                break;
            }

            let line_no = line.number;
            let rest = line.content[1..].trim_start();
            let item_col = line.indent + 2;
            self.pos += 1;

            if rest.is_empty() {
                if self.pos < self.lines.len() && self.lines[self.pos].indent > seq_indent {
                    let child_indent = self.lines[self.pos].indent;
                    items.push(self.parse_block(child_indent)?);
                } else {
                    items.push(YamlNode {
                        value: YamlValue::Null,
                        line: line_no,
                    });
                }
            } else if let Some((k_raw, v_raw)) = split_mapping_key(rest) {
                // Inline mapping entry started right after `- `
                let key = parse_key_scalar(self.file, line_no, k_raw)?;
                let mut entries = Vec::new();
                let first_val = self.parse_mapping_value(line_no, item_col, v_raw)?;
                entries.push((key, first_val));
                while self.pos < self.lines.len() {
                    let next = &self.lines[self.pos];
                    if next.indent < item_col {
                        break;
                    }
                    if next.indent > item_col {
                        return Err(YamlError::new(
                            self.file,
                            next.number,
                            "unexpected indentation inside sequence mapping item",
                        ));
                    }
                    let Some((nk_raw, nv_raw)) = split_mapping_key(&next.content) else {
                        return Err(YamlError::new(
                            self.file,
                            next.number,
                            "expected `key: value` inside sequence mapping item",
                        ));
                    };
                    let nline = next.number;
                    let nkey = parse_key_scalar(self.file, nline, nk_raw)?;
                    let nv_owned = nv_raw.to_owned();
                    self.pos += 1;
                    let nval = self.parse_mapping_value(nline, item_col, &nv_owned)?;
                    entries.push((nkey, nval));
                }
                items.push(YamlNode {
                    value: YamlValue::Map(entries),
                    line: line_no,
                });
            } else {
                items.push(parse_inline_value(self.file, line_no, rest)?);
            }
        }
        Ok(YamlNode {
            value: YamlValue::Seq(items),
            line: start_line,
        })
    }

    fn parse_block_map(&mut self, map_indent: usize) -> Result<YamlNode, YamlError> {
        let start_line = self.lines[self.pos].number;
        let mut entries = Vec::new();
        while self.pos < self.lines.len() {
            let line = &self.lines[self.pos];
            if line.indent < map_indent {
                break;
            }
            if line.indent > map_indent {
                return Err(YamlError::new(
                    self.file,
                    line.number,
                    format!(
                        "unexpected indentation {} inside mapping at indent {}",
                        line.indent, map_indent
                    ),
                ));
            }
            if is_seq_item(&line.content) {
                break;
            }
            let Some((k_raw, v_raw)) = split_mapping_key(&line.content) else {
                return Err(YamlError::new(
                    self.file,
                    line.number,
                    format!("expected `key: value`, found `{}`", line.content),
                ));
            };
            let line_no = line.number;
            let key = parse_key_scalar(self.file, line_no, k_raw)?;
            let v_owned = v_raw.to_owned();
            self.pos += 1;
            let val = self.parse_mapping_value(line_no, map_indent, &v_owned)?;
            entries.push((key, val));
        }
        Ok(YamlNode {
            value: YamlValue::Map(entries),
            line: start_line,
        })
    }

    fn parse_mapping_value(
        &mut self,
        key_line: usize,
        key_indent: usize,
        rest: &str,
    ) -> Result<YamlNode, YamlError> {
        let rest = rest.trim();
        if !rest.is_empty() {
            return parse_inline_value(self.file, key_line, rest);
        }
        if self.pos < self.lines.len() {
            let next = &self.lines[self.pos];
            if next.indent > key_indent {
                let child_indent = next.indent;
                return self.parse_block(child_indent);
            }
            if next.indent == key_indent && is_seq_item(&next.content) {
                return self.parse_block_seq(key_indent);
            }
        }
        Ok(YamlNode {
            value: YamlValue::Null,
            line: key_line,
        })
    }
}

fn is_seq_item(content: &str) -> bool {
    content == "-" || content.starts_with("- ")
}

fn split_mapping_key(content: &str) -> Option<(&str, &str)> {
    if content.starts_with('{') || content.starts_with('[') {
        return None;
    }
    let bytes = content.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 1;
                } else {
                    in_single = false;
                }
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b':' => {
                    if i + 1 == bytes.len() || bytes[i + 1] == b' ' {
                        let key = content[..i].trim();
                        if !key.is_empty() {
                            return Some((key, &content[i + 1..]));
                        }
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn parse_key_scalar(file: &str, line: usize, raw: &str) -> Result<YamlKey, YamlError> {
    let node = parse_scalar(file, line, raw)?;
    let text = match node.value {
        YamlValue::Str(s) => s,
        YamlValue::Bool(b) => b.to_string(),
        YamlValue::Null => {
            return Err(YamlError::new(file, line, "mapping key cannot be null"));
        }
        _ => {
            return Err(YamlError::new(file, line, "mapping key must be a scalar"));
        }
    };
    Ok(YamlKey { text, line })
}

fn parse_inline_value(file: &str, line: usize, raw: &str) -> Result<YamlNode, YamlError> {
    let s = raw.trim();
    if s.starts_with('[') {
        let mut cursor = FlowCursor::new(file, line, s);
        let node = cursor.parse_flow_seq()?;
        cursor.skip_ws();
        if !cursor.is_eof() {
            return Err(YamlError::new(
                file,
                line,
                format!("unexpected trailing characters after sequence: `{}`", cursor.rest()),
            ));
        }
        Ok(node)
    } else if s.starts_with('{') {
        let mut cursor = FlowCursor::new(file, line, s);
        let node = cursor.parse_flow_map()?;
        cursor.skip_ws();
        if !cursor.is_eof() {
            return Err(YamlError::new(
                file,
                line,
                format!("unexpected trailing characters after mapping: `{}`", cursor.rest()),
            ));
        }
        Ok(node)
    } else {
        parse_scalar(file, line, s)
    }
}

fn parse_scalar(file: &str, line: usize, raw: &str) -> Result<YamlNode, YamlError> {
    let s = raw.trim();
    if s.is_empty() || s == "null" || s == "~" {
        return Ok(YamlNode {
            value: YamlValue::Null,
            line,
        });
    }
    if s.starts_with('"') {
        let unquoted = parse_double_quoted(file, line, s)?;
        return Ok(YamlNode {
            value: YamlValue::Str(unquoted),
            line,
        });
    }
    if s.starts_with('\'') {
        let unquoted = parse_single_quoted(file, line, s)?;
        return Ok(YamlNode {
            value: YamlValue::Str(unquoted),
            line,
        });
    }
    match s {
        "true" | "True" | "TRUE" => Ok(YamlNode {
            value: YamlValue::Bool(true),
            line,
        }),
        "false" | "False" | "FALSE" => Ok(YamlNode {
            value: YamlValue::Bool(false),
            line,
        }),
        _ => Ok(YamlNode {
            value: YamlValue::Str(s.to_owned()),
            line,
        }),
    }
}

fn parse_double_quoted(file: &str, line: usize, s: &str) -> Result<String, YamlError> {
    if s.len() < 2 || !s.ends_with('"') {
        return Err(YamlError::new(file, line, "unterminated double-quoted string"));
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    return Err(YamlError::new(
                        file,
                        line,
                        format!("unsupported escape sequence `\\{other}`"),
                    ));
                }
                None => {
                    return Err(YamlError::new(file, line, "trailing backslash in string"));
                }
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_single_quoted(file: &str, line: usize, s: &str) -> Result<String, YamlError> {
    if s.len() < 2 || !s.ends_with('\'') {
        return Err(YamlError::new(file, line, "unterminated single-quoted string"));
    }
    let inner = &s[1..s.len() - 1];
    Ok(inner.replace("''", "'"))
}

struct FlowCursor<'a> {
    file: &'a str,
    line: usize,
    src: &'a str,
    pos: usize,
}

impl<'a> FlowCursor<'a> {
    fn new(file: &'a str, line: usize, src: &'a str) -> Self {
        Self {
            file,
            line,
            src,
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_flow_value(&mut self) -> Result<YamlNode, YamlError> {
        self.skip_ws();
        match self.peek() {
            Some(b'[') => self.parse_flow_seq(),
            Some(b'{') => self.parse_flow_map(),
            Some(b'"') => {
                let raw = self.take_quoted(b'"')?;
                parse_scalar(self.file, self.line, raw)
            }
            Some(b'\'') => {
                let raw = self.take_quoted(b'\'')?;
                parse_scalar(self.file, self.line, raw)
            }
            Some(_) => {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if matches!(b, b',' | b']' | b'}') {
                        break;
                    }
                    self.pos += 1;
                }
                parse_scalar(self.file, self.line, self.src[start..self.pos].trim())
            }
            None => Err(YamlError::new(
                self.file,
                self.line,
                "unexpected end of flow collection",
            )),
        }
    }

    fn parse_flow_seq(&mut self) -> Result<YamlNode, YamlError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            items.push(self.parse_flow_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        break;
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(YamlError::new(
                        self.file,
                        self.line,
                        "expected `,` or `]` in flow sequence",
                    ));
                }
            }
        }
        Ok(YamlNode {
            value: YamlValue::Seq(items),
            line: self.line,
        })
    }

    fn parse_flow_map(&mut self) -> Result<YamlNode, YamlError> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let key_raw = self.take_flow_key()?;
            let key = parse_key_scalar(self.file, self.line, key_raw)?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(YamlError::new(
                    self.file,
                    self.line,
                    "expected `:` after key in flow mapping",
                ));
            }
            self.pos += 1;
            let val = self.parse_flow_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        break;
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(YamlError::new(
                        self.file,
                        self.line,
                        "expected `,` or `}` in flow mapping",
                    ));
                }
            }
        }
        Ok(YamlNode {
            value: YamlValue::Map(entries),
            line: self.line,
        })
    }

    fn take_flow_key(&mut self) -> Result<&'a str, YamlError> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => self.take_quoted(b'"'),
            Some(b'\'') => self.take_quoted(b'\''),
            Some(_) => {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if matches!(b, b':' | b',' | b'}') {
                        break;
                    }
                    self.pos += 1;
                }
                Ok(self.src[start..self.pos].trim())
            }
            None => Err(YamlError::new(
                self.file,
                self.line,
                "unexpected end of flow mapping while reading key",
            )),
        }
    }

    fn take_quoted(&mut self, quote: u8) -> Result<&'a str, YamlError> {
        let start = self.pos;
        self.pos += 1;
        let bytes = self.src.as_bytes();
        let mut escaped = false;
        while self.pos < bytes.len() {
            let b = bytes[self.pos];
            self.pos += 1;
            if quote == b'"' {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    return Ok(&self.src[start..self.pos]);
                }
            } else if b == b'\'' {
                if self.pos < bytes.len() && bytes[self.pos] == b'\'' {
                    self.pos += 1;
                } else {
                    return Ok(&self.src[start..self.pos]);
                }
            }
        }
        Err(YamlError::new(
            self.file,
            self.line,
            "unterminated quoted string in flow collection",
        ))
    }
}
