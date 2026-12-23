// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! STRUCTURED FIELD VALUES (RFC 8941; `common/structured_fields.ts`): the
//! parse and the serialisation of lists, dictionaries and items, which an
//! HTTP message signature and a Content-Digest are written in.
//!
//! The grammar is the RFC's own algorithm, step for step, and a value that
//! does not parse is refused with the step it failed.
//!
//! The readers over a parsed value are each a hot path, called for every
//! member of every field, and carry no span; the two entry points do.

use std::fmt;

use base64::alphabet;
use base64::engine::general_purpose::{
    GeneralPurpose, GeneralPurposeConfig, STANDARD,
};
use base64::engine::DecodePaddingMode;
use base64::Engine;

/// Why a value is not a structured field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfError(String);

impl fmt::Display for SfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RFC 8941: {}", self.0)
    }
}

impl std::error::Error for SfError {}

type Sf<T> = Result<T, SfError>;

fn fail<T>(why: impl Into<String>) -> Sf<T> {
    Err(SfError(why.into()))
}

/// A bare item.
#[derive(Debug, Clone, PartialEq)]
pub enum Bare {
    Integer(i64),
    Decimal(f64),
    String(String),
    Token(String),
    Bytes(Vec<u8>),
    Boolean(bool),
}

/// Parameters, in order, each name once.
pub type Params = Vec<(String, Bare)>;

/// An item and its parameters.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub value: Bare,
    pub params: Params,
}

/// An inner list and its parameters.
#[derive(Debug, Clone, PartialEq)]
pub struct InnerList {
    pub items: Vec<Item>,
    pub params: Params,
}

/// A member of a list or a dictionary.
#[derive(Debug, Clone, PartialEq)]
pub enum Member {
    Item(Item),
    InnerList(InnerList),
}

/// A dictionary: its members in order, and the names that came twice.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Dictionary {
    pub members: Vec<(String, Member)>,
    pub duplicates: Vec<String>,
}

impl Bare {
    /// The type's name in a sentence.
    pub fn kind(&self) -> &'static str {
        match self {
            Bare::Integer(_) => "integer",
            Bare::Decimal(_) => "decimal",
            Bare::String(_) => "string",
            Bare::Token(_) => "token",
            Bare::Bytes(_) => "bytes",
            Bare::Boolean(_) => "boolean",
        }
    }
}

impl Member {
    /// The type's name in a sentence.
    pub fn kind(&self) -> &'static str {
        match self {
            Member::Item(item) => item.value.kind(),
            Member::InnerList(_) => "innerList",
        }
    }
}

impl Dictionary {
    /// One member.
    pub fn get(&self, name: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.0 == name).map(|m| &m.1)
    }
}

/// One parameter.
pub fn param<'a>(params: &'a Params, name: &str) -> Option<&'a Bare> {
    params.iter().find(|p| p.0 == name).map(|p| &p.1)
}

fn is_tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

fn is_key_char(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-.*".contains(&c)
}

struct Cursor<'a> {
    s: &'a [u8],
    i: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    /// The next character for a sentence, and nothing at the end.
    fn shown(&self) -> String {
        self.peek()
            .map(|c| char::from(c).to_string())
            .unwrap_or_default()
    }

    fn skip(&mut self, these: &[u8]) {
        while self.peek().is_some_and(|c| these.contains(&c)) {
            self.i += 1;
        }
    }

    fn take(&mut self, keep: impl Fn(u8) -> bool) -> String {
        let start = self.i;
        while self.peek().is_some_and(&keep) {
            self.i += 1;
        }
        String::from_utf8_lossy(&self.s[start..self.i]).into_owned()
    }

    /// After a member: whether another follows its comma.
    fn another(&mut self, of: &str, step: &str, comma: &str) -> Sf<bool> {
        self.skip(b" \t");
        if self.peek().is_none() {
            return Ok(false);
        }
        if self.peek() != Some(b',') {
            return fail(format!(
                "expected \",\" between {of} members at offset {}, found \
                 \"{}\" (section {step}).",
                self.i,
                self.shown()
            ));
        }
        self.i += 1;
        self.skip(b" \t");
        if self.peek().is_none() {
            return fail(format!(
                "the {of} ends with a trailing comma (section {comma})."
            ));
        }
        Ok(true)
    }

    fn list(&mut self) -> Sf<Vec<Member>> {
        let mut out = Vec::new();
        while self.peek().is_some() {
            out.push(self.member()?);
            if !self.another("List", "4.2.1 step 2.4", "4.2.1 step 2.6")? {
                break;
            }
        }
        Ok(out)
    }

    fn member(&mut self) -> Sf<Member> {
        if self.peek() == Some(b'(') {
            self.inner_list().map(Member::InnerList)
        } else {
            self.item().map(Member::Item)
        }
    }

    fn inner_list(&mut self) -> Sf<InnerList> {
        self.i += 1;
        let mut items = Vec::new();
        while self.peek().is_some() {
            self.skip(b" ");
            if self.peek() == Some(b')') {
                self.i += 1;
                let params = self.params()?;
                return Ok(InnerList { items, params });
            }
            items.push(self.item()?);
            if !matches!(self.peek(), Some(b' ' | b')')) {
                return fail(format!(
                    "Inner List items must be separated by a space; found \
                     \"{}\" at offset {} (section 4.2.1.2 step 3.5).",
                    self.shown(),
                    self.i
                ));
            }
        }
        fail(
            "the Inner List is not closed with \")\" (section 4.2.1.2 step \
             4).",
        )
    }

    fn dictionary(&mut self) -> Sf<Dictionary> {
        let mut out = Dictionary::default();
        while self.peek().is_some() {
            let key = self.key()?;
            let member = if self.peek() == Some(b'=') {
                self.i += 1;
                self.member()?
            } else {
                Member::Item(Item {
                    value: Bare::Boolean(true),
                    params: self.params()?,
                })
            };
            match out.members.iter_mut().find(|m| m.0 == key) {
                Some(held) => {
                    held.1 = member;
                    out.duplicates.push(key);
                }
                None => out.members.push((key, member)),
            }
            if !self.another(
                "Dictionary",
                "4.2.2 step 2.8",
                "4.2.2 step 2.10",
            )? {
                break;
            }
        }
        Ok(out)
    }

    fn item(&mut self) -> Sf<Item> {
        Ok(Item {
            value: self.bare()?,
            params: self.params()?,
        })
    }

    fn bare(&mut self) -> Sf<Bare> {
        match self.peek() {
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            Some(b'"') => self.string().map(Bare::String),
            Some(c) if c.is_ascii_alphabetic() || c == b'*' => Ok(Bare::Token(
                self.take(|c| is_tchar(c) || c == b':' || c == b'/'),
            )),
            Some(b':') => self.bytes().map(Bare::Bytes),
            Some(b'?') => self.boolean().map(Bare::Boolean),
            other => fail(format!(
                "{} at offset {} (section 4.2.3.1 step 6).",
                match other {
                    None => "the value ended where an Item was \
                             expected"
                        .to_string(),
                    Some(c) => format!(
                        "no Item type begins with \"{}\"",
                        char::from(c)
                    ),
                },
                self.i
            )),
        }
    }

    fn params(&mut self) -> Sf<Params> {
        let mut out: Params = Vec::new();
        while self.peek() == Some(b';') {
            self.i += 1;
            self.skip(b" ");
            let key = self.key()?;
            let value = if self.peek() == Some(b'=') {
                self.i += 1;
                self.bare()?
            } else {
                Bare::Boolean(true)
            };
            match out.iter_mut().find(|p| p.0 == key) {
                Some(held) => held.1 = value,
                None => out.push((key, value)),
            }
        }
        Ok(out)
    }

    fn key(&mut self) -> Sf<String> {
        if !self
            .peek()
            .is_some_and(|c| c.is_ascii_lowercase() || c == b'*')
        {
            return fail(format!(
                "a key must begin with a lowercase letter or \"*\"; found \
                 \"{}\" at offset {} (section 4.2.3.3 step 1).",
                self.shown(),
                self.i
            ));
        }
        Ok(self.take(is_key_char))
    }

    fn number(&mut self) -> Sf<Bare> {
        let negative = self.peek() == Some(b'-');
        if negative {
            self.i += 1;
        }
        match self.peek() {
            None => {
                return fail(
                    "a \"-\" with no digits after it is not a number \
                     (section 4.2.4 step 5).",
                )
            }
            Some(c) if !c.is_ascii_digit() => {
                return fail(format!(
                    "a number must begin with a digit; found \"{}\" at \
                     offset {} (section 4.2.4 step 6).",
                    self.shown(),
                    self.i
                ))
            }
            Some(_) => {}
        }
        let mut text = String::new();
        let mut decimal = false;
        while let Some(c) = self.peek() {
            if c == b'.' && !decimal {
                if text.len() > 12 {
                    return fail(
                        "a Decimal has at most 12 digits before \".\" \
                         (section 4.2.4 step 7.3.1).",
                    );
                }
                decimal = true;
            } else if !c.is_ascii_digit() {
                break;
            }
            text.push(char::from(c));
            self.i += 1;
            if !decimal && text.len() > 15 {
                return fail(
                    "an Integer has at most 15 digits (section 4.2.4 step \
                     7.5).",
                );
            }
            if decimal && text.len() > 16 {
                return fail(
                    "a Decimal has at most 16 characters (section 4.2.4 \
                     step 7.6).",
                );
            }
        }
        if !decimal {
            let n: i64 = text.parse().unwrap_or(0);
            return Ok(Bare::Integer(if negative { -n } else { n }));
        }
        if text.ends_with('.') {
            return fail(
                "a Decimal may not end with \".\" (section 4.2.4 step 9.1).",
            );
        }
        if text.split_once('.').is_some_and(|(_, f)| f.len() > 3) {
            return fail(
                "a Decimal has at most 3 digits after \".\" (section 4.2.4 \
                 step 9.2).",
            );
        }
        let n: f64 = text.parse().unwrap_or(0.0);
        Ok(Bare::Decimal(if negative { -n } else { n }))
    }

    fn string(&mut self) -> Sf<String> {
        self.i += 1;
        let mut out = String::new();
        while let Some(c) = self.peek() {
            self.i += 1;
            match c {
                b'\\' => {
                    let Some(next) = self.peek() else {
                        return fail(
                            "a String ends with a lone backslash (section \
                             4.2.5 step 4.2.1).",
                        );
                    };
                    self.i += 1;
                    if next != b'"' && next != b'\\' {
                        return fail(format!(
                            "only DQUOTE and \"\\\" may be escaped in a \
                             String; found \"\\{}\" (section 4.2.5 step \
                             4.2.3).",
                            char::from(next)
                        ));
                    }
                    out.push(char::from(next));
                }
                b'"' => return Ok(out),
                c if c <= 0x1f || c >= 0x7f => {
                    return fail(format!(
                        "a String may contain only printable ASCII; found \
                         character 0x{c:x} (section 4.2.5 step 4.4)."
                    ))
                }
                c => out.push(char::from(c)),
            }
        }
        fail("a String is not closed with DQUOTE (section 4.2.5 step 5).")
    }

    fn bytes(&mut self) -> Sf<Vec<u8>> {
        self.i += 1;
        let rest = &self.s[self.i..];
        let Some(end) = rest.iter().position(|c| *c == b':') else {
            return fail(
                "a Byte Sequence is not closed with \":\" (section 4.2.7 \
                 step 3).",
            );
        };
        self.i += end + 1;
        decode_base64(&rest[..end])
    }

    fn boolean(&mut self) -> Sf<bool> {
        self.i += 1;
        let answer = match self.peek() {
            Some(b'1') => true,
            Some(b'0') => false,
            _ => {
                return fail(format!(
                    "a Boolean is \"?1\" or \"?0\"; found \"?{}\" (section \
                     4.2.8 step 5).",
                    self.shown()
                ))
            }
        };
        self.i += 1;
        Ok(answer)
    }
}

const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

fn decode_base64(b64: &[u8]) -> Sf<Vec<u8>> {
    if !b64
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(c))
    {
        return fail(
            "a Byte Sequence contains a character outside the base64 \
             alphabet (section 4.2.7 step 6).",
        );
    }
    let pad_at = b64.iter().position(|c| *c == b'=').unwrap_or(b64.len());
    let (body, pad) = b64.split_at(pad_at);
    if pad.len() > 2 || pad.iter().any(|c| *c != b'=') {
        return fail(
            "base64 padding may only be one or two \"=\" at the end (RFC \
             4648 section 3.2; RFC 8941 section 4.2.7 step 7).",
        );
    }
    if body.len() % 4 == 1 {
        return fail(format!(
            "a base64 value of {} characters before padding cannot be \
             decoded (RFC 8941 section 4.2.7 step 7).",
            body.len()
        ));
    }
    if !pad.is_empty() && b64.len() % 4 != 0 {
        return fail(format!(
            "base64 padding does not complete a four-character group: \"{}\" \
             after {} characters (RFC 4648 section 3.2).",
            "=".repeat(pad.len()),
            body.len()
        ));
    }
    // The bits past the last whole octet are dropped, as Node drops them.
    LENIENT
        .decode(body)
        .or_else(|e| fail(format!("a Byte Sequence is not base64: {e}.")))
}

fn top<T>(
    input: &str,
    what: &str,
    read: impl FnOnce(&mut Cursor) -> Sf<T>,
) -> Sf<T> {
    let units = input.encode_utf16();
    if let Some(at) = units.into_iter().position(|unit| unit > 0x7f) {
        return fail(format!(
            "the field value contains a character outside ASCII at offset \
             {at} (section 4.2 step 1)."
        ));
    }
    let mut cur = Cursor {
        s: input.as_bytes(),
        i: 0,
    };
    cur.skip(b" ");
    let out = read(&mut cur)?;
    cur.skip(b" ");
    if cur.peek().is_some() {
        return fail(format!(
            "unexpected \"{}\" at offset {} after the {what} ended (section \
             4.2 step 7).",
            cur.shown(),
            cur.i
        ));
    }
    Ok(out)
}

/// `parseList(input)`.
#[tracing::instrument(level = "trace", skip_all)]
pub fn parse_list(input: &str) -> Sf<Vec<Member>> {
    top(input, "list", |c| c.list())
}

/// `parseDictionary(input)`.
#[tracing::instrument(level = "trace", skip_all)]
pub fn parse_dictionary(input: &str) -> Sf<Dictionary> {
    top(input, "dictionary", |c| c.dictionary())
}

/// `parseItem(input)`.
#[tracing::instrument(level = "trace", skip_all)]
pub fn parse_item(input: &str) -> Sf<Item> {
    top(input, "item", |c| c.item())
}

fn decimal(value: f64) -> String {
    let scaled = value.abs() * 1000.0;
    let floor = scaled.floor();
    let thousandths = if (scaled - floor - 0.5).abs() < 1e-7 {
        if floor % 2.0 == 0.0 {
            floor
        } else {
            floor + 1.0
        }
    } else {
        (scaled + 0.5).floor()
    } as u64;
    let fraction = format!("{:03}", thousandths % 1000);
    let fraction = match fraction.trim_end_matches('0') {
        "" => "0",
        some => some,
    };
    let sign = if value < 0.0 && thousandths != 0 {
        "-"
    } else {
        ""
    };
    format!("{sign}{}.{fraction}", thousandths / 1000)
}

/// `serializeBareItem(item)` of a value that parsed.
pub fn bare_text(value: &Bare) -> String {
    match value {
        Bare::Integer(n) => n.to_string(),
        Bare::Decimal(n) => decimal(*n),
        Bare::String(text) => {
            format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
        }
        Bare::Token(text) => text.clone(),
        Bare::Bytes(bytes) => format!(":{}:", STANDARD.encode(bytes)),
        Bare::Boolean(true) => "?1".to_string(),
        Bare::Boolean(false) => "?0".to_string(),
    }
}

/// `serializeParams(params)`.
pub fn params_text(params: &Params) -> String {
    params
        .iter()
        .map(|(name, value)| match value {
            Bare::Boolean(true) => format!(";{name}"),
            other => format!(";{name}={}", bare_text(other)),
        })
        .collect()
}

/// `serializeItem(item)`.
pub fn item_text(item: &Item) -> String {
    bare_text(&item.value) + &params_text(&item.params)
}

/// `serializeInnerList(list)`.
pub fn inner_list_text(list: &InnerList) -> String {
    let items: Vec<String> = list.items.iter().map(item_text).collect();
    format!("({}){}", items.join(" "), params_text(&list.params))
}

/// A list or dictionary member, as each writes it after its name.
pub fn member_text(member: &Member) -> String {
    match member {
        Member::Item(item) => item_text(item),
        Member::InnerList(list) => inner_list_text(list),
    }
}

/// `serializeList(list)`.
pub fn list_text(list: &[Member]) -> String {
    list.iter().map(member_text).collect::<Vec<_>>().join(", ")
}

/// `serializeDictionary(dictionary)`.
pub fn dictionary_text(dictionary: &Dictionary) -> String {
    dictionary
        .members
        .iter()
        .map(|(name, member)| match member {
            Member::Item(Item {
                value: Bare::Boolean(true),
                params,
            }) => format!("{name}{}", params_text(params)),
            other => format!("{name}={}", member_text(other)),
        })
        .collect::<Vec<_>>()
        .join(", ")
}
