//! Find credential-shaped XML fields without resolving declarations or references.
use super::{field, DocumentError, Format, Hint, MAX_DOCUMENT_DEPTH};
use crate::{
    config_value,
    xml_value::{
        plain_name, reference, separated_attributes, valid_declaration, whitespace, xml_char,
    },
};
use ds_domain::formats::{CredentialValueKind, CredentialValueKinds};
use quick_xml::{
    events::{BytesStart, Event},
    Reader,
};
use zeroize::Zeroizing;

mod connection_string;

const MAX_EVENTS: usize = 2048;
const MAX_ATTRIBUTES: usize = 32;
const MAX_VALUE_BYTES: usize = 1024;

pub(super) fn detect(text: &str, utf16: bool) -> Option<Hint> {
    let first = *text.trim_start().strip_prefix('<')?.as_bytes().first()?;
    if !first.is_ascii_alphabetic() && !b"_!?".contains(&first) {
        return None;
    }
    Some(Hint::document(Format::XmlDocument, inspect(text, utf16)))
}

fn inspect(text: &str, utf16: bool) -> Result<CredentialValueKinds, DocumentError> {
    if !text.chars().all(xml_char) {
        return Err(DocumentError::Invalid);
    }
    let mut reader = Reader::from_str(text);
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().check_comments = true;
    let mut stack = Vec::<Element>::with_capacity(usize::from(MAX_DOCUMENT_DEPTH));
    let mut root = false;
    let mut kinds = CredentialValueKinds::default();
    for index in 0..MAX_EVENTS {
        match reader.read_event().map_err(|_| DocumentError::Invalid)? {
            Event::Start(start) => {
                if stack.len() == usize::from(MAX_DOCUMENT_DEPTH) {
                    return Err(DocumentError::Limit);
                }
                let parent = stack.last_mut().map(|parent| {
                    parent.nested = true;
                    parent.text = None;
                    parent.context
                });
                if parent.is_none() && root {
                    return Err(DocumentError::Invalid);
                }
                root = true;
                stack.push(element(&start, parent, &mut kinds)?);
            }
            Event::End(_) => {
                let element = stack.pop().ok_or(DocumentError::Invalid)?;
                if let Some(kind) = element.kind() {
                    kinds |= kind.into();
                }
            }
            Event::Text(text) if !text.windows(3).any(|window| window == b"]]>") => {
                if let Some(element) = stack.last_mut() {
                    element.append(&text)?;
                } else if !whitespace(&text) {
                    return Err(DocumentError::Invalid);
                }
            }
            Event::CData(text) => stack
                .last_mut()
                .ok_or(DocumentError::Invalid)?
                .append(&text)?,
            Event::GeneralRef(entity) => {
                let mut bytes = Zeroizing::new([0; 4]);
                let character = reference(&entity).ok_or(DocumentError::Invalid)?;
                let scalar = character.encode_utf8(bytes.as_mut());
                stack
                    .last_mut()
                    .ok_or(DocumentError::Invalid)?
                    .append(scalar.as_bytes())?;
            }
            Event::Comment(_) => (),
            Event::Decl(declaration) if index == 0 && valid_declaration(&declaration, utf16) => (),
            Event::Eof if root && stack.is_empty() => return Ok(kinds),
            _ => return Err(DocumentError::Invalid),
        }
    }
    Err(DocumentError::Limit)
}

#[derive(Clone, Copy)]
enum Context {
    Configuration,
    ConnectionStrings,
    Other,
}

struct Element {
    context: Context,
    field: bool,
    nested: bool,
    value: Option<CredentialValueKind>,
    text: Option<Zeroizing<String>>,
}

impl Element {
    fn append(&mut self, bytes: &[u8]) -> Result<(), DocumentError> {
        if self.field && !self.nested {
            let text = self
                .text
                .get_or_insert_with(|| Zeroizing::new(String::with_capacity(MAX_VALUE_BYTES)));
            if text.len() + bytes.len() > MAX_VALUE_BYTES {
                return Err(DocumentError::Limit);
            }
            text.push_str(std::str::from_utf8(bytes).map_err(|_| DocumentError::Invalid)?);
        }
        Ok(())
    }

    fn kind(&self) -> Option<CredentialValueKind> {
        if !self.field {
            return None;
        }
        let text = self.text.as_ref().map_or("", |value| value.trim());
        Some(
            if self.nested || (self.value.is_some() && !text.is_empty()) {
                CredentialValueKind::Unclassified
            } else {
                self.value.unwrap_or_else(|| config_value::text(text))
            },
        )
    }
}

fn element(
    start: &BytesStart<'_>,
    parent: Option<Context>,
    kinds: &mut CredentialValueKinds,
) -> Result<Element, DocumentError> {
    let name = start.name();
    let name = name.as_ref();
    if !plain_name(name) || !separated_attributes(start) {
        return Err(DocumentError::Invalid);
    }
    let named_entry = matches!(name, b"add" | b"entry" | b"property" | b"param");
    let connection_entry = matches!(parent, Some(Context::ConnectionStrings)) && name == b"add";
    let mut selector = None;
    let mut ambiguous = false;
    let mut attribute_kind = None;
    for (index, attr) in start.attributes().enumerate() {
        if index == MAX_ATTRIBUTES {
            return Err(DocumentError::Limit);
        }
        let attr = attr.map_err(|_| DocumentError::Invalid)?;
        let key = attr.key.as_ref();
        if !plain_name(key) || attr.value.contains(&b'<') {
            return Err(DocumentError::Invalid);
        }
        let raw = std::str::from_utf8(&attr.value).map_err(|_| DocumentError::Invalid)?;
        if raw.len() > MAX_VALUE_BYTES {
            return Err(DocumentError::Limit);
        }
        let decoded = raw
            .contains('&')
            .then(|| attribute_value(raw))
            .transpose()?;
        let value = decoded.as_ref().map_or(raw, |value| value.as_str());
        match key {
            b"key" | b"name" if named_entry => {
                ambiguous |= selector.replace(field(value)).is_some();
            }
            b"value" => attribute_kind = Some(config_value::text(value)),
            b"connectionString" if connection_entry => {
                if let Some(kind) = connection_string::password(value) {
                    *kinds |= kind.into();
                }
            }
            _ if field(std::str::from_utf8(key).map_err(|_| DocumentError::Invalid)?) => {
                *kinds |= config_value::text(value).into();
            }
            _ => (),
        }
    }
    Ok(Element {
        context: match (parent, name) {
            (None, b"configuration") => Context::Configuration,
            (None | Some(Context::Configuration), b"connectionStrings") => {
                Context::ConnectionStrings
            }
            _ => Context::Other,
        },
        field: field(std::str::from_utf8(name).map_err(|_| DocumentError::Invalid)?)
            || (!ambiguous && selector == Some(true)),
        nested: false,
        value: attribute_kind,
        text: None,
    })
}

fn attribute_value(raw: &str) -> Result<Zeroizing<String>, DocumentError> {
    // The value contains no literal '<'. Only text and predefined or numeric
    // references can appear, so decoded bytes fit within the input length.
    let mut reader = Reader::from_str(raw);
    let mut value = Zeroizing::new(String::with_capacity(raw.len()));
    loop {
        match reader.read_event().map_err(|_| DocumentError::Invalid)? {
            Event::Text(text) => {
                value.push_str(std::str::from_utf8(&text).map_err(|_| DocumentError::Invalid)?)
            }
            Event::GeneralRef(entity) => {
                value.push(reference(&entity).ok_or(DocumentError::Invalid)?)
            }
            Event::Eof => return Ok(value),
            _ => return Err(DocumentError::Invalid),
        }
    }
}
