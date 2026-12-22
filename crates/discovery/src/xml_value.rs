//! XML 1.0 value primitives for the sealed readers.
use quick_xml::{
    events::{BytesRef, Event},
    Reader,
};
use zeroize::Zeroizing;

pub(crate) fn plain_name(name: &[u8]) -> bool {
    name.first()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        && name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(byte))
}

pub(crate) fn separated_attributes(markup: &[u8]) -> bool {
    // The attribute iterator accepts adjacent quoted attributes. XML requires
    // whitespace after a closing quote whenever more markup follows it.
    let mut bytes = markup.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        if matches!(byte, b'\'' | b'"')
            && (bytes.by_ref().find(|&next| next == byte).is_none()
                || bytes
                    .peek()
                    .is_some_and(|byte| !whitespace(std::slice::from_ref(byte))))
        {
            return false;
        }
    }
    true
}

pub(crate) fn valid_declaration(raw: &[u8], utf16: bool) -> bool {
    if !separated_attributes(raw) {
        return false;
    }
    let Ok(raw) = std::str::from_utf8(raw) else {
        return false;
    };
    // Read the complete attribute list with duplicate checks. The declaration
    // accessors return only the first matching attribute.
    let fragment = Zeroizing::new(format!("<{raw}/>"));
    let mut reader = Reader::from_str(&fragment);
    let Ok(Event::Empty(tag)) = reader.read_event() else {
        return false;
    };
    if tag.name().as_ref() != b"xml" || !matches!(reader.read_event(), Ok(Event::Eof)) {
        return false;
    }
    let mut attributes = tag.attributes();
    if !matches!(
        attributes.next(),
        Some(Ok(attr)) if attr.key.as_ref() == b"version" && attr.value.as_ref() == b"1.0"
    ) {
        return false;
    }
    let mut next = attributes.next();
    if next.as_ref().is_some_and(|attr| {
        attr.as_ref()
            .is_ok_and(|attr| attr.key.as_ref() == b"encoding")
    }) {
        let encoding = if utf16 {
            b"utf-16".as_slice()
        } else {
            b"utf-8".as_slice()
        };
        if !matches!(next, Some(Ok(attr)) if attr.value.eq_ignore_ascii_case(encoding)) {
            return false;
        }
        next = attributes.next();
    }
    match next {
        None => true,
        Some(Ok(attr))
            if attr.key.as_ref() == b"standalone"
                && matches!(attr.value.as_ref(), b"yes" | b"no") =>
        {
            attributes.next().is_none()
        }
        _ => false,
    }
}

pub(crate) fn whitespace(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
}

pub(crate) fn xml_char(ch: char) -> bool {
    matches!(ch, '\t' | '\r' | '\n' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

pub(crate) fn reference(value: &BytesRef<'_>) -> Option<char> {
    match &value[..] {
        b"lt" => Some('<'),
        b"gt" => Some('>'),
        b"amp" => Some('&'),
        b"apos" => Some('\''),
        b"quot" => Some('"'),
        _ => value
            .resolve_char_ref()
            .ok()
            .flatten()
            .filter(|&ch| xml_char(ch)),
    }
}
