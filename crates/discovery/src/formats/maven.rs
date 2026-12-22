//! Inspect only direct server and proxy declarations in a bounded Maven settings document.
use super::{DocumentError, Format, Hint, MAX_DOCUMENT_DEPTH};
use crate::xml_value::{plain_name, reference, valid_declaration, whitespace, xml_char};
use ds_domain::formats::{CredentialValueKind, CredentialValueKinds};
use quick_xml::{
    events::{BytesStart, Event},
    Reader,
};
use zeroize::Zeroizing;

const MAX_EVENTS: usize = 2048;
const MAX_ATTRIBUTES: usize = 32;
const MAX_ENTRIES: usize = 128;
const MAX_VALUE_BYTES: usize = 1024;

type Checked<T> = Result<T, DocumentError>;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod lineage;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use lineage::{project_maven_lineage, project_recorded_maven_lineage};

struct Inspection {
    fields: CredentialValueKinds,
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code)
    )]
    servers: u16,
}

pub(super) fn detect(text: &str, utf16: bool) -> Option<Hint> {
    let inspection = inspect(text, utf16, |_, _| {})?;
    Some(Hint::document(
        Format::MavenSettings,
        inspection.map(|inspection| inspection.fields),
    ))
}

fn inspect(
    text: &str,
    utf16: bool,
    mut server_key: impl FnMut(u16, &str),
) -> Option<Checked<Inspection>> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().check_comments = true;
    let mut prolog_valid = true;
    for events in 1..=MAX_EVENTS {
        match reader.read_event().ok()? {
            Event::Text(text) if whitespace(&text) => (),
            Event::Comment(_) => (),
            Event::Decl(decl) if events == 1 => prolog_valid = valid_declaration(&decl, utf16),
            Event::Start(root) if root.name().as_ref() == b"settings" => {
                let result = namespace(&root).and_then(|namespace| {
                    let Some(namespaced) = namespace else {
                        return Ok(None);
                    };
                    if !prolog_valid || !text.chars().all(xml_char) {
                        return Err(DocumentError::Invalid);
                    }
                    Xml {
                        reader,
                        depth: 1,
                        events,
                    }
                    .settings(namespaced, &mut server_key)
                });
                return match result {
                    Ok(None) => None,
                    Ok(Some(inspection)) => Some(Ok(inspection)),
                    Err(error) => Some(Err(error)),
                };
            }
            Event::Start(_) | Event::Eof => return None,
            _ => prolog_valid = false,
        }
    }
    None
}

fn namespace(root: &BytesStart<'_>) -> Checked<Option<bool>> {
    let mut maven = false;
    let mut xsi = false;
    let mut schema = false;
    for (index, attr) in root.attributes().enumerate() {
        let attr = attr.map_err(|_| DocumentError::Invalid)?;
        plain_attribute(&attr.value, index)?;
        match attr.key.as_ref() {
            b"xmlns" if attr.value.is_empty() => (),
            b"xmlns" => {
                maven = matches!(
                    &*attr.value,
                    b"http://maven.apache.org/SETTINGS/1.0.0"
                        | b"http://maven.apache.org/SETTINGS/1.1.0"
                        | b"http://maven.apache.org/SETTINGS/1.2.0"
                );
                if !maven {
                    return Ok(None);
                }
            }
            b"xmlns:xsi" if attr.value.as_ref() == b"http://www.w3.org/2001/XMLSchema-instance" => {
                xsi = true;
            }
            b"xsi:schemaLocation" | b"xsi:noNamespaceSchemaLocation" => schema = true,
            _ => return Err(DocumentError::Invalid),
        }
    }
    if schema && !xsi {
        return Err(DocumentError::Invalid);
    }
    Ok(Some(maven))
}

fn plain_attribute(value: &[u8], index: usize) -> Checked<()> {
    if index >= MAX_ATTRIBUTES {
        return Err(DocumentError::Limit);
    }
    if value.contains(&b'<') || value.contains(&b'&') {
        return Err(DocumentError::Invalid);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Id,
    Password,
    Passphrase,
    PrivateKey,
}

struct Xml<'a> {
    reader: Reader<&'a [u8]>,
    depth: u8,
    events: usize,
}

impl<'a> Xml<'a> {
    fn next(&mut self) -> Checked<Event<'a>> {
        self.events += 1;
        if self.events > MAX_EVENTS {
            return Err(DocumentError::Limit);
        }
        let event = self
            .reader
            .read_event()
            .map_err(|_| DocumentError::Invalid)?;
        match &event {
            Event::Start(start) => {
                self.depth += 1;
                if self.depth > MAX_DOCUMENT_DEPTH {
                    return Err(DocumentError::Limit);
                }
                if !plain_name(start.name().as_ref()) {
                    return Err(DocumentError::Invalid);
                }
                for (index, attr) in start.attributes().enumerate() {
                    let attr = attr.map_err(|_| DocumentError::Invalid)?;
                    if attr.key.as_ref() == b"xmlns" || !plain_name(attr.key.as_ref()) {
                        return Err(DocumentError::Invalid);
                    }
                    plain_attribute(&attr.value, index)?;
                }
            }
            Event::End(_) => {
                self.depth = self.depth.checked_sub(1).ok_or(DocumentError::Invalid)?
            }
            Event::Eof if self.depth != 0 => return Err(DocumentError::Invalid),
            Event::Decl(_) | Event::DocType(_) | Event::PI(_) => {
                return Err(DocumentError::Invalid)
            }
            Event::Text(text) if text.windows(3).any(|window| window == b"]]>") => {
                return Err(DocumentError::Invalid)
            }
            Event::GeneralRef(value) if reference(value).is_none() => {
                return Err(DocumentError::Invalid)
            }
            _ => (),
        }
        Ok(event)
    }

    fn child(&mut self) -> Checked<Option<BytesStart<'a>>> {
        loop {
            match self.next()? {
                Event::Start(start) => return Ok(Some(start)),
                Event::End(_) => return Ok(None),
                Event::Text(text) if whitespace(&text) => (),
                Event::Comment(_) => (),
                _ => return Err(DocumentError::Invalid),
            }
        }
    }

    fn skip(&mut self) -> Checked<()> {
        let start = self.depth;
        while self.depth >= start {
            self.next()?;
        }
        Ok(())
    }

    fn settings(
        mut self,
        namespaced: bool,
        server_key: &mut impl FnMut(u16, &str),
    ) -> Checked<Option<Inspection>> {
        let mut fields = CredentialValueKinds::default();
        let mut named = false;
        let mut servers = None;
        let mut proxies = false;
        while let Some(element) = self.child()? {
            match element.name().as_ref() {
                b"servers" if servers.is_none() => {
                    let (count, has_name) =
                        self.entries(&element, b"server", &mut fields, server_key)?;
                    servers = Some(count);
                    named |= has_name;
                }
                b"proxies" if !proxies => {
                    proxies = true;
                    let (_, has_name) =
                        self.entries(&element, b"proxy", &mut fields, server_key)?;
                    named |= has_name;
                }
                b"servers" | b"proxies" => return Err(DocumentError::Invalid),
                _ => self.skip()?,
            }
        }
        loop {
            match self.next()? {
                Event::Text(text) if whitespace(&text) => (),
                Event::Comment(_) => (),
                Event::Eof => {
                    return Ok((namespaced || named).then_some(Inspection {
                        fields,
                        servers: servers.unwrap_or(0),
                    }))
                }
                _ => return Err(DocumentError::Invalid),
            }
        }
    }

    fn entries(
        &mut self,
        section: &BytesStart<'_>,
        entry_name: &[u8],
        fields: &mut CredentialValueKinds,
        server_key: &mut impl FnMut(u16, &str),
    ) -> Checked<(u16, bool)> {
        require_plain(section)?;
        let mut named = false;
        let mut entries = 0;
        while let Some(entry) = self.child()? {
            entries += 1;
            if usize::from(entries) > MAX_ENTRIES {
                return Err(DocumentError::Limit);
            }
            if entry.name().as_ref() != entry_name {
                return Err(DocumentError::Invalid);
            }
            require_plain(&entry)?;
            let server = (entry_name == b"server").then_some(entries);
            named |= self.entry(server, fields, server_key)?;
        }
        Ok((entries, named))
    }

    fn entry(
        &mut self,
        server: Option<u16>,
        fields: &mut CredentialValueKinds,
        server_key: &mut impl FnMut(u16, &str),
    ) -> Checked<bool> {
        let mut seen = [false; 4];
        let mut named = false;
        while let Some(element) = self.child()? {
            let field = match element.name().as_ref() {
                b"id" => Field::Id,
                b"password" => Field::Password,
                b"passphrase" if server.is_some() => Field::Passphrase,
                b"privateKey" if server.is_some() => Field::PrivateKey,
                _ => {
                    self.skip()?;
                    continue;
                }
            };
            require_plain(&element)?;
            if std::mem::replace(&mut seen[field as usize], true) {
                return Err(DocumentError::Invalid);
            }
            let value = self.scalar()?;
            let value = value.trim_matches([' ', '\n', '\r', '\t']);
            match field {
                Field::Id => named = !value.is_empty(),
                Field::PrivateKey => {
                    *fields |= value_kind(value, true).into();
                    server_key(server.ok_or(DocumentError::Invalid)?, value);
                }
                _ => *fields |= value_kind(value, false).into(),
            }
        }
        Ok(named)
    }

    fn scalar(&mut self) -> Checked<Zeroizing<String>> {
        let mut value = Zeroizing::new(String::with_capacity(MAX_VALUE_BYTES));
        loop {
            let event = self.next()?;
            let mut encoded = Zeroizing::new([0; 4]);
            let bytes = match &event {
                Event::End(_) => return Ok(value),
                Event::Text(text) => text.as_ref(),
                Event::CData(data) => data.as_ref(),
                Event::GeneralRef(entity) => reference(entity)
                    .ok_or(DocumentError::Invalid)?
                    .encode_utf8(&mut *encoded)
                    .as_bytes(),
                Event::Comment(_) => continue,
                _ => return Err(DocumentError::Invalid),
            };
            if value.len() + bytes.len() > MAX_VALUE_BYTES {
                return Err(DocumentError::Limit);
            }
            value.push_str(std::str::from_utf8(bytes).map_err(|_| DocumentError::Invalid)?);
        }
    }
}

fn require_plain(element: &BytesStart<'_>) -> Checked<()> {
    if element.attributes().next().is_some() {
        return Err(DocumentError::Invalid);
    }
    Ok(())
}

fn value_kind(value: &str, file_path: bool) -> CredentialValueKind {
    use CredentialValueKind::*;
    if value.is_empty() {
        Empty
    } else if value
        .strip_prefix("${")
        .and_then(|part| part.strip_suffix('}'))
        .is_some_and(|name| {
            !name.is_empty()
                && name.split('.').all(|segment| {
                    !segment.is_empty()
                        && segment
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
                })
        })
    {
        Reference
    } else if value.contains(['{', '}']) {
        Unclassified
    } else if file_path {
        Reference
    } else {
        Literal
    }
}
