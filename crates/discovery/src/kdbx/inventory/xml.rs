//! Select structural metadata without decoding entry values or opening attachments.
use crate::xml_value::{reference, whitespace, xml_char};
use data_encoding::BASE64;
use ds_domain::{
    graph::timestamp,
    keepass::{
        Entry, Group, Inventory, PasswordField, Revision, MAX_ATTACHMENTS, MAX_ENTRIES, MAX_GROUPS,
        MAX_HISTORY, MAX_MODIFIED_SECONDS, MIN_MODIFIED_SECONDS,
    },
};
use quick_xml::{
    events::{BytesStart, Event},
    Reader,
};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

const MAX_DEPTH: usize = 48;
const MAX_EVENTS: usize = 200_000;
const MAX_SCALAR: usize = 256;

#[derive(Clone, Copy)]
pub(super) enum Layout {
    V4 { attachments: usize },
    Legacy { header_hash: [u8; 32] },
}

pub(super) struct ParsedInventory {
    pub metadata: Inventory,
    pub entry_ids: Zeroizing<Vec<[u8; 16]>>,
}

pub(super) fn read(bytes: &[u8], layout: Layout) -> Option<ParsedInventory> {
    let text = std::str::from_utf8(bytes).ok()?;
    if !text.chars().all(xml_char) {
        return None;
    }
    let mut reader = Reader::from_str(text);
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().check_comments = true;
    let mut xml = Xml {
        reader,
        depth: 0,
        events: 0,
        layout,
    };
    let mut declared = false;
    loop {
        match xml.next()? {
            Event::Decl(decl) if !declared => {
                if decl.version().ok()?.as_ref() != b"1.0"
                    || decl
                        .encoding()
                        .is_some_and(|e| !e.is_ok_and(|e| e.eq_ignore_ascii_case(b"utf-8")))
                {
                    return None;
                }
                declared = true;
            }
            Event::Start(start) if start.name().as_ref() == b"KeePassFile" => break,
            Event::Text(text) if whitespace(&text) => (),
            Event::Comment(_) => (),
            _ => return None,
        }
    }
    let mut inventory = Builder::default();
    let mut root = false;
    let mut attachments = match layout {
        Layout::V4 { attachments } => Some(attachments),
        Layout::Legacy { .. } => None,
    };
    while let Some(element) = xml.child()? {
        if element.name().as_ref() == b"Root" {
            if root || attachments.is_none() {
                return None;
            }
            let mut have_group = false;
            while let Some(element) = xml.child()? {
                if element.name().as_ref() == b"Group" {
                    if have_group {
                        return None;
                    }
                    inventory.group(&mut xml, None)?;
                    have_group = true;
                } else {
                    xml.skip()?;
                }
            }
            if !have_group {
                return None;
            }
            root = true;
        } else if let Layout::Legacy { header_hash } = layout {
            if element.name().as_ref() == b"Meta" {
                if attachments.is_some() {
                    return None;
                }
                attachments = Some(xml.legacy_meta(&header_hash)?);
            } else {
                xml.skip()?;
            }
        } else {
            xml.skip()?;
        }
    }
    if !root {
        return None;
    }
    loop {
        match xml.next()? {
            Event::Text(text) if whitespace(&text) => (),
            Event::Comment(_) => (),
            Event::Eof => {
                return Some(ParsedInventory {
                    metadata: Inventory {
                        groups: inventory.groups,
                        entries: inventory.entries,
                        attachments: attachments?,
                    },
                    entry_ids: inventory.entry_ids,
                })
            }
            _ => return None,
        }
    }
}

struct Xml<'a> {
    reader: Reader<&'a [u8]>,
    depth: usize,
    events: usize,
    layout: Layout,
}

impl<'a> Xml<'a> {
    fn next(&mut self) -> Option<Event<'a>> {
        self.events += 1;
        if self.events > MAX_EVENTS {
            return None;
        }
        let event = self.reader.read_event().ok()?;
        match &event {
            Event::Start(start) => {
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return None;
                }
                for (i, attr) in start.attributes().enumerate() {
                    let attr = attr.ok()?;
                    if i >= 32 || (attr.key.as_ref() == b"xmlns" && !attr.value.is_empty()) {
                        return None;
                    }
                }
            }
            Event::End(_) => self.depth = self.depth.checked_sub(1)?,
            Event::Eof if self.depth != 0 => return None,
            Event::DocType(_) | Event::PI(_) => return None,
            Event::GeneralRef(value) => {
                reference(value)?;
            }
            _ => (),
        }
        Some(event)
    }

    fn child(&mut self) -> Option<Option<BytesStart<'a>>> {
        loop {
            match self.next()? {
                Event::Start(start) => return Some(Some(start)),
                Event::End(_) => return Some(None),
                Event::Text(text) if whitespace(&text) => (),
                Event::Comment(_) => (),
                _ => return None,
            }
        }
    }

    fn skip(&mut self) -> Option<()> {
        let start = self.depth;
        while self.depth >= start {
            if matches!(self.next()?, Event::Eof | Event::Decl(_)) {
                return None;
            }
        }
        Some(())
    }

    fn value(&mut self) -> Option<()> {
        loop {
            match self.next()? {
                Event::End(_) => return Some(()),
                Event::Text(_) | Event::CData(_) | Event::GeneralRef(_) | Event::Comment(_) => (),
                _ => return None,
            }
        }
    }

    fn scalar(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_SCALAR));
        loop {
            let event = self.next()?;
            let mut encoded = [0; 4];
            let piece = match &event {
                Event::End(_) => return Some(bytes),
                Event::Text(text) => text.as_ref(),
                Event::CData(data) => data.as_ref(),
                Event::GeneralRef(value) => reference(value)?.encode_utf8(&mut encoded).as_bytes(),
                Event::Comment(_) => continue,
                _ => return None,
            };
            if bytes.len() + piece.len() > MAX_SCALAR {
                return None;
            }
            bytes.extend_from_slice(piece);
        }
    }

    fn uuid(&mut self) -> Option<Zeroizing<[u8; 16]>> {
        let bytes = self.scalar()?;
        let decoded = Zeroizing::new(BASE64.decode(&bytes).ok()?);
        let id = <[u8; 16]>::try_from(decoded.as_slice()).ok()?;
        (id != [0; 16]).then_some(Zeroizing::new(id))
    }

    fn legacy_meta(&mut self, header_hash: &[u8; 32]) -> Option<usize> {
        let mut matched = false;
        let mut attachments = None;
        while let Some(element) = self.child()? {
            match element.name().as_ref() {
                b"HeaderHash" if !matched && element.attributes().next().is_none() => {
                    let encoded = self.scalar()?;
                    let decoded = Zeroizing::new(BASE64.decode(&encoded).ok()?);
                    if decoded.as_slice() != header_hash {
                        return None;
                    }
                    matched = true;
                }
                b"Binaries" if attachments.is_none() => {
                    attachments = Some(self.legacy_attachments()?);
                }
                b"HeaderHash" | b"Binaries" => return None,
                _ => self.skip()?,
            }
        }
        matched.then_some(attachments.unwrap_or_default())
    }

    fn legacy_attachments(&mut self) -> Option<usize> {
        let mut ids = BTreeSet::new();
        while let Some(element) = self.child()? {
            if element.name().as_ref() != b"Binary" || ids.len() >= MAX_ATTACHMENTS {
                return None;
            }
            let mut id = None;
            for attr in element.attributes() {
                let attr = attr.ok()?;
                match attr.key.as_ref() {
                    b"ID" if attr.value.iter().all(u8::is_ascii_digit) => {
                        id = Some(std::str::from_utf8(&attr.value).ok()?.parse::<u32>().ok()?);
                    }
                    b"Compressed"
                        if attr.value.eq_ignore_ascii_case(b"true")
                            || attr.value.eq_ignore_ascii_case(b"false") => {}
                    _ => return None,
                }
            }
            if !ids.insert(id?) {
                return None;
            }
            self.value()?;
        }
        Some(ids.len())
    }

    fn modified(&mut self) -> Option<Option<i64>> {
        let mut modified = None;
        while let Some(element) = self.child()? {
            if element.name().as_ref() == b"LastModificationTime" {
                if modified.is_some() {
                    return None;
                }
                let bytes = self.scalar()?;
                let unix = match self.layout {
                    Layout::V4 { .. } => {
                        let decoded = Zeroizing::new(BASE64.decode(&bytes).ok()?);
                        i64::from_le_bytes(decoded.as_slice().try_into().ok()?)
                            .checked_add(MIN_MODIFIED_SECONDS)?
                    }
                    Layout::Legacy { .. } => timestamp(std::str::from_utf8(&bytes).ok()?)
                        .ok()?
                        .timestamp(),
                };
                if !(MIN_MODIFIED_SECONDS..=MAX_MODIFIED_SECONDS).contains(&unix) {
                    return None;
                }
                modified = Some(unix);
            } else {
                self.skip()?;
            }
        }
        Some(modified)
    }

    fn password_field(&mut self) -> Option<Option<PasswordField>> {
        let mut matches = None;
        let mut value = None;
        while let Some(element) = self.child()? {
            match element.name().as_ref() {
                b"Key" if matches.is_none() => {
                    matches = Some(self.scalar()?.as_slice() == b"Password")
                }
                b"Value" if value.is_none() => {
                    let mut protection = PasswordField::Present;
                    for attr in element.attributes() {
                        let attr = attr.ok()?;
                        if attr.key.as_ref() == b"Protected" {
                            protection = if attr.value.eq_ignore_ascii_case(b"true") {
                                PasswordField::Protected
                            } else if attr.value.eq_ignore_ascii_case(b"false") {
                                PasswordField::Present
                            } else {
                                return None;
                            };
                        }
                    }
                    self.value()?;
                    value = Some(protection);
                }
                _ => return None,
            }
        }
        let value = value?;
        Some(matches?.then_some(value))
    }
}

struct Builder {
    groups: Vec<Group>,
    entries: Vec<Entry>,
    group_ids: Zeroizing<Vec<[u8; 16]>>,
    entry_ids: Zeroizing<Vec<[u8; 16]>>,
}

impl Default for Builder {
    fn default() -> Self {
        Self {
            groups: Vec::new(),
            entries: Vec::new(),
            group_ids: Zeroizing::new(Vec::with_capacity(MAX_GROUPS)),
            entry_ids: Zeroizing::new(Vec::with_capacity(MAX_ENTRIES)),
        }
    }
}

impl Builder {
    fn require_unique(&self, id: &[u8; 16]) -> Option<()> {
        (!self.group_ids.contains(id) && !self.entry_ids.contains(id)).then_some(())
    }

    fn group(&mut self, xml: &mut Xml<'_>, parent: Option<usize>) -> Option<()> {
        let group = self.groups.len();
        if group >= MAX_GROUPS {
            return None;
        }
        self.groups.push(Group { parent });
        let mut identity = None;
        while let Some(element) = xml.child()? {
            match element.name().as_ref() {
                b"UUID" if identity.is_none() => identity = Some(xml.uuid()?),
                b"UUID" => return None,
                b"Group" => self.group(xml, Some(group))?,
                b"Entry" => {
                    if self.entries.len() >= MAX_ENTRIES {
                        return None;
                    }
                    let entry = ParsedEntry::read(xml, true)?;
                    self.require_unique(&entry.identity)?;
                    self.entry_ids.push(*entry.identity);
                    self.entries.push(Entry {
                        group,
                        current: entry.current,
                        history: entry.history,
                    });
                }
                _ => xml.skip()?,
            }
        }
        let identity = identity?;
        self.require_unique(&identity)?;
        self.group_ids.push(*identity);
        Some(())
    }
}

struct ParsedEntry {
    identity: Zeroizing<[u8; 16]>,
    current: Revision,
    history: Vec<Revision>,
}

impl ParsedEntry {
    fn read(xml: &mut Xml<'_>, allow_history: bool) -> Option<Self> {
        let mut identity = None;
        let mut modified = None;
        let mut password = None;
        let mut history = None;
        while let Some(element) = xml.child()? {
            match element.name().as_ref() {
                b"UUID" if identity.is_none() => identity = Some(xml.uuid()?),
                b"Times" if modified.is_none() => modified = Some(xml.modified()?),
                b"History" if allow_history && history.is_none() => {
                    let mut prior = Vec::new();
                    while let Some(element) = xml.child()? {
                        if prior.len() >= MAX_HISTORY || element.name().as_ref() != b"Entry" {
                            return None;
                        }
                        prior.push(Self::read(xml, false)?);
                    }
                    history = Some(prior);
                }
                b"UUID" | b"Times" | b"History" => return None,
                b"String" => {
                    if let Some(field) = xml.password_field()? {
                        if password.replace(field).is_some() {
                            return None;
                        }
                    }
                }
                _ => xml.skip()?,
            }
        }
        let identity = identity?;
        let history = history
            .unwrap_or_default()
            .into_iter()
            .map(|prior| (prior.identity == identity).then_some(prior.current))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            identity,
            current: Revision {
                password_field: password.unwrap_or_default(),
                modified_unix_seconds: modified.flatten(),
            },
            history,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "<UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID>";

    fn document(body: &str) -> String {
        format!("<KeePassFile><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Entry>{UUID}{body}</Entry></Group></Root></KeePassFile>")
    }

    #[test]
    fn checks_legacy_metadata_and_counts_binaries_without_opening_them() {
        let header_hash = [7; 32];
        let layout = Layout::Legacy { header_hash };
        let checksum = BASE64.encode(&header_hash);
        let body = document(
            "<Times><LastModificationTime>2026-03-01T01:00:00+01:00</LastModificationTime></Times>",
        );
        let binary = "<Binary ID=\"0\" Compressed=\"True\">SYNTHETIC-ATTACHMENT-CANARY</Binary>";
        let meta = format!(
            "<Meta><HeaderHash>{checksum}</HeaderHash><Binaries>{binary}</Binaries></Meta>"
        );
        let valid = body.replace("<Root>", &format!("{meta}<Root>"));
        let inventory = read(valid.as_bytes(), layout).unwrap().metadata;
        assert_eq!(inventory.attachments, 1);
        assert_eq!(
            inventory.entries[0].current.modified_unix_seconds,
            Some(1_772_323_200)
        );
        for invalid in [
            body,
            valid.replace(&checksum, &BASE64.encode(&[6; 32])),
            valid.replace(binary, &binary.repeat(2)),
            valid.replace(&meta, &meta.repeat(2)),
            valid.replace("2026-03-01T01:00:00+01:00", "2026-02-29T00:00:00Z"),
        ] {
            assert!(read(invalid.as_bytes(), layout).is_none());
        }
    }

    #[test]
    fn rejects_malformed_ambiguous_and_over_limit_xml() {
        let password = "<String><Key>Password</Key><Value Protected=\"True\">SYNTHETIC-VALUE-CANARY</Value></String>";
        let valid = document(password);
        let layout = Layout::V4 { attachments: 0 };
        let inventory = read(valid.as_bytes(), layout).unwrap().metadata;
        assert!(inventory.entries[0].current.password_field == PasswordField::Protected);
        for input in [
            format!("<!DOCTYPE KeePassFile [<!ENTITY fixture 'synthetic'>]>{valid}"),
            format!("{valid}<KeePassFile/>"),
            document(&format!("{password}{password}")),
            document(
                "<String><Key>Password</Key><Value Protected=\"maybe\">value</Value></String>",
            ),
            document("<String><Key>Password</Key><Value>&undeclared;</Value></String>"),
            document("<String><Key>Password</Key><Value><Nested/></Value></String>"),
            document("<Times><LastModificationTime>not-a-date</LastModificationTime></Times>"),
            document("<History><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID></Entry></History>"),
            document(&format!(
                "<History>{}</History>",
                format!("<Entry>{UUID}</Entry>").repeat(MAX_HISTORY + 1)
            )),
            document(&format!(
                "{}{}",
                "<Metadata>".repeat(MAX_DEPTH),
                "</Metadata>".repeat(MAX_DEPTH)
            )),
            document(&format!(
                "<String><Key>{}</Key><Value/></String>",
                "A".repeat(MAX_SCALAR + 1)
            )),
        ] {
            assert!(read(input.as_bytes(), layout).is_none());
        }
        assert!(read(&valid.as_bytes()[..valid.len() - 1], layout).is_none());
    }
}
