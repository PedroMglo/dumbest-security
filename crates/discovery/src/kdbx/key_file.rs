//! Decode only the local KeePass key component inside the sealed worker.
use data_encoding::{Encoding, BASE64, HEXLOWER_PERMISSIVE};
use quick_xml::{
    events::{BytesStart, Event},
    Reader,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
const KEY_BYTES: usize = 32;

pub(super) fn read(bytes: &[u8]) -> Option<Zeroizing<[u8; KEY_BYTES]>> {
    if bytes.is_empty() || bytes.len() > MAX_KEY_FILE_BYTES {
        return None;
    }
    let markup = bytes
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(bytes)
        .trim_ascii_start();
    if [b"<?xml".as_slice(), b"<KeyFile", b"<!--", b"<!DOCTYPE"]
        .iter()
        .any(|signature| markup.starts_with(signature))
    {
        return xml_key(bytes);
    }
    if let Ok(key) = <[u8; KEY_BYTES]>::try_from(bytes) {
        return Some(Zeroizing::new(key));
    }
    if bytes.len() == 2 * KEY_BYTES && bytes.iter().all(u8::is_ascii_hexdigit) {
        return decode(bytes, &HEXLOWER_PERMISSIVE);
    }
    Some(Zeroizing::new(Sha256::digest(bytes).into()))
}

fn decode(bytes: &[u8], encoding: &Encoding) -> Option<Zeroizing<[u8; KEY_BYTES]>> {
    // Padded Base64 for 32 bytes needs room for 33 bytes during decoding.
    let mut buffer = Zeroizing::new([0; KEY_BYTES + 1]);
    let maximum = encoding.decode_len(bytes.len()).ok()?;
    let output = buffer.get_mut(..maximum)?;
    if encoding.decode_mut(bytes, output).ok()? != KEY_BYTES {
        return None;
    }
    Some(Zeroizing::new(buffer[..KEY_BYTES].try_into().ok()?))
}

type XmlReader<'a> = Reader<&'a [u8]>;

fn next_element<'a>(reader: &mut XmlReader<'a>) -> Option<Event<'a>> {
    loop {
        match reader.read_event().ok()? {
            Event::Text(text) if text.iter().all(xml_space) => (),
            Event::Comment(_) => (),
            event => return Some(event),
        }
    }
}

fn xml_space(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn plain_start(event: Event<'_>, name: &[u8]) -> Option<()> {
    matches!(event, Event::Start(start) if start.name().as_ref() == name
        && start.attributes().next().is_none())
    .then_some(())
}

fn end(reader: &mut XmlReader<'_>, name: &[u8]) -> Option<()> {
    matches!(next_element(reader)?, Event::End(tag) if tag.name().as_ref() == name).then_some(())
}

fn scalar(reader: &mut XmlReader<'_>, name: &[u8], output: &mut [u8]) -> Option<usize> {
    let mut size = 0;
    loop {
        let event = reader.read_event().ok()?;
        let part: &[u8] = match &event {
            Event::Text(text) => text.as_ref(),
            Event::CData(data) => data.as_ref(),
            Event::Comment(_) => continue,
            Event::End(tag) if tag.name().as_ref() == name => return Some(size),
            _ => return None,
        };
        for &byte in part.iter().filter(|byte| !xml_space(byte)) {
            *output.get_mut(size)? = byte;
            size += 1;
        }
    }
}

fn xml_hash(data: &BytesStart<'_>) -> Option<[u8; 4]> {
    let mut attributes = data.attributes();
    let attr = attributes.next()?.ok()?;
    if attr.key.as_ref() != b"Hash" || attr.value.len() != 8 || attributes.next().is_some() {
        return None;
    }
    let mut hash = [0; 4];
    HEXLOWER_PERMISSIVE
        .decode_mut(&attr.value, &mut hash)
        .ok()?;
    Some(hash)
}

fn xml_key(input: &[u8]) -> Option<Zeroizing<[u8; KEY_BYTES]>> {
    let input = std::str::from_utf8(input).ok()?;
    let mut reader = Reader::from_str(input);
    reader.config_mut().check_comments = true;
    let root = match next_element(&mut reader)? {
        Event::Decl(decl) => {
            if decl.version().ok()?.as_ref() != b"1.0"
                || decl.encoding().is_some_and(|value| {
                    !value.is_ok_and(|value| value.eq_ignore_ascii_case(b"utf-8"))
                })
            {
                return None;
            }
            next_element(&mut reader)?
        }
        root => root,
    };
    plain_start(root, b"KeyFile")?;
    plain_start(next_element(&mut reader)?, b"Meta")?;
    plain_start(next_element(&mut reader)?, b"Version")?;
    let mut version = [0; 8];
    let version_size = scalar(&mut reader, b"Version", &mut version)?;
    end(&mut reader, b"Meta")?;
    plain_start(next_element(&mut reader)?, b"Key")?;
    let Event::Start(data) = next_element(&mut reader)? else {
        return None;
    };
    if data.name().as_ref() != b"Data" {
        return None;
    }
    let mut encoded = Zeroizing::new([0; KEY_BYTES * 2]);
    let size = scalar(&mut reader, b"Data", encoded.as_mut())?;
    end(&mut reader, b"Key")?;
    end(&mut reader, b"KeyFile")?;
    if !matches!(next_element(&mut reader)?, Event::Eof) {
        return None;
    }
    let encoded = &encoded[..size];
    match (&version[..version_size], encoded) {
        (b"1.0" | b"1.00" | b"1.0.0.0", [body @ .., b'='])
            if data.attributes().next().is_none() && body.len() == 43 && !body.contains(&b'=') =>
        {
            decode(encoded, &BASE64)
        }
        (b"2.0", _) if size == 64 => {
            let checksum = xml_hash(&data)?;
            let key = decode(encoded, &HEXLOWER_PERMISSIVE)?;
            let digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(key.as_ref())));
            bool::from(digest[..4].ct_eq(&checksum)).then_some(key)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; KEY_BYTES] = [0xA5; KEY_BYTES];

    fn document(version: &str, data: &str, attributes: &str) -> String {
        format!(
            "<KeyFile><Meta><Version>{version}</Version></Meta><Key><Data{attributes}>{data}</Data></Key></KeyFile>"
        )
    }

    #[test]
    fn accepts_keepass_binary_hex_and_xml_encodings_and_hashes_other_bytes() {
        let encoded_hex = HEXLOWER_PERMISSIVE.encode(&KEY).to_ascii_uppercase();
        let hash = HEXLOWER_PERMISSIVE.encode(&Sha256::digest(KEY)[..4]);
        let v2 = document("2.0", &encoded_hex, &format!(" Hash=\"{hash}\""));
        let base64 = BASE64.encode(&KEY);
        let v1 = format!(
            "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- synthetic -->{}",
            document(
                "1.00",
                &format!("{} \r\n{}", &base64[..16], &base64[16..]),
                ""
            )
        );
        for (format, bytes) in [
            ("binary", KEY.as_slice()),
            ("hex", encoded_hex.as_bytes()),
            ("XML v1", v1.as_bytes()),
            ("XML v2", v2.as_bytes()),
        ] {
            assert!(
                read(bytes).is_some_and(|key| key.as_ref() == KEY),
                "{format}"
            );
        }
        let arbitrary = b"synthetic file used by its SHA-256";
        assert_eq!(
            read(arbitrary).unwrap().as_ref(),
            Sha256::digest(arbitrary).as_slice()
        );
        assert_eq!(read(&[b'<'; 32]).unwrap().as_ref(), &[b'<'; 32]);
    }

    #[test]
    fn refuses_ambiguous_or_corrupt_xml_key_files() {
        let hex = HEXLOWER_PERMISSIVE.encode(&KEY);
        let hash = HEXLOWER_PERMISSIVE.encode(&Sha256::digest(KEY)[..4]);
        let attribute = format!(" Hash=\"{hash}\"");
        let v2 = document("2.0", &hex, &attribute);
        let separately_padded = format!("{}{}", BASE64.encode(&KEY[..2]), BASE64.encode(&KEY[2..]));
        for malformed in [
            document("2.0", &hex, " Hash=\"00000000\""),
            document("2.0", &hex, ""),
            document("2.1", &hex, &attribute),
            document("2.0", &hex[..62], &attribute),
            document("2.0", "&key;", &attribute),
            document("2.0", &format!("<Nested>{hex}</Nested>"), &attribute),
            document("2.0", &hex, &attribute.repeat(2)),
            document("1.00", &BASE64.encode(&KEY), &attribute),
            document("1.00", &separately_padded, ""),
            format!("<!DOCTYPE KeyFile [<!ENTITY key \"{hex}\">]>{v2}"),
            format!("{v2}<KeyFile/>"),
            v2.replace("</Key>", "<Data></Data></Key>"),
        ] {
            assert!(read(malformed.as_bytes()).is_none());
        }
        assert!(read(b"").is_none());
        assert!(read(&vec![0; MAX_KEY_FILE_BYTES + 1]).is_none());
    }
}
