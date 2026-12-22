//! Bounded Java-style properties. Decoded names and values stay in the worker.
use super::{field, java_tls, Format, Hint};
use crate::config_value;
use ds_domain::formats::{CredentialValueKind, CredentialValueKinds};
use zeroize::{Zeroize, Zeroizing};

const MAX_PROPERTIES: usize = 128;
const MAX_KEY_BYTES: usize = 128;

pub(super) fn detect(text: &str) -> Option<Hint> {
    if !text.contains(['.', '\\']) {
        return None;
    }
    let mut recognized = false;
    let mut tls = false;
    let mut kinds = CredentialValueKinds::default();
    visit(text, |key, value, has_equals| {
        // The general format requires explicit assignments throughout the document.
        // Bare keys can also be prose or unsupported fragments of another grammar.
        if !has_equals
            || !key.split(['.', '-', '_']).all(|segment| {
                !segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_alphanumeric())
            })
        {
            return None;
        }
        tls |= java_tls::is_store_path(key);
        if field(key) || java_tls::is_store_password(key) {
            recognized |= key.contains('.');
            kinds |= value_kind(value).into();
        }
        Some(())
    })?;
    if tls {
        Some(Hint::new(Format::JavaTlsProperties, kinds))
    } else {
        recognized.then(|| Hint::new(Format::JavaProperties, kinds))
    }
}

fn value_kind(value: &str) -> CredentialValueKind {
    use CredentialValueKind::{Empty, Literal, Reference, Unclassified};
    match config_value::text(value) {
        Empty if !value.is_empty() => Literal,
        Reference if config_value::reference(value).is_none() => Unclassified,
        kind => kind,
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn credential_literal(
    bytes: &[u8],
    max_bytes: usize,
    matches_key: impl Fn(&str) -> bool,
) -> Option<Zeroizing<String>> {
    // Let the same whole-file classifier disambiguate properties from TOML,
    // YAML and dedicated formats before comparing any decoded value.
    if !matches!(
        super::detect(bytes).format,
        Format::JavaProperties | Format::JavaTlsProperties
    ) {
        return None;
    }
    let text = std::str::from_utf8(bytes)
        .ok()?
        .trim_start_matches('\u{feff}');
    let mut selected = None;
    visit(text, |key, value, _has_equals| {
        if matches_key(key) {
            if selected.is_some()
                || value.len() > max_bytes
                || value.chars().any(char::is_control)
                || value_kind(value) != CredentialValueKind::Literal
            {
                return None;
            }
            selected = Some(Zeroizing::new(value.to_owned()));
        }
        Some(())
    })?;
    selected
}

/// Visit decoded properties. The callback's results are usable only on success.
pub(super) fn visit(
    text: &str,
    mut property: impl FnMut(&str, &str, bool) -> Option<()>,
) -> Option<()> {
    let mut keys = Zeroizing::new(Vec::new());
    let mut logical = Zeroizing::new(String::new());
    let (mut joined, mut ended_cr) = (false, false);
    for physical in text.split_inclusive(['\r', '\n']) {
        if ended_cr && physical == "\n" {
            ended_cr = false;
            continue;
        }
        ended_cr = physical.ends_with('\r');
        let line = physical
            .trim_end_matches(['\r', '\n'])
            .trim_start_matches([' ', '\t']);
        if !joined && (line.is_empty() || line.starts_with(['#', '!'])) {
            continue;
        }
        let backslashes = line.bytes().rev().take_while(|&b| b == b'\\').count();
        if backslashes % 2 == 1 {
            if logical.capacity() == 0 {
                logical.reserve_exact(text.len());
            }
            logical.push_str(&line[..line.len() - 1]);
            joined = true;
            continue;
        }
        if keys.len() == MAX_PROPERTIES {
            return None;
        }
        let mut entry = if joined {
            logical.push_str(line);
            let entry = read_property(&logical)?;
            logical.zeroize();
            joined = false;
            entry
        } else {
            read_property(line)?
        };
        property(&entry.key, &entry.value, entry.has_equals)?;
        keys.push(std::mem::take(&mut *entry.key));
    }
    if joined {
        return None;
    }
    keys.sort_unstable();
    (!keys.windows(2).any(|pair| pair[0] == pair[1])).then_some(())
}

struct Property {
    key: Zeroizing<String>,
    value: Zeroizing<String>,
    has_equals: bool,
}

fn read_property(line: &str) -> Option<Property> {
    let mut escaped = false;
    let end = line
        .bytes()
        .position(|byte| {
            let separator = !escaped && matches!(byte, b' ' | b'\t' | b'=' | b':');
            escaped = !escaped && byte == b'\\';
            separator
        })
        .unwrap_or(line.len());
    let (name, tail) = line.split_at(end);
    let key = decode(name)?;
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return None;
    }
    let tail = tail.trim_start_matches([' ', '\t']);
    let value = decode(
        tail.strip_prefix(['=', ':'])
            .unwrap_or(tail)
            .trim_start_matches([' ', '\t']),
    )?;
    Some(Property {
        key,
        value,
        has_equals: tail.starts_with('='),
    })
}

fn decode(raw: &str) -> Option<Zeroizing<String>> {
    if !raw.contains('\\') {
        return Some(Zeroizing::new(raw.to_owned()));
    }
    let mut units = Zeroizing::new(Vec::with_capacity(raw.len()));
    let mut encoded = Zeroizing::new([0; 2]);
    let mut input = raw.chars();
    while let Some(mut character) = input.next() {
        if character == '\\' {
            character = match input.next()? {
                't' => '\t',
                'n' => '\n',
                'r' => '\r',
                'f' => '\u{c}',
                'u' => {
                    let mut unit = 0u16;
                    for _ in 0..4 {
                        unit = (unit << 4) | input.next()?.to_digit(16)? as u16;
                    }
                    units.push(unit);
                    continue;
                }
                escaped => escaped,
            };
        }
        units.extend_from_slice(character.encode_utf16(&mut *encoded));
    }
    let mut decoded = Zeroizing::new(String::with_capacity(raw.len()));
    for character in char::decode_utf16(units.iter().copied()) {
        decoded.push(character.ok()?);
    }
    Some(decoded)
}
