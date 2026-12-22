use super::{Format, MAX_INPUT};

const MARKER: &[u8] = b"$ANSIBLE_VAULT;";
const BODY_LINE_WIDTH: usize = 80;

pub(super) fn detect(input: &[u8], prefix_only: bool) -> Option<Format> {
    envelope(input, prefix_only).map(|_| Format::AnsibleVaultEnvelope)
}

/// Validate framing and borrow the optional identity label from the input.
pub(super) fn envelope(input: &[u8], prefix_only: bool) -> Option<Option<&str>> {
    if input.len() > MAX_INPUT || !input.starts_with(MARKER) {
        return None;
    }

    let mut lines = input.split_inclusive(|&byte| byte == b'\n').peekable();
    let header = lines.next()?.strip_suffix(b"\n")?;
    let header = header.strip_suffix(b"\r").unwrap_or(header);
    let version = header.strip_prefix(MARKER)?;
    let label = if version == b"1.1;AES256" {
        None
    } else {
        Some(vault_id(version)?)
    };

    let mut saw_full_line = false;
    while let Some(line) = lines.next() {
        let terminated = line.strip_suffix(b"\n");
        let body = terminated.unwrap_or(line);
        let body = body.strip_suffix(b"\r").unwrap_or(body);
        if body.is_empty()
            || body.len() > BODY_LINE_WIDTH
            || !body.iter().all(u8::is_ascii_hexdigit)
        {
            return None;
        }
        if lines.peek().is_some() && body.len() != BODY_LINE_WIDTH {
            return None;
        }
        if (terminated.is_some() || !prefix_only) && !body.len().is_multiple_of(2) {
            return None;
        }
        saw_full_line |= body.len() == BODY_LINE_WIDTH && (terminated.is_some() || !prefix_only);
    }

    saw_full_line.then_some(label)
}

fn vault_id(version: &[u8]) -> Option<&str> {
    let id = std::str::from_utf8(version.strip_prefix(b"1.2;AES256;")?).ok()?;
    (!id.trim().is_empty() && !id.contains(|c: char| c == ';' || c.is_control())).then_some(id)
}

pub(super) fn matching_declarations<'a>(
    ids: &'a [Option<&'a str>],
    label: Option<&'a str>,
) -> impl Iterator<Item = usize> + 'a {
    ids.iter()
        .enumerate()
        .filter_map(move |(index, id)| (label.is_some() && *id == label).then_some(index))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &[u8] = b"$ANSIBLE_VAULT;1.1;AES256";
    const HEX_LINE: &[u8] = &[b'a'; BODY_LINE_WIDTH];

    #[test]
    fn whole_envelope_requires_a_supported_header_and_wrapped_hex_body() {
        for header in [HEADER, b"$ANSIBLE_VAULT;1.2;AES256;team-CANARY"] {
            for newline in [b"\n".as_slice(), b"\r\n"] {
                let bytes = [header, newline, HEX_LINE, newline, b"0A12"].concat();
                assert_eq!(detect(&bytes, false), Some(Format::AnsibleVaultEnvelope));
            }
        }
        for malformed in [
            [HEADER, b"\n"].concat(),
            [HEADER, b"\n", b"abcd"].concat(),
            [HEADER, b"\n", HEX_LINE, b"\nabc"].concat(),
            [HEADER, b"\n", HEX_LINE, b"\n\n"].concat(),
            [HEADER, b"\nab\n", HEX_LINE].concat(),
            [HEADER, b"\n", HEX_LINE, b"\nextra"].concat(),
            [b"$ANSIBLE_VAULT;1.0;AES256\n", HEX_LINE].concat(),
            [b"$ANSIBLE_VAULT;1.2;AES256;\n", HEX_LINE].concat(),
            [b"$ANSIBLE_VAULT;1.2;AES256;x;y\n", HEX_LINE].concat(),
            [b"\xEF\xBB\xBF", HEADER, b"\n", HEX_LINE].concat(),
        ] {
            assert_eq!(detect(&malformed, false), None);
        }
    }

    #[test]
    fn prefix_requires_a_complete_row_before_a_partial_row() {
        let header_only = [HEADER, b"\n", HEX_LINE].concat();
        assert_eq!(detect(&header_only, true), None);
        let prefix = [header_only.as_slice(), b"\nab1"].concat();
        assert_eq!(detect(&prefix, true), Some(Format::AnsibleVaultEnvelope));
        assert_eq!(detect(&prefix, false), None);
        assert_eq!(detect(&[prefix.as_slice(), b"g"].concat(), true), None);
        let crlf_prefix = [header_only.as_slice(), b"\r\n", HEX_LINE, b"\r"].concat();
        assert_eq!(
            detect(&crlf_prefix, true),
            Some(Format::AnsibleVaultEnvelope)
        );
    }

    #[test]
    fn vault_label_does_not_contribute_credential_evidence() {
        let envelope = [
            b"$ANSIBLE_VAULT;1.2;AES256;https://user:CANARY@example.invalid\n".as_slice(),
            HEX_LINE,
        ]
        .concat();
        let hint = super::super::detect(&envelope);
        assert_eq!(hint.format, Format::AnsibleVaultEnvelope);
        assert!(!hint.potential_credential_field);
        assert!(hint.credential_value_kinds.is_empty());
        assert!(hint.credential_patterns.is_empty());
    }
}
