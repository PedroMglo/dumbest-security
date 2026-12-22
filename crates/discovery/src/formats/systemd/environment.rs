//! Classify the contents of a selected EnvironmentFile without retaining values.
use crate::formats::{
    credential_patterns, field, CredentialValueKind, CredentialValueKinds, DocumentError, Format,
    Hint,
};
use std::collections::BTreeMap;

const MAX_ASSIGNMENTS: usize = 128;
const MAX_NAME_BYTES: usize = 256;

pub(super) fn detect(input: &[u8]) -> Hint {
    let text = std::str::from_utf8(input).ok().filter(|text| {
        !text.chars().any(|c| {
            let code = u32::from(c);
            matches!(code, 0 | 0xfeff | 0xfdd0..=0xfdef) || code & 0xffff >= 0xfffe
        })
    });
    let result = text.map_or(Err(DocumentError::Invalid), assignments);
    let mut hint = Hint::document(Format::SystemdEnvironmentFile, result);
    if let Some(text) = text {
        hint.credential_patterns = credential_patterns::detect(text);
    }
    hint
}

fn assignments(mut input: &str) -> Result<CredentialValueKinds, DocumentError> {
    let mut final_values = BTreeMap::new();
    let mut count = 0;
    while !input.is_empty() {
        let line = input.split('\n').next().unwrap_or_default();
        if line
            .trim_start_matches([' ', '\t', '\r'])
            .starts_with(['#', ';'])
        {
            input = skip_comment(input);
            continue;
        }
        let Some((name, _)) = line.split_once('=') else {
            input = input.split_once('\n').map_or("", |(_, rest)| rest);
            continue;
        };
        let name_end = name.len();
        let name = name.trim_matches([' ', '\t', '\r']);
        count += 1;
        if count > MAX_ASSIGNMENTS || name.len() > MAX_NAME_BYTES {
            return Err(DocumentError::Limit);
        }
        if name.is_empty()
            || name.as_bytes()[0].is_ascii_digit()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(DocumentError::Invalid);
        }
        input = &input[name_end + 1..];
        let (kind, remainder) = assignment_value(input)?;
        input = remainder;
        if field(name) {
            final_values.insert(name, kind);
        }
    }
    let mut kinds = CredentialValueKinds::default();
    for kind in final_values.into_values() {
        kinds |= kind.into();
    }
    Ok(kinds)
}

fn skip_comment(input: &str) -> &str {
    let mut bytes = input.bytes().enumerate();
    while let Some((offset, byte)) = bytes.next() {
        match byte {
            b'\\' => {
                bytes.next();
            }
            b'\n' => return &input[offset + 1..],
            _ => {}
        }
    }
    ""
}

#[derive(Clone, Copy)]
enum Value {
    Leading,
    Bare,
    SingleQuoted,
    DoubleQuoted,
}

fn assignment_value(input: &str) -> Result<(CredentialValueKind, &str), DocumentError> {
    use Value::{Bare, DoubleQuoted, Leading, SingleQuoted};

    let mut bytes = input.bytes().enumerate();
    let mut state = Leading;
    let mut nonempty = false;
    let mut remainder = "";
    while let Some((offset, byte)) = bytes.next() {
        match (state, byte) {
            (Leading | Bare, b'\n') => {
                remainder = &input[offset + 1..];
                break;
            }
            (Leading | Bare, b' ' | b'\t' | b'\r') => {}
            (Leading, b'\'') => state = SingleQuoted,
            (Leading, b'"') => state = DoubleQuoted,
            (SingleQuoted, b'\'') | (DoubleQuoted, b'"') => state = Leading,
            (Leading | Bare | DoubleQuoted, b'\\') => {
                let (_, escaped) = bytes.next().ok_or(DocumentError::Invalid)?;
                nonempty |= escaped != b'\n';
                if matches!(state, Leading) {
                    state = Bare;
                }
            }
            (Leading | Bare, _) => {
                state = Bare;
                nonempty = true;
            }
            (SingleQuoted | DoubleQuoted, _) => nonempty = true,
        }
    }
    if matches!(state, SingleQuoted | DoubleQuoted) {
        return Err(DocumentError::Invalid);
    }
    let kind = if nonempty {
        CredentialValueKind::Literal
    } else {
        CredentialValueKind::Empty
    };
    Ok((kind, remainder))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_final_field_shapes_after_multiline_values_and_overrides() {
        let empty = concat!(
            "  # note \\\n",
            "IGNORED_TOKEN=canary\n",
            "OTHER='line\nIGNORED_PASSWORD=canary\n'\n",
            "APP_TOKEN=canary\n",
            "APP_TOKEN=\"\"\n",
            "EMPTY_PASSWORD=\\\n   \r\n",
        );
        let hint = detect(empty.as_bytes());
        assert_eq!(hint.format, Format::SystemdEnvironmentFile);
        assert_eq!(
            hint.credential_value_kinds,
            CredentialValueKind::Empty.into()
        );

        for value in [
            "\"multi\nline\"",
            "' '",
            "\\ ",
            "\\x",
            "$TOKEN",
            "%d/credential",
            "\"\\\\\"",
            "bare value\"",
            "'first' \"second\"",
            "\"\\z\"",
        ] {
            let input = format!("APP_TOKEN={value}\n");
            let hint = detect(input.as_bytes());
            assert_eq!(hint.format, Format::SystemdEnvironmentFile);
            assert_eq!(
                hint.credential_value_kinds,
                CredentialValueKind::Literal.into()
            );
        }

        let uninteresting = detect(b"; APP_TOKEN=ignored\nnon-assignment line\nVISIBLE=1\n");
        assert_eq!(uninteresting.format, Format::SystemdEnvironmentFile);
        assert!(uninteresting.credential_value_kinds.is_empty());
    }

    #[test]
    fn withholds_field_shapes_for_invalid_or_over_budget_environment_files() {
        for invalid in [
            &b"APP_TOKEN=canary\nEXPORT PASSWORD=canary\n"[..],
            b"APP_TOKEN=canary\nOTHER='unterminated",
            b"APP_TOKEN=canary\nOTHER=\\",
            b"APP_TOKEN=\xff",
            b"APP_TOKEN=\0",
            "\u{feff}APP_TOKEN=canary".as_bytes(),
            "APP_TOKEN=\u{10ffff}".as_bytes(),
        ] {
            let hint = detect(invalid);
            assert_eq!(hint.format, Format::Malformed);
            assert!(hint.credential_value_kinds.is_empty());
        }
        let input = "APP_TOKEN=canary\n".repeat(MAX_ASSIGNMENTS + 1);
        let hint = detect(input.as_bytes());
        assert_eq!(hint.format, Format::DocumentLimit);
        assert!(hint.credential_value_kinds.is_empty());
    }
}
