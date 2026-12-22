//! Static observations from one bounded systemd service fragment.
use super::{field, CredentialValueKind, CredentialValueKinds, DocumentError, Format, Hint};
use ds_domain::formats::lineage::MAX_SYSTEMD_DIRECTIVES;
use std::str::Chars;
use zeroize::Zeroizing;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod environment;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod lineage;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use lineage::{project_recorded_systemd_lineage, project_systemd_lineage};

const MAX_SECTIONS: usize = 32;
const MAX_ENVIRONMENT_ITEMS: usize = 128;

enum Source<'a> {
    Absolute(&'a str),
    Name(&'a str),
    Deferred,
    EnvironmentFile(&'a str),
}

fn heading(line: &str) -> Option<&str> {
    line.strip_prefix('[')?.strip_suffix(']')
}

fn known(key: &str) -> bool {
    matches!(
        key,
        "Environment"
            | "EnvironmentFile"
            | "LoadCredential"
            | "LoadCredentialEncrypted"
            | "ImportCredential"
            | "SetCredential"
            | "SetCredentialEncrypted"
            | "ExecStart"
            | "ExecStartPre"
            | "ExecStartPost"
            | "ExecStop"
            | "Restart"
            | "DynamicUser"
    )
}

pub(super) fn detect(text: &str) -> Option<Hint> {
    let mut service = false;
    let recognizable = text.lines().map(str::trim_ascii).any(|line| {
        if let Some(section) = heading(line) {
            service = section == "Service";
        }
        service
            && line
                .split_once('=')
                .is_some_and(|(key, _)| known(key.trim_ascii()))
    });
    recognizable.then(|| Hint::document(Format::SystemdService, declarations(text, |_| {})))
}

fn declarations(
    text: &str,
    mut reference: impl FnMut(Source<'_>),
) -> Result<CredentialValueKinds, DocumentError> {
    let mut logical = Zeroizing::new(String::with_capacity(text.len()));
    let mut continuing = false;
    let mut seen_section = false;
    let mut service = false;
    let mut recognized = false;
    let mut sections = 0;
    let mut assignments = 0;
    let mut kinds = CredentialValueKinds::default();
    for physical in text.lines() {
        let line = physical.trim_start_matches([' ', '\t']);
        if line.starts_with(['#', ';']) || (!continuing && line.trim_ascii().is_empty()) {
            continue;
        }
        let backslashes = line.bytes().rev().take_while(|&b| b == b'\\').count();
        continuing = backslashes % 2 == 1;
        if continuing {
            logical.push_str(&line[..line.len() - 1]);
            logical.push(' ');
            continue;
        }
        logical.push_str(line);
        let entry = logical.trim_ascii();
        if let Some(section) = heading(entry) {
            if section.is_empty()
                || !section
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            {
                return Err(DocumentError::Invalid);
            }
            sections += 1;
            if sections > MAX_SECTIONS {
                return Err(DocumentError::Limit);
            }
            seen_section = true;
            service = section == "Service";
        } else {
            let (key, value) = entry.split_once('=').ok_or(DocumentError::Invalid)?;
            let key = key.trim_ascii();
            if !seen_section
                || key.is_empty()
                || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(DocumentError::Invalid);
            }
            assignments += 1;
            if assignments > MAX_SYSTEMD_DIRECTIVES {
                return Err(DocumentError::Limit);
            }
            if service && known(key) {
                recognized = true;
                kinds |= directive(key, value.trim_ascii(), &mut reference)?;
            }
        }
        logical.clear();
    }
    (recognized && !continuing)
        .then_some(kinds)
        .ok_or(DocumentError::Invalid)
}

fn credential_id(id: &str) -> bool {
    !matches!(id, "" | "." | "..")
        && id.len() <= 255
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn credential_source(source: &str) -> bool {
    !source.chars().any(char::is_control)
        && (credential_id(source)
            || source.starts_with('/')
            || matches!(source.as_bytes(), [b'%', kind, b'/', ..] if kind.is_ascii_alphabetic()))
}

fn directive(
    key: &str,
    value: &str,
    reference: &mut impl FnMut(Source<'_>),
) -> Result<CredentialValueKinds, DocumentError> {
    use CredentialValueKind::{Empty, Literal, Reference, Unclassified};
    let none = CredentialValueKinds::default();
    if key == "EnvironmentFile" {
        reference(Source::EnvironmentFile(value));
        return Ok(none);
    }
    if value.is_empty() {
        return Ok(none);
    }
    let (id, arg) = value
        .split_once(':')
        .map_or((value, None), |(id, arg)| (id, Some(arg)));
    let kind = match key {
        "Environment" => return environment(value),
        "LoadCredential" | "LoadCredentialEncrypted" => {
            if !credential_id(id) || arg.is_some_and(|source| !credential_source(source)) {
                return Err(DocumentError::Invalid);
            }
            let source = arg.unwrap_or(id);
            reference(
                if source.starts_with('/') && !source.contains(['%', '\\']) {
                    Source::Absolute(source)
                } else if credential_id(source) {
                    Source::Name(source)
                } else {
                    Source::Deferred
                },
            );
            Reference
        }
        "ImportCredential" => {
            let valid_glob = match id.strip_suffix('*') {
                Some(prefix) => prefix.is_empty() || credential_id(prefix),
                None => credential_id(id),
            };
            if !valid_glob || arg.is_some_and(|rename| !credential_id(rename)) {
                return Err(DocumentError::Invalid);
            }
            reference(if credential_id(id) {
                Source::Name(id)
            } else {
                Source::Deferred
            });
            Reference
        }
        "SetCredential" | "SetCredentialEncrypted" => {
            if !credential_id(id) {
                return Err(DocumentError::Invalid);
            }
            let data = arg.ok_or(DocumentError::Invalid)?;
            if key == "SetCredential" {
                let mut unescaped = Zeroizing::new(Vec::new());
                let mut chars = data.chars();
                while let Some(c) = chars.next() {
                    append(c, &mut chars, &mut unescaped).ok_or(DocumentError::Invalid)?;
                }
            }
            if data.is_empty() {
                Empty
            } else if key == "SetCredentialEncrypted" {
                Unclassified
            } else {
                Literal
            }
        }
        _ => return Ok(none),
    };
    Ok(kind.into())
}

fn environment(mut input: &str) -> Result<CredentialValueKinds, DocumentError> {
    use CredentialValueKind::{Empty, Literal, Reference, Unclassified};
    let mut kinds = CredentialValueKinds::default();
    for _ in 0..MAX_ENVIRONMENT_ITEMS {
        input = input.trim_start_matches([' ', '\t']);
        if input.is_empty() {
            return Ok(kinds);
        }
        let word = word(&mut input).ok_or(DocumentError::Invalid)?;
        let assignment = std::str::from_utf8(&word).map_err(|_| DocumentError::Invalid)?;
        let (name, value) = assignment.split_once('=').ok_or(DocumentError::Invalid)?;
        if name.is_empty()
            || name.as_bytes()[0].is_ascii_digit()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || value.chars().any(char::is_control)
        {
            return Err(DocumentError::Invalid);
        }
        if value
            .strip_prefix("%d/")
            .is_some_and(|path| !path.is_empty())
        {
            kinds |= Reference.into();
        } else if field(name) {
            kinds |= if value.is_empty() {
                Empty
            } else if has_specifier(value) {
                Unclassified
            } else {
                Literal
            }
            .into();
        }
    }
    input
        .trim_ascii()
        .is_empty()
        .then_some(kinds)
        .ok_or(DocumentError::Limit)
}

fn has_specifier(mut value: &str) -> bool {
    while let Some((_, tail)) = value.split_once('%') {
        let Some(rest) = tail.strip_prefix('%') else {
            return true;
        };
        value = rest;
    }
    false
}

fn word(input: &mut &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut chars = input.chars();
    let quote = input.chars().next().filter(|c| matches!(c, '\'' | '"'));
    if quote.is_some() {
        chars.next();
    }
    let mut value = Zeroizing::new(Vec::new());
    while let Some(c) = chars.next() {
        if Some(c) == quote {
            *input = chars.as_str();
            return (input.is_empty() || input.starts_with([' ', '\t'])).then_some(value);
        }
        if quote.is_none() {
            match c {
                ' ' | '\t' => {
                    *input = chars.as_str();
                    return Some(value);
                }
                '\'' | '"' => return None,
                _ => {}
            }
        }
        append(c, &mut chars, &mut value)?;
    }
    *input = "";
    quote.is_none().then_some(value)
}

fn append(c: char, chars: &mut Chars<'_>, bytes: &mut Vec<u8>) -> Option<()> {
    let decoded = if c != '\\' {
        c
    } else {
        match chars.next()? {
            c @ ('\\' | '\'' | '"') => c,
            'a' => '\u{7}',
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'v' => '\u{b}',
            's' => ' ',
            c @ ('x' | '0'..='7') => {
                let (radix, initial) = if c == 'x' {
                    (16, 0)
                } else {
                    (8, c.to_digit(8)?)
                };
                bytes.push(u8::try_from(digits(chars, radix, initial, 2)?).ok()?);
                return Some(());
            }
            'u' => char::from_u32(digits(chars, 16, 0, 4)?)?,
            'U' => char::from_u32(digits(chars, 16, 0, 8)?)?,
            _ => return None,
        }
    };
    bytes.extend_from_slice(decoded.encode_utf8(&mut [0; 4]).as_bytes());
    Some(())
}

fn digits(chars: &mut Chars<'_>, radix: u32, mut value: u32, count: usize) -> Option<u32> {
    for _ in 0..count {
        value = value * radix + chars.next()?.to_digit(radix)?;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use CredentialValueKind::{Empty, Literal, Reference, Unclassified};

    fn observed(text: &str) -> Vec<CredentialValueKind> {
        let report = super::super::detect(text.as_bytes());
        assert_eq!(report.format, Format::SystemdService);
        report.credential_value_kinds.iter().collect()
    }

    #[test]
    fn distinguishes_environment_literals_escaped_percent_and_credential_paths() {
        for (assignment, kind) in [
            ("API_TOKEN=${SYNTHETIC_NAME}", Literal),
            ("API_TOKEN=safe%%synthetic", Literal),
            ("API_TOKEN=synthetic%%%", Unclassified),
            ("API_TOKEN=%n", Unclassified),
            ("API_TOKEN=", Empty),
            ("'API_TOKEN=two words'", Literal),
            (r"API_TOKEN=two\swords", Literal),
            (r"\x41PI_TOKEN=placeholder", Literal),
            ("API_TOKEN_FILE=%d/synthetic-id", Reference),
        ] {
            assert_eq!(
                observed(&format!("[Service]\nEnvironment={assignment}\n")),
                [kind]
            );
        }
        let continued = "[Unit]\nDescription=Synthetic\n[Service]\nEnvironment=TOKEN= \\\n# skipped\n'SECRET=two words' TOKEN_FILE=%d/fixture\n";
        assert_eq!(observed(continued), [Empty, Reference, Literal]);
    }

    #[test]
    fn distinguishes_credential_declarations_from_generic_environment_files() {
        let body = "[Service]\nEnvironmentFile=-/fixture/config\nExecStart=/fixture/program\n";
        assert!(observed(body).is_empty());
        let reference = "LoadCredential=fixture-id:/fixture/socket\nLoadCredentialEncrypted=other-id\nImportCredential=fixture.*:prefix.\n";
        assert_eq!(observed(&format!("{body}{reference}")), [Reference]);
        let inline = "SetCredential=fixture-id:first\\x00second\nSetCredentialEncrypted=other-id:synthetic-blob\n";
        assert_eq!(
            observed(&format!("{body}{inline}")),
            [Literal, Unclassified]
        );
        assert!(
            observed("[Unit]\nEnvironment=API_TOKEN=ignored\n[Service]\nEnvironment=\n").is_empty()
        );
    }

    #[test]
    fn validates_the_entire_fragment_and_applies_its_budgets() {
        use super::super::detect;
        for line in [
            r"Environment=TOKEN=\q",
            "Environment='TOKEN=unfinished",
            "Environment=9BAD=test",
            "LoadCredential=fixture:relative/a",
            "ImportCredential=part*middle",
            r"SetCredential=fixture:\U00110000",
            "broken later line",
            "Environment=TOKEN=unfinished\\",
        ] {
            let text = format!("[Service]\nEnvironment=TOKEN=valid\n{line}");
            let report = detect(text.as_bytes());
            assert_eq!(report.format, Format::Malformed, "{line}");
            assert!(!report.potential_credential_field);
        }
        let many = format!("[Service]\nEnvironment={}\n", "X=fixture ".repeat(129));
        assert_eq!(detect(many.as_bytes()).format, Format::DocumentLimit);
        let ordinary = detect(b"[Service]\nname = 'fixture'\n");
        assert_eq!(ordinary.format, Format::Toml);
        let toolong = format!(
            "[Service]\nEnvironment=TOKEN={}\n",
            "x".repeat(super::super::MAX_INPUT)
        );
        assert_eq!(detect(toolong.as_bytes()).format, Format::Limit);
    }
}
