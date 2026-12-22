//! Lexical password evidence from the bounded XML connectionString attribute.
use crate::config_value;
use ds_domain::formats::CredentialValueKind;

pub(super) fn password(input: &str) -> Option<CredentialValueKind> {
    match inspect(input) {
        Ok(kind) => kind,
        Err(()) => Some(CredentialValueKind::Unclassified),
    }
}

fn inspect(mut rest: &str) -> Result<Option<CredentialValueKind>, ()> {
    let mut password = None;
    loop {
        rest = rest.trim_start_matches(|ch: char| ch == ';' || ch.is_ascii_whitespace());
        if rest.is_empty() {
            return Ok(password);
        }
        let (key, argument) = rest.split_once('=').ok_or(())?;
        let key = key.trim_ascii_end();
        if !key.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b" _.-".contains(&byte))
        {
            return Err(());
        }
        let (kind, remaining) = argument_value(argument.trim_ascii_start())?;
        if key.eq_ignore_ascii_case("password") || key.eq_ignore_ascii_case("pwd") {
            password = Some(if password.is_some() {
                CredentialValueKind::Unclassified
            } else {
                kind
            });
        }
        rest = remaining;
    }
}

fn argument_value(argument: &str) -> Result<(CredentialValueKind, &str), ()> {
    if let Some(quote @ ('\'' | '"')) = argument.chars().next() {
        let body = &argument[1..];
        let mut chars = body.char_indices().peekable();
        while let Some((index, ch)) = chars.next() {
            if ch == quote && chars.next_if(|&(_, next)| next == quote).is_none() {
                let remaining = body[index + 1..].trim_ascii_start();
                if !remaining.is_empty() && !remaining.starts_with(';') {
                    return Err(());
                }
                let value = &body[..index];
                let kind = match config_value::text(value) {
                    CredentialValueKind::Empty if !value.is_empty() => CredentialValueKind::Literal,
                    kind => kind,
                };
                return Ok((kind, remaining));
            }
        }
        return Err(());
    }

    let delimiter = argument.find(';').unwrap_or(argument.len());
    let (value, remaining) = argument.split_at(delimiter);
    let trimmed = value.trim_ascii_end();
    if trimmed.starts_with('=')
        || trimmed.contains(['\'', '"'])
        || (trimmed.contains(['{', '}']) && config_value::reference(trimmed).is_none())
    {
        return Err(());
    }
    Ok((config_value::text(trimmed), remaining))
}
