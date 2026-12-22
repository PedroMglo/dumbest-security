//! Lexical observations only. Values and reference names stay in the worker.
use ds_domain::formats::CredentialValueKind;

pub(super) fn is_name(name: &str) -> bool {
    name.len() <= 128
        && name
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(super) fn reference(value: &str) -> Option<&str> {
    value
        .strip_prefix("${")?
        .strip_suffix('}')
        .filter(|name| is_name(name))
}

pub(super) fn text(value: &str) -> CredentialValueKind {
    use CredentialValueKind::*;
    let value = value.trim();
    if value.is_empty() {
        Empty
    } else if reference(value).is_some() {
        Reference
    } else if value.contains(['$', '`'])
        || value.contains("{{")
        || value.contains("}}")
        || (value.starts_with('%') && value.ends_with('%'))
    {
        Unclassified
    } else {
        Literal
    }
}

/// A conservative shape check for the line-oriented assignment subsets.
pub(super) fn assignment(value: &str) -> CredentialValueKind {
    assignment_value(value)
        .map(text)
        .unwrap_or(CredentialValueKind::Unclassified)
}

/// Return the borrowed value of a supported assignment, with enclosing quotes removed.
pub(super) fn assignment_value(value: &str) -> Option<&str> {
    let value = value.trim();
    if let Some(quote @ ('\'' | '"')) = value.chars().next() {
        if let Some(content) = value
            .strip_prefix(quote)
            .and_then(|v| v.strip_suffix(quote))
        {
            if !content.contains([quote, '\\']) {
                return Some(content);
            }
        }
    } else if !value.contains(['#', ';', '\\', '\'', '"', '|', '&', '<', '>', '(', ')'])
        && !value.contains(char::is_whitespace)
    {
        return Some(value);
    }
    None
}
