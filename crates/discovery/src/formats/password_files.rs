//! Recognize bounded password-file syntax and project only fixed presence flags.
use super::{uri, Format, Hint};
use ds_domain::formats::lineage::postgres_service_files::{
    PasswordKind, PasswordSelection, MAX_PASSWORD_RECORDS,
};
use ds_domain::formats::{CredentialValueKind, CredentialValueKinds};
use std::net::Ipv6Addr;

pub(super) mod htpasswd;

const MAX_RECORDS: usize = 64;

pub(super) fn detect(text: &str) -> Option<Hint> {
    let mut lines = password_rows(text);
    let first = lines.next()?;
    let trimmed = first.trim_start();
    let netrc_keyword = ["machine", "default"].into_iter().any(|keyword| {
        trimmed
            .strip_prefix(keyword)
            .is_some_and(|rest| rest.is_empty() || rest.as_bytes()[0].is_ascii_whitespace())
    });
    if netrc_keyword {
        Some(Hint::new(Format::Netrc, netrc(text)?))
    } else {
        let initial = first.chars().next()?;
        let (host_prefix, after_colon) = first.split_once(':')?;
        // Most colon-separated text has no port immediately after the host.
        // An escaped colon in the host defers that check to the row parser.
        if !(initial.is_alphanumeric() || matches!(initial, '*' | '/' | '\\' | '_' | '-' | '.'))
            || (!host_prefix.ends_with('\\')
                && !after_colon
                    .as_bytes()
                    .first()
                    .is_some_and(|b| *b == b'*' || b.is_ascii_digit()))
        {
            return None;
        }
        let mut kinds = CredentialValueKinds::default();
        for (index, line) in std::iter::once(first).chain(lines).enumerate() {
            if index >= MAX_PASSWORD_RECORDS {
                return None;
            }
            kinds |= pgpass_record(line)?.kind.evidence().into();
        }
        Some(Hint::new(Format::Pgpass, kinds))
    }
}

fn password_rows(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|line| {
        let trimmed = line.trim_start();
        !trimmed.is_empty() && !trimmed.starts_with('#')
    })
}

/// Every line must be a complete credential URL within the sample bound.
pub(super) fn detect_http_credential_urls(text: &str) -> Option<Hint> {
    let mut kinds = CredentialValueKinds::default();
    for (index, line) in text.lines().enumerate() {
        if index >= MAX_RECORDS {
            return None;
        }
        let kind = if uri::http_credential_password_is_empty(line)? {
            CredentialValueKind::Empty
        } else {
            CredentialValueKind::Literal
        };
        kinds |= kind.into();
    }
    (!kinds.is_empty()).then_some(Hint::new(Format::HttpCredentialUrlList, kinds))
}

pub(super) fn select_pgpass(text: &str, selectors: [&str; 4]) -> Option<PasswordSelection> {
    let mut records = 0;
    let mut first = None;
    for line in password_rows(text) {
        if records == MAX_PASSWORD_RECORDS {
            return None;
        }
        records += 1;
        let row = pgpass_record(line)?;
        if first.is_none()
            && row
                .selectors
                .into_iter()
                .zip(selectors)
                .all(|(pattern, value)| pgpass_matches(pattern, value))
        {
            first = Some((records as u8, row.kind));
        }
    }
    if records == 0 {
        return None;
    }
    let records = records as u8;
    Some(match first {
        Some((record, kind)) => PasswordSelection::FirstMatch {
            records,
            record,
            kind,
        },
        None => PasswordSelection::NoMatch { records },
    })
}

fn pgpass_matches(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let mut encoded = pattern.bytes();
    std::iter::from_fn(|| match encoded.next()? {
        b'\\' => encoded.next(),
        byte => Some(byte),
    })
    .eq(value.bytes())
}

fn password_kind(value: &str) -> CredentialValueKind {
    if value.is_empty() {
        CredentialValueKind::Empty
    } else {
        CredentialValueKind::Literal
    }
}

struct PgpassRecord<'a> {
    selectors: [&'a str; 4],
    kind: PasswordKind,
}

fn pgpass_record(line: &str) -> Option<PgpassRecord<'_>> {
    let mut selectors = [""; 4];
    let mut count = 0;
    let mut start = 0;
    let mut escaped = false;
    for (index, byte) in line.bytes().enumerate() {
        if escaped {
            if !matches!(byte, b':' | b'\\') {
                return None;
            }
            escaped = false;
        } else {
            match byte {
                b'\\' => escaped = true,
                b':' => {
                    *selectors.get_mut(count)? = &line[start..index];
                    count += 1;
                    start = index + 1;
                }
                b'\r' => return None,
                _ => {}
            }
        }
    }
    let [host, port, database, user] = selectors;
    let valid_port = port == "*"
        || (port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|n| n > 0));
    if escaped
        || count != selectors.len()
        || !pgpass_host(host)
        || !valid_port
        || database.trim().is_empty()
        || user.trim().is_empty()
    {
        return None;
    }
    let kind = if line[start..].is_empty() {
        PasswordKind::Empty
    } else {
        PasswordKind::Literal
    };
    Some(PgpassRecord { selectors, kind })
}

fn host_name(host: &str) -> bool {
    !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && host.chars().any(char::is_alphanumeric)
}

fn pgpass_host(host: &str) -> bool {
    host == "*"
        || host.starts_with('/')
        || host_name(host)
        || (host.contains("\\:") && host.replace("\\:", ":").parse::<Ipv6Addr>().is_ok())
}

#[derive(Default)]
struct NetrcEntry {
    login: bool,
    password: bool,
    account: bool,
    macros: bool,
}

impl NetrcEntry {
    fn is_empty(&self) -> bool {
        !(self.login || self.password || self.account || self.macros)
    }
}

enum Token<'a> {
    Bare(&'a str),
    Quoted(&'a str),
}

struct Tokens<'a>(&'a str);

impl<'a> Tokens<'a> {
    fn next(&mut self) -> Result<Option<Token<'a>>, ()> {
        loop {
            self.0 = self.0.trim_start_matches(|c: char| c.is_ascii_whitespace());
            if self.0.starts_with('#') {
                self.0 = self.0.split_once('\n').map_or("", |(_, rest)| rest);
            } else {
                break;
            }
        }
        if self.0.is_empty() {
            return Ok(None);
        }
        if let Some(quoted) = self.0.strip_prefix('"') {
            let mut escaped = false;
            for (index, byte) in quoted.bytes().enumerate() {
                if escaped {
                    if !matches!(byte, b'"' | b'\\' | b'n' | b'r' | b't') {
                        return Err(());
                    }
                    escaped = false;
                } else {
                    match byte {
                        b'\\' => escaped = true,
                        b'"' => {
                            let rest = &quoted[index + 1..];
                            if rest
                                .as_bytes()
                                .first()
                                .is_some_and(|b| !b.is_ascii_whitespace())
                            {
                                return Err(());
                            }
                            self.0 = rest;
                            return Ok(Some(Token::Quoted(&quoted[..index])));
                        }
                        b'\n' | b'\r' => return Err(()),
                        _ => {}
                    }
                }
            }
            return Err(());
        }
        let end = self
            .0
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(self.0.len());
        let (word, rest) = self.0.split_at(end);
        if word.contains('"') {
            return Err(());
        }
        self.0 = rest;
        Ok(Some(Token::Bare(word)))
    }

    fn value(&mut self) -> Option<&'a str> {
        match self.next().ok()?? {
            Token::Bare(value) | Token::Quoted(value) => Some(value),
        }
    }

    fn skip_macro(&mut self) -> Option<()> {
        let (header, body) = self.0.split_once('\n')?;
        let mut header = Tokens(header);
        if header.value()?.is_empty() || header.next().ok()?.is_some() {
            return None;
        }
        let mut rest = body;
        for line in body.split_inclusive('\n') {
            rest = &rest[line.len()..];
            if matches!(line, "\n" | "\r\n") {
                self.0 = rest;
                return Some(());
            }
        }
        None
    }
}

fn netrc(text: &str) -> Option<CredentialValueKinds> {
    let mut tokens = Tokens(text);
    let mut entry: Option<NetrcEntry> = None;
    let mut count = 0;
    let mut has_default = false;
    let mut kinds = CredentialValueKinds::default();
    while let Some(token) = tokens.next().ok()? {
        let Token::Bare(keyword) = token else {
            return None;
        };
        match keyword {
            "machine" | "default" => {
                if has_default
                    || count >= MAX_RECORDS
                    || entry.as_ref().is_some_and(NetrcEntry::is_empty)
                {
                    return None;
                }
                if keyword == "machine" {
                    let host = tokens.value()?;
                    if !host_name(host) && host.parse::<Ipv6Addr>().is_err() {
                        return None;
                    }
                } else {
                    has_default = true;
                }
                entry = Some(NetrcEntry::default());
                count += 1;
            }
            "login" | "password" | "account" => {
                let entry = entry.as_mut()?;
                let seen = match keyword {
                    "login" => &mut entry.login,
                    "password" => &mut entry.password,
                    _ => &mut entry.account,
                };
                if std::mem::replace(seen, true) {
                    return None;
                }
                let value = tokens.value()?;
                if keyword != "login" {
                    kinds |= password_kind(value).into();
                }
            }
            "macdef" => {
                tokens.skip_macro()?;
                entry.as_mut()?.macros = true;
            }
            _ => return None,
        }
    }
    (!entry?.is_empty()).then_some(kinds)
}
