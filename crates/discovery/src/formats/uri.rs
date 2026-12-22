//! Recognize a closed URI authority shape without decoding or returning its components.
use std::net::Ipv6Addr;

const MAX_AUTHORITY_BYTES: usize = 1024;
const SCHEMES: &[&str] = &[
    "http",
    "https",
    "ftp",
    "ftps",
    "postgres",
    "postgresql",
    "mysql",
    "mariadb",
    "redis",
    "rediss",
    "amqp",
    "amqps",
    "mongodb",
    "mongodb+srv",
];

pub(super) fn has_user_password(text: &str) -> bool {
    text.match_indices("://").any(|(index, separator)| {
        let start = text[..index]
            .trim_end_matches(|c: char| {
                c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.' | '_')
            })
            .len();
        if start != 0 && !text.as_bytes()[start - 1].is_ascii() {
            return false;
        }
        let scheme = &text[start..index];
        SCHEMES
            .iter()
            .any(|supported| scheme.eq_ignore_ascii_case(supported))
            && credential_authority(scheme, &text[index + separator.len()..])
    })
}

fn credential_authority(scheme: &str, rest: &str) -> bool {
    let authority = rest
        .split(|c: char| {
            c.is_ascii_whitespace()
                || matches!(
                    c,
                    '/' | '?' | '#' | '"' | '\'' | '`' | '<' | '>' | '{' | '}' | '\\'
                )
        })
        .next()
        .unwrap_or_default();
    if authority.len() > MAX_AUTHORITY_BYTES {
        return false;
    }
    let Some((userinfo, hosts)) = authority.split_once('@') else {
        return false;
    };
    let Some((user, password)) = userinfo.split_once(':') else {
        return false;
    };
    if !user_info_field(user) || !user_info_field(password) {
        return false;
    }
    if scheme.eq_ignore_ascii_case("mongodb") {
        return hosts.split(',').all(host_port);
    }
    host_port(hosts)
}

pub(super) fn user_info_field(text: &str) -> bool {
    !text.is_empty() && encoded_ascii(text, b"-._~!&()*+,;=:")
}

/// Match a complete HTTP(S) credential record and report password presence only.
pub(super) fn http_credential_password_is_empty(line: &str) -> Option<bool> {
    const USER_INFO: &[u8] = b"-._~!$&'()*+,;=:";
    let (scheme, address) = line.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let (authority, path) = address.split_once('/').unwrap_or((address, ""));
    if authority.len() > MAX_AUTHORITY_BYTES {
        return None;
    }
    let (userinfo, host) = authority.split_once('@')?;
    let (user, password) = userinfo.split_once(':')?;
    (!user.is_empty()
        && encoded_ascii(user, USER_INFO)
        && encoded_ascii(password, USER_INFO)
        && host_port(host)
        && encoded_ascii(path, b"-._~!$&'()*+,;=:@/")
        && !encoded_control(line))
    .then_some(password.is_empty())
}

fn encoded_control(text: &str) -> bool {
    text.as_bytes().windows(3).any(|escape| {
        escape[0] == b'%'
            && ((matches!(escape[1], b'0' | b'1') && escape[2].is_ascii_hexdigit())
                || (escape[1] == b'7' && escape[2].eq_ignore_ascii_case(&b'f')))
    })
}

pub(super) fn registry_path(path: &str) -> bool {
    encoded_ascii(path, b"-._~:@/")
}

fn encoded_ascii(text: &str, extra: &[u8]) -> bool {
    let mut bytes = text.as_bytes();
    while let Some((&byte, rest)) = bytes.split_first() {
        bytes = match rest {
            [high, low, tail @ ..]
                if byte == b'%' && high.is_ascii_hexdigit() && low.is_ascii_hexdigit() =>
            {
                tail
            }
            _ if byte.is_ascii_alphanumeric() || extra.contains(&byte) => rest,
            _ => return false,
        };
    }
    true
}

pub(super) fn host_port(text: &str) -> bool {
    if let Some(bracketed) = text.strip_prefix('[') {
        return bracketed.split_once(']').is_some_and(|(address, suffix)| {
            address.parse::<Ipv6Addr>().is_ok()
                && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port))
        });
    }
    let (host, port) = match text.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (text, None),
    };
    host.len() <= 253
        && host
            .strip_suffix('.')
            .unwrap_or(host)
            .split('.')
            .all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        && port.is_none_or(valid_port)
}

fn valid_port(port: &str) -> bool {
    port.len() <= 5
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|number| number != 0)
}
