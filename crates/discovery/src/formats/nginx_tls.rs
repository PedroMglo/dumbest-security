//! Read static TLS declarations from one bounded NGINX configuration fragment.
use super::{Format, Hint, MAX_INPUT};
use ds_domain::{
    formats::{
        lineage::nginx_tls_files::{Role, Scope, MAX_BLOCKS},
        CredentialValueKind, MAX_NGINX_TLS_CONFIG_BYTES,
    },
    scan_lineage::MAX_REFERENCES,
};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use {
    super::selected_file_lineage::{
        file_reference, format_snapshot_with_prefixes, project_recorded_with_config_limit,
        project_recorded_with_prefixes, project_selected_with_config_limit, targets,
    },
    ds_domain::formats::lineage::{
        nginx_tls_files::{Declaration, NginxTlsFiles},
        FormatLineage,
    },
    ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard},
    std::path::Path,
};

const MAX_DETECTION_STATEMENTS: u16 = 256;
const MAX_CONFIG_STATEMENTS: u16 = 2048;
const MAX_DEPTH: usize = 16;
const MAX_WORDS: usize = 64;

#[derive(Clone, Copy)]
struct Word<'a> {
    value: &'a str,
    quoted: bool,
}

enum Token<'a> {
    Word(Word<'a>),
    Open,
    Close,
    End,
}

struct File<'a> {
    scope: Scope,
    block: u16,
    role: Role,
    value: &'a str,
}

#[derive(Default)]
struct Config<'a> {
    has_includes: bool,
    files: Vec<File<'a>>,
}

fn separator(ch: char) -> bool {
    ch.is_ascii_whitespace() || matches!(ch, ';' | '{' | '}')
}

fn word(input: &str) -> Option<(Word<'_>, usize)> {
    let quote = input.chars().next().filter(|ch| matches!(ch, '\'' | '"'));
    let start = usize::from(quote.is_some());
    let mut chars = input[start..].char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        if ch == '\\' {
            chars.next()?;
            continue;
        }
        if let Some(quote) = quote {
            if ch == quote {
                if chars.peek().is_some_and(|&(_, next)| !separator(next)) {
                    return None;
                }
                let end = start + index;
                return Some((
                    Word {
                        value: &input[start..end],
                        quoted: true,
                    },
                    end + 1,
                ));
            }
        } else if ch == '$' && chars.next_if(|&(_, next)| next == '{').is_some() {
            // Braced expressions stay in the word so their braces never change scope.
            let (_, first) = chars.next()?;
            if !(first.is_ascii_alphanumeric() || first == '_') {
                return None;
            }
            loop {
                let (_, next) = chars.next()?;
                if next == '}' {
                    break;
                }
                if !(next.is_ascii_alphanumeric() || next == '_') {
                    return None;
                }
            }
        } else if separator(ch) {
            return Some((
                Word {
                    value: &input[..index],
                    quoted: false,
                },
                index,
            ));
        } else if matches!(ch, '\'' | '"') {
            return None;
        }
    }
    quote.is_none().then_some((
        Word {
            value: input,
            quoted: false,
        },
        input.len(),
    ))
}

fn token<'a>(input: &mut &'a str) -> Result<Option<Token<'a>>, ()> {
    loop {
        *input = input.trim_ascii_start();
        if !input.starts_with('#') {
            break;
        }
        *input = input.split_once('\n').map_or("", |(_, suffix)| suffix);
    }
    let token = match input.as_bytes().first() {
        None => return Ok(None),
        Some(b'{') => Token::Open,
        Some(b'}') => Token::Close,
        Some(b';') => Token::End,
        _ => {
            let (word, length) = word(input).ok_or(())?;
            *input = &input[length..];
            return Ok(Some(Token::Word(word)));
        }
    };
    *input = &input[1..];
    Ok(Some(token))
}

fn role(name: &str) -> Option<Role> {
    Some(match name {
        "ssl_certificate" => Role::Certificate,
        "ssl_certificate_key" => Role::PrivateKey,
        "ssl_client_certificate" => Role::ClientCa,
        "ssl_trusted_certificate" => Role::TrustedCa,
        "ssl_crl" => Role::RevocationList,
        "ssl_password_file" => Role::KeyPassphraseFile,
        "ssl_session_ticket_key" => Role::SessionTicketKey,
        "proxy_ssl_certificate" => Role::ProxyCertificate,
        "proxy_ssl_certificate_key" => Role::ProxyPrivateKey,
        "proxy_ssl_trusted_certificate" => Role::ProxyTrustedCa,
        "proxy_ssl_crl" => Role::ProxyRevocationList,
        "proxy_ssl_password_file" => Role::ProxyKeyPassphraseFile,
        _ => return None,
    })
}

fn scope(name: &str) -> Option<Scope> {
    Some(match name {
        "http" => Scope::Http,
        "stream" => Scope::Stream,
        "server" => Scope::Server,
        "location" => Scope::Location,
        _ => return None,
    })
}

fn inspect(input: &str, max_statements: u16) -> Option<Config<'_>> {
    if input.len() > MAX_NGINX_TLS_CONFIG_BYTES
        || !input.contains("ssl_")
        || input
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\t' | '\r' | '\n'))
    {
        return None;
    }
    let mut remaining = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut config = Config::default();
    let mut scopes = Vec::new();
    let mut words = Vec::new();
    let mut statements = 0;
    let mut last_block = 0;
    while let Some(next) = token(&mut remaining).ok()? {
        let is_block = match next {
            Token::Word(word) => {
                if words.len() >= MAX_WORDS {
                    return None;
                }
                words.push(word);
                continue;
            }
            Token::Close => {
                if !words.is_empty() {
                    return None;
                }
                scopes.pop()?;
                continue;
            }
            Token::Open => true,
            Token::End => false,
        };
        statements += 1;
        if statements > max_statements {
            return None;
        }
        let (directive, args) = words.split_first()?;
        let name = if directive.quoted {
            ""
        } else {
            directive.value
        };
        let current = scopes.last().copied().unwrap_or(Some((Scope::TopLevel, 0)));
        let file_role = current.zip(role(name));
        let include = current.is_some() && name == "include";
        if is_block {
            if file_role.is_some() || include || scopes.len() >= MAX_DEPTH {
                return None;
            }
            // Entries in data blocks such as `map` are key-value pairs, not TLS directives.
            let block_scope = current.and(scope(name));
            if block_scope.is_some() && last_block == MAX_BLOCKS {
                return None;
            }
            scopes.push(block_scope.map(|scope| {
                last_block += 1;
                (scope, last_block)
            }));
        } else if let Some(((scope, block), role)) = file_role {
            let [value] = args else { return None };
            if config.files.len() >= MAX_REFERENCES
                || (role == Role::SessionTicketKey && scope == Scope::Location)
            {
                return None;
            }
            config.files.push(File {
                scope,
                block,
                role,
                value: value.value,
            });
        } else if include {
            let [value] = args else { return None };
            if value.value.is_empty() {
                return None;
            }
            config.has_includes = true;
        }
        words.clear();
    }
    (scopes.is_empty() && words.is_empty() && !config.files.is_empty()).then_some(config)
}

fn hint() -> Hint {
    Hint::new(
        Format::NginxTlsConfig,
        CredentialValueKind::Reference.into(),
    )
}

pub(super) fn detect(input: &str) -> Option<Hint> {
    if input.len() > MAX_INPUT {
        return None;
    }
    inspect(input, MAX_DETECTION_STATEMENTS)?;
    Some(hint())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_nginx_tls_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_selected_with_config_limit(guard, MAX_NGINX_TLS_CONFIG_BYTES, |files| {
        project(files, at, base, Vec::new())
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_recorded_nginx_tls_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded_with_config_limit(guard, paths, MAX_NGINX_TLS_CONFIG_BYTES, |files| {
        project(files, at, base, Vec::new())
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_recorded_nginx_tls_with_prefixes(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded_with_prefixes(
        guard,
        paths,
        MAX_NGINX_TLS_CONFIG_BYTES,
        |files, prefixes| project(files, at, base, prefixes),
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn project(
    files: &[(&Path, &[u8])],
    at: &str,
    base: Option<&Path>,
    prefixes: Vec<usize>,
) -> Option<FormatLineage> {
    if base.is_some_and(|path| !path.is_absolute()) {
        return None;
    }
    let config = inspect(
        std::str::from_utf8(files.first()?.1).ok()?,
        MAX_CONFIG_STATEMENTS,
    )?;
    let selected = targets(files)?;
    let format = format_snapshot_with_prefixes(files, hint(), at, prefixes)?;
    FormatLineage::from_nginx_tls_files(
        format,
        NginxTlsFiles {
            has_includes: config.has_includes,
            declarations: config
                .files
                .into_iter()
                .map(|file| Declaration {
                    scope: file.scope,
                    block: Some(file.block),
                    role: file.role,
                    file: file_reference(
                        (!file.value.contains(['$', ':', '\\'])).then_some(file.value),
                        base,
                        &selected,
                    ),
                })
                .collect(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_nested_static_directives_and_keeps_dynamic_paths_inert() {
        let config = inspect(
            concat!(
            "# ssl_certificate ignored;\n",
            "include tls/*.conf; http { map $host $route { ssl_certificate ignored; } server {\n",
            "ssl_certificate 'cert;{demo}.pem';\n",
            "ssl_certificate_key ${KEYS}/id; location / { ssl_client_certificate ca.pem; }\n",
            "ssl_password_file \"pass # phrases.txt\"; } }",
        ),
            MAX_DETECTION_STATEMENTS,
        )
        .unwrap();
        assert!(config.has_includes);
        let rows: Vec<_> = config
            .files
            .iter()
            .map(|file| (file.role, file.scope, file.block, file.value))
            .collect();
        assert_eq!(
            rows,
            [
                (Role::Certificate, Scope::Server, 2, "cert;{demo}.pem"),
                (Role::PrivateKey, Scope::Server, 2, "${KEYS}/id"),
                (Role::ClientCa, Scope::Location, 3, "ca.pem"),
                (
                    Role::KeyPassphraseFile,
                    Scope::Server,
                    2,
                    "pass # phrases.txt"
                ),
            ]
        );
        assert_eq!(hint().format, Format::NginxTlsConfig);
    }

    #[test]
    fn refuses_ambiguous_or_incomplete_statement_boundaries() {
        for invalid in [
            "# ssl_certificate example;",
            "include ssl_certificate;",
            "set $text 'ssl_certificate example;';",
            "map $host $route { ssl_certificate example; }",
            "ssl_certificate example",
            "ssl_certificate example extra;",
            "ssl_certificate { nested value; }",
            "http { ssl_certificate example;",
            "ssl_certificate example; }",
            "ssl_certificate \"quote\"rest;",
            "ssl_certificate 'unterminated;",
            "ssl_certificate ${broken; }",
            "ssl_certificate ${};",
            "ssl_certificate example; include;",
            "ssl_certificate hello\\",
            "map $host $route { proxy_ssl_certificate example; }",
            "proxy_ssl_certificate_key one two;",
            "proxy_ssl_trusted_certificate { example value; }",
            "location / { ssl_session_ticket_key example; }",
            "ssl_session_ticket_key first second;",
            "ssl_session_ticket_key { example; }",
        ] {
            assert!(detect(invalid).is_none(), "{invalid}");
        }
        let deep = format!(
            "{}ssl_certificate demo;{}",
            "http {".repeat(MAX_DEPTH + 1),
            "}".repeat(MAX_DEPTH + 1)
        );
        assert!(detect(&deep).is_none());
        let wide = "ssl_certificate x;".repeat(MAX_REFERENCES + 1);
        assert!(detect(&wide).is_none());
    }

    #[test]
    fn recognizes_proxy_tls_roles_without_a_server_certificate_directive() {
        let config = concat!(
            "server { location / { proxy_ssl_certificate client.pem;",
            "proxy_ssl_certificate_key client.key; proxy_ssl_trusted_certificate roots.pem;",
            "proxy_ssl_crl ${REVOCATIONS}; proxy_ssl_password_file 'key phrases'; } }",
        );
        assert_eq!(detect(config).unwrap().format, Format::NginxTlsConfig);
        let config = inspect(config, MAX_CONFIG_STATEMENTS).unwrap();
        assert_eq!(
            config
                .files
                .iter()
                .map(|file| file.role)
                .collect::<Vec<_>>(),
            [
                Role::ProxyCertificate,
                Role::ProxyPrivateKey,
                Role::ProxyTrustedCa,
                Role::ProxyRevocationList,
                Role::ProxyKeyPassphraseFile,
            ]
        );
        assert!(config
            .files
            .iter()
            .all(|file| file.block == 2 && file.scope == Scope::Location));
    }

    #[test]
    fn extended_configuration_reads_still_bound_statements_and_blocks() {
        let body = "add_header X-Demo synthetic;".repeat(usize::from(MAX_CONFIG_STATEMENTS));
        let over_limit = format!("server {{ {body} ssl_certificate sample; }}");
        assert!(over_limit.len() <= MAX_NGINX_TLS_CONFIG_BYTES);
        assert!(inspect(&over_limit, MAX_CONFIG_STATEMENTS).is_none());

        let blocks = "server {}".repeat(usize::from(MAX_BLOCKS));
        let over_limit = format!("{blocks} server {{ ssl_certificate sample; }}");
        assert!(inspect(&over_limit, MAX_CONFIG_STATEMENTS).is_none());
    }
}
