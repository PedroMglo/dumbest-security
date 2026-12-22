//! Read OpenVPN declarations without interpreting scripts, includes or inline material.
use super::{Format, Hint};
use ds_domain::{
    formats::{
        lineage::{
            openvpn_files::{Material, Role, MAX_CONNECTIONS},
            FileReference,
        },
        CredentialValueKinds,
    },
    scan_lineage::MAX_REFERENCES,
};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use {
    super::selected_file_lineage::{
        file_reference, format_snapshot, project_recorded_with_config_limit,
        project_selected_with_config_limit, targets,
    },
    ds_domain::formats::{
        lineage::{
            openvpn_files::{Declaration, OpenVpnFiles},
            FormatLineage,
        },
        MAX_OPENVPN_CONFIG_BYTES,
    },
    ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard},
    std::path::Path,
};

const MAX_SAMPLE_LINES: usize = 512;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const MAX_CONFIG_LINES: usize = 2048;

#[derive(Clone, Copy)]
enum Source<'a> {
    File(Option<&'a str>),
    Inline(bool),
    Prompt,
    Disabled,
}

impl<'a> Source<'a> {
    fn material(self, resolve: impl FnOnce(Option<&'a str>) -> FileReference) -> Material {
        match self {
            Self::File(value) => Material::File {
                reference: resolve(value),
            },
            Self::Inline(present) => Material::Inline { present },
            Self::Prompt => Material::Prompt {},
            Self::Disabled => Material::Disabled {},
        }
    }
}

struct Entry<'a> {
    role: Role,
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code)
    )]
    connection: Option<u16>,
    source: Source<'a>,
}

#[derive(Default)]
struct Config<'a> {
    has_includes: bool,
    has_working_directory: bool,
    connections: u16,
    entries: Vec<Entry<'a>>,
}

struct Inline<'a> {
    name: &'a str,
    role: Option<Role>,
    present: bool,
}

impl<'a> Config<'a> {
    fn push(&mut self, role: Role, connection: Option<u16>, source: Source<'a>) -> Option<()> {
        if self.entries.len() >= MAX_REFERENCES {
            return None;
        }
        self.entries.push(Entry {
            role,
            connection,
            source,
        });
        Some(())
    }

    fn hint(&self) -> Hint {
        let mut kinds = CredentialValueKinds::default();
        for entry in &self.entries {
            let material = entry.source.material(|value| {
                if value.is_some_and(|value| value.trim().is_empty()) {
                    FileReference::Empty {}
                } else {
                    FileReference::Deferred {}
                }
            });
            if let Some(kind) = material.credential_kind(entry.role) {
                kinds |= kind.into();
            }
        }
        Hint::new(Format::OpenVpnConfig, kinds)
    }
}

fn inspect(input: &str, max_lines: usize) -> Option<Config<'_>> {
    let input = input.trim_start_matches('\u{feff}');
    if input
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return None;
    }
    let mut config = Config::default();
    let mut connection = None;
    let mut inline: Option<Inline<'_>> = None;
    let mut identified = false;
    for (index, line) in input.lines().enumerate() {
        if index >= max_lines {
            return None;
        }
        let line = line.trim_ascii();
        if let Some(block) = &mut inline {
            if let Some(closing) = line
                .strip_prefix("</")
                .and_then(|line| line.strip_suffix('>'))
            {
                if closing != block.name {
                    return None;
                }
                if let Some(role) = block.role {
                    config.push(role, connection, Source::Inline(block.present))?;
                }
                inline = None;
            } else {
                block.present |= !line.is_empty();
            }
            continue;
        }
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line == "</connection>" {
            connection.take()?;
            continue;
        }
        if let Some(name) = line
            .strip_prefix('<')
            .and_then(|line| line.strip_suffix('>'))
        {
            if name == "connection" {
                if connection.is_some() || config.connections == MAX_CONNECTIONS {
                    return None;
                }
                config.connections += 1;
                connection = Some(config.connections);
                identified = true;
            } else {
                let role = Role::from_directive(name);
                if !role.is_some_and(|role| {
                    role.allows_inline() && (connection.is_none() || role.allows_connection())
                }) && !matches!(name, "peer-fingerprint" | "verify-hash")
                {
                    return None;
                }
                inline = Some(Inline {
                    name,
                    role,
                    present: false,
                });
            }
            continue;
        }
        let (directive, arguments) = first_word(line);
        let directive = directive.strip_prefix("--").unwrap_or(directive);
        identified |= matches!(
            directive,
            "client"
                | "server"
                | "server-bridge"
                | "tls-client"
                | "tls-server"
                | "remote-cert-tls"
                | "tls-auth"
                | "tls-crypt"
                | "tls-crypt-v2"
        ) || (matches!(directive, "dev" | "dev-type")
            && matches!(first_word(arguments).0, "tun" | "tap"));
        match directive {
            "config" => config.has_includes = true,
            "cd" => config.has_working_directory = true,
            _ => {
                if let Some(role) = Role::from_directive(directive) {
                    if connection.is_some() && !role.allows_connection() {
                        return None;
                    }
                    config.push(role, connection, source(role, arguments))?;
                }
            }
        }
    }
    (identified && !config.entries.is_empty() && inline.is_none() && connection.is_none())
        .then_some(config)
}

fn first_word(text: &str) -> (&str, &str) {
    text.split_once([' ', '\t'])
        .map_or((text, ""), |(word, tail)| (word, tail.trim_ascii_start()))
}

fn is_comment_or_empty(text: &str) -> bool {
    text.is_empty() || text.starts_with(['#', ';'])
}

fn argument(text: &str) -> Option<(&str, &str)> {
    if let Some(quote @ ('\'' | '"')) = text.chars().next() {
        let (value, tail) = text.strip_prefix(quote)?.split_once(quote)?;
        if !tail.is_empty() && !tail.starts_with([' ', '\t']) {
            return None;
        }
        return (!value.contains('\\')).then_some((value, tail.trim_ascii_start()));
    }
    let (value, tail) = first_word(text);
    (!value.contains(['\\', '\'', '"'])).then_some((value, tail))
}

fn source(role: Role, arguments: &str) -> Source<'_> {
    if is_comment_or_empty(arguments) {
        return if role.allows_prompt() {
            Source::Prompt
        } else {
            Source::File(None)
        };
    }
    let Some((value, tail)) = argument(arguments) else {
        return Source::File(None);
    };
    let (option, remaining) = first_word(tail);
    let known_option = match role {
        Role::TlsAuth | Role::StaticKey => matches!(option, "0" | "1"),
        Role::TlsCryptV2 => matches!(option, "force-cookie" | "allow-noncookie"),
        _ => false,
    };
    let tail_is_supported =
        is_comment_or_empty(tail) || (known_option && is_comment_or_empty(remaining));
    if !tail_is_supported {
        return Source::File(None);
    }
    match (role, value) {
        (Role::DhParameters, "none") => Source::Disabled,
        (_, "[inline]") => Source::File(None),
        _ => Source::File(Some(value)),
    }
}

pub(super) fn detect(input: &str) -> Option<Hint> {
    Some(inspect(input, MAX_SAMPLE_LINES)?.hint())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_openvpn_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_selected_with_config_limit(guard, MAX_OPENVPN_CONFIG_BYTES, |files| {
        project(files, at, base)
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_recorded_openvpn_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded_with_config_limit(guard, paths, MAX_OPENVPN_CONFIG_BYTES, |files| {
        project(files, at, base)
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn project(files: &[(&Path, &[u8])], at: &str, base: Option<&Path>) -> Option<FormatLineage> {
    if base.is_some_and(|path| !path.is_absolute()) {
        return None;
    }
    let config = inspect(
        std::str::from_utf8(files.first()?.1).ok()?,
        MAX_CONFIG_LINES,
    )?;
    let base = base.filter(|_| !config.has_working_directory && !config.has_includes);
    let targets = targets(files)?;
    let format = format_snapshot(files, config.hint(), at)?;
    let declarations = config
        .entries
        .into_iter()
        .map(|entry| Declaration {
            role: entry.role,
            connection: entry.connection,
            material: entry
                .source
                .material(|value| file_reference(value, base, &targets)),
        })
        .collect();
    FormatLineage::from_openvpn_files(
        format,
        OpenVpnFiles {
            has_includes: config.has_includes,
            has_working_directory: config.has_working_directory,
            connections: config.connections,
            declarations,
        },
    )
}
