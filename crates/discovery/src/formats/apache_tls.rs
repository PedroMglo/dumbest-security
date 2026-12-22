//! Read static Apache TLS file declarations from one selected fragment.
use super::{apache_auth, Format, Hint};
use crate::config_value::assignment_value;
use ds_domain::{
    formats::{
        lineage::{apache_auth_files::Scope, apache_tls_files::Role},
        CredentialValueKind,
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
            apache_tls_files::{ApacheTlsFiles, Declaration},
            FormatLineage,
        },
        MAX_APACHE_TLS_CONFIG_BYTES,
    },
    ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard},
    std::path::Path,
};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const MAX_CONFIG_LINES: usize = 2048;

struct File<'a> {
    scope: Scope,
    role: Role,
    path: Option<&'a str>,
}

#[derive(Default)]
struct Config<'a> {
    files: Vec<File<'a>>,
    server_root_declared: bool,
    has_includes: bool,
}

fn role(name: &str) -> Option<Role> {
    [
        ("SSLCertificateFile", Role::Certificate),
        ("SSLCertificateKeyFile", Role::PrivateKey),
        ("SSLCertificateChainFile", Role::CertificateChain),
        ("SSLCACertificateFile", Role::ClientCa),
        ("SSLCARevocationFile", Role::RevocationList),
        (
            "SSLProxyMachineCertificateFile",
            Role::ProxyMachineCertificate,
        ),
        (
            "SSLProxyMachineCertificateChainFile",
            Role::ProxyMachineCertificateChain,
        ),
        ("SSLProxyCACertificateFile", Role::ProxyTrustedCa),
        ("SSLProxyCARevocationFile", Role::ProxyRevocationList),
    ]
    .into_iter()
    .find_map(|(directive, role)| name.eq_ignore_ascii_case(directive).then_some(role))
}

fn inspect(input: &str, max_lines: usize) -> Option<Config<'_>> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if !input
        .lines()
        .any(|line| role(apache_auth::directive(line.trim_ascii_start()).0).is_some())
        || input
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return None;
    }
    let mut config = Config::default();
    apache_auth::walk_config(input, max_lines, |name, arguments, scope| {
        if name.eq_ignore_ascii_case("ServerRoot") {
            config.server_root_declared = true;
        } else if name.eq_ignore_ascii_case("Include")
            || name.eq_ignore_ascii_case("IncludeOptional")
        {
            config.has_includes = true;
        } else if let Some(role) = role(name) {
            if arguments.is_empty() || config.files.len() >= MAX_REFERENCES {
                return None;
            }
            let path = (arguments.trim() == arguments)
                .then(|| assignment_value(arguments))
                .flatten()
                .filter(|value| !value.contains(':'));
            config.files.push(File { scope, role, path });
        }
        Some(())
    })?;
    (!config.files.is_empty()).then_some(config)
}

fn hint() -> Hint {
    Hint::new(
        Format::ApacheTlsConfig,
        CredentialValueKind::Reference.into(),
    )
}

pub(super) fn detect(input: &str) -> Option<Hint> {
    inspect(input, apache_auth::MAX_SAMPLE_LINES)?;
    Some(hint())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_apache_tls_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_selected_with_config_limit(guard, MAX_APACHE_TLS_CONFIG_BYTES, |files| {
        project(files, at, base)
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_recorded_apache_tls_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded_with_config_limit(guard, paths, MAX_APACHE_TLS_CONFIG_BYTES, |files| {
        project(files, at, base)
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn project(files: &[(&Path, &[u8])], at: &str, base: Option<&Path>) -> Option<FormatLineage> {
    if base.is_some_and(|dir| !dir.is_absolute()) {
        return None;
    }
    let config = inspect(
        std::str::from_utf8(files.first()?.1).ok()?,
        MAX_CONFIG_LINES,
    )?;
    let base = base.filter(|_| !config.server_root_declared);
    let targets = targets(files)?;
    let format = format_snapshot(files, hint(), at)?;
    let declarations = config
        .files
        .into_iter()
        .map(|file| Declaration {
            scope: file.scope,
            role: file.role,
            file: file_reference(file.path, base, &targets),
        })
        .collect();
    FormatLineage::from_apache_tls_files(
        format,
        ApacheTlsFiles {
            has_includes: config.has_includes,
            declarations,
        },
    )
}
