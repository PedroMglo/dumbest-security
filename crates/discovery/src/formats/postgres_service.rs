//! Borrow libpq service parameters without loading defaults or contacting a provider.
use super::{ini, Format, Hint, MAX_MAP_ENTRIES};
use ds_domain::formats::{
    lineage::postgres_service_files::{InlinePassword, Role, MAX_SERVICES},
    CredentialValueKind, CredentialValueKinds,
};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use {
    super::{
        credential_patterns, password_files,
        selected_file_lineage::{
            file_reference, format_snapshot, project_recorded, project_selected, targets,
        },
    },
    ds_domain::formats::lineage::{
        postgres_service_files::{PasswordSelection, PostgresServiceFiles, Service, Setting},
        FileReference, FormatLineage,
    },
    ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard},
    std::{net::IpAddr, path::Path},
};

const ROLES: [(&str, Role); 5] = [
    ("passfile", Role::PasswordFile),
    ("sslrootcert", Role::RootCertificate),
    ("sslcert", Role::ClientCertificate),
    ("sslkey", Role::ClientKey),
    ("sslcrl", Role::RevocationList),
];

#[derive(Default)]
struct Section<'a> {
    parameters: BTreeMap<&'a str, &'a str>,
    has_ldap: bool,
}

impl<'a> Section<'a> {
    fn value(&self, key: &str) -> Option<&'a str> {
        self.parameters.get(key).copied()
    }

    fn inline_password(&self) -> InlinePassword {
        match self.value("password") {
            None => InlinePassword::Absent,
            Some("") => InlinePassword::Empty,
            Some(_) => InlinePassword::Present,
        }
    }

    fn file_values(&self) -> impl Iterator<Item = (Role, &'a str)> + '_ {
        ROLES
            .into_iter()
            .filter_map(|(name, role)| Some((role, self.value(name)?)))
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn selectors(&self) -> Option<[&'a str; 4]> {
        if self.has_ldap
            || self.inline_password() != InlinePassword::Absent
            || self.value("service").is_some()
        {
            return None;
        }
        let host = self.value("host")?;
        let port = self.value("port")?;
        let dbname = self.value("dbname")?;
        let user = self.value("user")?;
        let host_literal = host.parse::<IpAddr>().is_ok()
            || host.bytes().any(|byte| byte.is_ascii_alphanumeric())
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'));
        if !host_literal
            || port.parse::<u16>().ok()? == 0
            || port.starts_with('0')
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || self
                .value("hostaddr")
                .is_some_and(|address| address.parse::<IpAddr>().is_err())
            || dbname.is_empty()
            || dbname.contains("://")
            || dbname.contains('=')
            || user.is_empty()
        {
            return None;
        }
        Some([host, port, dbname, user])
    }
}

pub(super) fn detect(input: &str) -> Option<Hint> {
    let first = input
        .lines()
        .map(str::trim_ascii_start)
        .find(|line| !line.is_empty() && !line.starts_with('#'))?;
    if !first.starts_with('[') {
        return None;
    }
    Some(hint(&inspect(input)?))
}

fn inspect(input: &str) -> Option<Vec<Section<'_>>> {
    let mut names = BTreeSet::new();
    let mut services: Vec<Section<'_>> = Vec::new();
    let mut assignments = 0;
    let mut recognized = false;
    for (index, line) in input.lines().enumerate() {
        if index >= 256 || line.chars().any(|c| c.is_control() && c != '\t') {
            return None;
        }
        let line = line.trim_ascii();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = ini::section_body(line) {
            if !ini::identifier(name) || names.len() >= MAX_SERVICES || !names.insert(name) {
                return None;
            }
            services.push(Section::default());
            continue;
        }
        let service = services.last_mut()?;
        if line.starts_with("ldap://") || line.starts_with("ldaps://") {
            service.has_ldap = true;
            recognized = true;
            continue;
        }
        let (key, value) = line.split_once('=')?;
        if assignments >= MAX_MAP_ENTRIES
            || !crate::config_value::is_name(key)
            || key.bytes().any(|byte| byte.is_ascii_uppercase())
            || service.parameters.insert(key, value).is_some()
        {
            return None;
        }
        assignments += 1;
        recognized |= matches!(key, "dbname" | "hostaddr" | "sslmode")
            || ROLES.iter().any(|(name, _)| *name == key);
    }
    recognized.then_some(services)
}

fn hint(services: &[Section<'_>]) -> Hint {
    let mut kinds = CredentialValueKinds::default();
    for service in services {
        match service.inline_password() {
            InlinePassword::Absent => {}
            InlinePassword::Empty => kinds |= CredentialValueKind::Empty.into(),
            InlinePassword::Present => kinds |= CredentialValueKind::Literal.into(),
        }
        for (_, value) in service.file_values() {
            kinds |= if value.is_empty() {
                CredentialValueKind::Empty.into()
            } else {
                CredentialValueKind::Reference.into()
            };
        }
        if service.has_ldap {
            kinds |= CredentialValueKind::Reference.into();
        }
    }
    Hint::new(Format::PostgresServiceConfig, kinds)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_postgres_service_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_selected(guard, |files| project(files, at, base))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn project_recorded_postgres_service_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |files| project(files, at, base))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn project(files: &[(&Path, &[u8])], at: &str, base: Option<&Path>) -> Option<FormatLineage> {
    if base.is_some_and(|dir| !dir.is_absolute()) {
        return None;
    }
    let text = std::str::from_utf8(files.first()?.1).ok()?;
    let services = inspect(text)?;
    let targets = targets(files)?;
    let mut config_hint = hint(&services);
    config_hint.credential_patterns = credential_patterns::detect(text);
    let format = format_snapshot(files, config_hint, at)?;
    let services = services
        .iter()
        .map(|service| {
            let settings: Vec<_> = service
                .file_values()
                .map(|(role, path)| {
                    let deferred = path != path.trim()
                        || path.starts_with(['\'', '"'])
                        || match role {
                            Role::RootCertificate => path == "system",
                            Role::ClientKey => path.contains(':'),
                            _ => false,
                        };
                    Setting {
                        role,
                        file: file_reference((!deferred).then_some(path), base, &targets),
                    }
                })
                .collect();
            let password_selection = (|| {
                let selectors = service.selectors()?;
                let setting = settings
                    .iter()
                    .find(|setting| setting.role == Role::PasswordFile)?;
                let FileReference::Selected { occurrence } = setting.file else {
                    return None;
                };
                let evidence = format.sample_evidence(u8::try_from(occurrence).ok()?)?;
                if !evidence.observations.contains(&Format::Pgpass.label()) {
                    return None;
                }
                let input = std::str::from_utf8(files.get(usize::from(occurrence))?.1).ok()?;
                password_files::select_pgpass(input, selectors)
            })()
            .unwrap_or(PasswordSelection::Unchecked {});
            Service {
                inline_password: service.inline_password(),
                has_ldap: service.has_ldap,
                password_selection,
                settings,
            }
        })
        .collect();
    FormatLineage::from_postgres_service_files(format, PostgresServiceFiles { services })
}
