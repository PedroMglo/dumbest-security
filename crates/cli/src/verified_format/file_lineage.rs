use super::{
    catalog_dirs, normalize, read_selection, source_versions, versioned_worker_output,
    OfflineGuard, SelectedFile, SqliteGraphCatalog,
};
use ds_discovery::formats::{
    project_recorded_ansible_vault_lineage, project_recorded_apache_auth_lineage,
    project_recorded_apache_tls_lineage, project_recorded_aws_profile_lineage,
    project_recorded_cargo_registry_lineage, project_recorded_compose_capture,
    project_recorded_git_credential_lineage, project_recorded_gnupg_lineage,
    project_recorded_google_external_account_lineage, project_recorded_gradle_lineage,
    project_recorded_java_tls_lineage, project_recorded_kubeconfig_lineage,
    project_recorded_maven_lineage, project_recorded_networkmanager_lineage,
    project_recorded_nginx_tls_lineage, project_recorded_nginx_tls_with_prefixes,
    project_recorded_npm_registry_lineage, project_recorded_openvpn_lineage,
    project_recorded_pip_tls_lineage, project_recorded_postgres_service_lineage,
    project_recorded_postgres_tls_lineage, project_recorded_ssh_config_lineage,
    project_recorded_ssh_config_with_prefixes, project_recorded_systemd_lineage, MAX_INPUT,
};
use ds_domain::{
    formats::{
        lineage::{
            file_workloads::{ReviewRequest, MAX_REVIEW_REQUEST_BYTES},
            FormatLineage, RecordedFormatSources, MAX_BYTES, MAX_SYSTEMD_SERVICES,
        },
        lineage_file_limit, MAX_APACHE_TLS_CONFIG_BYTES, MAX_NGINX_TLS_CONFIG_BYTES,
        MAX_OPENVPN_CONFIG_BYTES, MAX_POSTGRES_TLS_CONFIG_BYTES, MAX_SAMPLES,
        MAX_SSH_KRL_LINEAGE_BYTES,
    },
    graph::timestamp,
    snapshot::DOMAIN,
    x509::MAX_PEM_BUNDLE_BYTES,
    RunId,
};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub const NPM_WORKER: &str = "__recorded-npm-lineage-worker";
pub const KUBECONFIG_WORKER: &str = "__recorded-kubeconfig-lineage-worker";
pub const MAVEN_WORKER: &str = "__recorded-maven-lineage-worker";
pub const PIP_TLS_WORKER: &str = "__recorded-pip-tls-lineage-worker";
pub const JAVA_TLS_WORKER: &str = "__recorded-java-tls-lineage-worker";
pub const SSH_CONFIG_WORKER: &str = "__recorded-ssh-config-lineage-worker";
pub const AWS_PROFILE_WORKER: &str = "__recorded-aws-profile-lineage-worker";
pub const GNUPG_WORKER: &str = "__recorded-gnupg-lineage-worker";
pub const GRADLE_WORKER: &str = "__recorded-gradle-lineage-worker";
pub const CARGO_REGISTRY_WORKER: &str = "__recorded-cargo-registry-lineage-worker";
pub const GIT_CREDENTIAL_WORKER: &str = "__recorded-git-credential-lineage-worker";
pub const ANSIBLE_VAULT_WORKER: &str = "__recorded-ansible-vault-lineage-worker";
pub const APACHE_AUTH_WORKER: &str = "__recorded-apache-auth-lineage-worker";
pub const APACHE_TLS_WORKER: &str = "__recorded-apache-tls-lineage-worker";
pub const NGINX_TLS_WORKER: &str = "__recorded-nginx-tls-lineage-worker";
pub const OPENVPN_WORKER: &str = "__recorded-openvpn-lineage-worker";
pub const NETWORKMANAGER_WORKER: &str = "__recorded-networkmanager-lineage-worker";
pub const POSTGRES_TLS_WORKER: &str = "__recorded-postgres-tls-lineage-worker";
pub const POSTGRES_SERVICE_WORKER: &str = "__recorded-postgres-service-lineage-worker";
pub const GOOGLE_EXTERNAL_ACCOUNT_WORKER: &str =
    "__recorded-google-external-account-lineage-worker";
pub const COMPOSE_WORKER: &str = "__recorded-compose-lineage-worker";
pub const SYSTEMD_WORKER: &str = "__recorded-systemd-lineage-worker";

#[derive(Clone, Copy)]
struct SystemdSelection {
    service_count: usize,
    match_credential_ids: bool,
}

#[derive(Clone, Copy)]
pub enum Kind {
    Npm,
    Kubeconfig,
    Maven,
    PipTls,
    JavaTls,
    SshConfig,
    AwsProfile,
    GnuPg,
    Gradle,
    CargoRegistry,
    GitCredential,
    AnsibleVault,
    ApacheAuth,
    ApacheTls,
    NginxTls,
    OpenVpn,
    NetworkManager,
    PostgresTls,
    PostgresService,
    GoogleExternalAccount,
    Compose,
    Systemd,
}

impl Kind {
    fn directory_flag(self) -> Option<&'static str> {
        match self {
            Self::Npm
            | Self::Maven
            | Self::PipTls
            | Self::JavaTls
            | Self::SshConfig
            | Self::Gradle
            | Self::GitCredential
            | Self::AnsibleVault
            | Self::PostgresTls
            | Self::PostgresService
            | Self::GoogleExternalAccount
            | Self::ApacheAuth
            | Self::ApacheTls
            | Self::NginxTls
            | Self::OpenVpn => Some("--base"),
            Self::GnuPg => Some("--home"),
            Self::Kubeconfig
            | Self::AwsProfile
            | Self::CargoRegistry
            | Self::Compose
            | Self::NetworkManager
            | Self::Systemd => None,
        }
    }

    fn config_limit(self) -> usize {
        match self {
            Self::ApacheTls => MAX_APACHE_TLS_CONFIG_BYTES,
            Self::PostgresTls => MAX_POSTGRES_TLS_CONFIG_BYTES,
            Self::NginxTls => MAX_NGINX_TLS_CONFIG_BYTES,
            Self::OpenVpn => MAX_OPENVPN_CONFIG_BYTES,
            _ => MAX_INPUT,
        }
    }

    fn read_header_limit(
        self,
        args: &mut std::iter::Peekable<impl Iterator<Item = OsString>>,
    ) -> Option<usize> {
        let limit = match self {
            Self::NginxTls => MAX_PEM_BUNDLE_BYTES,
            Self::SshConfig => MAX_SSH_KRL_LINEAGE_BYTES,
            _ => return None,
        };
        args.next_if(|argument| argument == "--with-headers")
            .map(|_| limit)
    }
}

pub fn export_source(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let report = RunId::parse(args.next()?.to_str()?)?;
    let scan_run = args.next()?.to_str()?.parse().ok()?;
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let source = catalog
        .export_format_lineage_source(&report, scan_run)
        .ok()?;
    String::from_utf8(source.encode()?).ok()
}

pub fn observe(mut args: impl Iterator<Item = OsString>, kind: Kind) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let run = RunId::parse(args.next()?.to_str()?)?;
    let observed_at = args.next()?.into_string().ok()?;
    timestamp(&observed_at).ok()?;
    let cwd = std::env::current_dir().ok()?;
    let mut args = args.peekable();
    let header_limit = kind.read_header_limit(&mut args);
    let (selected, base, systemd) = if matches!(kind, Kind::Systemd) {
        let match_credential_ids = args
            .next_if(|argument| argument == "--match-credential-ids")
            .is_some();
        if args.next()? != "--" {
            return None;
        }
        let mut selected = read_selection(&mut args, &cwd, MAX_SYSTEMD_SERVICES)?;
        let service_count = selected.len();
        if args.next()? != "--" {
            return None;
        }
        if args.peek().is_some() {
            selected.extend(read_selection(
                &mut args,
                &cwd,
                MAX_SAMPLES - service_count,
            )?);
        }
        (
            selected,
            None,
            Some(SystemdSelection {
                service_count,
                match_credential_ids,
            }),
        )
    } else {
        let base = read_base(&mut args, kind)?;
        (read_selection(&mut args, &cwd, MAX_SAMPLES)?, base, None)
    };
    if args.next().is_some() {
        return None;
    }
    let paths = selected
        .iter()
        .map(|file| file.path.as_path())
        .collect::<Vec<_>>();
    let inputs = selected.iter().map(SelectedFile::input).collect::<Vec<_>>();
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let config_limit = kind.config_limit();
    let pin_limit = header_limit.unwrap_or(config_limit);
    let versions = source_versions(&guard, (&dir, &keys), &paths, pin_limit)?;
    let mut command = Command::new("/proc/self/exe");
    command
        .env_clear()
        .arg(match kind {
            Kind::Npm => NPM_WORKER,
            Kind::Kubeconfig => KUBECONFIG_WORKER,
            Kind::Maven => MAVEN_WORKER,
            Kind::PipTls => PIP_TLS_WORKER,
            Kind::JavaTls => JAVA_TLS_WORKER,
            Kind::SshConfig => SSH_CONFIG_WORKER,
            Kind::AwsProfile => AWS_PROFILE_WORKER,
            Kind::GnuPg => GNUPG_WORKER,
            Kind::Gradle => GRADLE_WORKER,
            Kind::CargoRegistry => CARGO_REGISTRY_WORKER,
            Kind::GitCredential => GIT_CREDENTIAL_WORKER,
            Kind::AnsibleVault => ANSIBLE_VAULT_WORKER,
            Kind::ApacheAuth => APACHE_AUTH_WORKER,
            Kind::ApacheTls => APACHE_TLS_WORKER,
            Kind::NginxTls => NGINX_TLS_WORKER,
            Kind::OpenVpn => OPENVPN_WORKER,
            Kind::NetworkManager => NETWORKMANAGER_WORKER,
            Kind::PostgresTls => POSTGRES_TLS_WORKER,
            Kind::PostgresService => POSTGRES_SERVICE_WORKER,
            Kind::GoogleExternalAccount => GOOGLE_EXTERNAL_ACCOUNT_WORKER,
            Kind::Compose => COMPOSE_WORKER,
            Kind::Systemd => SYSTEMD_WORKER,
        })
        .arg(&observed_at);
    if header_limit.is_some() {
        command.arg("--with-headers");
    }
    if let Some(base) = &base {
        command.arg(kind.directory_flag()?).arg(base);
    }
    if let Some(systemd) = systemd {
        command.arg(systemd.service_count.to_string());
        if systemd.match_credential_ids {
            command.arg("--match-credential-ids");
        }
    }
    let child = command
        .arg("--")
        .args(&paths)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let ((capture, ordinals), reply) =
        versioned_worker_output(child, &versions, &[], MAX_BYTES, || {
            guard.restrict_catalog(&dir, &keys, false).ok()?;
            let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
            match kind {
                Kind::ApacheTls => catalog.check_occurrence_apache_tls_inputs(
                    &run,
                    &inputs,
                    &versions,
                    &observed_at,
                ),
                Kind::PostgresTls => catalog.check_occurrence_postgres_tls_inputs(
                    &run,
                    &inputs,
                    &versions,
                    &observed_at,
                ),
                Kind::NginxTls if header_limit.is_some() => catalog
                    .check_occurrence_nginx_tls_with_prefixes(
                        &run,
                        &inputs,
                        &versions,
                        &observed_at,
                    ),
                Kind::NginxTls => catalog.check_occurrence_nginx_tls_inputs(
                    &run,
                    &inputs,
                    &versions,
                    &observed_at,
                ),
                Kind::SshConfig if header_limit.is_some() => catalog
                    .check_occurrence_ssh_config_with_prefixes(
                        &run,
                        &inputs,
                        &versions,
                        &observed_at,
                    ),
                Kind::OpenVpn => {
                    catalog.check_occurrence_openvpn_inputs(&run, &inputs, &versions, &observed_at)
                }
                _ => catalog.check_occurrence_format_lineage_inputs(
                    &run,
                    &inputs,
                    &versions,
                    &observed_at,
                ),
            }
            .ok()
        })?;
    let lineage = FormatLineage::decode_stored(reply.strip_suffix(b"\n")?)?;
    if lineage.format().observed_at() != observed_at
        || versions.iter().enumerate().any(|(position, version)| {
            lineage.format().is_prefix(position)
                != (header_limit.is_some()
                    && version.size() > lineage_file_limit(config_limit, position) as u64)
        })
        || !match kind {
            Kind::Npm => lineage.npm_registry_files().is_some(),
            Kind::Kubeconfig => lineage.kubeconfig_files().is_some(),
            Kind::Maven => lineage.maven_server_files().is_some(),
            Kind::PipTls => lineage.pip_tls_files().is_some(),
            Kind::JavaTls => lineage.java_tls_files().is_some(),
            Kind::SshConfig => lineage.ssh_config_files().is_some(),
            Kind::AwsProfile => lineage.aws_profiles().is_some(),
            Kind::GnuPg => lineage.gnupg_files().is_some(),
            Kind::Gradle => lineage.gradle_files().is_some(),
            Kind::CargoRegistry => lineage.cargo_registry().is_some(),
            Kind::GitCredential => lineage.git_credential_files().is_some(),
            Kind::AnsibleVault => lineage.ansible_vault_files().is_some(),
            Kind::ApacheAuth => lineage.apache_auth_files().is_some(),
            Kind::ApacheTls => lineage.apache_tls_files().is_some(),
            Kind::NginxTls => lineage.nginx_tls_files().is_some(),
            Kind::OpenVpn => lineage.openvpn_files().is_some(),
            Kind::NetworkManager => lineage.networkmanager_files().is_some(),
            Kind::PostgresTls => lineage.postgres_tls_files().is_some(),
            Kind::PostgresService => lineage.postgres_service_files().is_some(),
            Kind::GoogleExternalAccount => lineage.google_external_account().is_some(),
            Kind::Compose => {
                lineage.compose_mounts().is_some()
                    && lineage.compose_environment().is_some()
                    && lineage.compose_configs().is_some()
            }
            Kind::Systemd => {
                let expected = systemd?;
                lineage.systemd_coverage()?.len() == expected.service_count
                    && lineage.environment_files().is_some()
                    && lineage.systemd_names().is_some() == expected.match_credential_ids
            }
        }
    {
        return None;
    }
    let lineage = lineage.with_recorded_sources(RecordedFormatSources { capture, ordinals })?;
    String::from_utf8(lineage.encode()?).ok()
}

pub fn worker(mut args: impl Iterator<Item = OsString>, kind: Kind) -> Option<String> {
    let observed_at = args.next()?.into_string().ok()?;
    timestamp(&observed_at).ok()?;
    let mut args = args.peekable();
    let header_limit = kind.read_header_limit(&mut args);
    let systemd = if matches!(kind, Kind::Systemd) {
        let service_count = args.next()?.to_str()?.parse().ok()?;
        if !(1..=MAX_SYSTEMD_SERVICES).contains(&service_count) {
            return None;
        }
        let match_credential_ids = args
            .next_if(|argument| argument == "--match-credential-ids")
            .is_some();
        Some(SystemdSelection {
            service_count,
            match_credential_ids,
        })
    } else {
        None
    };
    let base = read_base(&mut args, kind)?;
    let paths = args
        .take(MAX_SAMPLES + 1)
        .map(PathBuf::from)
        .collect::<Vec<_>>();
    if !(1..=MAX_SAMPLES).contains(&paths.len()) || paths.iter().any(|path| !path.is_absolute()) {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let config_limit = kind.config_limit();
    let files = guard
        .restrict_to_versioned_samples_with_limits(
            &paths,
            |position| lineage_file_limit(config_limit, position),
            header_limit.is_some(),
        )
        .ok()?;
    if header_limit.is_some_and(|limit| files.file_sizes().any(|size| size > limit as u64)) {
        return None;
    }
    let lineage = match kind {
        Kind::Npm => {
            project_recorded_npm_registry_lineage(files, &paths, &observed_at, base.as_deref())
        }
        Kind::Kubeconfig => project_recorded_kubeconfig_lineage(files, &paths, &observed_at),
        Kind::Maven => project_recorded_maven_lineage(files, &paths, &observed_at, base.as_deref()),
        Kind::PipTls => {
            project_recorded_pip_tls_lineage(files, &paths, &observed_at, base.as_deref())
        }
        Kind::JavaTls => {
            project_recorded_java_tls_lineage(files, &paths, &observed_at, base.as_deref())
        }
        Kind::SshConfig if header_limit.is_some() => {
            project_recorded_ssh_config_with_prefixes(files, &paths, &observed_at, base.as_deref())
        }
        Kind::SshConfig => {
            project_recorded_ssh_config_lineage(files, &paths, &observed_at, base.as_deref())
        }
        Kind::AwsProfile => project_recorded_aws_profile_lineage(files, &paths, &observed_at),
        Kind::GnuPg => project_recorded_gnupg_lineage(files, &paths, &observed_at, base.as_deref()),
        Kind::Gradle => {
            project_recorded_gradle_lineage(files, &paths, &observed_at, base.as_deref())
        }
        Kind::CargoRegistry => project_recorded_cargo_registry_lineage(files, &paths, &observed_at),
        Kind::GitCredential => {
            project_recorded_git_credential_lineage(files, &paths, &observed_at, base.as_deref())
        }
        Kind::AnsibleVault => {
            project_recorded_ansible_vault_lineage(files, &paths, base.as_deref(), &observed_at)
        }
        Kind::ApacheAuth => {
            project_recorded_apache_auth_lineage(files, &paths, &observed_at, base.as_deref())
        }
        Kind::ApacheTls => {
            project_recorded_apache_tls_lineage(files, &paths, &observed_at, base.as_deref())
        }
        Kind::NginxTls if header_limit.is_some() => {
            project_recorded_nginx_tls_with_prefixes(files, &paths, &observed_at, base.as_deref())
        }
        Kind::NginxTls => {
            project_recorded_nginx_tls_lineage(files, &paths, &observed_at, base.as_deref())
        }
        Kind::OpenVpn => {
            project_recorded_openvpn_lineage(files, &paths, &observed_at, base.as_deref())
        }
        Kind::NetworkManager => {
            project_recorded_networkmanager_lineage(files, &paths, &observed_at)
        }
        Kind::PostgresTls => {
            project_recorded_postgres_tls_lineage(files, &paths, &observed_at, base.as_deref())
        }
        Kind::PostgresService => {
            project_recorded_postgres_service_lineage(files, &paths, &observed_at, base.as_deref())
        }
        Kind::GoogleExternalAccount => project_recorded_google_external_account_lineage(
            files,
            &paths,
            &observed_at,
            base.as_deref(),
        ),
        Kind::Compose => project_recorded_compose_capture(files, &paths, &observed_at),
        Kind::Systemd => {
            let systemd = systemd?;
            project_recorded_systemd_lineage(
                files,
                &paths,
                &observed_at,
                systemd.service_count,
                systemd.match_credential_ids,
            )
        }
    }?;
    String::from_utf8(lineage.encode()?).ok()
}

fn read_base(args: &mut impl Iterator<Item = OsString>, kind: Kind) -> Option<Option<PathBuf>> {
    let flag = args.next()?;
    if flag == "--" {
        return Some(None);
    }
    if flag != kind.directory_flag()? {
        return None;
    }
    let base = PathBuf::from(args.next()?);
    if !base.is_absolute() || args.next()? != "--" {
        return None;
    }
    Some(Some(normalize(&base, Path::new("/"))?))
}

pub fn review_workloads(mut args: impl Iterator<Item = OsString>, kind: Kind) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let report = RunId::parse(args.next()?.to_str()?)?;
    let export = match args.next() {
        None => false,
        Some(flag) if flag == "--snapshot" && args.next().is_none() => true,
        _ => return None,
    };
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let request = ReviewRequest::decode(&guard.read_local_selection(MAX_REVIEW_REQUEST_BYTES)?)?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    match kind {
        Kind::Npm => {
            let review = catalog.review_npm_workloads(&report, &request).ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::NginxTls => {
            let review = catalog
                .review_nginx_proxy_tls_workloads(&report, &request)
                .ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::GoogleExternalAccount => {
            let review = catalog
                .review_google_external_account_workloads(&report, &request)
                .ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::Kubeconfig => {
            let review = catalog
                .review_kubeconfig_workloads(&report, &request)
                .ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::Maven => {
            let review = catalog.review_maven_workloads(&report, &request).ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::PipTls => {
            let review = catalog.review_pip_tls_workloads(&report, &request).ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::AwsProfile => {
            let review = catalog
                .review_aws_profile_workloads(&report, &request)
                .ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::Gradle => {
            let review = catalog.review_gradle_workloads(&report, &request).ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::CargoRegistry => {
            let review = catalog
                .review_cargo_registry_workloads(&report, &request)
                .ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::GitCredential => {
            let review = catalog
                .review_git_credential_workloads(&report, &request)
                .ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::OpenVpn => {
            let review = catalog.review_openvpn_workloads(&report, &request).ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::NetworkManager => {
            let review = catalog
                .review_networkmanager_workloads(&report, &request)
                .ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }

        Kind::Compose => {
            let review = catalog.review_compose_workloads(&report, &request).ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::AnsibleVault => {
            let review = catalog
                .review_ansible_vault_workloads(&report, &request)
                .ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::ApacheAuth => {
            let review = catalog
                .review_apache_auth_workloads(&report, &request)
                .ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::Systemd => {
            let review = catalog.review_systemd_workloads(&report, &request).ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::SshConfig => {
            let review = catalog
                .review_ssh_config_workloads(&report, &request)
                .ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_string(&workload_report(
                serde_json::to_value(review.report()?).ok()?,
            )?)
            .ok()
        }
        Kind::JavaTls
        | Kind::GnuPg
        | Kind::ApacheTls
        | Kind::PostgresTls
        | Kind::PostgresService => None,
    }
}

pub fn workload_report(report: serde_json::Value) -> Option<serde_json::Value> {
    serde_json::to_value(ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: report,
    })
    .ok()
}

pub fn compare_google_external_account_workloads(
    mut args: impl Iterator<Item = OsString>,
) -> Option<String> {
    use ds_domain::formats::lineage::google_external_account_workloads::comparison::{
        CatalogRequest, MAX_REQUEST_BYTES,
    };

    let (dir, keys) = catalog_dirs(&mut args)?;
    let export = match args.next() {
        None => false,
        Some(flag) if flag == "--snapshot" && args.next().is_none() => true,
        _ => return None,
    };
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let request = CatalogRequest::decode(&guard.read_local_selection(MAX_REQUEST_BYTES)?)?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let comparison = catalog
        .compare_google_external_account_workloads(request)
        .ok()?;
    if export {
        return String::from_utf8(comparison.encode()?).ok();
    }
    serde_json::to_string(&workload_report(
        serde_json::to_value(comparison.report()?).ok()?,
    )?)
    .ok()
}
