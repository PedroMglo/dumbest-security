#![forbid(unsafe_code)]
//! Offline local discovery with explicitly selected, version-checked content reads.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod catalog;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod scan_partitions;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod verified_format;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::{
    fmt,
    io::{self, Write},
    process::ExitCode,
};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn error(message: &'static str) -> ExitCode {
    let _ = writeln!(
        io::stderr().lock(),
        "{}",
        serde_json::json!({"error":message})
    );
    ExitCode::FAILURE
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn output_line(args: fmt::Arguments<'_>, code: u8) -> ExitCode {
    let mut output = io::stdout().lock();
    if writeln!(output, "{args}")
        .and_then(|_| output.flush())
        .is_err()
    {
        return error("output_failed");
    }
    ExitCode::from(code)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn write_json_line<W: Write>(
    output: &mut W,
    serialize: impl FnOnce(&mut W) -> serde_json::Result<()>,
) -> Result<(), &'static str> {
    serialize(output).map_err(|error| {
        if error.is_io() {
            "output_failed"
        } else {
            "serialization_failed"
        }
    })?;
    output
        .write_all(b"\n")
        .and_then(|_| output.flush())
        .map_err(|_| "output_failed")
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn write_scan_summary(
    complete: bool,
    serialize: impl FnOnce(&mut io::StdoutLock<'_>) -> serde_json::Result<()>,
) -> ExitCode {
    if let Err(message) = write_json_line(&mut io::stdout().lock(), serialize) {
        return error(message);
    }
    ExitCode::from(if complete { 0 } else { 2 })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn parse_profile_registry(raw: &std::ffi::OsStr) -> Option<ds_discovery::profiles::Registry> {
    ds_discovery::profiles::Registry::from_version(raw.to_str()?.parse().ok()?)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() -> std::process::ExitCode {
    use ds_discovery::{denied, normalize, Limits, ScanOptions, SummaryProfiles};
    use ds_domain::coverage::ScanScope;
    use std::{path::PathBuf, time::Duration};
    let mut args = std::env::args_os().skip(1);
    let Some(cmd) = args.next() else {
        return error("invalid_command");
    };
    if cmd == "scan-partitions" {
        return match scan_partitions::run(args, std::io::stdout().lock()) {
            Ok(complete) => std::process::ExitCode::from(if complete { 0 } else { 2 }),
            Err(message) => error(message),
        };
    }
    if matches!(
        cmd.to_str(),
        Some(
            "observe-pending-formats"
                | "capture-formats"
                | "capture-partitions"
                | verified_format::pending::capture_partitions::location_comparison::COMMAND
                | verified_format::pending::locate::COMMAND
        )
    ) {
        let reply = match cmd.to_str() {
            Some("capture-partitions") => verified_format::pending::capture_partitions::run(args),
            Some("capture-formats") => verified_format::pending::capture::run(args),
            Some(verified_format::pending::capture_partitions::location_comparison::COMMAND) => {
                verified_format::pending::capture_partitions::location_comparison::run(args)
            }
            Some(verified_format::pending::locate::COMMAND) => {
                verified_format::pending::locate::run(args)
            }
            _ => verified_format::pending::observe(args),
        };
        let Some(reply) = reply else {
            return error(match cmd.to_str() {
                Some(verified_format::pending::locate::COMMAND) => "occurrence_location_refused",
                Some(
                    verified_format::pending::capture_partitions::location_comparison::COMMAND,
                ) => "partition_comparison_refused",
                _ => "verified_format_refused",
            });
        };
        return output_line(
            format_args!("{}", reply.output),
            if reply.partial { 2 } else { 0 },
        );
    }
    if cmd == verified_format::pending::capture_partitions::WORKER {
        let Some((registry, canonical)) =
            verified_format::pending::capture_partitions::worker(args)
        else {
            return error("verified_format_refused");
        };
        return output_line(format_args!("{registry}\n{canonical}"), 0);
    }
    if let Some(
        operation @ ("observe-identity-format"
        | "observe-identity-formats"
        | "observe-occurrence-formats"
        | "observe-occurrence-kubernetes"
        | "compare-occurrence-kubernetes"
        | "list-occurrence-formats"
        | "review-occurrence-formats"
        | "export-occurrence-formats"
        | "export-occurrence-format-page"
        | "occurrence-format-history"
        | "compare-occurrence-formats"
        | "from-occurrence-format-comparison"
        | "export-occurrence-eligibility"
        | "from-occurrence-format-review"
        | "capture-format-impact"
        | verified_format::pending::coverage::COMMAND
        | "from-capture-format-impact"
        | "from-capture-format-impact-set"
        | "compare-capture-format-impact"
        | "from-capture-format-impact-comparison"
        | "compare-occurrence-credentials"
        | "compare-occurrence-certificates"
        | "compare-x509-revocations"
        | "from-x509-revocation-comparison"
        | "review-x509-workloads"
        | "compare-x509-workload-reviews"
        | "from-x509-workload-comparison"
        | "compare-postgres-client-certificate-reviews"
        | "from-postgres-client-certificate-comparison"
        | "compare-apache-tls-certificate-reviews"
        | "from-apache-tls-certificate-comparison"
        | "compare-catalog-apache-tls-certificates"
        | "compare-nginx-tls-certificate-reviews"
        | "from-nginx-tls-certificate-comparison"
        | "compare-catalog-nginx-tls-certificates"
        | "compare-java-tls-workload-reviews"
        | "from-java-tls-workload-comparison"
        | "export-x509-source"
        | "observe-occurrence-certificates"
        | "compare-occurrence-x509-request"
        | "review-java-tls-certificates"
        | "review-postgres-tls-certificates"
        | "review-apache-tls-certificate"
        | "review-systemd-certificates"
        | "review-nginx-tls-certificates"
        | "review-nginx-trust-bundle"
        | "review-nginx-crls"
        | "review-apache-crls"
        | "review-java-tls-workloads"
        | "bind-java-tls-certificates"
        | "verify-occurrence-certificates"
        | "observe-occurrence-openpgp"
        | "observe-occurrence-gnupg-ownertrust"
        | "compare-occurrence-gnupg-ownertrust"
        | "get-gnupg-ownertrust-comparison"
        | "list-gnupg-ownertrust-comparisons"
        | "get-gnupg-ownertrust"
        | "review-gnupg-keyrings"
        | "compare-gnupg-keyrings"
        | "export-openpgp-pair-source"
        | "from-openpgp-workload-review"
        | "compare-openpgp-workload-reviews"
        | "from-openpgp-workload-comparison"
        | "compare-occurrence-openpgp"
        | "observe-occurrence-ssh"
        | "observe-occurrence-keepass"
        | "compare-occurrence-keepass"
        | "review-keepass-workloads"
        | "compare-keepass-workload-reviews"
        | "export-keepass-source"
        | "compare-occurrence-ssh"
        | "review-ssh-config-known-hosts"
        | "review-ssh-config-certificates"
        | "review-ssh-config-authorized-keys"
        | "review-ssh-config-server-key-policy"
        | "compare-ssh-config-known-hosts"
        | "compare-ssh-config-authorized-keys"
        | "review-ssh-workloads"
        | "from-ssh-workload-review"
        | "export-ssh-source"
        | "export-ssh-pair-source"
        | "observe-occurrence-npm-lineage"
        | "observe-occurrence-kubeconfig-lineage"
        | "observe-occurrence-maven-lineage"
        | "observe-occurrence-pip-tls-lineage"
        | "observe-occurrence-java-tls-lineage"
        | "observe-occurrence-ssh-config-lineage"
        | "observe-occurrence-aws-profile-lineage"
        | "observe-occurrence-gnupg-lineage"
        | "observe-occurrence-gradle-lineage"
        | "observe-occurrence-cargo-registry-lineage"
        | "observe-occurrence-git-credential-lineage"
        | "observe-occurrence-ansible-vault-lineage"
        | "observe-occurrence-apache-auth-lineage"
        | "observe-occurrence-apache-tls-lineage"
        | "observe-occurrence-nginx-tls-lineage"
        | "observe-occurrence-openvpn-lineage"
        | "observe-occurrence-networkmanager-lineage"
        | "observe-occurrence-postgres-tls-lineage"
        | "observe-occurrence-postgres-service-lineage"
        | "observe-occurrence-google-external-account-lineage"
        | "observe-occurrence-compose-lineage"
        | "observe-occurrence-systemd-lineage"
        | "export-format-lineage-source"
        | "export-reuse-source"
        | "review-npm-workloads"
        | "review-kubeconfig-workloads"
        | "review-maven-workloads"
        | "review-pip-tls-workloads"
        | "review-nginx-proxy-tls-workloads"
        | "review-aws-profile-workloads"
        | "review-gradle-workloads"
        | "review-cargo-registry-workloads"
        | "review-git-credential-workloads"
        | "review-openvpn-workloads"
        | "review-networkmanager-workloads"
        | "review-compose-workloads"
        | "review-ansible-vault-workloads"
        | "review-ssh-config-workloads"
        | "review-apache-auth-workloads"
        | "review-google-external-account-workloads"
        | "compare-google-external-account-workloads"
        | "review-systemd-workloads"
        | verified_format::file_lineage::NPM_WORKER
        | verified_format::file_lineage::KUBECONFIG_WORKER
        | verified_format::file_lineage::MAVEN_WORKER
        | verified_format::file_lineage::PIP_TLS_WORKER
        | verified_format::file_lineage::JAVA_TLS_WORKER
        | verified_format::file_lineage::SSH_CONFIG_WORKER
        | verified_format::file_lineage::AWS_PROFILE_WORKER
        | verified_format::file_lineage::GNUPG_WORKER
        | verified_format::file_lineage::GRADLE_WORKER
        | verified_format::file_lineage::CARGO_REGISTRY_WORKER
        | verified_format::file_lineage::GIT_CREDENTIAL_WORKER
        | verified_format::file_lineage::ANSIBLE_VAULT_WORKER
        | verified_format::file_lineage::APACHE_AUTH_WORKER
        | verified_format::file_lineage::APACHE_TLS_WORKER
        | verified_format::file_lineage::NGINX_TLS_WORKER
        | verified_format::file_lineage::OPENVPN_WORKER
        | verified_format::file_lineage::NETWORKMANAGER_WORKER
        | verified_format::file_lineage::POSTGRES_TLS_WORKER
        | verified_format::file_lineage::POSTGRES_SERVICE_WORKER
        | verified_format::file_lineage::GOOGLE_EXTERNAL_ACCOUNT_WORKER
        | verified_format::file_lineage::COMPOSE_WORKER
        | verified_format::file_lineage::SYSTEMD_WORKER
        | verified_format::ssh::WORKER
        | verified_format::ssh::COMPARISON_WORKER
        | verified_format::keepass::APPROVAL_WORKER
        | verified_format::keepass::comparison::WORKER
        | verified_format::kubernetes::WORKER
        | verified_format::kubernetes::COMPARISON_WORKER
        | verified_format::openpgp::WORKER
        | verified_format::openpgp::COMPARISON_WORKER
        | verified_format::openpgp::ownertrust::WORKER
        | verified_format::openpgp::ownertrust::COMPARISON_WORKER
        | verified_format::pki::WORKER
        | verified_format::reuse::WORKER
        | verified_format::WORKER
        | verified_format::pending::BATCH_WORKER
        | verified_format::pending::capture::WORKER
        | verified_format::pending::capture::METADATA_WORKER
        | verified_format::pending::capture_partitions::METADATA_RESUME_WORKER
        | verified_format::pending::capture_partitions::location_comparison::WORKER
        | verified_format::pending::WORKER),
    ) = cmd.to_str()
    {
        use verified_format::file_lineage::{self, Kind};
        let output = match operation {
            file_lineage::NPM_WORKER => file_lineage::worker(args, Kind::Npm),
            file_lineage::KUBECONFIG_WORKER => file_lineage::worker(args, Kind::Kubeconfig),
            file_lineage::MAVEN_WORKER => file_lineage::worker(args, Kind::Maven),
            file_lineage::PIP_TLS_WORKER => file_lineage::worker(args, Kind::PipTls),
            file_lineage::JAVA_TLS_WORKER => file_lineage::worker(args, Kind::JavaTls),
            file_lineage::SSH_CONFIG_WORKER => file_lineage::worker(args, Kind::SshConfig),
            file_lineage::AWS_PROFILE_WORKER => file_lineage::worker(args, Kind::AwsProfile),
            file_lineage::GNUPG_WORKER => file_lineage::worker(args, Kind::GnuPg),
            file_lineage::GRADLE_WORKER => file_lineage::worker(args, Kind::Gradle),
            file_lineage::CARGO_REGISTRY_WORKER => file_lineage::worker(args, Kind::CargoRegistry),
            file_lineage::GIT_CREDENTIAL_WORKER => file_lineage::worker(args, Kind::GitCredential),
            file_lineage::ANSIBLE_VAULT_WORKER => file_lineage::worker(args, Kind::AnsibleVault),
            file_lineage::APACHE_AUTH_WORKER => file_lineage::worker(args, Kind::ApacheAuth),
            file_lineage::APACHE_TLS_WORKER => file_lineage::worker(args, Kind::ApacheTls),
            file_lineage::NGINX_TLS_WORKER => file_lineage::worker(args, Kind::NginxTls),
            file_lineage::OPENVPN_WORKER => file_lineage::worker(args, Kind::OpenVpn),
            file_lineage::NETWORKMANAGER_WORKER => file_lineage::worker(args, Kind::NetworkManager),
            file_lineage::POSTGRES_TLS_WORKER => file_lineage::worker(args, Kind::PostgresTls),
            file_lineage::POSTGRES_SERVICE_WORKER => {
                file_lineage::worker(args, Kind::PostgresService)
            }
            file_lineage::GOOGLE_EXTERNAL_ACCOUNT_WORKER => {
                file_lineage::worker(args, Kind::GoogleExternalAccount)
            }
            file_lineage::COMPOSE_WORKER => file_lineage::worker(args, Kind::Compose),
            file_lineage::SYSTEMD_WORKER => file_lineage::worker(args, Kind::Systemd),
            verified_format::WORKER => match verified_format::worker(args) {
                Ok(report) => Some(report),
                Err(ds_isolation::GuardError::LocalReadDenied) => {
                    return output_line(
                        format_args!("{}", verified_format::SOURCE_ACCESS_REFUSAL),
                        1,
                    );
                }
                Err(_) => None,
            },
            verified_format::reuse::WORKER => verified_format::reuse::worker(args),
            verified_format::pki::WORKER => verified_format::pki::worker(args),
            verified_format::openpgp::WORKER => verified_format::openpgp::worker(args, false),
            verified_format::openpgp::COMPARISON_WORKER => {
                verified_format::openpgp::worker(args, true)
            }
            verified_format::openpgp::ownertrust::WORKER => {
                verified_format::openpgp::ownertrust::worker(args)
            }
            verified_format::openpgp::ownertrust::COMPARISON_WORKER => {
                verified_format::openpgp::ownertrust::comparison_worker(args)
            }
            verified_format::ssh::WORKER => verified_format::ssh::worker(args, false),
            verified_format::ssh::COMPARISON_WORKER => verified_format::ssh::worker(args, true),
            verified_format::keepass::APPROVAL_WORKER => verified_format::keepass::approve(args),
            verified_format::keepass::comparison::WORKER => {
                verified_format::keepass::comparison::approve(args)
            }
            verified_format::kubernetes::WORKER => verified_format::kubernetes::worker(args),
            verified_format::kubernetes::COMPARISON_WORKER => {
                verified_format::kubernetes::comparison_worker(args)
            }
            verified_format::pending::WORKER => verified_format::pending::worker(args),
            verified_format::pending::BATCH_WORKER => verified_format::pending::batch_worker(args),
            verified_format::pending::capture::WORKER => {
                verified_format::pending::capture::worker(args, false)
            }
            verified_format::pending::capture::METADATA_WORKER => {
                verified_format::pending::capture::worker(args, true)
            }
            verified_format::pending::capture_partitions::METADATA_RESUME_WORKER => {
                verified_format::pending::capture_partitions::metadata_resume_worker(args)
            }
            verified_format::pending::capture_partitions::location_comparison::WORKER => {
                verified_format::pending::capture_partitions::location_comparison::worker(args)
            }
            "observe-occurrence-formats" => match verified_format::observe_occurrences(args) {
                Ok(value) => Some(value.to_string()),
                Err(reason) => {
                    let _ = writeln!(
                        io::stderr().lock(),
                        "{}",
                        serde_json::json!({
                            "error":"verified_format_refused", "reason":reason,
                        })
                    );
                    return ExitCode::FAILURE;
                }
            },
            "observe-occurrence-kubernetes" => verified_format::kubernetes::observe(args),
            "compare-occurrence-kubernetes" => verified_format::kubernetes::compare(args),
            "list-occurrence-formats" => {
                verified_format::list_occurrence_formats(args).map(|value| value.to_string())
            }
            "review-occurrence-formats" => {
                verified_format::review_occurrence_formats(args).map(|value| value.to_string())
            }
            "from-occurrence-format-review" => {
                verified_format::from_occurrence_format_review(args).map(|value| value.to_string())
            }
            "export-occurrence-formats" => verified_format::export_occurrence_formats(args),
            "export-occurrence-format-page" => verified_format::export_occurrence_format_page(args),
            "occurrence-format-history" => verified_format::occurrence_format_history(args),
            "compare-occurrence-formats" => verified_format::compare_occurrence_formats(args),
            "from-occurrence-format-comparison" => {
                verified_format::from_occurrence_format_comparison(args)
            }
            "export-occurrence-eligibility" => verified_format::export_occurrence_eligibility(args),
            "capture-format-impact" => verified_format::capture_format_impact(args),
            verified_format::pending::coverage::COMMAND => {
                verified_format::pending::coverage::run(args)
            }
            "from-capture-format-impact" => verified_format::from_capture_format_impact(args),
            "from-capture-format-impact-set" => {
                verified_format::from_capture_format_impact_set(args)
            }
            "compare-capture-format-impact" => {
                verified_format::capture_impact_comparison(args, false)
            }
            "from-capture-format-impact-comparison" => {
                verified_format::capture_impact_comparison(args, true)
            }
            "compare-occurrence-credentials" => verified_format::reuse::compare(args),
            "compare-occurrence-certificates" => verified_format::pki::compare(args),
            "review-java-tls-certificates" => verified_format::pki::review_java_tls(args),
            "review-postgres-tls-certificates" => verified_format::pki::review_postgres_tls(args),
            "review-apache-tls-certificate" => verified_format::pki::review_apache_tls(args),
            "compare-catalog-apache-tls-certificates"
            | "compare-catalog-nginx-tls-certificates" => {
                verified_format::pki::compare_catalog_tls(operation, args)
            }
            "review-systemd-certificates"
            | "review-nginx-tls-certificates"
            | "review-nginx-trust-bundle"
            | "review-nginx-crls"
            | "review-apache-crls" => {
                verified_format::pki::review_file_certificates(operation, args)
            }
            "review-java-tls-workloads" => verified_format::pki::review_java_tls_workloads(args),
            "bind-java-tls-certificates" => verified_format::pki::bind_java_tls(args),
            "observe-occurrence-openpgp" => verified_format::openpgp::observe(args),
            "observe-occurrence-gnupg-ownertrust" => {
                verified_format::openpgp::ownertrust::observe(args)
            }
            "compare-occurrence-gnupg-ownertrust" => {
                verified_format::openpgp::ownertrust::compare(args)
            }
            "get-gnupg-ownertrust-comparison" => {
                verified_format::openpgp::ownertrust::get_comparison(args)
            }
            "list-gnupg-ownertrust-comparisons" => {
                verified_format::openpgp::ownertrust::list_comparisons(args)
            }
            "get-gnupg-ownertrust" => verified_format::openpgp::ownertrust::get(args),
            "review-gnupg-keyrings" => verified_format::openpgp::gnupg_keyrings(args, false),
            "compare-gnupg-keyrings" => verified_format::openpgp::gnupg_keyrings(args, true),
            "export-openpgp-pair-source" => verified_format::openpgp::export_pair_source(args),
            "from-openpgp-workload-review" => verified_format::openpgp::from_workload_review(args),
            "compare-openpgp-workload-reviews" => {
                verified_format::openpgp::compare_workloads(args, false)
            }
            "from-openpgp-workload-comparison" => {
                verified_format::openpgp::compare_workloads(args, true)
            }
            "compare-occurrence-openpgp" => verified_format::openpgp::compare(args),
            "observe-occurrence-ssh" => verified_format::ssh::observe(args),
            "observe-occurrence-keepass" => verified_format::keepass::observe(args),
            "compare-occurrence-keepass" => verified_format::keepass::comparison::compare(args),
            "review-keepass-workloads" => verified_format::keepass::review_workloads(args),
            "compare-keepass-workload-reviews" => verified_format::keepass::compare_workloads(args),
            "export-keepass-source" => verified_format::keepass::export_source(args),
            "observe-occurrence-npm-lineage" => file_lineage::observe(args, Kind::Npm),
            "observe-occurrence-kubeconfig-lineage" => {
                file_lineage::observe(args, Kind::Kubeconfig)
            }
            "observe-occurrence-maven-lineage" => file_lineage::observe(args, Kind::Maven),
            "observe-occurrence-pip-tls-lineage" => file_lineage::observe(args, Kind::PipTls),
            "observe-occurrence-java-tls-lineage" => file_lineage::observe(args, Kind::JavaTls),
            "observe-occurrence-ssh-config-lineage" => file_lineage::observe(args, Kind::SshConfig),
            "observe-occurrence-aws-profile-lineage" => {
                file_lineage::observe(args, Kind::AwsProfile)
            }
            "observe-occurrence-gnupg-lineage" => file_lineage::observe(args, Kind::GnuPg),
            "observe-occurrence-gradle-lineage" => file_lineage::observe(args, Kind::Gradle),
            "observe-occurrence-cargo-registry-lineage" => {
                file_lineage::observe(args, Kind::CargoRegistry)
            }
            "observe-occurrence-git-credential-lineage" => {
                file_lineage::observe(args, Kind::GitCredential)
            }
            "observe-occurrence-ansible-vault-lineage" => {
                file_lineage::observe(args, Kind::AnsibleVault)
            }
            "observe-occurrence-apache-auth-lineage" => {
                file_lineage::observe(args, Kind::ApacheAuth)
            }
            "observe-occurrence-apache-tls-lineage" => file_lineage::observe(args, Kind::ApacheTls),
            "observe-occurrence-nginx-tls-lineage" => file_lineage::observe(args, Kind::NginxTls),
            "observe-occurrence-openvpn-lineage" => file_lineage::observe(args, Kind::OpenVpn),
            "observe-occurrence-networkmanager-lineage" => {
                file_lineage::observe(args, Kind::NetworkManager)
            }
            "observe-occurrence-postgres-tls-lineage" => {
                file_lineage::observe(args, Kind::PostgresTls)
            }
            "observe-occurrence-postgres-service-lineage" => {
                file_lineage::observe(args, Kind::PostgresService)
            }
            "observe-occurrence-google-external-account-lineage" => {
                file_lineage::observe(args, Kind::GoogleExternalAccount)
            }
            "observe-occurrence-compose-lineage" => file_lineage::observe(args, Kind::Compose),
            "observe-occurrence-systemd-lineage" => file_lineage::observe(args, Kind::Systemd),
            "export-format-lineage-source" => file_lineage::export_source(args),
            "export-reuse-source" => verified_format::reuse::export_source(args),
            "review-npm-workloads" => file_lineage::review_workloads(args, Kind::Npm),
            "review-kubeconfig-workloads" => file_lineage::review_workloads(args, Kind::Kubeconfig),
            "review-maven-workloads" => file_lineage::review_workloads(args, Kind::Maven),
            "review-gradle-workloads" => file_lineage::review_workloads(args, Kind::Gradle),
            "review-cargo-registry-workloads" => {
                file_lineage::review_workloads(args, Kind::CargoRegistry)
            }
            "review-git-credential-workloads" => {
                file_lineage::review_workloads(args, Kind::GitCredential)
            }
            "review-openvpn-workloads" => file_lineage::review_workloads(args, Kind::OpenVpn),
            "review-networkmanager-workloads" => {
                file_lineage::review_workloads(args, Kind::NetworkManager)
            }
            "review-compose-workloads" => file_lineage::review_workloads(args, Kind::Compose),
            "review-ansible-vault-workloads" => {
                file_lineage::review_workloads(args, Kind::AnsibleVault)
            }
            "review-ssh-config-workloads" => file_lineage::review_workloads(args, Kind::SshConfig),
            "review-apache-auth-workloads" => {
                file_lineage::review_workloads(args, Kind::ApacheAuth)
            }
            "review-google-external-account-workloads" => {
                file_lineage::review_workloads(args, Kind::GoogleExternalAccount)
            }
            "compare-google-external-account-workloads" => {
                file_lineage::compare_google_external_account_workloads(args)
            }
            "review-systemd-workloads" => file_lineage::review_workloads(args, Kind::Systemd),
            "review-pip-tls-workloads" => file_lineage::review_workloads(args, Kind::PipTls),
            "review-nginx-proxy-tls-workloads" => {
                file_lineage::review_workloads(args, Kind::NginxTls)
            }
            "review-aws-profile-workloads" => {
                file_lineage::review_workloads(args, Kind::AwsProfile)
            }
            "compare-occurrence-ssh" => verified_format::ssh::compare(args),
            "review-ssh-workloads" => verified_format::ssh::review_workloads(args),
            "from-ssh-workload-review" => verified_format::ssh::from_workload_review(args),
            "export-ssh-source" => verified_format::ssh::export_source(args),
            "export-ssh-pair-source" => verified_format::ssh::export_pair_source(args),
            "review-ssh-config-known-hosts" => {
                use verified_format::ssh::{configuration, Configuration};
                configuration(
                    args,
                    Configuration::Review(ds_domain::ssh::configuration::Kind::KnownHosts),
                )
            }
            "review-ssh-config-certificates" => {
                use verified_format::ssh::{configuration, Configuration};
                configuration(
                    args,
                    Configuration::Review(ds_domain::ssh::configuration::Kind::Certificates),
                )
            }
            "review-ssh-config-authorized-keys" => {
                use verified_format::ssh::{configuration, Configuration};
                configuration(
                    args,
                    Configuration::Review(ds_domain::ssh::configuration::Kind::AuthorizedKeys),
                )
            }
            "review-ssh-config-server-key-policy" => {
                use verified_format::ssh::{configuration, Configuration};
                configuration(
                    args,
                    Configuration::Review(ds_domain::ssh::configuration::Kind::ServerKeyPolicy),
                )
            }
            "compare-ssh-config-known-hosts" | "compare-ssh-config-authorized-keys" => {
                use ds_domain::ssh::configuration::comparison::ComparisonKind;
                use verified_format::ssh::{configuration, Configuration};
                let kind = if operation == "compare-ssh-config-authorized-keys" {
                    ComparisonKind::AuthorizedKeys
                } else {
                    ComparisonKind::KnownHosts
                };
                configuration(args, Configuration::Compare(kind))
            }
            "review-x509-workloads" => verified_format::pki::review_workloads(args),
            "compare-x509-revocations" | "from-x509-revocation-comparison" => {
                verified_format::pki::compare_proofs(
                    args,
                    operation == "from-x509-revocation-comparison",
                    verified_format::pki::ProofComparison::Revocation,
                )
            }
            "compare-x509-workload-reviews" | "from-x509-workload-comparison" => {
                verified_format::pki::compare_proofs(
                    args,
                    operation == "from-x509-workload-comparison",
                    verified_format::pki::ProofComparison::VerifiedPath,
                )
            }
            "compare-postgres-client-certificate-reviews"
            | "from-postgres-client-certificate-comparison" => {
                verified_format::pki::compare_proofs(
                    args,
                    operation == "from-postgres-client-certificate-comparison",
                    verified_format::pki::ProofComparison::PostgresClient,
                )
            }
            "compare-apache-tls-certificate-reviews" | "from-apache-tls-certificate-comparison" => {
                verified_format::pki::compare_proofs(
                    args,
                    operation == "from-apache-tls-certificate-comparison",
                    verified_format::pki::ProofComparison::ApacheTls,
                )
            }
            "compare-nginx-tls-certificate-reviews" | "from-nginx-tls-certificate-comparison" => {
                verified_format::pki::compare_proofs(
                    args,
                    operation == "from-nginx-tls-certificate-comparison",
                    verified_format::pki::ProofComparison::NginxTls,
                )
            }
            "compare-java-tls-workload-reviews" | "from-java-tls-workload-comparison" => {
                verified_format::pki::compare_proofs(
                    args,
                    operation == "from-java-tls-workload-comparison",
                    verified_format::pki::ProofComparison::JavaTls,
                )
            }
            "export-x509-source" => verified_format::pki::export_source(args),
            "compare-occurrence-x509-request" => verified_format::pki::compare_request(args),
            "observe-occurrence-certificates" | "verify-occurrence-certificates" => {
                verified_format::pki::observe(args, operation == "verify-occurrence-certificates")
            }
            _ => verified_format::observe(args, operation == "observe-identity-formats")
                .map(|value| value.to_string()),
        };
        let Some(output) = output else {
            return error("verified_format_refused");
        };
        return output_line(format_args!("{output}"), 0);
    }
    if cmd == "--help" && args.next().is_none() {
        return output_line(format_args!(
            "Experimental offline security asset CLI. Select authorized local sources explicitly.
  doctor
  doctor --catalog ABS_DIR KEY_DIR DOMAIN
  profiles [--profile-registry VERSION]
  synthetic-format  (anonymous stdin pipe, up to 8192 bytes)
  synthetic-format-file PATH [--snapshot RFC3339]  (one explicit local synthetic file, up to 8192 bytes)
  synthetic-format-files RFC3339 [--with-profiles] -- PATH...
  synthetic-format-tree RFC3339 [--with-profiles] [--with-headers] [--after-sample OFFSET]
      [--skip-unsupported] [--max-entries N] -- DIRECTORY
    Both accept --profile-registry VERSION to select filename observations by registry version.
  synthetic-formats RFC3339 overview|catalog|find|find-evidence|credential-coverage|lineage|snapshot [QUERY_ARGS...]  (JSON header line, then sample bytes)
  from-format-snapshot overview|catalog|find|find-evidence|credential-coverage|lineage [QUERY_ARGS...]
  bind-format-references  (format snapshot line then declaration array on anonymous stdin)
  synthetic-systemd-lineage RFC3339 [--match-credential-ids] [--include-environment-files] UNIT... -- [TARGET_FILE...]  (anonymous stdout)
  synthetic-compose-lineage RFC3339 [--include-build-files|--include-secret-mounts] [--include-environment-files] [--include-configs] MANIFEST -- [FILE...]  (anonymous stdout)
  synthetic-npm-lineage RFC3339 [--base ABS_DIR] CONFIG -- [FILE...]  (anonymous stdout)
  synthetic-kubeconfig-lineage RFC3339 CONFIG -- [FILE...]  (anonymous stdout)
  synthetic-maven-lineage RFC3339 [--base ABS_DIR] CONFIG -- [FILE...]  (anonymous stdout)
  observe-occurrence-maven-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--base ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
  synthetic-pip-tls-lineage RFC3339 [--base ABS_DIR] CONFIG -- [FILE...]  (anonymous stdout)
  observe-occurrence-pip-tls-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--base ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
  synthetic-java-tls-lineage RFC3339 [--base ABS_DIR] CONFIG -- [FILE...]  (anonymous stdout)
  observe-occurrence-java-tls-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--base ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
    CONFIG is a Java argument file or a Java-style properties file.
  synthetic-ssh-config-lineage RFC3339 [--base ABS_DIR] CONFIG -- [FILE...]  (anonymous stdout)
  observe-occurrence-ssh-config-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--with-headers] [--base ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
  synthetic-aws-profile-lineage RFC3339 FIRST -- [FILE...]  (anonymous stdout)
  observe-occurrence-aws-profile-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 -- OCC PATH [OCC PATH ...]  (anonymous stdout)
  synthetic-gnupg-lineage RFC3339 [--home ABS_DIR] CONFIG -- [FILE...]  (anonymous stdout)
  synthetic-gradle-lineage RFC3339 [--base ABS_DIR] CONFIG -- [FILE...]  (anonymous stdout)
  observe-occurrence-gradle-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--base ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
  synthetic-cargo-registry-lineage RFC3339 MANIFEST -- [CREDENTIAL_FILE ...]  (anonymous stdout)
  observe-occurrence-cargo-registry-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 -- MANIFEST_OCC MANIFEST [OCC PATH ...]  (anonymous stdout)
    Inspect the result with from-format-lineage cargo-registry-coverage.
  synthetic-git-credential-lineage RFC3339 [--base ABS_DIR] CONFIG -- [STORE_FILE ...]  (anonymous stdout)
  observe-occurrence-git-credential-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--base ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
    Inspect the result with from-format-lineage git-credential-coverage.
  synthetic-ansible-vault-lineage RFC3339 [--base ABS_DIR] CONFIG -- [FILE ...]  (anonymous stdout)
  observe-occurrence-ansible-vault-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--base ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
    Inspect the result with from-format-lineage ansible-vault-coverage.
  synthetic-apache-auth-lineage RFC3339 [--base ABS_DIR] CONFIG -- [VERIFIER_FILE ...]  (anonymous stdout)
  observe-occurrence-apache-auth-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--base ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
    Inspect the result with from-format-lineage apache-auth-coverage.
  synthetic-apache-tls-lineage RFC3339 [--base ABS_DIR] CONFIG -- [TLS_FILE ...]  (anonymous stdout)
  observe-occurrence-apache-tls-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--base ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
    Inspect the result with from-format-lineage apache-tls-coverage.
  synthetic-nginx-tls-lineage RFC3339 [--base ABS_DIR] CONFIG -- [TLS_FILE ...]  (anonymous stdout)
  observe-occurrence-nginx-tls-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--with-headers] [--base ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
    Inspect the result with from-format-lineage nginx-tls-coverage.
  synthetic-openvpn-lineage RFC3339 [--base ABS_DIR] CONFIG -- [SELECTED_FILE ...]  (anonymous stdout)
  observe-occurrence-openvpn-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--base ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
    Inspect the result with from-format-lineage openvpn-coverage.
  synthetic-networkmanager-lineage RFC3339 PROFILE -- [SELECTED_FILE ...]  (anonymous stdout)
  observe-occurrence-networkmanager-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 -- PROFILE_OCC PROFILE [OCC PATH ...]  (anonymous stdout)
    Inspect the result with from-format-lineage networkmanager-coverage.
  synthetic-postgres-tls-lineage RFC3339 [--base ABS_DATA_DIR] CONFIG -- [TLS_FILE ...]  (anonymous stdout)
  observe-occurrence-postgres-tls-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--base ABS_DATA_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
    Inspect the result with from-format-lineage postgres-tls-coverage.
  synthetic-postgres-service-lineage RFC3339 [--base ABS_CWD] CONFIG -- [FILE ...]  (anonymous stdout)
  observe-occurrence-postgres-service-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--base ABS_CWD] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
    Inspect the result with from-format-lineage postgres-service-coverage.
  synthetic-google-external-account-lineage RFC3339 [--base ABS_CWD] CONFIG -- [TOKEN_FILE ...]  (anonymous stdout)
  observe-occurrence-google-external-account-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--base ABS_CWD] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
    Inspect the result with from-format-lineage google-external-account-coverage.
  observe-occurrence-compose-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 -- MANIFEST_OCC MANIFEST [OCC PATH ...]  (anonymous stdout)
  observe-occurrence-systemd-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--match-credential-ids]
    -- UNIT_OCC UNIT [OCC UNIT ...] -- [OCC TARGET_FILE ...]  (anonymous stdout)
  observe-occurrence-gnupg-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--home ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
  compare-aws-profile-lineages  (earlier report, later report and profile alignment on anonymous stdin)
  from-aws-profile-comparison [report|QUERY] [QUERY_ARGS...]
  observe-occurrence-kubeconfig-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
  observe-occurrence-npm-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 [--base ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]  (anonymous stdout)
  compare-compose-lineages changes|snapshot  (anonymous stdin, earlier report, later report and alignment)
  from-compose-lineage-comparison changes|earlier|later
  compare-networkmanager-lineages changes|snapshot  (anonymous stdin, earlier report, later report and alignment)
  from-networkmanager-lineage-comparison changes|earlier|later
  put-networkmanager-lineage-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdin)
  get-networkmanager-lineage-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdout)
  list-networkmanager-lineage-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-compose-lineage-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdin)
  get-compose-lineage-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdout)
  list-compose-lineage-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  compare-systemd-lineages changes|snapshot  (two report lines and numeric alignment on anonymous stdin)
  from-systemd-lineage-comparison changes|earlier|later
  put-systemd-lineage-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdin)
  get-systemd-lineage-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdout)
  list-systemd-lineage-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  from-format-lineage QUERY [QUERY_ARGS...]
    snapshot exports the base format report. systemd-coverage, compose-coverage, npm-coverage, kubeconfig-coverage and maven-coverage show static references.
    impact-evidence LABEL --as-of RFC3339 [--known-at RFC3339] traces declared workload references.
    compare-evidence-impact LABEL --from RFC3339 --to RFC3339 [--known-at RFC3339]
      compares declared references in the same capture at a common knowledge cutoff.
    find-evidence LABEL [SECOND_LABEL] selects samples carrying the supplied labels in the same recorded sample.
    credential-coverage LABEL reports which samples could be assessed by a credential evidence rule.
  export-format-lineage-source ABS_DIR KEY_DIR domain.synthetic REPORT POSTGRES_SCAN  (anonymous stdout)
  from-format-lineage-source QUERY [QUERY_ARGS...]  (anonymous stdin)
  review-npm-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-npm-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-kubeconfig-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-kubeconfig-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-maven-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-maven-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-pip-tls-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-pip-tls-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-nginx-proxy-tls-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-nginx-proxy-tls-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-aws-profile-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-aws-profile-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-gradle-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-gradle-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-cargo-registry-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-cargo-registry-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-git-credential-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-git-credential-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-openvpn-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-openvpn-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-networkmanager-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-networkmanager-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-compose-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-compose-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-ansible-vault-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-ansible-vault-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-ssh-config-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-ssh-config-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-apache-auth-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-apache-auth-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-google-external-account-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  compare-google-external-account-workloads ABS_DIR KEY_DIR domain.synthetic [--snapshot]  (comparison request on anonymous stdin)
  from-google-external-account-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-systemd-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-systemd-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  compare-pip-tls-workload-reviews [--snapshot]  (two reviews and workload alignment on anonymous stdin)
  from-pip-tls-workload-comparison [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  compare-gradle-workload-reviews [report|--snapshot]  (earlier review, later review and alignment on anonymous stdin)
  from-gradle-workload-comparison [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  compare-cargo-registry-workload-reviews [report|--snapshot]  (earlier review, later review and alignment on anonymous stdin)
  from-cargo-registry-workload-comparison [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  compare-google-external-account-workload-reviews [report|--snapshot]  (earlier review, later review and alignment on anonymous stdin)
  from-google-external-account-workload-comparison [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  synthetic-formats-between EARLIER_AT EARLIER_PATH LATER_AT LATER_PATH changes|snapshot
  compare-format-snapshots EARLIER_POSITION LATER_POSITION [--allow-different-rules] changes|snapshot  (two report lines on anonymous stdin)
  from-format-comparison changes
  synthetic-pki RFC3339 inventory|snapshot|QUERY [QUERY_ARGS...]
  synthetic-pki-file RFC3339 PATH inventory|snapshot|QUERY [QUERY_ARGS...]
  observe-occurrence-certificates ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 inventory|snapshot [--bundle-page START] -- OCC PATH ...
    For a paged certificate-only PEM bundle, supply one occurrence and start at block 0, 12, 24, ...
  review-java-tls-certificates ABS_DIR KEY_DIR domain.synthetic LINEAGE_REPORT INVENTORY_REPORT inventory|snapshot
  bind-java-tls-certificates inventory|snapshot  (anonymous stdin, recorded Java lineage then recorded X.509 inventory)
  review-postgres-tls-certificates ABS_DIR KEY_DIR domain.synthetic CONFIG_REPORT CERT_REPORT report|snapshot
    Uses a recorded server configuration or a recorded libpq client service configuration.
  from-postgres-tls-certificate-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-apache-tls-certificate ABS_DIR KEY_DIR domain.synthetic CONFIG_REPORT CERT_REPORT DECLARATION report|snapshot
    The snapshot mode requires anonymous stdout.
  from-apache-tls-certificate-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  compare-apache-tls-certificate-reviews [--snapshot] (recorded X.509 comparison and two Apache reviews on anonymous stdin)
  compare-catalog-apache-tls-certificates ABS_DIR KEY_DIR domain.synthetic [--snapshot] (report IDs and declaration positions on anonymous stdin)
  from-apache-tls-certificate-comparison (anonymous stdin)
  review-systemd-certificates ABS_DIR KEY_DIR domain.synthetic LINEAGE_REPORT [--snapshot]  (anonymous stdin)
  from-systemd-certificate-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-nginx-tls-certificates ABS_DIR KEY_DIR domain.synthetic LINEAGE_REPORT [--snapshot]  (anonymous stdin)
  from-nginx-tls-certificate-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-nginx-trust-bundle ABS_DIR KEY_DIR domain.synthetic LINEAGE_REPORT [--snapshot]  (anonymous stdin)
  from-nginx-trust-bundle-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-nginx-crls ABS_DIR KEY_DIR domain.synthetic LINEAGE_REPORT [--snapshot]  (anonymous stdin)
  from-nginx-crl-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  review-apache-crls ABS_DIR KEY_DIR domain.synthetic LINEAGE_REPORT [--snapshot]  (anonymous stdin)
  from-apache-crl-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  compare-nginx-tls-certificate-reviews [--snapshot]  (recorded X.509 comparison, two NGINX reviews and an alignment on anonymous stdin)
  compare-catalog-nginx-tls-certificates ABS_DIR KEY_DIR domain.synthetic [--snapshot]  (report IDs and alignment on anonymous stdin)
  from-nginx-tls-certificate-comparison  (anonymous stdin)
  review-java-tls-workloads ABS_DIR KEY_DIR domain.synthetic X509_RUN [--snapshot]  (request JSON on anonymous stdin)
  from-java-tls-workload-review report | lineage NODE | impact NODE  (anonymous stdin)
  compare-java-tls-workload-reviews [--snapshot]  (four records on anonymous stdin)
  from-java-tls-workload-comparison  (anonymous stdin)
  verify-occurrence-certificates ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 report|snapshot [--allow-pkcs8-envelope] -- OCC PATH ... [-- CRL_OCC CRL_PATH ...]
  compare-occurrence-certificates ABS_DIR KEY_DIR domain.synthetic EARLIER_RUN RFC3339 LATER_RUN RFC3339 comparison|snapshot [--bundle-pages EARLIER_START LATER_START] -- OCC PATH ... -- OCC PATH ...
    Verification policy line and any DER CRLs on anonymous stdin.
  synthetic-pki-between EARLIER_AT EARLIER_PATH LATER_AT LATER_PATH comparison|snapshot|QUERY [QUERY_ARGS...]
  synthetic-pki-request RFC3339 REQUEST CERTIFICATE report|snapshot|QUERY [QUERY_ARGS...]
  compare-occurrence-x509-request ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 report|snapshot|archive ARCHIVE_ID -- REQUEST_OCC REQUEST_PATH CERT_OCC CERT_PATH
  get-x509-request-comparison ABS_DIR KEY_DIR domain.synthetic ARCHIVE_ID  (verified comparison on anonymous stdout)
  export-x509-request-comparison-source ABS_DIR KEY_DIR domain.synthetic ARCHIVE_ID SCAN_NUMBER  (bound PostgreSQL transfer on anonymous stdout)
  from-x509-request-comparison report|QUERY [QUERY_ARGS...]
  synthetic-pki-context RFC3339 snapshot|QUERY [QUERY_ARGS...]  (JSON header line, then public bundle)
  synthetic-pki-verify RFC3339 report|snapshot|revocation|QUERY [QUERY_ARGS...]
      JSON trust policy with a server name or client URI and optional declarations,
      then a public bundle and any DER CRLs on an anonymous pipe.
  from-x509-snapshot inventory|revocation|QUERY [QUERY_ARGS...]
  review-x509-workloads ABS_DIR KEY_DIR domain.synthetic X509_RUN report|snapshot [--references-through N] [--known-at RFC3339]
  export-x509-source ABS_DIR KEY_DIR domain.synthetic X509_RUN SCAN_NUMBER
  from-x509-workload-review report|QUERY [QUERY_ARGS...]
  from-x509-workload-review expiry RFC3339 [--within-days N]
  from-x509-bundle-expiry RFC3339 [--within-days N]
  compare-x509-workload-reviews [--snapshot]
  from-x509-workload-comparison
  compare-x509-revocations [--snapshot]
  from-x509-revocation-comparison
  compare-postgres-client-certificate-reviews [--snapshot]  (four JSON records on anonymous stdin)
  from-postgres-client-certificate-comparison  (anonymous stdin)
  from-x509-comparison comparison|QUERY [QUERY_ARGS...]
  synthetic-ssh RFC3339 public|authorized-keys|known-hosts|certificates inventory|snapshot|QUERY [QUERY_ARGS...]
  synthetic-ssh-file RFC3339 public|authorized-keys|known-hosts|certificates PATH QUERY [QUERY_ARGS...]
  observe-occurrence-ssh ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 public|authorized-keys|known-hosts|certificates inventory|snapshot -- OCC PATH ...
  compare-occurrence-ssh ABS_DIR KEY_DIR domain.synthetic EARLIER_RUN EARLIER_AT LATER_RUN LATER_AT COMPARED_AT public|authorized-keys|known-hosts comparison|snapshot -- OCC PATH ... -- OCC PATH ...
  synthetic-ssh-between public|authorized-keys|known-hosts EARLIER_AT EARLIER_PATH LATER_AT LATER_PATH RFC3339 comparison|snapshot|QUERY [QUERY_ARGS...]
  from-ssh-snapshot inventory|comparison|QUERY [QUERY_ARGS...]
  review-ssh-config-known-hosts ABS_DIR KEY_DIR domain.synthetic CONFIG_REPORT SSH_REPORT report|snapshot
  from-ssh-config-known-hosts report|QUERY [QUERY_ARGS...]  (anonymous stdin)
  review-ssh-config-certificates ABS_DIR KEY_DIR domain.synthetic CONFIG_REPORT SSH_REPORT report|snapshot
  from-ssh-config-certificates report|QUERY [QUERY_ARGS...]  (anonymous stdin)
  review-ssh-config-authorized-keys ABS_DIR KEY_DIR domain.synthetic CONFIG_REPORT SSH_REPORT report|snapshot
  from-ssh-config-authorized-keys report|QUERY [QUERY_ARGS...]  (anonymous stdin)
  review-ssh-config-server-key-policy ABS_DIR KEY_DIR domain.synthetic CONFIG_REPORT SSH_REPORT report|snapshot
  from-ssh-config-server-key-policy report|QUERY [QUERY_ARGS...]  (anonymous stdin)
  compare-ssh-config-known-hosts ABS_DIR KEY_DIR domain.synthetic EARLIER_CONFIG LATER_CONFIG SSH_PAIR report|snapshot
  from-ssh-config-known-hosts-comparison report|QUERY [QUERY_ARGS...]  (anonymous stdin)
  compare-ssh-config-authorized-keys ABS_DIR KEY_DIR domain.synthetic EARLIER_CONFIG LATER_CONFIG SSH_PAIR report|snapshot
  from-ssh-config-authorized-keys-comparison report|QUERY [QUERY_ARGS...]  (anonymous stdin)
  review-ssh-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]
    Reads a workload review request on anonymous stdin.
  from-ssh-workload-review  (anonymous stdin pipe)
  export-ssh-source ABS_DIR KEY_DIR domain.synthetic REPORT POSTGRES_SCAN
  export-ssh-pair-source ABS_DIR KEY_DIR domain.synthetic SSH_PAIR EARLIER_POSTGRES_SCAN LATER_POSTGRES_SCAN
  synthetic-openpgp RFC3339 inventory|bindings|snapshot|QUERY [QUERY_ARGS...]  (public OpenPGP packets or Keybox)
  synthetic-openpgp-file RFC3339 PATH inventory|bindings|snapshot|QUERY [QUERY_ARGS...]
  synthetic-openpgp-between EARLIER_AT EARLIER_PATH LATER_AT LATER_PATH RFC3339 comparison|inventory|bindings|snapshot|QUERY [QUERY_ARGS...]
  from-openpgp-snapshot comparison|inventory|bindings|QUERY [QUERY_ARGS...]
  observe-occurrence-openpgp ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 inventory|snapshot -- OCC PATH [OCC PATH...]
  observe-occurrence-openpgp ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 source SCAN_NUMBER -- OCC PATH [OCC PATH...]
  observe-occurrence-openpgp ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 workload-report|workload-snapshot [--as-of RFC3339] [--known-at RFC3339] [--references-through N] -- OCC PATH [OCC PATH...]
  review-gnupg-keyrings ABS_DIR KEY_DIR domain.synthetic CONFIG_REPORT OPENPGP_REPORT report|snapshot
  from-gnupg-keyrings report|QUERY [QUERY_ARGS...]  (anonymous stdin)
  synthetic-gnupg-ownertrust RFC3339 PUBLIC_KEYRING OWNERTRUST_EXPORT report|snapshot|QUERY [QUERY_ARGS...]
  from-gnupg-ownertrust report|QUERY [QUERY_ARGS...]  (anonymous stdin)
  observe-occurrence-gnupg-ownertrust ABS_DIR KEY_DIR domain.synthetic SCAN RFC3339 ARCHIVE -- KEYRING_OCC PATH EXPORT_OCC PATH
  get-gnupg-ownertrust ABS_DIR KEY_DIR domain.synthetic ARCHIVE report|snapshot|source [SCAN_NUMBER]
  synthetic-gnupg-ownertrust-comparison EARLIER_AT LATER_AT COMPARED_AT EARLIER_KEYRING EARLIER_EXPORT LATER_KEYRING LATER_EXPORT report|snapshot|QUERY [QUERY_ARGS...]
  from-gnupg-ownertrust-comparison report|QUERY [QUERY_ARGS...]  (anonymous stdin)
  compare-occurrence-gnupg-ownertrust ABS_DIR KEY_DIR domain.synthetic EARLIER EARLIER_AT LATER LATER_AT COMPARED_AT report|snapshot|save [ARCHIVE] -- KEYRING_OCC PATH EXPORT_OCC PATH -- KEYRING_OCC PATH EXPORT_OCC PATH
  get-gnupg-ownertrust-comparison ABS_DIR KEY_DIR domain.synthetic ARCHIVE report|snapshot|source [EARLIER_SCAN_NUMBER LATER_SCAN_NUMBER]
  list-gnupg-ownertrust-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_ARCHIVE]
  compare-gnupg-keyrings ABS_DIR KEY_DIR domain.synthetic EARLIER_CONFIG LATER_CONFIG OPENPGP_PAIR report|snapshot
  export-openpgp-pair-source ABS_DIR KEY_DIR domain.synthetic OPENPGP_PAIR EARLIER_POSTGRES_SCAN LATER_POSTGRES_SCAN
  from-gnupg-keyring-comparison [--records] report|snapshot|QUERY [QUERY_ARGS...]  (anonymous stdin)
  from-openpgp-workload-review [key KEY_ID | workload SLOT]  (bounded review on anonymous stdin)
  compare-openpgp-workload-reviews [--snapshot]  (recorded key comparison, two reviews and workload alignment on anonymous stdin)
  from-openpgp-workload-comparison  (bounded comparison on anonymous stdin)
  compare-occurrence-openpgp ABS_DIR KEY_DIR domain.synthetic EARLIER_RUN EARLIER_AT LATER_RUN LATER_AT COMPARED_AT comparison|snapshot -- OCC PATH [OCC PATH...] -- OCC PATH [OCC PATH...]
  synthetic-kdbx RFC3339 report|QUERY [QUERY_ARGS...]  (KDBX header on anonymous stdin)
  synthetic-kdbx-file RFC3339 PATH report|QUERY [QUERY_ARGS...]
  synthetic-kdbx-auth-file RFC3339 PATH [--key-file KEY_PATH] report|QUERY [QUERY_ARGS...]
  synthetic-kdbx-inventory-file RFC3339 PATH [--key-file KEY_PATH] inventory|snapshot|QUERY [QUERY_ARGS...]
  synthetic-kdbx3-inventory-file RFC3339 PATH [--key-file KEY_PATH] inventory|snapshot|QUERY [QUERY_ARGS...]
  observe-occurrence-keepass ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 kdbx4|kdbx3 -- VAULT_OCC VAULT [KEY_OCC KEY]
  compare-occurrence-keepass ABS_DIR KEY_DIR domain.synthetic EARLIER_RUN EARLIER_AT LATER_RUN LATER_AT COMPARED_AT [--separate-passwords] -- EARLIER_VAULT_OCC EARLIER_VAULT [EARLIER_KEY_OCC EARLIER_KEY] -- LATER_VAULT_OCC LATER_VAULT [LATER_KEY_OCC LATER_KEY]
    Synthetic password on anonymous stdin and a redacted snapshot on anonymous stdout.
  synthetic-kdbx-between EARLIER_AT EARLIER_PATH LATER_AT LATER_PATH RFC3339 [OPTIONS] comparison|snapshot|QUERY [QUERY_ARGS...]
    Use --key-file PATH for a shared key file or --earlier-key-file PATH and --later-key-file PATH.
    --separate-passwords reads a u16 little-endian byte length and password for each capture in order.
  from-keepass-comparison source|comparison|earlier-snapshot|later-snapshot|QUERY [QUERY_ARGS...]
    Pass exact synthetic password bytes on anonymous stdin. For key-file-only, send an empty pipe.
  from-keepass-snapshot source|inventory|QUERY [QUERY_ARGS...]
  export-keepass-source ABS_DIR KEY_DIR domain.synthetic REPORT POSTGRES_SCAN  (anonymous stdout)
  review-keepass-workloads ABS_DIR KEY_DIR domain.synthetic REPORT [--snapshot]  (anonymous stdin)
  from-keepass-workload-review [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  compare-keepass-workload-reviews [--snapshot]  (paired inventory, two reviews and workload alignment on anonymous stdin)
  from-keepass-workload-comparison [report|QUERY] [QUERY_ARGS...]  (anonymous stdin)
  synthetic-config-refs RFC3339 references|overview|catalog|lineage|impact [QUERY_ARGS...]
  synthetic-kubernetes RFC3339 references|snapshot|overview|catalog|lineage|impact [QUERY_ARGS...]
  observe-occurrence-kubernetes ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 -- OCC PATH [OCC PATH...]
    Produces a recorded Kubernetes snapshot on an anonymous output pipe.
  compare-occurrence-kubernetes ABS_DIR KEY_DIR domain.synthetic EARLIER_RUN EARLIER_AT LATER_RUN LATER_AT COMPARED_AT changes|snapshot -- OCC PATH [OCC PATH...] -- OCC PATH [OCC PATH...]
  from-kubernetes-snapshot references|overview|catalog|lineage|impact [QUERY_ARGS...]
  synthetic-kubernetes-between EARLIER_AT EARLIER_PATH LATER_AT LATER_PATH COMPARED_AT changes|snapshot|earlier|later [QUERY_ARGS...]
  from-kubernetes-comparison changes|earlier|later [QUERY_ARGS...]
  synthetic-credential-reuse RFC3339 matches|snapshot|QUERY [QUERY_ARGS...]  (JSON header line, then synthetic specimens)
  synthetic-credential-reuse-file RFC3339 PATH matches|snapshot|QUERY [QUERY_ARGS...]
  synthetic-credential-reuse-between EARLIER_AT EARLIER_PATH LATER_AT LATER_PATH COMPARED_AT matches|snapshot|QUERY [QUERY_ARGS...]
  from-credential-reuse-snapshot matches|QUERY [QUERY_ARGS...]
  reuse-review ABS_DIR KEY_DIR domain.synthetic RUN [--through N] --bind SLOT EVENT ...  (anonymous stdout)
  reuse-review ABS_DIR KEY_DIR domain.synthetic RUN [--through N] --recorded  (anonymous stdout)
    Add --with-references or --references-through N for recorded workload evidence.
  from-reuse-review [rotation SLOT]  (synthetic review on anonymous stdin)
  put-reuse-review ABS_DIR KEY_DIR domain.synthetic RUN  (synthetic review on anonymous stdin)
  get-reuse-review ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdout)
  export-reuse-source ABS_DIR KEY_DIR domain.synthetic RUN EARLIER_POSTGRES_SCAN LATER_POSTGRES_SCAN  (anonymous stdout)
  list-reuse-reviews ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  synthetic-vault metadata|overview|catalog|find|timeline|lineage|impact|impact-diff [QUERY_ARGS...]
  watch SECONDS DIRECTORY [--profile-registry VERSION] [--save ABS_DIR KEY_DIR DOMAIN RUN_PREFIX]
    [--record-move-evidence] [--observe-formats [--with-headers]]
  init-key KEY_DIR
  init-key --check KEY_DIR  (check the empty key directory and its isolation)
  assign ABS_DIR KEY_DIR DOMAIN RUN OCC EVENT PRIOR ASSET VERSION EFFECTIVE_AT
  identity-at ABS_DIR KEY_DIR DOMAIN RUN OCC RFC3339 [--through N]
  identity-occurrence-snapshot ABS_DIR KEY_DIR domain.synthetic RUN OCC RFC3339 [--through N] [--after N]
  from-identity-occurrence-snapshot
  identity-asset-history ABS_DIR KEY_DIR domain.synthetic ASSET [--through N] [--after N]
  from-identity-asset-history
  identity-journal ABS_DIR KEY_DIR domain.synthetic [--through N] [--after N]
  from-identity-journal
  identity-asset-timeline ABS_DIR KEY_DIR domain.synthetic ASSET START END [--through N] [--after RFC3339_OR_NS N]
  from-identity-asset-timeline
  identity-occurrence-comparison ABS_DIR KEY_DIR domain.synthetic RUN OCC EARLIER LATER [--through N] [--after N]
  from-identity-occurrence-comparison
  identity-view ABS_DIR KEY_DIR DOMAIN ASSET RFC3339 [--through N] [--after N] QUERY [QUERY_ARGS...]
    Add --with-format-evidence or --formats-through N for local format evidence declarations.
    Add --compare-locations RUN before QUERY to check locations in a later saved scan.
    Add --with-references or --references-through N before QUERY for saved workload references.
    Add --with-reviews or --reviews-through N before QUERY for scoped location reviews.
  identity-snapshot ABS_DIR KEY_DIR DOMAIN ASSET RFC3339 [--through N] [--after N] [--with-references] [--references-through N] [--with-format-evidence | --formats-through N]
    Local snapshots preserve local provenance; workload references remain fixture-only.
  from-identity-snapshot QUERY [QUERY_ARGS...]
    Use find-evidence LABEL on identity views and snapshots with format evidence included.
    Use impact-evidence LABEL [AFTER_WORKLOAD] with both format evidence and references included.
    Add --with-verified-formats or --verified-formats-through N to identity-view or identity-snapshot.
    Use impact-verified-evidence LABEL [AFTER_WORKLOAD] with verified formats and references included.
    Add --second-label LABEL or --observed-by-effective-time before the workload cursor.
  identity-impact-diff ABS_DIR KEY_DIR DOMAIN ASSET START END [--through N] [--with-references] [--references-through N]
    Add --with-reviews or --reviews-through N to include review changes between the two instants.
    Add --with-format-evidence or --formats-through N to compare format declarations.
    Add --verified-evidence LABEL with references to compare matching workloads.
    Add --second-label LABEL or --observed-by-effective-time to restrict verified evidence.
    Pin that query with --verified-formats-through N and continue with --workloads-after ID.
  identity-comparison-snapshot ABS_DIR KEY_DIR domain.synthetic ASSET START END [--through N] [--with-references] [--references-through N] [--with-format-evidence | --formats-through N]
    Add --with-membership-decisions to include the effective decision outside the selected asset.
    Add --with-verified-formats or --verified-formats-through N for verified observations.
    Add --review-workload-pair EARLIER_REFERENCE LATER_REFERENCE REVIEWED_AT to record a reviewed pair.
  from-identity-comparison-snapshot [membership-decisions | assertion RELATIONSHIP_ID | path TARGET_ID | workloads [--evidence LABEL | --verified-evidence LABEL] [AFTER_WORKLOAD]]
  export-workload-object-source ABS_DIR KEY_DIR domain.synthetic EARLIER_REFERENCE LATER_REFERENCE EARLIER_PG_RUN LATER_PG_RUN
    Add --second-label LABEL or --observed-by-effective-time after the verified label and before the workload cursor.
  put-identity-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (synthetic comparison on anonymous stdin)
  get-identity-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdout pipe)
  list-identity-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  catalog-triage ABS_DIR KEY_DIR DOMAIN RFC3339 [TRIAGE_OPTIONS]
  triage-snapshot ABS_DIR KEY_DIR DOMAIN RFC3339 [TRIAGE_OPTIONS]
  from-triage-snapshot
    TRIAGE_OPTIONS: [--scans-through N] [--identities-through N] [--reviews-through N]
      [--profile LABEL] [--after SCAN:POSITION]
  assign-move ABS_DIR KEY_DIR DOMAIN TARGET_RUN OCC EVENT PRIOR SOURCE_EVENT VERSION RFC3339
  declare-identity-format ABS_DIR KEY_DIR DOMAIN EVENT PRIOR RFC3339 FORMAT_RUN POSITION
  observe-identity-format ABS_DIR KEY_DIR DOMAIN EVENT PRIOR OBSERVED_AT EFFECTIVE_AT FORMAT_RUN FILE
  observe-identity-formats ABS_DIR KEY_DIR DOMAIN OBSERVED_AT EFFECTIVE_AT -- EVENT PRIOR FORMAT_RUN FILE ...
    Select 1 to 64 distinct files and events. The batch commits together.
  observe-occurrence-formats ABS_DIR KEY_DIR DOMAIN SCAN OBSERVED_AT [--with-headers | --terraform-state] -- OCC FORMAT_RUN FILE ...
  list-occurrence-formats ABS_DIR KEY_DIR DOMAIN SCAN OCC [AFTER_SEQUENCE]
  review-occurrence-formats ABS_DIR KEY_DIR DOMAIN SCAN [--profile LABEL] [--evidence LABEL [--evidence SECOND_LABEL] | --pending | --read-gap REASON]
    Choose any, awaiting-observation, above-read-limit, file-version-unavailable, or prefix-only.
    [--count-matches] [--through SEQUENCE] [--after ORDINAL] [--assess CREDENTIAL_LABEL | --assess-all]
    [--with-references | --references-through SEQUENCE]  (anonymous stdout pipe)
  from-occurrence-format-review read-gaps | evidence-matches | credential-survey | credential-coverage LABEL | impact LABEL [SECOND_LABEL] --as-of RFC3339 [--known-at RFC3339] [--profile LABEL]
    Reads one page on an anonymous stdin pipe.
  export-occurrence-formats ABS_DIR KEY_DIR domain.synthetic SCAN [--through SEQUENCE] -- OCC ...
    Exports 1 to 128 archived observations on an anonymous stdout pipe.
  export-occurrence-formats ABS_DIR KEY_DIR domain.synthetic SCAN --request
    Selects latest or exact source sequences from a JSON request on anonymous stdin.
  export-occurrence-format-page ABS_DIR KEY_DIR domain.synthetic SCAN
    [--through SEQUENCE] [--after ORDINAL SOURCE_SEQUENCE]
    Snapshot output requires an anonymous pipe.
  occurrence-format-history ABS_DIR KEY_DIR domain.synthetic SCAN
    Pages one occurrence's archived observations using a JSON request on anonymous stdin.
  compare-occurrence-formats ABS_DIR KEY_DIR domain.synthetic
    Projects explicitly aligned occurrences from two archived captures. JSON request on anonymous stdin.
  from-occurrence-format-comparison [--reference-times FIRST_AT SECOND_AT [--references-known-at RFC3339]]
    Evaluates one archived occurrence comparison on anonymous stdin.
  export-occurrence-eligibility ABS_DIR KEY_DIR domain.synthetic SCAN
    Exports the redacted scan and its per-occurrence read eligibility on an anonymous stdout pipe.
  capture-format-impact ABS_DIR KEY_DIR domain.synthetic SCAN LABEL [SECOND_LABEL] --as-of RFC3339
    [--known-at RFC3339] [--profile LABEL] [--through SEQUENCE] [--references-through SEQUENCE]
    [--scan SCAN]... [--snapshot]
    Snapshot output requires an anonymous pipe.
  from-capture-format-impact  (anonymous stdin pipe)
  from-capture-format-impact-set  (anonymous stdin pipe)
  compare-capture-format-impact [--snapshot]
    Reads two capture impact projections and one workload alignment on an anonymous stdin pipe.
  compare-capture-format-impact --catalog ABS_DIR KEY_DIR domain.synthetic [--snapshot]
    Reads a comparison request on anonymous stdin and pins both captures to shared journal cutoffs.
  from-capture-format-impact-comparison  (anonymous stdin pipe)
  put-capture-format-impact-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdin)
  get-capture-format-impact-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdout)
  list-capture-format-impact-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  compare-occurrence-credentials ABS_DIR KEY_DIR domain.synthetic EARLIER_SCAN LATER_SCAN COMPARED_AT
    [--snapshot] -- OCC KIND FILE ... -- OCC KIND FILE ...
  locate-occurrences ABS_DIR KEY_DIR DOMAIN SCAN OCCURRENCE [OCCURRENCE...]
    [--include-location-only] [--max-entries N]
    (--partition-stdin | [--no-recursive | --files] -- ORIGINAL_ROOT...)
    Displays exact currently matched paths on a local terminal.
  locate-occurrences ABS_DIR KEY_DIR domain.synthetic SCAN --evidence LABEL [--evidence SECOND_LABEL]
    [--profile LABEL] [--through SEQUENCE] [--after ORDINAL]
    [--include-location-only] [--no-recursive | --files] [--max-entries N] -- ORIGINAL_ROOT...
  locate-occurrences ABS_DIR KEY_DIR domain.synthetic SCAN --read-gap REASON
    [--profile LABEL] [--through SEQUENCE] [--after ORDINAL]
    [--include-location-only] [--no-recursive | --files] [--max-entries N] -- ORIGINAL_ROOT...
  observe-pending-formats ABS_DIR KEY_DIR domain.synthetic SCAN OBSERVED_AT FORMAT_RUN_PREFIX
    [--all] [--limit N] [--after ORDINAL] [--profile LABEL] [--max-entries N] [--no-recursive] [--with-headers]
    (--partition-json PLAN_ENTRY | -- TARGET...)
    Use --clear in place of FORMAT_RUN POSITION to withdraw the link.
  capture-formats ABS_DIR KEY_DIR domain.synthetic SCAN FORMAT_RUN_PREFIX
    [--limit N] [--after ORDINAL] [--profile LABEL] [--max-entries N] [--profile-registry VERSION]
    [--no-recursive] [--with-headers] (--partition-json PLAN_ENTRY | -- TARGET...)
  capture-partitions ABS_DIR KEY_DIR DOMAIN PREFIX
    [--until N | --plan-stream [--from-page N] [--until-page N]]
    [--profile-registry VERSION] [--metadata-only | --with-headers] [--review | --observe-pending]
    Reads a plan or a complete paged NDJSON stream from an anonymous stdin pipe.
    --metadata-only accepts [--metadata-max-seconds SECONDS] for bounded capture.
    --metadata-only accepts [--from-partition N] [--until-partition N] for an exact range.
    --metadata-only --archive-plan retains the supplied plan in SQLCipher.
    --metadata-only --archived-plan reopens that plan by prefix without stdin.
    --metadata-only --review accepts [--metadata-details] for skip reasons and filename profiles.
    --metadata-only --review --readiness-summary [--profile LABEL | --all-profiles]
    projects readiness across the saved plan (anonymous stdout).
    --metadata-only --review --metadata-page PAGE projects one saved metadata page (anonymous stdout).
    Add --readiness [--profile LABEL] to count version tracking and file sizes by partition.
    Add --occurrences PARTITION [--readiness-class within-read-limit|above-read-limit|untracked]
    [--after ORDINAL --scans-through N] to list saved occurrences in one partition on that page.
    Add --locate [--include-location-only] [--max-entries N] to check their current paths in a terminal.
    --observe-pending requires an existing metadata-only binding.
    It accepts [--with-headers] [--profile LABEL] [--observe-max-seconds SECONDS].
    For impact, supply the original capture mode and --impact-page N -- EVIDENCE [EVIDENCE]
    --as-of RFC3339 [--known-at RFC3339] [--profile LABEL] [--through N] [--references-through N] [--snapshot].
    Use --impact-all instead of --impact-page N for a whole-plan summary without --snapshot.
    Use --evidence-all -- EVIDENCE [EVIDENCE] [--profile LABEL] [--through N] to count saved evidence by partition.
    Use --credential-survey-all [--profile LABEL] [--through N] to assess the credential rules across a saved plan.
    Use --credential-survey-page PAGE [--profile LABEL] [--through N] for a desktop page on an anonymous output pipe.
    Use --evidence-partition N -- EVIDENCE [EVIDENCE] [--profile LABEL] [--count-matches] [--through N] [--after ORDINAL]
    [--with-references | --references-through N] for a review page on an anonymous output pipe.
    Use --locate-evidence-partition N -- EVIDENCE [EVIDENCE] [--profile LABEL] [--through N] [--after ORDINAL]
    [--include-location-only] to show checked paths in a terminal. Continuation requires both cutoffs.
    Use --read-gap-all -- REASON [--profile LABEL] [--through N] for incomplete reads across the saved plan.
    Use --read-gap-partition N -- REASON [--profile LABEL] [--through N] [--after ORDINAL]
    [--with-references | --references-through N] for an occurrence review page.
    Use --locate-read-gap-partition N -- REASON [--profile LABEL] [--through N] [--after ORDINAL]
    [--include-location-only] to show checked paths in a terminal. Continuation requires both cutoffs.
    Use --read-gap-snapshot PAGE -- REASON [--profile LABEL] [--through N] for desktop coverage on an anonymous output pipe.
    Add --scans-through N before the review, impact, evidence, or read-gap mode to pin saved partitions.
    Use --review --through N to pin the observation journal for plan coverage.
  compare-partition-captures ABS_DIR KEY_DIR DOMAIN
    [--plan-stream] [--profile-registry VERSION] [--scans-through N]
    EARLIER_PREFIX... -- LATER_PREFIX...
    Pipe the original metadata-only plans in argument order, with a -- line between plans.
  capture-format-coverage ABS_DIR KEY_DIR DOMAIN SCAN
    [--scan SCAN ...] [--through N] [--profile LABEL] [--snapshot]
    Snapshot output requires an anonymous pipe.
  members ABS_DIR KEY_DIR DOMAIN ASSET RFC3339 [--through N] [--after N]
  compare-identities ABS_DIR KEY_DIR DOMAIN FIRST_RUN SECOND_RUN RFC3339 [--through N] [--after ASSET]
  from-capture-comparison  (anonymous stdin pipe)
  identity-events ABS_DIR KEY_DIR DOMAIN [--through N] [--after N]
  annotate ABS_DIR KEY_DIR DOMAIN RUN OCC EVENT PRIOR OWNER PURPOSE STATE EFFECTIVE_AT
  events ABS_DIR KEY_DIR DOMAIN [AFTER_SEQUENCE]
  reviews ABS_DIR KEY_DIR DOMAIN RUN RFC3339 [--through N] [--after ORDINAL]
          [--owner ID] [--state pending|investigate|reviewed] [--profile ID]
          [--purpose unknown|service|personal|test|backup] [--requires-review true|false]
  history ABS_DIR KEY_DIR DOMAIN [AFTER_SEQUENCE]
  snapshot ABS_DIR KEY_DIR domain.synthetic RUN
  lineage-snapshot ABS_DIR KEY_DIR domain.synthetic RUN  (declarations on anonymous stdin)
  capture-lineage-snapshot ABS_DIR KEY_DIR domain.synthetic RUN  (reference cutoff request on anonymous stdin)
  workload-receipt-page ABS_DIR KEY_DIR domain.synthetic  (page request on anonymous stdin)
  compare-capture-lineage ABS_DIR KEY_DIR domain.synthetic  (comparison request on anonymous stdin)
  save-capture-lineage-comparison ABS_DIR KEY_DIR domain.synthetic ARCHIVE  (comparison request on anonymous stdin)
  get-capture-lineage-comparison ABS_DIR KEY_DIR domain.synthetic ARCHIVE  (anonymous stdout)
  list-capture-lineage-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_ARCHIVE]
  save-aws-profile-comparison ABS_DIR KEY_DIR domain.synthetic ARCHIVE  (comparison request on anonymous stdin)
  get-aws-profile-comparison ABS_DIR KEY_DIR domain.synthetic ARCHIVE  (anonymous stdout)
  list-aws-profile-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_ARCHIVE]
  save-gnupg-keyring-comparison ABS_DIR KEY_DIR domain.synthetic ARCHIVE  (comparison request on anonymous stdin)
  get-gnupg-keyring-comparison ABS_DIR KEY_DIR domain.synthetic ARCHIVE  (anonymous stdout)
  list-gnupg-keyring-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_ARCHIVE]
  put-lineage ABS_DIR KEY_DIR domain.synthetic RUN  (lineage projection on anonymous stdin)
  put-lineage-with-receipt ABS_DIR KEY_DIR domain.synthetic RUN  (lineage projection on anonymous stdin)
  get-lineage ABS_DIR KEY_DIR domain.synthetic RUN
  put-format ABS_DIR KEY_DIR domain.synthetic RUN  (format snapshot on anonymous stdin)
  put-format-lineage ABS_DIR KEY_DIR domain.synthetic RUN  (references to the saved format report)
  get-format-lineage ABS_DIR KEY_DIR domain.synthetic RUN
  get-format ABS_DIR KEY_DIR domain.synthetic RUN
  list-formats ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-format-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (comparison snapshot on anonymous stdin)
  get-format-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdout pipe)
  list-format-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-reuse ABS_DIR KEY_DIR domain.synthetic RUN  (redacted reuse snapshot on anonymous stdin)
  get-reuse ABS_DIR KEY_DIR domain.synthetic RUN
  list-reuse ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-openpgp ABS_DIR KEY_DIR domain.synthetic RUN  (redacted OpenPGP snapshot on anonymous stdin)
  get-openpgp ABS_DIR KEY_DIR domain.synthetic RUN
  list-openpgp ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-openpgp-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (bounded comparison on anonymous stdin)
  get-openpgp-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdout)
  list-openpgp-workload-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-ssh ABS_DIR KEY_DIR domain.synthetic RUN  (redacted SSH snapshot on anonymous stdin)
  get-ssh ABS_DIR KEY_DIR domain.synthetic RUN
  list-ssh ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-x509 ABS_DIR KEY_DIR domain.synthetic RUN  (redacted X.509 snapshot on anonymous stdin)
  get-x509 ABS_DIR KEY_DIR domain.synthetic RUN
  list-x509 ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-x509-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (redacted comparison on anonymous stdin)
  get-x509-comparison ABS_DIR KEY_DIR domain.synthetic RUN
  list-x509-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-keepass ABS_DIR KEY_DIR domain.synthetic RUN  (redacted KeePass snapshot on anonymous stdin)
  get-keepass ABS_DIR KEY_DIR domain.synthetic RUN
  list-keepass ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-keepass-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (redacted comparison on anonymous stdin)
  put-keepass-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (bounded comparison on anonymous stdin)
  get-keepass-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdout)
  replay-keepass-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (source report IDs on anonymous stdin, comparison on anonymous stdout)
  list-keepass-workload-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-pip-tls-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (bounded comparison on anonymous stdin)
  get-pip-tls-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdout)
  list-pip-tls-workload-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-gradle-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (bounded comparison on anonymous stdin)
  get-gradle-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdout)
  replay-gradle-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (source request on anonymous stdin, verified comparison on anonymous stdout)
  list-gradle-workload-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-cargo-registry-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (source IDs and comparison on anonymous stdin)
  get-cargo-registry-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (verified comparison on anonymous stdout)
  list-cargo-registry-workload-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-java-tls-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (bounded comparison on anonymous stdin)
  get-java-tls-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdout)
  replay-java-tls-workload-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (source IDs on anonymous stdin, verified comparison on anonymous stdout)
  put-postgres-client-certificate-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (source IDs and profile pairs on anonymous stdin)
  get-postgres-client-certificate-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (verified comparison on anonymous stdout)
  put-apache-tls-certificate-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (source IDs and declaration positions on anonymous stdin)
  get-apache-tls-certificate-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (verified comparison on anonymous stdout)
  put-nginx-tls-certificate-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (source IDs and alignment on anonymous stdin)
  get-nginx-tls-certificate-comparison ABS_DIR KEY_DIR domain.synthetic RUN  (verified comparison on anonymous stdout)
  review-tls-key-file-history ABS_DIR KEY_DIR domain.synthetic ARCHIVE apache|nginx EARLIER_DECL LATER_DECL [--snapshot]
  from-tls-key-file-history  (anonymous stdin)
  list-java-tls-workload-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-kubernetes ABS_DIR KEY_DIR domain.synthetic RUN
  get-kubernetes ABS_DIR KEY_DIR domain.synthetic RUN
  list-kubernetes ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  put-kubernetes-comparison ABS_DIR KEY_DIR domain.synthetic RUN
  get-kubernetes-comparison ABS_DIR KEY_DIR domain.synthetic RUN
  bind-kubernetes-source ABS_DIR KEY_DIR domain.synthetic REPORT SCAN
  bind-kubernetes-comparison-source ABS_DIR KEY_DIR domain.synthetic REPORT EARLIER_SCAN LATER_SCAN
  export-kubernetes-source ABS_DIR KEY_DIR domain.synthetic REPORT PG_SCAN_RUN  (anonymous stdout)
  export-kubernetes-comparison-source ABS_DIR KEY_DIR domain.synthetic RUN EARLIER_PG_RUN LATER_PG_RUN  (anonymous stdout)
  list-kubernetes-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  get-keepass-comparison ABS_DIR KEY_DIR domain.synthetic RUN
  list-keepass-comparisons ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  from-snapshot overview|catalog|identity|find|plan|timeline|lineage|impact|impact-diff|review [QUERY_ARGS...]
  from-lineage-snapshot QUERY [QUERY_ARGS...]
  from-capture-lineage-snapshot [source|QUERY] [QUERY_ARGS...]
  from-workload-receipt-page
  from-capture-lineage-comparison [report|QUERY] [QUERY_ARGS...]
  coverage ABS_DIR KEY_DIR DOMAIN RUN
  trace ABS_DIR KEY_DIR DOMAIN RUN OCCURRENCE [AFTER_SEQUENCE]
  diff ABS_DIR KEY_DIR DOMAIN FIRST SECOND
  diff-location-coverage ABS_DIR KEY_DIR DOMAIN EARLIER -- LATER...
  diff-location-cohorts ABS_DIR KEY_DIR DOMAIN EARLIER... -- LATER...
  reconcile ABS_DIR KEY_DIR DOMAIN FIRST SECOND [--profile ID] [--after CURSOR]
    [--status metadata_equal|metadata_changed|only_in_first|only_in_second|unknown_in_first|unknown_in_second]
  reconcile-formats ABS_DIR KEY_DIR domain.synthetic FIRST SECOND [--through N] [--after CURSOR]
    [--by-file-object] [--moved-only] [--profile ID] [--status LOCATION_STATUS]
    [--format-status changed|same_observations|incomparable|missing_observation|unpaired_location|unpaired_object]
    [--credential-rule LABEL [--credential-transition observed_only_in_first|observed_only_in_second|observed_in_both|no_match_in_either|incomparable]]
    [--with-references | --references-through SEQUENCE]
    [--reference-times FIRST_AT SECOND_AT [--references-known-at RFC3339]]
  reconcile-formats-snapshot ABS_DIR KEY_DIR domain.synthetic FIRST SECOND [RECONCILE_FORMAT_OPTIONS]
  from-reconcile-formats [--reference-times FIRST_AT SECOND_AT [--references-known-at RFC3339]]  (anonymous stdin pipe)
  move-candidates ABS_DIR KEY_DIR DOMAIN FIRST SECOND [--after CURSOR]
  move-review ABS_DIR KEY_DIR DOMAIN FIRST OCC SECOND OCC [--after CAPTURE] [--snapshot]
  from-move-review  (anonymous stdin pipe)
  put-move-review ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdin)
  get-move-review ABS_DIR KEY_DIR domain.synthetic RUN  (anonymous stdout)
  list-move-reviews ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]
  file-object-history ABS_DIR KEY_DIR DOMAIN RUN OCC [--through N] [--after N]
      [--with-version-evidence]
      [--identity-at RFC3339 [--identity-through N]]
      [--with-format-evidence | --formats-through N]
      [--with-verified-formats | --verified-formats-through N]
  file-object-history-snapshot ABS_DIR KEY_DIR DOMAIN RUN OCC [--through N] [--after N]
      [--with-version-evidence]
      [--identity-at RFC3339 [--identity-through N]]
      [--with-format-evidence | --formats-through N]
      [--with-verified-formats | --verified-formats-through N]
    Local domains include available version evidence automatically.
    Snapshot identity and format evidence require domain.synthetic.
  from-file-object-history
  verify ABS_DIR KEY_DIR DOMAIN
  copy ABS_DIR KEY_DIR DOMAIN NEW_DIR NEW_KEY_DIR
  recover-catalog ABS_DIR KEY_DIR DOMAIN NEW_DIR
  recover-staged-catalog ABS_DIR KEY_DIR DOMAIN
  scan-partitions [--max-entries N] [--max-seconds S] [--split-depth N] [--exclude-child NAME]...
    [--page-size N [--refine-entry-limits [--coalesce-small-directories]]
      | --summary [--profile-registry VERSION] [--refine-entry-limits] [--filename-profiles] [--symlink-profiles]]
    [--partition-max-entries N] [--partition-max-seconds S] (summary or refined pages)
    (--partition-json PLAN_ENTRY | [--] DIRECTORY)
  scan [--plan | --summary | --snapshot] [--save ABS_DIR KEY_DIR DOMAIN RUN] [--no-recursive]
       [--filename-profiles] [--symlink-profiles] (profile counts require summary without save)
       [--profile-registry VERSION] [--record-move-evidence]
       [--progress] [--max-candidates N] [--max-bytes N] [--max-entries N] [--max-depth N] [--max-seconds S]
       (--partition-json PLAN_ENTRY | [--] TARGET...)
  overview ABS_DIR KEY_DIR DOMAIN RUN
  catalog ABS_DIR KEY_DIR DOMAIN RUN [--profile LABEL] [AFTER_ID]
  identity ABS_DIR KEY_DIR DOMAIN RUN OCCURRENCE
  find ABS_DIR KEY_DIR DOMAIN RUN PREFIX [AFTER_ID]
  plan ABS_DIR KEY_DIR DOMAIN RUN NODE remove-file|rotate|replace-certificate|revoke-certificate
  timeline ABS_DIR KEY_DIR DOMAIN RUN NODE START END [--known-at RFC3339]
  lineage ABS_DIR KEY_DIR DOMAIN RUN NODE [--as-of RFC3339]
  impact ABS_DIR KEY_DIR DOMAIN RUN NODE [--as-of RFC3339 [--known-at RFC3339]]
  impact-diff ABS_DIR KEY_DIR DOMAIN RUN NODE START END [--known-at RFC3339]
  review ABS_DIR KEY_DIR DOMAIN RUN RFC3339
  demo overview|catalog|identity|find|plan|timeline|lineage|impact|impact-diff|review [QUERY_ARGS...]

Scan, scan-partitions and plan include sensitive reversible paths. Use scan --summary to omit them.
Scan and watch include unprofiled regular files by default. Use profiles to inspect the registry.
Use a dedicated local directory with mode 0700. Plans cannot save snapshots.
Exit 0 for success, 2 for incomplete scans, 1 for refusal or error."
        ), 0);
    }
    if cmd == "doctor" {
        if let Some(flag) = args.next() {
            return if flag == "--catalog" {
                catalog::check(args)
            } else {
                error("invalid_command")
            };
        }
        let Ok(abi) = ds_isolation::check_worker() else {
            return error("worker_isolation_unavailable");
        };
        return output_line(
            format_args!(
                "{}",
                serde_json::json!({"landlock_abi":abi,"directory_open_denied":true,"ipv4_socket_denied":true,"content_scanning_enabled":false})
            ),
            0,
        );
    }
    if cmd == "init-key" {
        let Some(mut dir) = args.next() else {
            return error("invalid_key_request");
        };
        let check_only = dir == "--check";
        if check_only {
            let Some(path) = args.next() else {
                return error("invalid_key_request");
            };
            dir = path;
        }
        if args.next().is_some() {
            return error("invalid_key_request");
        }
        let Ok(guard) = ds_isolation::OfflineGuard::enter() else {
            return error("offline_guard_unavailable");
        };
        let dir = std::path::Path::new(&dir);
        if check_only {
            let reason = match guard.restrict_key_creation_with_reason(dir) {
                Err(scope) => scope.code(),
                Ok(()) => match std::fs::read_dir(dir)
                    .and_then(|mut entries| entries.next().transpose())
                {
                    Ok(None) => {
                        return output_line(
                            format_args!(r#"{{"key_directory":"empty","confinement":"active"}}"#),
                            0,
                        );
                    }
                    Ok(Some(_)) => "key_directory_not_empty",
                    Err(_) => "directory_unavailable",
                },
            };
            let _ = writeln!(
                io::stderr().lock(),
                "{}",
                serde_json::json!({"error":"key_init_check_failed","reason":reason})
            );
            return std::process::ExitCode::FAILURE;
        }
        if guard.restrict_key_creation(dir).is_err() {
            return error("key_init_failed");
        }
        if ds_storage::graph::init_key(&guard, dir).is_err() {
            return error("key_init_failed");
        }
        return std::process::ExitCode::SUCCESS;
    }
    if cmd == "watch" || cmd == verified_format::pending::watch::WORKER {
        return verified_format::pending::watch::run(
            args,
            cmd == verified_format::pending::watch::WORKER,
        )
        .unwrap_or_else(error);
    }
    if cmd == "profiles" {
        let registry = match args.next() {
            None => ds_discovery::profiles::Registry::default(),
            Some(flag) if flag == "--profile-registry" => {
                let Some(registry) = args.next().as_deref().and_then(parse_profile_registry) else {
                    return error("invalid_profile_registry");
                };
                if args.next().is_some() {
                    return error("unexpected_profiles_argument");
                }
                registry
            }
            _ => return error("unexpected_profiles_argument"),
        };
        let Ok(_guard) = ds_isolation::OfflineGuard::enter() else {
            return error("offline_guard_unavailable");
        };
        return output_line(
            format_args!(
                "{}",
                serde_json::json!({
                    "registry_version": registry.version(),
                    "detection_mode": "path_metadata_only",
                    "content_parsers_enabled": false,
                    "unknown_is_not_clean": true,
                    "profiles": registry.describe()
                })
            ),
            0,
        );
    }
    if cmd == "synthetic-format" || cmd == "synthetic-format-file" {
        use ds_discovery::formats::{
            classify_synthetic_file, classify_synthetic_pipe, MAX_INPUT, RULE_VERSION,
        };
        let target = if cmd == "synthetic-format-file" {
            let Some(path) = args.next() else {
                return error("invalid_format_request");
            };
            Some(PathBuf::from(path))
        } else {
            None
        };
        let snapshot_at = match args.next() {
            None => None,
            Some(flag) if flag == "--snapshot" && target.is_some() => {
                let Some(at) = args.next().and_then(|at| at.into_string().ok()) else {
                    return error("invalid_format_request");
                };
                if ds_domain::graph::timestamp(&at).is_err() {
                    return error("invalid_format_request");
                }
                Some(at)
            }
            _ => return error("invalid_format_request"),
        };
        if args.next().is_some() {
            return error("invalid_format_request");
        }
        let Ok(guard) = ds_isolation::OfflineGuard::enter() else {
            return error("offline_guard_unavailable");
        };
        let hint = if let Some(target) = target {
            std::env::current_dir()
                .ok()
                .and_then(|cwd| normalize(&target, &cwd))
                .and_then(|path| guard.restrict_to_local_file(&path, MAX_INPUT).ok())
                .and_then(classify_synthetic_file)
        } else {
            guard
                .restrict_to_snapshot_pipe()
                .ok()
                .and_then(classify_synthetic_pipe)
        };
        let Some(hint) = hint else {
            return error("format_input_refused");
        };
        let result = if let Some(at) = snapshot_at {
            let Some(snapshot) = hint.to_snapshot(&at) else {
                return error("format_input_refused");
            };
            serde_json::json!(snapshot)
        } else {
            serde_json::json!({"rule_version": RULE_VERSION, "hint": hint})
        };
        return output_line(format_args!("{result}"), 0);
    }
    if let Some(
        command @ ("assign"
        | "assign-move"
        | "declare-identity-format"
        | "identity-at"
        | "identity-view"
        | "identity-snapshot"
        | "identity-impact-diff"
        | "identity-comparison-snapshot"
        | "identity-occurrence-snapshot"
        | "from-identity-occurrence-snapshot"
        | "identity-asset-history"
        | "from-identity-asset-history"
        | "identity-journal"
        | "from-identity-journal"
        | "identity-asset-timeline"
        | "from-identity-asset-timeline"
        | "identity-occurrence-comparison"
        | "from-identity-occurrence-comparison"
        | "catalog-triage"
        | "triage-snapshot"
        | "from-triage-snapshot"
        | "members"
        | "compare-identities"
        | "from-capture-comparison"
        | "identity-events"
        | "overview"
        | "reconcile"
        | "reconcile-formats"
        | "reconcile-formats-snapshot"
        | "from-reconcile-formats"
        | "move-candidates"
        | "move-review"
        | "export-workload-object-source"
        | "from-move-review"
        | "put-move-review"
        | "get-move-review"
        | "list-move-reviews"
        | "put-capture-format-impact-comparison"
        | "get-capture-format-impact-comparison"
        | "list-capture-format-impact-comparisons"
        | "file-object-history"
        | "file-object-history-snapshot"
        | "from-file-object-history"
        | "reuse-review"
        | "from-reuse-review"
        | "put-reuse-review"
        | "get-reuse-review"
        | "list-reuse-reviews"
        | "timeline"
        | "events"
        | "annotate"
        | "reviews"
        | "from-snapshot"
        | "from-identity-snapshot"
        | "from-identity-comparison-snapshot"
        | "from-lineage-snapshot"
        | "from-capture-lineage-snapshot"
        | "from-workload-receipt-page"
        | "from-capture-lineage-comparison"
        | "from-format-snapshot"
        | "bind-format-references"
        | "synthetic-systemd-lineage"
        | "synthetic-compose-lineage"
        | "synthetic-npm-lineage"
        | "synthetic-kubeconfig-lineage"
        | "synthetic-maven-lineage"
        | "synthetic-pip-tls-lineage"
        | "synthetic-java-tls-lineage"
        | "synthetic-ssh-config-lineage"
        | "synthetic-aws-profile-lineage"
        | "synthetic-gnupg-lineage"
        | "synthetic-gradle-lineage"
        | "synthetic-cargo-registry-lineage"
        | "synthetic-git-credential-lineage"
        | "synthetic-ansible-vault-lineage"
        | "synthetic-apache-auth-lineage"
        | "synthetic-apache-tls-lineage"
        | "synthetic-nginx-tls-lineage"
        | "synthetic-openvpn-lineage"
        | "synthetic-networkmanager-lineage"
        | "synthetic-postgres-tls-lineage"
        | "synthetic-postgres-service-lineage"
        | "synthetic-google-external-account-lineage"
        | "compare-aws-profile-lineages"
        | "from-aws-profile-comparison"
        | "compare-compose-lineages"
        | "from-compose-lineage-comparison"
        | "compare-networkmanager-lineages"
        | "from-networkmanager-lineage-comparison"
        | "put-networkmanager-lineage-comparison"
        | "get-networkmanager-lineage-comparison"
        | "list-networkmanager-lineage-comparisons"
        | "put-compose-lineage-comparison"
        | "get-compose-lineage-comparison"
        | "list-compose-lineage-comparisons"
        | "compare-systemd-lineages"
        | "from-systemd-lineage-comparison"
        | "put-systemd-lineage-comparison"
        | "get-systemd-lineage-comparison"
        | "list-systemd-lineage-comparisons"
        | "from-format-lineage"
        | "from-format-lineage-source"
        | "from-npm-workload-review"
        | "from-kubeconfig-workload-review"
        | "from-maven-workload-review"
        | "from-pip-tls-workload-review"
        | "from-nginx-proxy-tls-workload-review"
        | "from-aws-profile-workload-review"
        | "from-gradle-workload-review"
        | "from-cargo-registry-workload-review"
        | "from-git-credential-workload-review"
        | "from-openvpn-workload-review"
        | "from-networkmanager-workload-review"
        | "from-compose-workload-review"
        | "from-ansible-vault-workload-review"
        | "from-ssh-config-workload-review"
        | "from-apache-auth-workload-review"
        | "from-google-external-account-workload-review"
        | "from-systemd-workload-review"
        | "compare-pip-tls-workload-reviews"
        | "from-pip-tls-workload-comparison"
        | "compare-gradle-workload-reviews"
        | "from-gradle-workload-comparison"
        | "compare-cargo-registry-workload-reviews"
        | "from-cargo-registry-workload-comparison"
        | "compare-google-external-account-workload-reviews"
        | "from-google-external-account-workload-comparison"
        | "from-format-comparison"
        | "compare-format-snapshots"
        | "snapshot"
        | "lineage-snapshot"
        | "capture-lineage-snapshot"
        | "workload-receipt-page"
        | "compare-capture-lineage"
        | "save-capture-lineage-comparison"
        | "get-capture-lineage-comparison"
        | "list-capture-lineage-comparisons"
        | "save-aws-profile-comparison"
        | "get-aws-profile-comparison"
        | "list-aws-profile-comparisons"
        | "save-gnupg-keyring-comparison"
        | "get-gnupg-keyring-comparison"
        | "list-gnupg-keyring-comparisons"
        | "put-lineage"
        | "put-lineage-with-receipt"
        | "get-lineage"
        | "put-format"
        | "put-format-lineage"
        | "get-format-lineage"
        | "get-format"
        | "list-formats"
        | "put-format-comparison"
        | "get-format-comparison"
        | "list-format-comparisons"
        | "put-identity-comparison"
        | "get-identity-comparison"
        | "list-identity-comparisons"
        | "put-reuse"
        | "get-reuse"
        | "list-reuse"
        | "put-openpgp"
        | "get-openpgp"
        | "list-openpgp"
        | "put-openpgp-workload-comparison"
        | "get-openpgp-workload-comparison"
        | "list-openpgp-workload-comparisons"
        | "put-ssh"
        | "get-ssh"
        | "list-ssh"
        | "put-x509"
        | "get-x509"
        | "list-x509"
        | "put-x509-comparison"
        | "get-x509-comparison"
        | "list-x509-comparisons"
        | "put-keepass"
        | "get-keepass"
        | "list-keepass"
        | "put-keepass-comparison"
        | "get-keepass-comparison"
        | "list-keepass-comparisons"
        | "put-keepass-workload-comparison"
        | "get-keepass-workload-comparison"
        | "replay-keepass-workload-comparison"
        | "list-keepass-workload-comparisons"
        | "put-pip-tls-workload-comparison"
        | "get-pip-tls-workload-comparison"
        | "list-pip-tls-workload-comparisons"
        | "put-gradle-workload-comparison"
        | "get-gradle-workload-comparison"
        | "replay-gradle-workload-comparison"
        | "list-gradle-workload-comparisons"
        | "put-cargo-registry-workload-comparison"
        | "get-cargo-registry-workload-comparison"
        | "list-cargo-registry-workload-comparisons"
        | "put-java-tls-workload-comparison"
        | "get-java-tls-workload-comparison"
        | "replay-java-tls-workload-comparison"
        | "put-postgres-client-certificate-comparison"
        | "get-postgres-client-certificate-comparison"
        | "put-apache-tls-certificate-comparison"
        | "get-apache-tls-certificate-comparison"
        | "put-nginx-tls-certificate-comparison"
        | "get-nginx-tls-certificate-comparison"
        | "review-tls-key-file-history"
        | "from-tls-key-file-history"
        | "get-x509-request-comparison"
        | "export-x509-request-comparison-source"
        | "list-java-tls-workload-comparisons"
        | "put-kubernetes"
        | "get-kubernetes"
        | "list-kubernetes"
        | "put-kubernetes-comparison"
        | "get-kubernetes-comparison"
        | "bind-kubernetes-source"
        | "bind-kubernetes-comparison-source"
        | "export-kubernetes-source"
        | "export-kubernetes-comparison-source"
        | "list-kubernetes-comparisons"
        | "identity"
        | "trace"
        | "plan"
        | "find"
        | "catalog"
        | "lineage"
        | "review"
        | "impact"
        | "impact-diff"
        | "demo"
        | "synthetic-config-refs"
        | "synthetic-kubernetes"
        | "from-kubernetes-snapshot"
        | "synthetic-kubernetes-between"
        | "from-kubernetes-comparison"
        | "synthetic-credential-reuse"
        | "synthetic-credential-reuse-file"
        | "synthetic-credential-reuse-between"
        | "from-credential-reuse-snapshot"
        | "synthetic-format-files"
        | "synthetic-format-tree"
        | "synthetic-formats"
        | "synthetic-formats-between"
        | "synthetic-pki"
        | "synthetic-pki-file"
        | "synthetic-pki-between"
        | "synthetic-pki-request"
        | "synthetic-pki-context"
        | "synthetic-pki-verify"
        | "from-x509-snapshot"
        | "from-x509-workload-review"
        | "from-x509-bundle-expiry"
        | "from-postgres-tls-certificate-review"
        | "from-apache-tls-certificate-review"
        | "from-systemd-certificate-review"
        | "from-nginx-tls-certificate-review"
        | "from-nginx-trust-bundle-review"
        | "from-nginx-crl-review"
        | "from-apache-crl-review"
        | "from-java-tls-workload-review"
        | "from-x509-comparison"
        | "from-x509-request-comparison"
        | "synthetic-ssh"
        | "synthetic-ssh-file"
        | "synthetic-ssh-between"
        | "from-ssh-snapshot"
        | "from-ssh-config-known-hosts"
        | "from-gnupg-keyrings"
        | "synthetic-gnupg-ownertrust"
        | "from-gnupg-ownertrust"
        | "synthetic-gnupg-ownertrust-comparison"
        | "from-gnupg-ownertrust-comparison"
        | "from-gnupg-keyring-comparison"
        | "from-ssh-config-certificates"
        | "from-ssh-config-authorized-keys"
        | "from-ssh-config-server-key-policy"
        | "from-ssh-config-known-hosts-comparison"
        | "from-ssh-config-authorized-keys-comparison"
        | "synthetic-openpgp"
        | "synthetic-openpgp-file"
        | "synthetic-openpgp-between"
        | "from-openpgp-snapshot"
        | "synthetic-kdbx"
        | "synthetic-kdbx-file"
        | "synthetic-kdbx-auth-file"
        | "synthetic-kdbx-inventory-file"
        | "synthetic-kdbx3-inventory-file"
        | "synthetic-kdbx-between"
        | "from-keepass-comparison"
        | "from-keepass-snapshot"
        | "from-keepass-workload-review"
        | "from-keepass-workload-comparison"
        | "synthetic-vault"
        | "verify"
        | "copy"
        | "recover-catalog"
        | "recover-staged-catalog"
        | "coverage"
        | "history"
        | "diff"
        | "diff-location-coverage"
        | "diff-location-cohorts"),
    ) = cmd.to_str()
    {
        let Ok(guard) = ds_isolation::OfflineGuard::enter() else {
            return error("offline_guard_unavailable");
        };
        let Some(result) = catalog::query(&guard, command, args) else {
            return error("query_failed");
        };
        return output_line(format_args!("{result}"), 0);
    }
    if cmd != "scan" {
        return error("invalid_command");
    }
    let mut progress = false;
    let mut snapshot = false;
    let mut summary = false;
    let mut profiles = SummaryProfiles::default();
    let mut save = None;
    let mut record_moves = false;
    let mut plan = false;
    let mut recursive = true;
    let mut registry = None;
    let mut limits = Limits::default();
    let mut partition = None;
    let mut targets = Vec::new();
    let mut literal = false;
    while let Some(arg) = args.next() {
        if literal {
            targets.push(PathBuf::from(arg));
            continue;
        }
        match arg.to_str() {
            Some("--") => literal = true,
            Some("--save") if save.is_none() => {
                save = catalog::Selection::parse(&mut args);
                if save.is_none() {
                    return error("invalid_catalog_request");
                }
            }
            Some("--progress") => progress = true,
            Some("--partition-json") if partition.is_none() => {
                partition = args.next().and_then(|value| {
                    ds_discovery::partitions::decode_selection(value.as_encoded_bytes())
                });
                if partition.is_none() {
                    return error("invalid_partition");
                }
            }
            Some("--profile-registry") if registry.is_none() => {
                registry = args.next().as_deref().and_then(parse_profile_registry);
                if registry.is_none() {
                    return error("invalid_profile_registry");
                }
            }
            Some("--record-move-evidence") if !record_moves => record_moves = true,
            Some("--max-candidates") => match args.next().and_then(|x| x.to_str()?.parse().ok()) {
                Some(n) => limits.candidates = n,
                None => return error("invalid_limits"),
            },
            Some("--max-bytes") => match args.next().and_then(|x| x.to_str()?.parse().ok()) {
                Some(n) => limits.logical_bytes = n,
                None => return error("invalid_limits"),
            },
            Some("--snapshot") => snapshot = true,
            Some("--summary") => summary = true,
            Some("--filename-profiles") if !profiles.filenames => profiles.filenames = true,
            Some("--symlink-profiles") if !profiles.symlinks => profiles.symlinks = true,
            Some("--plan") => plan = true,
            Some("--no-recursive") => recursive = false,
            Some("--max-entries") => match args.next().and_then(|x| x.to_str()?.parse().ok()) {
                Some(n) => limits.entries = n,
                None => return error("invalid_limits"),
            },
            Some("--max-depth") => match args.next().and_then(|x| x.to_str()?.parse().ok()) {
                Some(n) => limits.depth = n,
                None => return error("invalid_limits"),
            },
            Some("--max-seconds") => {
                match args.next().and_then(|x| {
                    x.to_str()?
                        .parse::<f64>()
                        .ok()
                        .and_then(|v| Duration::try_from_secs_f64(v).ok())
                }) {
                    Some(n) => limits.time = n,
                    None => return error("invalid_limits"),
                }
            }
            Some(s) if s.starts_with('-') => return error("unknown_argument"),
            _ => targets.push(PathBuf::from(arg)),
        }
    }
    let file_partition = partition
        .as_ref()
        .is_some_and(|partition| !partition.recursive);
    if let Some(partition) = partition {
        if !targets.is_empty() {
            return error("invalid_partition");
        }
        recursive &= partition.recursive;
        if !partition.recursive {
            limits.depth = 0;
        }
        targets = partition.targets;
    }
    let scope = if file_partition {
        ScanScope::Files
    } else {
        recursive.into()
    };
    if (snapshot && (save.is_some() || plan || summary))
        || (plan && (save.is_some() || summary || progress))
        || ((profiles.filenames || profiles.symlinks) && (!summary || save.is_some()))
        || (record_moves && save.is_none())
        || targets.is_empty()
        || !limits.valid()
        || targets.len() > 1024
    {
        return error("invalid_scan_request");
    }
    let Ok(guard) = ds_isolation::OfflineGuard::enter() else {
        return error("offline_guard_unavailable");
    };
    let registry = registry.unwrap_or_default();
    if save.is_some() || snapshot {
        limits.candidates = limits.candidates.min(ds_domain::snapshot::MAX_PROFILES);
    }
    if save
        .as_ref()
        .is_some_and(|selection| !selection.separate(&targets))
    {
        return error("unsafe_catalog_scope");
    }
    if plan {
        let Ok(cwd) = std::env::current_dir() else {
            return error("invalid_working_directory");
        };
        use std::os::unix::ffi::OsStrExt;
        targets.sort_by_cached_key(|t| normalize(t, &cwd).unwrap_or_else(|| t.clone()));
        targets.dedup_by(|a, b| {
            normalize(a, &cwd).unwrap_or_else(|| a.clone())
                == normalize(b, &cwd).unwrap_or_else(|| b.clone())
        });
        let records: Vec<_> = targets.iter().map(|t| {
            let path = normalize(t,&cwd);
            serde_json::json!({
                "path_hex": ds_domain::path_hex(path.as_ref().unwrap_or(t).as_os_str().as_bytes()),
                "allowed_by_path_policy": path.as_ref().is_some_and(|p| !denied(p) && guard.mounts().permits(p))
            })
        }).collect();
        return output_line(
            format_args!(
                "{}",
                serde_json::json!({"mode":"plan","recursive":recursive,"profile_registry_version":registry.version(),
            "max_candidates":limits.candidates,"max_bytes":limits.logical_bytes,"max_entries":limits.entries,"max_depth":limits.depth,
            "max_seconds":limits.time.as_secs_f64(),"targets":records})
            ),
            0,
        );
    }
    let Ok(cwd) = std::env::current_dir() else {
        return error("invalid_working_directory");
    };
    let roots = targets
        .iter()
        .filter(|_| scope != ScanScope::Files)
        .filter_map(|p| normalize(p, &cwd))
        .filter(|p| !denied(p));
    let boot_id = if record_moves {
        let Some(id) = guard.file_object_boot_id() else {
            return error("move_evidence_unavailable");
        };
        Some(id)
    } else {
        None
    };
    match guard.restrict_scan(roots, save.as_ref().map(catalog::Selection::directories)) {
        Ok(()) => {}
        Err(ds_isolation::GuardError::MountPolicy) => return error("catalog_unavailable"),
        Err(_) => return error("scan_isolation_unavailable"),
    }
    let Ok(cancel) = ds_isolation::cancellation_flag() else {
        return error("cancellation_unavailable");
    };
    let start = catalog::now();
    let mut report_progress = |p: ds_discovery::Progress| {
        if progress {
            let _ = writeln!(
                std::io::stderr().lock(),
                "{}",
                serde_json::json!({"progress":p})
            );
        }
    };
    let options = ScanOptions {
        recursive,
        limits,
        registry,
    };
    if summary && save.is_none() {
        let Ok((record, links)) = ds_discovery::scan_coverage(
            &guard,
            &targets,
            options,
            profiles,
            cancel,
            &mut report_progress,
        ) else {
            return error("scan_failed");
        };
        let complete = record.complete_within_requested_scope;
        if profiles.symlinks {
            let Some(report) = ds_domain::coverage::symlink_profiles::Report::new(record, links)
            else {
                return error("scan_failed");
            };
            return write_scan_summary(complete, |out| serde_json::to_writer(out, &report));
        }
        return write_scan_summary(complete, |out| serde_json::to_writer(out, &record));
    }
    let scan = if let Some(boot_id) = boot_id {
        ds_discovery::scan_with_file_object_capture(
            &guard,
            &targets,
            options,
            cancel,
            &mut report_progress,
            boot_id,
        )
        .map(|(report, capture)| (report, Some(capture)))
    } else {
        ds_discovery::scan_with_options(&guard, &targets, options, cancel, &mut report_progress)
            .map(|report| (report, None))
    };
    match scan {
        Ok((report, capture)) => {
            if !report.structurally_valid() {
                return error("invalid_report");
            }
            if let Some(selection) = save {
                if let Err(message) =
                    selection.save_scan(&guard, &report, &start, &targets, scope, capture.as_ref())
                {
                    return error(message);
                }
            }
            if snapshot {
                let Some(projection) = catalog::snapshot(&report, &start) else {
                    return error("invalid_snapshot");
                };
                if let Err(message) = write_json_line(&mut io::stdout().lock(), |output| {
                    serde_json::to_writer(output, &projection)
                }) {
                    return error(message);
                }
            } else if summary {
                let Some(record) = ds_domain::coverage::Summary::from_scan(&report) else {
                    return error("invalid_summary");
                };
                return write_scan_summary(record.complete_within_requested_scope, |out| {
                    serde_json::to_writer(out, &record)
                });
            } else if let Err(message) = write_json_line(&mut io::stdout().lock(), |output| {
                serde_json::to_writer(output, &report)
            }) {
                return error(message);
            }
            std::process::ExitCode::from(if report.complete_within_requested_scope {
                0
            } else {
                2
            })
        }
        Err(_) => error("scan_failed"),
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() -> std::process::ExitCode {
    use std::io::Write;
    let _ = writeln!(std::io::stderr().lock(), "offline_guard_unavailable");
    std::process::ExitCode::FAILURE
}
