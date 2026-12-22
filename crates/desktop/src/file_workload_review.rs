use ds_sdk::{
    ansible_vault_workloads, apache_auth_workloads, apache_tls_certificates, aws_profile_workloads,
    cargo_registry_workloads, compose_workloads, file_workloads::FileReview,
    git_credential_workloads, google_external_account_workloads, gradle_workloads,
    keepass_workloads, kubeconfig_workloads, maven_workloads, networkmanager_workloads,
    nginx_proxy_tls_workloads, nginx_tls_certificates, npm_workloads, openvpn_workloads,
    pip_tls_workloads, ssh_config_workloads, systemd_certificates, systemd_workloads,
    DeclaredTlsKeyFile, FileReference, TlsFileTarget, TlsKeyDeclarationChange,
    TlsKeyDeclarationCounts,
};

pub(super) enum Report<'a> {
    Npm(npm_workloads::Report<'a>),
    Kubeconfig(kubeconfig_workloads::Report<'a>),
    Maven(maven_workloads::Report<'a>),
    PipTls(pip_tls_workloads::Report<'a>),
    AwsProfile(aws_profile_workloads::Report<'a>),
    Gradle(gradle_workloads::Report<'a>),
    CargoRegistry(cargo_registry_workloads::Report<'a>),
    GitCredential(git_credential_workloads::Report<'a>),
    OpenVpn(openvpn_workloads::Report<'a>),
    NetworkManager(networkmanager_workloads::Report<'a>),
    Compose(compose_workloads::Report<'a>),
    AnsibleVault(ansible_vault_workloads::Report<'a>),
    SshConfig(ssh_config_workloads::Report<'a>),
    ApacheAuth(apache_auth_workloads::Report<'a>),
    GoogleExternalAccount(google_external_account_workloads::Report<'a>),
    Systemd(Systemd<'a>),
    NginxCertificates(nginx_tls_certificates::Report<'a>),
    NginxTrustBundle(nginx_tls_certificates::trust_bundle::Report<'a>),
    NginxCrls(nginx_tls_certificates::revocation::Report<'a>),
    ApacheCrls(apache_tls_certificates::revocation::Report<'a>),
    NginxProxyTls(nginx_proxy_tls_workloads::Report<'a>),
    Keepass(keepass_workloads::Report<'a>),
}

pub(super) enum Systemd<'a> {
    Workloads(systemd_workloads::Report<'a>),
    Certificates(systemd_certificates::Report<'a>),
}

impl<'a> Systemd<'a> {
    fn workloads(&self) -> &systemd_workloads::Report<'a> {
        match self {
            Self::Workloads(report) => report,
            Self::Certificates(report) => &report.systemd,
        }
    }
}

impl Report<'_> {
    pub(super) fn banner(&self) -> &'static str {
        match self {
            Self::Npm(_) => "Synthetic npm review",
            Self::Kubeconfig(_) => "Synthetic kubeconfig review",
            Self::Maven(_) => "Synthetic Maven review",
            Self::PipTls(_) => "Synthetic pip TLS review",
            Self::AwsProfile(_) => "Synthetic AWS profile review",
            Self::Gradle(_) => "Synthetic Gradle review",
            Self::CargoRegistry(_) => "Synthetic Cargo registry review",
            Self::GitCredential(_) => "Synthetic Git credential review",
            Self::OpenVpn(_) => "Synthetic OpenVPN review",
            Self::NetworkManager(_) => "Synthetic NetworkManager review",
            Self::Compose(_) => "Synthetic Compose review",
            Self::AnsibleVault(_) => "Synthetic Ansible Vault review",
            Self::SshConfig(_) => "Synthetic OpenSSH configuration review",
            Self::ApacheAuth(_) => "Synthetic Apache authentication review",
            Self::GoogleExternalAccount(_) => "Synthetic Google external account review",
            Self::Systemd(Systemd::Workloads(_)) => "Synthetic systemd workload review",
            Self::Systemd(Systemd::Certificates(_)) => "Synthetic systemd certificate review",
            Self::NginxCertificates(_) => "Synthetic NGINX TLS certificate review",
            Self::NginxTrustBundle(_) => "Synthetic NGINX trust-bundle review",
            Self::NginxCrls(_) => "Synthetic NGINX revocation review",
            Self::ApacheCrls(_) => "Synthetic Apache revocation review",
            Self::NginxProxyTls(_) => "Synthetic NGINX proxy TLS review",
            Self::Keepass(_) => "Synthetic KeePass review",
        }
    }

    pub(super) fn tab_label(&self) -> &'static str {
        match self {
            Self::Npm(_) => "npm workloads",
            Self::Kubeconfig(_) => "Kubeconfig workloads",
            Self::Maven(_) => "Maven workloads",
            Self::PipTls(_) => "pip TLS workloads",
            Self::AwsProfile(_) => "AWS profile workloads",
            Self::Gradle(_) => "Gradle workloads",
            Self::CargoRegistry(_) => "Cargo registry workloads",
            Self::GitCredential(_) => "Git credential workloads",
            Self::OpenVpn(_) => "OpenVPN workloads",
            Self::NetworkManager(_) => "NetworkManager workloads",
            Self::Compose(_) => "Compose workloads",
            Self::AnsibleVault(_) => "Ansible Vault workloads",
            Self::SshConfig(_) => "OpenSSH configuration workloads",
            Self::ApacheAuth(_) => "Apache workloads",
            Self::GoogleExternalAccount(_) => "Google external account workloads",
            Self::Systemd(_) => "systemd workloads",
            Self::NginxCertificates(_) => "NGINX TLS certificates",
            Self::NginxTrustBundle(_) => "NGINX trust bundles",
            Self::NginxCrls(_) => "NGINX revocation lists",
            Self::ApacheCrls(_) => "Apache revocation lists",
            Self::NginxProxyTls(_) => "NGINX proxy TLS workloads",
            Self::Keepass(_) => "KeePass workloads",
        }
    }
}

pub(super) fn show(ui: &mut egui::Ui, report: &Report<'_>) -> Option<String> {
    let (heading, capture, through, effective_at, known_at, receipt, links_effective) = match report
    {
        Report::Npm(report) => (
            "npm workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.npm_links_effective,
        ),
        Report::Kubeconfig(report) => (
            "Kubeconfig workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.context_links_effective,
        ),
        Report::Maven(report) => (
            "Maven workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.server_links_effective,
        ),
        Report::PipTls(report) => (
            "pip TLS workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.pip_tls_links_effective,
        ),
        Report::AwsProfile(report) => (
            "AWS profile workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.profile_links_effective,
        ),
        Report::Gradle(report) => (
            "Gradle workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.file_links_effective,
        ),
        Report::CargoRegistry(report) => (
            "Cargo registry workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.registry_links_effective,
        ),
        Report::GitCredential(report) => (
            "Git credential workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.declaration_links_effective,
        ),
        Report::OpenVpn(report) => (
            "OpenVPN workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.declaration_links_effective,
        ),
        Report::NetworkManager(report) => (
            "Declared NetworkManager dependencies",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.declaration_links_effective,
        ),
        Report::Compose(report) => (
            "Compose workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.declaration_links_effective,
        ),
        Report::AnsibleVault(report) => (
            "Ansible Vault workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.declaration_links_effective,
        ),
        Report::SshConfig(report) => (
            "OpenSSH configuration workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.declaration_links_effective,
        ),
        Report::ApacheAuth(report) => (
            "Apache authentication workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.declaration_links_effective,
        ),
        Report::GoogleExternalAccount(report) => (
            "Google external account workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.declaration_links_effective,
        ),
        Report::Systemd(review) => {
            let report = review.workloads();
            (
                "systemd workload references",
                report.capture,
                report.references_through,
                &report.effective_at,
                &report.known_at,
                report.reference_coverage.receipt,
                report.declaration_links_effective,
            )
        }
        Report::NginxProxyTls(report) => (
            "NGINX proxy TLS workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.configuration_links_effective,
        ),
        Report::NginxCertificates(review) => (
            "NGINX TLS certificate dependencies",
            review.nginx.capture,
            review.nginx.references_through,
            &review.nginx.effective_at,
            &review.nginx.known_at,
            review.nginx.reference_coverage.receipt,
            review.nginx.configuration_links_effective,
        ),
        Report::NginxTrustBundle(review) => (
            "NGINX trust-bundle dependencies",
            review.nginx.capture,
            review.nginx.references_through,
            &review.nginx.effective_at,
            &review.nginx.known_at,
            review.nginx.reference_coverage.receipt,
            review.nginx.configuration_links_effective,
        ),
        Report::NginxCrls(review) => (
            "NGINX revocation list dependencies",
            review.nginx.capture,
            review.nginx.references_through,
            &review.nginx.effective_at,
            &review.nginx.known_at,
            review.nginx.reference_coverage.receipt,
            review.nginx.configuration_links_effective,
        ),
        Report::ApacheCrls(review) => (
            "Apache revocation list dependencies",
            review.apache.capture,
            review.apache.references_through,
            &review.apache.effective_at,
            &review.apache.known_at,
            review.apache.reference_coverage.receipt,
            review.apache.configuration_links_effective,
        ),
        Report::Keepass(report) => (
            "KeePass workload references",
            report.capture,
            report.references_through,
            &report.effective_at,
            &report.known_at,
            report.reference_coverage.receipt,
            report.inventory_effective,
        ),
    };
    ui.heading(heading);
    ui.label(format!(
        "Capture {} · Reference cutoff {through}",
        capture.sequence
    ));
    ui.horizontal_wrapped(|ui| {
        ui.small(format!("Effective at {effective_at}"));
        ui.small(format!("Known at {known_at}"));
    });
    match receipt {
        Some(receipt) => ui.small(format!("Declaration receipt {receipt}")),
        None => ui.label("No declaration batch at this cutoff"),
    };
    if !capture.complete {
        ui.small("Partial metadata coverage");
    }
    if !links_effective {
        match report {
            Report::Npm(_) => ui.label("npm declarations were observed after the effective date"),
            Report::Kubeconfig(_) => {
                ui.label("Context references were observed after the effective date")
            }
            Report::Maven(_) => {
                ui.label("Server key references were observed after the effective date")
            }
            Report::PipTls(_) => {
                ui.label("pip TLS settings were observed after the effective date")
            }
            Report::AwsProfile(_) => {
                ui.label("Profile references were observed after the effective date")
            }
            Report::Gradle(_) => {
                ui.label("Gradle file references were observed after the effective date")
            }
            Report::CargoRegistry(_) => {
                ui.label("Cargo registry references were observed after the effective date")
            }
            Report::GitCredential(_) => {
                ui.label("Git credential helpers were observed after the effective date")
            }
            Report::OpenVpn(_) => {
                ui.label("OpenVPN declarations were observed after the effective date")
            }
            Report::NetworkManager(_) => {
                ui.label("NetworkManager declarations were observed after the effective date")
            }
            Report::Compose(_) => {
                ui.label("Compose declarations were observed after the effective date")
            }
            Report::AnsibleVault(_) => {
                ui.label("Ansible Vault settings were observed after the effective date")
            }
            Report::SshConfig(_) => {
                ui.label("OpenSSH settings were observed after the effective date")
            }
            Report::ApacheAuth(_) => {
                ui.label("AuthUserFile declarations were observed after the effective date")
            }
            Report::GoogleExternalAccount(_) => {
                ui.label("The subject token reference was observed after the effective date")
            }
            Report::Systemd(_) => {
                ui.label("Systemd references were observed after the effective date")
            }
            Report::NginxCertificates(_)
            | Report::NginxProxyTls(_)
            | Report::NginxTrustBundle(_)
            | Report::NginxCrls(_) => {
                ui.label("NGINX declarations were observed after the effective date")
            }
            Report::ApacheCrls(_) => {
                ui.label("Apache declarations were observed after the effective date")
            }
            Report::Keepass(_) => {
                ui.label("The vault inventory was observed after the effective date")
            }
        };
    }
    match report {
        Report::Npm(report) => show_files(ui, &report.files, true, |ui, setting| {
            ui.label(format!("Registry {} · {}", setting.registry, setting.role));
        }),
        Report::Kubeconfig(report) => show_files(ui, &report.files, true, |ui, setting| {
            ui.label(format!("Context {} · {}", setting.context, setting.role));
        }),
        Report::Maven(report) => show_files(ui, &report.files, true, |ui, setting| {
            ui.label(format!("Server {} · {}", setting.server, setting.role));
        }),
        Report::PipTls(report) => show_files(ui, &report.files, true, |ui, setting| {
            ui.label(format!("[{}] · {}", setting.section.name(), setting.role));
        }),
        Report::AwsProfile(report) => {
            ui.small("Declarations apply to files. Profile usage requires separate evidence.");
            show_files(ui, &report.files, false, |ui, setting| {
                ui.label(ds_sdk::aws_profiles::profile_id(usize::from(
                    setting.profile,
                )));
            })
        }
        Report::Gradle(report) => show_files(ui, &report.files, true, |ui, setting| {
            ui.label(setting.replace('-', " "));
        }),
        Report::CargoRegistry(report) => {
            ui.small(format!(
                "{} unmatched · {} ambiguous",
                report.cargo_registry.unmatched, report.cargo_registry.ambiguous,
            ));
            show_files(ui, &report.files, false, |ui, setting| {
                ui.label(*setting);
            })
        }
        Report::GitCredential(report) => {
            if report.git_credential_files.includes_declared {
                ui.small("Include paths declared · Outside coverage");
            }
            show_files(ui, &report.files, true, |ui, setting| {
                ui.label(format!(
                    "Store helper {} · {}",
                    setting.declaration,
                    setting.scope.label()
                ));
            })
        }
        Report::OpenVpn(report) => show_files(ui, &report.files, true, |ui, setting| {
            let role = setting.role.label();
            let declaration = setting.declaration;
            ui.label(match setting.connection {
                Some(connection) => {
                    format!("Declaration {declaration} · {role} · Connection {connection}")
                }
                None => format!("Declaration {declaration} · {role}"),
            });
        }),
        Report::NetworkManager(report) => show_files(ui, &report.files, true, |ui, setting| {
            ui.label(setting.role.label());
        }),
        Report::Compose(report) => {
            use super::compose_comparison::{
                show_build_coverage, show_config_coverage, show_coverage, show_mount_coverage,
            };
            ui.collapsing("Compose declaration coverage", |ui| {
                show_coverage(
                    ui,
                    &report.compose_secrets.services,
                    report.matched_references,
                );
                if let Some(builds) = report.compose_builds {
                    show_build_coverage(ui, builds);
                }
                if let Some(mounts) = report.compose_mounts {
                    show_mount_coverage(ui, mounts);
                }
                if let Some(environment) = report.compose_environment {
                    super::systemd_comparison::show_environment_coverage(ui, &environment.services);
                }
                if let Some(configs) = report.compose_configs {
                    show_config_coverage(ui, configs);
                }
            });
            show_files(ui, &report.files, true, |ui, setting| {
                ui.label(format!(
                    "Service {} · {}",
                    setting.service,
                    setting.role.replace('_', " ")
                ));
            })
        }
        Report::AnsibleVault(report) => show_files(ui, &report.files, true, |ui, setting| {
            let label = match setting.role {
                "password-source" => setting.origin.label(),
                "vault-yaml" => "Vault values in YAML",
                _ => "Vault envelope",
            };
            ui.label(format!("Declaration {} · {label}", setting.declaration));
        }),
        Report::SshConfig(report) => show_file_rows(
            ui,
            report
                .files
                .iter()
                .map(|file| (&file.review, Some(file.format))),
            false,
            |ui, setting| {
                ui.label(format!("Block {} · {}", setting.block, setting.role));
            },
        ),
        Report::ApacheAuth(report) => show_files(ui, &report.files, true, |ui, setting| {
            ui.label(format!(
                "AuthUserFile {} · {}",
                setting.declaration,
                setting.scope.label()
            ));
        }),
        Report::GoogleExternalAccount(report) => {
            match report.google_external_account.token_file {
                FileReference::Unselected {} => {
                    ui.small("Subject token file outside the selection");
                }
                FileReference::Deferred {} => {
                    ui.small("Subject token file resolution deferred");
                }
                FileReference::Selected { .. } | FileReference::Empty {} => {}
            }
            show_files(ui, &report.files, false, |ui, setting| {
                ui.label(*setting);
            })
        }
        Report::Systemd(review) => show_systemd(ui, review),
        Report::NginxCertificates(review) => show_nginx_certificates(ui, review),
        Report::NginxTrustBundle(review) => show_nginx_trust_bundle(ui, review),
        Report::NginxCrls(review) => show_nginx_crls(ui, review),
        Report::ApacheCrls(review) => show_apache_crls(ui, review),
        Report::NginxProxyTls(report) => {
            if report.has_includes {
                ui.small("Include directives outside this view");
            }
            if !report.unresolved.is_empty() {
                ui.collapsing("Unresolved proxy TLS files", |ui| {
                    for row in &report.unresolved {
                        let status = match row.file {
                            FileReference::Unselected {} => "Outside selection",
                            FileReference::Deferred {} => "Deferred",
                            FileReference::Empty {} => "Empty",
                            FileReference::Selected { .. } => continue,
                        };
                        ui.label(format!(
                            "{} · {status}",
                            proxy_tls_setting_label(&row.setting)
                        ));
                    }
                });
            }
            show_files(ui, &report.files, true, |ui, setting| {
                ui.label(proxy_tls_setting_label(setting));
            })
        }
        Report::Keepass(report) => show_keepass_files(ui, report),
    }
}

fn proxy_tls_setting_label(setting: &nginx_proxy_tls_workloads::Setting) -> String {
    format!(
        "{} · {} {}",
        setting.role.label(),
        setting.scope.label(),
        setting.block,
    )
}
fn show_nginx_trust_bundle(
    ui: &mut egui::Ui,
    report: &nginx_tls_certificates::trust_bundle::Report<'_>,
) -> Option<String> {
    let mut selected = None;
    ui.small(format!(
        "Certificates observed at {}",
        report.inventory_observed_at
    ));
    if report.nginx.has_includes {
        ui.small("Include directives outside the selected fragment");
    }
    if report.certificate_links_effective {
        if let Some(page) = report.bundle_page {
            ui.small(format!(
                "Bundle page starts at position {} · {} total",
                page.start, page.total
            ));
        }
        ui.horizontal_wrapped(|ui| {
            for member in &report.members {
                if ui
                    .button(format!(
                        "occ.{:05} · Certificate {}",
                        member.binding.ordinal, member.in_file
                    ))
                    .clicked()
                {
                    selected = Some(member.binding.occurrence.clone());
                }
            }
        });
    } else {
        ui.small("The certificate inventory follows the effective date");
    }
    let file = show_files(ui, &report.nginx.files, true, |ui, setting| {
        if let Some(role) = setting.authority_role {
            ui.label(format!(
                "{} · {} {}",
                role.label(),
                setting.scope.label(),
                setting.block
            ));
        }
    });
    selected.or(file)
}

fn show_nginx_crls(
    ui: &mut egui::Ui,
    report: &nginx_tls_certificates::revocation::Report<'_>,
) -> Option<String> {
    let directive = report.peer.directive();
    let selected = show_crl_bindings(
        ui,
        directive,
        &report.verification_at,
        report.path_verified,
        report.nginx.has_includes,
        report.crl_links_effective,
        &report.bindings,
    );
    let file = show_files(ui, &report.nginx.files, true, |ui, setting| {
        ui.label(format!(
            "{directive} · {} {}",
            setting.scope.label(),
            setting.block
        ));
    });
    selected.or(file)
}

fn show_apache_crls(
    ui: &mut egui::Ui,
    report: &apache_tls_certificates::revocation::Report<'_>,
) -> Option<String> {
    let selected = show_crl_bindings(
        ui,
        report.directive,
        &report.verification_at,
        report.path_verified,
        report.apache.has_includes,
        report.crl_links_effective,
        &report.bindings,
    );
    for declaration in &report.apache.declarations {
        let status = match declaration.target {
            TlsFileTarget::Selected { .. } => continue,
            TlsFileTarget::Unselected => "File outside the selection",
            TlsFileTarget::Deferred => "File resolution deferred",
            TlsFileTarget::Empty => "Empty file reference",
        };
        ui.small(format!(
            "Declaration {} · {} · {status}",
            declaration.setting.declaration,
            declaration.setting.scope.label()
        ));
    }
    let file = show_files(ui, &report.apache.files, true, |ui, setting| {
        ui.label(format!(
            "Declaration {} · {}",
            setting.declaration,
            setting.scope.label()
        ));
    });
    selected.or(file)
}

fn show_crl_bindings(
    ui: &mut egui::Ui,
    directive: &str,
    verification_at: &str,
    path_verified: bool,
    has_includes: bool,
    links_effective: bool,
    bindings: &[nginx_tls_certificates::revocation::Binding<'_>],
) -> Option<String> {
    let mut selected = None;
    ui.label(if path_verified {
        "Verified path"
    } else {
        "Path refused · Revoked certificate"
    });
    ui.small(format!("Evaluated {verification_at} · {directive}"));
    if has_includes {
        ui.small("Include directives outside the selected fragment");
    }
    if !links_effective {
        ui.small("The recorded check or declaration follows the effective date");
    } else if bindings.is_empty() {
        ui.small("The recorded checks used no CRL from these declarations");
    }
    for binding in bindings {
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(format!("{} · List {}", binding.file, binding.in_file + 1))
                .clicked()
            {
                selected = Some(binding.file.clone());
            }
            ui.label(format!("Certificate version.{}", binding.check.certificate));
            if let Some(revoked) = binding.check.revoked_at.and_then(ds_sdk::x509_instant) {
                ui.colored_label(
                    egui::Color32::GOLD,
                    format!("Revocation recorded {revoked}"),
                );
            }
        });
    }
    selected
}

fn show_nginx_certificates(
    ui: &mut egui::Ui,
    report: &nginx_tls_certificates::Report<'_>,
) -> Option<String> {
    let mut selected = None;
    ui.horizontal_wrapped(|ui| {
        ui.small(format!(
            "Certificate path verified at {}",
            report.verification_at
        ));
        let leaf_label = if report.verified_path.usage.is_some() {
            "Verified proxy client leaf"
        } else {
            "Verified server leaf"
        };
        if ui.button(leaf_label).clicked() {
            selected = Some(report.leaf_version.clone());
        }
        for binding in &report.bindings {
            if ui
                .button(format!("Leaf · occ.{:05} · position 0", binding.ordinal))
                .clicked()
            {
                selected = Some(binding.occurrence.clone());
            }
        }
    });
    if report.nginx.has_includes {
        ui.small("Include directives outside the selected fragment");
    }
    if !report.certificate_links_effective {
        ui.small("Certificate verification follows the effective date");
    }
    let key_file = show_tls_key_files(ui, &report.declared_key_files, |scope| scope.label());
    let file = show_files(ui, &report.nginx.files, true, |ui, setting| {
        ui.label(format!(
            "{} {} · Certificate declaration {}",
            setting.scope.label(),
            setting.block,
            setting.declaration,
        ));
    });
    selected.or(file).or(key_file)
}

pub(super) fn show_tls_key_files<S>(
    ui: &mut egui::Ui,
    files: &[DeclaredTlsKeyFile<S>],
    scope_label: impl Fn(&S) -> &'static str,
) -> Option<String> {
    if files.is_empty() {
        return None;
    }
    ui.heading("Declared key files");
    egui::ScrollArea::vertical()
        .id_salt("declared-tls-key-files")
        .max_height(155.0)
        .show(ui, |ui| {
            let mut selected = None;
            for file in files {
                let label = tls_key_file_label(file, &scope_label);
                if let TlsFileTarget::Selected { node_id, .. } = &file.target {
                    if ui.button(label).clicked() {
                        selected = Some(node_id.clone());
                    }
                } else {
                    ui.small(label);
                }
            }
            selected
        })
        .inner
}

pub(super) fn show_comparison_key_files<S>(
    ui: &mut egui::Ui,
    files: &[DeclaredTlsKeyFile<S>],
    scope_label: impl Fn(&S) -> &'static str,
) {
    if files.is_empty() {
        return;
    }
    ui.strong("Declared key files");
    for file in files {
        ui.label(tls_key_file_label(file, &scope_label));
    }
}

fn tls_key_file_label<S>(
    file: &DeclaredTlsKeyFile<S>,
    scope_label: impl Fn(&S) -> &'static str,
) -> String {
    let scope = scope_label(&file.scope);
    let scope = file
        .block
        .map_or_else(|| scope.to_string(), |block| format!("{scope} {block}"));
    let target = match file.target {
        TlsFileTarget::Selected { ordinal, .. } => format!("occ.{ordinal:05}"),
        TlsFileTarget::Unselected => "Outside selection".into(),
        TlsFileTarget::Deferred => "Deferred".into(),
        TlsFileTarget::Empty => "Empty".into(),
    };
    format!(
        "{} · {scope} · Declaration {} · {target}",
        file.role.label(),
        file.declaration
    )
}

pub(super) fn show_key_declaration_changes(ui: &mut egui::Ui, changes: &[TlsKeyDeclarationChange]) {
    if changes.is_empty() {
        return;
    }
    ui.strong("Key declaration changes");
    for change in changes {
        ui.label(format!(
            "{} · {} → {}",
            change.role.label(),
            key_declaration_counts(change.earlier),
            key_declaration_counts(change.later),
        ));
    }
}

fn key_declaration_counts(counts: TlsKeyDeclarationCounts) -> String {
    let labels: Vec<_> = [
        (counts.in_certificate_file, "in certificate file"),
        (counts.in_separate_files, "in separate files"),
        (counts.unselected, "outside selection"),
        (counts.deferred, "deferred"),
        (counts.empty, "empty"),
    ]
    .into_iter()
    .filter(|&(count, _)| count > 0)
    .map(|(count, label)| format!("{count} {label}"))
    .collect();
    if labels.is_empty() {
        "No declarations".into()
    } else {
        labels.join(", ")
    }
}

fn show_systemd(ui: &mut egui::Ui, review: &Systemd<'_>) -> Option<String> {
    let mut selected = None;
    if let Systemd::Certificates(report) = review {
        ui.small(format!(
            "Certificate path verified at {}",
            report.verification_at
        ));
        if !report.certificate_links_effective {
            ui.small("Certificate verification follows the effective date");
        }
        ui.horizontal_wrapped(|ui| {
            for binding in &report.bindings {
                if ui
                    .button(format!(
                        "Certificate {} · occ.{:05} · position {}",
                        binding.certificate, binding.ordinal, binding.in_file,
                    ))
                    .clicked()
                {
                    selected = Some(binding.occurrence.clone());
                }
            }
        });
    }
    let file = show_files(ui, &review.workloads().files, false, |ui, setting| {
        if setting.role == "unit-fragment" {
            ui.label("Unit fragment");
        } else {
            ui.label(format!(
                "{} · unit occ.{:05}",
                setting.role.replace('-', " "),
                setting.unit_ordinal,
            ));
        }
    });
    selected.or(file)
}

fn show_keepass_files(ui: &mut egui::Ui, report: &keepass_workloads::Report<'_>) -> Option<String> {
    ui.small("Declarations apply to files. Entry usage requires separate evidence.");
    egui::ScrollArea::vertical()
        .id_salt("keepass-workload-references")
        .show(ui, |ui| {
            let mut selected = None;
            for file in &report.files {
                if ui
                    .button(format!("{} · occ.{:05}", file.role.label(), file.ordinal))
                    .clicked()
                {
                    selected = Some(file.role.node_id().into());
                }
                ui.horizontal_wrapped(|ui| {
                    for declaration in &file.declarations.active {
                        let workload = declaration.workload();
                        if ui.button(format!("Declared workload {workload}")).clicked() {
                            selected = Some(format!("workload.{workload}"));
                        }
                    }
                    if file.declarations.active.is_empty() {
                        ui.small("No active declarations");
                    }
                    show_counts(
                        ui,
                        file.declarations.ended,
                        file.declarations.not_yet_effective,
                        file.declared_after_known_at,
                    );
                });
                ui.separator();
            }
            selected
        })
        .inner
}

fn show_counts(ui: &mut egui::Ui, ended: usize, future: usize, learned_later: usize) {
    if ended > 0 {
        ui.small(format!("{ended} ended"));
    }
    if future > 0 {
        ui.small(format!("{future} not yet effective"));
    }
    if learned_later > 0 {
        ui.small(format!("{learned_later} declared after the knowledge date"));
    }
}

fn show_files<Role>(
    ui: &mut egui::Ui,
    files: &[FileReview<'_, Role>],
    label_configuration: bool,
    show_role: impl Fn(&mut egui::Ui, &Role),
) -> Option<String> {
    show_file_rows(
        ui,
        files.iter().map(|file| (file, None)),
        label_configuration,
        show_role,
    )
}

fn show_file_rows<'row, 'capture: 'row, Role: 'row>(
    ui: &mut egui::Ui,
    files: impl IntoIterator<Item = (&'row FileReview<'capture, Role>, Option<&'static str>)>,
    label_configuration: bool,
    show_role: impl Fn(&mut egui::Ui, &Role),
) -> Option<String> {
    egui::ScrollArea::vertical()
        .id_salt("config-workload-references")
        .show(ui, |ui| {
            let mut selected = None;
            for (file, format) in files {
                ui.horizontal_wrapped(|ui| {
                    let sample = format!("sample.{:02}", file.sample);
                    if ui
                        .button(format!("occ.{:05} · {sample}", file.ordinal))
                        .clicked()
                    {
                        selected = Some(sample);
                    }
                    if label_configuration && file.sample == 0 {
                        ui.label("Configuration");
                    }
                    if let Some(format) = format {
                        ui.label(format);
                    }
                    for setting in &file.settings {
                        show_role(ui, setting);
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    for declaration in &file.declarations.active {
                        let workload = declaration.workload();
                        if ui.button(format!("Declared workload {workload}")).clicked() {
                            selected = Some(format!("workload.consumer.{workload}"));
                        }
                    }
                    show_counts(
                        ui,
                        file.declarations.ended,
                        file.declarations.not_yet_effective,
                        file.declared_after_known_at,
                    );
                    if file.declarations.active.is_empty() {
                        ui.small("No active declarations");
                    }
                });
                ui.separator();
            }
            selected
        })
        .inner
}
