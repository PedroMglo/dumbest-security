use crate::View;
use ds_sdk::{
    kubernetes::{
        CertificateEvidence, Findings, Missing, PullCredentialEvidence, RegistrySecretKind,
        ServiceAccountOrigin, ServiceAccountSelection, Window,
    },
    overview::CredentialValueKind,
    KubernetesReferenceLocation as Location,
};
use egui::{Color32, Ui};

pub(super) fn location_label(location: Location) -> &'static str {
    match location {
        Location::EnvironmentKey => "Environment key",
        Location::EnvironmentSource => "Environment source",
        Location::SecretVolume => "Secret volume",
        Location::ProjectedVolume => "Projected volume",
        Location::SecretVolumeSubPath => "Secret volume subpath",
        Location::ProjectedVolumeSubPath => "Projected volume subpath",
        Location::SecretVolumeSubPathExpression => "Secret volume subpath expression",
        Location::ProjectedVolumeSubPathExpression => "Projected volume subpath expression",
        Location::ImagePull => "Image pull",
        Location::IngressTls => "Ingress TLS",
        Location::ServiceAccountImagePull => "Image pull via ServiceAccount",
    }
}

pub(super) fn window_label(window: Window) -> &'static str {
    match window {
        Window::Future => "Before validity window",
        Window::Within => "Within validity window",
        Window::Expired => "Expired",
    }
}

pub(super) fn show_service_account_origin(ui: &mut Ui, origin: ServiceAccountOrigin) {
    let label = match origin.selection {
        ServiceAccountSelection::Named => "Named ServiceAccount",
        ServiceAccountSelection::Defaulted => "Default ServiceAccount",
    };
    ui.small(format!(
        "{label} {} · occ.{:05}",
        origin.account, origin.occurrence
    ));
}

pub(super) fn show_registry_evidence(
    ui: &mut Ui,
    kind: RegistrySecretKind,
    evidence: &PullCredentialEvidence,
) {
    ui.label(match kind {
        RegistrySecretKind::DockerConfigJson => "Docker config JSON",
        RegistrySecretKind::DockerCfg => "Legacy Docker config",
    });
    match evidence {
        PullCredentialEvidence::Missing => {
            ui.label("Registry configuration field missing");
        }
        PullCredentialEvidence::Unavailable => {
            ui.label("Registry evidence unavailable");
        }
        PullCredentialEvidence::Observed {
            entries,
            credential_value_kinds,
        } => {
            ui.label(format!("Registry entries · {entries}"));
            for kind in credential_value_kinds {
                ui.small(match kind {
                    CredentialValueKind::Empty => "Empty field",
                    CredentialValueKind::Reference => "Reference-shaped field",
                    CredentialValueKind::Literal => "Literal-shaped field",
                    CredentialValueKind::Unclassified => "Unclassified field",
                });
            }
        }
    }
}

pub(super) fn show<'a>(
    ui: &mut Ui,
    findings: &'a Findings,
    unresolved_only: &mut bool,
) -> Option<(&'a str, View)> {
    ui.heading("Kubernetes references");
    let unresolved = findings
        .requests
        .iter()
        .filter(|item| item.missing.is_some())
        .count();
    ui.label(format!(
        "{} Secrets · {} workloads · {} unresolved",
        findings.secrets, findings.workloads, unresolved
    ));
    if findings.skipped_objects != 0 {
        ui.small(format!("{} unsupported objects", findings.skipped_objects));
    }
    if let Some(sources) = &findings.recorded_sources {
        ui.collapsing(
            format!(
                "Capture {} · {} source files",
                sources.capture.sequence,
                sources.ordinals.len()
            ),
            |ui| {
                for ordinal in &sources.ordinals {
                    ui.monospace(format!("occ.{ordinal:05}"));
                }
                if let Some(objects) = &findings.object_occurrences {
                    for (kind, occurrences) in [
                        ("asset", &objects.secrets),
                        ("workload", &objects.workloads),
                    ] {
                        for (index, ordinal) in occurrences.iter().enumerate() {
                            ui.small(format!("{kind}.{} · occ.{ordinal:05}", index + 1));
                        }
                    }
                }
            },
        );
    }
    let mut selected = None;
    if !findings.tls_secrets.is_empty() {
        ui.collapsing("TLS certificates", |ui| {
            egui::ScrollArea::vertical()
                .id_salt("kubernetes-tls-certificates")
                .max_height(240.)
                .show(ui, |ui| {
                    for tls in &findings.tls_secrets {
                        ui.horizontal_wrapped(|ui| {
                            if ui.small_button(&tls.secret).clicked() {
                                selected = Some((tls.secret.as_str(), View::Impact));
                            }
                            ui.small(format!("occ.{:05}", tls.secret_occurrence));
                            if let Some(key) = tls.certificate_key {
                                ui.small(format!("Certificate field {key}"));
                            } else if matches!(tls.evidence, CertificateEvidence::Observed { .. }) {
                                ui.small("Secret-level certificate evidence");
                            }
                            match &tls.evidence {
                                CertificateEvidence::Missing => {
                                    ui.label("Certificate field missing");
                                }
                                CertificateEvidence::Unavailable => {
                                    ui.label("Certificate evidence unavailable");
                                }
                                CertificateEvidence::Observed { certificates } => {
                                    for certificate in certificates {
                                        if ui.small_button(&certificate.id).clicked() {
                                            selected =
                                                Some((certificate.id.as_str(), View::Impact));
                                        }
                                        ui.small(format!(
                                            "{} · {} to {}",
                                            window_label(certificate.window),
                                            certificate.not_before,
                                            certificate.not_after
                                        ));
                                    }
                                }
                            }
                        });
                    }
                });
        });
    }
    if !findings.registry_secrets.is_empty() {
        ui.collapsing("Registry credentials", |ui| {
            egui::ScrollArea::vertical()
                .id_salt("kubernetes-registry-credentials")
                .max_height(240.)
                .show(ui, |ui| {
                    for registry in &findings.registry_secrets {
                        ui.horizontal_wrapped(|ui| {
                            if ui.small_button(&registry.secret).clicked() {
                                selected = Some((registry.secret.as_str(), View::Impact));
                            }
                            ui.small(format!("occ.{:05}", registry.secret_occurrence));
                            show_registry_evidence(ui, registry.kind, &registry.evidence);
                        });
                        if !registry.image_pull_workloads.is_empty() {
                            ui.horizontal_wrapped(|ui| {
                                ui.small("Image pull");
                                for workload in &registry.image_pull_workloads {
                                    if ui.small_button(workload).clicked() {
                                        selected = Some((workload.as_str(), View::Lineage));
                                    }
                                }
                            });
                        }
                        ui.separator();
                    }
                });
        });
    }
    ui.checkbox(unresolved_only, "Unresolved only");
    let rows: Vec<_> = findings
        .requests
        .iter()
        .filter(|item| !*unresolved_only || item.missing.is_some())
        .collect();
    if rows.is_empty() {
        ui.label("No matching references");
        return selected;
    }
    egui::ScrollArea::both()
        .id_salt(("kubernetes-references", *unresolved_only))
        .show_rows(ui, 24., rows.len(), |ui, range| {
            for item in &rows[range] {
                ui.horizontal(|ui| {
                    ui.set_min_height(24.);
                    if ui.small_button(&item.workload).clicked() {
                        selected = Some((item.workload.as_str(), View::Lineage));
                    }
                    if let Some(ordinal) = item.workload_occurrence {
                        ui.small(format!("occ.{ordinal:05}"));
                    }
                    ui.label(location_label(item.location));
                    if let Some(target) = item.target() {
                        if ui.small_button(target).clicked() {
                            selected = Some((target, View::Impact));
                        }
                        ui.small("Inferred");
                    }
                    if let Some(ordinal) = item.secret_occurrence {
                        ui.small(format!("Secret occ.{ordinal:05}"));
                    }
                    if let Some(origin) = item.service_account {
                        show_service_account_origin(ui, origin);
                    }
                    if let Some(missing) = item.missing {
                        ui.colored_label(
                            Color32::GOLD,
                            match missing {
                                Missing::SecretNotSupplied => "Secret not supplied",
                                Missing::KeyNotDeclared => "Key not declared",
                                Missing::MountPathUnresolved => "Mount path unresolved",
                            },
                        );
                    }
                    if item.optional {
                        ui.small("Optional");
                    }
                    ui.small(item.id());
                });
            }
        });
    selected
}
