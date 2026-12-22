use crate::{
    kubernetes::{
        location_label, show_registry_evidence, show_service_account_origin, window_label,
    },
    Explorer, View,
};
use ds_sdk::kubernetes::{
    comparison::{
        Availability, CertificateMatches, Change, Changes, Reference, RegistryChange,
        RegistryChangeKind, RegistryEndpoint, TlsChange, TlsChangeKind, TlsEndpoint,
        UnpairedWorkload,
    },
    CertificateEvidence,
};
use egui::{Color32, Ui};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Changes,
    Earlier,
    Later,
}

pub struct KubernetesComparison<'a> {
    report: Changes<'a>,
    endpoints: [Explorer<'a>; 2],
    tab: Tab,
}

impl<'a> KubernetesComparison<'a> {
    pub fn new(report: Changes<'a>, endpoints: [Explorer<'a>; 2]) -> Self {
        Self {
            report,
            endpoints,
            tab: Tab::Changes,
        }
    }

    pub fn show_window(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("kubernetes-comparison").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Kubernetes comparison");
                ui.label("Synthetic");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
            ui.horizontal_wrapped(|ui| {
                for (side, date, capture) in [
                    (
                        "Earlier",
                        self.report.earlier_at,
                        self.report.earlier_capture,
                    ),
                    ("Later", self.report.later_at, self.report.later_capture),
                ] {
                    if let Some(sequence) = capture {
                        ui.label(format!("{side} capture {sequence} · {date}"));
                    } else {
                        ui.label(format!("{side} {date}"));
                    }
                }
                ui.label(format!("Compared {}", self.report.compared_at));
            });
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Changes, "Changes");
                ui.selectable_value(&mut self.tab, Tab::Earlier, "Earlier capture");
                ui.selectable_value(&mut self.tab, Tab::Later, "Later capture");
            });
        });
        match self.tab {
            Tab::Changes => {
                egui::CentralPanel::default()
                    .show(ctx, |ui| {
                        if let Some((tab, id, view)) = show_changes(ui, &self.report) {
                            let endpoint = &mut self.endpoints[usize::from(tab == Tab::Later)];
                            if endpoint.select(&id) {
                                endpoint.set_view(view);
                                self.tab = tab;
                            }
                        }
                    })
                    .inner
            }
            Tab::Earlier => self.endpoints[0].show(ctx),
            Tab::Later => self.endpoints[1].show(ctx),
        }
    }
}

type Selection = (Tab, String, View);

fn show_changes(ui: &mut Ui, report: &Changes<'_>) -> Option<Selection> {
    ui.label(format!(
        "Matched workloads {} · Unchanged references {}",
        report.matched_workloads, report.unchanged
    ));
    ui.small("Observed declarations. Runtime use is unknown.");
    let matches = report.tls_certificate_matches;
    if !matches.is_empty() {
        ui.small(format!(
            "TLS Secret pairs {} · Exact certificate matches {}",
            matches.len(),
            matches
                .iter()
                .map(|entry| entry.identical.len())
                .sum::<usize>(),
        ));
    }
    let mut selected = tls_changes(ui, &report.tls_changes, matches);
    selected = registry_changes(ui, &report.registry_changes).or(selected);
    for (side, workloads, skipped) in [
        (
            Tab::Earlier,
            &report.earlier_only_workloads,
            report.earlier_skipped_objects,
        ),
        (
            Tab::Later,
            &report.later_only_workloads,
            report.later_skipped_objects,
        ),
    ] {
        if skipped > 0 {
            ui.small(format!(
                "{} capture skipped {skipped} unsupported objects",
                label(side)
            ));
        }
        selected = unpaired(ui, side, workloads).or(selected);
    }
    if report.changes.is_empty() {
        ui.label("No reference changes among matched workloads");
        return selected;
    }
    egui::ScrollArea::both().show_rows(ui, 68., report.changes.len(), |ui, range| {
        for change in &report.changes[range] {
            ui.vertical(|ui| {
                ui.set_min_height(68.);
                ui.separator();
                match change {
                    Change::ObservedEarlierOnly { earlier } => {
                        ui.strong("Observed earlier only");
                        selected = endpoint(ui, Tab::Earlier, earlier).or(selected.take());
                    }
                    Change::ObservedLaterOnly { later } => {
                        ui.strong("Observed later only");
                        selected = endpoint(ui, Tab::Later, later).or(selected.take());
                    }
                    Change::Revised { earlier, later } => {
                        ui.strong("Revised reference");
                        selected = endpoint(ui, Tab::Earlier, earlier).or(selected.take());
                        selected = endpoint(ui, Tab::Later, later).or(selected.take());
                    }
                }
            });
        }
    });
    selected
}

fn registry_changes(ui: &mut Ui, changes: &[RegistryChange]) -> Option<Selection> {
    if changes.is_empty() {
        return None;
    }
    let mut selected = None;
    ui.collapsing("Registry credential changes", |ui| {
        egui::ScrollArea::vertical()
            .id_salt("kubernetes-registry-changes")
            .max_height(280.)
            .show(ui, |ui| {
                for change in changes {
                    ui.separator();
                    ui.strong(match change.change {
                        RegistryChangeKind::ObservedEarlierOnly => "Earlier registry evidence only",
                        RegistryChangeKind::ObservedLaterOnly => "Later registry evidence only",
                        RegistryChangeKind::EvidenceChanged => "Registry evidence changed",
                        RegistryChangeKind::ImagePullConsumersChanged => {
                            "Image-pull consumers changed"
                        }
                    });
                    for (tab, endpoint) in
                        [(Tab::Earlier, &change.earlier), (Tab::Later, &change.later)]
                    {
                        if let Some(endpoint) = endpoint {
                            selected =
                                registry_endpoint(ui, tab, endpoint, change).or(selected.take());
                        }
                    }
                }
            });
    });
    selected
}

fn registry_endpoint(
    ui: &mut Ui,
    tab: Tab,
    endpoint: &RegistryEndpoint,
    change: &RegistryChange,
) -> Option<Selection> {
    let mut selected = None;
    ui.horizontal_wrapped(|ui| {
        ui.label(label(tab));
        let secret = format!("asset.{}", endpoint.secret);
        if ui.small_button(&secret).clicked() {
            selected = Some((tab, secret, View::Impact));
        }
        if let Some(occurrence) = endpoint.secret_occurrence {
            ui.small(format!("Secret occ.{occurrence:05}"));
        }
        if let Some(observation) = &endpoint.observation {
            show_registry_evidence(ui, observation.kind, &observation.evidence);
        } else {
            ui.label("Registry evidence absent in this capture");
        }
    });
    for consumer in &endpoint.image_pull_workloads {
        ui.horizontal_wrapped(|ui| {
            let workload = format!("workload.{}", consumer.workload);
            if ui.small_button(&workload).clicked() {
                selected = Some((tab, workload, View::Lineage));
            }
            if let Some(occurrence) = consumer.occurrence {
                ui.small(format!("Workload occ.{occurrence:05}"));
            }
            let matched = change.matched_image_pull_workloads.iter().any(|pair| {
                consumer.workload
                    == if tab == Tab::Earlier {
                        pair.earlier
                    } else {
                        pair.later
                    }
            });
            ui.small(if matched {
                "Matched image-pull workload"
            } else {
                "Image pull on this side"
            });
        });
    }
    selected
}

fn tls_changes(
    ui: &mut Ui,
    changes: &[TlsChange],
    matches: &[CertificateMatches],
) -> Option<Selection> {
    if changes.is_empty() {
        return None;
    }
    let mut selected = None;
    ui.collapsing("TLS evidence changes", |ui| {
        egui::ScrollArea::vertical()
            .id_salt("kubernetes-tls-evidence-changes")
            .max_height(280.)
            .show(ui, |ui| {
                for change in changes {
                    ui.separator();
                    ui.strong(match change.change {
                        TlsChangeKind::ObservedEarlierOnly => "Earlier TLS evidence only",
                        TlsChangeKind::ObservedLaterOnly => "Later TLS evidence only",
                        TlsChangeKind::EvidenceChanged => "Certificate evidence changed",
                        TlsChangeKind::CertificateContentsChanged => {
                            "Observed certificate bundle changed"
                        }
                        TlsChangeKind::ValidityDatesChanged => "Observed validity dates changed",
                        TlsChangeKind::ValidityWindowsChanged => {
                            "Observed validity windows changed"
                        }
                    });
                    let checked = change.earlier.as_ref().and_then(|endpoint| {
                        matches
                            .iter()
                            .find(|entry| entry.secret.earlier == endpoint.secret)
                    });
                    for (tab, endpoint) in
                        [(Tab::Earlier, &change.earlier), (Tab::Later, &change.later)]
                    {
                        if let Some(endpoint) = endpoint {
                            selected = tls_endpoint(ui, tab, endpoint, checked).or(selected.take());
                        }
                    }
                }
            });
    });
    selected
}

fn tls_endpoint(
    ui: &mut Ui,
    tab: Tab,
    endpoint: &TlsEndpoint,
    checked: Option<&CertificateMatches>,
) -> Option<Selection> {
    let mut selected = None;
    ui.horizontal_wrapped(|ui| {
        ui.label(label(tab));
        let secret = format!("asset.{}", endpoint.secret);
        if ui.small_button(&secret).clicked() {
            selected = Some((tab, secret, View::Impact));
        }
        if let Some(occurrence) = endpoint.secret_occurrence {
            ui.small(format!("Secret occ.{occurrence:05}"));
        }
        if let Some(key) = endpoint.certificate_key {
            ui.small(format!("Certificate field {key}"));
        }
        for ingress in &endpoint.ingresses {
            let id = format!("workload.{}", ingress.workload);
            if ui.small_button(&id).clicked() {
                selected = Some((tab, id, View::Lineage));
            }
            if let Some(occurrence) = ingress.occurrence {
                ui.small(format!("Ingress occ.{occurrence:05}"));
            }
        }
    });
    match &endpoint.evidence {
        None => {
            ui.small("No TLS evidence recorded");
        }
        Some(CertificateEvidence::Missing) => {
            ui.small("Certificate field missing");
        }
        Some(CertificateEvidence::Unavailable) => {
            ui.small("Certificate evidence unavailable");
        }
        Some(CertificateEvidence::Observed { certificates }) => {
            for (index, certificate) in certificates.iter().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button(&certificate.id).clicked() {
                        selected = Some((tab, certificate.id.clone(), View::Impact));
                    }
                    ui.small(format!(
                        "{} · {} to {}",
                        window_label(certificate.window),
                        certificate.not_before,
                        certificate.not_after
                    ));
                    if let Some(checked) = checked {
                        let matched = checked.identical.iter().any(|pair| {
                            let slot = if tab == Tab::Earlier {
                                pair.earlier
                            } else {
                                pair.later
                            };
                            usize::from(slot.get()) == index + 1
                        });
                        ui.small(if matched {
                            "Exact certificate match"
                        } else {
                            "Only in this bundle"
                        });
                    }
                });
            }
        }
    }
    selected
}

fn unpaired(ui: &mut Ui, tab: Tab, workloads: &[UnpairedWorkload]) -> Option<Selection> {
    let mut selected = None;
    if !workloads.is_empty() {
        egui::CollapsingHeader::new(format!(
            "{} only workloads ({})",
            label(tab),
            workloads.len()
        ))
        .show(ui, |ui| {
            for workload in workloads {
                ui.horizontal(|ui| {
                    let id = format!("workload.{}", workload.workload);
                    if ui.small_button(&id).clicked() {
                        selected = Some((tab, id, View::Lineage));
                    }
                    if let Some(ordinal) = workload.occurrence {
                        ui.small(format!("occ.{ordinal:05}"));
                    }
                    ui.label(format!("{} declared references", workload.references));
                });
            }
        });
    }
    selected
}

fn label(tab: Tab) -> &'static str {
    match tab {
        Tab::Earlier => "Earlier",
        Tab::Later => "Later",
        Tab::Changes => "Changes",
    }
}

fn endpoint(ui: &mut Ui, tab: Tab, reference: &Reference) -> Option<Selection> {
    let mut selected = None;
    ui.horizontal(|ui| {
        ui.label(label(tab));
        let workload = format!("workload.{}", reference.workload);
        if ui.small_button(&workload).clicked() {
            selected = Some((tab, workload, View::Lineage));
        }
        if let Some(ordinal) = reference.workload_occurrence {
            ui.small(format!("occ.{ordinal:05}"));
        }
        ui.label(location_label(reference.location));
        ui.small(format!("Slot {}", reference.slot));
        if let Some(asset) = reference.secret_asset {
            let id = format!("asset.{asset}");
            if ui.small_button(&id).clicked() {
                selected = Some((tab, id, View::Impact));
            }
        }
        if let Some(ordinal) = reference.secret_occurrence {
            ui.small(format!("Secret occ.{ordinal:05}"));
        }
        if let Some(origin) = reference.service_account {
            show_service_account_origin(ui, origin);
        }
        match reference.availability {
            Availability::Resolved => ui.label("Resolved"),
            Availability::MountPathUnresolved => {
                ui.colored_label(Color32::GOLD, "Mount path unresolved")
            }
            Availability::KeyNotDeclared => ui.colored_label(Color32::GOLD, "Key not declared"),
            Availability::SecretNotSupplied => {
                ui.colored_label(Color32::GOLD, "Secret not supplied")
            }
        };
        ui.small(if reference.optional {
            "Optional"
        } else {
            "Required"
        });
    });
    selected
}
