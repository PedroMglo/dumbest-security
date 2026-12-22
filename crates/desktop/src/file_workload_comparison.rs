use ds_sdk::{
    cargo_registry_workloads::comparison as cargo,
    file_object_history::Capture,
    file_workloads::WorkloadChange,
    google_external_account_workloads::comparison as google,
    gradle_workloads::comparison as gradle,
    pip_tls_workloads::comparison::{
        self as pip, Change, DeclarationState, FileEvidence, FileRole,
    },
    FileReference,
};

pub(super) enum Report<'a> {
    Pip(pip::Report<'a>),
    Gradle(gradle::Report<'a>),
    CargoRegistry(cargo::Report<'a>),
    GoogleExternalAccount(google::Report<'a>),
}

impl Report<'_> {
    pub(super) fn banner(&self) -> &'static str {
        match self {
            Self::Pip(_) => "Synthetic pip TLS comparison",
            Self::Gradle(_) => "Synthetic Gradle comparison",
            Self::CargoRegistry(_) => "Synthetic Cargo registry comparison",
            Self::GoogleExternalAccount(_) => "Synthetic Google external account comparison",
        }
    }

    pub(super) fn tab(&self) -> (super::View, &'static str) {
        match self {
            Self::Pip(_) => (
                super::View::PipTlsWorkloadComparison,
                "pip TLS workload comparison",
            ),
            Self::Gradle(_) => (
                super::View::GradleWorkloadComparison,
                "Gradle workload comparison",
            ),
            Self::CargoRegistry(_) => (
                super::View::CargoRegistryWorkloadComparison,
                "Cargo registry workload comparison",
            ),
            Self::GoogleExternalAccount(_) => (
                super::View::GoogleExternalAccountWorkloadComparison,
                "Google external account workload comparison",
            ),
        }
    }
}

struct Endpoint<'a> {
    capture: &'a Capture,
    effective_at: &'a str,
    known_at: &'a str,
    references_through: i64,
    receipt: Option<i64>,
    links_effective: bool,
    late_settings: &'static str,
    outside_selection: usize,
    after_known_at: usize,
    source: Option<String>,
}

pub(super) fn show(ui: &mut egui::Ui, report: &Report<'_>) -> Option<String> {
    macro_rules! endpoints {
        ($report:ident, $links_effective:ident, $late_settings:literal) => {
            [&$report.earlier, &$report.later].map(|endpoint| Endpoint {
                capture: endpoint.capture,
                effective_at: &endpoint.effective_at,
                known_at: &endpoint.known_at,
                references_through: endpoint.references_through,
                receipt: endpoint.reference_coverage.receipt,
                links_effective: endpoint.$links_effective,
                late_settings: $late_settings,
                outside_selection: endpoint.declarations_outside_selection,
                after_known_at: endpoint.declarations_after_known_at,
                source: None,
            })
        };
    }
    match report {
        Report::Pip(report) => show_pair(
            ui,
            "Compare pip TLS workloads",
            "pip-tls-workload-comparison",
            endpoints!(
                report,
                pip_tls_links_effective,
                "TLS settings observed after the effective date"
            ),
            &report.workloads,
            role_label,
        ),
        Report::Gradle(report) => show_pair(
            ui,
            "Compare Gradle workloads",
            "gradle-workload-comparison",
            endpoints!(
                report,
                gradle_links_effective,
                "Gradle settings observed after the effective date"
            ),
            &report.workloads,
            |role| role.label().replace('-', " "),
        ),
        Report::CargoRegistry(report) => show_cargo_registry(
            ui,
            report,
            endpoints!(
                report,
                registry_links_effective,
                "Registry links observed after the effective date"
            ),
        ),
        Report::GoogleExternalAccount(report) => {
            let mut endpoints = endpoints!(
                report,
                declaration_links_effective,
                "Token file reference observed after the effective date"
            );
            for (endpoint, review) in endpoints.iter_mut().zip([&report.earlier, &report.later]) {
                let source = review.google_external_account;
                let status = match source.token_file {
                    FileReference::Selected { .. } => "Selected",
                    FileReference::Unselected {} => "Outside the selection",
                    FileReference::Deferred {} => "Unresolved",
                    FileReference::Empty {} => "Empty",
                };
                endpoint.source = Some(format!("{} · {status}", source.token_format.file_label()));
            }
            show_pair(
                ui,
                "Compare Google external account workloads",
                "google-external-account-workload-comparison",
                endpoints,
                &report.workloads,
                |role| match role {
                    google::FileRole::Configuration => "Configuration".into(),
                    google::FileRole::SubjectTokenFile => "Subject token file".into(),
                },
            )
        }
    }
}

fn show_pair<Role: Copy>(
    ui: &mut egui::Ui,
    heading: &str,
    scroll_id: &str,
    endpoints: [Endpoint<'_>; 2],
    workloads: &[WorkloadChange<'_, Role>],
    role_label: impl Fn(Role) -> String,
) -> Option<String> {
    let mut selected = None;
    ui.heading(heading);
    ui.columns(2, |panels| {
        endpoint(&mut panels[0], "Earlier", &endpoints[0]);
        endpoint(&mut panels[1], "Later", &endpoints[1]);
    });
    egui::ScrollArea::vertical()
        .id_salt(scroll_id)
        .show(ui, |ui| {
            if workloads.is_empty() {
                ui.label("No workload declarations visible in these selections");
            }
            for workload in workloads {
                ui.separator();
                ui.columns(2, |panels| {
                    for (panel, side, workload_id) in [
                        (0, "earlier", workload.earlier_workload),
                        (1, "later", workload.later_workload),
                    ] {
                        let ui = &mut panels[panel];
                        let active = workload.files.iter().any(|change| {
                            [change.earlier, change.later][panel].is_some_and(FileEvidence::active)
                        });
                        if let Some(id) = workload_link(ui, side, workload_id, active) {
                            selected = Some(id);
                        }
                    }
                });
                for file in &workload.files {
                    ui.label(format!(
                        "{} · {}",
                        role_label(file.role),
                        change_label(file.change)
                    ));
                    ui.columns(2, |panels| {
                        for (panel, side, capture, evidence) in [
                            (0, "earlier", endpoints[0].capture.sequence, file.earlier),
                            (1, "later", endpoints[1].capture.sequence, file.later),
                        ] {
                            if let Some(evidence) = evidence {
                                if let Some(id) =
                                    show_evidence(&mut panels[panel], side, capture, evidence)
                                {
                                    selected = Some(id);
                                }
                            }
                        }
                    });
                }
            }
        });
    selected
}

fn show_cargo_registry(
    ui: &mut egui::Ui,
    report: &cargo::Report<'_>,
    endpoints: [Endpoint<'_>; 2],
) -> Option<String> {
    let mut selected = None;
    ui.heading("Compare Cargo registry workloads");
    ui.columns(2, |panels| {
        for (index, (side, source)) in [("Earlier", &report.earlier), ("Later", &report.later)]
            .into_iter()
            .enumerate()
        {
            let ui = &mut panels[index];
            endpoint(ui, side, &endpoints[index]);
            ui.small(format!("Registry evidence observed {}", source.observed_at));
            ui.small(format!(
                "{} linked credential files · {} unmatched · {} ambiguous",
                source.cargo_registry.files.len(),
                source.cargo_registry.unmatched,
                source.cargo_registry.ambiguous
            ));
        }
    });
    egui::ScrollArea::vertical()
        .id_salt("cargo-registry-workload-comparison")
        .show(ui, |ui| {
            if report.workloads.is_empty() {
                ui.label("No workload declarations visible in these selections");
            }
            for workload in &report.workloads {
                ui.separator();
                ui.columns(2, |panels| {
                    for (index, (side, workload_id)) in [
                        ("earlier", workload.earlier_workload),
                        ("later", workload.later_workload),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        let ui = &mut panels[index];
                        let manifest = workload
                            .manifest
                            .as_ref()
                            .and_then(|item| [item.earlier, item.later][index]);
                        let credentials = workload
                            .credentials
                            .as_ref()
                            .map_or(&[][..], |item| [&item.earlier[..], &item.later[..]][index]);
                        let active = manifest
                            .into_iter()
                            .chain(credentials.iter().copied())
                            .any(FileEvidence::active);
                        if let Some(id) = workload_link(ui, side, workload_id, active) {
                            selected = Some(id);
                        }
                        let capture = endpoints[index].capture.sequence;
                        if let Some(item) = &workload.manifest {
                            ui.label(format!("Manifest · {}", change_label(item.change)));
                            if let Some(id) =
                                manifest.and_then(|file| show_evidence(ui, side, capture, file))
                            {
                                selected = Some(id);
                            }
                        }
                        if let Some(item) = &workload.credentials {
                            let change = match item.change {
                                Change::FileNotSelected => {
                                    "No linked credential file in one selection"
                                }
                                change => change_label(change),
                            };
                            ui.label(format!("Credential declarations · {change}"));
                            for &file in credentials {
                                if let Some(id) = show_evidence(ui, side, capture, file) {
                                    selected = Some(id);
                                }
                            }
                        }
                    }
                });
            }
        });
    selected
}

fn workload_link(
    ui: &mut egui::Ui,
    side: &str,
    workload: Option<u16>,
    active: bool,
) -> Option<String> {
    match workload {
        Some(id) if active => ui
            .link(format!("Workload {id}"))
            .clicked()
            .then(|| format!("{side}.workload.consumer.{id}")),
        Some(id) => {
            ui.strong(format!("Workload {id}"));
            None
        }
        None => {
            ui.weak("Unpaired");
            None
        }
    }
}

fn endpoint(ui: &mut egui::Ui, label: &str, endpoint: &Endpoint<'_>) {
    ui.strong(format!("{label} · capture {}", endpoint.capture.sequence));
    ui.small(format!("Captured {}", endpoint.capture.completed_at));
    ui.small(format!("Effective {}", endpoint.effective_at));
    ui.small(format!("Known {}", endpoint.known_at));
    let receipt = endpoint
        .receipt
        .map_or("none".to_owned(), |id| id.to_string());
    ui.small(format!(
        "Reference receipt {receipt} · cutoff {}",
        endpoint.references_through
    ));
    if let Some(source) = &endpoint.source {
        ui.small(source);
    }
    if !endpoint.capture.complete {
        ui.small("Partial scan coverage");
    }
    if !endpoint.links_effective {
        ui.small(endpoint.late_settings);
    }
    if endpoint.outside_selection > 0 || endpoint.after_known_at > 0 {
        ui.small(format!(
            "{} outside selection · {} learned after known date",
            endpoint.outside_selection, endpoint.after_known_at,
        ));
    }
}

fn show_evidence(
    ui: &mut egui::Ui,
    side: &str,
    capture: i64,
    evidence: FileEvidence<'_>,
) -> Option<String> {
    match evidence {
        FileEvidence::Selected {
            sample,
            ordinal,
            state,
            declaration,
        } => {
            let link = ui.link(format!("occ.{ordinal:05} · {}", state_label(state)));
            if let Some(declaration) = declaration {
                crate::format_reconciliation::show_declaration(ui, capture, declaration);
            }
            return link.clicked().then(|| format!("{side}.sample.{sample:02}"));
        }
        FileEvidence::Unselected {} => ui.small("Reference outside the selection"),
        FileEvidence::Deferred {} => ui.small("Reference unresolved"),
        FileEvidence::Empty {} => ui.small("Empty setting"),
        FileEvidence::NoSetting {} => ui.small("Setting absent"),
    };
    None
}

fn state_label(state: DeclarationState) -> &'static str {
    match state {
        DeclarationState::Active => "Active declaration",
        DeclarationState::Ended => "Declaration ended",
        DeclarationState::NotYetEffective => "Declaration starts later",
        DeclarationState::NoKnownDeclaration => "No known declaration",
    }
}

fn role_label(role: FileRole) -> String {
    match role {
        FileRole::Configuration {} => "Configuration".into(),
        FileRole::Cert { section } => format!("[{}] cert", section.name()),
        FileRole::ClientCert { section } => format!("[{}] client-cert", section.name()),
    }
}

fn change_label(change: Change) -> &'static str {
    match change {
        Change::ActiveInBoth => "Active in both",
        Change::ActiveEarlierOnly => "Active earlier only",
        Change::ActiveLaterOnly => "Active later only",
        Change::InactiveInBoth => "Inactive in both",
        Change::FileNotSelected => "File missing from one selection",
        Change::SettingObservedLater => "Setting observed after the effective date",
        Change::WorkloadUnpaired => "Unpaired workload",
    }
}
