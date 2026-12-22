use ds_sdk::{
    java_tls_workloads::comparison::{
        DeclarationState, FileSelection, Report, StoreChange, WorkloadEvidence,
    },
    x509_workloads::comparison::CertificateChanges,
    JavaStore,
};

pub fn show_java_tls_workload_comparison(ctx: &egui::Context, report: &Report<'_>) {
    egui::TopBottomPanel::top("java-tls-comparison").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Compare Java TLS workloads");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.columns(2, |panels| {
            let endpoints = [("Earlier", &report.earlier), ("Later", &report.later)];
            for (ui, (label, review)) in panels.iter_mut().zip(endpoints) {
                ui.strong(format!("{label} capture {}", review.capture.sequence));
                ui.small(format!("Effective {}", review.effective_at));
                ui.small(format!("Known {}", review.known_at));
                ui.small(format!("Attachments through {}", review.references_through));
            }
        });
    });
    egui::CentralPanel::default().show(ctx, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            if !report.file_pairs.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Reviewed file pairs");
                    for pair in report.file_pairs {
                        ui.monospace(format!("occ.{:05} → occ.{:05}", pair.earlier, pair.later));
                    }
                });
            }
            for store in &report.stores {
                show_store_change(ui, store);
                ui.separator();
            }
            ui.heading("Workload declarations");
            if report.workloads.is_empty() {
                ui.label("No known declarations for the selected files");
            }
            for item in &report.workloads {
                let earlier = item.earlier.as_ref();
                let later = item.later.as_ref();
                let label = match (earlier, later) {
                    (Some(a), Some(b)) => {
                        format!("Workload {} paired with {}", a.workload, b.workload)
                    }
                    (Some(a), None) => format!("Earlier workload {} · unpaired", a.workload),
                    (None, Some(b)) => format!("Later workload {} · unpaired", b.workload),
                    (None, None) => continue,
                };
                egui::CollapsingHeader::new(label)
                    .id_salt((
                        earlier.map(|row| row.workload),
                        later.map(|row| row.workload),
                    ))
                    .default_open(earlier.is_some() && later.is_some())
                    .show(ui, |ui| {
                        ui.columns(2, |panels| {
                            if let Some(evidence) = earlier {
                                show_workload(&mut panels[0], evidence);
                            }
                            if let Some(evidence) = later {
                                show_workload(&mut panels[1], evidence);
                            }
                        });
                    });
            }
        });
    });
}

fn show_store_change(ui: &mut egui::Ui, store: &StoreChange) {
    ui.heading(store.role.label());
    ui.small(match store.file_selection {
        FileSelection::Paired => "Selected files paired",
        FileSelection::DifferentPairedFiles => "Selection changed across paired files",
        FileSelection::Unaligned => "Selected files unaligned",
        FileSelection::Unavailable => "File selection unavailable at one or both dates",
    });
    ui.columns(2, |panels| {
        show_store(&mut panels[0], store.earlier);
        show_store(&mut panels[1], store.later);
    });
    if let Some(changes) = &store.certificates {
        show_certificate_changes(ui, changes);
    } else {
        ui.small("Certificate comparison unavailable");
    }
}

fn show_store(ui: &mut egui::Ui, store: Option<JavaStore>) {
    let status = match store {
        Some(JavaStore::Selected {
            ordinal,
            jks_observed,
            pkcs12_observed,
        }) => {
            ui.monospace(format!("occ.{ordinal:05}"));
            if jks_observed {
                "JKS observed"
            } else if pkcs12_observed {
                "PKCS#12 observed"
            } else {
                "Store format evidence unavailable"
            }
        }
        Some(JavaStore::Unselected {}) => "Outside selection",
        Some(JavaStore::Deferred {}) => "Deferred",
        Some(JavaStore::Empty {}) => "Empty",
        None => "No recorded setting",
    };
    ui.small(status);
}

fn show_certificate_changes(ui: &mut egui::Ui, changes: &CertificateChanges) {
    ui.horizontal_wrapped(|ui| {
        ui.label(format!("{} identical", changes.identical.len()));
        ui.label(format!("{} earlier only", changes.earlier_only.len()));
        ui.label(format!("{} later only", changes.later_only.len()));
    });
    for [earlier, later] in &changes.identical {
        ui.monospace(format!("version.{earlier} → version.{later}"));
    }
    if !changes.earlier_only.is_empty() || !changes.later_only.is_empty() {
        ui.columns(2, |panels| {
            for (ui, versions) in panels
                .iter_mut()
                .zip([&changes.earlier_only, &changes.later_only])
            {
                ui.horizontal_wrapped(|ui| {
                    for version in versions {
                        ui.monospace(format!("version.{version}"));
                    }
                });
            }
        });
    }
    if !changes.differing_certificates_with_shared_keys.is_empty() {
        ui.small("Different certificates share an encoded public key");
    }
}

fn show_workload(ui: &mut egui::Ui, evidence: &WorkloadEvidence) {
    ui.label(format!(
        "Configuration · {}",
        declaration(evidence.configuration)
    ));
    for route in &evidence.stores {
        ui.label(format!("{} · occ.{:05}", route.role.label(), route.ordinal));
        ui.small(format!(
            "Direct declaration · {}",
            declaration(route.direct)
        ));
        if route.via_configuration {
            ui.small("Via configuration");
        }
    }
}

fn declaration(state: DeclarationState) -> &'static str {
    match state {
        DeclarationState::Active => "Active",
        DeclarationState::Ended => "Ended",
        DeclarationState::NotYetEffective => "Not yet effective",
        DeclarationState::NoKnownDeclaration => "No known declaration",
    }
}
