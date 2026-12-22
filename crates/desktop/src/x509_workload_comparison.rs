use ds_sdk::x509_workloads::{
    comparison::{Outcome, Report, WorkloadEvidence},
    Outcome as PathOutcome, Report as Review,
};

pub fn show_x509_workload_comparison(ctx: &egui::Context, report: &Report<'_>) {
    egui::TopBottomPanel::top("x509-workload-comparison").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Compare certificate workloads");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.columns(2, |panels| {
            show_capture(&mut panels[0], "Earlier", &report.earlier);
            show_capture(&mut panels[1], "Later", &report.later);
        });
        if !report.comparable_path_evidence {
            ui.small("Path validation evidence differs between captures.");
        }
        ui.small("Runtime use requires separate evidence.");
    });
    egui::CentralPanel::default().show(ctx, |ui| {
        if report.workloads.is_empty() {
            ui.label("No workload declarations visible at these cutoffs");
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for change in &report.workloads {
                let earlier = change.earlier.as_ref();
                let later = change.later.as_ref();
                let label = match (earlier, later) {
                    (Some(a), Some(b)) => format!("Workload {} → {}", a.workload, b.workload),
                    (Some(a), None) => format!("Earlier workload {}", a.workload),
                    (None, Some(b)) => format!("Later workload {}", b.workload),
                    (None, None) => continue,
                };
                let outcome = match change.outcome {
                    Outcome::Compared => "Compared file evidence",
                    Outcome::Inconclusive => "Inconclusive evidence",
                    Outcome::UnpairedEarlier | Outcome::UnpairedLater => "Unpaired declaration",
                };
                egui::CollapsingHeader::new(format!("{label} · {outcome}"))
                    .id_salt((
                        earlier.map(|row| row.workload),
                        later.map(|row| row.workload),
                    ))
                    .default_open(report.workloads.len() == 1)
                    .show(ui, |ui| {
                        if let Some(changes) = &change.certificates {
                            for [a, b] in &changes.identical {
                                ui.label(format!(
                                    "Identical certificate · version.{a} → version.{b}"
                                ));
                            }
                            show_versions(ui, "Recorded earlier", &changes.earlier_only);
                            show_versions(ui, "Recorded later", &changes.later_only);
                            for group in &changes.differing_certificates_with_shared_keys {
                                ui.strong("Different certificates share a public key");
                                show_versions(ui, "Earlier", &group.earlier);
                                show_versions(ui, "Later", &group.later);
                            }
                        }
                        if let Some(evidence) = earlier {
                            show_evidence(ui, "Earlier", &report.earlier, evidence);
                        }
                        if let Some(evidence) = later {
                            show_evidence(ui, "Later", &report.later, evidence);
                        }
                    });
            }
        });
    });
}

fn show_capture(ui: &mut egui::Ui, name: &str, review: &Review<'_>) {
    ui.strong(format!("{name} capture {}", review.capture.sequence));
    ui.small(format!("Effective at {}", review.effective_at));
    ui.small(format!(
        "Known at {} · Reference sequence {}",
        review.known_at, review.references_through
    ));
    ui.small(match review.outcome {
        PathOutcome::Verified => "Verified path",
        PathOutcome::Revoked => "Attributed revocation",
        PathOutcome::Inventory => "Recorded inventory",
    });
    let usage = if review.usage.is_some() {
        "TLS client URI"
    } else {
        "TLS server name"
    };
    let check = if review.revocation_checked {
        "CRLs checked"
    } else {
        "Path and name checks"
    };
    ui.small(format!("{usage} · {check}"));
}

fn show_versions(ui: &mut egui::Ui, label: &str, versions: &[usize]) {
    if !versions.is_empty() {
        ui.horizontal_wrapped(|ui| {
            ui.label(label);
            for version in versions {
                ui.monospace(format!("version.{version}"));
            }
        });
    }
}

fn show_evidence(ui: &mut egui::Ui, name: &str, review: &Review<'_>, evidence: &WorkloadEvidence) {
    ui.strong(name);
    if evidence.ended > 0 || evidence.not_yet_effective > 0 {
        ui.small(format!(
            "{} ended · {} not yet effective",
            evidence.ended, evidence.not_yet_effective
        ));
    }
    for file in review
        .files
        .iter()
        .filter(|file| evidence.active_files.contains(&file.ordinal))
    {
        ui.horizontal_wrapped(|ui| {
            ui.monospace(&file.file);
            for member in &file.path_members {
                ui.monospace(&member.locator);
            }
        });
        for declaration in file
            .declarations
            .active
            .iter()
            .filter(|item| item.workload() == evidence.workload)
        {
            crate::format_reconciliation::show_declaration(
                ui,
                review.capture.sequence,
                declaration,
            );
        }
    }
}
