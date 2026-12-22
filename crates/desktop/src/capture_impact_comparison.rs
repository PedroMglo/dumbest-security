use crate::{format_comparison::status_label, format_reconciliation::show_declaration};
use ds_sdk::{
    credential_coverage::Status,
    occurrence_review::capture_impact::comparison::{
        Endpoint, Outcome, RecipientSupport, Report, Support, TargetStatus, WorkloadEvidence,
    },
};

pub fn show_capture_impact_comparison(ctx: &egui::Context, report: &Report<'_>) {
    egui::TopBottomPanel::top("capture-impact-comparison").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Compare capture impact");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.horizontal_wrapped(|ui| {
            ui.monospace(report.label);
            if let Some(label) = report.second_label {
                ui.label("and");
                ui.monospace(label);
            }
            if let Some(profile) = report.profile {
                ui.label(format!("Profile · {}", profile.label()));
            }
        });
        ui.columns(2, |panels| {
            show_endpoint(&mut panels[0], "Earlier", &report.earlier);
            show_endpoint(&mut panels[1], "Later", &report.later);
        });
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
                let workloads = match (earlier, later) {
                    (Some(earlier), Some(later)) => {
                        format!(
                            "Earlier workload {} and later workload {}",
                            earlier.workload, later.workload
                        )
                    }
                    (Some(earlier), None) => format!("Earlier workload {}", earlier.workload),
                    (None, Some(later)) => format!("Later workload {}", later.workload),
                    (None, None) => continue,
                };
                egui::CollapsingHeader::new(format!(
                    "{workloads} · {}",
                    outcome_label(change.outcome)
                ))
                .id_salt((
                    earlier.map(|row| row.workload),
                    later.map(|row| row.workload),
                ))
                .default_open(report.workloads.len() == 1)
                .show(ui, |ui| {
                    if change.detector_versions_differ {
                        ui.small("Observations use different detector versions");
                    }
                    if !change.sops_recipients.is_empty() {
                        ui.strong("SOPS recipient families");
                        for recipient in &change.sops_recipients {
                            ui.horizontal_wrapped(|ui| {
                                ui.monospace(recipient.label);
                                ui.label(outcome_label(recipient.outcome));
                            });
                            show_recipient_matches(ui, "Earlier", recipient.earlier.as_ref());
                            show_recipient_matches(ui, "Later", recipient.later.as_ref());
                        }
                    }
                    if let Some(earlier) = earlier {
                        show_evidence(ui, "Earlier", report.earlier.capture.sequence, earlier);
                    }
                    if let Some(later) = later {
                        show_evidence(ui, "Later", report.later.capture.sequence, later);
                    }
                });
            }
        });
    });
}

fn show_recipient_matches(ui: &mut egui::Ui, name: &str, endpoint: Option<&RecipientSupport>) {
    let Some(endpoint) = endpoint.filter(|value| !value.matched_occurrences.is_empty()) else {
        return;
    };
    ui.horizontal_wrapped(|ui| {
        ui.small(name);
        for ordinal in &endpoint.matched_occurrences {
            ui.monospace(format!("occ.{ordinal:05}"));
        }
    });
}

fn show_endpoint(ui: &mut egui::Ui, name: &str, endpoint: &Endpoint<'_>) {
    ui.strong(format!("{name} capture {}", endpoint.capture.sequence));
    ui.small(format!("Effective at {}", endpoint.effective_at));
    ui.small(format!("Known at {}", endpoint.known_at));
    ui.small(format!(
        "Format sequence {} · Reference sequence {}",
        endpoint.through, endpoint.references_through
    ));
    if endpoint.reference_coverage.receipt.is_none() {
        ui.small("No declaration batch at this cutoff");
    }
    if !endpoint.capture.complete {
        ui.colored_label(egui::Color32::GOLD, "Partial metadata coverage");
    }
}

fn outcome_label(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::RecordedAtBoth => "Match recorded at both captures",
        Outcome::RecordedEarlierOnly => "Match recorded earlier only",
        Outcome::RecordedLaterOnly => "Match recorded later only",
        Outcome::NoMatchRecorded => "No match recorded",
        Outcome::Inconclusive => "Inconclusive evidence",
        Outcome::UnpairedEarlier | Outcome::UnpairedLater => "Unpaired declaration",
    }
}

fn show_evidence(ui: &mut egui::Ui, name: &str, capture: i64, evidence: &WorkloadEvidence<'_>) {
    ui.strong(name);
    let status = match evidence.support() {
        Support::RecordedMatch => "Match recorded",
        Support::NoActiveReference => "No active reference at this date",
        Support::NoMatchRecorded => "No match recorded",
        Support::Inconclusive => "Inconclusive observation coverage",
    };
    ui.label(status);
    if evidence.ended > 0 || evidence.not_yet_effective > 0 {
        ui.small(format!(
            "{} ended · {} not yet effective",
            evidence.ended, evidence.not_yet_effective
        ));
    }
    for target in &evidence.active {
        ui.horizontal_wrapped(|ui| {
            ui.monospace(format!("occ.{:05}", target.position.ordinal));
            let status = match target.status {
                TargetStatus::RecordedMatch => "Match recorded",
                TargetStatus::NoMatchRecorded => "No match recorded",
                TargetStatus::Unobserved => "Observation unavailable",
                TargetStatus::ObservedAfterKnownAt => "Observed after the knowledge date",
                TargetStatus::Unassessed { reason } => status_label(Status::Unassessed { reason }),
            };
            ui.label(status);
        });
        if let Some(observation) = target.observation {
            ui.small(format!(
                "{} · Rule version {} · Sequence {}",
                observation.sample.observed_at,
                observation.sample.rule_version,
                observation.sequence
            ));
        }
        show_declaration(ui, capture, target.reference);
    }
}
