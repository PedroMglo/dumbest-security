use crate::{
    format_comparison::{show_evidence, status_label},
    format_reconciliation::{
        evidence_label, reference_dates, show_workload_references, transition_label,
    },
    occurrence_format_review::show_sample_labels,
};
use ds_sdk::{
    credential_coverage::Status,
    file_object_history::{FormatComparison, FormatUnavailable},
    occurrence_review::transfer::paired::{Endpoint, Report},
};

pub fn show_paired_occurrence_formats(ctx: &egui::Context, report: &Report<'_>) {
    let mut times = None;
    egui::TopBottomPanel::top("paired-occurrence-formats-heading").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Archived occurrence comparison");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "Capture {} to {}",
                report.earlier.sequence, report.later.sequence
            ));
            ui.small(format!("Through format receipt {}", report.through));
            if let Some(coverage) = &report.reference_coverage {
                ui.small(format!("Through workload receipt {}", coverage.through));
            }
            if !report.earlier.complete || !report.later.complete {
                ui.colored_label(egui::Color32::GOLD, "Partial metadata coverage");
            }
        });
        if let Some(rule) = report.credential_rule {
            ui.monospace(rule);
        }
        if report.reference_coverage.is_some() {
            times = reference_dates(ui, [report.earlier, report.later]);
        }
    });
    egui::CentralPanel::default().show(ctx, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            for row in &report.rows {
                ui.push_id(row.earlier.position.ordinal, |ui| {
                    ui.strong(evidence_label(row.status));
                    ui.columns(2, |ui| {
                        show_endpoint(
                            &mut ui[0],
                            "First capture",
                            row.earlier,
                            row.credential.as_ref().and_then(|rule| rule.first),
                        );
                        show_endpoint(
                            &mut ui[1],
                            "Second capture",
                            row.later,
                            row.credential.as_ref().and_then(|rule| rule.second),
                        );
                    });
                    if let Some(rule) = &row.credential {
                        ui.small(transition_label(rule.transition, rule.limitation));
                    }
                    if let Some(references) = &row.workload_references {
                        show_workload_references(
                            ui,
                            [report.earlier.sequence, report.later.sequence],
                            references,
                            times,
                        );
                    }
                    match &row.format {
                        FormatComparison::Observations(comparison) => {
                            ui.collapsing("Compare recorded evidence", |ui| {
                                show_evidence(ui, &comparison.view());
                            });
                        }
                        FormatComparison::Headers(headers) => {
                            if headers.label_changed.is_none() {
                                ui.small("Header detector versions differ");
                            }
                        }
                        FormatComparison::Unavailable(FormatUnavailable::PrefixSample) => {
                            ui.small("Read coverage differs between samples");
                        }
                        FormatComparison::Unavailable(FormatUnavailable::SampleNotLater) => {
                            ui.small("Observation times are out of order");
                        }
                        FormatComparison::Unavailable(_) => (),
                    }
                    ui.separator();
                });
            }
        });
    });
}

fn show_endpoint(ui: &mut egui::Ui, side: &str, endpoint: &Endpoint, status: Option<Status>) {
    ui.horizontal_wrapped(|ui| {
        ui.small(side);
        ui.monospace(format!("occ.{:05}", endpoint.position.ordinal));
        ui.label(endpoint.position.profile.label());
    });
    if let Some(observation) = &endpoint.observation {
        ui.small(format!(
            "Source sequence {} · Receipt {} · Rules v{}",
            observation.source_sequence, observation.sequence, observation.sample.rule_version
        ));
        show_sample_labels(
            ui,
            observation.sample.prefix_only,
            &observation.sample.observations,
        );
    } else {
        ui.small("Observation unavailable at this cutoff");
    }
    if let Some(status) = status {
        ui.small(status_label(status));
    }
}
