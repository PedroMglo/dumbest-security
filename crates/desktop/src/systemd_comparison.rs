use super::format_comparison::{show_target_evidence, target_button};
use ds_sdk::systemd_comparison::{ReferencePosition, ReferenceStatus, Report};
use ds_sdk::{EnvironmentFileCoverage, EnvironmentFileRequirement, SystemdNameCoverage};

pub fn show_systemd_comparison(ctx: &egui::Context, report: &Report<'_>) {
    egui::TopBottomPanel::top("systemd-comparison").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Systemd credential reference comparison");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        for (label, endpoint) in [("Earlier", &report.earlier), ("Later", &report.later)] {
            let unselected: u32 = endpoint
                .services
                .iter()
                .map(|row| u32::from(row.unmatched_absolute))
                .sum();
            let deferred: u32 = endpoint
                .services
                .iter()
                .map(|row| u32::from(row.deferred))
                .sum();
            ui.horizontal_wrapped(|ui| {
                ui.strong(label);
                ui.label(endpoint.observed_at);
                if let Some(sources) = endpoint.recorded_sources {
                    ui.label(format!("Capture {}", sources.capture.sequence));
                }
                ui.small(format!(
                    "Matched {} · Unselected paths {unselected} · Deferred {deferred}",
                    endpoint.matched_references
                ));
                if let Some(names) = endpoint.name_coverage {
                    show_name_coverage(ui, names);
                }
                if let Some(files) = endpoint.environment_coverage {
                    show_environment_coverage(ui, files);
                }
            });
        }
        ui.colored_label(
            egui::Color32::GOLD,
            "Caller-aligned positions · Partial coverage",
        );
    });
    egui::CentralPanel::default().show(ctx, |ui| {
        let selected_id = egui::Id::new("systemd-target-observations");
        if show_target_evidence(ui, selected_id, &report.target_evidence) {
            return;
        }
        if report.references.is_empty() {
            ui.label("No matched file references in either capture");
            return;
        }
        egui::ScrollArea::both().show(ui, |ui| {
            egui::Grid::new("systemd-reference-changes")
                .striped(true)
                .min_col_width(180.0)
                .spacing([16.0, 6.0])
                .show(ui, |ui| {
                    for title in ["Recorded reference", "Earlier", "Later"] {
                        ui.strong(title);
                    }
                    ui.end_row();
                    for change in &report.references {
                        ui.vertical(|ui| {
                            ui.label(reference_status(change.status));
                            if change.usage_changed {
                                ui.small("Use changed");
                            }
                            target_button(
                                ui,
                                selected_id,
                                &report.target_evidence,
                                [
                                    change.earlier.map(|position| position.target),
                                    change.later.map(|position| position.target),
                                ],
                            );
                        });
                        show_position(ui, change.earlier);
                        show_position(ui, change.later);
                        ui.end_row();
                    }
                });
        });
    });
}

pub(super) fn reference_status(status: ReferenceStatus) -> &'static str {
    match status {
        ReferenceStatus::RecordedAtBoth => "Both captures",
        ReferenceStatus::RecordedEarlierOnly => "Earlier capture only",
        ReferenceStatus::RecordedLaterOnly => "Later capture only",
        ReferenceStatus::UnpairedEarlier => "Unpaired earlier reference",
        ReferenceStatus::UnpairedLater => "Unpaired later reference",
    }
}

fn show_position(ui: &mut egui::Ui, position: Option<ReferencePosition>) {
    if let Some(position) = position {
        ui.vertical(|ui| {
            ui.monospace(format!(
                "sample.{:02} → sample.{:02}",
                position.service, position.target
            ));
            if let Some((unit, target)) = position.unit_ordinal.zip(position.target_ordinal) {
                ui.monospace(format!("occ.{unit:05} → occ.{target:05}"));
            }
            if !position.recorded {
                ui.small("Aligned positions only");
            }
            if position.matched_by_name {
                ui.small("Name candidate");
            }
            if let Some(file) = position.environment_file {
                ui.small(match file {
                    EnvironmentFileRequirement::Required => "Required environment file",
                    EnvironmentFileRequirement::Optional => "Optional environment file",
                });
                if !position.environment_file_only && !position.matched_by_name {
                    ui.small("Credential path also recorded");
                }
            }
        });
    } else {
        ui.label("Unpaired");
    }
}

pub(super) fn show_name_coverage(ui: &mut egui::Ui, services: &[SystemdNameCoverage]) {
    let unmatched: u32 = services.iter().map(|row| u32::from(row.unmatched)).sum();
    let ambiguous: u32 = services.iter().map(|row| u32::from(row.ambiguous)).sum();
    ui.small(format!(
        "Unselected credential names {unmatched} · Ambiguous names {ambiguous}"
    ));
}

pub(super) fn show_environment_coverage(ui: &mut egui::Ui, services: &[EnvironmentFileCoverage]) {
    let required: u32 = services
        .iter()
        .map(|row| u32::from(row.unmatched_required))
        .sum();
    let optional: u32 = services
        .iter()
        .map(|row| u32::from(row.unmatched_optional))
        .sum();
    let deferred: u32 = services.iter().map(|row| u32::from(row.deferred)).sum();
    ui.small(format!(
        "Unselected environment files · Required {required} · Optional {optional} · Deferred {deferred}"
    ));
}
