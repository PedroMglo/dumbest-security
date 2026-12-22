use super::format_comparison::{show_target_evidence, target_button};
use ds_sdk::{
    networkmanager_comparison::{Endpoint, Position, Report, Status},
    networkmanager_files::Material,
    FileReference,
};

pub fn show_networkmanager_comparison(ctx: &egui::Context, report: &Report<'_>) {
    egui::TopBottomPanel::top("networkmanager-comparison").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("NetworkManager reference comparison");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        show_endpoint(ui, "Earlier", &report.earlier);
        show_endpoint(ui, "Later", &report.later);
    });

    egui::CentralPanel::default().show(ctx, |ui| {
        let selected = egui::Id::new("networkmanager-target-observations");
        if show_target_evidence(ui, selected, &report.target_evidence) {
            return;
        }
        if report.roles.is_empty() {
            ui.label("No material declarations in either capture");
            return;
        }
        egui::ScrollArea::both().show(ui, |ui| {
            egui::Grid::new("networkmanager-role-changes")
                .striped(true)
                .min_col_width(150.0)
                .spacing([16.0, 6.0])
                .show(ui, |ui| {
                    for title in ["Role", "Earlier", "Later"] {
                        ui.strong(title);
                    }
                    ui.end_row();
                    for change in &report.roles {
                        ui.vertical(|ui| {
                            ui.label(change.role.label());
                            ui.small(status_label(change.status));
                        });
                        ui.vertical(|ui| {
                            show_position(ui, change.earlier);
                            target_button(
                                ui,
                                selected,
                                &report.target_evidence,
                                [change.earlier.and_then(Position::sample), None],
                            );
                        });
                        ui.vertical(|ui| {
                            show_position(ui, change.later);
                            if change.status != Status::AlignedTarget {
                                target_button(
                                    ui,
                                    selected,
                                    &report.target_evidence,
                                    [None, change.later.and_then(Position::sample)],
                                );
                            }
                        });
                        ui.end_row();
                    }
                });
        });
    });
}

fn show_endpoint(ui: &mut egui::Ui, label: &str, endpoint: &Endpoint<'_>) {
    ui.horizontal_wrapped(|ui| {
        ui.strong(label);
        ui.label(endpoint.observed_at);
        if let Some((capture, ordinal)) = endpoint.capture.zip(endpoint.profile_ordinal) {
            ui.monospace(format!("Capture {} · occ.{ordinal:05}", capture.sequence));
            if !capture.complete {
                ui.small("Partial metadata coverage");
            }
        }
        if endpoint.system_ca_certificates {
            ui.small("System CA certificates enabled");
        }
        if endpoint.has_inline_credentials {
            ui.small("Inline credentials present");
        }
        if endpoint.has_empty_credentials {
            ui.small("Empty credential fields present");
        }
    });
}

fn show_position(ui: &mut egui::Ui, position: Option<Position>) {
    let Some(position) = position else {
        ui.label("No recorded declaration");
        return;
    };
    let label = match position.material {
        Material::File {
            reference: FileReference::Selected { occurrence },
        } => {
            ui.monospace(format!("sample.{occurrence:02}"));
            if let Some(ordinal) = position.ordinal {
                ui.monospace(format!("occ.{ordinal:05}"));
            }
            return;
        }
        Material::File {
            reference: FileReference::Unselected {},
        } => "Outside selection",
        Material::File {
            reference: FileReference::Deferred {},
        } => "Deferred",
        Material::File {
            reference: FileReference::Empty {},
        } => "Empty",
        Material::Provider {} => "Provider reference",
        Material::Embedded {} => "Embedded",
    };
    ui.label(label);
}

fn status_label(status: Status) -> &'static str {
    match status {
        Status::EarlierOnly => "Recorded earlier only",
        Status::LaterOnly => "Recorded later only",
        Status::SameRecordedState => "Same recorded state",
        Status::RecordedStateChanged => "Recorded state changed",
        Status::AlignedTarget => "Aligned target",
        Status::DifferentAlignedTarget => "Different target under alignment",
        Status::UnpairedTargets => "Unpaired targets",
    }
}
