use super::{
    format_comparison::{show_target_evidence, target_button},
    systemd_comparison::reference_status,
};
use ds_sdk::{
    compose_builds::ComposeBuild,
    compose_comparison::{ReferencePosition, Report},
    compose_configs::ComposeConfigs,
    compose_mounts::ComposeMounts,
    compose_secrets::{ComposeSecretUse, ComposeServiceCoverage},
    EnvironmentFileRequirement,
};

pub fn show_compose_comparison(ctx: &egui::Context, report: &Report<'_>) {
    egui::TopBottomPanel::top("compose-comparison").show(ctx, |ui| {
        ui.horizontal(|ui| {
            let title = if report.earlier.builds.is_some()
                || report.earlier.environment.is_some()
                || report.earlier.configs.is_some()
            {
                "Compose file reference comparison"
            } else {
                "Compose secret reference comparison"
            };
            ui.heading(title);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        for (label, endpoint) in [("Earlier", &report.earlier), ("Later", &report.later)] {
            ui.horizontal_wrapped(|ui| {
                ui.strong(label);
                ui.label(endpoint.observed_at);
                if let Some(sources) = endpoint.recorded_sources {
                    ui.label(format!("Capture {}", sources.capture.sequence));
                }
                show_coverage(ui, endpoint.services, endpoint.matched_references);
                if let Some(builds) = endpoint.builds {
                    show_build_coverage(ui, builds);
                }
                if let Some(mounts) = endpoint.mounts {
                    show_mount_coverage(ui, mounts);
                }
                if let Some(files) = endpoint.environment {
                    super::systemd_comparison::show_environment_coverage(ui, &files.services);
                }
                if let Some(files) = endpoint.configs {
                    show_config_coverage(ui, files);
                }
            });
        }
        ui.colored_label(
            egui::Color32::GOLD,
            "Caller-aligned positions · Partial coverage",
        );
    });

    egui::CentralPanel::default().show(ctx, |ui| {
        let selected_id = egui::Id::new("compose-target-observations");
        if show_target_evidence(ui, selected_id, &report.target_evidence) {
            return;
        }
        if report.references.is_empty() {
            ui.label("No matched file references in either capture");
            return;
        }
        egui::ScrollArea::both().show(ui, |ui| {
            egui::Grid::new("compose-reference-changes")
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
                            if change.mount_count_changed {
                                ui.small("Secret mount count changed");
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

fn show_position(ui: &mut egui::Ui, position: Option<ReferencePosition>) {
    if let Some(position) = position {
        ui.vertical(|ui| {
            ui.monospace(format!(
                "workload.{} → sample.{:02}",
                position.service, position.target
            ));
            if let Some(ordinal) = position.ordinal {
                ui.monospace(format!("occ.{ordinal:05}"));
            }
            if let Some(usage) = position.usage {
                ui.small(match usage {
                    ComposeSecretUse::Service => "Service secret",
                    ComposeSecretUse::Build => "Build secret",
                    ComposeSecretUse::ServiceAndBuild => "Service and build secret",
                });
            }
            if position.dockerfile {
                ui.small("Dockerfile");
            }
            if let Some(requirement) = position.environment_file {
                ui.small(match requirement {
                    EnvironmentFileRequirement::Required => "Required environment file",
                    EnvironmentFileRequirement::Optional => "Optional environment file",
                });
            }
            if position.config_file {
                ui.small("Service configuration file");
            }
            if !position.dockerfile
                && !position.config_file
                && position.usage.is_none()
                && position.environment_file.is_none()
            {
                ui.small("Aligned positions only");
            }
            if let Some(count) = position.secret_mounts {
                ui.small(format!("Matched secret mounts {count}"));
            }
        });
    } else {
        ui.label("Unpaired");
    }
}

pub(super) fn show_mount_coverage(ui: &mut egui::Ui, mounts: &ComposeMounts) {
    let matched: u32 = mounts
        .bindings
        .iter()
        .map(|binding| u32::from(binding.mounts))
        .sum();
    let (assessed, undeclared, unavailable, deferred) = mounts.services.iter().fold(
        (0u32, 0u32, 0u32, 0u32),
        |(assessed, undeclared, unavailable, deferred), service| {
            (
                assessed + u32::from(service.assessed),
                undeclared + u32::from(service.undeclared),
                unavailable + u32::from(service.unavailable_source),
                deferred + u32::from(service.deferred),
            )
        },
    );
    ui.label(format!(
        "Recipes assessed {assessed}/{} · Secret mounts matched {matched} · Undeclared {undeclared} · Source unavailable {unavailable} · Deferred {deferred}",
        mounts.services.len()
    ));
}

pub(super) fn show_build_coverage(ui: &mut egui::Ui, builds: &[ComposeBuild]) {
    let mut selected = 0;
    let mut unselected = 0;
    let mut deferred = 0;
    for build in builds {
        match build {
            ComposeBuild::Selected { .. } => selected += 1,
            ComposeBuild::Unselected {} => unselected += 1,
            ComposeBuild::Deferred {} => deferred += 1,
            ComposeBuild::Absent {} => {}
        }
    }
    ui.label(format!(
        "Build files selected {selected} · Unselected {unselected} · Deferred {deferred}"
    ));
}

pub(super) fn show_config_coverage(ui: &mut egui::Ui, files: &ComposeConfigs) {
    let (missing, unselected, deferred) = files.services.iter().fold(
        (0u32, 0u32, 0u32),
        |(missing, unselected, deferred), row| {
            (
                missing + u32::from(row.missing_definition),
                unselected + u32::from(row.unselected_file),
                deferred + u32::from(row.deferred),
            )
        },
    );
    ui.label(format!(
        "Config links {} · Missing definitions {missing} · Unselected files {unselected} · Deferred {deferred}",
        files.bindings.len()
    ));
}

pub(super) fn show_coverage(
    ui: &mut egui::Ui,
    services: &[ComposeServiceCoverage],
    matched_references: usize,
) {
    let (missing, unselected, deferred) = services
        .iter()
        .flat_map(|service| [service.service, service.build])
        .fold(
            (0u32, 0u32, 0u32),
            |(missing, unselected, deferred), use_| {
                (
                    missing + u32::from(use_.missing_definition),
                    unselected + u32::from(use_.unselected_file),
                    deferred + u32::from(use_.deferred),
                )
            },
        );
    ui.label(format!(
        "Compose services {} · Matched references {matched_references} · Missing definitions {missing} · Unselected files {unselected} · Deferred declarations {deferred}",
        services.len()
    ));
}
