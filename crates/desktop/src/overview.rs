//! Aggregate counts only. Selecting a category filters the adjacent catalog.
use ds_sdk::{overview::Overview, NodeKind};
use egui::{Color32, RichText};

pub(super) fn show(
    ui: &mut egui::Ui,
    data: &Overview,
    active: Option<NodeKind>,
) -> Option<NodeKind> {
    let mut selected = None;
    egui::ScrollArea::vertical()
        .id_salt("overview")
        .show(ui, |ui| {
            ui.add_space(10.);
            ui.heading("Snapshot overview");
            let runs = &data.runs;
            ui.label(format!(
                "{} complete runs    {} partial    {} unknown    •    {} observations",
                runs.complete, runs.partial, runs.unknown, data.observations
            ));
            if data.incomplete_source_coverage {
                ui.colored_label(
                    Color32::GOLD,
                    "Coverage is incomplete. Missing links may affect impact estimates.",
                );
            }
            let counts = &data.inventory;
            ui.add_space(12.);
            ui.strong("Filter the catalog by item type");
            ui.horizontal_wrapped(|ui| {
                use NodeKind::*;
                for (kind, label, count) in [
                    (Asset, "Assets", counts.assets),
                    (Version, "Versions", counts.versions),
                    (Occurrence, "Occurrences", counts.occurrences),
                    (Source, "Sources", counts.sources),
                    (Identity, "Identities", counts.identities),
                    (Resource, "Resources", counts.resources),
                    (Workload, "Workloads", counts.workloads),
                    (Activity, "Activities", counts.activities),
                ] {
                    if ui
                        .selectable_label(
                            active == Some(kind),
                            RichText::new(format!("{label}   {count}")).strong(),
                        )
                        .clicked()
                    {
                        selected = Some(kind);
                    }
                }
            });
            if counts.occurrences_without_version > 0 {
                ui.label(format!(
                    "{} occurrences have no recorded version.",
                    counts.occurrences_without_version
                ));
            }
            ui.add_space(12.);
            let claims = &data.relationships;
            let total = claims.confirmed + claims.declared + claims.inferred + claims.unknown;
            ui.strong(format!("Relationship confidence   ·   {total} recorded"));
            if total == 0 {
                ui.label("No relationship assertions in this snapshot.");
            } else {
                for (label, n, color) in [
                    (
                        "Confirmed",
                        claims.confirmed,
                        Color32::from_rgb(50, 149, 130),
                    ),
                    ("Declared", claims.declared, Color32::from_rgb(90, 140, 200)),
                    ("Inferred", claims.inferred, Color32::from_rgb(197, 142, 58)),
                    ("Unknown", claims.unknown, Color32::GRAY),
                ] {
                    ui.horizontal(|ui| {
                        ui.add_sized([100., 20.], egui::Label::new(label));
                        ui.add(
                            egui::ProgressBar::new(n as f32 / total as f32)
                                .fill(color)
                                .text(n.to_string()),
                        );
                    });
                }
            }
            ui.small("All recorded assertions are counted, including historical ones.");
            if !data.filename_profiles.is_empty() || data.other_filename_observations > 0 {
                ui.add_space(12.);
                ui.strong("Filename observations");
                ui.small("A filename match is a routing hint. Contents remain unexamined.");
                egui::Grid::new("profiles").striped(true).show(ui, |ui| {
                    for (label, n) in &data.filename_profiles {
                        ui.monospace(*label);
                        ui.label(n.to_string());
                        ui.end_row();
                    }
                    if data.other_filename_observations > 0 {
                        ui.label("Other rules");
                        ui.label(data.other_filename_observations.to_string());
                        ui.end_row();
                    }
                });
            }
        });
    selected
}
