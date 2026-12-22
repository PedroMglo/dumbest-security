use crate::format_comparison::status_label;
use ds_sdk::{
    credential_coverage::Status,
    occurrence_review::{partition_credential_survey::Snapshot, partition_read_gaps::Partition},
};

pub struct PartitionCredentialSurveyView<'a> {
    snapshot: &'a Snapshot,
    selected_rule: usize,
    show_profile: bool,
}

impl<'a> PartitionCredentialSurveyView<'a> {
    pub fn new(snapshot: &'a Snapshot) -> Self {
        Self {
            snapshot,
            selected_rule: 0,
            show_profile: snapshot.profile.is_some(),
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) {
        let snapshot = self.snapshot;
        egui::TopBottomPanel::top("partition-credential-survey-heading").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Partition credential survey");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "Page {} of {}",
                    snapshot.page.index, snapshot.page.pages
                ));
                ui.label(format!(
                    "Through scan {} · Through observation {}",
                    snapshot.cutoffs.scans, snapshot.cutoffs.observations,
                ));
            });
            if !snapshot.page.complete_directory_listing {
                ui.colored_label(egui::Color32::GOLD, "Partial plan listing");
            }
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                if let Some(profile) = snapshot.profile {
                    ui.horizontal_wrapped(|ui| {
                        ui.selectable_value(&mut self.show_profile, false, "All profiles");
                        ui.selectable_value(&mut self.show_profile, true, profile.label());
                    });
                }
                let rules = snapshot.survey.capture();
                let rules = if self.show_profile {
                    snapshot.survey.profile().unwrap_or(rules)
                } else {
                    rules
                };
                egui::Grid::new("partition-credential-survey-rules")
                    .striped(true)
                    .show(ui, |ui| {
                        for label in ["Credential rule", "Matched", "No match", "Unassessed"] {
                            ui.strong(label);
                        }
                        ui.end_row();
                        for (index, rule) in rules.iter().enumerate() {
                            if ui
                                .selectable_label(self.selected_rule == index, rule.label().label())
                                .clicked()
                            {
                                self.selected_rule = index;
                            }
                            let counts = rule.counts();
                            ui.monospace(counts.observed.to_string());
                            ui.monospace(counts.no_match.to_string());
                            ui.monospace(counts.unassessed.to_string());
                            ui.end_row();
                        }
                    });
                if let Some(rule) = rules.get(self.selected_rule) {
                    ui.separator();
                    ui.heading(rule.label().label());
                    if rule.unassessed_reasons().is_empty() {
                        ui.label("No unassessed occurrences for this rule");
                    } else {
                        for row in rule.unassessed_reasons() {
                            let status = Status::Unassessed { reason: row.reason };
                            ui.label(format!("{} · {}", row.count, status_label(status)));
                        }
                    }
                }
                show_partition_gaps(ui, snapshot);
            });
        });
    }
}

fn show_partition_gaps(ui: &mut egui::Ui, snapshot: &Snapshot) {
    let gaps = snapshot
        .partitions
        .iter()
        .enumerate()
        .filter_map(|(index, partition)| {
            let status = match partition {
                Partition::Missing {} => "Capture missing",
                Partition::ScopeConflict {} => "Scope conflict",
                Partition::Saved { coverage, .. } if !coverage.capture.complete => {
                    "Partial metadata coverage"
                }
                Partition::Saved { .. } => return None,
            };
            Some((snapshot.page.first_partition + index, status))
        });
    let count = gaps.clone().count();
    if count > 0 {
        ui.collapsing(format!("Partition coverage gaps · {count}"), |ui| {
            for (position, status) in gaps {
                ui.label(format!("Partition {position} · {status}"));
            }
        });
    }
}
