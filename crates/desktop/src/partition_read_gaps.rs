use crate::capture_coverage::show_reads;
use ds_sdk::occurrence_review::{
    partition_read_gaps::{Partition, Snapshot},
    ReadGap,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Gap(ReadGap),
    Metadata,
    Missing,
    Conflict,
}

impl Filter {
    const OPTIONS: [Self; 9] = [
        Self::All,
        Self::Gap(ReadGap::Any),
        Self::Gap(ReadGap::AwaitingObservation),
        Self::Gap(ReadGap::AboveReadLimit),
        Self::Gap(ReadGap::FileVersionUnavailable),
        Self::Gap(ReadGap::PrefixOnly),
        Self::Metadata,
        Self::Missing,
        Self::Conflict,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::All => "All partitions",
            Self::Gap(gap) => gap.label(),
            Self::Metadata => "Partial metadata coverage",
            Self::Missing => "Missing capture",
            Self::Conflict => "Scope conflict",
        }
    }

    fn includes(self, row: &Partition) -> bool {
        match self {
            Self::All => true,
            Self::Gap(gap) => row.matching_reads(gap).is_some_and(|count| count > 0),
            Self::Metadata => {
                matches!(row, Partition::Saved { coverage, .. } if !coverage.capture.complete)
            }
            Self::Missing => matches!(row, Partition::Missing {}),
            Self::Conflict => matches!(row, Partition::ScopeConflict {}),
        }
    }
}

pub struct PartitionReadGapsView<'a> {
    snapshot: &'a Snapshot,
    selected: Option<usize>,
    filter: Filter,
}

impl<'a> PartitionReadGapsView<'a> {
    pub fn new(snapshot: &'a Snapshot) -> Self {
        Self {
            snapshot,
            selected: None,
            filter: Filter::Gap(snapshot.reason),
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) {
        let snapshot = self.snapshot;
        egui::TopBottomPanel::top("partition-read-gap-heading").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Partition read coverage");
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
                    snapshot.cutoffs.scans, snapshot.cutoffs.observations
                ));
                if let Some(profile) = snapshot.profile {
                    ui.label(format!("Profile · {}", profile.label()));
                }
                if !snapshot.page.complete_directory_listing {
                    ui.colored_label(egui::Color32::GOLD, "Partial plan listing");
                }
            });
            let missing = snapshot
                .partitions
                .iter()
                .filter(|row| matches!(row, Partition::Missing {}))
                .count();
            let conflicts = snapshot
                .partitions
                .iter()
                .filter(|row| matches!(row, Partition::ScopeConflict {}))
                .count();
            if missing != 0 || conflicts != 0 {
                ui.small(format!("Missing {missing} · Scope conflicts {conflicts}"));
            }
        });
        egui::SidePanel::left("partition-read-gap-list")
            .default_width(223.0)
            .show(ctx, |ui| {
                egui::ComboBox::from_id_salt("partition-gap-reason")
                    .selected_text(format!("Show {}", self.filter.label()))
                    .show_ui(ui, |ui| {
                        for filter in Filter::OPTIONS {
                            ui.selectable_value(&mut self.filter, filter, filter.label());
                        }
                    });
                let rows = snapshot
                    .partitions
                    .iter()
                    .enumerate()
                    .filter(|(_, row)| self.filter.includes(row));
                let matching = rows.clone().count();
                ui.small(format!(
                    "{matching} of {} partitions on this page",
                    snapshot.partitions.len()
                ));
                if self
                    .selected
                    .is_none_or(|index| !self.filter.includes(&snapshot.partitions[index]))
                {
                    self.selected = rows.clone().next().map(|(index, _)| index);
                }
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (index, row) in rows {
                        ui.horizontal_wrapped(|ui| {
                            let number = snapshot.page.first_partition + index;
                            if ui
                                .selectable_label(
                                    self.selected == Some(index),
                                    format!("Partition {number}"),
                                )
                                .clicked()
                            {
                                self.selected = Some(index);
                            }
                            match (self.filter, row) {
                                (Filter::Gap(gap), _) => {
                                    if let Some(count) = row.matching_reads(gap) {
                                        ui.small(format!("{count} files"));
                                    }
                                }
                                (_, Partition::Missing {}) => {
                                    ui.small("Missing");
                                }
                                (_, Partition::ScopeConflict {}) => {
                                    ui.small("Conflict");
                                }
                                _ => {}
                            }
                        });
                    }
                });
            });
        egui::CentralPanel::default().show(ctx, |ui| {
            let Some(index) = self.selected else {
                ui.label("No partitions match this filter");
                return;
            };
            ui.heading(format!(
                "Partition {}",
                snapshot.page.first_partition + index
            ));
            match &snapshot.partitions[index] {
                Partition::Missing {} => {
                    ui.label("Capture missing at this cutoff");
                }
                Partition::ScopeConflict {} => {
                    ui.label("Saved capture conflicts with the plan scope");
                }
                Partition::Saved {
                    coverage,
                    profile_reads,
                } => {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!(
                            "Capture {} · {}",
                            coverage.capture.sequence, coverage.capture.completed_at
                        ));
                        if !coverage.capture.complete {
                            ui.colored_label(egui::Color32::GOLD, "Partial metadata coverage");
                        }
                    });
                    if let Some(reads) = profile_reads {
                        ui.heading("Selected profile");
                        show_reads(ui, "partition-profile-counts", *reads);
                        ui.separator();
                        ui.heading("All profiles");
                    }
                    show_reads(ui, "partition-read-counts", coverage.reads());
                }
            }
        });
    }
}
