use ds_sdk::occurrence_review::capture_coverage::{ReadCoverage, Snapshot};

fn complete(snapshot: &Snapshot, index: usize) -> bool {
    let row = &snapshot.captures()[index];
    row.capture.complete
        && snapshot
            .profile_reads(index)
            .unwrap_or_else(|| row.reads())
            .content_complete()
}

pub(super) fn show_reads(ui: &mut egui::Ui, grid: &str, reads: ReadCoverage) {
    show_counts(ui, grid, reads, false);
}

fn show_counts(ui: &mut egui::Ui, grid: &str, reads: ReadCoverage, local_metadata: bool) {
    let coverage = reads.coverage;
    egui::Grid::new(grid).show(ui, |ui| {
        let mut row = |label, count: u64| {
            ui.label(label);
            ui.monospace(count.to_string());
            ui.end_row();
        };
        row("Candidate files", reads.candidates());
        if !local_metadata {
            row(
                "Complete reads",
                u64::from(coverage.observed - reads.prefix_observed),
            );
            row("Header-only reads", u64::from(reads.prefix_observed));
        }
        for (label, count) in [
            (
                if local_metadata {
                    "Tracked within read limit"
                } else {
                    "Awaiting observation"
                },
                u64::from(coverage.awaiting_observation),
            ),
            ("Above read limit", u64::from(coverage.above_read_limit)),
            ("File version unavailable", u64::from(coverage.untracked)),
        ] {
            row(label, count);
        }
    });
}

pub struct CaptureCoverageView<'a> {
    snapshot: &'a Snapshot,
    selected: Option<usize>,
    gaps_only: bool,
    gaps: usize,
}

impl<'a> CaptureCoverageView<'a> {
    pub fn new(snapshot: &'a Snapshot) -> Self {
        Self {
            snapshot,
            selected: Some(0),
            gaps_only: false,
            gaps: (0..snapshot.captures().len())
                .filter(|&index| !complete(snapshot, index))
                .count(),
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) {
        let rows = self.snapshot.captures();
        let local = self.snapshot.is_local_metadata();
        egui::TopBottomPanel::top("capture-coverage-heading").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading(if local {
                    "Metadata readiness for file reads"
                } else {
                    "File read coverage"
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("{} captures · {} with gaps", rows.len(), self.gaps));
                if !local {
                    ui.label(format!("Through observation {}", self.snapshot.through()));
                }
                if let Some(profile) = self.snapshot.profile() {
                    ui.label(format!("Profile · {}", profile.label()));
                }
            });
        });
        egui::SidePanel::left("capture-coverage-selection")
            .default_width(188.0)
            .show(ctx, |ui| {
                ui.checkbox(&mut self.gaps_only, "Gaps only");
                let visible = |index: usize| !self.gaps_only || !complete(self.snapshot, index);
                if self.selected.is_none_or(|index| !visible(index)) {
                    self.selected = (0..rows.len()).find(|&index| visible(index));
                }
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (index, row) in rows.iter().enumerate().filter(|(index, _)| visible(*index))
                    {
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .selectable_label(
                                    self.selected == Some(index),
                                    format!("Capture {}", row.capture.sequence),
                                )
                                .clicked()
                            {
                                self.selected = Some(index);
                            }
                            if !complete(self.snapshot, index) {
                                ui.colored_label(egui::Color32::GOLD, "Partial");
                            }
                        });
                    }
                });
            });
        egui::CentralPanel::default().show(ctx, |ui| {
            let Some(index) = self.selected else {
                ui.label("No captures with gaps");
                return;
            };
            let row = &rows[index];
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.heading(format!("Capture {}", row.capture.sequence));
                ui.horizontal_wrapped(|ui| {
                    ui.label(&row.capture.completed_at);
                    ui.label(format!(
                        "Profile registry {}",
                        row.capture.profile_registry_version
                    ));
                });
                if row.capture.complete {
                    ui.label("Complete metadata coverage");
                } else {
                    ui.colored_label(egui::Color32::GOLD, "Partial metadata coverage");
                }
                ui.separator();
                if let Some(reads) = self.snapshot.profile_reads(index) {
                    ui.heading("Selected profile");
                    show_counts(ui, "capture-profile-coverage-counts", reads, local);
                    ui.separator();
                    ui.heading("All profiles");
                }
                show_counts(ui, "capture-coverage-counts", row.reads(), local);
            });
        });
    }
}
