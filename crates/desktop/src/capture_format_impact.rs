use crate::{
    format_reconciliation::show_declaration, occurrence_format_review::show_sample_details,
};
use ds_sdk::occurrence_review::capture_impact::{set::SnapshotSet, Report, Snapshot};

pub fn show_capture_format_impact(ctx: &egui::Context, report: &Report<'_>) {
    egui::TopBottomPanel::top("capture-format-impact-heading").show(ctx, |ui| {
        show_heading(ui, ctx, "Verified format impact");
        show_summary(ui, report);
    });
    egui::CentralPanel::default().show(ctx, |ui| show_occurrences(ui, report));
}

pub struct CaptureFormatImpactSetView<'a> {
    captures: &'a [Snapshot],
    selected: usize,
    report: Report<'a>,
}

impl<'a> CaptureFormatImpactSetView<'a> {
    pub fn new(snapshot: &'a SnapshotSet) -> Option<Self> {
        let captures = snapshot.captures();
        Some(Self {
            captures,
            selected: 0,
            report: captures.first()?.report()?,
        })
    }

    pub fn show(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("impact-set-heading").show(ctx, |ui| {
            show_heading(ui, ctx, "Impact across captures");
        });
        let captures = self.captures;
        egui::SidePanel::left("impact-set-selection")
            .resizable(true)
            .default_width(186.0)
            .show(ctx, |ui| {
                ui.strong(format!("{} captures", captures.len()));
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (index, snapshot) in captures.iter().enumerate() {
                        let capture = snapshot.capture();
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .selectable_label(
                                    self.selected == index,
                                    format!("Capture {}", capture.sequence),
                                )
                                .clicked()
                                && self.selected != index
                            {
                                if let Some(report) = snapshot.report() {
                                    self.selected = index;
                                    self.report = report;
                                }
                            }
                            if !capture.complete {
                                ui.colored_label(egui::Color32::GOLD, "Partial");
                            }
                        });
                    }
                });
            });
        egui::CentralPanel::default().show(ctx, |ui| {
            show_summary(ui, &self.report);
            ui.separator();
            show_occurrences(ui, &self.report);
        });
    }
}

fn show_heading(ui: &mut egui::Ui, ctx: &egui::Context, title: &str) {
    ui.horizontal(|ui| {
        ui.heading(title);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Close").clicked() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        });
    });
}

fn show_summary(ui: &mut egui::Ui, report: &Report<'_>) {
    ui.horizontal_wrapped(|ui| {
        ui.label(format!("Capture {}", report.capture.sequence));
        ui.monospace(report.label);
        if let Some(label) = report.second_label {
            ui.label("and");
            ui.monospace(label);
        }
        if let Some(profile) = report.profile {
            ui.label(format!("Profile · {}", profile.label()));
        }
        if !report.capture.complete {
            ui.colored_label(egui::Color32::GOLD, "Partial metadata coverage");
        }
    });
    ui.horizontal_wrapped(|ui| {
        ui.label(format!("Effective at {}", report.effective_at));
        ui.label(format!("Known at {}", report.known_at));
    });
    ui.horizontal_wrapped(|ui| {
        ui.label(format!("Through format sequence {}", report.through));
        ui.label(format!(
            "Through reference sequence {}",
            report.references_through
        ));
        if let Some(receipt) = report.reference_coverage.receipt {
            ui.label(format!("Receipt {receipt}"));
        } else {
            ui.small("Declaration batch unavailable at this cutoff");
        }
    });
    ui.horizontal_wrapped(|ui| {
        ui.strong(format!("{} declared workloads", report.workloads.len()));
        ui.label(format!("{} matching occurrences", report.occurrences.len()));
        ui.label(format!(
            "{} referenced occurrences",
            report.referenced_occurrences
        ));
        if report.referenced_unobserved > 0 {
            ui.label(format!(
                "{} without an observation",
                report.referenced_unobserved
            ));
        }
        if report.referenced_observed_after_known_at > 0 {
            ui.label(format!(
                "{} observed after the knowledge date",
                report.referenced_observed_after_known_at,
            ));
        }
    });
    ui.small("Runtime use requires separate evidence.");
}

fn show_occurrences(ui: &mut egui::Ui, report: &Report<'_>) {
    if report.occurrences.is_empty() {
        ui.label("No referenced occurrence with matching evidence");
        return;
    }
    egui::ScrollArea::vertical().show(ui, |ui| {
        for entry in &report.occurrences {
            ui.horizontal_wrapped(|ui| {
                ui.monospace(format!("occ.{:05}", entry.position.ordinal));
                ui.label(entry.position.profile.label());
                ui.small(format!(
                    "Sequence {} · {}",
                    entry.sequence, entry.sample.observed_at
                ));
                if entry.sample.prefix_only {
                    ui.small("Prefix only");
                }
            });
            if let Some(matches) = &entry.terraform_resource_matches {
                ui.small(format!("Matching Terraform resources · {}", matches.total));
                if !matches.positions.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        for position in &matches.positions {
                            ui.monospace(format!("Resource {position}"));
                        }
                    });
                }
            }
            ui.push_id(entry.position.ordinal, |ui| {
                show_sample_details(ui, entry.sample)
            });
            if entry.references.active.is_empty() {
                ui.small("No active declarations at this date");
            } else {
                ui.push_id(entry.position.ordinal, |ui| {
                    ui.collapsing(
                        format!(
                            "Active workload references · {}",
                            entry.references.active.len()
                        ),
                        |ui| {
                            for declaration in &entry.references.active {
                                show_declaration(ui, report.capture.sequence, declaration);
                            }
                        },
                    );
                });
            }
            ui.separator();
        }
    });
}
