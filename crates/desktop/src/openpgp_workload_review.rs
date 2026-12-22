use crate::{format_reconciliation::show_declaration, show_openpgp_packet};
use ds_sdk::openpgp_workloads::{Focus, Report};
use std::collections::BTreeSet;

#[derive(Default)]
enum Selection {
    #[default]
    AllFiles,
    Key(String),
    Workload(u16),
}

pub(super) struct View<'a> {
    report: Report<'a>,
    workloads: BTreeSet<u16>,
    selection: Selection,
}

impl<'a> View<'a> {
    pub fn new(report: Report<'a>) -> Self {
        Self {
            workloads: report.active_workloads(),
            report,
            selection: Selection::AllFiles,
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui) -> Option<String> {
        let report = &self.report;
        ui.heading("OpenPGP workload impact");
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "Capture {} · {} of {} file occurrences",
                report.capture.sequence,
                report.files.len(),
                report.capture.candidates
            ));
            if !report.capture.complete {
                ui.small("Partial metadata coverage");
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.small(format!("Observed {}", report.observed_at));
            ui.small(format!("Effective at {}", report.effective_at));
            ui.small(format!("Known at {}", report.known_at));
        });
        ui.horizontal_wrapped(|ui| {
            ui.small(format!(
                "Through reference sequence {}",
                report.references_through
            ));
            if let Some(receipt) = report.reference_coverage.receipt {
                ui.small(format!("Receipt {receipt}"));
            } else {
                ui.small("No declaration batch at this cutoff");
            }
        });
        ui.small(
            "Declared file references show potential impact. Key use requires separate evidence.",
        );

        self.show_filters(ui);
        let focus = match &self.selection {
            Selection::AllFiles => Focus::AllFiles,
            Selection::Key(key) => Focus::Key(key),
            Selection::Workload(workload) => Focus::Workload(*workload),
        };
        let files = self.report.evidence(focus)?;
        egui::ScrollArea::vertical()
            .id_salt("openpgp-workload-evidence")
            .show(ui, |ui| {
                let mut selected = None;
                for file in files {
                    ui.strong(format!(
                        "occ.{:05} · {}",
                        file.ordinal,
                        file.encoding.label()
                    ));
                    if file.entries.is_empty() {
                        ui.small("No key records");
                    }
                    for entry in file.entries {
                        if show_openpgp_packet(ui, entry) {
                            selected = Some(entry.occurrence.clone());
                        }
                    }
                    if file.declarations.is_empty() {
                        ui.small("No active declarations for this file");
                    }
                    for declaration in file.declarations {
                        show_declaration(ui, self.report.capture.sequence, declaration);
                    }
                    ui.separator();
                }
                selected
            })
            .inner
    }

    fn show_filters(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            if !self.report.potential_workloads_by_key.is_empty() {
                let chosen = match &self.selection {
                    Selection::Key(key) => key,
                    _ => "Filter by key",
                };
                egui::ComboBox::from_id_salt("openpgp-key-filter")
                    .selected_text(chosen)
                    .show_ui(ui, |ui| {
                        for key in self.report.potential_workloads_by_key.keys() {
                            let selected = matches!(&self.selection, Selection::Key(value) if value == key);
                            if ui.selectable_label(selected, key).clicked() {
                                self.selection = Selection::Key(key.clone());
                            }
                        }
                    });
            }
            if !self.workloads.is_empty() {
                let chosen = match self.selection {
                    Selection::Workload(slot) => format!("Workload {slot}"),
                    _ => "Filter by workload".into(),
                };
                egui::ComboBox::from_id_salt("openpgp-workload-filter")
                    .selected_text(chosen)
                    .show_ui(ui, |ui| {
                        for &slot in &self.workloads {
                            let selected = matches!(self.selection, Selection::Workload(value) if value == slot);
                            if ui.selectable_label(selected, format!("Workload {slot}")).clicked() {
                                self.selection = Selection::Workload(slot);
                            }
                        }
                    });
            }
            if !matches!(self.selection, Selection::AllFiles) && ui.button("Show all files").clicked() {
                self.selection = Selection::AllFiles;
            }
        });
    }
}
