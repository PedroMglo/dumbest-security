use crate::format_reconciliation::show_declaration;
use ds_sdk::ssh_workloads::Report;

pub(super) fn show(ui: &mut egui::Ui, report: &Report<'_>) -> Option<String> {
    ui.heading("SSH workload impact");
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
    ui.small("Declared file references show potential impact. Key use requires separate evidence.");

    egui::ScrollArea::vertical()
        .id_salt("ssh-workload-evidence")
        .show(ui, |ui| {
            let mut selected = None;
            for file in &report.files {
                ui.strong(format!("occ.{:05}", file.ordinal));
                for entry in &file.entries {
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(&entry.occurrence).clicked() {
                            selected = Some(entry.occurrence.clone());
                        }
                        if let Some(position) = entry.recorded_position {
                            ui.small(format!("Line {}", position.line));
                        }
                        ui.monospace(&entry.asset);
                        ui.label(entry.algorithm.label());
                        if let Some(role) = entry.host_role {
                            ui.small(role.rule());
                        }
                    });
                }
                if file.declarations.active.is_empty() {
                    ui.small("No active declarations for this file");
                }
                for declaration in &file.declarations.active {
                    show_declaration(ui, report.capture.sequence, declaration);
                }
                if file.declarations.ended > 0 {
                    ui.small(format!("{} ended", file.declarations.ended));
                }
                if file.declarations.not_yet_effective > 0 {
                    ui.small(format!(
                        "{} not yet effective",
                        file.declarations.not_yet_effective
                    ));
                }
                if file.declared_after_known_at > 0 {
                    ui.small(format!(
                        "{} declared after the knowledge date",
                        file.declared_after_known_at
                    ));
                }
                ui.separator();
            }
            selected
        })
        .inner
}
