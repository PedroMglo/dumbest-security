use ds_sdk::{
    capture_lineage::comparison::{Evidence, Report, Source},
    file_object_history::Position,
};

pub(super) fn show(ui: &mut egui::Ui, report: &Report<'_>) -> Option<String> {
    let mut selected = None;
    ui.label(format!("Reference cutoff {}", report.references_through));
    ui.columns(2, |panels| {
        source(&mut panels[0], "Earlier", &report.earlier);
        source(&mut panels[1], "Later", &report.later);
    });
    egui::ScrollArea::vertical()
        .id_salt("capture-lineage-comparison")
        .show(ui, |ui| {
            for file in &report.files {
                ui.separator();
                ui.columns(2, |panels| {
                    if let Some(id) = occurrence(&mut panels[0], "earlier", file.earlier) {
                        selected = Some(id);
                    }
                    if let Some(id) = occurrence(&mut panels[1], "later", file.later) {
                        selected = Some(id);
                    }
                });
                if file.paired.is_empty()
                    && file.unpaired_earlier.is_empty()
                    && file.unpaired_later.is_empty()
                {
                    ui.small("No known declarations for these occurrences");
                }
                for pair in &file.paired {
                    ui.columns(2, |panels| {
                        reference(&mut panels[0], pair.earlier_workload, &pair.earlier);
                        reference(&mut panels[1], pair.later_workload, &pair.later);
                    });
                }
                ui.columns(2, |panels| {
                    for (panel, entries) in panels
                        .iter_mut()
                        .zip([&file.unpaired_earlier, &file.unpaired_later])
                    {
                        if !entries.is_empty() {
                            panel.small("Unpaired workloads");
                        }
                        for item in entries {
                            if let Some(declaration) = item.declaration {
                                reference(panel, declaration.workload(), item);
                            }
                        }
                    }
                });
            }
        });
    selected
}

fn source(ui: &mut egui::Ui, side: &str, source: &Source<'_>) {
    ui.strong(side);
    ui.small(format!("Captured {}", source.completed_at));
    ui.small(format!("Effective {}", source.effective_at));
    ui.small(format!("Known {}", source.known_at));
    if let Some(receipt) = source.references.receipt {
        ui.small(format!("Receipt {receipt}"));
    } else {
        ui.small("No attached declaration batch");
    }
    if !source.coverage.complete_within_requested_scope {
        ui.colored_label(egui::Color32::GOLD, "Partial scan coverage");
    }
}

fn occurrence(ui: &mut egui::Ui, side: &str, file: Position) -> Option<String> {
    ui.horizontal_wrapped(|ui| {
        let label = format!("occ.{:05}", file.ordinal);
        let selected = ui.link(&label).clicked();
        ui.small(file.profile.label());
        selected.then(|| format!("{side}.{label}"))
    })
    .inner
}

fn reference(ui: &mut egui::Ui, workload: u16, evidence: &Evidence<'_>) {
    ui.label(format!("Workload {workload} · {}", evidence.state.label()));
    if let Some(declaration) = evidence.declaration {
        let (start, end) = declaration.validity();
        ui.small(format!("From {start}"));
        if let Some(end) = end {
            ui.small(format!("Until {end}"));
        }
        ui.small(format!("Observed {}", declaration.observed_at()));
    }
}
