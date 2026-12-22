use ds_sdk::keepass_workloads::comparison::{
    Change, DeclarationState, Endpoint, FileEvidence, Report,
};

pub(super) fn show(ui: &mut egui::Ui, report: &Report<'_>) -> Option<String> {
    let mut selected = None;
    ui.heading("Compare KeePass workloads");
    ui.columns(2, |panels| {
        endpoint(&mut panels[0], "Earlier", &report.earlier);
        endpoint(&mut panels[1], "Later", &report.later);
    });
    ui.small("Workload declarations apply to the selected files.");
    egui::ScrollArea::vertical()
        .id_salt("keepass-workload-comparison")
        .show(ui, |ui| {
            let entries = &report.entries;
            ui.collapsing(
                format!(
                    "Entry matches · {} shared · {} earlier only · {} later only",
                    entries.both.len(),
                    entries.earlier_only.len(),
                    entries.later_only.len(),
                ),
                |ui| {
                    ui.small(format!("Compared {}", entries.compared_at));
                    for entry in entries.both {
                        ui.horizontal_wrapped(|ui| {
                            for (side, ordinal) in
                                [("earlier", entry.earlier), ("later", entry.later)]
                            {
                                if ui.link(format!("{side} entry {ordinal}")).clicked() {
                                    selected = Some(format!("{side}.entry.{ordinal:02}"));
                                }
                            }
                        });
                    }
                },
            );
            if report.workloads.is_empty() {
                ui.label("No workload declarations visible in these selections");
            }
            for workload in &report.workloads {
                ui.separator();
                ui.columns(2, |panels| {
                    for (panel, side, id) in [
                        (0, "earlier", workload.earlier_workload),
                        (1, "later", workload.later_workload),
                    ] {
                        let ui = &mut panels[panel];
                        match id {
                            Some(id)
                                if workload.files.iter().any(|file| {
                                    let evidence = if panel == 0 {
                                        &file.earlier
                                    } else {
                                        &file.later
                                    };
                                    evidence
                                        .as_ref()
                                        .is_some_and(|file| file.state == DeclarationState::Active)
                                }) =>
                            {
                                if ui.link(format!("Workload {id}")).clicked() {
                                    selected = Some(format!("{side}.workload.{id}"));
                                }
                            }
                            Some(id) => {
                                ui.strong(format!("Workload {id}"));
                            }
                            None => {
                                ui.weak("Unpaired");
                            }
                        }
                    }
                });
                for file in &workload.files {
                    ui.label(format!(
                        "{} · {}",
                        file.role.label(),
                        change_label(file.change)
                    ));
                    ui.columns(2, |panels| {
                        for (panel, evidence) in [file.earlier.as_ref(), file.later.as_ref()]
                            .into_iter()
                            .enumerate()
                        {
                            if let Some(evidence) = evidence {
                                let endpoints = [&report.earlier, &report.later];
                                let capture = endpoints[panel].source.capture.sequence;
                                show_evidence(&mut panels[panel], capture, evidence);
                            }
                        }
                    });
                }
            }
        });
    selected
}

fn endpoint(ui: &mut egui::Ui, label: &str, endpoint: &Endpoint<'_>) {
    ui.strong(format!(
        "{label} · capture {}",
        endpoint.source.capture.sequence
    ));
    ui.small(format!("Effective {}", endpoint.effective_at));
    ui.small(format!("Known {}", endpoint.known_at));
    let receipt = endpoint
        .reference_coverage
        .receipt
        .map_or("none".to_owned(), |id| id.to_string());
    ui.small(format!(
        "Reference receipt {receipt} · cutoff {}",
        endpoint.references_through
    ));
    if !endpoint.source.capture.complete {
        ui.small("Partial scan coverage");
    }
    if !endpoint.inventory_effective {
        ui.small("Inventory observed after effective date");
    }
    if endpoint.declarations_outside_selection > 0 || endpoint.declarations_after_known_at > 0 {
        ui.small(format!(
            "{} outside selection · {} learned after known date",
            endpoint.declarations_outside_selection, endpoint.declarations_after_known_at,
        ));
    }
}

fn show_evidence(ui: &mut egui::Ui, capture: i64, evidence: &FileEvidence<'_>) {
    let state = match evidence.state {
        DeclarationState::Active => "Active declaration",
        DeclarationState::Ended => "Declaration ended",
        DeclarationState::NotYetEffective => "Declaration starts later",
        DeclarationState::NoKnownDeclaration => "No known declaration",
    };
    ui.small(format!("Occurrence {:05} · {state}", evidence.ordinal));
    if let Some(declaration) = evidence.declaration {
        crate::format_reconciliation::show_declaration(ui, capture, declaration);
    }
}

fn change_label(change: Change) -> &'static str {
    match change {
        Change::ActiveInBoth => "Active in both",
        Change::ActiveEarlierOnly => "Active earlier only",
        Change::ActiveLaterOnly => "Active later only",
        Change::InactiveInBoth => "Inactive in both",
        Change::FileNotSelected => "File missing from one selection",
        Change::WorkloadUnpaired => "Unpaired workload",
    }
}
