use crate::{format_reconciliation::show_declaration, show_openpgp_packet};
use ds_sdk::openpgp_workloads::comparison::{Endpoint, Outcome, Report, WorkloadEvidence};

pub(super) fn show(ui: &mut egui::Ui, report: &Report<'_>) -> Option<String> {
    ui.heading("Compare OpenPGP workloads");
    ui.small(format!("Compared {}", report.compared_at));
    ui.columns(2, |panels| {
        show_endpoint(&mut panels[0], "Earlier", &report.earlier);
        show_endpoint(&mut panels[1], "Later", &report.later);
    });
    ui.small("Declared file references show potential impact. Key use requires separate evidence.");
    if report.workloads.is_empty() {
        ui.label("No workload declarations visible in these selections");
        return None;
    }

    egui::ScrollArea::vertical()
        .id_salt("openpgp-workload-comparison")
        .show(ui, |ui| {
            let mut selected = None;
            for change in &report.workloads {
                let earlier = change.earlier.as_ref();
                let later = change.later.as_ref();
                let label = match (earlier, later) {
                    (Some(a), Some(b)) => {
                        format!("Workload {} paired with {}", a.workload, b.workload)
                    }
                    (Some(a), None) => format!("Earlier workload {}", a.workload),
                    (None, Some(b)) => format!("Later workload {}", b.workload),
                    (None, None) => continue,
                };
                let outcome = match change.outcome {
                    Outcome::Compared => "Compared file evidence",
                    Outcome::Inconclusive => "Inconclusive differences",
                    Outcome::UnpairedEarlier | Outcome::UnpairedLater => "Unpaired declaration",
                };
                egui::CollapsingHeader::new(format!("{label} · {outcome}"))
                    .id_salt((
                        earlier.map(|row| row.workload),
                        later.map(|row| row.workload),
                    ))
                    .default_open(report.workloads.len() == 1)
                    .show(ui, |ui| {
                        show_keys(ui, "Recorded in both selections", &change.shared_keys);
                        if let Some(keys) = &change.differences {
                            show_keys(ui, "Recorded earlier only", &keys.earlier_only);
                            show_keys(ui, "Recorded later only", &keys.later_only);
                        }
                        ui.columns(2, |panels| {
                            for (panel, evidence, endpoint) in
                                [(0, earlier, &report.earlier), (1, later, &report.later)]
                            {
                                if let Some(evidence) = evidence {
                                    if let Some(id) =
                                        show_evidence(&mut panels[panel], endpoint, evidence)
                                    {
                                        selected = Some(id);
                                    }
                                }
                            }
                        });
                    });
            }
            selected
        })
        .inner
}

fn show_endpoint(ui: &mut egui::Ui, label: &str, endpoint: &Endpoint) {
    let inventory = &endpoint.inventory;
    ui.strong(format!("{label} capture {}", inventory.capture.sequence));
    ui.small(format!(
        "{} of {} file occurrences · Observed {}",
        inventory.files.len(),
        inventory.capture.candidates,
        inventory.observed_at,
    ));
    ui.small(format!("Effective at {}", endpoint.effective_at));
    ui.small(format!("Known at {}", endpoint.known_at));
    ui.small(format!(
        "Through reference sequence {}",
        endpoint.references_through
    ));
    if !inventory.capture.complete {
        ui.small("Partial metadata coverage");
    }
    if endpoint.unselected_declarations != 0 {
        ui.small(format!(
            "{} declarations outside the file selection",
            endpoint.unselected_declarations
        ));
    }
}

fn show_keys(ui: &mut egui::Ui, label: &str, keys: &[String]) {
    if !keys.is_empty() {
        ui.horizontal_wrapped(|ui| {
            ui.label(label);
            for key in keys {
                ui.monospace(key);
            }
        });
    }
}

fn show_evidence(
    ui: &mut egui::Ui,
    endpoint: &Endpoint,
    evidence: &WorkloadEvidence<'_>,
) -> Option<String> {
    let capture = endpoint.inventory.capture.sequence;
    ui.strong(format!(
        "Workload {} · Capture {capture}",
        evidence.workload
    ));
    if evidence.ended > 0 || evidence.not_yet_effective > 0 {
        ui.small(format!(
            "{} ended · {} not yet effective",
            evidence.ended, evidence.not_yet_effective
        ));
    }
    if evidence.active_files.is_empty() {
        ui.small("No active declarations in the selected files");
    }
    let mut selected = None;
    for declaration in &evidence.active_files {
        let ordinal = u32::from(declaration.occurrence());
        let file = endpoint
            .inventory
            .files
            .iter()
            .find(|file| file.ordinal == ordinal)?;
        ui.strong(format!(
            "occ.{ordinal:05} · {}",
            file.inventory.encoding.label()
        ));
        if evidence
            .files_with_skipped_deleted_records
            .contains(&ordinal)
        {
            ui.small("Keybox has skipped deleted records");
        }
        if file.inventory.entries.is_empty() {
            ui.small("No key records");
        }
        for entry in &file.inventory.entries {
            if show_openpgp_packet(ui, entry) {
                selected = Some(entry.occurrence.clone());
            }
        }
        show_declaration(ui, capture, declaration);
    }
    selected
}
