use ds_sdk::{
    ssh_certificate::{validity_date, CertificateDetails},
    RecordedSshSources, SshInventoryEntry,
};

pub(super) fn validity_window(details: CertificateDetails) -> String {
    let start = validity_date(details.valid_after);
    match details.valid_before {
        Some(end) => format!("Declared validity · {start} to {}", validity_date(end)),
        None => format!("Declared validity · from {start} · no end specified"),
    }
}

pub(super) fn show(
    ui: &mut egui::Ui,
    entries: &[SshInventoryEntry],
    source: Option<&RecordedSshSources>,
) -> Option<String> {
    ui.heading("SSH certificates");
    if let Some(source) = source {
        ui.label(format!(
            "Capture {} · {}",
            source.capture.sequence, source.capture.completed_at
        ));
    }
    egui::ScrollArea::vertical()
        .id_salt("ssh-certificate-sources")
        .show(ui, |ui| {
            let mut selected = None;
            for entry in entries {
                let Some(details) = entry.certificate else {
                    continue;
                };
                ui.horizontal_wrapped(|ui| {
                    if ui.button(&entry.occurrence).clicked() {
                        selected = Some(entry.occurrence.clone());
                    }
                    ui.monospace(&entry.asset);
                    ui.label(format!(
                        "{} · {}",
                        details.kind.label(),
                        entry.algorithm.label()
                    ));
                    if let Some(position) = entry.recorded_position {
                        ui.monospace(format!(
                            "occ.{:05} · line {}",
                            position.ordinal, position.line
                        ));
                    }
                });
                ui.small(validity_window(details));
                ui.separator();
            }
            selected
        })
        .inner
}
