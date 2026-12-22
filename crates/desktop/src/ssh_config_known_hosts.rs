use ds_sdk::ssh_configuration::{
    comparison::{ComparisonReport, KeyState},
    Kind, Report, TrustFile,
};

pub(super) fn title(kind: Kind) -> &'static str {
    match kind {
        Kind::KnownHosts => "SSH host-trust files",
        Kind::Certificates => "SSH certificate files",
        Kind::AuthorizedKeys => "SSH authorized-key files",
        Kind::ServerKeyPolicy => "SSH certificate authorities and revoked keys",
    }
}

pub(super) fn show(ui: &mut egui::Ui, report: &Report<'_>) -> Option<String> {
    ui.heading(title(report.kind()));
    ui.small(match report.kind() {
        Kind::KnownHosts => {
            "File declarations show potential impact. Host matching requires separate evidence."
        }
        Kind::Certificates => "CertificateFile declarations show potential workload impact.",
        Kind::AuthorizedKeys => "AuthorizedKeysFile declarations show potential workload impact.",
        Kind::ServerKeyPolicy => {
            "TrustedUserCAKeys and RevokedKeys declarations show potential workload impact."
        }
    });
    egui::ScrollArea::vertical()
        .id_salt("ssh-configuration")
        .show(ui, |ui| show_capture(ui, report))
        .inner
}

pub(super) fn show_comparison(ui: &mut egui::Ui, report: &ComparisonReport<'_>) -> Option<String> {
    ui.heading(comparison_title(report));
    ui.small(format!("Compared {}", report.compared_at));
    egui::ScrollArea::vertical()
        .id_salt("ssh-configuration-comparison")
        .show(ui, |ui| {
            let mut selected = None;
            let state_width = ((ui.available_width() - 88.0) / 2.0).clamp(80.0, 320.0);
            egui::Grid::new("ssh-configuration-key-changes")
                .striped(true)
                .show(ui, |ui| {
                    ui.strong("Key");
                    ui.strong(format!(
                        "Earlier capture {}",
                        report.earlier.capture.sequence
                    ));
                    ui.strong(format!("Later capture {}", report.later.capture.sequence));
                    ui.end_row();
                    for key in &report.keys {
                        if ui.button(&key.asset).clicked() {
                            selected = Some(key.asset.clone());
                        }
                        show_key_state(ui, &key.earlier, state_width);
                        show_key_state(ui, &key.later, state_width);
                        ui.end_row();
                    }
                });
            for (label, capture) in [
                ("Earlier configuration and entries", &report.earlier),
                ("Later configuration and entries", &report.later),
            ] {
                let result =
                    egui::CollapsingHeader::new(label).show(ui, |ui| show_capture(ui, capture));
                selected = result.body_returned.flatten().or(selected);
            }
            selected
        })
        .inner
}

pub(super) fn comparison_title(report: &ComparisonReport<'_>) -> &'static str {
    if report.earlier.kind() == Kind::AuthorizedKeys {
        "SSH authorized keys comparison"
    } else {
        "SSH known hosts comparison"
    }
}

fn show_key_state(ui: &mut egui::Ui, state: &KeyState, width: f32) {
    ui.vertical(|ui| {
        ui.set_width(width);
        if state.entries == 0 {
            ui.small("No observed entries");
            return;
        }
        ui.label(format!(
            "{} of {} entries in referenced files",
            state.referenced_entries, state.entries
        ));
        for (marker, count) in &state.referenced_markers {
            ui.small(format!("{count} × {}", marker.rule()));
        }
        if let Some(count) = state.entries_with_options {
            ui.small(format!("{count} entries with key options"));
        }
        if let Some(count) = state.referenced_entries_with_options {
            ui.small(format!("{count} referenced entries with key options"));
        }
        for block in &state.blocks {
            ui.monospace(block);
        }
    });
}

fn show_capture(ui: &mut egui::Ui, report: &Report<'_>) -> Option<String> {
    let kind = report.kind();
    let certificates = kind == Kind::Certificates;
    ui.label(format!(
        "Capture {} · configuration occ.{:05}",
        report.capture.sequence, report.configuration_ordinal
    ));
    ui.horizontal_wrapped(|ui| {
        ui.small(format!(
            "Configuration observed {}",
            report.configuration_observed_at
        ));
        let subject = if certificates { "Certificates" } else { "Keys" };
        ui.small(format!(
            "{subject} observed {}",
            report.inventory_observed_at()
        ));
    });
    let mut selected = None;
    for block in &report.blocks {
        ui.horizontal_wrapped(|ui| {
            if ui.button(block.kind.label()).clicked() {
                selected = Some(block.workload.clone());
            }
            ui.monospace(&block.workload);
            if block.deferred_includes != 0 {
                ui.small(format!("{} deferred includes", block.deferred_includes));
            }
        });
        for item in &block.declarations {
            ui.horizontal_wrapped(|ui| {
                ui.label(item.role.label());
                if let Some(ordinal) = item.file.ordinal() {
                    if ui.button(format!("occ.{ordinal:05}")).clicked() {
                        selected = Some(report.file_id(ordinal));
                    }
                }
                if let Some(format) = item.observed_format {
                    ui.small(format);
                }
                if item.prefix_only {
                    ui.small("Header sample");
                }
                ui.small(match item.file {
                    TrustFile::Inventoried { .. } if certificates => {
                        "Certificate inventory available"
                    }
                    TrustFile::Selected { .. } if certificates => "No certificate observation",
                    TrustFile::Inventoried { .. } if kind == Kind::AuthorizedKeys => {
                        "Authorized-key inventory available"
                    }
                    TrustFile::Selected { .. } if kind == Kind::AuthorizedKeys => {
                        "No authorized-key observation"
                    }
                    TrustFile::Inventoried { .. } if kind == Kind::ServerKeyPolicy => {
                        "Public-key inventory available"
                    }
                    TrustFile::Selected { .. } if kind == Kind::ServerKeyPolicy => "Selected file",
                    TrustFile::Inventoried { .. } => "Known-hosts inventory available",
                    TrustFile::Selected { .. } => "No known-hosts observation",
                    TrustFile::Unselected => "Outside file selection",
                    TrustFile::Deferred => "Resolution deferred",
                    TrustFile::Disabled => "Disabled",
                });
            });
        }
        ui.separator();
    }
    ui.strong(if certificates {
        "Observed certificate entries"
    } else {
        "Observed key entries"
    });
    for entry in &report.entries {
        ui.horizontal_wrapped(|ui| {
            if ui.button(&entry.occurrence).clicked() {
                selected = Some(entry.occurrence.clone());
            }
            if let Some(position) = entry.recorded_position {
                ui.label(format!(
                    "occ.{:05} · line {}",
                    position.ordinal, position.line
                ));
            }
            if let Some(details) = entry.certificate {
                if ui.button(&entry.asset).clicked() {
                    selected = Some(entry.asset.clone());
                }
                ui.small(details.kind.label());
            } else if kind == Kind::ServerKeyPolicy {
                if ui.button(&entry.asset).clicked() {
                    selected = Some(entry.asset.clone());
                }
            } else {
                ui.monospace(&entry.asset);
            }
            ui.label(entry.algorithm.label());
            if let Some(role) = entry.host_role {
                ui.small(role.rule());
            }
        });
        if let Some(details) = entry.certificate {
            ui.small(super::ssh_certificate::validity_window(details));
        }
    }
    selected
}
