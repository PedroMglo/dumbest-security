use ds_sdk::apache_tls_certificates::{comparison::Report, Report as ServerReport};

use crate::file_workload_review::{show_comparison_key_files, show_key_declaration_changes};

pub fn show_apache_tls_certificate_comparison(ctx: &egui::Context, report: &Report<'_>) {
    egui::CentralPanel::default().show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Compare Apache server certificates");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.strong(report.leaf_match.label());
        ui.separator();
        egui::ScrollArea::vertical()
            .id_salt("apache-certificate-captures")
            .show(ui, |ui| {
                show_key_declaration_changes(ui, &report.key_declaration_changes);
                if ui.available_width() >= 640. {
                    ui.columns(2, |panels| {
                        show_capture(&mut panels[0], "Earlier", &report.earlier);
                        show_capture(&mut panels[1], "Later", &report.later);
                    });
                } else {
                    show_capture(ui, "Earlier", &report.earlier);
                    ui.separator();
                    show_capture(ui, "Later", &report.later);
                }
            });
    });
}

fn show_capture(ui: &mut egui::Ui, name: &str, review: &ServerReport<'_>) {
    ui.strong(format!("{name} capture {}", review.capture.sequence));
    ui.label(format!(
        "Declaration {} · {}",
        review.declaration,
        review.scope.label()
    ));
    ui.label(format!(
        "Configuration · occ.{:05}",
        review.configuration_ordinal
    ));
    ui.label(format!(
        "Certificate file · occ.{:05}",
        review.certificate_ordinal
    ));
    ui.label(format!("Verified leaf · {}", review.leaf_version));
    ui.small(format!(
        "Configuration observed {}",
        review.configuration_observed_at
    ));
    ui.small(format!("Certificate verified {}", review.verification_at));
    if review.has_includes {
        ui.small("Include directives outside this view");
    }
    show_comparison_key_files(ui, &review.declared_key_files, |scope| scope.label());
    egui::CollapsingHeader::new(format!("{name} verified chain"))
        .id_salt((name, review.capture.sequence))
        .show(ui, |ui| show_chain(ui, review));
}

fn show_chain(ui: &mut egui::Ui, review: &ServerReport<'_>) {
    if review.verified_path.revocation_checked {
        ui.small("Path, hostname and CRLs checked");
    } else {
        ui.small("Path and hostname checked");
    }
    for (step, &version) in review.verified_path.path.iter().enumerate() {
        let role = if step == 0 {
            "Server certificate"
        } else if step + 1 == review.verified_path.path.len() {
            "Trust anchor"
        } else {
            "Intermediate CA"
        };
        ui.strong(format!("{role} · version.{version}"));
        for position in review.recorded_positions(version) {
            ui.horizontal_wrapped(|ui| {
                ui.monospace(position.locator_id());
                if step == 0
                    && position.ordinal == review.certificate_ordinal
                    && position.in_file == 0
                {
                    ui.small("Declared certificate file");
                }
            });
        }
    }
}
