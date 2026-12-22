use ds_sdk::nginx_tls_certificates::comparison::{Endpoint, Report, Workload};

use crate::file_workload_review::{show_comparison_key_files, show_key_declaration_changes};

pub fn show_nginx_tls_certificate_comparison(ctx: &egui::Context, report: &Report<'_>) {
    egui::CentralPanel::default().show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading(if report.verified_usage.is_some() {
                "Compare NGINX proxy client certificates"
            } else {
                "Compare NGINX server certificates"
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.strong(report.leaf_match.label());
        ui.separator();
        egui::ScrollArea::vertical()
            .id_salt("nginx-certificate-captures")
            .show(ui, |ui| {
                show_key_declaration_changes(ui, &report.key_declaration_changes);
                if ui.available_width() >= 640. {
                    ui.columns(2, |panels| {
                        show_endpoint(&mut panels[0], "Earlier", &report.earlier);
                        show_endpoint(&mut panels[1], "Later", &report.later);
                    });
                } else {
                    show_endpoint(ui, "Earlier", &report.earlier);
                    ui.separator();
                    show_endpoint(ui, "Later", &report.later);
                }
                if !report.aligned_workloads.is_empty() {
                    ui.separator();
                    ui.strong("Aligned workload declarations");
                    for pair in &report.aligned_workloads {
                        ui.label(format!(
                            "{} → {}",
                            workload_text(pair.earlier),
                            workload_text(pair.later)
                        ));
                    }
                }
            });
    });
}

fn show_endpoint(ui: &mut egui::Ui, name: &str, endpoint: &Endpoint<'_>) {
    ui.strong(format!("{name} capture {}", endpoint.capture.sequence));
    ui.label(format!(
        "{} {} · Certificate declaration {}",
        endpoint.scope.label(),
        endpoint.block,
        endpoint.declaration
    ));
    ui.label(format!(
        "Configuration · occ.{:05}",
        endpoint.configuration_ordinal
    ));
    ui.label(format!(
        "Certificate file · occ.{:05}",
        endpoint.certificate_ordinal
    ));
    ui.label(format!("Verified leaf · {}", endpoint.leaf_version));
    ui.small(format!("Verified at {}", endpoint.verification_at));
    ui.small(format!("Effective at {}", endpoint.effective_at));
    ui.small(format!(
        "Known at {} · Reference cutoff {}",
        endpoint.known_at, endpoint.references_through
    ));
    if endpoint.has_includes {
        ui.small("Include directives outside the selected fragment");
    }
    show_comparison_key_files(ui, &endpoint.declared_key_files, |scope| scope.label());
    if !endpoint.unpaired_workloads.is_empty() {
        ui.strong("Unpaired workload declarations");
        for &workload in &endpoint.unpaired_workloads {
            ui.label(workload_text(workload));
        }
    }
}

fn workload_text(workload: Workload) -> String {
    let access = match (workload.configuration, workload.certificate_file) {
        (true, true) => " · Configuration and certificate file",
        (true, false) => " · Configuration",
        (false, true) => " · Certificate file",
        (false, false) => "",
    };
    format!("Workload {}{access}", workload.workload)
}
