use crate::View;
use ds_sdk::{x509_instant, x509_request_comparison::Comparison, X509Algorithm};

pub(super) fn show(ui: &mut egui::Ui, report: &Comparison) -> Option<(&'static str, View)> {
    egui::ScrollArea::vertical()
        .id_salt("x509-request-comparison")
        .show(ui, |ui| {
            ui.heading("Certificate request comparison");
            let shared = report.same_encoded_public_key();
            ui.strong(if shared {
                "Same encoded public key"
            } else {
                "Different encoded public keys"
            });
            if let Some(at) = x509_instant(report.observed_at()) {
                ui.small(format!("Compared {at}"));
            }
            if let Some(sources) = report.recorded_sources() {
                ui.label(format!("Capture {}", sources.capture.sequence));
                ui.small(format!("Captured {}", sources.capture.completed_at));
                if !sources.capture.complete {
                    ui.small("Partial metadata coverage");
                }
            }
            ui.separator();
            let [request, certificate] = report.locator_ids();
            let [request_algorithm, certificate_algorithm] = report.key_algorithms();
            let show_request = |ui: &mut egui::Ui| {
                ui.strong("Certificate request");
                ui.monospace(&request);
                ui.label(algorithm_label(request_algorithm));
                ui.small("Request signature verified in the source worker");
                ui.button("Request file lineage")
                    .clicked()
                    .then_some(("occurrence.request", View::Lineage))
            };
            let show_certificate = |ui: &mut egui::Ui| {
                ui.strong("Certificate");
                ui.monospace(&certificate);
                ui.label(algorithm_label(certificate_algorithm));
                ui.button("Certificate file lineage")
                    .clicked()
                    .then_some(("occurrence.certificate", View::Lineage))
            };
            let mut selected = if ui.available_width() >= 560. {
                ui.columns(2, |columns| {
                    show_request(&mut columns[0]).or(show_certificate(&mut columns[1]))
                })
            } else {
                let request = show_request(ui);
                ui.separator();
                request.or(show_certificate(ui))
            };
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                let label = if shared {
                    "Shared key impact"
                } else {
                    "Request key impact"
                };
                if ui.button(label).clicked() {
                    selected = Some(("key-version.0", View::Impact));
                }
                if !shared && ui.button("Certificate key impact").clicked() {
                    selected = Some(("key-version.1", View::Impact));
                }
            });
            selected
        })
        .inner
}

fn algorithm_label(algorithm: X509Algorithm) -> &'static str {
    match algorithm {
        X509Algorithm::Rsa => "RSA",
        X509Algorithm::Ec => "Elliptic curve",
        X509Algorithm::Ed25519 => "Ed25519",
        X509Algorithm::Other => "Other algorithm",
    }
}
