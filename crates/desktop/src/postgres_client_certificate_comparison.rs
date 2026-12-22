use ds_sdk::postgres_tls_certificates::{
    comparison::{LeafMatch, Report},
    ClientPath, ClientReport,
};

pub fn show_postgres_client_certificate_comparison(ctx: &egui::Context, report: &Report<'_>) {
    egui::TopBottomPanel::top("postgres-client-certificate-comparison").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Compare libpq client certificates");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.strong(match report.leaf_match {
            LeafMatch::IdenticalCertificate => "Identical leaf certificate",
            LeafMatch::SamePublicKey => "Different certificates share a public key",
            LeafMatch::DifferentPublicKeys => "Different public keys",
        });
        ui.columns(2, |panels| {
            show_capture(&mut panels[0], "Earlier", &report.earlier);
            show_capture(&mut panels[1], "Later", &report.later);
        });
    });
    egui::CentralPanel::default().show(ctx, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("aligned-postgres-client-profiles")
                .striped(true)
                .show(ui, |ui| {
                    ui.strong("Earlier profile");
                    ui.strong("Later profile");
                    ui.end_row();
                    for pair in report.profile_pairs {
                        show_profile(ui, &report.earlier, pair.earlier);
                        show_profile(ui, &report.later, pair.later);
                        ui.end_row();
                    }
                    for &profile in &report.unpaired_earlier {
                        show_profile(ui, &report.earlier, profile);
                        ui.label("Unpaired");
                        ui.end_row();
                    }
                    for &profile in &report.unpaired_later {
                        ui.label("Unpaired");
                        show_profile(ui, &report.later, profile);
                        ui.end_row();
                    }
                });
        });
    });
}

fn show_capture(ui: &mut egui::Ui, name: &str, review: &ClientReport<'_>) {
    ui.strong(format!("{name} capture {}", review.capture.sequence));
    ui.small(format!(
        "Service configuration · occ.{:05}",
        review.configuration_ordinal
    ));
    ui.small(format!("Evaluated {}", review.verification_at));
    ui.small(match review.path {
        ClientPath::Verified { .. } => "Verified client path",
        ClientPath::Revoked { .. } => "Attributed client revocation",
    });
}

fn show_profile(ui: &mut egui::Ui, review: &ClientReport<'_>, profile: u16) {
    if let Some(selected) = review.profiles.iter().find(|row| row.profile == profile) {
        ui.label(format!(
            "Service {profile} · Certificate occ.{:05}",
            selected.certificate_ordinal
        ));
    }
}
