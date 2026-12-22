use ds_sdk::{
    x509_instant,
    x509_revocation_comparison::{RecordedCheck, Report},
    X509RevocationReport,
};

pub fn show_x509_revocation(ctx: &egui::Context, report: &X509RevocationReport<'_>) {
    egui::TopBottomPanel::top("x509-revocation").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Certificate revocation evidence");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.label(if report.verified {
            "Verified path"
        } else {
            "Path refused · Revoked certificate"
        });
        ui.small(format!("Evaluated {}", &report.observed_at));
    });
    egui::CentralPanel::default().show(ctx, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            for check in &report.evidence.checks {
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(format!("version.{}", check.certificate));
                    ui.label(format!(
                        "Issuer version.{} · List {}",
                        check.issuer, check.list
                    ));
                });
                if let Some(sources) = report.recorded_sources {
                    if let Some((file, in_file)) = report.recorded_crl_position(check.list) {
                        ui.monospace(format!(
                            "CRL · capture.{}.occ.{file:05}",
                            sources.capture.sequence
                        ));
                        if report.recorded_crl_files.is_some_and(|files| {
                            files.iter().filter(|&&ordinal| ordinal == file).count() > 1
                        }) {
                            ui.small(format!("List {} in file", in_file + 1));
                        }
                    }
                    for position in sources
                        .positions()
                        .filter(|position| usize::from(position.certificate) == check.certificate)
                    {
                        ui.monospace(position.locator_id());
                    }
                }
                if let (Some(start), Some(end)) = (
                    x509_instant(check.this_update),
                    x509_instant(check.next_update),
                ) {
                    ui.small(format!("List issued {start} · Next update {end}"));
                }
                if let Some(revoked) = check.revoked_at.and_then(x509_instant) {
                    ui.colored_label(
                        egui::Color32::GOLD,
                        format!("Revocation recorded {revoked}"),
                    );
                } else {
                    ui.small("Serial absent from this list");
                }
                if let Some(impact) = report
                    .revoked
                    .iter()
                    .find(|impact| impact.check.certificate == check.certificate)
                {
                    for (label, references) in [
                        ("deployment", &impact.deployments),
                        ("store", &impact.stores),
                    ] {
                        for &(slot, position) in references {
                            ui.monospace(format!("{label}.{slot} → version.{position}"));
                        }
                    }
                    if impact.stores.is_empty() && impact.deployments.is_empty() {
                        ui.small("No declared consumers on this portion of the path");
                    }
                }
                ui.separator();
            }
        });
    });
}

pub fn show_x509_revocation_comparison(ctx: &egui::Context, report: &Report<'_>) {
    egui::TopBottomPanel::top("x509-revocation-comparison").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Certificate revocation comparison");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.columns(2, |columns| {
            for (ui, (period, endpoint)) in columns
                .iter_mut()
                .zip([("Earlier", &report.earlier), ("Later", &report.later)])
            {
                ui.strong(format!("{period} · Capture {}", endpoint.capture));
                ui.label(&endpoint.observed_at);
                ui.label(if endpoint.path_verified {
                    "Verified path"
                } else {
                    "Path refused · Revoked certificate"
                });
                if !endpoint.complete_source_coverage {
                    ui.colored_label(egui::Color32::GOLD, "Partial source coverage");
                }
            }
        });
    });
    egui::CentralPanel::default().show(ctx, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            for row in &report.checks {
                ui.strong(row.change.label());
                ui.columns(2, |columns| {
                    show_recorded_check(&mut columns[0], row.earlier);
                    show_recorded_check(&mut columns[1], row.later);
                });
                ui.separator();
            }
        });
    });
}

fn show_recorded_check(ui: &mut egui::Ui, check: Option<RecordedCheck<'_>>) {
    let Some(check) = check else {
        return;
    };
    ui.label("Certificate");
    ui.monospace(check.certificate.locator_id());
    ui.label("Issuer");
    ui.monospace(check.issuer.locator_id());
    ui.monospace(format!(
        "CRL file.{0}.occ.{1:05} · List {2}",
        check.certificate.capture,
        check.crl_ordinal,
        check.crl_in_file + 1
    ));
    if let (Some(start), Some(end)) = (
        x509_instant(check.evidence.this_update),
        x509_instant(check.evidence.next_update),
    ) {
        ui.small(format!("List issued {start} · Next update {end}"));
    }
    if let Some(revoked) = check.evidence.revoked_at.and_then(x509_instant) {
        ui.colored_label(
            egui::Color32::GOLD,
            format!("Revocation recorded {revoked}"),
        );
    } else {
        ui.small("Serial absent from this list");
    }
}
