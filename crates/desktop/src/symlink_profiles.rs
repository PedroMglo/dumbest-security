use ds_sdk::symlink_profiles::Report;

pub fn show_symlink_profiles(ctx: &egui::Context, report: &Report) {
    egui::CentralPanel::default().show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Skipped symbolic links");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.label(format!("{} skipped link visits", report.symlink_visits()));
        ui.label(if report.summary.complete_within_requested_scope {
            "Scan coverage complete within the requested scope"
        } else {
            "Scan coverage partial"
        });
        if let Some(reason) = report.summary.stopped_by {
            ui.label(crate::partition_summary::stop_label(reason));
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            if let Some(counts) = &report.summary.filename_profiles {
                crate::partition_summary::show_filename_profiles(ui, counts);
            }
            if report.symlink_visits() == 0 {
                return;
            }
            ui.separator();
            egui::Grid::new("symlink-profile-visits")
                .striped(true)
                .show(ui, |ui| {
                    ui.strong("Link filename profile");
                    ui.strong("Visits");
                    ui.end_row();
                    for row in &report.profiles {
                        ui.label(row.profile.label());
                        ui.label(row.visits.to_string());
                        ui.end_row();
                    }
                    ui.label("No filename profile");
                    ui.label(report.unmatched_visits.to_string());
                    ui.end_row();
                });
        });
    });
}
