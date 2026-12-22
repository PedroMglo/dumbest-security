use ds_sdk::RecordedReuseReport;

pub fn show_recorded_reuse(ctx: &egui::Context, report: &RecordedReuseReport<'_>) {
    let earlier = &report.origins.earlier;
    let later = &report.origins.later;
    egui::TopBottomPanel::top("recorded-reuse").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Recorded credential reuse");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.small(format!("Compared {}", report.compared_at));
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "Earlier capture {} · {} selected",
                earlier.sequence,
                earlier.ordinals.len()
            ));
            ui.label(format!(
                "Later capture {} · {} selected",
                later.sequence,
                later.ordinals.len()
            ));
        });
    });
    egui::CentralPanel::default().show(ctx, |ui| {
        if report.matches.is_empty() {
            ui.label("No equal specimens in this selection");
            return;
        }
        ui.strong(format!("{} equal pairs", report.matches.len()));
        let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
        egui::ScrollArea::vertical().show_rows(
            ui,
            row_height,
            report.matches.len(),
            |ui, range| {
                for pair in &report.matches[range] {
                    ui.horizontal(|ui| {
                        ui.monospace(format!(
                            "occ.{:05} → occ.{:05}",
                            pair.earlier_ordinal, pair.later_ordinal
                        ));
                        ui.label(pair.kind.label());
                    });
                }
            },
        );
    });
}
