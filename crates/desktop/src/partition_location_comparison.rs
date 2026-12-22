use ds_sdk::location_comparison::Snapshot;
use egui::Color32;

pub fn show_partition_location_comparison(ctx: &egui::Context, snapshot: &Snapshot) {
    let comparison = &snapshot.comparison;
    egui::TopBottomPanel::top("partition-location-heading").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Location coverage comparison");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("Through scan {}", snapshot.scans_through));
            if snapshot.partial() {
                ui.colored_label(Color32::GOLD, "Partial metadata coverage");
            }
        });
    });

    egui::CentralPanel::default().show(ctx, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("Observed locations");
            let total = comparison.earlier.distinct_locations + comparison.only_observed_later;
            for (label, count, color) in [
                (
                    "Shared",
                    comparison.shared_locations,
                    Color32::from_rgb(90, 140, 200),
                ),
                (
                    "Earlier only",
                    comparison.only_observed_earlier,
                    Color32::from_rgb(197, 142, 58),
                ),
                (
                    "Later only",
                    comparison.only_observed_later,
                    Color32::from_rgb(50, 149, 130),
                ),
            ] {
                ui.horizontal(|ui| {
                    ui.add_sized([100., 20.], egui::Label::new(label));
                    ui.add(
                        egui::ProgressBar::new(count as f32 / total.max(1) as f32)
                            .fill(color)
                            .text(grouped_count(count)),
                    );
                });
            }
            ui.small("A one-sided observation leaves deletion unconfirmed.");
            ui.separator();

            ui.heading("Capture coverage");
            egui::Grid::new("partition-location-counts")
                .striped(true)
                .show(ui, |ui| {
                    ui.label("");
                    ui.strong("Earlier");
                    ui.strong("Later");
                    ui.end_row();
                    for (label, earlier, later) in [
                        (
                            "Plans",
                            snapshot.earlier_plans as u64,
                            snapshot.later_plans as u64,
                        ),
                        (
                            "Incomplete listings",
                            snapshot.earlier_incomplete_listings as u64,
                            snapshot.later_incomplete_listings as u64,
                        ),
                        (
                            "Captures",
                            comparison.earlier.captures as u64,
                            comparison.later.captures as u64,
                        ),
                        (
                            "Partial captures",
                            comparison.earlier.partial_captures as u64,
                            comparison.later.partial_captures as u64,
                        ),
                        (
                            "Observations",
                            comparison.earlier.observations,
                            comparison.later.observations,
                        ),
                        (
                            "Distinct locations",
                            comparison.earlier.distinct_locations,
                            comparison.later.distinct_locations,
                        ),
                    ] {
                        ui.label(label);
                        ui.monospace(grouped_count(earlier));
                        ui.monospace(grouped_count(later));
                        ui.end_row();
                    }
                });
        });
    });
}

pub(super) fn grouped_count(value: u64) -> String {
    let digits = value.to_string();
    let mut formatted = String::new();
    for (index, digit) in digits.bytes().enumerate() {
        if index != 0 && (digits.len() - index).is_multiple_of(3) {
            formatted.push(',');
        }
        formatted.push(char::from(digit));
    }
    formatted
}
