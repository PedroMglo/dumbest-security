use ds_sdk::capture_comparison::{Comparison, Memberships, Page, Pair};
use egui::{Color32, Ui};

pub fn show_capture_comparison(ctx: &egui::Context, page: &Page) {
    egui::TopBottomPanel::top("capture-comparison-heading").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Identity declarations across captures");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("Effective at {}", page.effective_at()));
            ui.label(format!("Through identity sequence {}", page.through));
        });
        ui.horizontal_wrapped(|ui| {
            show_coverage(ui, "First", page.first_complete);
            show_coverage(ui, "Second", page.second_complete);
        });
        ui.small("Missing declarations leave asset presence unknown.");
        if let Some(after) = page.next_after {
            ui.label(format!("More groups after asset {after}"));
        }
    });
    egui::CentralPanel::default().show(ctx, |ui| {
        if page.items.is_empty() {
            ui.label("No asset declarations on this page");
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (index, group) in page.items.iter().enumerate() {
                show_group(ui, group, index == 0);
                ui.separator();
            }
        });
    });
}

fn show_coverage(ui: &mut Ui, side: &str, complete: bool) {
    if complete {
        ui.label(format!("{side} capture · Complete metadata coverage"));
    } else {
        ui.colored_label(
            Color32::GOLD,
            format!("{side} capture · Partial metadata coverage"),
        );
    }
}

fn show_group(ui: &mut Ui, group: &Comparison, first: bool) {
    egui::CollapsingHeader::new(format!(
        "Asset {} · {} first / {} second",
        group.asset, group.first.total, group.second.total
    ))
    .id_salt(group.asset)
    .default_open(first)
    .show(ui, |ui| {
        if let Some(pair) = &group.unique_pair {
            show_pair(ui, pair);
        }
        ui.columns(2, |columns| {
            show_members(&mut columns[0], "First capture", &group.first);
            show_members(&mut columns[1], "Second capture", &group.second);
        });
    });
}

fn show_pair(ui: &mut Ui, pair: &Pair) {
    ui.horizontal_wrapped(|ui| {
        ui.strong(if pair.same_declared_version {
            "Same declared version"
        } else {
            "Different declared versions"
        });
        ui.small(match pair.same_recorded_location {
            Some(true) => "Same recorded location",
            Some(false) => "Different recorded locations",
            None => "Recorded location comparison unavailable",
        });
    });
}

fn show_members(ui: &mut Ui, side: &str, members: &Memberships) {
    ui.strong(side);
    if members.total == 0 {
        ui.label("No effective declarations");
    }
    for member in &members.examples {
        ui.horizontal_wrapped(|ui| {
            ui.monospace(&member.occurrence);
            ui.label(member.profile.label());
            ui.label(format!("Declared version {}", member.declared_version));
        });
        ui.small(format!(
            "Event {} · Sequence {}",
            member.event, member.sequence
        ));
    }
    if members.truncated {
        ui.small(format!(
            "Showing {} of {} declarations",
            members.examples.len(),
            members.total
        ));
    }
}
