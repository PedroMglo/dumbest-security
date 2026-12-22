use ds_sdk::{
    identity_asset_history, identity_asset_timeline, identity_journal,
    occurrence_comparison::{Change, Comparison},
    occurrence_snapshot::Snapshot,
    Decision, RecordedEvent,
};
use egui::{Color32, Ui};

pub struct IdentityOccurrence {
    projection: Projection,
}

enum Projection {
    Snapshot(Snapshot),
    Comparison(Comparison),
}

impl IdentityOccurrence {
    pub fn new(snapshot: Snapshot) -> Self {
        Self {
            projection: Projection::Snapshot(snapshot),
        }
    }

    pub fn from_comparison(comparison: Comparison) -> Self {
        Self {
            projection: Projection::Comparison(comparison),
        }
    }

    pub fn show_window(&self, ctx: &egui::Context) {
        let (decision, history, after, comparison) = match &self.projection {
            Projection::Snapshot(snapshot) => (
                snapshot.decision(),
                snapshot.history(),
                snapshot.after(),
                None,
            ),
            Projection::Comparison(comparison) => (
                comparison.later(),
                comparison.history(),
                comparison.after(),
                Some(comparison),
            ),
        };
        egui::TopBottomPanel::top("occurrence_heading").show(ctx, |ui| {
            ui.add_space(8.);
            ui.horizontal(|ui| {
                ui.heading(if comparison.is_some() {
                    "Occurrence identity comparison"
                } else {
                    "Occurrence identity"
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    ui.colored_label(Color32::from_rgb(99, 201, 178), "Offline  /  Read only");
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("Capture {}", decision.run));
                ui.label(format!("Occurrence {:05}", decision.ordinal));
                if comparison.is_none() {
                    ui.label(format!("Effective at {}", decision.effective_at()));
                }
                ui.label(format!("Identity sequence {}", decision.through));
            });
            if decision.incomplete_source_coverage {
                ui.colored_label(Color32::GOLD, "Partial source coverage");
            }
            ui.add_space(8.);
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            if let Some(comparison) = comparison {
                ui.heading(change_label(comparison.change()));
                ui.columns(2, |columns| {
                    for (column, label, endpoint) in [
                        (0, "Earlier decision", comparison.earlier()),
                        (1, "Later decision", comparison.later()),
                    ] {
                        let ui = &mut columns[column];
                        ui.strong(label);
                        ui.label(endpoint.effective_at().to_string());
                        show_decision(ui, endpoint);
                    }
                });
            } else {
                ui.heading("Effective decision");
                show_decision(ui, decision);
            }
            ui.add_space(12.);
            ui.heading("Declaration history");
            ui.horizontal_wrapped(|ui| {
                if after > 0 {
                    ui.label(format!("After sequence {after}"));
                }
                if let Some(previous) = history.previous_event {
                    ui.label(format!("Previous event {previous}"));
                }
                if let Some(next) = history.next_after {
                    ui.colored_label(Color32::GOLD, format!("More events after sequence {next}"));
                }
            });
            if history.items.is_empty() {
                ui.label("No declarations on this page");
            }
            egui::ScrollArea::vertical().show(ui, |ui| {
                for &record in &history.items {
                    ui.separator();
                    let later = decision.declaration == Some(record);
                    let highlight = if let Some(comparison) = comparison {
                        match (comparison.earlier().declaration == Some(record), later) {
                            (true, true) => Some("Effective at both dates"),
                            (true, false) => Some("Effective at earlier date"),
                            (false, true) => Some("Effective at later date"),
                            (false, false) => None,
                        }
                    } else {
                        later.then_some("Effective at selected time")
                    };
                    show_record(ui, record, highlight);
                }
            });
        });
    }
}

pub fn show_identity_asset_history(ctx: &egui::Context, page: &identity_asset_history::Page) {
    egui::TopBottomPanel::top("asset_history_heading").show(ctx, |ui| {
        ui.add_space(8.);
        show_asset_heading(ctx, ui, format!("Asset {} declaration history", page.asset));
        show_history_cursor(ui, page.after, page.through, page.next_after);
        ui.add_space(8.);
    });
    show_asset_rows(ctx, &page.items, None);
}

pub fn show_identity_journal(ctx: &egui::Context, page: &identity_journal::Page) {
    egui::TopBottomPanel::top("identity_journal_heading").show(ctx, |ui| {
        ui.add_space(8.);
        show_asset_heading(ctx, ui, "Identity declaration journal".to_owned());
        show_history_cursor(ui, page.after, page.through, page.next_after);
        ui.add_space(8.);
    });
    show_asset_rows(ctx, &page.items, None);
}

fn show_history_cursor(ui: &mut Ui, after: i64, through: i64, next_after: Option<i64>) {
    ui.horizontal_wrapped(|ui| {
        ui.label(format!("Recorded order · Through sequence {through}"));
        if after > 0 {
            ui.label(format!("After sequence {after}"));
        }
        if let Some(next) = next_after {
            ui.colored_label(Color32::GOLD, format!("More events after sequence {next}"));
        }
    });
}

pub fn show_identity_asset_timeline(ctx: &egui::Context, page: &identity_asset_timeline::Page) {
    let [start, end] = page.dates();
    egui::TopBottomPanel::top("asset_timeline_heading").show(ctx, |ui| {
        ui.add_space(8.);
        show_asset_heading(ctx, ui, format!("Asset {} effective timeline", page.asset));
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("{start} through {end}"));
            ui.label(format!("Journal cutoff {}", page.through));
        });
        if let Some(after) = page.after {
            ui.label(format!(
                "After {} · Sequence {}",
                after.effective_at(),
                after.sequence
            ));
        }
        if let Some(next) = page.next_after {
            ui.colored_label(
                Color32::GOLD,
                format!(
                    "More changes after {} · Sequence {}",
                    next.effective_at(),
                    next.sequence
                ),
            );
        }
        ui.add_space(8.);
    });
    show_asset_rows(ctx, &page.items, Some(page.asset));
}

fn show_asset_heading(ctx: &egui::Context, ui: &mut Ui, title: String) {
    ui.horizontal(|ui| {
        ui.heading(title);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Close").clicked() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            ui.colored_label(Color32::from_rgb(99, 201, 178), "Offline  /  Read only");
        });
    });
}

fn show_asset_rows(
    ctx: &egui::Context,
    items: &[identity_asset_history::Item],
    asset: Option<u32>,
) {
    let (left, right, empty) = if asset.is_some() {
        (
            "Effective before",
            "Effective after",
            "No effective changes on this page",
        )
    } else {
        (
            "Previous declaration",
            "Recorded declaration",
            "No declarations on this page",
        )
    };
    egui::CentralPanel::default().show(ctx, |ui| {
        if items.is_empty() {
            ui.label(empty);
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for item in items {
                let event = item.current.declaration;
                ui.horizontal_wrapped(|ui| {
                    ui.strong(format!(
                        "Capture {} · Occurrence {:05}",
                        event.run, event.ordinal
                    ));
                    if let Some(change) = asset.and_then(|asset| item.effective_change(asset)) {
                        use identity_asset_timeline::Change;
                        let label = match change {
                            Change::Assigned => "Assignment effective",
                            Change::Restored => "Assignment restored",
                            Change::ReassignedIn => "Reassigned to this asset",
                            Change::ReassignedOut => "Reassigned to another asset",
                            Change::Withdrawn => "Assignment withdrawn",
                            Change::VersionChanged => "Effective version changed",
                        };
                        ui.colored_label(Color32::from_rgb(99, 201, 178), label);
                    }
                    if item.incomplete_source_coverage {
                        ui.colored_label(Color32::GOLD, "Partial source coverage");
                    }
                });
                ui.columns(2, |columns| {
                    columns[0].label(left);
                    if let Some(previous) = item.previous {
                        show_record(&mut columns[0], previous, None);
                    } else {
                        columns[0].label(if asset.is_some() {
                            "No effective declaration"
                        } else {
                            "First declaration"
                        });
                    }
                    columns[1].label(right);
                    show_record(&mut columns[1], item.current, None);
                });
                ui.separator();
            }
        });
    });
}

fn change_label(change: Change) -> &'static str {
    match change {
        Change::NoDeclaration => "No effective declaration at either date",
        Change::SameDeclaration => "Same effective declaration",
        Change::Assigned => "Assignment declared",
        Change::Withdrawn => "Assignment withdrawn",
        Change::Restored => "Assignment restored",
        Change::Reassigned => "Assigned to another asset",
        Change::VersionChanged => "Assigned version changed",
        Change::DeclarationUpdated => "Effective declaration updated",
    }
}

fn show_decision(ui: &mut Ui, decision: &Decision) {
    if let Some(record) = decision.declaration {
        show_record(ui, record, None);
    } else {
        ui.label("No effective declaration");
    }
}

fn show_record(ui: &mut Ui, record: RecordedEvent, highlight: Option<&str>) {
    let event = record.declaration;
    ui.horizontal_wrapped(|ui| {
        ui.strong(if event.asset == 0 {
            "Withdrawn".into()
        } else {
            format!("Asset {} · Version {}", event.asset, event.version)
        });
        ui.label(format!(
            "Event {} · Sequence {}",
            event.event, record.sequence
        ));
        if let Some(highlight) = highlight {
            ui.colored_label(Color32::from_rgb(99, 201, 178), highlight);
        }
    });
    ui.horizontal_wrapped(|ui| {
        ui.small(format!("Effective {}", event.effective_at()));
        ui.small(format!("Recorded {}", record.recorded_at()));
        if let Some(prior) = event.prior {
            ui.small(format!("Supersedes event {prior}"));
        }
    });
}
