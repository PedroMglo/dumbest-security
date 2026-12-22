//! Read-only catalog triage from a sealed metadata projection.
use ds_sdk::triage::{Item, Membership, Page};
use egui::{Color32, Ui};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Coverage,
    Locations,
}

impl Filter {
    fn matches(self, item: &Item) -> bool {
        matches!(
            (self, item),
            (Self::All, _)
                | (Self::Coverage, Item::CoverageGap { .. })
                | (Self::Locations, Item::Location { .. })
        )
    }
}

pub struct CatalogTriage {
    page: Page,
    filter: Filter,
    synthetic: bool,
}

impl CatalogTriage {
    pub fn new(page: Page) -> Self {
        Self::from_snapshot(page, true)
    }

    pub fn from_snapshot(page: Page, synthetic: bool) -> Self {
        Self {
            page,
            filter: Filter::All,
            synthetic,
        }
    }

    pub fn show_window(&mut self, ctx: &egui::Context) {
        let cutoffs = self.page.cutoffs;
        egui::TopBottomPanel::top("catalog-triage-header").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Catalog triage");
                ui.label(if self.synthetic {
                    "Synthetic"
                } else {
                    "Local catalog"
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
            ui.label(format!("Effective {}", self.page.effective_at()));
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("Scans through {}", cutoffs.scans));
                ui.label(format!("Identities through {}", cutoffs.identities));
                ui.label(format!("Reviews through {}", cutoffs.reviews));
                if let Some(profile) = self.page.profile_filter {
                    ui.label(format!("Filename profile {}", profile.label()));
                }
            });
        });
        if let Some(cursor) = self.page.next_after {
            egui::TopBottomPanel::bottom("catalog-triage-pagination").show(ctx, |ui| {
                ui.label(format!("Next cursor {}:{}", cursor.scan, cursor.position));
            });
        }
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.filter, Filter::All, "All");
                ui.selectable_value(&mut self.filter, Filter::Coverage, "Coverage");
                ui.selectable_value(&mut self.filter, Filter::Locations, "Locations");
            });
            let mut rows = self
                .page
                .items
                .iter()
                .filter(|item| self.filter.matches(item))
                .peekable();
            if rows.peek().is_none() {
                ui.label("No matching items on this page");
                return;
            }
            egui::ScrollArea::vertical()
                .id_salt(self.filter as u8)
                .show(ui, |ui| {
                    for item in rows {
                        ui.separator();
                        show_item(ui, item);
                    }
                });
        });
    }
}

fn show_item(ui: &mut Ui, item: &Item) {
    match *item {
        Item::CoverageGap { scan, ref summary } => {
            ui.colored_label(Color32::GOLD, format!("Scan {scan} · Partial coverage"));
            ui.label(format!(
                "{} visits, {} candidates",
                summary.visited, summary.unique_candidates
            ));
            ui.horizontal_wrapped(|ui| {
                for (reason, count) in &summary.skipped {
                    ui.label(format!("{} × {count}", reason.as_str().replace('_', " ")));
                }
            });
        }
        Item::Location {
            scan,
            ordinal,
            profile,
            coverage_complete,
            membership,
            review,
        } => {
            ui.horizontal_wrapped(|ui| {
                ui.strong(format!("Scan {scan} · occ.{ordinal:05}"));
                ui.monospace(profile.label());
            });
            match membership {
                Membership::Unassigned => ui.label("Identity unassigned"),
                Membership::Withdrawn { event } => {
                    ui.label(format!("Identity withdrawn (event {event})"))
                }
                Membership::Declared {
                    event,
                    asset,
                    version,
                } => ui.label(format!(
                    "Asset {asset} · Version {version} · Identity event {event}"
                )),
            };
            ui.horizontal_wrapped(|ui| {
                if let Some(event) = review.event {
                    ui.label(format!("Review {} (event {event})", review.state.label()));
                } else {
                    ui.label("Review pending");
                }
                if !review.owner_known {
                    ui.label("Owner unknown");
                }
                if review.carried {
                    ui.label("Review from an earlier scan");
                }
                if review.changed {
                    ui.label("Recorded size or profile changed");
                }
                if !coverage_complete {
                    ui.colored_label(Color32::GOLD, "Partial coverage");
                }
            });
        }
    }
}
