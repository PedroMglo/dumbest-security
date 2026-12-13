#![forbid(unsafe_code)]
//! Native catalog widget with bundled fonts. No windowing, clipboard,
//! navigation, persistence, file loading or external resource integration.
mod overview;
mod temporal;
use ds_sdk::{Direction, Filter, Limits, NodeKind, Session};
use egui::{Color32, RichText};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Overview,
    Lineage,
    Impact,
    Timeline,
    Review,
}

/// The session cannot be replaced. Drop the whole view on a domain change.
pub struct Explorer<'a> {
    session: Session<'a>,
    prefix: String,
    after: Option<String>,
    kind: Option<NodeKind>,
    selected: Option<String>,
    view: View,
    temporal: temporal::Comparison<'a>,
    at: String,
    review: Option<ds_sdk::Review>,
    review_at: String,
}

impl<'a> Explorer<'a> {
    pub fn new(session: Session<'a>) -> Self {
        Self {
            session,
            prefix: String::new(),
            after: None,
            kind: None,
            selected: None,
            view: View::Overview,
            temporal: Default::default(),
            at: String::new(),
            review: None,
            review_at: String::new(),
        }
    }

    pub fn compare(&mut self, start: &str, end: &str, known: Option<&str>) -> bool {
        if !self.temporal.set([start, end, known.unwrap_or("")]) {
            return false;
        }
        let Some(id) = self.selected.as_deref() else {
            return false;
        };
        self.temporal.run(&self.session, id)
    }

    pub fn comparison(&self) -> Option<&ds_sdk::ImpactDiff> {
        self.temporal.result()
    }

    pub fn select(&mut self, id: &str) -> bool {
        self.temporal.clear();
        if self
            .session
            .lineage(
                id,
                Direction::Both,
                None,
                Limits {
                    depth: 0,
                    nodes: 1,
                    steps: 1,
                },
            )
            .is_none()
        {
            return false;
        }
        self.selected = Some(id.to_owned());
        if self.view == View::Overview {
            self.view = View::Lineage;
        }
        true
    }

    pub fn set_view(&mut self, view: View) {
        self.view = view;
    }

    /// The caller supplies the evaluation time. Do not retain stale results.
    pub fn evaluate(&mut self, at: &str) -> bool {
        self.review = None;
        self.review_at.clear();
        let Some(response) = self.session.review(at) else {
            return false;
        };
        self.review_at.push_str(at);
        self.review = Some(response.result);
        true
    }

    fn show_review(&mut self, ui: &mut egui::Ui) {
        ui.heading("Review recorded evidence");
        ui.small("All catalog items. Occurrences reflect snapshot membership. Missing links cannot establish safety.");
        ui.horizontal(|ui| {
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.review_at)
                        .hint_text("Evaluation time (RFC3339)")
                        .char_limit(64),
                )
                .changed()
            {
                self.review = None;
            }
            if ui.button("Evaluate").clicked() {
                self.review = self.session.review(&self.review_at).map(|r| r.result);
            }
        });
        let Some(review) = &self.review else {
            ui.label("Enter a valid timestamp and select Evaluate.");
            return;
        };
        ui.label(format!(
            "{}   •   {} of {} findings",
            review.policy_version,
            review.findings.len(),
            review.total_findings
        ));
        if review.incomplete_source_coverage {
            ui.colored_label(Color32::GOLD, "Partial coverage");
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for f in &review.findings {
                ui.separator();
                ui.label(format!("{:?}", f.rule));
                ui.horizontal_wrapped(|ui| {
                    for id in [&f.subject_id, &f.related_id].into_iter().flatten() {
                        if ui.button(id).clicked() {
                            self.temporal.clear();
                            self.selected = Some(id.clone());
                            self.view = View::Lineage;
                            self.at.clear();
                        }
                    }
                });
                for (id, confidence) in [
                    (&f.relationship_id, f.confidence),
                    (&f.consumer_relationship_id, f.consumer_confidence),
                ] {
                    if let (Some(id), Some(confidence)) = (id, confidence) {
                        ui.small(format!("{id}  {confidence:?}"));
                    }
                }
            }
        });
    }

    pub fn show(&mut self, ctx: &egui::Context) {
        let coverage = self.session.coverage();
        egui::TopBottomPanel::top("heading").show(ctx, |ui| {
            ui.add_space(8.);
            ui.horizontal(|ui| {
                ui.heading("Asset lineage");
                ui.separator();
                ui.label(if coverage.synthetic {
                    "Synthetic demo"
                } else {
                    "Local catalog"
                });
                ui.label(format!("{} scans", coverage.result.len()));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.colored_label(Color32::from_rgb(99, 201, 178), "Offline  /  Read only");
                });
            });
            ui.add_space(8.);
        });
        egui::SidePanel::left("catalog")
            .default_width(260.)
            .show(ctx, |ui| {
                ui.heading("Catalog");
                let changed = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.prefix)
                            .hint_text("ID prefix")
                            .char_limit(128),
                    )
                    .changed();
                let old = self.kind;
                egui::ComboBox::from_label("Kind")
                    .selected_text(self.kind.map_or("All".into(), |k| format!("{k:?}")))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.kind, None, "All");
                        use NodeKind::*;
                        for k in [
                            Asset, Version, Occurrence, Source, Identity, Resource, Workload,
                            Activity,
                        ] {
                            ui.selectable_value(&mut self.kind, Some(k), format!("{k:?}"));
                        }
                    });
                if changed || old != self.kind {
                    self.after = None;
                }
                let Some(response) = self.session.catalog(Filter {
                    kind: self.kind,
                    asset_type: None,
                    id_prefix: (!self.prefix.is_empty()).then_some(self.prefix.as_str()),
                    after_id: self.after.as_deref(),
                    limit: 24,
                }) else {
                    ui.label("Invalid prefix");
                    return;
                };
                let result = response.result;
                if result.page.incomplete_source_coverage {
                    ui.colored_label(Color32::GOLD, "Partial coverage");
                }
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(self.after.is_some(), egui::Button::new("First"))
                        .clicked()
                    {
                        self.after = None;
                    }
                    if ui
                        .add_enabled(
                            result.page.next_after_id.is_some(),
                            egui::Button::new("Next"),
                        )
                        .clicked()
                    {
                        self.after = result.page.next_after_id;
                    }
                });
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if result.page.items.is_empty() {
                        ui.label("No matches on this page");
                    }
                    for n in result.page.items {
                        let is_selected = self.selected.as_ref() == Some(&n.id);
                        if ui
                            .selectable_label(is_selected, RichText::new(&n.id).monospace())
                            .clicked()
                        {
                            self.temporal.clear();
                            self.selected = Some(n.id.clone());
                            if matches!(self.view, View::Overview | View::Review) {
                                self.view = View::Lineage;
                            }
                        }
                        ui.small(format!(
                            "{:?}  {}",
                            n.kind,
                            n.asset_type.as_deref().unwrap_or("")
                        ));
                        for obs in result
                            .observations
                            .iter()
                            .filter(|o| o.subject_id == n.id)
                            .take(2)
                        {
                            ui.small(format!("{:?}  {}", obs.method, obs.rule_id));
                        }
                        ui.separator();
                    }
                });
            });
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.view, View::Overview, "Overview");
                ui.selectable_value(&mut self.view, View::Lineage, "Lineage");
                ui.selectable_value(&mut self.view, View::Impact, "Impact");
                ui.selectable_value(&mut self.view, View::Timeline, "Timeline");
                ui.selectable_value(&mut self.view, View::Review, "Review");
            });
            ui.separator();
            if self.view == View::Overview {
                if let Some(selected) =
                    overview::show(ui, self.session.overview().result, self.kind)
                {
                    self.kind = if self.kind == Some(selected) {
                        None
                    } else {
                        Some(selected)
                    };
                    self.after = None;
                    self.prefix.clear();
                }
                return;
            }
            if self.view == View::Review {
                self.show_review(ui);
                return;
            }
            let Some(id) = self.selected.as_deref() else {
                ui.heading("Select a catalog item");
                return;
            };
            ui.heading(id);
            let limits = Limits {
                nodes: 65,
                depth: 5,
                steps: 512,
            };
            let response = match self.view {
                View::Review | View::Overview => return,
                View::Timeline => {
                    if let Some(next) = self.temporal.show(ui, &self.session, id) {
                        self.select(&next);
                    }
                    return;
                }
                View::Impact => {
                    ui.label("Potential impact across all recorded evidence");
                    self.session.impact(id, limits)
                }
                View::Lineage => {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.at)
                            .hint_text("As of (optional RFC3339)")
                            .char_limit(64),
                    );
                    if !self.at.is_empty() {
                        ui.small("Timed assertions only. Structure omitted.");
                    }
                    self.session.lineage(
                        id,
                        Direction::Both,
                        (!self.at.is_empty()).then_some(self.at.as_str()),
                        limits,
                    )
                }
            };
            let Some(r) = response else {
                ui.label("Query unavailable. Check the timestamp.");
                return;
            };
            let graph = r.result;
            if graph.truncated {
                ui.colored_label(
                    Color32::GOLD,
                    "Result limited. Select a related item to explore further.",
                );
            }
            ui.label("Missing links cannot establish safety.");
            ui.separator();
            egui::ScrollArea::vertical().show(ui, |ui| {
                if graph.reached.is_empty() {
                    ui.label("No recorded links in this view");
                }
                for n in graph.reached {
                    ui.horizontal(|ui| {
                        ui.monospace(format!("{:02} hops", n.min_hops));
                        if ui.button(&n.id).clicked() {
                            self.temporal.clear();
                            self.selected = Some(n.id);
                        }
                        if n.confirmed_path_found {
                            ui.label("Confirmed or structural path");
                        } else {
                            ui.colored_label(Color32::GOLD, "Possible path");
                        }
                    });
                }
            });
        });
    }
}
