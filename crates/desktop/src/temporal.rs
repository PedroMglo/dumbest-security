//! Bounded, explicitly requested comparisons on the current session only.
use ds_sdk::{ImpactDiff, Limits, Session, Timeline};
use egui::{Color32, Ui};

pub(super) fn path_label(query: &ds_sdk::QueryResult, id: &str) -> String {
    let node = query
        .reached
        .binary_search_by(|node| node.id.as_str().cmp(id))
        .ok()
        .and_then(|index| query.reached.get(index));
    match node {
        Some(n) => format!(
            "{} {}, {}",
            n.min_hops,
            if n.min_hops == 1 { "hop" } else { "hops" },
            if n.confirmed_path_found {
                "confirmed or structural path"
            } else {
                "possible path"
            }
        ),
        None => "no recorded path".into(),
    }
}

#[derive(Default)]
pub(super) struct Comparison<'a> {
    fields: [String; 3],
    report: Option<(Timeline<'a>, ImpactDiff)>,
    invalid: bool,
}

impl<'a> Comparison<'a> {
    pub fn clear(&mut self) {
        self.report = None;
        self.invalid = false;
    }

    pub fn result(&self) -> Option<&ImpactDiff> {
        self.report.as_ref().map(|(_, d)| d)
    }

    pub fn set(&mut self, values: [&str; 3]) -> bool {
        self.clear();
        if values.iter().any(|s| s.len() > 64) {
            self.fields = Default::default();
            self.invalid = true;
            return false;
        }
        self.fields = values.map(String::from);
        true
    }

    pub fn run(&mut self, session: &Session<'a>, id: &str) -> bool {
        self.clear();
        self.invalid = true;
        let [start, end, known] = &self.fields;
        let known = (!known.is_empty()).then_some(known.as_str());
        let limits = Limits {
            nodes: 65,
            depth: 5,
            steps: 512,
        };
        let Some(timeline) = session.timeline(id, start, end, known) else {
            return false;
        };
        let Some(diff) = session.impact_diff(id, start, end, known, limits) else {
            return false;
        };
        self.report = Some((timeline.result, diff.result));
        self.invalid = false;
        true
    }

    pub fn show(&mut self, ui: &mut Ui, session: &Session<'a>, id: &str) -> Option<String> {
        let mut selected = None;
        egui::ScrollArea::vertical()
            .id_salt("timeline")
            .show(ui, |ui| {
                ui.small("RFC3339 timestamps. Leave Known at empty to use End.");
                let mut changed = false;
                for (field, label) in self.fields.iter_mut().zip(["Start", "End", "Known at"]) {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(label);
                        changed |= ui
                            .add(
                                egui::TextEdit::singleline(field)
                                    .char_limit(64)
                                    .hint_text("2026-01-01T00:00:00Z"),
                            )
                            .changed();
                    });
                }
                if changed {
                    self.clear();
                }
                if ui.button("Compare").clicked() {
                    self.run(session, id);
                }
                if self.invalid {
                    ui.colored_label(
                        Color32::GOLD,
                        "Check the timestamps and enter a start earlier than the end.",
                    );
                }
                let Some((timeline, diff)) = &self.report else {
                    return;
                };
                ui.separator();
                ui.strong("Potential impact");
                ui.small("Snapshot membership is undated. Missing links cannot establish safety.");
                if timeline.incomplete_source_coverage {
                    ui.colored_label(Color32::GOLD, "Partial source coverage");
                }
                if !diff.traversal_complete {
                    ui.colored_label(Color32::GOLD, "Traversal limit reached. Changes withheld.");
                } else {
                    for (title, ids) in [
                        ("Gained", &diff.gained),
                        ("Lost", &diff.lost),
                        ("Distance or support changed", &diff.changed),
                    ] {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(format!("{title} ({})", ids.len()));
                        });
                        for item in ids {
                            ui.horizontal_wrapped(|ui| {
                                if ui.button(item).clicked() {
                                    selected = Some(item.clone());
                                }
                                ui.small(format!(
                                    "{} → {}",
                                    path_label(&diff.before, item),
                                    path_label(&diff.after, item)
                                ));
                            });
                        }
                    }
                }
                ui.separator();
                ui.strong(format!(
                    "Assertions in interval   {} of {}",
                    timeline.items.len(),
                    timeline.total
                ));
                for item in &timeline.items {
                    let r = item.assertion;
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!(
                            "{:?}   {:?}   {:?}",
                            item.transition, r.relation, r.confidence
                        ));
                        for key in [&r.from_id, &r.to_id] {
                            if ui.button(key).clicked() {
                                selected = Some(key.clone());
                            }
                        }
                    });
                    ui.small(format!(
                        "{}   From {}   Until {}",
                        r.id,
                        item.effective_start,
                        r.valid_to.as_deref().unwrap_or("unspecified")
                    ));
                    ui.small(format!(
                        "Observed {}{}",
                        r.observed_at,
                        if item.start_from_observation {
                            " (used as start)"
                        } else {
                            ""
                        }
                    ));
                    ui.separator();
                }
            });
        selected
    }
}
