use ds_sdk::{
    reuse_review::{CredentialKind, OccurrenceWorkloads, Pair, Relationship, Review},
    reuse_rotation::{self, Equality, ReferenceCoverage},
};
use egui::Ui;
use std::collections::BTreeMap;

pub struct ReuseReview {
    review: Review,
    pairs: Vec<Pair>,
    workloads: Option<WorkloadLabels>,
    rotation_slot: Option<u8>,
}

struct WorkloadLabels {
    through: i64,
    slots: BTreeMap<u8, (String, String)>,
}

impl ReuseReview {
    pub fn new(review: Review) -> Self {
        let pairs = review.pairs().collect();
        let workloads = review.workload_report().map(|report| WorkloadLabels {
            through: report.through,
            slots: report
                .captures
                .iter()
                .flat_map(|capture| &capture.occurrences)
                .map(|occurrence| (occurrence.slot, workload_labels(occurrence)))
                .collect(),
        });
        Self {
            review,
            pairs,
            workloads,
            rotation_slot: None,
        }
    }

    pub fn show_window(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("reuse-review-heading").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Synthetic credential reuse review");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("Compared {}", self.review.compared_at()));
                ui.label(format!(
                    "Through identity sequence {}",
                    self.review.through()
                ));
                ui.label(format!("{} reviewed slots", self.review.bindings().len()));
                if let Some(workloads) = &self.workloads {
                    ui.label(format!("Through workload sequence {}", workloads.through));
                }
            });
            if self.review.covers_recorded_occurrences() {
                ui.horizontal(|ui| {
                    if ui
                        .selectable_label(self.rotation_slot.is_none(), "Matches")
                        .clicked()
                    {
                        self.rotation_slot = None;
                    }
                    if ui
                        .selectable_label(self.rotation_slot.is_some(), "Rotation review")
                        .clicked()
                        && self.rotation_slot.is_none()
                    {
                        self.rotation_slot =
                            Some(self.pairs.first().map_or(0, |pair| pair.first_slot));
                    }
                    if let Some(slot) = &mut self.rotation_slot {
                        egui::ComboBox::from_id_salt("reuse-rotation-slot")
                            .selected_text(format!("Slot {slot:02}"))
                            .show_ui(ui, |ui| {
                                for binding in self.review.bindings() {
                                    ui.selectable_value(
                                        slot,
                                        binding.slot,
                                        format!(
                                            "Slot {:02} · Capture {} · occ.{:05}",
                                            binding.slot,
                                            binding.decision.run,
                                            binding.decision.ordinal,
                                        ),
                                    );
                                }
                            });
                    }
                });
            }
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            if let Some(slot) = self.rotation_slot {
                self.show_rotation(ui, slot);
                return;
            }
            if self.pairs.is_empty() {
                ui.label("No recorded matches among the reviewed slots");
                return;
            }
            egui::ScrollArea::both().show_rows(ui, 62., self.pairs.len(), |ui, range| {
                for evidence in &self.pairs[range] {
                    ui.vertical(|ui| {
                        ui.set_min_height(62.);
                        ui.horizontal(|ui| {
                            ui.strong(match evidence.kind {
                                CredentialKind::Password => "Equal password specimens",
                                CredentialKind::Token => "Equal token specimens",
                            });
                            ui.label(relationship_label(evidence.relationship));
                        });
                        self.show_slot(ui, evidence.first_slot);
                        self.show_slot(ui, evidence.second_slot);
                        ui.separator();
                    });
                }
            });
        });
    }

    fn show_rotation(&self, ui: &mut Ui, slot: u8) {
        let Some(assessment) = reuse_rotation::assess(&self.review, slot) else {
            ui.label("Rotation evidence unavailable");
            return;
        };
        egui::ScrollArea::both().show(ui, |ui| {
            ui.heading("Selected occurrence");
            self.show_slot(ui, slot);
            for capture in assessment.captures {
                ui.label(format!(
                    "Capture {} · {} of {} occurrences compared · {}",
                    capture.capture,
                    capture.compared_occurrences,
                    capture.candidates,
                    capture.effective_at,
                ));
                if capture.incomplete_source_coverage {
                    ui.small("Partial metadata coverage in this capture");
                }
                let receipt = capture
                    .reference_coverage
                    .and_then(|coverage| Some((coverage.receipt?, coverage.declared)));
                ui.small(match receipt {
                    Some((sequence, declared)) => {
                        format!("Workload receipt {sequence} · {declared} declarations")
                    }
                    None => "Workload receipt unavailable in this review".into(),
                });
            }
            ui.separator();
            ui.heading("Declared workloads to review");
            if assessment.workloads.is_empty() {
                ui.label(match assessment.target.references {
                    ReferenceCoverage::NotProjected => {
                        "Workload evidence unavailable for this occurrence"
                    }
                    ReferenceCoverage::NoReceipt => "No workload receipt at the archived cutoff",
                    ReferenceCoverage::Reviewed { .. } => {
                        "No active workload declarations in this review"
                    }
                });
            }
            for workload in assessment.workloads {
                let slots = workload
                    .declarations
                    .iter()
                    .map(|item| format!("{:02}", item.slot))
                    .collect::<Vec<_>>();
                ui.label(format!(
                    "Capture {} · Workload {} · Slots {}",
                    workload.capture,
                    workload.number,
                    slots.join(", ")
                ));
            }
            ui.separator();
            ui.heading("Equal occurrences to review");
            if assessment.peers.is_empty() {
                ui.label("No matching occurrence in this selection");
            }
            for peer in assessment.peers {
                self.show_slot(ui, peer.occurrence.slot);
                ui.horizontal(|ui| {
                    ui.small(match peer.equality {
                        Equality::Compared => "Compared across captures".into(),
                        Equality::SharedComparison { witness_slot } => {
                            format!("Both compared to slot {witness_slot:02}")
                        }
                    });
                    ui.small(relationship_label(peer.identity_relationship));
                });
            }
        });
    }

    fn show_slot(&self, ui: &mut Ui, slot: u8) {
        if let Some(binding) = self.review.binding(slot) {
            let decision = &binding.decision;
            ui.horizontal(|ui| {
                ui.monospace(format!("Slot {slot:02}"));
                if let Some(receipt) = decision.declaration {
                    let event = receipt.declaration;
                    if event.asset == 0 {
                        ui.label("Identity withdrawn");
                    } else {
                        ui.label(format!("Asset {} · Version {}", event.asset, event.version));
                    }
                    ui.small(format!(
                        "Capture {} · occ.{:05} · Event {}",
                        event.run, event.ordinal, event.event
                    ));
                } else {
                    ui.label("No effective identity declaration");
                    ui.small(format!(
                        "Capture {} · occ.{:05}",
                        decision.run, decision.ordinal
                    ));
                }
                if decision.incomplete_source_coverage {
                    ui.small("Partial capture coverage");
                }
                if let Some((label, detail)) = self
                    .workloads
                    .as_ref()
                    .and_then(|view| view.slots.get(&slot))
                {
                    ui.small(label).on_hover_text(detail);
                }
            });
        }
    }
}

fn relationship_label(relationship: Option<Relationship>) -> &'static str {
    match relationship {
        Some(Relationship::SameDeclaredVersion) => "Same declared version",
        Some(Relationship::DifferentVersionsOfOneAsset) => "Different versions of one asset",
        Some(Relationship::DifferentDeclaredAssets) => "Different declared assets",
        None => "Identity relationship unresolved",
    }
}

fn workload_labels(occurrence: &OccurrenceWorkloads<'_>) -> (String, String) {
    let references = &occurrence.references;
    let ids = references
        .active
        .iter()
        .map(|item| item.workload().to_string())
        .collect::<Vec<_>>();
    let label = match ids.as_slice() {
        [] => "No active declared workloads".into(),
        [_, _, _, _, _, ..] => format!(
            "Declared workloads {} … ({})",
            ids[..4].join(", "),
            ids.len()
        ),
        _ => format!("Declared workloads {}", ids.join(", ")),
    };
    let detail = format!(
        "Active workload numbers in this capture {}\n{} ended · {} not yet effective · {} observed after comparison",
        if ids.is_empty() { "none".into() } else { ids.join(", ") },
        references.ended,
        references.not_yet_effective,
        occurrence.observed_after_comparison,
    );
    (label, detail)
}
