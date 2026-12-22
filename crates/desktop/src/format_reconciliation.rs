use ds_sdk::{
    credential_coverage::Status,
    file_object_history::Capture,
    format_reconciliation::{
        CredentialTransition, EffectiveReferences, Endpoint, EvidenceStatus, LocationStatus,
        ObjectEvidence, Page, ReferenceTimes, RowReferences, TransitionLimit,
    },
};
use egui::{Color32, Ui};

pub fn show_format_reconciliation(ctx: &egui::Context, page: &Page) {
    let rule = page.window.filter.credential.map(|filter| filter.label());
    let references = page.workload_references();
    let mut times = None;
    egui::TopBottomPanel::top("format-reconciliation-heading").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Verified format reconciliation");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "Capture {} → {}",
                page.first.sequence, page.second.sequence
            ));
            ui.small(format!(
                "Through verified format sequence {}",
                page.window.through
            ));
            if !page.first.complete || !page.second.complete {
                ui.colored_label(Color32::GOLD, "Partial metadata coverage");
            }
        });
        if let Some(coverage) = page.object_coverage {
            ui.small(format!(
                "Tagged occurrences · First {} of {} · Second {} of {}",
                coverage.first_tagged,
                page.first.candidates,
                coverage.second_tagged,
                page.second.candidates
            ));
        }
        if let Some(rule) = rule {
            ui.monospace(rule.label());
        }
        if let Some(coverage) = references.map(|references| references.coverage()) {
            ui.small(format!("Through reference receipt {}", coverage.through));
            ui.small(format!(
                "Capture reference totals · First {} · Second {}",
                coverage.first.declared, coverage.second.declared
            ));
            times = reference_dates(ui, [&page.first, &page.second]);
        }
        if let Some(after) = page.window.next_after {
            ui.small(format!("Continue after {after}"));
        }
    });
    egui::CentralPanel::default().show(ctx, |ui| {
        if page.items.is_empty() {
            ui.label(if page.object_coverage.is_some() {
                "No matching file objects on this page"
            } else {
                "No matching locations on this page"
            });
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (index, entry) in page.items.iter().enumerate() {
                ui.push_id(index, |ui| {
                    let (evidence_status, comparison) = entry.review();
                    let credential = rule.and_then(|rule| entry.credential_review(rule));
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(evidence_label(evidence_status));
                        if let Some(evidence) = entry.object_evidence {
                            ui.small(match evidence {
                                ObjectEvidence::MatchedAtSameLocation => {
                                    "Matching tag at the same location"
                                }
                                ObjectEvidence::MatchedAtDifferentLocation => {
                                    "Matching tag at a different location"
                                }
                                ObjectEvidence::NoMatchingTag => "No matching object tag",
                                ObjectEvidence::AmbiguousTag => "Ambiguous object tag",
                                ObjectEvidence::Untracked => "File object untracked",
                            });
                        }
                        if let Some(status) = entry.status {
                            ui.small(match status {
                                LocationStatus::MetadataChanged => "Size or profile changed",
                                LocationStatus::MetadataEqual => "Size and profile matched",
                                LocationStatus::OnlyInFirst => "Observed only in first capture",
                                LocationStatus::OnlyInSecond => "Observed only in second capture",
                                LocationStatus::UnknownInFirst => "First capture incomplete",
                                LocationStatus::UnknownInSecond => "Second capture incomplete",
                            });
                        }
                    });
                    ui.columns(2, |columns| {
                        show_endpoint(
                            &mut columns[0],
                            "First",
                            entry.first.as_ref(),
                            credential.as_ref().and_then(|review| review.first),
                        );
                        show_endpoint(
                            &mut columns[1],
                            "Second",
                            entry.second.as_ref(),
                            credential.as_ref().and_then(|review| review.second),
                        );
                    });
                    if let Some(review) = credential {
                        ui.small(transition_label(review.transition, review.limitation));
                    }
                    if let Some(references) = references {
                        let declared = references.for_entry(entry);
                        if times.is_some()
                            || !declared.first.is_empty()
                            || !declared.second.is_empty()
                        {
                            show_workload_references(
                                ui,
                                [page.first.sequence, page.second.sequence],
                                &declared,
                                times,
                            );
                        }
                    }
                    if let Some(view) = comparison
                        .as_ref()
                        .and_then(|pair| entry.comparison_view(pair))
                    {
                        ui.collapsing("Compare recorded evidence", |ui| {
                            super::format_comparison::show_evidence(ui, &view);
                        });
                    }
                    ui.separator();
                });
            }
        });
    });
}

#[derive(Clone)]
struct ReferenceDateInput {
    first: String,
    second: String,
    known_at: String,
    applied: Option<ReferenceTimes>,
    invalid: bool,
}

pub(super) fn reference_dates(ui: &mut Ui, captures: [&Capture; 2]) -> Option<ReferenceTimes> {
    let [first, second] = captures;
    let id = ui.make_persistent_id(("reference-dates", first.sequence, second.sequence));
    let mut input = ui.data_mut(|data| {
        data.get_temp_mut_or_insert_with(id, || ReferenceDateInput {
            first: first.completed_at.clone(),
            second: second.completed_at.clone(),
            known_at: String::new(),
            applied: None,
            invalid: false,
        })
        .clone()
    });
    ui.collapsing("Reference dates", |ui| {
        egui::Grid::new(id).show(ui, |ui| {
            for (label, value, hint) in [
                ("Effective in first capture", &mut input.first, "RFC3339"),
                ("Effective in second capture", &mut input.second, "RFC3339"),
                (
                    "References known at",
                    &mut input.known_at,
                    "Defaults to second date",
                ),
            ] {
                ui.label(label);
                ui.add(
                    egui::TextEdit::singleline(value)
                        .hint_text(hint)
                        .desired_width(232.0),
                );
                ui.end_row();
            }
        });
        ui.horizontal(|ui| {
            if ui.button("Apply dates").clicked() {
                let known_at = input.known_at.trim();
                let dates = ReferenceTimes::for_captures(
                    captures,
                    [input.first.trim(), input.second.trim()],
                    (!known_at.is_empty()).then_some(known_at),
                );
                input.invalid = dates.is_none();
                if let Some(dates) = dates {
                    input.applied = Some(dates);
                }
            }
            if ui.button("Show all declarations").clicked() {
                input.applied = None;
                input.invalid = false;
            }
        });
        if input.invalid {
            ui.colored_label(
                Color32::GOLD,
                "Enter RFC3339 dates in order and at or after their captures.",
            );
        }
    });
    if let Some(times) = input.applied {
        let [first, second, known_at] = times.dates();
        ui.small(format!(
            "Reference dates · First {first} · Second {second} · Known at {known_at}"
        ));
    }
    let times = input.applied;
    ui.data_mut(|data| data.insert_temp(id, input));
    times
}

pub(super) fn show_workload_references(
    ui: &mut Ui,
    captures: [i64; 2],
    declared: &RowReferences<'_>,
    times: Option<ReferenceTimes>,
) {
    let (heading, empty, [first, second]) = if let Some(times) = times {
        let impact = declared.impact_at(times);
        (
            "Effective workload references",
            "No effective reference",
            [impact.first, impact.second],
        )
    } else {
        (
            "Declared workload references",
            "No recorded reference",
            [declared.first, declared.second].map(|declarations| EffectiveReferences {
                active: declarations.iter().collect(),
                ..EffectiveReferences::default()
            }),
        )
    };
    ui.collapsing(
        format!(
            "{heading} · First {} · Second {}",
            first.active.len(),
            second.active.len()
        ),
        |ui| {
            ui.columns(2, |columns| {
                for (ui, (side, capture, references)) in columns.iter_mut().zip([
                    ("First", captures[0], first),
                    ("Second", captures[1], second),
                ]) {
                    ui.strong(side);
                    if references.active.is_empty() {
                        ui.small(empty);
                    }
                    if times.is_some() {
                        ui.small(format!(
                            "{} start later · {} ended",
                            references.not_yet_effective, references.ended
                        ));
                    }
                    for declaration in references.active {
                        show_declaration(ui, capture, declaration);
                    }
                }
            })
        },
    );
}

pub(super) fn show_declaration(
    ui: &mut Ui,
    capture: i64,
    declaration: &ds_sdk::WorkloadDeclaration,
) {
    ui.monospace(format!("workload.{capture}.{}", declaration.workload()));
    let (start, end) = declaration.validity();
    ui.small(format!("Observed {}", declaration.observed_at()));
    ui.small(match end {
        Some(end) => format!("Declared from {start} until {end}"),
        None => format!("Declared from {start} · No end recorded"),
    });
}

pub(super) fn evidence_label(status: EvidenceStatus) -> &'static str {
    match status {
        EvidenceStatus::Changed => "Recorded observations changed",
        EvidenceStatus::SameObservations => "Recorded observations matched",
        EvidenceStatus::Incomparable => "Comparison unavailable",
        EvidenceStatus::MissingObservation => "Verified observation missing",
        EvidenceStatus::UnpairedLocation => "Location observed in one capture",
        EvidenceStatus::UnpairedObject => "File object unpaired",
    }
}

pub(super) fn transition_label(
    transition: CredentialTransition,
    limitation: Option<TransitionLimit>,
) -> &'static str {
    match transition {
        CredentialTransition::ObservedOnlyInFirst => "Rule evidence observed only in first capture",
        CredentialTransition::ObservedOnlyInSecond => {
            "Rule evidence observed only in second capture"
        }
        CredentialTransition::ObservedInBoth => "Rule evidence observed in both captures",
        CredentialTransition::NoMatchInEither => "Rule assessed in both captures with no match",
        CredentialTransition::Incomparable => match limitation {
            Some(TransitionLimit::UnpairedOccurrence) => {
                "Rule comparison unavailable · Unpaired occurrence"
            }
            Some(TransitionLimit::MissingObservation) => {
                "Rule comparison unavailable · Missing observation"
            }
            Some(TransitionLimit::DifferentRuleVersions) => {
                "Rule comparison unavailable · Detector versions differ"
            }
            Some(TransitionLimit::ObservationOrder) => {
                "Rule comparison unavailable · Observation order"
            }
            Some(TransitionLimit::UnassessedSample) | None => {
                "Rule comparison unavailable · Unassessed sample"
            }
        },
    }
}

fn show_endpoint(ui: &mut Ui, side: &str, endpoint: Option<&Endpoint>, status: Option<Status>) {
    ui.small(side);
    let Some(endpoint) = endpoint else {
        ui.label("No paired occurrence");
        return;
    };
    ui.horizontal_wrapped(|ui| {
        ui.monospace(format!("occ.{:05}", endpoint.position.ordinal));
        ui.label(endpoint.position.profile.label());
    });
    if let Some(observation) = &endpoint.observation {
        ui.horizontal_wrapped(|ui| {
            if let Some(label) = observation.sample.observations.first() {
                ui.monospace(*label);
            }
            if observation.sample.prefix_only {
                ui.small("Header sample");
            }
            ui.small(format!("Rules v{}", observation.sample.rule_version));
        });
    }
    if let Some(status) = status {
        ui.small(super::format_comparison::status_label(status));
    }
}
