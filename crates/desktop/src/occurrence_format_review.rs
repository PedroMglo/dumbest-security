use crate::{format_comparison::status_label, format_reconciliation::show_declaration};
use ds_sdk::{
    credential_coverage::Status,
    occurrence_review::{
        transfer::history::Page as HistoryPage, Observation, ObservationFilter, Page,
    },
    FormatEvidence, SampleEvidence, TerraformResources,
};

pub fn show_occurrence_format_review(ctx: &egui::Context, page: &Page) {
    let selection_id = egui::Id::new(("occurrence-format-rule", page.capture.sequence));
    let mut selected = ctx
        .data(|data| data.get_temp::<Option<FormatEvidence>>(selection_id))
        .unwrap_or_else(|| {
            page.capture_assessment()
                .or_else(|| page.credential_survey()?.capture().first())
                .map(|assessment| assessment.label())
        });
    let mut assessment = None;
    let references = page.workload_references();
    egui::TopBottomPanel::top("occurrence-format-heading").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Occurrence format review");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(if page.is_synthetic() {
                "Source: synthetic fixture"
            } else {
                "Source: local catalog"
            });
            ui.label(format!(
                "Capture {} · {}",
                page.capture.sequence, page.capture.completed_at
            ));
            ui.label(format!("Through format sequence {}", page.window.through));
            if !page.capture.complete {
                ui.colored_label(egui::Color32::GOLD, "Partial metadata coverage");
            }
        });
        ui.horizontal_wrapped(|ui| {
            let coverage = page.coverage;
            ui.label(format!("{} observed", coverage.observed));
            ui.label(format!(
                "{} awaiting observation",
                coverage.awaiting_observation
            ));
            ui.label(format!("{} untracked", coverage.untracked));
            ui.label(format!(
                "{} above whole-file read limit",
                coverage.above_read_limit
            ));
        });
        if let Some(references) = references {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("Through reference sequence {}", references.through));
                let summary = references.summary();
                if let Some(receipt) = summary.receipt {
                    ui.label(format!(
                        "{} declarations in capture · Receipt {receipt}",
                        summary.declared
                    ));
                } else {
                    ui.small("Declaration batch unavailable at this cutoff");
                }
            });
        }
        if let Some((profile, counts)) = page.window.filter.profile().zip(page.profile_coverage()) {
            ui.label(format!(
                "{} · {} observed · {} awaiting observation · {} untracked · {} above whole-file read limit",
                profile.label(),
                counts.observed,
                counts.awaiting_observation,
                counts.untracked,
                counts.above_read_limit,
            ));
        }
        match page.window.filter.observation() {
            None => {}
            Some(ObservationFilter::AwaitingObservation) => {
                ui.label("Showing occurrences awaiting observation");
            }
            Some(ObservationFilter::ReadGap { gap }) => {
                ui.label(format!("Read gap filter · {}", gap.label()));
                if let Some(count) = page.matching_read_gaps() {
                    ui.label(format!("Files matching this filter · {count}"));
                }
            }
            Some(ObservationFilter::Evidence { label }) => {
                ui.label(format!("Evidence filter · {}", label.label()));
            }
            Some(ObservationFilter::EvidencePair { first, second }) => {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Evidence filter");
                    ui.monospace(first.label());
                    ui.label("and");
                    ui.monospace(second.label());
                });
            }
        }
        if let Some(matches) = page.evidence_matches() {
            ui.label(format!(
                "Files matching this filter · {} · {} header-only",
                matches.occurrences, matches.prefixes
            ));
        }
        if let Some(after) = page.window.next_after {
            ui.label(format!("More results after occ.{after:05}"));
        }
        egui::ComboBox::from_id_salt(selection_id)
            .selected_text(selected.map_or("Choose a credential rule", FormatEvidence::label))
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut selected, None, "No credential rule selected");
                for evidence in FormatEvidence::credential_observations() {
                    ui.selectable_value(&mut selected, Some(evidence), evidence.label());
                }
            });
        assessment = selected.and_then(|evidence| page.credential_coverage(evidence));
        if let Some(report) = &assessment {
            if let Some(capture) = report.capture_assessment {
                let counts = capture.counts();
                ui.label(format!(
                    "Entire capture · {} observed · {} no match · {} unassessed",
                    counts.observed, counts.no_match, counts.unassessed
                ));
                if !capture.unassessed_reasons().is_empty() {
                    ui.collapsing("Capture assessment limits", |ui| {
                        for row in capture.unassessed_reasons() {
                            let status = Status::Unassessed { reason: row.reason };
                            ui.label(format!("{} · {}", row.count, status_label(status)));
                        }
                    });
                }
            }
            if let Some(profile) = report.profile_assessment {
                let counts = profile.counts();
                ui.label(format!(
                    "Selected profile · {} observed · {} no match · {} unassessed",
                    counts.observed, counts.no_match, counts.unassessed
                ));
                if !profile.unassessed_reasons().is_empty() {
                    ui.collapsing("Profile assessment limits", |ui| {
                        for row in profile.unassessed_reasons() {
                            let status = Status::Unassessed { reason: row.reason };
                            ui.label(format!("{} · {}", row.count, status_label(status)));
                        }
                    });
                }
            }
            let counts = &report.page_counts;
            ui.label(format!(
                "Page · {} observed · {} no match · {} unassessed",
                counts.observed, counts.no_match, counts.unassessed
            ));
        }
    });
    ctx.data_mut(|data| data.insert_temp(selection_id, selected));
    egui::CentralPanel::default().show(ctx, |ui| {
        if page.items.is_empty() {
            ui.label("No occurrences on this page");
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (index, entry) in page.items.iter().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(format!("occ.{:05}", entry.position.ordinal));
                    ui.label(entry.position.profile.label());
                    match &entry.observation {
                        Observation::AwaitingObservation => ui.small("Awaiting observation"),
                        Observation::Untracked => ui.small("File version unavailable"),
                        Observation::AboveReadLimit => ui.small("Above whole-file read limit"),
                        Observation::Observed { sequence, sample } => ui.small(format!(
                            "Sequence {sequence} · {} · Rules v{}",
                            sample.observed_at, sample.rule_version
                        )),
                    };
                });
                if let Some(report) = &assessment {
                    ui.small(status_label(report.occurrences[index].status));
                }
                if let Observation::Observed { sample, .. } = &entry.observation {
                    show_sample_labels(ui, sample.prefix_only, &sample.observations);
                    ui.push_id(entry.position.ordinal, |ui| show_sample_details(ui, sample));
                }
                if let Some(references) = references {
                    let declarations = references.for_ordinal(entry.position.ordinal);
                    if !declarations.is_empty() {
                        ui.push_id((page.capture.sequence, entry.position.ordinal), |ui| {
                            ui.collapsing(
                                format!("Workload declarations · {}", declarations.len()),
                                |ui| {
                                    for declaration in declarations {
                                        show_declaration(ui, page.capture.sequence, declaration);
                                    }
                                },
                            );
                        });
                    }
                }
                ui.separator();
            }
        });
    });
}

pub(super) fn show_sample_labels(ui: &mut egui::Ui, prefix_only: bool, labels: &[&str]) {
    ui.horizontal_wrapped(|ui| {
        ui.small(super::VERIFIED_FORMAT_LABEL);
        if prefix_only {
            ui.small("Prefix only");
        }
        for label in labels {
            ui.monospace(*label);
        }
    });
}

fn show_terraform_resources(ui: &mut egui::Ui, resources: &TerraformResources) {
    ui.collapsing(
        format!(
            "Terraform resources · {} marked of {}",
            resources.marked_count, resources.resource_count
        ),
        |ui| {
            ui.small(format!(
                "{} empty · {} populated · {} unclassified",
                resources.empty_count, resources.literal_count, resources.unclassified_count
            ));
            for entry in &resources.items {
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(format!("Resource {}", entry.position));
                    for kind in entry.kinds.iter() {
                        ui.small(FormatEvidence::CredentialValue(kind).label());
                    }
                });
            }
            if (resources.items.len() as u32) < resources.marked_count {
                ui.small(format!(
                    "Showing the first {} marked resources",
                    resources.items.len()
                ));
            }
        },
    );
}

pub(super) fn show_sample_details(ui: &mut egui::Ui, sample: &SampleEvidence) {
    if let Some(resources) = &sample.terraform_resources {
        show_terraform_resources(ui, resources);
    }
    if let Some(details) = &sample.registry_auth {
        ui.collapsing(
            format!(
                "Registry authentication · Selectors {}",
                details.registry_count
            ),
            |ui| {
                ui.small(format!(
                    "Auth entries {} · Registry helpers {}",
                    details.auth_entries, details.registry_helpers
                ));
                if details.default_helper {
                    ui.small("Default credential helper declared");
                }
                for (position, entry) in details.entries.iter().enumerate() {
                    ui.horizontal_wrapped(|ui| {
                        ui.monospace(format!("Registry {position}"));
                        if entry.helper {
                            ui.small("Registry helper");
                        }
                        if entry.auth_entry
                            && entry.fields().iter().all(|(_, kinds)| kinds.is_empty())
                        {
                            ui.small("Auth entry without credential fields");
                        }
                        for (field, kinds) in entry.fields() {
                            for kind in kinds.iter() {
                                ui.small(format!(
                                    "{field} · {}",
                                    FormatEvidence::CredentialValue(kind).label()
                                ));
                            }
                        }
                    });
                }
                if details.entries.len() < usize::from(details.registry_count) {
                    ui.small(format!(
                        "Showing the first {} selectors",
                        details.entries.len()
                    ));
                }
            },
        );
    }
}

pub fn show_occurrence_format_history(ctx: &egui::Context, page: &HistoryPage) {
    egui::TopBottomPanel::top("occurrence-format-history-heading").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Occurrence format history");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "Capture {} · {}",
                page.capture.sequence, page.capture.completed_at
            ));
            ui.monospace(format!("occ.{:05}", page.position.ordinal));
            ui.label(page.position.profile.label());
            ui.label(format!("Through receipt {}", page.through));
            if !page.capture.complete {
                ui.colored_label(egui::Color32::GOLD, "Partial metadata coverage");
            }
        });
        if let Some(after) = page.next_after {
            ui.label(format!("More observations after source sequence {after}"));
        }
    });
    egui::CentralPanel::default().show(ctx, |ui| {
        if page.items.is_empty() {
            ui.label("No observations on this page");
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for entry in &page.items {
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!("Source sequence {}", entry.source_sequence));
                    ui.small(format!(
                        "Receipt {} · {} · Rules v{}",
                        entry.sequence, entry.sample.observed_at, entry.sample.rule_version
                    ));
                });
                show_sample_labels(ui, entry.sample.prefix_only, &entry.sample.observations);
                ui.push_id(entry.sequence, |ui| show_sample_details(ui, &entry.sample));
                ui.separator();
            }
        });
    });
}
