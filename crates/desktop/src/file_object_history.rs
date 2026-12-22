use ds_sdk::{
    file_object_history::{
        AtPath, Entry, FileObservation, FormatComparison, FormatHistory, FormatUnavailable, Page,
        Position, RecordedFormats, Unavailable, VerifiedFormatHistory, VerifiedFormatObservation,
        VerifiedFormats,
    },
    move_review::{Assessment, RelativeLocation, Review},
    Decision, IdentityFormatDeclaration as FormatDeclaration,
};
use egui::{Color32, Ui};

pub fn show_file_object_history(ctx: &egui::Context, page: &Page) {
    show_history(ctx, page, None);
}

pub fn show_move_review(ctx: &egui::Context, review: &Review) {
    show_history(ctx, &review.history, Some(review));
}

fn show_history(ctx: &egui::Context, page: &Page, review: Option<&Review>) {
    egui::TopBottomPanel::top("file-object-heading").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading(if review.is_some() {
                "Possible move review"
            } else {
                "File object history"
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("Origin capture {}", page.origin.sequence));
            show_position(ui, page.occurrence);
            ui.label(&page.origin.completed_at);
            if review.is_none() {
                ui.label(format!("Through capture {}", page.through));
            }
            if !page.origin.complete {
                ui.colored_label(Color32::GOLD, "Partial origin coverage");
            }
        });
        if let Some(review) = review {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "Destination capture {}",
                    review.destination.capture.sequence
                ));
                show_position(ui, review.destination.position);
                ui.label(&review.destination.capture.completed_at);
            });
            ui.strong(match review.report().assessment {
                Assessment::IncompleteWindow => "Review window covers part of the interval",
                Assessment::GapsInRecordedEvidence => "Gaps in recorded move evidence",
                Assessment::EndpointsOnly => "Matching tags at the two endpoints",
                Assessment::ObservedThroughout => "Matching tag across all recorded captures",
            });
        }
        if let Some(decision) = &page.origin_decision {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "Identity decisions effective at {}",
                    decision.effective_at()
                ));
                ui.label(format!("Through identity sequence {}", decision.through));
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Origin decision");
                show_membership(ui, decision);
            });
        }
        if let Some(history) = &page.format_evidence {
            ui.label(format!("Through format sequence {}", history.through));
            show_format(ui, history.origin.as_ref());
        }
        if let Some(history) = &page.verified_formats {
            ui.label(format!(
                "Through verified format sequence {}",
                history.through
            ));
            show_verified_format(ui, history.origin.as_ref());
        }
        if let Some(after) = page.next_after {
            ui.label(format!("More observations after capture {after}"));
        }
    });
    egui::CentralPanel::default().show(ctx, |ui| {
        if page.items.is_empty() {
            ui.label("No later captures on this page");
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (index, entry) in page.items.iter().enumerate() {
                let formats = page
                    .format_evidence
                    .as_ref()
                    .and_then(|history| Some((history, history.items.get(index)?)));
                let verified = page
                    .verified_formats
                    .as_ref()
                    .and_then(|history| Some((history, history.items.get(index)?)));
                let relative = review.and_then(|review| *review.matched_locations.get(index)?);
                ui.push_id(entry.capture.sequence, |ui| {
                    show_entry(ui, entry, formats, verified, relative);
                });
                ui.separator();
            }
        });
    });
}

fn show_position(ui: &mut Ui, position: Position) {
    ui.monospace(format!("occ.{:05}", position.ordinal));
    ui.label(position.profile.label());
}

fn show_membership(ui: &mut Ui, decision: &Decision) {
    let Some(record) = decision.declaration else {
        ui.label("No effective declaration");
        return;
    };
    let event = record.declaration;
    if event.asset == 0 {
        ui.strong("Withdrawn");
    } else {
        ui.strong(format!("Asset {} · Version {}", event.asset, event.version));
    }
    ui.small(format!(
        "Event {} · Sequence {}",
        event.event, record.sequence
    ));
}

fn show_entry(
    ui: &mut Ui,
    entry: &Entry,
    formats: Option<(&FormatHistory, &RecordedFormats)>,
    verified: Option<(&VerifiedFormatHistory, &VerifiedFormats)>,
    relative: Option<RelativeLocation>,
) {
    ui.horizontal_wrapped(|ui| {
        ui.strong(format!("Capture {}", entry.capture.sequence));
        ui.label(&entry.capture.completed_at);
        if !entry.capture.complete {
            ui.colored_label(Color32::GOLD, "Partial coverage");
        }
    });
    if let Some(location) = &entry.location {
        ui.horizontal_wrapped(|ui| {
            ui.label("Original location");
            show_position(ui, location.position);
            ui.small(match location.object {
                AtPath::SameTag => "Matching object tag",
                AtPath::DifferentTag => "Different object tag",
                AtPath::Unknown => "Object evidence unavailable",
            });
            if let Some(decision) = entry
                .membership
                .as_ref()
                .and_then(|membership| membership.original_location.as_ref())
            {
                show_membership(ui, decision);
            }
        });
        if let Some((history, recorded)) = formats {
            ui.push_id("original-location-format", |ui| {
                show_format_pair(ui, history, recorded.original_location.as_ref());
            });
        }
        if let Some((history, observed)) = verified {
            ui.push_id("original-location-verified", |ui| {
                show_verified_pair(ui, history, observed.original_location.as_ref());
            });
        }
    } else {
        ui.label("No observation at the original location");
    }
    match entry.object {
        FileObservation::Matched {
            position,
            same_path,
            metadata_changed,
            modified_time_changed,
            version_metadata_changed,
        } => {
            ui.horizontal_wrapped(|ui| {
                if !same_path {
                    ui.strong(if relative == Some(RelativeLocation::Destination) {
                        "Matched at the selected destination"
                    } else {
                        "Matching object tag at another location"
                    });
                    show_position(ui, position);
                    if let Some(decision) = entry
                        .membership
                        .as_ref()
                        .and_then(|membership| membership.moved_object.as_ref())
                    {
                        show_membership(ui, decision);
                    }
                }
                if metadata_changed {
                    ui.label("Size or filename profile changed");
                }
                if let Some(changed) = modified_time_changed {
                    ui.label(if changed {
                        "Modification time differed"
                    } else {
                        "Modification time matched"
                    });
                }
                if let Some(changed) = version_metadata_changed {
                    ui.label(if changed {
                        "File version metadata differed"
                    } else {
                        "File version metadata matched"
                    });
                }
            });
            if !same_path {
                if let Some((history, recorded)) = formats {
                    ui.push_id("moved-object-format", |ui| {
                        show_format_pair(ui, history, recorded.moved_object.as_ref());
                    });
                }
                if let Some((history, observed)) = verified {
                    ui.push_id("moved-object-verified", |ui| {
                        show_verified_pair(ui, history, observed.moved_object.as_ref());
                    });
                }
            }
        }
        FileObservation::NoTagMatch => {
            ui.label("No matching object tag in this capture");
        }
        FileObservation::Ambiguous => {
            ui.label("Object tag matched ambiguously");
        }
        FileObservation::Unavailable { reason } => {
            ui.label(unavailable_reason(reason));
        }
    }
}

pub(super) fn unavailable_reason(reason: Unavailable) -> &'static str {
    match reason {
        Unavailable::TargetNotLater => "Capture was observed at or before the origin",
        Unavailable::DifferentProfileRegistry => "Profile registry differed",
        Unavailable::OriginUntracked => "Origin has no recorded object tags",
        Unavailable::TargetUntracked => "Capture did not record object tags",
        Unavailable::DifferentBoot => "Capture belongs to another boot",
        Unavailable::OriginUntagged => "Origin occurrence has no object tag",
    }
}

fn show_format(ui: &mut Ui, declaration: Option<&FormatDeclaration>) {
    let Some(declaration) = declaration else {
        ui.small("No effective format declaration");
        return;
    };
    let Some(sample) = &declaration.sample else {
        ui.small(format!(
            "Format declaration withdrawn · Sequence {}",
            declaration.sequence
        ));
        return;
    };
    ui.horizontal_wrapped(|ui| {
        ui.label("Declared format evidence");
        if declaration.source_verification.is_some() {
            ui.small(super::VERIFIED_FORMAT_LABEL);
        }
        let Some(format) = sample.observations.first() else {
            return;
        };
        ui.monospace(*format);
        ui.small(format!(
            "Sequence {} · Observed {}",
            declaration.sequence, sample.observed_at
        ));
        if sample.prefix_only {
            ui.small("Header sample");
        }
    });
}

fn show_format_pair(ui: &mut Ui, history: &FormatHistory, recorded: Option<&FormatDeclaration>) {
    show_format(ui, recorded);
    show_comparison(
        ui,
        history.compare(recorded),
        "Compare declared observations",
    );
}

fn show_verified_format(ui: &mut Ui, recorded: Option<&VerifiedFormatObservation>) {
    let Some(recorded) = recorded else {
        ui.small("No verified format observation");
        return;
    };
    ui.horizontal_wrapped(|ui| {
        ui.label("Verified format evidence");
        if let Some(format) = recorded.sample.observations.first() {
            ui.monospace(*format);
        }
        ui.small(format!(
            "Sequence {} · Observed {}",
            recorded.sequence, recorded.sample.observed_at
        ));
        if recorded.sample.prefix_only {
            ui.small("Header sample");
        }
    });
}

fn show_verified_pair(
    ui: &mut Ui,
    history: &VerifiedFormatHistory,
    observed: Option<&VerifiedFormatObservation>,
) {
    show_verified_format(ui, observed);
    show_comparison(
        ui,
        history.compare(observed),
        "Compare verified observations",
    );
}

fn show_comparison(ui: &mut Ui, comparison: FormatComparison, label: &str) {
    if let Some(view) = comparison.view() {
        ui.collapsing(label, |ui| {
            super::format_comparison::show_evidence(ui, &view);
        });
    } else if let FormatComparison::Headers(headers) = comparison {
        ui.horizontal_wrapped(|ui| {
            ui.small(match headers.label_changed {
                Some(true) => "Recorded header label changed",
                Some(false) => "Recorded header label matched",
                None => "Header detector rules differed",
            });
            ui.monospace(headers.earlier_label);
            ui.monospace(headers.later_label);
        });
    } else if let FormatComparison::Unavailable(reason) = comparison {
        ui.small(match reason {
            FormatUnavailable::OriginUndeclared => "Origin has no format declaration",
            FormatUnavailable::OriginWithdrawn => "Origin format declaration withdrawn",
            FormatUnavailable::TargetUndeclared => "Comparison needs a target format declaration",
            FormatUnavailable::TargetWithdrawn => "Target format declaration withdrawn",
            FormatUnavailable::OriginUnobserved => "Origin has no verified format observation",
            FormatUnavailable::TargetUnobserved => "Comparison needs a target format observation",
            FormatUnavailable::PrefixSample => "Comparison needs complete samples",
            FormatUnavailable::SampleNotLater => {
                "Target sample observed at or before origin sample"
            }
            FormatUnavailable::InvalidObservation => "Format observations unavailable",
        });
    }
}
