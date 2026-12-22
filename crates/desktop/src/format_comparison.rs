use ds_sdk::{
    credential_coverage::{Status, UnassessedReason},
    FormatChanges, FormatComparisonSnapshot, FormatComparisonView,
};

pub fn show_format_comparison(ctx: &egui::Context, view: &FormatComparisonView<'_>) {
    egui::TopBottomPanel::top("format-comparison").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Synthetic format comparison");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
    });
    egui::CentralPanel::default().show(ctx, |ui| show_evidence(ui, view));
}

pub(super) fn show_evidence(ui: &mut egui::Ui, view: &FormatComparisonView<'_>) {
    let captures = match view {
        FormatComparisonView::Comparable(changes) => [changes.earlier, changes.later],
        FormatComparisonView::RecordedOnly(recorded) => [recorded.earlier, recorded.later],
    };
    egui::Grid::new("format-comparison-captures").show(ui, |ui| {
        for (endpoint, capture) in ["Earlier", "Later"].into_iter().zip(captures) {
            ui.strong(endpoint);
            ui.monospace(format!("sample.{:02}", capture.position()));
            ui.label(capture.observed_at());
            ui.end_row();
        }
    });
    match view {
        FormatComparisonView::Comparable(changes) => {
            ui.small(format!(
                "Rule version {} · {} · Partial coverage",
                changes.rule_version,
                pairing_label(changes.pairing),
            ));
        }
        FormatComparisonView::RecordedOnly(recorded) => {
            ui.small(format!(
                "{} · Partial coverage",
                pairing_label(recorded.pairing)
            ));
            ui.label("Different detector rules · Recorded observations");
            ui.small(format!(
                "Earlier rule version {} · Later rule version {}",
                recorded.earlier_rule_version, recorded.later_rule_version
            ));
        }
    }
    ui.separator();
    egui::ScrollArea::vertical().show(ui, |ui| match view {
        FormatComparisonView::Comparable(changes) => show_changes(ui, changes),
        FormatComparisonView::RecordedOnly(recorded) => {
            for (title, labels) in [
                ("Earlier observations", &recorded.recorded_earlier),
                ("Later observations", &recorded.recorded_later),
            ] {
                ui.strong(title);
                for label in labels {
                    ui.monospace(*label);
                }
                ui.add_space(10.);
            }
        }
    });
}

fn pairing_label(pairing: &str) -> &'static str {
    match pairing {
        "file_history" => "Paired from file history",
        "same_recorded_location" => "Paired at the same recorded location",
        "unique_file_object_tag" => "Paired by a unique file-object tag",
        _ => "Samples paired by caller",
    }
}

pub(super) fn show_target_evidence(
    ui: &mut egui::Ui,
    selected_id: egui::Id,
    targets: &[FormatComparisonSnapshot],
) -> bool {
    let selected = ui.ctx().data(|data| data.get_temp::<u8>(selected_id));
    let Some(target) = targets
        .iter()
        .find(|target| Some(target.positions()[0]) == selected)
    else {
        return false;
    };
    if ui.button("Back to references").clicked() {
        ui.ctx().data_mut(|data| data.remove::<u8>(selected_id));
    }
    show_evidence(ui, &target.view());
    true
}

pub(super) fn target_button(
    ui: &mut egui::Ui,
    selected_id: egui::Id,
    targets: &[FormatComparisonSnapshot],
    [earlier, later]: [Option<u8>; 2],
) {
    let target = targets.iter().find(|target| {
        let [before, after] = target.positions();
        earlier == Some(before) || later == Some(after)
    });
    if let Some(target) = target {
        if ui.button("Target observations").clicked() {
            ui.ctx()
                .data_mut(|data| data.insert_temp(selected_id, target.positions()[0]));
        }
    }
}

fn show_changes(ui: &mut egui::Ui, changes: &FormatChanges<'_>) {
    if !changes.credential_evidence_changes.is_empty() {
        ui.strong("Credential evidence changes");
        for evidence in &changes.credential_evidence_changes {
            ui.monospace(evidence.label);
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("Earlier · {}", status_label(evidence.earlier)));
                ui.label(format!("Later · {}", status_label(evidence.later)));
            });
            ui.add_space(6.);
        }
    }
    for (title, labels) in [
        ("Observed earlier only", &changes.observed_earlier_only),
        ("Observed later only", &changes.observed_later_only),
        ("Observed in both", &changes.observed_in_both),
    ] {
        let mut labels = labels
            .iter()
            .filter(|label| {
                !changes
                    .credential_evidence_changes
                    .iter()
                    .any(|evidence| evidence.label == **label)
            })
            .peekable();
        if labels.peek().is_none() {
            continue;
        }
        ui.strong(title);
        for label in labels {
            ui.monospace(*label);
        }
        ui.add_space(10.);
    }
}

pub(super) fn status_label(status: Status) -> &'static str {
    match status {
        Status::Observed => "Observed",
        Status::NoMatch => "No match",
        Status::Unassessed { reason } => match reason {
            UnassessedReason::DocumentLimit => "Unassessed · Document limit",
            UnassessedReason::Malformed => "Unassessed · Malformed sample",
            UnassessedReason::Opaque => "Unassessed · Opaque sample",
            UnassessedReason::UnsupportedFormat => "Unassessed · Unsupported format",
            UnassessedReason::EncryptedContent => "Unassessed · Encrypted content",
            UnassessedReason::RuleVersion => "Unassessed · Rule version",
            UnassessedReason::PrefixOnly => "Unassessed · Header sample",
            UnassessedReason::AwaitingObservation => "Unassessed · Awaiting observation",
            UnassessedReason::AboveReadLimit => "Unassessed · Above whole-file read limit",
            UnassessedReason::FileVersionUnavailable => "Unassessed · File version unavailable",
            UnassessedReason::UnclassifiedValue => "Unassessed · Unclassified credential value",
        },
    }
}
