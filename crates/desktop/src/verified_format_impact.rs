use ds_sdk::{
    identity_impact::VerifiedEvidence, FormatEvidence, IdentitySnapshotContext, Session,
    VerifiedOccurrences,
};
use std::collections::BTreeSet;

pub(super) struct View {
    formats: VerifiedOccurrences,
    labels: BTreeSet<&'static str>,
    label: Option<&'static str>,
    second: Option<&'static str>,
    observed_by_effective_time: bool,
    after: Option<String>,
}

impl View {
    pub(super) fn new(formats: VerifiedOccurrences) -> Self {
        let labels: BTreeSet<_> = formats
            .observations()
            .iter()
            .flat_map(|report| report.sample.observations.iter().copied())
            .collect();
        Self {
            formats,
            label: labels.first().copied(),
            labels,
            second: None,
            observed_by_effective_time: false,
            after: None,
        }
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        session: &Session<'_>,
        context: IdentitySnapshotContext,
    ) -> Option<String> {
        let Some(label) = self.label else {
            ui.label("No verified format observations on this membership page.");
            return None;
        };
        egui::ComboBox::from_id_salt("verified_format_label")
            .selected_text(label)
            .show_ui(ui, |ui| {
                for &option in &self.labels {
                    ui.selectable_value(&mut self.label, Some(option), option);
                }
            });
        let label_changed = self.label != Some(label);
        let label = self.label?;
        let secondary_changed =
            show_second_label(ui, label, self.labels.iter().copied(), &mut self.second);
        let time_changed = ui
            .checkbox(
                &mut self.observed_by_effective_time,
                "Only samples observed by the effective time",
            )
            .changed();
        if label_changed || secondary_changed || time_changed {
            self.after = None;
        }
        let selection = selection(label, self.second, self.observed_by_effective_time)?;
        let report = session
            .impact_by_verified_selection(context, &self.formats, selection, self.after.as_deref())?
            .result;
        ui.label(format!(
            "Observed · {} of {}   Prefix only · {}   Observation cutoff · {}",
            report.observed_member_count,
            report.page_member_count,
            report.prefix_only_member_count,
            report.verified_formats_through
        ));
        if let Some(delayed) = report.observed_after_effective_time {
            ui.small(format!("Observed after the effective time · {delayed}"));
        }
        ui.label(format!(
            "Matching occurrences · {}   Declared workloads · {}",
            report.members.len(),
            report.workload_count
        ));
        if report.incomplete_source_coverage {
            ui.label("Source coverage is incomplete.");
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(self.after.is_some(), egui::Button::new("First workloads"))
                .clicked()
            {
                self.after = None;
            }
            if ui
                .add_enabled(
                    report.next_after_workload.is_some(),
                    egui::Button::new("Next workloads"),
                )
                .clicked()
            {
                self.after = report.next_after_workload.map(str::to_owned);
            }
        });
        egui::ScrollArea::vertical()
            .show(ui, |ui| {
                let mut selected = None;
                ui.collapsing("Recorded observations", |ui| {
                    for (id, member) in &report.members {
                        ui.horizontal_wrapped(|ui| {
                            if ui.button(id).clicked() {
                                selected = Some(id.clone());
                            }
                            let observation = member.observation;
                            ui.small(format!(
                                "{} · Observation {} · {}",
                                observation.sample.observed_at,
                                observation.sequence,
                                if observation.sample.prefix_only {
                                    "File prefix"
                                } else {
                                    "Whole sample"
                                }
                            ));
                        });
                    }
                });
                for workload in report.workloads {
                    ui.separator();
                    if ui.button(workload.id).clicked() {
                        return Some(workload.id.to_owned());
                    }
                    for reference in workload.references {
                        if super::format_impact::show_reference(ui, reference, Some("Declared")) {
                            return Some(reference.to_id.clone());
                        }
                    }
                }
                selected
            })
            .inner
    }
}

pub(super) fn show_second_label(
    ui: &mut egui::Ui,
    first: &'static str,
    labels: impl Iterator<Item = &'static str>,
    second: &mut Option<&'static str>,
) -> bool {
    let previous = *second;
    if *second == Some(first) {
        *second = None;
    }
    egui::ComboBox::from_id_salt("second_verified_label")
        .selected_text(second.unwrap_or("No second label"))
        .show_ui(ui, |ui| {
            ui.selectable_value(second, None, "No second label");
            for label in labels.filter(|&label| label != first) {
                ui.selectable_value(second, Some(label), label);
            }
        });
    *second != previous
}

pub(super) fn selection(
    label: &str,
    second: Option<&str>,
    observed_by_effective_time: bool,
) -> Option<VerifiedEvidence> {
    let mut selection = VerifiedEvidence::new(FormatEvidence::from_label(label)?);
    if let Some(second) = second {
        selection = selection.with_second(FormatEvidence::from_label(second)?)?;
    }
    if observed_by_effective_time {
        selection = selection.observed_by_effective_time();
    }
    Some(selection)
}
