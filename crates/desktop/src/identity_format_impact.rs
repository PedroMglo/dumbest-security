use ds_sdk::{FormatEvidence, IdentityFormatEvidence, IdentitySnapshotContext, Session};

pub(super) fn show(
    ui: &mut egui::Ui,
    session: &Session<'_>,
    context: IdentitySnapshotContext,
    declarations: &IdentityFormatEvidence,
    evidence: Option<FormatEvidence>,
    after: &mut Option<String>,
) -> Option<String> {
    let Some(evidence) = evidence else {
        ui.label("Choose a label in Filter declared evidence.");
        return None;
    };
    let report = session
        .impact_by_declared_format_evidence(context, declarations, evidence, after.as_deref())?
        .result;
    ui.monospace(report.label);
    ui.label(format!(
        "Matching occurrences · {}   Declared workloads · {}",
        report.members.len(),
        report.workload_count
    ));
    if report.workloads.is_empty() {
        ui.label("No active declared references for this label on this membership page.");
    }
    ui.horizontal(|ui| {
        if ui
            .add_enabled(after.is_some(), egui::Button::new("First workloads"))
            .clicked()
        {
            *after = None;
        }
        if ui
            .add_enabled(
                report.next_after_workload.is_some(),
                egui::Button::new("Next workloads"),
            )
            .clicked()
        {
            *after = report.next_after_workload.map(str::to_owned);
        }
    });
    egui::ScrollArea::vertical()
        .show(ui, |ui| {
            for workload in report.workloads {
                ui.separator();
                if ui.button(workload.id).clicked() {
                    return Some(workload.id.to_owned());
                }
                for reference in workload.references {
                    let member = report.members.get(&reference.to_id)?;
                    if super::format_impact::show_reference(ui, reference, Some("Declared")) {
                        return Some(reference.to_id.clone());
                    }
                    ui.small(format!(
                        "{} · Format declaration {}",
                        member.membership.to_id, member.declaration.sequence
                    ));
                    if member.declaration.source_verification.is_some() {
                        ui.small(super::VERIFIED_FORMAT_LABEL);
                    }
                }
            }
            None
        })
        .inner
}
