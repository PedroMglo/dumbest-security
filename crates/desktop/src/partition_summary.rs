use crate::partition_location_comparison::grouped_count;
use ds_sdk::{
    partition_summary::{RefinementRejection, ScanStop, SkipReason, TreeSummary},
    symlink_profiles::Breakdown,
    Profile,
};
use std::collections::BTreeMap;

pub fn show_partition_summary(ctx: &egui::Context, report: &TreeSummary) {
    egui::TopBottomPanel::top("partition-summary-heading").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Partitioned discovery");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        ui.label(if report.complete() {
            "Metadata coverage complete within the requested scope"
        } else {
            "Partial metadata coverage"
        });
        if let Some(reason) = report.stopped_by {
            ui.label(format!("Discovery stopped · {}", stop_label(reason)));
        }
    });

    egui::CentralPanel::default().show(ctx, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("Coverage");
            egui::Grid::new("partition-summary-coverage")
                .striped(true)
                .show(ui, |ui| {
                    let p = &report.partitions;
                    let totals = &report.totals;
                    for (label, count) in [
                        ("Regular file visits", totals.regular_file_visits),
                        ("Candidate paths", totals.candidate_paths),
                        ("Planned partitions", p.planned as u64),
                        ("Complete", p.complete as u64),
                        ("Partial", p.partial as u64),
                        ("Refused", p.refused as u64),
                        ("Unvisited", p.unvisited as u64),
                    ] {
                        row(ui, label, count);
                    }
                    if let Some(count) = totals
                        .unprofiled_candidates
                        .filter(|_| report.filename_profiles.is_none())
                    {
                        row(ui, "Candidates without a filename profile", count);
                    }
                });
            if let Some(counts) = &report.filename_profiles {
                show_filename_profiles(ui, counts);
            }
            let profiles = report.symlink_profiles.as_ref();
            ui.separator();
            ui.heading("Initial listing");
            ui.label(format!(
                "{} entries visited",
                grouped_count(report.listing.visited)
            ));
            if let Some(reason) = report.listing.stopped_by {
                ui.label(format!("Listing stopped · {}", stop_label(reason)));
            }
            show_skips(
                ui,
                "listing",
                &report.listing.skipped,
                profiles.map(|p| &p.listing),
            );
            if let Some(refinements) = &report.refinements {
                ui.separator();
                ui.heading("Replacement listings");
                ui.label(format!(
                    "{} accepted of {} attempted",
                    grouped_count(refinements.replaced as u64),
                    grouped_count(refinements.attempted as u64)
                ));
                if refinements.unavailable {
                    ui.label("Further replacements unavailable");
                }
                if refinements.peak_pending_path_bytes > 0 {
                    ui.label(format!(
                        "Peak queued path bytes · {}",
                        grouped_count(refinements.peak_pending_path_bytes as u64)
                    ));
                }
                if !refinements.rejected.is_empty() {
                    egui::Grid::new("partition-summary-rejections")
                        .striped(true)
                        .show(ui, |ui| {
                            for (&reason, &count) in &refinements.rejected {
                                let label = match reason {
                                    RefinementRejection::ListingUnavailable => {
                                        "Listing unavailable"
                                    }
                                    RefinementRejection::ListingIncomplete => "Listing incomplete",
                                    RefinementRejection::PendingPathByteLimit => {
                                        "Queued path budget"
                                    }
                                };
                                row(ui, label, count as u64);
                            }
                        });
                }
                show_skips(
                    ui,
                    "refinements",
                    &refinements.skipped,
                    profiles.and_then(|p| p.refinements.as_ref()),
                );
            }
            ui.separator();
            ui.heading("Partition scans");
            if !report.partition_stops.is_empty() {
                ui.strong("Scan stops");
                egui::Grid::new("partition-summary-stops")
                    .striped(true)
                    .show(ui, |ui| {
                        for (&reason, &count) in &report.partition_stops {
                            row(ui, stop_label(reason), count as u64);
                        }
                    });
            }
            show_skips(
                ui,
                "scans",
                &report.totals.skipped,
                profiles.map(|p| &p.scans),
            );
        });
    });
}

fn row(ui: &mut egui::Ui, label: &str, count: u64) {
    ui.label(label);
    ui.label(grouped_count(count));
    ui.end_row();
}

pub(crate) fn show_filename_profiles(ui: &mut egui::Ui, counts: &BTreeMap<Profile, u64>) {
    ui.separator();
    ui.heading("Candidate paths by filename profile");
    if counts.is_empty() {
        ui.label("No candidate paths");
        return;
    }
    let mut rows: Vec<_> = counts.iter().collect();
    rows.sort_unstable_by_key(|(profile, _)| profile.label());
    egui::Grid::new("candidate-filename-profiles")
        .striped(true)
        .show(ui, |ui| {
            for (&profile, &count) in rows {
                let label = if profile == Profile::UnprofiledFile {
                    "No filename profile"
                } else {
                    profile.label()
                };
                row(ui, label, count);
            }
        });
}

fn show_skips(
    ui: &mut egui::Ui,
    stage: &'static str,
    skipped: &BTreeMap<SkipReason, u64>,
    links: Option<&Breakdown>,
) {
    if skipped.is_empty() {
        return;
    }
    egui::Grid::new(("partition-summary-skips", stage))
        .striped(true)
        .show(ui, |ui| {
            for (&reason, &count) in skipped {
                row(ui, skip_label(reason), count);
            }
        });
    if let Some(links) = links.filter(|_| skipped.contains_key(&SkipReason::Symlink)) {
        ui.strong("Link filename profiles");
        egui::Grid::new(("partition-summary-profiles", stage))
            .striped(true)
            .show(ui, |ui| {
                for entry in &links.profiles {
                    row(ui, entry.profile.label(), entry.visits);
                }
                row(ui, "No filename profile", links.unmatched_visits);
            });
    }
}

pub(crate) fn skip_label(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::DeniedPath => "Path denied",
        SkipReason::OperatorExcluded => "Operator exclusion",
        SkipReason::NonlocalMount => "Nonlocal or unknown mount",
        SkipReason::Symlink => "Symbolic links skipped",
        SkipReason::SpecialFile => "Special file",
        SkipReason::DeviceBoundary => "Device boundary",
        SkipReason::InaccessibleOrChanged => "Inaccessible or changed",
        SkipReason::AccessDenied => "Access denied",
        SkipReason::PathMissing => "Path missing",
        SkipReason::ChangedDuringScan => "Changed during scan",
        SkipReason::DepthLimit => "Depth limit",
        SkipReason::NonrecursiveDirectory => "Recursion disabled",
        SkipReason::BudgetExhausted => "Budget exhausted",
        SkipReason::Cancelled => "Cancelled",
    }
}

pub(crate) fn stop_label(reason: ScanStop) -> &'static str {
    match reason {
        ScanStop::Cancelled => "Cancelled",
        ScanStop::Deadline => "Time limit",
        ScanStop::EntryLimit => "Entry limit",
        ScanStop::CandidateLimit => "Candidate limit",
        ScanStop::LogicalByteLimit => "Logical byte limit",
        ScanStop::PathLengthLimit => "Path length limit",
        ScanStop::PathByteLimit => "Path byte limit",
        ScanStop::SummaryIndexLimit => "Summary index limit",
        ScanStop::AnchorByteLimit => "Verification anchor limit",
        ScanStop::PartitionLimit => "Partition limit",
        ScanStop::ScopeChanged => "Scope changed",
    }
}
