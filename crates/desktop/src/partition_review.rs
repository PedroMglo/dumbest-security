use crate::{
    partition_location_comparison::grouped_count,
    partition_summary::{skip_label, stop_label},
};
use ds_sdk::partition_review::{
    readiness_summary::{Page as SummaryPage, Summary, Totals},
    OccurrencePage, Partition, PartitionReadiness, ReadinessClass, ReadinessCounts, SkipReason,
    Snapshot,
};
use ds_sdk::{Profile, UntrackedReason};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Attention,
    Missing,
    Conflict,
    WithinReadLimit,
    Reason(SkipReason),
}

impl Filter {
    fn label(self) -> &'static str {
        match self {
            Self::All => "All partitions",
            Self::Attention => "Needs attention",
            Self::Missing => "Missing capture",
            Self::Conflict => "Scope conflict",
            Self::WithinReadLimit => "Tracked within read limit",
            Self::Reason(reason) => skip_label(reason),
        }
    }

    fn includes(self, row: &Partition, readiness: Option<&PartitionReadiness>) -> bool {
        match self {
            Self::All => true,
            Self::Attention => !row.complete(),
            Self::Missing => matches!(row, Partition::Missing {}),
            Self::Conflict => matches!(row, Partition::ScopeConflict {}),
            Self::WithinReadLimit => readiness
                .is_some_and(|row| row.profile_counts.unwrap_or(row.counts).within_read_limit > 0),
            Self::Reason(reason) => {
                matches!(row, Partition::Saved { summary } if summary.skipped.contains_key(&reason))
            }
        }
    }
}

pub struct PartitionReadinessSummaryView<'a> {
    summary: &'a Summary,
    profile: Option<Profile>,
    gaps_only: bool,
    within_limit_only: bool,
}

impl<'a> PartitionReadinessSummaryView<'a> {
    pub fn new(summary: &'a Summary) -> Self {
        Self {
            summary,
            profile: None,
            gaps_only: false,
            within_limit_only: false,
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) {
        let summary = self.summary;
        egui::TopBottomPanel::top("partition-readiness-heading").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Saved plan readiness");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("Through scan {}", summary.scans_through));
                if !summary.complete() {
                    ui.colored_label(egui::Color32::GOLD, "Partial metadata coverage");
                }
            });
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            show_partition_totals(ui, summary.totals);
            show_readiness_totals(ui, "All filename profiles", summary.totals.readiness);
            if let Some(profiles) = &summary.profiles {
                egui::ComboBox::from_id_salt("saved-plan-filename-profile")
                    .selected_text(self.profile.map_or("All filename profiles", Profile::label))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.profile, None, "All filename profiles");
                        for (profile, _) in profiles.entries() {
                            ui.selectable_value(&mut self.profile, Some(profile), profile.label());
                        }
                    });
                if let Some(profile) = self.profile {
                    show_readiness_totals(ui, profile.label(), profiles.counts(profile));
                }
            } else if let Some((profile, counts)) =
                summary.profile.zip(summary.totals.profile_readiness)
            {
                show_readiness_totals(ui, profile.label(), counts);
            }
            ui.small("Based on saved versions and sizes");
            if !summary.complete_directory_listing {
                ui.collapsing("Incomplete plan listing", |ui| {
                    if let Some(stop) = summary.listing_stopped_by {
                        ui.label(stop_label(stop));
                    }
                    for (&reason, &count) in &summary.listing_skips {
                        ui.label(format!("{} · {}", skip_label(reason), grouped_count(count)));
                    }
                });
            }
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.gaps_only, "Pages with capture gaps");
                ui.checkbox(
                    &mut self.within_limit_only,
                    "Pages with files within read limit",
                );
            });
            let page_counts = |row: &SummaryPage| {
                if let Some((profile, profiles)) = self.profile.zip(row.profiles.as_ref()) {
                    profiles.counts(profile)
                } else {
                    row.totals.profile_readiness.unwrap_or(row.totals.readiness)
                }
            };
            let rows: Vec<_> = summary
                .pages
                .iter()
                .enumerate()
                .filter(|(_, row)| {
                    let totals = row.totals;
                    let selection = page_counts(row);
                    (!self.gaps_only
                        || totals.partitions.total() > u64::from(totals.partitions.complete))
                        && (self.profile.is_none() || selection.total() > 0)
                        && (!self.within_limit_only || selection.within_read_limit > 0)
                })
                .collect();
            if rows.is_empty() {
                ui.label("No matching pages");
            }
            egui::ScrollArea::both().show_rows(ui, 72., rows.len(), |ui, range| {
                for (index, row) in &rows[range] {
                    ui.vertical(|ui| {
                        ui.set_min_height(72.);
                        let size = row.totals.partitions.total();
                        if size == 0 {
                            ui.strong(format!("Page {} · No partitions", index + 1));
                        } else {
                            ui.strong(format!(
                                "Page {} · Partitions {}–{}",
                                index + 1,
                                row.first_partition,
                                u64::from(row.first_partition) + size - 1,
                            ));
                        }
                        show_partition_totals(ui, row.totals);
                        show_readiness_totals(
                            ui,
                            self.profile
                                .or(summary.profile)
                                .map_or("Readiness", Profile::label),
                            page_counts(row),
                        );
                        ui.separator();
                    });
                }
            });
        });
    }
}

fn show_partition_totals(ui: &mut egui::Ui, totals: Totals) {
    let counts = totals.partitions;
    ui.label(format!(
        "Partitions {} · Complete {} · Partial {} · Missing {} · Conflicts {}",
        grouped_count(counts.total()),
        counts.complete,
        counts.partial,
        counts.missing,
        counts.conflicts,
    ));
}

fn show_readiness_totals(ui: &mut egui::Ui, label: &str, counts: ReadinessCounts) {
    ui.label(format!(
        "{label} · Tracked within limit {} · Above limit {} · Version unavailable {}",
        grouped_count(counts.within_read_limit.into()),
        grouped_count(counts.above_read_limit.into()),
        grouped_count(counts.untracked.into()),
    ));
}

pub struct PartitionReviewView<'a> {
    snapshot: &'a Snapshot,
    selected: Option<usize>,
    filter: Filter,
    reasons: BTreeSet<SkipReason>,
}

impl<'a> PartitionReviewView<'a> {
    pub fn new(snapshot: &'a Snapshot) -> Self {
        let reasons = snapshot
            .partitions
            .iter()
            .filter_map(|row| match row {
                Partition::Saved { summary } => Some(summary.skipped.keys().copied()),
                _ => None,
            })
            .flatten()
            .collect();
        let selected = snapshot
            .occurrences()
            .map(|report| report.partition - snapshot.page.first_partition);
        let filter = if selected.is_some() || snapshot.partitions.iter().all(Partition::complete) {
            Filter::All
        } else {
            Filter::Attention
        };
        Self {
            snapshot,
            filter,
            selected,
            reasons,
        }
    }

    pub fn show(&mut self, ctx: &egui::Context) {
        let snapshot = self.snapshot;
        let readiness = snapshot.readiness();
        let readiness_at = |index| readiness?.at(snapshot.page.first_partition + index);
        egui::TopBottomPanel::top("partition-review-heading").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Saved partition coverage");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "Page {} of {}",
                    snapshot.page.index, snapshot.page.pages
                ));
                ui.label(format!("Through scan {}", snapshot.scans_through));
                if !snapshot.page.complete_directory_listing {
                    ui.colored_label(egui::Color32::GOLD, "Partial plan listing");
                }
            });
        });
        egui::SidePanel::left("partition-review-list")
            .default_width(185.0)
            .show(ctx, |ui| {
                egui::ComboBox::from_id_salt("partition-review-filter")
                    .selected_text(self.filter.label())
                    .show_ui(ui, |ui| {
                        let filters = [
                            Filter::All,
                            Filter::Attention,
                            Filter::Missing,
                            Filter::Conflict,
                        ];
                        for filter in filters
                            .into_iter()
                            .chain(self.reasons.iter().copied().map(Filter::Reason))
                            .chain(readiness.map(|_| Filter::WithinReadLimit))
                        {
                            ui.selectable_value(&mut self.filter, filter, filter.label());
                        }
                    });
                let rows = snapshot
                    .partitions
                    .iter()
                    .enumerate()
                    .filter(|(index, row)| self.filter.includes(row, readiness_at(*index)));
                ui.small(format!(
                    "{} of {} partitions on this page",
                    rows.clone().count(),
                    snapshot.partitions.len()
                ));
                if self.selected.is_none_or(|index| {
                    !self
                        .filter
                        .includes(&snapshot.partitions[index], readiness_at(index))
                }) {
                    self.selected = rows.clone().next().map(|(index, _)| index);
                }
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (index, row) in rows {
                        if ui
                            .selectable_label(
                                self.selected == Some(index),
                                format!(
                                    "Partition {} · {}",
                                    snapshot.page.first_partition + index,
                                    status(row)
                                ),
                            )
                            .clicked()
                        {
                            self.selected = Some(index);
                        }
                    }
                });
            });
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                if let Some(reason) = snapshot.listing_stopped_by {
                    ui.label(format!("Listing stopped · {}", stop_label(reason)));
                }
                if !snapshot.listing_skips.is_empty() {
                    ui.collapsing("Plan listing omissions", |ui| {
                        show_omissions(ui, "plan", &snapshot.listing_skips);
                    });
                    ui.separator();
                }
                let Some(index) = self.selected else {
                    ui.label("No partitions match this filter");
                    return;
                };
                let position = snapshot.page.first_partition + index;
                ui.heading(format!("Partition {position}"));
                match &snapshot.partitions[index] {
                    Partition::Missing {} => {
                        ui.label("Capture missing at this cutoff");
                    }
                    Partition::ScopeConflict {} => {
                        ui.label("Saved capture conflicts with the plan scope");
                    }
                    Partition::Saved { summary } => {
                        ui.label(if summary.complete_within_requested_scope {
                            "Complete metadata coverage"
                        } else {
                            "Partial metadata coverage"
                        });
                        if let Some(reason) = summary.stopped_by {
                            ui.label(stop_label(reason));
                        }
                        if let Some(tracking) = &summary.version_tracking {
                            ui.label(format!(
                                "{} recorded versions",
                                grouped_count(tracking.tracked)
                            ));
                            for (&reason, &count) in &tracking.untracked {
                                let label = version_reason_label(reason);
                                ui.label(format!("{label} · {}", grouped_count(count)));
                            }
                        }
                        ui.label(format!(
                            "{} candidate files",
                            grouped_count(summary.unique_candidates)
                        ));
                        ui.label(format!(
                            "{} regular file visits",
                            grouped_count(summary.regular_file_visits)
                        ));
                        show_omissions(ui, "partition", &summary.skipped);
                        if let Some(row) = readiness_at(index) {
                            ui.separator();
                            show_readiness(ui, row, readiness.and_then(|report| report.profile));
                        }
                        if let Some(page) = snapshot
                            .occurrences()
                            .filter(|page| page.partition == position)
                        {
                            ui.separator();
                            show_occurrences(ui, page);
                        }
                    }
                }
            });
        });
    }
}

fn show_occurrences(ui: &mut egui::Ui, page: &OccurrencePage) {
    ui.heading("Saved occurrences");
    if let Some(class) = page.class_filter {
        ui.label(readiness_label(class));
    }
    if page.items.is_empty() {
        ui.label("No matching occurrences on this page");
        return;
    }
    ui.label(format!(
        "Matches {}–{} of {}",
        page.matches_before + 1,
        page.matches_before + page.items.len() as u32,
        page.matching_occurrences,
    ));
    egui::Grid::new("saved-partition-occurrences")
        .striped(true)
        .show(ui, |ui| {
            ui.label("Occurrence");
            ui.label("Filename profile");
            ui.label("File read readiness");
            ui.end_row();
            for item in &page.items {
                ui.monospace(format!("occ.{:05}", item.ordinal));
                ui.label(item.profile.label());
                ui.vertical(|ui| {
                    ui.label(
                        item.untracked_reason
                            .map_or_else(|| readiness_label(item.readiness), version_reason_label),
                    );
                    if let Some(group) = item.hard_link_group {
                        ui.small(format!(
                            "{} captured links · occ.{:05}",
                            group.observed_members, group.first_ordinal,
                        ));
                    }
                });
                ui.end_row();
            }
        });
    if let Some(next) = page.next_after {
        ui.small(format!(
            "Continue with --after {next} at the same scan cutoff"
        ));
    }
}

fn readiness_label(class: ReadinessClass) -> &'static str {
    match class {
        ReadinessClass::WithinReadLimit => "Tracked within read limit",
        ReadinessClass::AboveReadLimit => "Above read limit",
        ReadinessClass::Untracked => "Version unavailable",
    }
}

fn version_reason_label(reason: UntrackedReason) -> &'static str {
    match reason {
        UntrackedReason::MultipleHardLinks => "Multiple hard links",
        UntrackedReason::AttributesUnavailable => "Version attributes unavailable",
        UntrackedReason::VerificationInterrupted => "Version verification interrupted",
    }
}

fn show_readiness(ui: &mut egui::Ui, row: &PartitionReadiness, profile: Option<Profile>) {
    ui.heading("File read readiness");
    ui.small("Based on saved file versions and sizes");
    egui::Grid::new("saved-partition-readiness")
        .striped(true)
        .show(ui, |ui| {
            ui.label("Candidates");
            ui.label("All profiles");
            if let Some(profile) = profile {
                ui.label(profile.label());
            }
            ui.end_row();
            let counts = |counts: ReadinessCounts| {
                [
                    counts.within_read_limit,
                    counts.above_read_limit,
                    counts.untracked,
                ]
            };
            let selected = row.profile_counts.map(counts);
            for (index, class) in [
                ReadinessClass::WithinReadLimit,
                ReadinessClass::AboveReadLimit,
                ReadinessClass::Untracked,
            ]
            .into_iter()
            .enumerate()
            {
                ui.label(readiness_label(class));
                ui.label(grouped_count(u64::from(counts(row.counts)[index])));
                if let Some(selected) = selected {
                    ui.label(grouped_count(u64::from(selected[index])));
                }
                ui.end_row();
            }
        });
}

fn status(row: &Partition) -> &'static str {
    match row {
        Partition::Missing {} => "Missing",
        Partition::ScopeConflict {} => "Conflict",
        Partition::Saved { summary } if summary.complete_within_requested_scope => "Complete",
        Partition::Saved { .. } => "Partial",
    }
}

fn show_omissions(ui: &mut egui::Ui, section: &'static str, skips: &BTreeMap<SkipReason, u64>) {
    egui::Grid::new(("saved-partition-omissions", section))
        .striped(true)
        .show(ui, |ui| {
            for (&reason, &count) in skips {
                ui.label(skip_label(reason));
                ui.label(grouped_count(count));
                ui.end_row();
            }
        });
}
