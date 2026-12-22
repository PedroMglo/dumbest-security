//! Read-only comparison of two effective identity views.
use crate::temporal::path_label;
use ds_sdk::identity_impact::{
    occurrence_id, AbsentAt, AssertionChangeKind, AssertionEndpoint, AssertionInspection,
    AssertionSupport, ComparisonImpact, ComparisonSnapshot, FormatChangeKind, FormatDeclaration,
    ImpactPath, Link, MembershipChangeKind, Method, OutsideMembership, PathEndpoint,
    PathInspection, ReferenceBoundaryKind, Relation, ReviewedObjectLocation, WorkloadChangeKind,
    WorkloadComparison, WorkloadFormatFilter, WorkloadReferenceChange, WorkloadVersions,
};
use ds_sdk::FormatEvidence;
use egui::{Color32, Ui};

const ROWS: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Changes,
    Earlier,
    Later,
    Assertions,
    Formats,
    Evidence,
    Paths,
    Workloads,
    MembershipDecisions,
}

pub struct IdentityComparison {
    result: ComparisonImpact,
    snapshot: Option<ComparisonSnapshot>,
    inspection: Option<AssertionInspection>,
    assertion_id: String,
    searched: bool,
    target_id: String,
    path: Option<PathInspection>,
    path_searched: bool,
    workloads: Option<WorkloadComparison>,
    workload_labels: Vec<&'static str>,
    verified_labels: Vec<&'static str>,
    workload_evidence: Option<WorkloadFormatFilter>,
    second_verified_label: Option<&'static str>,
    observed_by_effective_time: bool,
    tab: Tab,
    prefix: String,
    offset: usize,
}

impl IdentityComparison {
    pub fn new(result: ComparisonImpact) -> Self {
        Self {
            result,
            snapshot: None,
            inspection: None,
            assertion_id: String::new(),
            searched: false,
            target_id: String::new(),
            path: None,
            path_searched: false,
            workloads: None,
            workload_labels: Vec::new(),
            verified_labels: Vec::new(),
            workload_evidence: None,
            second_verified_label: None,
            observed_by_effective_time: false,
            tab: Tab::Changes,
            prefix: String::new(),
            offset: 0,
        }
    }

    pub fn from_snapshot(snapshot: ComparisonSnapshot) -> Option<Self> {
        let mut view = Self::new(ComparisonImpact::from_snapshot(&snapshot)?);
        if view.result.before.context.references_through.is_some() {
            view.workload_labels = WorkloadComparison::declared_labels(&snapshot);
            view.verified_labels = WorkloadComparison::verified_labels(&snapshot);
        }
        view.snapshot = Some(snapshot);
        Some(view)
    }

    pub fn show_window(&mut self, ctx: &egui::Context) {
        let earlier = self.result.before.context;
        let later = self.result.after.context;
        egui::TopBottomPanel::top("identity-comparison").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Identity impact comparison");
                ui.label("Synthetic");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.monospace(format!("asset.{}", earlier.asset));
                ui.label(format!("Identity sequence {}", earlier.through));
                if let Some(through) = earlier.references_through {
                    ui.label(format!("Reference sequence {through}"));
                }
                if let Some(formats) = &self.result.format_evidence {
                    ui.label(format!("Format sequence {}", formats.through));
                }
                if let Some(through) = self.result.verified_formats_through {
                    ui.label(format!("Verified observation sequence {through}"));
                }
                if !self.result.workload_reviews.is_empty() {
                    ui.label(format!(
                        "Workload reviews · {}",
                        self.result.workload_reviews.len()
                    ));
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("Earlier {}", earlier.effective_at()));
                ui.label(format!("Later {}", later.effective_at()));
            });
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            let old = self.tab;
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Changes, "Changes");
                ui.selectable_value(&mut self.tab, Tab::Earlier, "Earlier impact");
                ui.selectable_value(&mut self.tab, Tab::Later, "Later impact");
                ui.selectable_value(&mut self.tab, Tab::Assertions, "Assertion changes");
                if self.result.format_evidence.is_some() {
                    ui.selectable_value(&mut self.tab, Tab::Formats, "Format changes");
                }
                if self.snapshot.is_some() {
                    if self.snapshot.as_ref().and_then(ComparisonSnapshot::membership_decisions).is_some() {
                        ui.selectable_value(&mut self.tab, Tab::MembershipDecisions, "Membership decisions");
                    }
                    if earlier.references_through.is_some() {
                        ui.selectable_value(&mut self.tab, Tab::Workloads, "Workload versions");
                    }
                    ui.selectable_value(&mut self.tab, Tab::Paths, "Dependency paths");
                    ui.selectable_value(&mut self.tab, Tab::Evidence, "Assertion evidence");
                }
            });
            ui.small("Potential paths from recorded declarations. Missing evidence cannot establish safety.");
            let before = &self.result.before.impact;
            let after = &self.result.after.impact;
            let coverage = match (before.incomplete_source_coverage, after.incomplete_source_coverage) {
                (true, true) => Some("Partial evidence coverage at both dates"),
                (true, false) => Some("Partial evidence coverage at the earlier date"),
                (false, true) => Some("Partial evidence coverage at the later date"),
                (false, false) => None,
            };
            if let Some(coverage) = coverage {
                ui.colored_label(Color32::GOLD, coverage);
            }
            if matches!(self.tab, Tab::Changes | Tab::Assertions) && !self.result.comparison_complete {
                ui.colored_label(Color32::GOLD, "Changes withheld");
                for (label, context, impact) in [("Earlier", earlier, before), ("Later", later, after)] {
                    if let Some(after) = context.next_after {
                        ui.small(format!("{label} membership continues after sequence {after}"));
                    }
                    if impact.truncated {
                        ui.small(format!("{label} impact traversal reached its limit"));
                    }
                }
                return;
            }
            match self.tab {
                Tab::Evidence => return self.show_inspection(ui),
                Tab::Paths => return self.show_paths(ui),
                _ => {}
            }
            match self.tab {
                Tab::Earlier if earlier.next_after.is_some() || self.result.before.impact.truncated => {
                    ui.colored_label(Color32::GOLD, "Earlier impact is limited");
                }
                Tab::Later if later.next_after.is_some() || self.result.after.impact.truncated => {
                    ui.colored_label(Color32::GOLD, "Later impact is limited");
                }
                _ => {}
            }
            let prefix_changed = ui.add(
                egui::TextEdit::singleline(&mut self.prefix)
                    .hint_text("Filter by ID prefix")
                    .char_limit(128),
            ).changed();
            if old != self.tab || prefix_changed {
                self.offset = 0;
            }
            match self.tab {
                Tab::Formats => self.show_formats(ui),
                Tab::Assertions => self.show_assertions(ui),
                Tab::Workloads => self.show_workloads(ui),
                Tab::MembershipDecisions => self.show_membership_decisions(ui),
                _ => self.show_rows(ui),
            }
        });
    }

    fn show_rows(&mut self, ui: &mut Ui) {
        let before = &self.result.before.impact;
        let after = &self.result.after.impact;
        let mut rows = Vec::new();
        match self.tab {
            Tab::Changes => {
                let Some(changes) = &self.result.changes else {
                    return;
                };
                for (label, ids) in [
                    ("Gained", &changes.gained),
                    ("Lost", &changes.lost),
                    ("Path changed", &changes.changed),
                ] {
                    rows.extend(ids.iter().map(|id| (label, id.as_str())));
                }
            }
            Tab::Formats
            | Tab::Assertions
            | Tab::Evidence
            | Tab::Paths
            | Tab::Workloads
            | Tab::MembershipDecisions => return,
            tab => {
                let side = if tab == Tab::Earlier { before } else { after };
                rows.extend(side.reached.iter().map(|node| ("", node.id.as_str())));
            }
        }
        rows.retain(|(_, id)| id.starts_with(&self.prefix));
        if rows.is_empty() {
            ui.label(if self.prefix.is_empty() && self.tab == Tab::Changes {
                "No recorded impact changes"
            } else {
                "No matching paths"
            });
            return;
        }
        page_controls(ui, &mut self.offset, rows.len());
        let can_inspect = self.snapshot.is_some();
        let mut selected = None;
        egui::ScrollArea::vertical()
            .id_salt(("identity-impact", self.offset))
            .show(ui, |ui| {
                for &(label, id) in rows.iter().skip(self.offset).take(ROWS) {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        if !label.is_empty() {
                            ui.strong(label);
                        }
                        if can_inspect {
                            if ui
                                .small_button(egui::RichText::new(id).monospace())
                                .clicked()
                            {
                                selected = Some(id.to_owned());
                            }
                        } else {
                            ui.monospace(id);
                        }
                    });
                    match self.tab {
                        Tab::Changes => {
                            ui.small(format!(
                                "Earlier: {}  •  Later: {}",
                                path_label(before, id),
                                path_label(after, id)
                            ));
                        }
                        Tab::Earlier => {
                            ui.small(path_label(before, id));
                        }
                        Tab::Later => {
                            ui.small(path_label(after, id));
                        }
                        Tab::Formats
                        | Tab::Assertions
                        | Tab::Evidence
                        | Tab::Paths
                        | Tab::Workloads
                        | Tab::MembershipDecisions => {}
                    }
                }
            });
        if let Some(target) = selected {
            self.open_path(target);
        }
    }

    fn open_path(&mut self, target: String) {
        self.target_id = target;
        self.inspect_paths();
        self.tab = Tab::Paths;
    }

    fn show_workloads(&mut self, ui: &mut Ui) {
        if !self.workload_labels.is_empty() || !self.verified_labels.is_empty() {
            let previous = self.workload_evidence;
            egui::ComboBox::from_id_salt("workload_format_evidence")
                .selected_text(match previous {
                    Some(WorkloadFormatFilter::Declared(label)) => label.label().to_owned(),
                    Some(WorkloadFormatFilter::Verified(label)) => {
                        format!("Verified · {}", label.label())
                    }
                    Some(WorkloadFormatFilter::VerifiedSelection(selection)) => {
                        format!("Verified · {}", selection.label().label())
                    }
                    None => "Filter workload evidence".into(),
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut self.workload_evidence,
                        None,
                        "All recorded references",
                    );
                    for (title, labels, filter) in [
                        (
                            "Declared format labels",
                            &self.workload_labels,
                            WorkloadFormatFilter::Declared
                                as fn(FormatEvidence) -> WorkloadFormatFilter,
                        ),
                        (
                            "Verified format labels",
                            &self.verified_labels,
                            WorkloadFormatFilter::Verified,
                        ),
                    ] {
                        if !labels.is_empty() {
                            ui.small(title);
                            for &label in labels {
                                ui.selectable_value(
                                    &mut self.workload_evidence,
                                    FormatEvidence::from_label(label).map(filter),
                                    label,
                                );
                            }
                        }
                    }
                });
            let mut changed = self.workload_evidence != previous;
            if let Some(WorkloadFormatFilter::Verified(label)) = self.workload_evidence {
                changed |= super::verified_format_impact::show_second_label(
                    ui,
                    label.label(),
                    self.verified_labels.iter().copied(),
                    &mut self.second_verified_label,
                );
                changed |= ui
                    .checkbox(
                        &mut self.observed_by_effective_time,
                        "Only samples observed by each effective time",
                    )
                    .changed();
            }
            if changed {
                self.offset = 0;
                self.workloads = None;
            }
        }
        if self.workloads.is_none() {
            self.workloads = self.snapshot.as_ref().and_then(|snapshot| {
                let filter = match self.workload_evidence {
                    Some(WorkloadFormatFilter::Verified(label)) => {
                        Some(WorkloadFormatFilter::VerifiedSelection(
                            super::verified_format_impact::selection(
                                label.label(),
                                self.second_verified_label,
                                self.observed_by_effective_time,
                            )?,
                        ))
                    }
                    filter => filter,
                };
                WorkloadComparison::with_filter(snapshot, filter)
            });
        }
        let Some(comparison) = &self.workloads else {
            ui.label("Workload comparison unavailable");
            return;
        };
        if let Some(evidence) = comparison.verified_evidence() {
            for (label, coverage) in [("Earlier", evidence.before), ("Later", evidence.after)] {
                ui.small(format!(
                    "{label} · {} of {} observed · {} prefix only",
                    coverage.observed, coverage.members, coverage.prefix_only
                ));
                if let Some(delayed) = coverage.observed_after_effective_time {
                    ui.small(format!(
                        "{label} · {delayed} observed after the effective time"
                    ));
                }
            }
        }
        let Some(changes) = comparison.changes() else {
            ui.colored_label(Color32::GOLD, "Workload changes withheld");
            for (label, endpoint) in [
                ("Earlier", &comparison.before),
                ("Later", &comparison.after),
            ] {
                if endpoint.context.next_after.is_some() || endpoint.traversal_truncated {
                    ui.strong(label);
                    show_limits(
                        ui,
                        endpoint.context.next_after,
                        endpoint.traversal_truncated,
                    );
                }
            }
            return;
        };
        let rows: Vec<_> = changes
            .iter()
            .filter(|change| {
                change.workload_id.starts_with(&self.prefix)
                    || change
                        .workload_review
                        .is_some_and(|review| review.after.workload_id().starts_with(&self.prefix))
            })
            .collect();
        if rows.is_empty() {
            ui.label(
                if self.prefix.is_empty() && self.workload_evidence.is_none() {
                    "No recorded workload changes"
                } else {
                    "No matching workload changes"
                },
            );
            return;
        }
        page_controls(ui, &mut self.offset, rows.len());
        let mut workload = None;
        let mut assertion = None;
        let filtered = self.workload_evidence.is_some();
        egui::ScrollArea::vertical()
            .id_salt(("workload-versions", self.offset))
            .show(ui, |ui| {
                for change in rows.into_iter().skip(self.offset).take(ROWS) {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(match (change.kind, filtered) {
                            (WorkloadChangeKind::EarlierOnly, false) => {
                                "References recorded earlier only"
                            }
                            (WorkloadChangeKind::LaterOnly, false) => {
                                "References recorded later only"
                            }
                            (WorkloadChangeKind::EarlierOnly, true) => {
                                "Matching references earlier only"
                            }
                            (WorkloadChangeKind::LaterOnly, true) => {
                                "Matching references later only"
                            }
                            (WorkloadChangeKind::VersionsChanged, _) => {
                                "Referenced versions changed"
                            }
                            (WorkloadChangeKind::EvidenceChanged, false) => {
                                "Reference evidence changed"
                            }
                            (WorkloadChangeKind::EvidenceChanged, true) => {
                                "Supporting evidence changed"
                            }
                        });
                        if ui
                            .small_button(egui::RichText::new(&change.workload_id).monospace())
                            .clicked()
                        {
                            workload = Some(change.workload_id.clone());
                        }
                    });
                    if let Some(review) = change.workload_review {
                        ui.horizontal_wrapped(|ui| {
                            ui.small("Reviewed workload pair");
                            let later = review.after.workload_id();
                            if ui.small_button(&later).clicked() {
                                workload = Some(later);
                            }
                            ui.small(match review.object_location {
                                ReviewedObjectLocation::SameLocation => "Same recorded location",
                                ReviewedObjectLocation::DifferentLocation => {
                                    "Different recorded location"
                                }
                            });
                            ui.small(review.observed_at());
                        });
                    }
                    show_versions(ui, "Earlier", &change.before, filtered);
                    show_versions(ui, "Later", &change.after, filtered);
                    egui::CollapsingHeader::new("Supporting assertions")
                        .id_salt(&change.workload_id)
                        .show(ui, |ui| {
                            let before = show_workload_support(ui, "Earlier", &change.before);
                            let after = show_workload_support(ui, "Later", &change.after);
                            let explanation = show_reference_changes(ui, &change.reference_changes);
                            if let Some(id) = before.or(after).or(explanation) {
                                assertion = Some(id.to_owned());
                            }
                        });
                }
            });
        if let Some(workload) = workload {
            self.open_path(workload);
        }
        if let Some(id) = assertion {
            self.open_assertion(id);
        }
    }

    fn show_membership_decisions(&mut self, ui: &mut Ui) {
        let Some(section) = self
            .snapshot
            .as_ref()
            .and_then(ComparisonSnapshot::membership_decisions)
        else {
            return;
        };
        let Some(items) = &section.items else {
            ui.label("The membership pages are incomplete");
            return;
        };
        let rows: Vec<_> = items
            .iter()
            .filter_map(|item| {
                let id = occurrence_id(item.capture, item.ordinal);
                id.starts_with(&self.prefix).then_some((id, item))
            })
            .collect();
        if rows.is_empty() {
            ui.label(if self.prefix.is_empty() {
                "No one-sided memberships"
            } else {
                "No matching occurrences"
            });
            return;
        }
        page_controls(ui, &mut self.offset, rows.len());
        egui::ScrollArea::vertical()
            .id_salt(("identity-membership-decisions", self.offset))
            .show(ui, |ui| {
                for (id, decision) in rows.iter().skip(self.offset).take(ROWS) {
                    ui.separator();
                    ui.monospace(id);
                    show_outside_membership(ui, decision);
                }
            });
    }

    fn show_assertions(&mut self, ui: &mut Ui) {
        let Some(changes) = &self.result.assertion_changes else {
            return;
        };
        let rows: Vec<_> = changes
            .iter()
            .filter(|change| {
                change.from_id.starts_with(&self.prefix)
                    || change.to_id.starts_with(&self.prefix)
                    || change
                        .before
                        .iter()
                        .chain(&change.after)
                        .any(|support| support.relationship_id.starts_with(&self.prefix))
            })
            .collect();
        if rows.is_empty() {
            ui.label(if self.prefix.is_empty() {
                "No recorded assertion changes"
            } else {
                "No matching assertions"
            });
            return;
        }
        page_controls(ui, &mut self.offset, rows.len());
        let mut selected = None;
        let can_inspect = self.snapshot.is_some();
        egui::ScrollArea::vertical()
            .id_salt(("identity-assertions", self.offset))
            .show(ui, |ui| {
                for change in rows.into_iter().skip(self.offset).take(ROWS) {
                    ui.separator();
                    let label = match change.kind {
                        AssertionChangeKind::EarlierOnly => "Earlier only",
                        AssertionChangeKind::LaterOnly => "Later only",
                        AssertionChangeKind::SupportChanged => "Evidence changed",
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(label);
                        ui.monospace(&change.from_id);
                        ui.label(relation_label(change.relation));
                        ui.monospace(&change.to_id);
                    });
                    egui::CollapsingHeader::new(format!(
                        "Evidence · Earlier {} · Later {}",
                        change.before.len(),
                        change.after.len()
                    ))
                    .id_salt((change.relation as u8, &change.from_id, &change.to_id))
                    .show(ui, |ui| {
                        let earlier = show_support(ui, "Earlier", &change.before, can_inspect);
                        let later = show_support(ui, "Later", &change.after, can_inspect);
                        if let Some(id) = earlier.or(later) {
                            selected = Some(id.to_owned());
                        }
                    });
                }
            });
        if let Some(id) = selected {
            self.open_assertion(id);
        }
    }

    fn open_assertion(&mut self, id: String) {
        self.assertion_id = id;
        self.inspect();
        self.tab = Tab::Evidence;
    }

    fn inspect(&mut self) {
        self.inspection = self.snapshot.as_ref().and_then(|snapshot| {
            AssertionInspection::from_snapshot(snapshot, self.assertion_id.trim())
        });
        self.searched = true;
    }

    fn show_inspection(&mut self, ui: &mut Ui) {
        let (changed, submitted) = find_id(ui, &mut self.assertion_id, "Assertion ID");
        if changed {
            self.inspection = None;
            self.searched = false;
        }
        if submitted {
            self.inspect();
        }
        let Some(report) = &self.inspection else {
            if self.searched {
                ui.label("No matching assertion in the supplied impact paths");
            }
            return;
        };
        egui::ScrollArea::vertical()
            .id_salt(("assertion-inspection", &report.relationship_id))
            .show(ui, |ui| {
                show_endpoint(ui, "Earlier", &report.before);
                ui.separator();
                show_endpoint(ui, "Later", &report.after);
            });
    }

    fn inspect_paths(&mut self) {
        self.path = self
            .snapshot
            .as_ref()
            .and_then(|snapshot| PathInspection::from_snapshot(snapshot, self.target_id.trim()));
        self.path_searched = true;
    }

    fn show_paths(&mut self, ui: &mut Ui) {
        let (changed, submitted) = find_id(ui, &mut self.target_id, "Target node ID");
        if changed {
            self.path = None;
            self.path_searched = false;
        }
        if submitted {
            self.inspect_paths();
        }
        let Some(report) = &self.path else {
            if self.path_searched {
                ui.label("No path to this node in the supplied evidence");
            }
            return;
        };
        let selected = egui::ScrollArea::vertical()
            .id_salt(("dependency-paths", &report.target))
            .show(ui, |ui| {
                let earlier = show_path_endpoint(ui, "Earlier", &report.before);
                ui.separator();
                let later = show_path_endpoint(ui, "Later", &report.after);
                earlier.or(later)
            })
            .inner;
        if let Some(id) = selected {
            self.open_assertion(id);
        }
    }

    fn show_formats(&mut self, ui: &mut Ui) {
        let Some(formats) = &self.result.format_evidence else {
            return;
        };
        let Some(changes) = &formats.changes else {
            ui.colored_label(
                Color32::GOLD,
                "Comparison limit reached. Format changes withheld.",
            );
            return;
        };
        let rows: Vec<_> = changes
            .iter()
            .filter(|change| change.occurrence.starts_with(&self.prefix))
            .collect();
        if rows.is_empty() {
            ui.label(if self.prefix.is_empty() {
                "No recorded format changes"
            } else {
                "No matching format changes"
            });
            return;
        }
        page_controls(ui, &mut self.offset, rows.len());
        egui::ScrollArea::vertical()
            .id_salt(("identity-formats", self.offset))
            .show(ui, |ui| {
                for change in rows.into_iter().skip(self.offset).take(ROWS) {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(match change.kind {
                            FormatChangeKind::Declared => "Evidence declared",
                            FormatChangeKind::Updated => "Declaration updated",
                            FormatChangeKind::Withdrawn => "Evidence withdrawn",
                            FormatChangeKind::MembershipChanged => "Membership changed",
                            FormatChangeKind::MembershipEnded => "Earlier membership ended",
                        });
                        ui.monospace(&change.occurrence);
                    });
                    show_declaration(ui, "Earlier", change.before.as_ref());
                    show_declaration(ui, "Later", change.after.as_ref());
                }
            });
    }
}

fn find_id(ui: &mut Ui, id: &mut String, hint: &str) -> (bool, bool) {
    ui.horizontal(|ui| {
        let input = ui.add(
            egui::TextEdit::singleline(id)
                .hint_text(hint)
                .char_limit(128),
        );
        let enter = input.lost_focus() && ui.input(|events| events.key_pressed(egui::Key::Enter));
        let enabled = !id.trim().is_empty();
        let clicked = ui.add_enabled(enabled, egui::Button::new("Find")).clicked();
        (input.changed(), clicked || (enter && enabled))
    })
    .inner
}

fn show_versions(ui: &mut Ui, label: &str, evidence: &WorkloadVersions, filtered: bool) {
    ui.horizontal_wrapped(|ui| {
        ui.small(label);
        if evidence.versions.is_empty() {
            ui.small(if filtered {
                "No matching reference"
            } else {
                "No recorded reference"
            });
        }
        for version in &evidence.versions {
            ui.monospace(version);
        }
    });
}

fn show_workload_support<'a>(
    ui: &mut Ui,
    label: &str,
    evidence: &'a WorkloadVersions,
) -> Option<&'a str> {
    if evidence.references.is_empty() {
        return None;
    }
    ui.strong(label);
    let mut selected = None;
    for reference in &evidence.references {
        ui.horizontal_wrapped(|ui| {
            ui.monospace(&reference.version_id);
            ui.monospace(&reference.occurrence_id);
            if let Some(sequence) = reference.format_sequence {
                ui.small(format!("Format declaration {sequence}"));
            }
            for id in [&reference.reference_id, &reference.membership_id] {
                if ui
                    .small_button(egui::RichText::new(id).monospace())
                    .clicked()
                {
                    selected = Some(id.as_str());
                }
            }
        });
    }
    selected
}

fn relation_label(relation: Relation) -> &'static str {
    match relation {
        Relation::VersionOf => "is a version of",
        Relation::OccurrenceOf => "is an occurrence of",
        Relation::References => "references",
        _ => "relates to",
    }
}

fn show_outside_membership(ui: &mut Ui, decision: &OutsideMembership) {
    let side = match decision.absent_at {
        AbsentAt::Earlier => "Earlier date",
        AbsentAt::Later => "Later date",
    };
    ui.horizontal_wrapped(|ui| {
        ui.small(side);
        if let Some(receipt) = decision.receipt {
            if receipt.asset == 0 {
                ui.strong("Recorded withdrawal");
            } else {
                ui.strong(format!(
                    "Assigned to asset.{} · Version {}",
                    receipt.asset, receipt.version
                ));
            }
            ui.label(format!(
                "Event {} · Sequence {}",
                receipt.event, receipt.sequence
            ));
        } else {
            ui.label("No effective declaration");
        }
    });
    if let Some(receipt) = decision.receipt {
        ui.small(format!(
            "Effective {} · Recorded {}",
            receipt.effective_at(),
            receipt.recorded_at()
        ));
    }
}

fn show_reference_changes<'a>(
    ui: &mut Ui,
    changes: &'a [WorkloadReferenceChange],
) -> Option<&'a str> {
    let mut selected = None;
    for change in changes {
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.monospace(&change.occurrence_id);
            if let Some(boundary) = &change.boundary {
                let label = match boundary.kind {
                    ReferenceBoundaryKind::Began => "Reference began",
                    ReferenceBoundaryKind::Ended => "Reference ended",
                };
                ui.label(format!("{label} {}", boundary.effective_at));
            }
        });
        if let Some(membership) = &change.membership {
            ui.label(match membership.kind {
                MembershipChangeKind::Entered => "Occurrence recorded in later membership only",
                MembershipChangeKind::Left => "Occurrence recorded in earlier membership only",
                MembershipChangeKind::VersionChanged => "Occurrence version changed",
                MembershipChangeKind::EvidenceChanged => "Membership evidence changed",
            });
            for (label, record) in [
                ("Earlier", &membership.before),
                ("Later", &membership.after),
            ] {
                if let Some(record) = record {
                    ui.horizontal_wrapped(|ui| {
                        ui.small(label);
                        ui.monospace(&record.version_id);
                        if ui
                            .small_button(egui::RichText::new(&record.membership_id).monospace())
                            .clicked()
                        {
                            selected = Some(record.membership_id.as_str());
                        }
                    });
                }
            }
            if let Some(decision) = &membership.outside_membership {
                show_outside_membership(ui, decision);
            }
        }
        if let Some(format) = &change.format_evidence {
            ui.label("Format declaration changed");
            show_declaration(ui, "Earlier", format.before.as_ref());
            show_declaration(ui, "Later", format.after.as_ref());
        }
        if let Some(observation) = &change.verified_format {
            ui.small(format!(
                "Verified observation {} · {} · {}",
                observation.sequence,
                observation.sample.observed_at,
                if observation.sample.prefix_only {
                    "File prefix"
                } else {
                    "Whole sample"
                }
            ));
        }
        if let Some(endpoint) = change.verified_observed_after_effective_time {
            ui.small(match endpoint {
                AbsentAt::Earlier => "Sample observed after the earlier effective time",
                AbsentAt::Later => "Sample observed after the later effective time",
            });
        }
    }
    selected
}

fn show_support<'a>(
    ui: &mut Ui,
    label: &str,
    assertions: &'a [AssertionSupport],
    can_inspect: bool,
) -> Option<&'a str> {
    if assertions.is_empty() {
        return None;
    }
    ui.strong(label);
    let mut selected = None;
    for assertion in assertions {
        ui.horizontal_wrapped(|ui| {
            if can_inspect {
                if ui
                    .small_button(egui::RichText::new(&assertion.relationship_id).monospace())
                    .clicked()
                {
                    selected = Some(assertion.relationship_id.as_str());
                }
            } else {
                ui.monospace(&assertion.relationship_id);
            }
            ui.small(format!("{:?}", assertion.confidence));
        });
    }
    selected
}

fn show_endpoint(ui: &mut Ui, label: &str, endpoint: &AssertionEndpoint) {
    ui.horizontal_wrapped(|ui| {
        ui.heading(label);
        ui.label(endpoint.context.effective_at());
    });
    show_limits(
        ui,
        endpoint.context.next_after,
        endpoint.traversal_truncated,
    );
    let Some(evidence) = &endpoint.evidence else {
        ui.label("Assertion absent from the supplied impact paths");
        return;
    };
    let claim = &evidence.relationship;
    ui.horizontal_wrapped(|ui| {
        ui.monospace(&claim.from_id);
        ui.label(relation_label(claim.relation));
        ui.monospace(&claim.to_id);
        ui.strong(format!("{:?}", claim.confidence));
    });
    ui.label(format!("Observed {}", claim.observed_at));
    if let Some(from) = &claim.valid_from {
        ui.label(format!("Effective from {from}"));
    }
    if let Some(to) = &claim.valid_to {
        ui.label(format!("Effective until {to}"));
    }
    for observation in &evidence.observations {
        ui.horizontal_wrapped(|ui| {
            ui.monospace(&observation.id);
            ui.label(match observation.method {
                Method::Filename => "Filename profile",
                Method::UserDeclaration => "User declaration",
                _ => "Recorded observation",
            });
        });
        ui.small(format!(
            "{} · {}",
            observation.observed_at, observation.rule_id
        ));
    }
}

fn show_path_endpoint(ui: &mut Ui, label: &str, endpoint: &PathEndpoint) -> Option<String> {
    ui.horizontal_wrapped(|ui| {
        ui.heading(label);
        ui.label(endpoint.context.effective_at());
    });
    show_limits(
        ui,
        endpoint.context.next_after,
        endpoint.traversal_truncated,
    );
    let Some(path) = &endpoint.shortest else {
        ui.label("No path to this node in the supplied evidence");
        return None;
    };
    let label = if path.confirmed {
        "Shortest confirmed route"
    } else {
        "Shortest possible route"
    };
    let selected = show_route(ui, label, path);
    if let Some(confirmed) = endpoint
        .shortest_confirmed
        .as_ref()
        .filter(|_| !path.confirmed)
    {
        let alternate = show_route(ui, "Shortest confirmed route", confirmed);
        return selected.or(alternate);
    }
    selected
}

fn show_route(ui: &mut Ui, label: &str, path: &ImpactPath) -> Option<String> {
    ui.horizontal_wrapped(|ui| {
        ui.strong(label);
        ui.label(format!("{} hops", path.steps.len()));
    });
    let mut selected = None;
    for step in &path.steps {
        ui.horizontal_wrapped(|ui| {
            ui.monospace(&step.from_id);
            ui.label("→");
            ui.monospace(&step.to_id);
            match &step.link {
                Link::Assertion { relationship_id } => {
                    if ui
                        .small_button(egui::RichText::new(relationship_id).monospace())
                        .clicked()
                    {
                        selected = Some(relationship_id.clone());
                    }
                }
                Link::Structure { .. } => {
                    ui.small("Structural link");
                }
            }
        });
    }
    selected
}

fn show_limits(ui: &mut Ui, next_after: Option<i64>, traversal_truncated: bool) {
    if let Some(cursor) = next_after {
        ui.colored_label(
            Color32::GOLD,
            format!("Membership continues after sequence {cursor}"),
        );
    }
    if traversal_truncated {
        ui.colored_label(Color32::GOLD, "Impact traversal reached its limit");
    }
}

fn show_declaration(ui: &mut Ui, label: &str, declaration: Option<&FormatDeclaration>) {
    ui.horizontal_wrapped(|ui| {
        ui.small(label);
        let Some(declaration) = declaration else {
            ui.small("No effective declaration");
            return;
        };
        ui.small(format!("Sequence {}", declaration.sequence));
        ui.small(declaration.effective_at());
        if let Some(sample) = &declaration.sample {
            ui.small(format!("Rules v{}", sample.rule_version));
            if declaration.source_verification.is_some() {
                ui.small(super::VERIFIED_FORMAT_LABEL);
            }
            for observation in &sample.observations {
                ui.monospace(*observation);
            }
        } else {
            ui.small("Withdrawn");
        }
    });
}

fn page_controls(ui: &mut Ui, offset: &mut usize, len: usize) {
    if len <= ROWS {
        return;
    }
    ui.horizontal(|ui| {
        if ui
            .add_enabled(*offset > 0, egui::Button::new("Previous"))
            .clicked()
        {
            *offset -= ROWS;
        }
        if ui
            .add_enabled(*offset + ROWS < len, egui::Button::new("Next"))
            .clicked()
        {
            *offset += ROWS;
        }
        ui.label(format!(
            "{}–{} of {len}",
            *offset + 1,
            (*offset + ROWS).min(len)
        ));
    });
}
