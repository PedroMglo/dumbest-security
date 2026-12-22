//! Read all declared targets and their verified observations at pinned cutoffs.
use super::{review::capture, SqliteGraphCatalog};
use crate::{
    graph::GraphStoragePort,
    StorageError::{self, Corrupt, InvalidRecord, Unavailable},
};
use ds_domain::{
    file_objects::history::Position,
    formats::occurrence_review::capture_impact::{comparison, set, Query, Snapshot, Target},
    scan_lineage::ReferenceReceipt,
    RunId,
};
use rusqlite::Transaction;
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Default, Serialize)]
pub struct CaptureImpactCounts {
    pub affected_captures: usize,
    #[serde(skip)]
    pub affected_indices: Vec<usize>,
    pub workload_matches: usize,
    pub captures_without_references: usize,
    pub referenced_occurrences: usize,
    pub referenced_unobserved: usize,
    pub referenced_observed_after_known_at: usize,
}

pub struct CaptureImpactPageCounts {
    pub through: i64,
    pub references_through: i64,
    pub pages: Vec<CaptureImpactCounts>,
}

impl SqliteGraphCatalog {
    pub fn capture_format_impact(
        &self,
        run: &RunId,
        query: Query,
        through: Option<i64>,
        references_through: Option<i64>,
    ) -> Result<Snapshot, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.occurrence_format_watermark(through)?;
        let references_through = self.workload_watermark(references_through)?;
        self.impact_snapshot(&tx, run, query, through, references_through)
    }

    pub fn capture_format_impact_set(
        &self,
        runs: &[RunId],
        query: Query,
        through: Option<i64>,
        references_through: Option<i64>,
        export: bool,
    ) -> Result<set::Output, StorageError> {
        if !(2..=set::MAX_CAPTURES).contains(&runs.len())
            || runs
                .iter()
                .map(RunId::as_str)
                .collect::<BTreeSet<_>>()
                .len()
                != runs.len()
        {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.occurrence_format_watermark(through)?;
        let references_through = self.workload_watermark(references_through)?;
        let mut result = set::Builder::new(query, through, references_through, export);
        for run in runs {
            let snapshot = self.impact_snapshot(&tx, run, query, through, references_through)?;
            result.add_capture(snapshot).ok_or(InvalidRecord)?;
        }
        result.finish().ok_or(InvalidRecord)
    }

    /// Summarize selected captures page by page at one catalog read snapshot.
    pub fn capture_format_impact_counts(
        &self,
        pages: &[Vec<RunId>],
        query: Query,
        through: Option<i64>,
        references_through: Option<i64>,
        cancelled: impl Fn() -> bool,
    ) -> Result<CaptureImpactPageCounts, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.occurrence_format_watermark(through)?;
        let references_through = self.workload_watermark(references_through)?;
        let mut seen = BTreeSet::new();
        let pages = pages
            .iter()
            .map(|runs| {
                if runs.len() > set::MAX_CAPTURES {
                    return Err(InvalidRecord);
                }
                let mut counts = CaptureImpactCounts::default();
                for (index, run) in runs.iter().enumerate() {
                    if cancelled() {
                        return Err(Unavailable);
                    }
                    if !seen.insert(run.as_str()) {
                        return Err(InvalidRecord);
                    }
                    let snapshot =
                        self.impact_snapshot(&tx, run, query, through, references_through)?;
                    let report = snapshot.report().ok_or(Corrupt)?;
                    if !report.workloads.is_empty() {
                        counts.affected_indices.push(index);
                    }
                    counts.workload_matches += report.workloads.len();
                    counts.captures_without_references +=
                        usize::from(report.reference_coverage.receipt.is_none());
                    counts.referenced_occurrences += report.referenced_occurrences;
                    counts.referenced_unobserved += report.referenced_unobserved;
                    counts.referenced_observed_after_known_at +=
                        report.referenced_observed_after_known_at;
                }
                counts.affected_captures = counts.affected_indices.len();
                Ok(counts)
            })
            .collect::<Result<_, _>>()?;
        Ok(CaptureImpactPageCounts {
            through,
            references_through,
            pages,
        })
    }

    pub fn compare_capture_format_impact(
        &self,
        request: comparison::Request,
    ) -> Result<comparison::Comparison, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.occurrence_format_watermark(request.through)?;
        let references_through = self.workload_watermark(request.references_through)?;
        let (earlier_run, earlier_query) = request.earlier;
        let (later_run, later_query) = request.later;
        let earlier = self.impact_snapshot(
            &tx,
            &earlier_run,
            earlier_query,
            through,
            references_through,
        )?;
        let later =
            self.impact_snapshot(&tx, &later_run, later_query, through, references_through)?;
        comparison::Comparison::new(earlier, later, request.alignment).ok_or(InvalidRecord)
    }

    fn impact_snapshot(
        &self,
        tx: &Transaction<'_>,
        run: &RunId,
        query: Query,
        through: i64,
        references_through: i64,
    ) -> Result<Snapshot, StorageError> {
        let (capture, _) = capture(tx, run)?;
        let saved = self.load_graph(run)?.ok_or(Corrupt)?;
        let Some((sequence, lineage)) = self.lineage_receipt_at(run, references_through, &saved)?
        else {
            return Snapshot::new(
                capture,
                query,
                through,
                references_through,
                None,
                Vec::new(),
            )
            .ok_or(InvalidRecord);
        };
        let positions: BTreeSet<_> = lineage
            .references()
            .iter()
            .map(|reference| reference.occurrence())
            .collect();
        let mut reader = self.occurrence_format_reader(through)?;
        let targets = positions
            .into_iter()
            .map(|ordinal| {
                let ordinal = u32::from(ordinal);
                let profile = lineage.scan().profile_at(ordinal).ok_or(Corrupt)?;
                let position = Position { ordinal, profile };
                let observation = if query.matches_profile(profile) {
                    reader.observe(run, &capture, position)?
                } else {
                    None
                };
                Ok(Target {
                    position,
                    observation,
                })
            })
            .collect::<Result<Vec<_>, StorageError>>()?;
        let receipt = ReferenceReceipt {
            sequence,
            declarations: lineage.into_references(),
        };
        Snapshot::new(
            capture,
            query,
            through,
            references_through,
            Some(receipt),
            targets,
        )
        .ok_or(InvalidRecord)
    }
}
