//! Read and transfer observations at a pinned import cutoff.
use super::{cutoff, number, read_archived, scan_capture, ArchivedObservation, Broker, WATERMARK};
use ds_domain::{
    file_objects::history::Position,
    formats::occurrence_review::transfer::{
        history::{Entry, ExportRequest, HistoryRequest, Page, PAGE_SIZE},
        Batch,
    },
    snapshot::{Snapshot, SnapshotReader},
    RunId,
};
use std::collections::BTreeMap;

const HISTORY: &str = "SELECT ordinal,sequence,source_sequence,
    CASE WHEN octet_length(sample) BETWEEN 1 AND 2048 THEN sample END
    FROM ds_private.occurrence_format_v1
    WHERE run_id=$1 AND ordinal=$2 AND sequence<=$3 AND source_sequence>$4
    ORDER BY source_sequence LIMIT $5";
const EXACT: &str = "SELECT ordinal,sequence,source_sequence,
    CASE WHEN octet_length(sample) BETWEEN 1 AND 2048 THEN sample END
    FROM ds_private.occurrence_format_v1
    WHERE run_id=$1 AND sequence<=$2 AND source_sequence=ANY($3::bigint[])";

impl Broker<'_> {
    pub(super) fn occurrence_format_cutoff(&self, through: Option<i64>) -> Option<i64> {
        let last = self
            .rt
            .block_on(self.tx.query_one(WATERMARK, &[]))
            .ok()?
            .try_get(0)
            .ok()?;
        cutoff(last, through)
    }

    pub(in crate::worker) fn occurrence_format_history(
        &mut self,
        run: &RunId,
        request: HistoryRequest,
    ) -> Option<Page> {
        if !request.valid() {
            return None;
        }
        let through = self.occurrence_format_cutoff(request.through)?;
        let scan = self.read_snapshot(run).ok()??;
        let run = number(run)?;
        let capture = scan_capture(run, &scan)?;
        let profile = scan.profile_at(request.ordinal)?;
        let rows = self
            .rt
            .block_on(self.tx.query(
                HISTORY,
                &[
                    &run,
                    &i64::from(request.ordinal),
                    &through,
                    &request.after,
                    &((PAGE_SIZE + 1) as i64),
                ],
            ))
            .ok()?;
        let items = rows
            .iter()
            .map(|row| {
                let archived = read_archived(row, &scan, through)??;
                if archived.source.ordinal != request.ordinal {
                    return None;
                }
                Some(Entry {
                    sequence: archived.sequence,
                    source_sequence: archived.source.source_sequence,
                    sample: archived.source.sample,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Page::from_window(
            capture,
            Position {
                ordinal: request.ordinal,
                profile,
            },
            through,
            request.after,
            items,
        )
    }

    pub(in crate::worker) fn export_occurrence_formats(
        &mut self,
        run: &RunId,
        request: &ExportRequest,
    ) -> Option<Batch> {
        let through = self.occurrence_format_cutoff(request.through())?;
        let scan = self.read_snapshot(run).ok()??;
        let run = number(run)?;
        let observations = self
            .read_selected_occurrence_formats(run, &scan, request, through)?
            .into_iter()
            .map(|observation| Some(observation?.source))
            .collect::<Option<Vec<_>>>()?;
        Batch::from_selected_observations(scan, observations)
    }

    pub(super) fn read_selected_occurrence_formats(
        &self,
        run: i64,
        scan: &Snapshot,
        request: &ExportRequest,
        through: i64,
    ) -> Option<Vec<Option<ArchivedObservation>>> {
        let mut sources = Vec::new();
        let mut ordinals = Vec::new();
        for selection in request.selections() {
            scan.profile_at(selection.ordinal)?;
            if let Some(source) = selection.source_sequence {
                sources.push(source);
            } else {
                ordinals.push(i64::from(selection.ordinal));
            }
        }

        let mut exact = BTreeMap::new();
        if !sources.is_empty() {
            let rows = self
                .rt
                .block_on(self.tx.query(EXACT, &[&run, &through, &sources]))
                .ok()?;
            if rows.len() != sources.len() {
                return None;
            }
            for row in &rows {
                let archived = read_archived(row, scan, through)??;
                if exact
                    .insert(archived.source.source_sequence, archived)
                    .is_some()
                {
                    return None;
                }
            }
        }
        let mut latest = self
            .visible_occurrence_formats(run, scan, &ordinals, through)?
            .into_iter();
        request
            .selections()
            .iter()
            .map(|selection| {
                let source = match selection.source_sequence {
                    Some(sequence) => Some(exact.remove(&sequence)?),
                    None => latest.next()?,
                };
                source
                    .as_ref()
                    .is_none_or(|archived| selection.ordinal == archived.source.ordinal)
                    .then_some(source)
            })
            .collect()
    }
}
