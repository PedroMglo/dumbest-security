use super::{read_occurrence_history, review::capture, OccurrenceFormatReader, SqliteGraphCatalog};
use crate::{
    graph::{reviews::ordinal, GraphStoragePort as _},
    StorageError::{self, Corrupt, InvalidRecord},
};
use ds_domain::{
    file_objects::history::{Capture, Position},
    formats::{
        occurrence_review::transfer::{
            archive::{self, Cursor},
            history::{Entry, ExportRequest, ExportSelection, HistoryRequest, Page},
            paired::{Comparison, Endpoint, Pair, Query},
            Batch, Eligibility, Observation, ReadEligibility, BATCH_SIZE,
        },
        MAX_FORMAT_INPUT_BYTES,
    },
    snapshot::{Profile, Snapshot},
    RunId,
};
use rusqlite::params;

impl SqliteGraphCatalog {
    pub fn export_occurrence_eligibility(&self, run: &RunId) -> Result<Eligibility, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let scan = self.snapshot_record(run)?.ok_or(InvalidRecord)?;
        let mut stmt = tx
            .prepare(
                "SELECT l.ordinal,l.profile,c.ordinal IS NOT NULL,l.size_bytes<=?2
             FROM locations l
             LEFT JOIN file_object_changes c ON c.snapshot_id=l.snapshot_id AND c.ordinal=l.ordinal
             WHERE l.snapshot_id=?1 ORDER BY l.ordinal",
            )
            .map_err(|_| Corrupt)?;
        let mut rows = stmt
            .query(params![run.as_str(), MAX_FORMAT_INPUT_BYTES])
            .map_err(|_| Corrupt)?;
        let mut states = Vec::new();
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let ordinal: u32 = row.get(0).map_err(|_| Corrupt)?;
            let profile: String = row.get(1).map_err(|_| Corrupt)?;
            if ordinal as usize != states.len()
                || scan.profile_at(ordinal).ok_or(Corrupt)?
                    != Profile::parse(&profile).ok_or(Corrupt)?
            {
                return Err(Corrupt);
            }
            let tracked: bool = row.get(2).map_err(|_| Corrupt)?;
            let within_limit: bool = row.get(3).map_err(|_| Corrupt)?;
            states.push(match (tracked, within_limit) {
                (false, _) => ReadEligibility::Untracked,
                (true, true) => ReadEligibility::WholeFile,
                (true, false) => ReadEligibility::AboveReadLimit,
            });
        }
        Eligibility::new(scan, states).ok_or(Corrupt)
    }

    pub fn export_occurrence_formats(
        &self,
        run: &RunId,
        occurrences: &[String],
        through: Option<i64>,
    ) -> Result<Batch, StorageError> {
        if !(1..=BATCH_SIZE).contains(&occurrences.len()) {
            return Err(InvalidRecord);
        }
        let selections = occurrences
            .iter()
            .map(|occurrence| {
                ordinal(occurrence).map(|ordinal| ExportSelection {
                    ordinal,
                    source_sequence: None,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let request = ExportRequest::new(through, selections).ok_or(InvalidRecord)?;
        self.export_selected_occurrence_formats(run, &request)
    }

    pub fn export_selected_occurrence_formats(
        &self,
        run: &RunId,
        request: &ExportRequest,
    ) -> Result<Batch, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.occurrence_format_watermark(request.through())?;
        let (capture, _) = capture(&tx, run)?;
        let scan = self.snapshot_record(run)?.ok_or(InvalidRecord)?;
        let mut reader = self.occurrence_format_reader(through)?;
        let observations = request
            .selections()
            .iter()
            .map(|selection| {
                let endpoint = selected_endpoint(&mut reader, run, &capture, &scan, *selection)?;
                let evidence = endpoint.observation.ok_or(InvalidRecord)?;
                Ok(Observation {
                    ordinal: endpoint.position.ordinal,
                    source_sequence: evidence.source_sequence,
                    sample: evidence.sample,
                })
            })
            .collect::<Result<Vec<_>, StorageError>>()?;
        Batch::from_selected_observations(scan, observations).ok_or(InvalidRecord)
    }

    pub fn export_occurrence_format_page(
        &self,
        run: &RunId,
        request: archive::Request,
    ) -> Result<archive::Page, StorageError> {
        if !request.valid() {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.occurrence_format_watermark(request.through)?;
        let (capture, _) = capture(&tx, run)?;
        let scan = self.snapshot_record(run)?.ok_or(InvalidRecord)?;
        let mut reader = self.occurrence_format_reader(through)?;
        let (after_ordinal, after_sequence) = if let Some(after) = request.after {
            if scan.profile_at(after.ordinal).is_none()
                || reader
                    .observe_at(
                        run,
                        capture.sequence,
                        &capture.completed_at,
                        after.ordinal,
                        Some(after.source_sequence),
                    )?
                    .is_none()
            {
                return Err(InvalidRecord);
            }
            (i64::from(after.ordinal), after.source_sequence)
        } else {
            (-1, 0)
        };
        let mut stmt = tx
            .prepare(
                "SELECT ordinal,sequence FROM verified_occurrence_formats
             WHERE snapshot_id=?1 AND (ordinal,sequence)>(?2,?3) AND sequence<=?4
             ORDER BY ordinal,sequence LIMIT ?5",
            )
            .map_err(|_| Corrupt)?;
        let rows = stmt
            .query_map(
                params![
                    run.as_str(),
                    after_ordinal,
                    after_sequence,
                    through,
                    BATCH_SIZE + 1
                ],
                |row| {
                    Ok(Cursor {
                        ordinal: row.get(0)?,
                        source_sequence: row.get(1)?,
                    })
                },
            )
            .map_err(|_| Corrupt)?;
        let mut observations = Vec::new();
        for row in rows {
            let cursor = row.map_err(|_| Corrupt)?;
            let evidence = reader
                .observe_at(
                    run,
                    capture.sequence,
                    &capture.completed_at,
                    cursor.ordinal,
                    Some(cursor.source_sequence),
                )?
                .ok_or(Corrupt)?;
            observations.push(Observation {
                ordinal: cursor.ordinal,
                source_sequence: evidence.sequence,
                sample: evidence.sample,
            });
        }
        archive::Page::from_window(scan, through, request.after, observations).ok_or(Corrupt)
    }

    pub fn compare_occurrence_formats(&self, query: &Query) -> Result<Comparison, StorageError> {
        let [earlier, later] = query.runs();
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.occurrence_format_watermark(query.through())?;
        let (first, _) = capture(&tx, earlier)?;
        let (second, _) = capture(&tx, later)?;
        let earlier_scan = self.snapshot_record(earlier)?.ok_or(InvalidRecord)?;
        let later_scan = self.snapshot_record(later)?.ok_or(InvalidRecord)?;
        let mut reader = self.occurrence_format_reader(through)?;
        let pairs = query
            .pairs()
            .iter()
            .map(|selection| {
                Ok(Pair {
                    earlier: selected_endpoint(
                        &mut reader,
                        earlier,
                        &first,
                        &earlier_scan,
                        selection.earlier,
                    )?,
                    later: selected_endpoint(
                        &mut reader,
                        later,
                        &second,
                        &later_scan,
                        selection.later,
                    )?,
                })
            })
            .collect::<Result<Vec<_>, StorageError>>()?;
        let comparison = Comparison::new(first, second, through, query.credential_rule(), pairs)
            .ok_or(InvalidRecord)?;
        let Some(requested) = query.references() else {
            return Ok(comparison);
        };
        let references_through = self.workload_watermark(requested)?;
        let first = self.load_graph(earlier)?.ok_or(Corrupt)?;
        let second = self.load_graph(later)?.ok_or(Corrupt)?;
        comparison
            .with_workload_references(
                references_through,
                [
                    self.reference_receipt_at(earlier, references_through, &first)?,
                    self.reference_receipt_at(later, references_through, &second)?,
                ],
            )
            .ok_or(Corrupt)
    }

    pub fn occurrence_format_history(
        &self,
        run: &RunId,
        request: HistoryRequest,
    ) -> Result<Page, StorageError> {
        if !request.valid() {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.occurrence_format_watermark(request.through)?;
        let (capture, _) = capture(&tx, run)?;
        let scan = self.snapshot_record(run)?.ok_or(InvalidRecord)?;
        let profile = scan.profile_at(request.ordinal).ok_or(InvalidRecord)?;
        let entries =
            read_occurrence_history(&tx, run, request.ordinal, [request.after, through], false)?;
        let items = entries
            .into_iter()
            .map(|entry| Entry {
                sequence: entry.sequence,
                source_sequence: entry.sequence,
                sample: entry.sample,
            })
            .collect();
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
        .ok_or(Corrupt)
    }
}

fn selected_endpoint(
    reader: &mut OccurrenceFormatReader<'_>,
    run: &RunId,
    capture: &Capture,
    scan: &Snapshot,
    selection: ExportSelection,
) -> Result<Endpoint, StorageError> {
    let ordinal = selection.ordinal;
    let profile = scan.profile_at(ordinal).ok_or(InvalidRecord)?;
    let observation = reader.observe_at(
        run,
        capture.sequence,
        &capture.completed_at,
        ordinal,
        selection.source_sequence,
    )?;
    if observation.is_none() && selection.source_sequence.is_some() {
        return Err(InvalidRecord);
    }
    Ok(Endpoint {
        position: Position { ordinal, profile },
        observation: observation.map(|evidence| Entry {
            sequence: evidence.sequence,
            source_sequence: evidence.sequence,
            sample: evidence.sample,
        }),
    })
}
