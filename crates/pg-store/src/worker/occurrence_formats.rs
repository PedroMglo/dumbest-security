//! Persist and query explicit, redacted observations of scan occurrences.
use super::{number, Broker};
use ds_domain::{
    file_objects::history::{Capture, Position, VerifiedFormatObservation},
    formats::occurrence_review::{
        capture_impact::{comparison, set, Query, Snapshot, Target},
        transfer::{Batch, ImpactRequest, Observation},
    },
    snapshot::{Snapshot as ScanSnapshot, SnapshotReader},
    RunId,
};
use std::collections::{BTreeMap, BTreeSet};
use tokio_postgres::Row;

mod history;
mod paired;
mod recorded_file_history;
mod review;

pub(super) const ELIGIBILITY_TABLE: crate::database_policy::Table = (
    "occurrence_eligibility_v1",
    "eligibility",
    Some(("ds_private.occurrence_eligibility_v1", "ds_private.scan_v1")),
);

pub(super) const WATERMARK: &str =
    "SELECT coalesce(max(sequence),0) FROM ds_private.occurrence_format_v1";
const BOTH_WATERMARKS: &str = "SELECT
    (SELECT coalesce(max(sequence),0) FROM ds_private.occurrence_format_v1),
    (SELECT coalesce(max(sequence),0) FROM ds_private.workload_receipt_v1)";
const EXISTING: &str = "SELECT source_sequence,sequence,ordinal,
    CASE WHEN octet_length(sample) BETWEEN 1 AND 2048 THEN sample END
    FROM ds_private.occurrence_format_v1 WHERE run_id=$1 AND source_sequence=ANY($2::bigint[])";
const INSERT: &str = "INSERT INTO ds_private.occurrence_format_v1
    (run_id,sequence,ordinal,source_sequence,sample)
    SELECT $1, v.* FROM unnest($2::bigint[], $3::bigint[], $4::bigint[], $5::bytea[]) AS v";
const VISIBLE: &str = "SELECT p.ordinal, v.sequence, v.source_sequence,
    CASE WHEN octet_length(v.sample) BETWEEN 1 AND 2048 THEN v.sample END,
    p.run_id
    FROM unnest($1::bigint[], $2::bigint[]) WITH ORDINALITY AS p(run_id,ordinal,position)
    LEFT JOIN LATERAL (
        SELECT o.sequence,o.source_sequence,o.sample FROM ds_private.occurrence_format_v1 o
        WHERE o.run_id=p.run_id AND o.ordinal=p.ordinal AND o.sequence<=$3
        ORDER BY o.source_sequence DESC LIMIT 1
    ) v ON true ORDER BY p.position";

struct ArchivedObservation {
    sequence: i64,
    source: Observation,
}

#[derive(Clone, Copy)]
struct ImpactCutoffs {
    observations: i64,
    references: i64,
}

impl ArchivedObservation {
    fn project(self, capture: i64) -> VerifiedFormatObservation {
        VerifiedFormatObservation {
            sequence: self.sequence,
            capture,
            ordinal: self.source.ordinal,
            sample: self.source.sample,
        }
    }
}

fn read_archived(
    row: &Row,
    scan: &ScanSnapshot,
    through: i64,
) -> Option<Option<ArchivedObservation>> {
    let ordinal = u32::try_from(row.try_get::<_, i64>(0).ok()?).ok()?;
    let sequence: Option<i64> = row.try_get(1).ok()?;
    let source: Option<i64> = row.try_get(2).ok()?;
    let bytes: Option<&[u8]> = row.try_get(3).ok()?;
    match (sequence, source, bytes) {
        (Some(sequence), Some(source), Some(bytes)) if (1..=through).contains(&sequence) => {
            let source = Observation::from_stored(scan, ordinal, source, bytes)?;
            Some(Some(ArchivedObservation { sequence, source }))
        }
        (None, None, None) => Some(None),
        _ => None,
    }
}

pub(super) fn read_verified_occurrence(
    row: &Row,
    scan: &ScanSnapshot,
    capture: i64,
    through: i64,
) -> Option<Option<VerifiedFormatObservation>> {
    Some(read_archived(row, scan, through)?.map(|evidence| evidence.project(capture)))
}

impl Broker<'_> {
    pub(super) fn put_occurrence_formats(
        &mut self,
        run: &RunId,
        batch: &Batch,
    ) -> Option<Vec<i64>> {
        self.put_occurrence_observations(run, batch.scan(), batch.observations())
    }

    pub(super) fn put_occurrence_observations(
        &mut self,
        run: &RunId,
        source_scan: &ScanSnapshot,
        observations: &[Observation],
    ) -> Option<Vec<i64>> {
        let scan = self.read_snapshot(run).ok()??;
        if &scan != source_scan {
            return None;
        }
        if observations.is_empty() {
            return Some(Vec::new());
        }
        let run = number(run)?;
        // Publish sequences in commit order, including across simultaneous captures.
        self.rt
            .block_on(
                self.tx
                    .query_one("SELECT pg_advisory_xact_lock(1146308401, 4)", &[]),
            )
            .ok()?;
        let mut last: i64 = self
            .rt
            .block_on(self.tx.query_one(WATERMARK, &[]))
            .ok()?
            .try_get(0)
            .ok()?;
        if last < 0 {
            return None;
        }
        let sources: Vec<_> = observations
            .iter()
            .map(|observation| observation.source_sequence)
            .collect();
        let rows = self
            .rt
            .block_on(self.tx.query(EXISTING, &[&run, &sources]))
            .ok()?;
        let mut existing = BTreeMap::new();
        for row in &rows {
            let source: i64 = row.try_get(0).ok()?;
            let sequence: i64 = row.try_get(1).ok()?;
            if !(1..=last).contains(&sequence) || existing.insert(source, row).is_some() {
                return None;
            }
        }
        let (mut sequences, mut ordinals, mut pending_sources, mut samples) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut result = Vec::with_capacity(observations.len());
        for observation in observations {
            let ordinal = i64::from(observation.ordinal);
            let bytes = observation.sample_bytes()?;
            if let Some(row) = existing.remove(&observation.source_sequence) {
                if row.try_get::<_, i64>(2).ok()? != ordinal
                    || row.try_get::<_, &[u8]>(3).ok()? != bytes
                {
                    return None;
                }
                result.push(row.try_get(1).ok()?);
            } else {
                last = last.checked_add(1)?;
                sequences.push(last);
                ordinals.push(ordinal);
                pending_sources.push(observation.source_sequence);
                samples.push(bytes);
                result.push(last);
            }
        }
        if !existing.is_empty() {
            return None;
        }
        if !sequences.is_empty() {
            let inserted = self
                .rt
                .block_on(self.tx.execute(
                    INSERT,
                    &[&run, &sequences, &ordinals, &pending_sources, &samples],
                ))
                .ok()?;
            if inserted != sequences.len() as u64 {
                return None;
            }
        }
        Some(result)
    }

    pub(super) fn capture_format_impact(
        &mut self,
        run: &RunId,
        request: ImpactRequest,
    ) -> Option<Snapshot> {
        let scan = self.read_snapshot(run).ok()??;
        let cutoffs = self.impact_cutoffs(request.through, request.references_through)?;
        self.impact_snapshot(number(run)?, scan, request.query, cutoffs)
    }

    pub(super) fn capture_format_impact_set(
        &mut self,
        request: set::Request,
    ) -> Option<set::Output> {
        let impact = request.impact;
        let cutoffs = self.impact_cutoffs(impact.through, impact.references_through)?;
        let mut result = set::Builder::new(
            impact.query,
            cutoffs.observations,
            cutoffs.references,
            request.snapshot,
        );
        for run in request.runs {
            let scan = self.read_snapshot(&run).ok()??;
            let snapshot = self.impact_snapshot(number(&run)?, scan, impact.query, cutoffs)?;
            result.add_capture(snapshot)?;
        }
        result.finish()
    }

    pub(super) fn compare_capture_format_impact(
        &mut self,
        request: &comparison::Request,
    ) -> Option<comparison::Comparison> {
        let (earlier_run, earlier_query) = &request.earlier;
        let (later_run, later_query) = &request.later;
        // Confirm both immutable scans before pinning the two shared journal prefixes.
        let earlier_scan = self.read_snapshot(earlier_run).ok()??;
        let later_scan = self.read_snapshot(later_run).ok()??;
        let cutoffs = self.impact_cutoffs(request.through, request.references_through)?;
        let earlier =
            self.impact_snapshot(number(earlier_run)?, earlier_scan, *earlier_query, cutoffs)?;
        let later = self.impact_snapshot(number(later_run)?, later_scan, *later_query, cutoffs)?;
        comparison::Comparison::new(earlier, later, request.alignment.clone())
    }

    fn impact_cutoffs(
        &self,
        observations: Option<i64>,
        references: Option<i64>,
    ) -> Option<ImpactCutoffs> {
        // Both journals assign increasing sequences in commit order.
        let row = self
            .rt
            .block_on(self.tx.query_one(BOTH_WATERMARKS, &[]))
            .ok()?;
        Some(ImpactCutoffs {
            observations: cutoff(row.try_get(0).ok()?, observations)?,
            references: cutoff(row.try_get(1).ok()?, references)?,
        })
    }

    fn impact_snapshot(
        &self,
        run: i64,
        scan: ScanSnapshot,
        query: Query,
        cutoffs: ImpactCutoffs,
    ) -> Option<Snapshot> {
        let capture = scan_capture(run, &scan)?;
        let receipt = self.visible_reference_receipt(
            u32::try_from(run).ok()?,
            cutoffs.references,
            scan.clone(),
        )?;
        let Some(receipt) = receipt else {
            return Snapshot::new(
                capture,
                query,
                cutoffs.observations,
                cutoffs.references,
                None,
                Vec::new(),
            );
        };
        let ordinals = receipt
            .declarations
            .iter()
            .map(|reference| i64::from(reference.occurrence()))
            .collect::<BTreeSet<_>>();
        let mut targets = ordinals
            .into_iter()
            .map(|ordinal| {
                let ordinal = u32::try_from(ordinal).ok()?;
                let profile = scan.profile_at(ordinal)?;
                Some(Target {
                    position: Position { ordinal, profile },
                    observation: None,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let selected = |target: &Target| query.matches_profile(target.position.profile);
        let ordinals: Vec<_> = targets
            .iter()
            .filter(|target| selected(target))
            .map(|target| i64::from(target.position.ordinal))
            .collect();
        let observations =
            self.visible_occurrence_formats(run, &scan, &ordinals, cutoffs.observations)?;
        for (target, observation) in targets
            .iter_mut()
            .filter(|target| selected(target))
            .zip(observations)
        {
            target.observation = observation.map(|evidence| evidence.project(run));
        }
        Snapshot::new(
            capture,
            query,
            cutoffs.observations,
            cutoffs.references,
            Some(receipt),
            targets,
        )
    }

    fn visible_occurrence_formats(
        &self,
        run: i64,
        scan: &ScanSnapshot,
        ordinals: &[i64],
        through: i64,
    ) -> Option<Vec<Option<ArchivedObservation>>> {
        self.visible_occurrence_rows(&vec![run; ordinals.len()], ordinals, through)?
            .iter()
            .map(|row| read_archived(row, scan, through))
            .collect()
    }

    pub(super) fn visible_identity_format_rows(
        &self,
        members: &[(u32, u32)],
        through: i64,
    ) -> Option<BTreeMap<(u32, u32), Row>> {
        let (runs, ordinals): (Vec<_>, Vec<_>) = members
            .iter()
            .map(|&(run, ordinal)| (i64::from(run), i64::from(ordinal)))
            .unzip();
        let rows = self.visible_occurrence_rows(&runs, &ordinals, through)?;
        let observations: BTreeMap<_, _> = members.iter().copied().zip(rows).collect();
        (observations.len() == members.len()).then_some(observations)
    }

    fn visible_occurrence_rows(
        &self,
        runs: &[i64],
        ordinals: &[i64],
        through: i64,
    ) -> Option<Vec<Row>> {
        if ordinals.is_empty() {
            return Some(Vec::new());
        }
        let rows = self
            .rt
            .block_on(self.tx.query(VISIBLE, &[&runs, &ordinals, &through]))
            .ok()?;
        if rows.len() != ordinals.len() || rows.len() != runs.len() {
            return None;
        }
        for ((row, &ordinal), &run) in rows.iter().zip(ordinals).zip(runs) {
            if row.try_get::<_, i64>(0).ok()? != ordinal || row.try_get::<_, i64>(4).ok()? != run {
                return None;
            }
        }
        Some(rows)
    }
}

fn scan_capture(run: i64, scan: &ScanSnapshot) -> Option<Capture> {
    let summary = scan.summary();
    Some(Capture {
        sequence: run,
        completed_at: scan.capture_run().completed_at?,
        complete: summary.complete_within_requested_scope,
        profile_registry_version: summary.profile_registry_version,
        candidates: summary.unique_candidates.try_into().ok()?,
    })
}

fn cutoff(last: i64, requested: Option<i64>) -> Option<i64> {
    let through = requested.unwrap_or(last);
    (0..=last).contains(&through).then_some(through)
}
