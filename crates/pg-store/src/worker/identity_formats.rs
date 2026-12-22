//! Append declarations and resolve the redacted samples in one identity page.
use super::{Broker, FORMAT_SQL};
use ds_domain::{
    formats::FormatSnapshot,
    identity_lineage::{
        journal::{
            formats::{Command, FormatJournal, Source},
            RecordedEvent,
        },
        snapshot::FormatDeclaration,
    },
    RunId,
};
use tokio_postgres::Row;

pub(super) const WATERMARK: &str =
    "SELECT coalesce(max(sequence),0) FROM ds_private.identity_format_evidence_v1";
const INSERT: &str = "INSERT INTO ds_private.identity_format_evidence_v1
    (sequence,event_id,prior,effective_ns,format_run_id,sample_position) VALUES ($1,$2,$3,$4,$5,$6)";
const RETRY: &str = "SELECT sequence,effective_ns,format_run_id,sample_position
    FROM ds_private.identity_format_evidence_v1 WHERE event_id=$1 AND prior IS NOT DISTINCT FROM $2";
const HEAD: &str = "SELECT coalesce(max(sequence),0)
    FROM ds_private.identity_format_evidence_v1 WHERE event_id=$1";
const VISIBLE: &str = "SELECT m.membership_sequence, d.sequence, d.effective_ns,
    d.format_run_id, d.sample_position, d.prior,
    (SELECT p.sequence FROM ds_private.identity_format_evidence_v1 p
     WHERE p.event_id=m.event_id AND p.sequence<d.sequence ORDER BY p.sequence DESC LIMIT 1),
    CASE WHEN octet_length(f.snapshot) BETWEEN 1 AND 4096 THEN f.snapshot END
    FROM unnest($1::bigint[], $2::bigint[]) AS m(event_id,membership_sequence)
    JOIN LATERAL (
        SELECT e.sequence,e.effective_ns,e.format_run_id,e.sample_position,e.prior
        FROM ds_private.identity_format_evidence_v1 e
        WHERE e.event_id=m.event_id AND e.sequence<=$3 AND e.effective_ns<=$4
        ORDER BY e.sequence DESC LIMIT 1
    ) d ON true
    LEFT JOIN ds_private.format_v1 f ON f.run_id=d.format_run_id
    ORDER BY m.membership_sequence";

fn read_source(row: &Row, run: usize, position: usize) -> Option<Option<Source>> {
    let run: Option<i64> = row.try_get(run).ok()?;
    let position: Option<i64> = row.try_get(position).ok()?;
    match (run, position) {
        (None, None) => Some(None),
        (Some(run), Some(position)) if run > 0 => Some(Some(Source {
            run: u32::try_from(run).ok()?,
            position: u8::try_from(position).ok()?,
        })),
        _ => None,
    }
}

impl FormatJournal for Broker<'_> {
    fn declare_format(&mut self, command: Command) -> Result<i64, ()> {
        self.append_format(command).ok_or(())
    }
}

impl Broker<'_> {
    fn append_format(&self, command: Command) -> Option<i64> {
        if !command.valid() {
            return None;
        }
        let parent = self.identity_event(command.event)?;
        let event = parent.declaration;
        if event.asset == 0
            || command.effective_ns < event.effective_ns
            || self
                .occurrence_incomplete(event.run, event.ordinal)
                .is_none()
        {
            return None;
        }
        if let Some(source) = command.source {
            let run = RunId::parse(&source.run.to_string())?;
            let report = self
                .read_report(&FORMAT_SQL, &run, FormatSnapshot::decode_stored)
                .ok()??;
            source.sample(&report, command.effective_ns)?;
        }
        // Keep the published prefix stable across concurrent writers.
        self.rt
            .block_on(
                self.tx
                    .query_one("SELECT pg_advisory_xact_lock(1146308401, 3)", &[]),
            )
            .ok()?;
        let id = i64::from(command.event);
        let prior = (command.prior > 0).then_some(command.prior);
        if let Some(row) = self
            .rt
            .block_on(self.tx.query_opt(RETRY, &[&id, &prior]))
            .ok()?
        {
            let sequence: i64 = row.try_get(0).ok()?;
            let effective_ns: i64 = row.try_get(1).ok()?;
            let source = read_source(&row, 2, 3)?;
            return (sequence > command.prior
                && command.effective_ns == effective_ns
                && command.source == source)
                .then_some(sequence);
        }
        let head: i64 = self
            .rt
            .block_on(self.tx.query_one(HEAD, &[&id]))
            .ok()?
            .try_get(0)
            .ok()?;
        if head != command.prior {
            return None;
        }
        let last: i64 = self
            .rt
            .block_on(self.tx.query_one(WATERMARK, &[]))
            .ok()?
            .try_get(0)
            .ok()?;
        let sequence = last.checked_add(1)?;
        if sequence <= head {
            return None;
        }
        let run = command.source.map(|source| i64::from(source.run));
        let position = command.source.map(|source| i64::from(source.position));
        let inserted = self
            .rt
            .block_on(self.tx.execute(
                INSERT,
                &[
                    &sequence,
                    &id,
                    &prior,
                    &command.effective_ns,
                    &run,
                    &position,
                ],
            ))
            .ok()?;
        (inserted == 1).then_some(sequence)
    }

    pub(super) fn visible_formats(
        &self,
        members: &[RecordedEvent],
        through: i64,
        effective_ns: i64,
    ) -> Option<Vec<FormatDeclaration>> {
        if members.is_empty() || through == 0 {
            return Some(Vec::new());
        }
        let (events, sequences): (Vec<_>, Vec<_>) = members
            .iter()
            .map(|member| (i64::from(member.declaration.event), member.sequence))
            .unzip();
        let rows = self
            .rt
            .block_on(
                self.tx
                    .query(VISIBLE, &[&events, &sequences, &through, &effective_ns]),
            )
            .ok()?;
        if rows.len() > members.len() {
            return None;
        }
        rows.iter()
            .map(|row| {
                let sequence: i64 = row.try_get(1).ok()?;
                let effective_ns: i64 = row.try_get(2).ok()?;
                let prior: Option<i64> = row.try_get(5).ok()?;
                let previous: Option<i64> = row.try_get(6).ok()?;
                let source = read_source(row, 3, 4)?;
                if prior != previous || (prior.is_none() && source.is_none()) {
                    return None;
                }
                let sample = if let Some(source) = source {
                    let report = FormatSnapshot::decode_stored(row.try_get(7).ok()?)?;
                    Some(source.sample(&report, effective_ns)?)
                } else {
                    None
                };
                Some(FormatDeclaration {
                    membership_sequence: row.try_get(0).ok()?,
                    sequence,
                    effective_ns,
                    sample,
                    source_verification: None,
                })
            })
            .collect()
    }
}
