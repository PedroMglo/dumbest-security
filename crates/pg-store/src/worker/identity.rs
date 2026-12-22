//! Append and replay the PostgreSQL journal without loading source files.
use super::{
    identity_formats, occurrence_formats, references, scan_from_row, Broker, READ_SCAN, REUSE_SQL,
};
use ds_domain::{
    credential_reuse::{
        review::{Binding, Request as ReuseReviewRequest, Review as ReuseReview},
        ReuseSnapshot,
    },
    identity_lineage::{
        journal::{
            asset_history, asset_timeline,
            audit::{self, AuditJournal},
            capture_comparison::{
                self, Comparison as CaptureComparison, Example, Memberships, EXAMPLE_LIMIT,
                PAGE_SIZE,
            },
            Decision, DecisionQuery, Event, History, HistoryQuery, Journal, Query, RecordedEvent,
            HISTORY_PAGE_SIZE,
        },
        snapshot::{Context, FormatDeclarations, IdentitySnapshot, VerifiedOccurrences},
        Capture, CaptureReferences, Member, MAX_MEMBERS, MAX_REFERENCED_MEMBERS,
    },
    snapshot::Snapshot,
    RunId,
};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_postgres::Row;

const WATERMARK: &str = "SELECT coalesce(max(sequence),0) FROM ds_private.identity_event_v1";
macro_rules! event_rows {
    ($where:literal) => {
        concat!("SELECT e.event_id,e.prior,e.run_id,e.ordinal,e.asset,e.version,e.effective_ns,e.recorded_ns,e.sequence
            FROM ds_private.identity_event_v1 e ", $where)
    };
}
const RETRY: &str = event_rows!("WHERE e.event_id=$1");
const HEAD: &str = "SELECT event_id FROM ds_private.identity_event_v1
    WHERE run_id=$1 AND ordinal=$2 AND sequence<=$3 ORDER BY sequence DESC LIMIT 1";
const INSERT: &str = "INSERT INTO ds_private.identity_event_v1
    (event_id,prior,run_id,ordinal,asset,version,effective_ns,recorded_ns,sequence)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)";
const DECISION: &str = event_rows!(
    "WHERE e.run_id=$1 AND e.ordinal=$2
    AND e.sequence<=$3 AND e.effective_ns<=$4 ORDER BY e.sequence DESC LIMIT 1"
);
const HISTORY: &str = event_rows!(
    "WHERE e.run_id=$1 AND e.ordinal=$2
    AND e.sequence>$3 AND e.sequence<=$4 ORDER BY e.sequence LIMIT $5"
);
macro_rules! history_rows {
    ($window:literal) => {
        concat!(
            "WITH page AS (", $window, ")
SELECT e.event_id,e.prior,e.run_id,e.ordinal,e.asset,e.version,e.effective_ns,e.recorded_ns,e.sequence,
       p.event_id,p.prior,p.run_id,p.ordinal,p.asset,p.version,p.effective_ns,p.recorded_ns,p.sequence
FROM page JOIN ds_private.identity_event_v1 e USING(sequence)
LEFT JOIN LATERAL (
    SELECT prior.* FROM ds_private.identity_event_v1 prior
    WHERE prior.run_id=e.run_id AND prior.ordinal=e.ordinal
      AND prior.sequence<e.sequence ORDER BY prior.sequence DESC LIMIT 1
) p ON true
ORDER BY e.sequence")
    };
}
const AUDIT_HISTORY: &str = history_rows!(
    "SELECT sequence FROM ds_private.identity_event_v1
     WHERE sequence>$1 AND sequence<=$2 ORDER BY sequence LIMIT $3"
);
const ASSET_HISTORY: &str = history_rows!(
    "
    SELECT sequence FROM ds_private.identity_event_v1
    WHERE asset=$1 AND sequence>$2 AND sequence<=$3
    UNION ALL
    SELECT n.sequence
    FROM ds_private.identity_event_v1 p JOIN LATERAL (
        SELECT successor.sequence,successor.asset FROM ds_private.identity_event_v1 successor
        WHERE successor.run_id=p.run_id AND successor.ordinal=p.ordinal
          AND successor.sequence>p.sequence ORDER BY successor.sequence LIMIT 1
    ) n ON true
    WHERE p.asset=$1 AND p.sequence<$3 AND n.asset<>$1 AND n.sequence>$2 AND n.sequence<=$3
    ORDER BY sequence LIMIT $4"
);
const ASSET_TIMELINE: &str = "WITH positions AS (
    SELECT DISTINCT run_id,ordinal FROM ds_private.identity_event_v1
    WHERE asset=$1 AND sequence<=$2 AND effective_ns<=$5
), at_time AS (
    SELECT e.run_id,e.ordinal,e.effective_ns,max(e.sequence) AS sequence
    FROM positions JOIN ds_private.identity_event_v1 e USING(run_id,ordinal)
    WHERE e.sequence<=$2 AND e.effective_ns<=$5
    GROUP BY e.run_id,e.ordinal,e.effective_ns
), states AS (
    SELECT effective_ns,sequence,max(sequence) OVER (
        PARTITION BY run_id,ordinal ORDER BY effective_ns
        ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
    ) AS previous_sequence FROM at_time
)
SELECT e.event_id,e.prior,e.run_id,e.ordinal,e.asset,e.version,e.effective_ns,e.recorded_ns,e.sequence,
       p.event_id,p.prior,p.run_id,p.ordinal,p.asset,p.version,p.effective_ns,p.recorded_ns,p.sequence
FROM states t JOIN ds_private.identity_event_v1 e ON e.sequence=t.sequence
LEFT JOIN ds_private.identity_event_v1 p ON p.sequence=t.previous_sequence
WHERE (t.effective_ns,t.sequence)>($3,$4)
  AND (e.asset=$1 OR p.asset=$1)
  AND (p.sequence IS NULL OR (t.sequence>p.sequence AND (e.asset,e.version)<>(p.asset,p.version)))
ORDER BY t.effective_ns,t.sequence LIMIT $6";
const MEMBERS: &str = event_rows!(
    "WHERE e.asset=$1 AND e.effective_ns<=$2 AND e.sequence<=$3 AND e.sequence>$4
      AND NOT EXISTS (
          SELECT 1 FROM ds_private.identity_event_v1 n
          WHERE n.run_id=e.run_id AND n.ordinal=e.ordinal
            AND n.sequence>e.sequence AND n.sequence<=$3 AND n.effective_ns<=$2)
    ORDER BY e.sequence LIMIT $5"
);
const COMPARE_CAPTURES: &str = "WITH effective AS (
    SELECT DISTINCT ON (run_id,ordinal)
        event_id,prior,run_id,ordinal,asset,version,effective_ns,recorded_ns,sequence
    FROM ds_private.identity_event_v1
    WHERE run_id IN ($1,$2) AND sequence<=$3 AND effective_ns<=$4
    ORDER BY run_id,ordinal,sequence DESC
), assets AS (
    SELECT DISTINCT asset FROM effective WHERE asset>$5 ORDER BY asset LIMIT $6
), members AS (
    SELECT e.*,
        row_number() OVER (PARTITION BY e.asset,e.run_id ORDER BY e.ordinal) AS example_number,
        count(*) OVER (PARTITION BY e.asset,e.run_id) AS member_count,
        max(e.ordinal) OVER (PARTITION BY e.asset,e.run_id) AS last_ordinal
    FROM effective e JOIN assets USING(asset)
)
SELECT event_id,prior,run_id,ordinal,asset,version,effective_ns,recorded_ns,sequence,
    member_count,last_ordinal
FROM members WHERE example_number<=$7 ORDER BY asset,run_id=$2,ordinal";
const REUSE_DECISIONS: &str = event_rows!(
    "JOIN unnest($1::bigint[], $2::bigint[]) WITH ORDINALITY AS r(event_id,observed_ns,position)
       ON e.event_id=r.event_id
    WHERE e.sequence<=$3 AND e.effective_ns<=r.observed_ns
      AND NOT EXISTS (
          SELECT 1 FROM ds_private.identity_event_v1 n
          WHERE n.run_id=e.run_id AND n.ordinal=e.ordinal
            AND n.sequence>e.sequence AND n.sequence<=$3 AND n.effective_ns<=r.observed_ns)
    ORDER BY r.position"
);
const BOUND_DECISIONS: &str = "SELECT e.event_id,e.prior,e.run_id,e.ordinal,e.asset,
    e.version,e.effective_ns,e.recorded_ns,e.sequence
    FROM unnest($1::bigint[],$2::bigint[]) WITH ORDINALITY AS r(run_id,ordinal,position)
    LEFT JOIN LATERAL (
        SELECT event_id,prior,run_id,ordinal,asset,version,effective_ns,recorded_ns,sequence
        FROM ds_private.identity_event_v1
        WHERE run_id=r.run_id AND ordinal=r.ordinal AND sequence<=$3 AND effective_ns<=$4
        ORDER BY sequence DESC LIMIT 1
    ) e ON true ORDER BY r.position";

pub(super) struct DecisionPosition {
    pub run: u32,
    pub producer_run: u32,
    pub ordinal: u32,
    pub incomplete: bool,
}

fn read_receipt(row: &Row) -> Option<RecordedEvent> {
    read_receipt_at(row, 0)
}

fn read_receipt_at(row: &Row, base: usize) -> Option<RecordedEvent> {
    let id = |index: usize| u32::try_from(row.try_get::<_, i64>(base + index).ok()?).ok();
    let prior = row.try_get::<_, Option<i64>>(base + 1).ok()?;
    let event = Event {
        schema_version: 1,
        event: id(0)?,
        prior: prior.map(u32::try_from).transpose().ok()?,
        run: id(2)?,
        ordinal: id(3)?,
        asset: id(4)?,
        version: id(5)?,
        effective_ns: row.try_get(base + 6).ok()?,
    };
    let recorded_ns = row.try_get(base + 7).ok()?;
    let sequence = row.try_get(base + 8).ok()?;
    let receipt = RecordedEvent {
        declaration: event,
        recorded_ns,
        sequence,
    };
    receipt.valid().then_some(receipt)
}

fn member(receipt: RecordedEvent, scan: &Snapshot) -> Option<Member> {
    Some(Member {
        ordinal: receipt.declaration.ordinal,
        sequence: receipt.sequence,
        version: receipt.declaration.version,
        effective_ns: receipt.declaration.effective_ns,
        recorded_ns: receipt.recorded_ns,
        profile: scan.profile_at(receipt.declaration.ordinal)?,
        registry_version: scan.summary().profile_registry_version,
        reviewed_move: false,
    })
}

impl Broker<'_> {
    fn asset_history_page(&self, query: asset_history::Query) -> Option<asset_history::Page> {
        if !query.valid() {
            return None;
        }
        let through = cutoff(Some(self.journal_watermark()?), query.through)??;
        let rows = self
            .rt
            .block_on(self.tx.query(
                ASSET_HISTORY,
                &[
                    &i64::from(query.asset),
                    &query.after,
                    &through,
                    &((asset_history::PAGE_SIZE + 1) as i64),
                ],
            ))
            .ok()?;
        let items = self.read_history_rows(&rows)?;
        asset_history::Page::from_window(query, through, items)
    }

    fn asset_timeline_page(&self, query: asset_timeline::Query) -> Option<asset_timeline::Page> {
        if !query.valid() {
            return None;
        }
        let through = cutoff(Some(self.journal_watermark()?), query.through)??;
        let lower = query.lower_bound();
        let rows = self
            .rt
            .block_on(self.tx.query(
                ASSET_TIMELINE,
                &[
                    &i64::from(query.asset),
                    &through,
                    &lower.effective_ns,
                    &lower.sequence,
                    &query.end_ns,
                    &((asset_timeline::PAGE_SIZE + 1) as i64),
                ],
            ))
            .ok()?;
        let items = self.read_history_rows(&rows)?;
        asset_timeline::Page::from_window(query, through, items)
    }

    fn read_history_rows(&self, rows: &[Row]) -> Option<Vec<asset_history::Item>> {
        if rows.len() > asset_history::PAGE_SIZE + 1 {
            return None;
        }
        let mut captures = BTreeMap::new();
        let mut items = Vec::new();
        for row in rows {
            let current = read_receipt(row)?;
            let previous = if row.try_get::<_, Option<i64>>(9).ok()?.is_some() {
                Some(read_receipt_at(row, 9)?)
            } else {
                None
            };
            let run = current.declaration.run;
            let (count, incomplete_source_coverage) = match captures.entry(run) {
                std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let scan = self.journal_scan(run)?;
                    let summary = scan.summary();
                    *entry.insert((
                        summary.unique_candidates,
                        !summary.complete_within_requested_scope,
                    ))
                }
            };
            if u64::from(current.declaration.ordinal) >= count {
                return None;
            }
            items.push(asset_history::Item {
                current,
                previous,
                incomplete_source_coverage,
            });
        }
        Some(items)
    }

    fn compare_capture_declarations(
        &self,
        query: capture_comparison::Query,
    ) -> Option<capture_comparison::Page> {
        if !query.valid() {
            return None;
        }
        let through = cutoff(Some(self.journal_watermark()?), query.through)??;
        let runs = [query.first_run, query.second_run];
        let scans = [self.journal_scan(runs[0])?, self.journal_scan(runs[1])?];
        let after = query.after.unwrap_or(0);
        let rows = self
            .rt
            .block_on(self.tx.query(
                COMPARE_CAPTURES,
                &[
                    &i64::from(runs[0]),
                    &i64::from(runs[1]),
                    &through,
                    &query.effective_ns,
                    &i64::from(after),
                    &((PAGE_SIZE + 1) as i64),
                    &(EXAMPLE_LIMIT as i64),
                ],
            ))
            .ok()?;
        if rows.len() > (PAGE_SIZE + 1) * 2 * EXAMPLE_LIMIT {
            return None;
        }
        let mut groups = BTreeMap::<u32, [Option<(usize, Vec<Example>)>; 2]>::new();
        for row in &rows {
            let receipt = read_receipt(row)?;
            let event = receipt.declaration;
            let side = runs.iter().position(|&run| run == event.run)?;
            let total = usize::try_from(row.try_get::<_, i64>(9).ok()?).ok()?;
            let last = u32::try_from(row.try_get::<_, i64>(10).ok()?).ok()?;
            if receipt.sequence > through
                || event.effective_ns > query.effective_ns
                || event.asset <= after
                || event.ordinal > last
                || total == 0
                || total as u64 > scans[side].summary().unique_candidates
            {
                return None;
            }
            scans[side].profile_at(last)?;
            let occurrence = format!("occ.{:05}", event.ordinal);
            let (expected, examples) = groups.entry(event.asset).or_default()[side]
                .get_or_insert_with(|| (total, Vec::new()));
            if *expected != total
                || examples.len() >= EXAMPLE_LIMIT
                || examples
                    .last()
                    .is_some_and(|earlier| earlier.occurrence >= occurrence)
            {
                return None;
            }
            examples.push(Example {
                occurrence,
                profile: scans[side].profile_at(event.ordinal)?,
                declared_version: event.version,
                event: event.event,
                sequence: receipt.sequence,
            });
        }
        if groups.len() > PAGE_SIZE + 1 {
            return None;
        }
        let mut page = capture_comparison::Page::new(
            std::array::from_fn(|side| scans[side].summary().complete_within_requested_scope),
            query.effective_ns,
            through,
        );
        for (asset, [first, second]) in groups {
            let memberships = |side| match side {
                Some((total, examples)) => Memberships::counted(total, examples),
                None => Some(Memberships::default()),
            };
            let comparison =
                CaptureComparison::new(asset, [memberships(first)?, memberships(second)?], None);
            if page.items.len() == PAGE_SIZE {
                page.next_after = page.items.last().map(|item| item.asset);
                break;
            }
            page.items.push(comparison);
        }
        Some(page)
    }

    pub(super) fn review_reuse(
        &self,
        run: &RunId,
        request: &ReuseReviewRequest,
    ) -> Option<ReuseReview> {
        let report = self
            .read_report(&REUSE_SQL, run, ReuseSnapshot::decode_stored)
            .ok()??;
        // Recorded capture sequences belong to the exporting SQLCipher catalog.
        if report.recorded_origins().is_some() {
            return None;
        }
        // The serialized append sequence makes every committed cutoff a stable
        // prefix. The selected report and scan projections are immutable.
        let through = cutoff(Some(self.journal_watermark()?), request.through())??;
        let selections = request.selections();
        let events: Vec<_> = selections
            .iter()
            .map(|selection| i64::from(selection.event))
            .collect();
        let observed: Vec<_> = selections
            .iter()
            .map(|selection| report.specimen_observed_ns(selection.slot))
            .collect::<Option<_>>()?;
        let rows = self
            .rt
            .block_on(
                self.tx
                    .query(REUSE_DECISIONS, &[&events, &observed, &through]),
            )
            .ok()?;
        if rows.len() != selections.len() {
            return None;
        }
        let mut scans = BTreeMap::new();
        let mut bindings = Vec::with_capacity(rows.len());
        for ((row, selection), effective_ns) in rows.iter().zip(selections).zip(observed) {
            let receipt = read_receipt(row)?;
            let event = receipt.declaration;
            let scan = match scans.entry(event.run) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(self.journal_scan(event.run)?)
                }
            };
            scan.profile_at(event.ordinal)?;
            let decision = Decision::new(
                DecisionQuery {
                    schema_version: 1,
                    run: event.run,
                    ordinal: event.ordinal,
                    effective_ns,
                    through: Some(through),
                },
                through,
                !scan.summary().complete_within_requested_scope,
                Some(receipt),
            )?;
            bindings.push(Binding {
                slot: selection.slot,
                capture_completed_ns: scan.completed_ns(),
                decision,
            });
        }
        request.project(report, through, bindings)
    }

    pub(super) fn recorded_reuse_bindings(
        &self,
        [scan_run, producer_run]: [u32; 2],
        scan: &Snapshot,
        ordinals: &[u32],
        first_slot: usize,
        through: i64,
    ) -> Option<Vec<Binding>> {
        let incomplete = !scan.summary().complete_within_requested_scope;
        let positions: Vec<_> = ordinals
            .iter()
            .map(|&ordinal| DecisionPosition {
                run: scan_run,
                producer_run,
                ordinal,
                incomplete,
            })
            .collect();
        let completed = scan.completed_ns();
        self.bound_decisions(&positions, completed, through)?
            .into_iter()
            .enumerate()
            .map(|(index, decision)| {
                Some(Binding {
                    slot: u8::try_from(first_slot + index).ok()?,
                    capture_completed_ns: completed,
                    decision,
                })
            })
            .collect()
    }

    pub(super) fn bound_decisions(
        &self,
        positions: &[DecisionPosition],
        effective_ns: i64,
        through: i64,
    ) -> Option<Vec<Decision>> {
        let (runs, ordinals): (Vec<_>, Vec<_>) = positions
            .iter()
            .map(|position| (i64::from(position.run), i64::from(position.ordinal)))
            .unzip();
        let rows = self
            .rt
            .block_on(self.tx.query(
                BOUND_DECISIONS,
                &[&runs, &ordinals, &through, &effective_ns],
            ))
            .ok()?;
        if rows.len() != positions.len() {
            return None;
        }
        rows.iter()
            .zip(positions)
            .map(|(row, position)| {
                let declaration = if row.try_get::<_, Option<i64>>(0).ok()?.is_some() {
                    let mut receipt = read_receipt(row)?;
                    if receipt.declaration.run != position.run
                        || receipt.declaration.ordinal != position.ordinal
                    {
                        return None;
                    }
                    // The portable review identifies capture positions in the producer's namespace.
                    receipt.declaration.run = position.producer_run;
                    Some(receipt)
                } else {
                    None
                };
                Decision::new(
                    DecisionQuery {
                        schema_version: 1,
                        run: position.producer_run,
                        ordinal: position.ordinal,
                        effective_ns,
                        through: Some(through),
                    },
                    through,
                    position.incomplete,
                    declaration,
                )
            })
            .collect()
    }

    pub(super) fn journal_watermark(&self) -> Option<i64> {
        let sequence = self
            .rt
            .block_on(self.tx.query_one(WATERMARK, &[]))
            .ok()?
            .try_get(0)
            .ok()?;
        (sequence >= 0).then_some(sequence)
    }

    fn journal_scan(&self, run: u32) -> Option<Snapshot> {
        let row = self
            .rt
            .block_on(self.tx.query_one(READ_SCAN, &[&i64::from(run)]))
            .ok()?;
        scan_from_row(&row).ok()
    }

    pub(super) fn occurrence_incomplete(&self, run: u32, ordinal: u32) -> Option<bool> {
        let scan = self.journal_scan(run)?;
        scan.profile_at(ordinal)?;
        Some(!scan.summary().complete_within_requested_scope)
    }

    pub(super) fn identity_event(&self, event: u32) -> Option<RecordedEvent> {
        let row = self
            .rt
            .block_on(self.tx.query_one(RETRY, &[&i64::from(event)]))
            .ok()?;
        let receipt = read_receipt(&row)?;
        (receipt.declaration.event == event).then_some(receipt)
    }

    fn occurrence_head(&self, run: i64, ordinal: i64, through: i64) -> Option<Option<u32>> {
        let row = self
            .rt
            .block_on(self.tx.query_opt(HEAD, &[&run, &ordinal, &through]))
            .ok()?;
        let Some(row) = row else { return Some(None) };
        let id = u32::try_from(row.try_get::<_, i64>(0).ok()?).ok()?;
        (id > 0).then_some(Some(id))
    }

    fn append_event(&self, event: Event) -> Option<i64> {
        if !event.valid() {
            return None;
        }
        self.journal_scan(event.run)?.profile_at(event.ordinal)?;
        let run = i64::from(event.run);
        let ordinal = i64::from(event.ordinal);
        let id = i64::from(event.event);
        // Hold one transaction lock through commit, making every published
        // watermark a stable prefix even when different occurrences race.
        self.rt
            .block_on(
                self.tx
                    .query_one("SELECT pg_advisory_xact_lock(1146308401, 1)", &[]),
            )
            .ok()?;
        if let Some(row) = self.rt.block_on(self.tx.query_opt(RETRY, &[&id])).ok()? {
            let saved = read_receipt(&row)?;
            return (saved.declaration == event).then_some(saved.sequence);
        }
        if self.occurrence_head(run, ordinal, i64::MAX)? != event.prior {
            return None;
        }
        let sequence = self.journal_watermark()?.checked_add(1)?;
        let recorded_ns = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()?
                .as_nanos(),
        )
        .ok()?;
        let inserted = self
            .rt
            .block_on(self.tx.execute(
                INSERT,
                &[
                    &id,
                    &event.prior.map(i64::from),
                    &run,
                    &ordinal,
                    &i64::from(event.asset),
                    &i64::from(event.version),
                    &event.effective_ns,
                    &recorded_ns,
                    &sequence,
                ],
            ))
            .ok()?;
        (inserted == 1).then_some(sequence)
    }

    fn membership_page(&self, query: Query) -> Option<IdentitySnapshot> {
        if !query.valid() {
            return None;
        }
        // Take all opted-in watermarks in one statement before paging over the
        // immutable prefixes. Refer only to relations enabled for this request.
        let references = if query.includes_references() {
            references::WATERMARK
        } else {
            "SELECT NULL::bigint"
        };
        let formats = if query.includes_formats() {
            identity_formats::WATERMARK
        } else {
            "SELECT NULL::bigint"
        };
        let verified_formats = if query.includes_verified_formats() {
            occurrence_formats::WATERMARK
        } else {
            "SELECT NULL::bigint"
        };
        let sql = format!("SELECT ({WATERMARK}),({references}),({formats}),({verified_formats})");
        let watermarks = self
            .rt
            .block_on(self.tx.query_one(sql.as_str(), &[]))
            .ok()?;
        let through = cutoff(Some(watermarks.try_get(0).ok()?), query.through)??;
        let references_through = cutoff(watermarks.try_get(1).ok()?, query.references_through)?;
        let formats_through = cutoff(watermarks.try_get(2).ok()?, query.formats_through)?;
        let verified_formats_through =
            cutoff(watermarks.try_get(3).ok()?, query.verified_formats_through)?;
        if through < query.after {
            return None;
        }
        let page_size = if references_through.is_some() {
            MAX_REFERENCED_MEMBERS
        } else {
            MAX_MEMBERS
        };
        let limit = (page_size + 1) as i64;
        let rows = self
            .rt
            .block_on(self.tx.query(
                MEMBERS,
                &[
                    &i64::from(query.asset),
                    &query.effective_ns,
                    &through,
                    &query.after,
                    &limit,
                ],
            ))
            .ok()?;
        if rows.len() > page_size + 1 {
            return None;
        }
        let more = rows.len() > page_size;
        let mut next_after = None;
        let mut previous = query.after;
        let mut by_run = BTreeMap::<u32, Vec<RecordedEvent>>::new();
        let mut visible = Vec::new();
        for (index, row) in rows.iter().enumerate() {
            let receipt = read_receipt(row)?;
            if receipt.sequence <= previous
                || receipt.sequence > through
                || receipt.declaration.asset != query.asset
                || receipt.declaration.effective_ns > query.effective_ns
            {
                return None;
            }
            if more && index == page_size - 1 {
                next_after = Some(receipt.sequence);
            }
            if (formats_through.is_some() || verified_formats_through.is_some())
                && index < page_size
            {
                visible.push(receipt);
            }
            previous = receipt.sequence;
            by_run
                .entry(receipt.declaration.run)
                .or_default()
                .push(receipt);
        }
        let mut captures = Vec::new();
        let mut references = Vec::new();
        let mut observations = Vec::new();
        let mut observed_rows = match verified_formats_through {
            Some(through) => {
                let positions: Vec<_> = visible
                    .iter()
                    .map(|receipt| (receipt.declaration.run, receipt.declaration.ordinal))
                    .collect();
                self.visible_identity_format_rows(&positions, through)?
            }
            None => BTreeMap::new(),
        };
        for (run, receipts) in by_run {
            let scan = self.journal_scan(run)?;
            let mut members = Vec::new();
            for receipt in receipts {
                let member = member(receipt, &scan)?;
                if next_after.is_none_or(|cursor| member.sequence <= cursor) {
                    if let Some(through) = verified_formats_through {
                        let row = observed_rows.remove(&(run, member.ordinal))?;
                        observations.extend(occurrence_formats::read_verified_occurrence(
                            &row,
                            &scan,
                            i64::from(run),
                            through,
                        )?);
                    }
                    members.push(member);
                }
            }
            if !members.is_empty() {
                let capture_run = scan.capture_run();
                if let Some(through) = references_through {
                    let declarations = self.visible_references(run, through, scan)?;
                    if !declarations.is_empty() {
                        references.push(CaptureReferences {
                            sequence: i64::from(run),
                            declarations,
                        });
                    }
                }
                captures.push(Capture {
                    sequence: i64::from(run),
                    run: capture_run,
                    members,
                });
            }
        }
        let mut snapshot = IdentitySnapshot::new(
            Context {
                asset: query.asset,
                effective_ns: query.effective_ns,
                through,
                after: query.after,
                next_after,
                references_through,
            },
            captures,
            references,
        )?;
        if let Some(through) = formats_through {
            snapshot = snapshot.with_formats(FormatDeclarations {
                through,
                declarations: self.visible_formats(&visible, through, query.effective_ns)?,
            })?;
        }
        if let Some(through) = verified_formats_through {
            snapshot =
                snapshot.with_verified_formats(VerifiedOccurrences::new(through, observations)?)?;
        }
        Some(snapshot)
    }
}

impl capture_comparison::Store for Broker<'_> {
    type Error = ();

    fn compare_captures(
        &self,
        query: capture_comparison::Query,
    ) -> Result<capture_comparison::Page, ()> {
        self.compare_capture_declarations(query).ok_or(())
    }
}

fn cutoff(last: Option<i64>, requested: Option<i64>) -> Option<Option<i64>> {
    let Some(last) = last else {
        return requested.is_none().then_some(None);
    };
    let through = requested.unwrap_or(last);
    (0..=last).contains(&through).then_some(Some(through))
}

impl AuditJournal for Broker<'_> {
    type Error = ();

    fn audit_page(&self, query: audit::Query) -> Result<audit::Page, ()> {
        if !query.valid() {
            return Err(());
        }
        let watermark = self.journal_watermark().ok_or(())?;
        let through = cutoff(Some(watermark), query.through).flatten().ok_or(())?;
        let rows = self
            .rt
            .block_on(self.tx.query(
                AUDIT_HISTORY,
                &[&query.after, &through, &((audit::PAGE_SIZE + 1) as i64)],
            ))
            .map_err(|_| ())?;
        let items = self.read_history_rows(&rows).ok_or(())?;
        audit::Page::from_window(query, through, items).ok_or(())
    }
}

impl Journal for Broker<'_> {
    type Error = ();

    fn append(&mut self, event: Event) -> Result<i64, ()> {
        self.append_event(event).ok_or(())
    }

    fn membership(&self, query: Query) -> Result<IdentitySnapshot, ()> {
        self.membership_page(query).ok_or(())
    }

    fn decision(&self, query: DecisionQuery) -> Result<Decision, ()> {
        if !query.valid() {
            return Err(());
        }
        let incomplete = self
            .occurrence_incomplete(query.run, query.ordinal)
            .ok_or(())?;
        let watermark = self.journal_watermark().ok_or(())?;
        let through = query.through.unwrap_or(watermark);
        if through > watermark {
            return Err(());
        }
        let row = self
            .rt
            .block_on(self.tx.query_opt(
                DECISION,
                &[
                    &i64::from(query.run),
                    &i64::from(query.ordinal),
                    &through,
                    &query.effective_ns,
                ],
            ))
            .map_err(|_| ())?;
        let declaration = row
            .as_ref()
            .map(|row| read_receipt(row).ok_or(()))
            .transpose()?;
        Decision::new(query, through, incomplete, declaration).ok_or(())
    }

    fn occurrence_history(&self, query: HistoryQuery) -> Result<History, ()> {
        if !query.valid() {
            return Err(());
        }
        let incomplete = self
            .occurrence_incomplete(query.run, query.ordinal)
            .ok_or(())?;
        let watermark = self.journal_watermark().ok_or(())?;
        let through = query.through.unwrap_or(watermark);
        if !(query.after..=watermark).contains(&through) {
            return Err(());
        }
        let run = i64::from(query.run);
        let ordinal = i64::from(query.ordinal);
        let previous = self.occurrence_head(run, ordinal, query.after).ok_or(())?;
        let limit = (HISTORY_PAGE_SIZE + 1) as i64;
        let rows = self
            .rt
            .block_on(
                self.tx
                    .query(HISTORY, &[&run, &ordinal, &query.after, &through, &limit]),
            )
            .map_err(|_| ())?;
        let items = rows
            .iter()
            .map(read_receipt)
            .collect::<Option<_>>()
            .ok_or(())?;
        History::from_window(query, through, incomplete, previous, items).ok_or(())
    }

    fn asset_history(&self, query: asset_history::Query) -> Result<asset_history::Page, ()> {
        self.asset_history_page(query).ok_or(())
    }

    fn asset_timeline(&self, query: asset_timeline::Query) -> Result<asset_timeline::Page, ()> {
        self.asset_timeline_page(query).ok_or(())
    }
}
