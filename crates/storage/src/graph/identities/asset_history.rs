use super::{read_entry, select_entries, Corrupt, InvalidRecord, SqliteGraphCatalog, StorageError};
use ds_domain::{
    identity_lineage::journal::{
        asset_history::{Item, Page, Query, PAGE_SIZE},
        asset_timeline,
        audit::{self, AuditJournal},
    },
    snapshot::DOMAIN,
};
use rusqlite::{params, Connection, Rows};

const WINDOW: &str = "
    SELECT sequence FROM identity_events
    WHERE asset=?2 AND sequence>?3 AND sequence<=?4
    UNION ALL
    SELECT n.sequence FROM identity_events p JOIN identity_events n ON n.sequence=(
        SELECT successor.sequence FROM identity_events successor
        WHERE successor.snapshot_id=p.snapshot_id AND successor.ordinal=p.ordinal
          AND successor.sequence>p.sequence ORDER BY successor.sequence LIMIT 1
    )
    WHERE p.asset=?2 AND p.sequence<?4 AND n.asset<>?2 AND n.sequence>?3 AND n.sequence<=?4
    ORDER BY sequence LIMIT ?5";

// Include pre-window decisions in the running maximum. Each timestamp
// contributes only its greatest recorded sequence for that position.
const TIMELINE: &str = "
    WITH positions AS (
        SELECT DISTINCT snapshot_id,ordinal FROM identity_events
        WHERE asset=?2 AND sequence<=?3 AND effective_ns<=?6
    ), at_time AS (
        SELECT e.snapshot_id,e.ordinal,e.effective_ns,max(e.sequence) AS sequence
        FROM positions JOIN identity_events e USING(snapshot_id,ordinal)
        WHERE e.sequence<=?3 AND e.effective_ns<=?6
        GROUP BY e.snapshot_id,e.ordinal,e.effective_ns
    ), states AS (
        SELECT effective_ns,sequence,max(sequence) OVER (
            PARTITION BY snapshot_id,ordinal ORDER BY effective_ns
            ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
        ) AS previous_sequence FROM at_time
    )
    SELECT t.sequence FROM states t JOIN identity_events e ON e.sequence=t.sequence
    LEFT JOIN identity_events p ON p.sequence=t.previous_sequence
    WHERE (t.effective_ns,t.sequence)>(?4,?5)
      AND (e.asset=?2 OR p.asset=?2)
      AND (p.sequence IS NULL OR (t.sequence>p.sequence AND (e.asset,e.version)<>(p.asset,p.version)))
    ORDER BY t.effective_ns,t.sequence LIMIT ?7";

impl SqliteGraphCatalog {
    pub(super) fn project_asset_history(&self, query: Query) -> Result<Page, StorageError> {
        if self.domain != DOMAIN || !self.persistent || !query.valid() {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.identity_watermark(query.through)?;
        let select = select_entries(&tx)?;
        let mut statement = tx
            .prepare(&format!(
                "{select} WHERE h.domain_id=?1 AND e.sequence IN ({WINDOW}) ORDER BY e.sequence"
            ))
            .map_err(|_| Corrupt)?;
        let rows = statement
            .query(params![
                self.domain,
                query.asset,
                query.after,
                through,
                PAGE_SIZE + 1
            ])
            .map_err(|_| Corrupt)?;
        let items = read_items(&tx, &self.domain, &select, rows, None)?;
        Page::from_window(query, through, items).ok_or(Corrupt)
    }

    pub(super) fn project_asset_timeline(
        &self,
        query: asset_timeline::Query,
    ) -> Result<asset_timeline::Page, StorageError> {
        if self.domain != DOMAIN || !self.persistent || !query.valid() {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.identity_watermark(query.through)?;
        let lower = query.lower_bound();
        let select = select_entries(&tx)?;
        let mut statement = tx
            .prepare(&format!(
                "{select} WHERE h.domain_id=?1 AND e.sequence IN ({TIMELINE})
             ORDER BY e.effective_ns,e.sequence"
            ))
            .map_err(|_| Corrupt)?;
        let rows = statement
            .query(params![
                self.domain,
                query.asset,
                through,
                lower.effective_ns,
                lower.sequence,
                query.end_ns,
                asset_timeline::PAGE_SIZE + 1
            ])
            .map_err(|_| Corrupt)?;
        let items = read_items(&tx, &self.domain, &select, rows, Some(through))?;
        asset_timeline::Page::from_window(query, through, items).ok_or(Corrupt)
    }
}

impl AuditJournal for SqliteGraphCatalog {
    type Error = StorageError;

    fn audit_page(&self, query: audit::Query) -> Result<audit::Page, StorageError> {
        if self.domain != DOMAIN || !self.persistent || !query.valid() {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.identity_watermark(query.through)?;
        let select = select_entries(&tx)?;
        let mut statement = tx
            .prepare(&format!(
                "{select} WHERE h.domain_id=?1 AND e.sequence>?2 AND e.sequence<=?3
                 ORDER BY e.sequence LIMIT ?4"
            ))
            .map_err(|_| Corrupt)?;
        let rows = statement
            .query(params![
                self.domain,
                query.after,
                through,
                audit::PAGE_SIZE + 1
            ])
            .map_err(|_| Corrupt)?;
        let items = read_items(&tx, &self.domain, &select, rows, None)?;
        audit::Page::from_window(query, through, items).ok_or(Corrupt)
    }
}

fn read_items(
    db: &Connection,
    domain: &str,
    select: &str,
    mut rows: Rows<'_>,
    effective_through: Option<i64>,
) -> Result<Vec<Item>, StorageError> {
    let mut prior = db
        .prepare(&format!(
            "{select} WHERE h.domain_id=?1 AND e.snapshot_id=?2 AND e.ordinal=?3
         AND e.sequence<=?4 AND e.effective_ns<=?5 ORDER BY e.sequence DESC LIMIT 1"
        ))
        .map_err(|_| Corrupt)?;
    let mut source = db
        .prepare(
            "SELECT h.sequence FROM history h JOIN locations l USING(snapshot_id)
         WHERE h.domain_id=?1 AND h.snapshot_id=?2 AND l.ordinal=?3",
        )
        .map_err(|_| Corrupt)?;
    let mut items = Vec::new();
    while let Some(row) = rows.next().map_err(|_| Corrupt)? {
        let entry = read_entry(row)?;
        let ordinal: u32 = row.get(4).map_err(|_| Corrupt)?;
        let capture = source
            .query_row(params![domain, entry.run, ordinal], |row| {
                row.get::<_, u32>(0)
            })
            .map_err(|_| Corrupt)?;
        let (through, time) = match effective_through {
            Some(through) => (through, entry.effective_ns.checked_sub(1).ok_or(Corrupt)?),
            None => (entry.sequence.checked_sub(1).ok_or(Corrupt)?, i64::MAX),
        };
        let mut prior_rows = prior
            .query(params![domain, entry.run, ordinal, through, time])
            .map_err(|_| Corrupt)?;
        let previous = prior_rows
            .next()
            .map_err(|_| Corrupt)?
            .map(|row| read_entry(row)?.portable(capture))
            .transpose()?;
        let incomplete_source_coverage = entry.incomplete_coverage;
        items.push(Item {
            current: entry.portable(capture)?,
            previous,
            incomplete_source_coverage,
        });
    }
    Ok(items)
}
