//! Compare recorded declarations across two runs without exposing location tags.
use super::{nanos, GraphStoragePort, SqliteGraphCatalog};
use crate::StorageError::{self, Corrupt, InvalidRecord};
pub use ds_domain::identity_lineage::journal::capture_comparison::Page as ComparisonPage;
use ds_domain::{
    coverage::Summary,
    identity_lineage::journal::capture_comparison::{
        self, Comparison, Example, Memberships, PAGE_SIZE,
    },
    snapshot::Profile,
    RunId,
};
use rusqlite::{params, OptionalExtension};

#[derive(Default)]
pub struct CompareFilter {
    pub through: Option<i64>,
    pub after: Option<u32>,
}

struct Group {
    asset: u32,
    sides: [Memberships; 2],
    first_tags: [Option<[u8; 32]>; 2],
}

impl Group {
    fn new(asset: u32) -> Self {
        Self {
            asset,
            sides: Default::default(),
            first_tags: [None; 2],
        }
    }

    fn push(&mut self, side: usize, member: Example, tag: [u8; 32]) {
        let set = &mut self.sides[side];
        if set.total == 0 {
            self.first_tags[side] = Some(tag);
        }
        set.include(member);
    }

    fn finish(self) -> Comparison {
        Comparison::new(
            self.asset,
            self.sides,
            Some(self.first_tags[0] == self.first_tags[1]),
        )
    }
}

impl SqliteGraphCatalog {
    /// Compare the latest effective declaration for each occurrence at a
    /// fixed sequence watermark. Compare only explicitly declared membership.
    pub fn compare_identities(
        &self,
        first: &RunId,
        second: &RunId,
        at: &str,
        filter: CompareFilter,
    ) -> Result<ComparisonPage, StorageError> {
        if !self.persistent {
            return Err(InvalidRecord);
        }
        let effective_ns = nanos(at)?;
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (a, b): (Vec<u8>, Vec<u8>) = tx
            .query_row(
                "SELECT a.summary,b.summary FROM history a JOIN history b
                 ON a.domain_id=b.domain_id AND a.sequence<b.sequence
                 WHERE a.snapshot_id=?1 AND b.snapshot_id=?2 AND a.domain_id=?3",
                params![first.as_str(), second.as_str(), self.domain],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| Corrupt)?
            .ok_or(InvalidRecord)?;
        let summaries = [
            Summary::decode(&a).ok_or(Corrupt)?,
            Summary::decode(&b).ok_or(Corrupt)?,
        ];
        for run in [first, second] {
            self.load_graph(run)?.ok_or(Corrupt)?;
        }
        let through = self.identity_watermark(filter.through)?;
        let mut page = ComparisonPage::new(
            std::array::from_fn(|side| summaries[side].complete_within_requested_scope),
            effective_ns,
            through,
        );
        // Choose the latest effective event by occurrence before checking its
        // asset. A withdrawal or reassignment must suppress the previous event.
        let mut stmt = tx.prepare(
            "SELECT l.snapshot_id=?2 AS in_second,l.ordinal,l.profile,l.location_tag,e.asset,e.version,e.event_id,e.sequence
             FROM locations l JOIN identity_events e ON e.sequence=(
                 SELECT n.sequence FROM identity_events n
                 WHERE n.snapshot_id=l.snapshot_id AND n.ordinal=l.ordinal
                     AND n.sequence<=?3 AND n.effective_ns<=?4
                 ORDER BY n.sequence DESC LIMIT 1)
             WHERE l.snapshot_id IN (?1,?2) AND e.asset>?5
             ORDER BY e.asset,in_second,l.ordinal"
        ).map_err(|_| Corrupt)?;
        let mut rows = stmt
            .query(params![
                first.as_str(),
                second.as_str(),
                through,
                effective_ns,
                filter.after.unwrap_or(0)
            ])
            .map_err(|_| Corrupt)?;
        let mut current: Option<Group> = None;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let asset: u32 = row.get(4).map_err(|_| Corrupt)?;
            if current.as_ref().is_some_and(|group| group.asset != asset) {
                page.items.push(current.take().ok_or(Corrupt)?.finish());
                if page.items.len() == PAGE_SIZE {
                    page.next_after = page.items.last().map(|item| item.asset);
                    break;
                }
            }
            let side = usize::from(row.get::<_, bool>(0).map_err(|_| Corrupt)?);
            let ordinal: u32 = row.get(1).map_err(|_| Corrupt)?;
            let profile: String = row.get(2).map_err(|_| Corrupt)?;
            let version: u32 = row.get(5).map_err(|_| Corrupt)?;
            let event: u32 = row.get(6).map_err(|_| Corrupt)?;
            let sequence: i64 = row.get(7).map_err(|_| Corrupt)?;
            if u64::from(ordinal) >= summaries[side].unique_candidates
                || version == 0
                || event == 0
                || !(1..=through).contains(&sequence)
            {
                return Err(Corrupt);
            }
            let member = Example {
                occurrence: format!("occ.{ordinal:05}"),
                profile: Profile::parse(&profile).ok_or(Corrupt)?,
                declared_version: version,
                event,
                sequence,
            };
            current.get_or_insert_with(|| Group::new(asset)).push(
                side,
                member,
                row.get(3).map_err(|_| Corrupt)?,
            );
        }
        if let Some(group) = current {
            page.items.push(group.finish());
        }
        Ok(page)
    }
}

impl capture_comparison::Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn compare_captures(
        &self,
        query: capture_comparison::Query,
    ) -> Result<ComparisonPage, Self::Error> {
        if !query.valid() {
            return Err(InvalidRecord);
        }
        let first = RunId::parse(&query.first_run.to_string()).ok_or(InvalidRecord)?;
        let second = RunId::parse(&query.second_run.to_string()).ok_or(InvalidRecord)?;
        self.compare_identities(
            &first,
            &second,
            &query.effective_at(),
            CompareFilter {
                through: query.through,
                after: query.after,
            },
        )
    }
}
