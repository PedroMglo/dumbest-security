//! Reconstruct verified format evidence along a producer's redacted file history.
use super::{read_verified_occurrence, Broker};
use crate::worker::{identity::DecisionPosition, identity_formats, scan_from_columns};
use ds_domain::{
    file_objects::history::{
        transfer::{BoundCapture, MembershipHistory, Request},
        FormatHistory, Membership, Page, Position, RecordedFormats, VerifiedFormatHistory,
        VerifiedFormats,
    },
    identity_lineage::journal::Decision,
};
use std::collections::BTreeMap;

const SCANS: &str = "SELECT s.run_id,
    CASE WHEN octet_length(s.projection) BETWEEN 1 AND 524288 THEN s.projection END,
    CASE WHEN octet_length(c.summary) BETWEEN 1 AND 4096 THEN c.summary END
    FROM ds_private.scan_v1 s JOIN ds_private.coverage_v1 c USING(run_id)
    WHERE s.run_id=ANY($1::bigint[])
    ORDER BY array_position($1::bigint[],s.run_id)";

impl Broker<'_> {
    pub(in crate::worker) fn review_file_object_history(&self, request: Request) -> Option<Page> {
        let through = self.occurrence_format_cutoff(request.through)?;
        let captures: Vec<_> = request.captures().collect();
        let runs: Vec<_> = captures.iter().map(|bound| i64::from(bound.run)).collect();
        let rows = self.rt.block_on(self.tx.query(SCANS, &[&runs])).ok()?;
        if rows.len() != captures.len() {
            return None;
        }
        let mut scans = Vec::with_capacity(rows.len());
        let mut positions = Vec::new();
        for ((bound, row), run) in captures.iter().zip(rows).zip(runs) {
            let scan = scan_from_columns(&row, 1).ok()?;
            if row.try_get::<_, i64>(0).ok()? != run || !bound.matches_scan(&scan) {
                return None;
            }
            positions.extend(
                bound
                    .positions
                    .into_iter()
                    .flatten()
                    .map(|position| (run, i64::from(position.ordinal))),
            );
            scans.push(scan);
        }
        let (runs, ordinals): (Vec<_>, Vec<_>) = positions.into_iter().unzip();
        let rows = self.visible_occurrence_rows(&runs, &ordinals, through)?;
        let mut rows = rows.iter();
        let mut annotations = captures.iter().zip(scans).map(|(bound, scan)| {
            let mut read = |position: Option<Position>| {
                if position.is_some() {
                    read_verified_occurrence(rows.next()?, &scan, bound.source.sequence, through)
                } else {
                    Some(None)
                }
            };
            let [location, moved] = bound.positions;
            Some(VerifiedFormats {
                original_location: read(location)?,
                moved_object: read(moved)?,
            })
        });
        let origin = annotations.next()??.original_location;
        let items = annotations.collect::<Option<Vec<_>>>()?;
        let membership = match request.identity() {
            Some((effective_ns, cutoff)) => {
                Some(self.file_history_membership(&captures, effective_ns, cutoff)?)
            }
            None => None,
        };
        let declared = match request.format_evidence() {
            Some(cutoff) => Some(self.file_history_format_evidence(membership.as_ref()?, cutoff)?),
            None => None,
        };
        request.with_annotations(
            VerifiedFormatHistory {
                through,
                origin,
                items,
            },
            membership,
            declared,
        )
    }

    fn file_history_membership(
        &self,
        captures: &[BoundCapture<'_>],
        effective_ns: i64,
        cutoff: Option<i64>,
    ) -> Option<MembershipHistory> {
        let head = self.journal_watermark()?;
        let through = cutoff.unwrap_or(head);
        if !(0..=head).contains(&through) {
            return None;
        }
        let mut positions = Vec::new();
        for bound in captures {
            let producer_run = u32::try_from(bound.source.sequence).ok()?;
            positions.extend(bound.positions.into_iter().flatten().map(|position| {
                DecisionPosition {
                    run: bound.run,
                    producer_run,
                    ordinal: position.ordinal,
                    incomplete: !bound.source.complete,
                }
            }));
        }
        let mut decisions = self
            .bound_decisions(&positions, effective_ns, through)?
            .into_iter();
        let origin = decisions.next()?;
        let mut read = |position: Option<Position>| match position {
            Some(_) => decisions.next().map(Some),
            None => Some(None),
        };
        let mut items = Vec::with_capacity(captures.len() - 1);
        for bound in &captures[1..] {
            let [location, moved] = bound.positions;
            items.push(Membership {
                original_location: read(location)?,
                moved_object: read(moved)?,
            });
        }
        Some(MembershipHistory { origin, items })
    }

    fn file_history_format_evidence(
        &self,
        membership: &MembershipHistory,
        cutoff: Option<i64>,
    ) -> Option<FormatHistory> {
        let head: i64 = self
            .rt
            .block_on(self.tx.query_one(identity_formats::WATERMARK, &[]))
            .ok()?
            .try_get(0)
            .ok()?;
        let through = cutoff.unwrap_or(head);
        if !(0..=head).contains(&through) {
            return None;
        }
        let selected =
            std::iter::once(&membership.origin).chain(membership.items.iter().flat_map(|item| {
                [item.original_location.as_ref(), item.moved_object.as_ref()]
                    .into_iter()
                    .flatten()
            }));
        let active: Vec<_> = selected
            .filter_map(|decision| {
                decision
                    .declaration
                    .filter(|event| event.declaration.asset > 0)
            })
            .collect();
        let declarations =
            self.visible_formats(&active, through, membership.origin.effective_ns)?;
        let count = declarations.len();
        let mut by_membership: BTreeMap<_, _> = declarations
            .into_iter()
            .map(|declaration| (declaration.membership_sequence, declaration))
            .collect();
        if by_membership.len() != count {
            return None;
        }
        let mut read = |decision: Option<&Decision>| {
            let receipt = decision?.declaration?;
            by_membership.remove(&receipt.sequence)
        };
        let origin = read(Some(&membership.origin));
        let items = membership
            .items
            .iter()
            .map(|item| RecordedFormats {
                original_location: read(item.original_location.as_ref()),
                moved_object: read(item.moved_object.as_ref()),
            })
            .collect();
        by_membership.is_empty().then_some(FormatHistory {
            through,
            origin,
            items,
        })
    }
}
