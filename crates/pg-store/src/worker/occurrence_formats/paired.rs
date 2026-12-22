//! Read two explicitly aligned captures under the same import cutoff.
use super::{number, scan_capture, Broker};
use ds_domain::{
    file_objects::history::Position,
    formats::occurrence_review::transfer::{
        history::{Entry, ExportRequest},
        paired::{Comparison, Endpoint, Pair, Query},
    },
    snapshot::{Snapshot, SnapshotReader},
};
use std::collections::BTreeMap;

impl Broker<'_> {
    pub(in crate::worker) fn compare_occurrence_formats(
        &mut self,
        query: &Query,
    ) -> Option<Comparison> {
        let through = self.occurrence_format_cutoff(query.through())?;
        let [first, second] = query.runs();
        let earlier = self.read_snapshot(first).ok()??;
        let later = self.read_snapshot(second).ok()??;
        let [first, second] = [number(first)?, number(second)?];
        let [first_query, second_query] = query.exports()?;
        let mut earlier_items = self.selected_endpoints(first, &earlier, &first_query, through)?;
        let mut later_items = self.selected_endpoints(second, &later, &second_query, through)?;
        let pairs = query
            .pairs()
            .iter()
            .map(|selection| {
                Some(Pair {
                    earlier: earlier_items.remove(&selection.earlier.ordinal)?,
                    later: later_items.remove(&selection.later.ordinal)?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let comparison = Comparison::new(
            scan_capture(first, &earlier)?,
            scan_capture(second, &later)?,
            through,
            query.credential_rule(),
            pairs,
        )?;
        let Some(requested) = query.references() else {
            return Some(comparison);
        };
        let references_through = self.reference_cutoff(requested)?;
        comparison.with_workload_references(
            references_through,
            [
                self.visible_reference_receipt(
                    u32::try_from(first).ok()?,
                    references_through,
                    earlier,
                )?,
                self.visible_reference_receipt(
                    u32::try_from(second).ok()?,
                    references_through,
                    later,
                )?,
            ],
        )
    }

    fn selected_endpoints(
        &self,
        run: i64,
        scan: &Snapshot,
        request: &ExportRequest,
        through: i64,
    ) -> Option<BTreeMap<u32, Endpoint>> {
        let observations = self.read_selected_occurrence_formats(run, scan, request, through)?;
        request
            .selections()
            .iter()
            .zip(observations)
            .map(|(selection, observation)| {
                let ordinal = selection.ordinal;
                let profile = scan.profile_at(ordinal)?;
                Some((
                    ordinal,
                    Endpoint {
                        position: Position { ordinal, profile },
                        observation: observation.map(|archived| Entry {
                            sequence: archived.sequence,
                            source_sequence: archived.source.source_sequence,
                            sample: archived.source.sample,
                        }),
                    },
                ))
            })
            .collect()
    }
}
