//! Bind a producer's redacted object comparison to two archived scan positions.
use super::Broker;
use ds_domain::{
    identity_lineage::snapshot::comparison::{
        workload_source::Source, ReviewedObjectLocation, WorkloadReferenceOrigin,
    },
    snapshot::SnapshotReader,
    RunId,
};

const INSERT: &str = "INSERT INTO ds_private.workload_object_source_v1
    (earlier_scan_run_id,earlier_ordinal,later_scan_run_id,later_ordinal,
     earlier_source_capture,later_source_capture,same_location)
    VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING";
const READ: &str = "SELECT earlier_source_capture,later_source_capture,same_location
    FROM ds_private.workload_object_source_v1
    WHERE earlier_scan_run_id=$1 AND earlier_ordinal=$2 AND later_scan_run_id=$3 AND later_ordinal=$4";
const READ_REVIEWS: &str =
    "SELECT q.slot,s.earlier_source_capture,s.later_source_capture,s.same_location
    FROM unnest($1::bigint[],$2::bigint[],$3::bigint[],$4::bigint[])
         WITH ORDINALITY AS q(earlier_run,earlier_ordinal,later_run,later_ordinal,slot)
    JOIN ds_private.workload_object_source_v1 s
      ON s.earlier_scan_run_id=q.earlier_run AND s.earlier_ordinal=q.earlier_ordinal
     AND s.later_scan_run_id=q.later_run AND s.later_ordinal=q.later_ordinal
    ORDER BY q.slot";

impl Broker<'_> {
    pub(super) fn put_workload_object_source(&mut self, source: &Source) -> Option<()> {
        let [earlier, later] = source.endpoints();
        for endpoint in [earlier, later] {
            let run = RunId::parse(&endpoint.run.to_string())?;
            if self.read_snapshot(&run).ok()?? != endpoint.scan {
                return None;
            }
        }
        let key = [
            i64::from(earlier.run),
            i64::from(earlier.ordinal),
            i64::from(later.run),
            i64::from(later.ordinal),
        ];
        let same = source.location == ReviewedObjectLocation::SameLocation;
        self.rt
            .block_on(self.tx.execute(
                INSERT,
                &[
                    &key[0],
                    &key[1],
                    &key[2],
                    &key[3],
                    &earlier.source_capture,
                    &later.source_capture,
                    &same,
                ],
            ))
            .ok()?;
        (self.workload_object_record(key)? == (earlier.source_capture, later.source_capture, same))
            .then_some(())
    }

    pub(super) fn workload_object_locations(
        &self,
        pairs: impl Iterator<Item = (WorkloadReferenceOrigin, WorkloadReferenceOrigin)>,
    ) -> Option<Vec<ReviewedObjectLocation>> {
        let [mut earlier_runs, mut earlier_ordinals, mut later_runs, mut later_ordinals] =
            std::array::from_fn(|_| Vec::new());
        for (earlier, later) in pairs {
            earlier_runs.push(earlier.capture);
            earlier_ordinals.push(i64::from(earlier.ordinal));
            later_runs.push(later.capture);
            later_ordinals.push(i64::from(later.ordinal));
        }
        if earlier_runs.is_empty() {
            return Some(Vec::new());
        }
        let rows = self
            .rt
            .block_on(self.tx.query(
                READ_REVIEWS,
                &[
                    &earlier_runs,
                    &earlier_ordinals,
                    &later_runs,
                    &later_ordinals,
                ],
            ))
            .ok()?;
        if rows.len() != earlier_runs.len() {
            return None;
        }
        rows.iter()
            .enumerate()
            .map(|(index, row)| {
                let earlier: i64 = row.try_get(1).ok()?;
                let later: i64 = row.try_get(2).ok()?;
                if row.try_get::<_, i64>(0).ok()? != (index + 1) as i64
                    || !(0 < earlier && earlier < later)
                {
                    return None;
                }
                Some(if row.try_get(3).ok()? {
                    ReviewedObjectLocation::SameLocation
                } else {
                    ReviewedObjectLocation::DifferentLocation
                })
            })
            .collect()
    }

    fn workload_object_record(&self, key: [i64; 4]) -> Option<(i64, i64, bool)> {
        let row = self
            .rt
            .block_on(
                self.tx
                    .query_opt(READ, &[&key[0], &key[1], &key[2], &key[3]]),
            )
            .ok()??;
        let earlier = row.try_get(0).ok()?;
        let later = row.try_get(1).ok()?;
        (earlier > 0 && earlier < later).then_some((earlier, later, row.try_get(2).ok()?))
    }
}
