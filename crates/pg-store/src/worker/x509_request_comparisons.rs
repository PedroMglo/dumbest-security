//! Reopen request comparisons against the exact bound scan and role positions.
use super::{number, scan_from_row, Broker};
use ds_domain::{
    snapshot::{Snapshot, SnapshotReader},
    x509::request::transfer::{Source, MAX_BYTES},
    RunId,
};

const _: () = assert!(MAX_BYTES == 525_824);
const INSERT: &str = "INSERT INTO ds_private.x509_request_comparison_v1
    (run_id,scan_run_id,request_ordinal,certificate_ordinal,snapshot)
    VALUES ($1,$2,$3,$4,$5) ON CONFLICT (run_id) DO NOTHING";
const READ: &str = "SELECT
    CASE WHEN octet_length(s.projection) BETWEEN 1 AND 524288 THEN s.projection END,
    CASE WHEN octet_length(c.summary) BETWEEN 1 AND 4096 THEN c.summary END,
    a.scan_run_id,a.request_ordinal,a.certificate_ordinal,
    CASE WHEN octet_length(a.snapshot) BETWEEN 1 AND $2 THEN a.snapshot END
    FROM ds_private.x509_request_comparison_v1 a
    JOIN ds_private.scan_v1 s ON s.run_id=a.scan_run_id
    JOIN ds_private.coverage_v1 c ON c.run_id=s.run_id
    WHERE a.run_id=$1";

impl Broker<'_> {
    pub(super) fn put_x509_request_comparison(
        &mut self,
        run: &RunId,
        source: &Source,
    ) -> Option<()> {
        let run = number(run)?;
        let scan_id = RunId::parse(&source.scan_run().to_string())?;
        let scan = self.read_snapshot(&scan_id).ok()??;
        if &scan != source.scan() {
            return None;
        }
        let origins = source.comparison().recorded_sources()?;
        let scan_run = i64::from(source.scan_run());
        let request = i64::from(origins.request_ordinal);
        let certificate = i64::from(origins.certificate_ordinal);
        let bytes = source.encode()?;
        self.rt
            .block_on(
                self.tx
                    .execute(INSERT, &[&run, &scan_run, &request, &certificate, &bytes]),
            )
            .ok()?;
        // Check the winner of a concurrent insert against both role bindings.
        let saved = self.x509_request_comparison(run)?;
        (&saved == source).then_some(())
    }

    pub(super) fn x509_request_comparison(&self, run: i64) -> Option<Source> {
        let row = self
            .rt
            .block_on(self.tx.query_opt(READ, &[&run, &(MAX_BYTES as i32)]))
            .ok()??;
        let scan = scan_from_row(&row).ok()?;
        let scan_run: i64 = row.try_get(2).ok()?;
        let request: i64 = row.try_get(3).ok()?;
        let certificate: i64 = row.try_get(4).ok()?;
        let bytes: &[u8] = row.try_get(5).ok()?;
        checked_archive(scan_run, [request, certificate], &scan, bytes)
    }
}

fn checked_archive(
    scan_run: i64,
    positions: [i64; 2],
    scan: &Snapshot,
    bytes: &[u8],
) -> Option<Source> {
    let source = Source::decode(bytes)?;
    let origins = source.comparison().recorded_sources()?;
    let ordinals = [
        i64::from(origins.request_ordinal),
        i64::from(origins.certificate_ordinal),
    ];
    (scan_run == i64::from(source.scan_run())
        && positions == ordinals
        && source.scan() == scan
        && source.encode()? == bytes)
        .then_some(source)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::{
        file_objects::history::Capture,
        graph::timestamp,
        scan_lineage::ScanLineage,
        x509::{
            request::{Comparison, RecordedSources},
            Algorithm,
        },
    };
    use serde_json::json;

    #[test]
    fn x509_request_archive_checks_canonical_bytes_and_each_binding() {
        let fixture = include_bytes!("../../../../fixtures/scan-lineage-v1.json");
        let scan = ScanLineage::decode(fixture).unwrap().scan().clone();
        let completed_at = scan.capture_run().completed_at.unwrap();
        let observed_at = timestamp(&completed_at).unwrap().timestamp() + 60;
        let comparison = Comparison::new(observed_at, Algorithm::Ec, Algorithm::Ec, true)
            .unwrap()
            .with_recorded_sources(RecordedSources {
                capture: Capture {
                    sequence: 17,
                    completed_at,
                    complete: true,
                    profile_registry_version: 2,
                    candidates: 2,
                },
                request_ordinal: 1,
                certificate_ordinal: 0,
            })
            .unwrap();
        let source = Source::new(71, scan.clone(), comparison).unwrap();
        let mut bytes = source.encode().unwrap();
        assert_eq!(checked_archive(71, [1, 0], &scan, &bytes), Some(source));
        assert!(checked_archive(72, [1, 0], &scan, &bytes).is_none());
        assert!(checked_archive(71, [0, 1], &scan, &bytes).is_none());

        let mut reordered =
            serde_json::from_slice::<serde_json::Value>(fixture).unwrap()["scan"].clone();
        reordered["profiles"] = json!(["ssh-public", "dotenv"]);
        let reordered = Snapshot::decode(&serde_json::to_vec(&reordered).unwrap()).unwrap();
        assert_eq!(scan.summary(), reordered.summary());
        assert!(checked_archive(71, [1, 0], &reordered, &bytes).is_none());

        bytes.push(b' ');
        assert!(Source::decode(&bytes).is_some());
        assert!(checked_archive(71, [1, 0], &scan, &bytes).is_none());
    }
}
