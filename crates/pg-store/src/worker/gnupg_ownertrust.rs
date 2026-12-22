//! Preserve the reviewed declaration with the exact archived scan binding.
use super::{number, scan_from_row, Broker};
use ds_domain::{
    openpgp::gnupg::ownertrust::transfer::{Source, MAX_BYTES},
    snapshot::{Snapshot, SnapshotReader},
    RunId,
};

const INSERT: &str = "INSERT INTO ds_private.gnupg_ownertrust_v1(run_id,scan_run_id,snapshot)
    VALUES ($1,$2,$3) ON CONFLICT (run_id) DO NOTHING";

const READ: &str = "SELECT
    CASE WHEN octet_length(s.projection) BETWEEN 1 AND 524288 THEN s.projection END,
    CASE WHEN octet_length(c.summary) BETWEEN 1 AND 4096 THEN c.summary END,
    a.scan_run_id, CASE WHEN octet_length(a.snapshot) BETWEEN 1 AND $2 THEN a.snapshot END
    FROM ds_private.gnupg_ownertrust_v1 a
    JOIN ds_private.scan_v1 s ON s.run_id=a.scan_run_id
    JOIN ds_private.coverage_v1 c ON c.run_id=s.run_id
    WHERE a.run_id=$1";

impl Broker<'_> {
    pub(super) fn put_gnupg_ownertrust(&mut self, run: &RunId, source: &Source) -> Option<()> {
        let run = number(run)?;
        let scan_id = RunId::parse(&source.scan_run().to_string())?;
        let scan = self.read_snapshot(&scan_id).ok()??;
        if &scan != source.scan() {
            return None;
        }
        let scan_run = i64::from(source.scan_run());
        let bytes = source.encode()?;
        self.rt
            .block_on(self.tx.execute(INSERT, &[&run, &scan_run, &bytes]))
            .ok()?;
        // Check the winner of a concurrent insert against the whole original binding.
        let saved = self.gnupg_ownertrust(run)?;
        (&saved == source).then_some(())
    }

    pub(super) fn gnupg_ownertrust(&self, run: i64) -> Option<Source> {
        let row = self
            .rt
            .block_on(self.tx.query_opt(READ, &[&run, &(MAX_BYTES as i32)]))
            .ok()??;
        let scan = scan_from_row(&row).ok()?;
        let scan_run: i64 = row.try_get(2).ok()?;
        let bytes: &[u8] = row.try_get(3).ok()?;
        checked_archive(scan_run, &scan, bytes)
    }
}

fn checked_archive(scan_run: i64, scan: &Snapshot, bytes: &[u8]) -> Option<Source> {
    let source = Source::decode(bytes)?;
    (i64::from(source.scan_run()) == scan_run && source.scan() == scan && source.encode()? == bytes)
        .then_some(source)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::{
        file_objects::history::Capture,
        openpgp::{
            gnupg::ownertrust::{Assignment, Coverage, Level, RecordedSources, Review},
            OpenPgpSnapshot,
        },
        scan_lineage::ScanLineage,
    };

    #[test]
    fn refuses_rebound_or_modified_ownertrust_archive_sources() {
        let scan = ScanLineage::decode(include_bytes!("../../../../fixtures/scan-lineage-v1.json"))
            .unwrap()
            .scan()
            .clone();
        let inventory = OpenPgpSnapshot::decode(include_bytes!(
            "../../../../fixtures/openpgp-snapshot-v1.json"
        ))
        .unwrap();
        let review = Review::new(
            inventory,
            vec![Assignment {
                record: 0,
                key: 0,
                level: Level::Marginal,
                disabled: true,
            }],
            Coverage::default(),
        )
        .unwrap()
        .with_recorded_sources(RecordedSources {
            capture: Capture {
                sequence: 17,
                completed_at: scan.capture_run().completed_at.unwrap(),
                complete: true,
                profile_registry_version: 2,
                candidates: 2,
            },
            keyring_ordinal: 1,
            export_ordinal: 0,
        })
        .unwrap();
        let source = Source::new(71, scan.clone(), review).unwrap();
        let mut bytes = source.encode().unwrap();
        assert_eq!(checked_archive(71, &scan, &bytes).as_ref(), Some(&source));
        assert!(checked_archive(72, &scan, &bytes).is_none());
        let mut modified = serde_json::to_value(&scan).unwrap();
        modified["profiles"].as_array_mut().unwrap().swap(0, 1);
        let modified = Snapshot::decode(&serde_json::to_vec(&modified).unwrap()).unwrap();
        assert_eq!(modified.summary(), scan.summary());
        assert!(checked_archive(71, &modified, &bytes).is_none());
        bytes.push(b' ');
        assert!(checked_archive(71, &scan, &bytes).is_none());
    }
}
