//! Archive both exact redacted captures and the ownertrust comparison.
use super::{number, scan_from_columns, Broker};
use ds_domain::{
    openpgp::gnupg::ownertrust::comparison::{
        archive::{Page, Summary, PAGE_SIZE},
        transfer::{Source, MAX_BYTES},
    },
    snapshot::{Snapshot, SnapshotReader},
    RunId,
};

const INSERT: &str = "INSERT INTO ds_private.gnupg_ownertrust_comparison_v1
    (run_id,earlier_scan_run_id,later_scan_run_id,snapshot)
    VALUES ($1,$2,$3,$4) ON CONFLICT (run_id) DO NOTHING";

const LIST: &str = "SELECT run_id FROM ds_private.gnupg_ownertrust_comparison_v1
    WHERE run_id>$1 ORDER BY run_id LIMIT $2";

const READ: &str = "SELECT
    CASE WHEN octet_length(early.projection) BETWEEN 1 AND 524288 THEN early.projection END,
    CASE WHEN octet_length(early_coverage.summary) BETWEEN 1 AND 4096 THEN early_coverage.summary END,
    CASE WHEN octet_length(late.projection) BETWEEN 1 AND 524288 THEN late.projection END,
    CASE WHEN octet_length(late_coverage.summary) BETWEEN 1 AND 4096 THEN late_coverage.summary END,
    a.earlier_scan_run_id, a.later_scan_run_id,
    CASE WHEN octet_length(a.snapshot) BETWEEN 1 AND $2 THEN a.snapshot END
    FROM ds_private.gnupg_ownertrust_comparison_v1 a
    JOIN ds_private.scan_v1 early ON early.run_id=a.earlier_scan_run_id
    JOIN ds_private.coverage_v1 early_coverage ON early_coverage.run_id=early.run_id
    JOIN ds_private.scan_v1 late ON late.run_id=a.later_scan_run_id
    JOIN ds_private.coverage_v1 late_coverage ON late_coverage.run_id=late.run_id
    WHERE a.run_id=$1";

impl Broker<'_> {
    pub(super) fn put_gnupg_ownertrust_comparison(
        &mut self,
        run: &RunId,
        source: &Source,
    ) -> Option<()> {
        let run = number(run)?;
        let scans = source.scans();
        for (number, expected) in scans {
            let id = RunId::parse(&number.to_string())?;
            if &self.read_snapshot(&id).ok()?? != expected {
                return None;
            }
        }
        let [earlier, later] = scans.map(|(number, _)| i64::from(number));
        let bytes = source.encode()?;
        self.rt
            .block_on(self.tx.execute(INSERT, &[&run, &earlier, &later, &bytes]))
            .ok()?;
        (&self.gnupg_ownertrust_comparison(run)? == source).then_some(())
    }

    pub(super) fn gnupg_ownertrust_comparison(&self, run: i64) -> Option<Source> {
        let row = self
            .rt
            .block_on(self.tx.query_opt(READ, &[&run, &(MAX_BYTES as i32)]))
            .ok()??;
        let earlier = scan_from_columns(&row, 0).ok()?;
        let later = scan_from_columns(&row, 2).ok()?;
        let runs = [row.try_get(4).ok()?, row.try_get(5).ok()?];
        checked_archive(runs, [&earlier, &later], row.try_get(6).ok()?)
    }

    pub(super) fn list_gnupg_ownertrust_comparisons(&self, after: Option<&RunId>) -> Option<Page> {
        let mut last = match after {
            Some(id) => number(id)?,
            None => 0,
        };
        let limit = (PAGE_SIZE + 1) as i64;
        let rows = self
            .rt
            .block_on(self.tx.query(LIST, &[&last, &limit]))
            .ok()?;
        if rows.len() > PAGE_SIZE + 1 {
            return None;
        }
        let mut window = Vec::with_capacity(rows.len());
        // Fetch one full archive at a time, including the continuation row.
        for row in rows {
            let id: i64 = row.try_get(0).ok()?;
            if id <= last {
                return None;
            }
            let run = RunId::parse(&u32::try_from(id).ok()?.to_string())?;
            let source = self.gnupg_ownertrust_comparison(id)?;
            window.push(Summary::new(&run, source.comparison())?);
            last = id;
        }
        Page::from_window(window)
    }
}

fn checked_archive(runs: [i64; 2], snapshots: [&Snapshot; 2], bytes: &[u8]) -> Option<Source> {
    let source = Source::decode(bytes)?;
    if source
        .scans()
        .into_iter()
        .zip(runs.into_iter().zip(snapshots))
        .any(|((run, scan), (expected_run, expected_scan))| {
            i64::from(run) != expected_run || scan != expected_scan
        })
    {
        return None;
    }
    (source.encode()? == bytes).then_some(source)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::Request;
    use ds_domain::{
        file_objects::history::Capture,
        openpgp::{
            gnupg::ownertrust::{
                comparison::Comparison, Assignment, Coverage, Level, RecordedSources, Review,
            },
            OpenPgpSnapshot,
        },
        scan_lineage::ScanLineage,
    };
    use std::ffi::OsStr;

    #[test]
    fn archive_list_request_accepts_only_canonical_numeric_cursors_and_no_body() {
        let command = "list-gnupg-ownertrust-comparisons";
        assert!(matches!(
            Request::parse(command, None),
            Some(Request::ListGnuPgOwnertrustComparisons(None))
        ));
        let valid = Request::parse(command, Some(OsStr::new("4294967295"))).unwrap();
        assert_eq!(valid.input_limit(), 0);
        assert!(matches!(
            valid,
            Request::ListGnuPgOwnertrustComparisons(Some(run)) if run.as_str() == "4294967295"
        ));
        for value in ["0", "081", "4294967296", "trust-comparison"] {
            assert!(Request::parse(command, Some(OsStr::new(value))).is_none());
        }
    }

    #[test]
    fn replay_requires_the_original_ordered_scan_numbers_and_projections() {
        let earlier =
            ScanLineage::decode(include_bytes!("../../../../fixtures/scan-lineage-v1.json"))
                .unwrap()
                .scan()
                .clone();
        let mut later = serde_json::to_value(&earlier).unwrap();
        later["completed_ns"] = serde_json::json!(earlier.completed_ns() + 1_000_000_000);
        let later = Snapshot::decode(&serde_json::to_vec(&later).unwrap()).unwrap();
        let review = |when: &str, level| {
            let inventory = include_str!("../../../../fixtures/openpgp-snapshot-v1.json")
                .replace("2026-03-01T00:00:00Z", when);
            Review::new(
                OpenPgpSnapshot::decode(inventory.as_bytes()).unwrap(),
                vec![Assignment {
                    record: 0,
                    key: 0,
                    level,
                    disabled: true,
                }],
                Coverage::default(),
            )
            .unwrap()
        };
        let capture = |scan: &Snapshot, sequence| RecordedSources {
            capture: Capture {
                sequence,
                completed_at: scan.capture_run().completed_at.unwrap(),
                complete: true,
                profile_registry_version: 2,
                candidates: 2,
            },
            keyring_ordinal: 0,
            export_ordinal: 1,
        };
        let comparison = Comparison::new(
            review("2026-03-01T00:00:00Z", Level::Ultimate),
            review("2026-03-02T00:00:00Z", Level::Full),
            "2026-03-02T00:00:00Z",
            vec![[0, 0]],
        )
        .unwrap()
        .with_recorded_sources([capture(&earlier, 17), capture(&later, 18)])
        .unwrap();
        let source = Source::new([71, 72], [earlier.clone(), later.clone()], comparison).unwrap();
        let bytes = source.encode().unwrap();
        assert_eq!(
            checked_archive([71, 72], [&earlier, &later], &bytes).as_ref(),
            Some(&source)
        );
        assert!(checked_archive([71, 73], [&earlier, &later], &bytes).is_none());
        assert!(checked_archive([72, 71], [&later, &earlier], &bytes).is_none());
        let mut reordered = serde_json::to_value(&later).unwrap();
        reordered["profiles"].as_array_mut().unwrap().swap(0, 1);
        let reordered = Snapshot::decode(&serde_json::to_vec(&reordered).unwrap()).unwrap();
        assert!(checked_archive([71, 72], [&earlier, &reordered], &bytes).is_none());
        let mut bad = serde_json::to_value(&source).unwrap();
        bad["comparison"]["later"]["sources"]["capture"]["candidates"] = serde_json::json!(3);
        assert!(Source::decode(&serde_json::to_vec(&bad).unwrap()).is_none());
    }
}
