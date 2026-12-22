//! Shared synthetic storage contract. Each backend receives the same cases
//! through its own production boundary and returns the decoded records.
use ds_domain::{
    coverage::Summary,
    graph::ValidatedGraph,
    path_hex,
    snapshot::{filename_graph, Snapshot, DOMAIN},
    Candidate, CandidateKind, Evidence, RunId, ScanReport, SkipReason,
    UNPROFILED_INVENTORY_VERSION,
};
use std::{sync::Barrier, thread};

pub struct ProjectionCase {
    pub report: ScanReport,
    pub graph: ValidatedGraph,
    pub snapshot: Snapshot,
}

fn fixture(count: u64, partial: bool, include_unprofiled: bool) -> ProjectionCase {
    let mut report = ScanReport {
        visited: count + 2,
        regular_file_visits: count + 1,
        unmatched_regular_file_visits: 1,
        ..Default::default()
    };
    if include_unprofiled {
        report.profile_registry_version = UNPROFILED_INVENTORY_VERSION;
    }
    if partial {
        report.skip(SkipReason::BudgetExhausted);
    }
    for i in 0..count {
        let (suffix, profile) = if i.is_multiple_of(2) {
            ("json", "structured-config")
        } else {
            ("env", "dotenv")
        };
        report.candidates.push(Candidate {
            path_hex: path_hex(format!("/synthetic/CANARY-{i:04}.{suffix}").as_bytes()),
            kind: CandidateKind::ConfigurationCandidate,
            profile_id: profile.into(),
            size_bytes: i + 1,
            evidence: Evidence::FilenameOnly,
        });
    }
    if include_unprofiled {
        report.candidates.push(Candidate {
            path_hex: path_hex(b"/synthetic/CANARY-unprofiled"),
            kind: CandidateKind::UnprofiledFile,
            profile_id: "unprofiled-file".into(),
            size_bytes: 12,
            evidence: Evidence::MetadataOnly,
        });
    }
    let summary = Summary::from_scan(&report).unwrap();
    let graph = filename_graph(
        &summary,
        DOMAIN,
        "2026-01-01T00:00:00+00:00",
        "2026-01-01T00:00:01.123456789+00:00",
        report.candidates.iter().map(|c| c.profile_id.as_str()),
    )
    .unwrap();
    let snapshot = Snapshot::from_graph(summary, &graph).unwrap();
    ProjectionCase {
        report,
        graph,
        snapshot,
    }
}

pub fn exercise(
    mut round_trip: impl FnMut(&RunId, &ScanReport, &ValidatedGraph, &Snapshot) -> (Summary, Snapshot),
) {
    for (number, count, partial, unprofiled) in [
        (31, 0, false, false),
        (32, 7, true, false),
        (33, 256, false, false),
        (39, 7, false, true),
    ] {
        let run = RunId::parse(&number.to_string()).unwrap();
        let ProjectionCase {
            report,
            graph,
            snapshot,
        } = fixture(count, partial, unprofiled);
        for _ in 0..2 {
            let (actual, loaded) = round_trip(&run, &report, &graph, &snapshot);
            assert_eq!(&actual, snapshot.summary());
            assert_eq!(snapshot, loaded);
            assert_eq!(loaded.graph().unwrap().graph(), graph.graph());
            assert_eq!(loaded.graph().unwrap().has_incomplete_coverage(), partial);
            let wire = serde_json::to_string(&loaded).unwrap();
            for forbidden in [
                "CANARY",
                "path_hex",
                "size_bytes",
                "location_tag",
                "scope_tag",
                "domain_id",
            ] {
                assert!(!wire.contains(forbidden));
            }
        }
    }
}

pub fn exercise_concurrent(
    mut write_and_read: impl FnMut(&RunId, [&ProjectionCase; 2]) -> ([bool; 2], Summary, Snapshot),
) {
    let a = fixture(256, false, false);
    let b = fixture(257, true, false);
    for (number, writes, same) in [(34, [&a, &a], true), (35, [&a, &b], false)] {
        let run = RunId::parse(&number.to_string()).unwrap();
        let (accepted, counts, snapshot) = write_and_read(&run, writes);
        assert_eq!(
            accepted.into_iter().filter(|ok| *ok).count(),
            if same { 2 } else { 1 }
        );
        let winner = writes[usize::from(!accepted[0])];
        assert_eq!(&counts, winner.snapshot.summary());
        assert_eq!(snapshot, winner.snapshot);
        assert_eq!(snapshot.graph().unwrap().graph(), winner.graph.graph());
    }
}

pub fn concurrent<T: Send>(a: impl FnOnce() -> T + Send, b: impl FnOnce() -> T + Send) -> [T; 2] {
    let start = Barrier::new(2);
    thread::scope(|s| {
        let start = &start;
        let first = s.spawn(move || {
            start.wait();
            a()
        });
        start.wait();
        let second = b();
        [first.join().unwrap(), second]
    })
}
