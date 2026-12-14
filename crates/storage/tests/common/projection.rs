//! Shared synthetic storage contract. Each backend receives the same cases
//! through its own production boundary and returns the decoded records.
use ds_domain::{
    coverage::Summary,
    graph::ValidatedGraph,
    path_hex,
    snapshot::{filename_graph, Snapshot, DOMAIN},
    Candidate, CandidateKind, Evidence, RunId, ScanReport, SkipReason,
};

pub fn exercise(
    mut round_trip: impl FnMut(&RunId, &ScanReport, &ValidatedGraph, &Snapshot) -> (Summary, Snapshot),
) {
    for (number, count, partial) in [(31, 0, false), (32, 7, true), (33, 256, false)] {
        let run = RunId::parse(&number.to_string()).unwrap();
        let mut report = ScanReport {
            visited: count + 2,
            regular_file_visits: count + 1,
            unmatched_regular_file_visits: 1,
            ..Default::default()
        };
        if partial {
            report.skip(SkipReason::BudgetExhausted);
        }
        for i in 0..count {
            let (suffix, profile) = if i % 2 == 0 {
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
        let summary = Summary::from_scan(&report).unwrap();
        let graph = filename_graph(
            &summary,
            DOMAIN,
            "2026-01-01T00:00:00+00:00",
            "2026-01-01T00:00:01.123456789+00:00",
            report.candidates.iter().map(|c| c.profile_id.as_str()),
        )
        .unwrap();
        let projection = Snapshot::from_graph(summary.clone(), &graph).unwrap();
        for _ in 0..2 {
            let (actual, loaded) = round_trip(&run, &report, &graph, &projection);
            assert_eq!(actual, summary);
            assert_eq!(projection, loaded);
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
