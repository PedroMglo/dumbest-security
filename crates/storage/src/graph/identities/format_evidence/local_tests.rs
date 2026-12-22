use super::*;
use crate::graph::identities::Declaration;
use ds_domain::{
    formats::Format, graph::ValidationMode, path_hex, Candidate, CandidateKind, Evidence,
    ScanReport,
};

fn catalog(domain: &str) -> SqliteGraphCatalog {
    let mut db = SqliteGraphCatalog::in_memory(domain, ValidationMode::Catalog).unwrap();
    db.bind_test_domain();
    db.connection
        .execute_batch(include_str!(
            "../../../../../../migrations/sqlite/0004_history.sql"
        ))
        .unwrap();
    db.connection
        .execute("INSERT INTO local_identity VALUES(1,?1)", [[1u8; 32]])
        .unwrap();
    db.connection
        .pragma_update(None, "user_version", 2)
        .unwrap();
    let tx = db.connection.transaction().unwrap();
    crate::graph::local::upgrade(&tx).unwrap();
    tx.commit().unwrap();
    db.persistent = true;
    let run = RunId::parse("capture").unwrap();
    let report = ScanReport {
        visited: 1,
        regular_file_visits: 1,
        unmatched_regular_file_visits: 1,
        candidates: vec![Candidate {
            path_hex: path_hex(b"/synthetic/input"),
            kind: CandidateKind::UnprofiledFile,
            profile_id: "unprofiled-file".into(),
            size_bytes: 32,
            evidence: Evidence::MetadataOnly,
        }],
        ..ScanReport::default()
    };
    let at = "2026-03-01T00:00:00Z";
    let graph = ds_discovery::projection::snapshot(&report, domain, at, at).unwrap();
    db.record_scan(&run, &graph, &report, &["/synthetic".into()], true)
        .unwrap();
    db.declare_identity(
        &run,
        "occ.00000",
        Declaration {
            event: 1,
            prior: None,
            asset: 7,
            version: 1,
            effective: at,
        },
    )
    .unwrap();
    db
}

#[test]
fn local_identity_attachment_refuses_canonical_reports_without_verified_origins() {
    let source = RunId::parse("unbound").unwrap();
    let snapshot =
        FormatSnapshot::new("2026-03-02T00:00:00Z", vec![(Format::JsonObject, false)]).unwrap();
    for domain in [DOMAIN, "domain.local"] {
        let mut db = catalog(domain);
        // Simulate canonical stored data without a source-binding row. A local
        // public import is refused independently, before this boundary.
        let tx = db.connection.transaction().unwrap();
        ReportTable::Formats
            .write(&tx, &source, &snapshot.encode().unwrap())
            .unwrap();
        tx.commit().unwrap();
        let result = db.declare_identity_format(1, 0, "2026-03-03T00:00:00Z", Some((&source, 0)));
        if domain == DOMAIN {
            assert_eq!(result, Ok(1));
        } else {
            assert_eq!(result, Err(InvalidRecord));
            assert!(db.verify().is_err());
        }
    }
}
