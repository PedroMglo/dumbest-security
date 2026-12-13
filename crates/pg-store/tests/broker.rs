#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![forbid(unsafe_code)]
#[path = "../../storage/tests/common/mod.rs"]
mod common;
#[path = "../../storage/tests/common/projection.rs"]
mod contract;
use common::Cluster;
use ds_domain::{coverage::Summary, ScanReport};
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn isolated_broker_rejects_noncanonical_data_and_conflicts() {
    let mut pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    assert!(pg.sql(include_str!("../../../migrations/postgres/0004_scan.sql")));
    let invoke = |op: &str, id: &str, body: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ds-pg-store"))
            .env_clear()
            .arg(op)
            .arg(&pg.root)
            .args(["55436", "postgres", id])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(body);
        child.wait_with_output().unwrap()
    };
    let bytes = |n| {
        serde_json::to_vec(
            &Summary::from_scan(&ScanReport {
                visited: n,
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap()
    };
    let first = bytes(1);
    let put = invoke("put", "1", &first);
    assert!(
        put.status.success(),
        "broker exited {:?}, diagnostic {}",
        put.status.code(),
        String::from_utf8_lossy(&put.stderr)
    );
    assert!(put.stderr.is_empty());
    assert!(invoke("put", "1", &first).status.success());
    let refused = |op: &str, id: &str, input: &[u8]| {
        let r = invoke(op, id, input);
        assert_eq!(r.status.code(), Some(1));
        assert!(r.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&r.stderr).trim(),
            r#"{"error":"storage_refused"}"#
        );
    };
    refused("put", "1", &bytes(2));
    let mut invalid: serde_json::Value = serde_json::from_slice(&first).unwrap();
    invalid["path"] = serde_json::json!("SYNTHETIC-CANARY");
    refused("put", "2", &serde_json::to_vec(&invalid).unwrap());
    refused("put", "2", &[b'a'; 4097]);
    refused("get", "2", b"");
    refused("get", "01", b"");
    let loaded = invoke("get", "1", b"");
    assert!(loaded.status.success());
    assert_eq!(Summary::decode(&loaded.stdout), Summary::decode(&first));
    assert!(pg.sql("DO $$ BEGIN IF (SELECT count(*) FROM ds_private.coverage_v1)<>1 THEN RAISE EXCEPTION 'count'; END IF; END $$"));
    contract::exercise(|run, _, _, projection| {
        use ds_domain::snapshot::Snapshot;
        let id = run.as_str();
        let body = serde_json::to_vec(projection).unwrap();
        assert!(invoke("put-scan", id, &body).status.success());
        let summary = invoke("get", id, b"");
        let read = invoke("get-scan", id, b"");
        assert!(summary.status.success() && read.status.success());
        (
            Summary::decode(&summary.stdout).unwrap(),
            Snapshot::decode(&read.stdout).unwrap(),
        )
    });
    assert!(pg.sql("DO $$ BEGIN IF (SELECT count(*) FROM ds_private.scan_v1)<>3 THEN RAISE EXCEPTION 'count'; END IF; END $$"));
    // Even a structurally valid bytea returned by the server must pass the
    // same typed boundary before it can reach stdout.
    assert!(pg.sql(
        "INSERT INTO ds_private.coverage_v1 VALUES (2,convert_to('SYNTHETIC-CANARY','UTF8'))"
    ));
    refused("get", "2", b"");
    use std::os::unix::fs::PermissionsExt;
    let endpoint = pg.root.join(".s.PGSQL.55436");
    std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o770)).unwrap();
    refused("get", "1", b"");
    std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(invoke("get", "1", b"").status.success());
    let projection = serde_json::json!({"schema_version":1,
    "started_ns":1700000000000000000i64,"completed_ns":1700000000001000000i64,
    "profiles":["dotenv"],"summary":{
        "schema_version":1,"profile_registry_version":2,"mode":"metadata_summary",
        "visited":1,"regular_file_visits":1,"unmatched_regular_file_visits":0,
        "unique_candidates":1,"skipped":{},"complete_within_requested_scope":true,"content_examined":false
    }});
    let body = serde_json::to_vec(&projection).unwrap();
    for _ in 0..2 {
        assert!(invoke("put-scan", "10", &body).status.success());
    }
    let read = invoke("get-scan", "10", b"");
    assert!(read.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&read.stdout).unwrap(),
        projection
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&invoke("get", "10", b"").stdout).unwrap(),
        projection["summary"]
    );
    let mut invalid = projection.clone();
    invalid["profiles"] = serde_json::json!(["SYNTHETIC-CANARY"]);
    refused("put-scan", "11", &serde_json::to_vec(&invalid).unwrap());
    refused("get", "11", b"");
    invalid["profiles"] = serde_json::json!(["archive"]);
    refused("put-scan", "10", &serde_json::to_vec(&invalid).unwrap());
    refused("put-scan", "1", &body);
    refused("get-scan", "1", b"");
    for (grant, revoke) in [
        (
            "GRANT UPDATE(projection) ON ds_private.scan_v1 TO ds_coverage",
            "REVOKE UPDATE(projection) ON ds_private.scan_v1 FROM ds_coverage",
        ),
        (
            "GRANT REFERENCES(run_id) ON ds_private.scan_v1 TO PUBLIC",
            "REVOKE REFERENCES(run_id) ON ds_private.scan_v1 FROM PUBLIC",
        ),
        (
            "GRANT SELECT ON ds_private.scan_v1 TO ds_coverage WITH GRANT OPTION",
            "REVOKE GRANT OPTION FOR SELECT ON ds_private.scan_v1 FROM ds_coverage",
        ),
        (
            "GRANT MAINTAIN ON ds_private.scan_v1 TO ds_coverage",
            "REVOKE MAINTAIN ON ds_private.scan_v1 FROM ds_coverage",
        ),
        (
            "GRANT TEMPORARY ON DATABASE postgres TO ds_coverage",
            "REVOKE TEMPORARY ON DATABASE postgres FROM ds_coverage",
        ),
        (
            "GRANT USAGE ON SCHEMA ds_private TO ds_coverage WITH GRANT OPTION",
            "REVOKE GRANT OPTION FOR USAGE ON SCHEMA ds_private FROM ds_coverage",
        ),
        (
            "ALTER TABLE ds_private.scan_v1 ADD COLUMN extra int",
            "ALTER TABLE ds_private.scan_v1 DROP COLUMN extra",
        ),
        (
            "ALTER TABLE ds_private.scan_v1 ENABLE ROW LEVEL SECURITY",
            "ALTER TABLE ds_private.scan_v1 DISABLE ROW LEVEL SECURITY",
        ),
    ] {
        assert!(pg.sql(grant));
        refused("get-scan", "10", b"");
        refused("put-scan", "12", &body);
        assert!(pg.sql(revoke));
        assert!(invoke("get-scan", "10", b"").status.success());
        refused("get", "12", b"");
    }
    assert!(pg.sql("GRANT DELETE ON ds_private.scan_v1 TO ds_coverage"));
    refused("get-scan", "10", b"");
    assert!(pg.sql("REVOKE DELETE ON ds_private.scan_v1 FROM ds_coverage"));
    assert!(pg.sql("UPDATE ds_private.scan_v1 SET projection='bad'::bytea WHERE run_id=10"));
    refused("get-scan", "10", b"");
    assert!(pg.sql("GRANT UPDATE ON ds_private.coverage_v1 TO ds_coverage"));
    refused("get", "1", b"");
    assert!(pg.sql("REVOKE UPDATE ON ds_private.coverage_v1 FROM ds_coverage"));
    assert!(invoke("get", "1", b"").status.success());
    assert!(pg.sql("ALTER ROLE ds_coverage CREATEDB"));
    refused("put", "3", &first);
    assert!(pg.stop());
}
