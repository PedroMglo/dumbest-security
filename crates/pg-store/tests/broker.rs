#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![forbid(unsafe_code)]
#[path = "../../storage/tests/common/mod.rs"]
mod common;
#[path = "../../storage/tests/common/projection.rs"]
mod contract;
use common::Cluster;
use ds_domain::{
    coverage::{ScanStop, Summary},
    snapshot::Snapshot,
    ScanReport, SkipReason,
};
use std::{
    io::{BufRead, BufReader, Write},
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
        let mut command = Command::new(env!("CARGO_BIN_EXE_ds-pg-store"));
        command
            .env_clear()
            .arg(op)
            .arg(&pg.root)
            .args(["55436", "postgres"]);
        if !id.is_empty() {
            command.arg(id);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(body);
        child.wait_with_output().unwrap()
    };
    let page = |command, after| {
        let result = invoke(command, after, b"");
        assert!(result.status.success());
        assert!(result.stderr.is_empty());
        serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap()
    };
    let list = |after| page("list-scans", after);
    let summaries = |after| page("list-scan-summaries", after);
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
    assert_eq!(
        list(""),
        serde_json::json!({"schema_version":1,"runs":[],"next_after":null})
    );
    assert_eq!(
        summaries(""),
        serde_json::json!({"schema_version":1,"items":[],"next_after":null})
    );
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
    let mut stopped = ScanReport {
        visited: 1,
        stopped_by: Some(ScanStop::EntryLimit),
        ..ScanReport::default()
    };
    stopped.skip(SkipReason::BudgetExhausted);
    let expected = Summary::from_scan(&stopped).unwrap();
    assert!(invoke("put", "3", &serde_json::to_vec(&expected).unwrap())
        .status
        .success());
    let loaded = invoke("get", "3", b"");
    assert!(loaded.status.success());
    assert_eq!(Summary::decode(&loaded.stdout), Some(expected));
    let mut contradictory: serde_json::Value = serde_json::from_slice(&loaded.stdout).unwrap();
    contradictory["stopped_by"] = serde_json::json!("cancelled");
    refused("put", "4", &serde_json::to_vec(&contradictory).unwrap());
    contract::exercise(|run, _, _, projection| {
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
    assert!(pg.sql("ALTER ROLE ds_coverage SET default_transaction_isolation='repeatable read'"));
    contract::exercise_concurrent(|run, [a, b]| {
        let id = run.as_str();
        let left = serde_json::to_vec(&a.snapshot).unwrap();
        let right = serde_json::to_vec(&b.snapshot).unwrap();
        let accepted = contract::concurrent(
            || invoke("put-scan", id, &left),
            || invoke("put-scan", id, &right),
        )
        .map(|result| {
            if result.status.success() {
                assert!(result.stderr.is_empty());
                true
            } else {
                assert_eq!(result.status.code(), Some(1));
                assert!(result.stdout.is_empty());
                assert_eq!(result.stderr, b"{\"error\":\"storage_refused\"}\n");
                false
            }
        });
        let counts = invoke("get", id, b"");
        let read = invoke("get-scan", id, b"");
        assert!(counts.status.success() && read.status.success());
        (
            accepted,
            Summary::decode(&counts.stdout).unwrap(),
            Snapshot::decode(&read.stdout).unwrap(),
        )
    });
    assert!(pg.sql("DO $$ BEGIN IF (SELECT count(*) FROM ds_private.scan_v1)<>6 THEN RAISE EXCEPTION 'count'; END IF; END $$"));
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
        (
            "ALTER TABLE ds_private.scan_v1 DROP CONSTRAINT scan_v1_pkey",
            "ALTER TABLE ds_private.scan_v1 ADD PRIMARY KEY(run_id)",
        ),
        (
            "ALTER TABLE ds_private.scan_v1 DROP CONSTRAINT scan_v1_run_id_fkey",
            "ALTER TABLE ds_private.scan_v1 ADD FOREIGN KEY(run_id) REFERENCES ds_private.coverage_v1(run_id)",
        ),
        (
            "ALTER TABLE ds_private.scan_v1 DROP CONSTRAINT scan_v1_run_id_fkey;
             ALTER TABLE ds_private.scan_v1 ADD FOREIGN KEY(run_id) REFERENCES ds_private.coverage_v1(run_id) NOT VALID",
            "ALTER TABLE ds_private.scan_v1 VALIDATE CONSTRAINT scan_v1_run_id_fkey",
        ),
        (
            "ALTER TABLE ds_private.scan_v1 DISABLE TRIGGER ALL",
            "ALTER TABLE ds_private.scan_v1 ENABLE TRIGGER ALL",
        ),
        (
            "ALTER TABLE ds_private.scan_v1 ALTER COLUMN projection SET DEFAULT ''::bytea",
            "ALTER TABLE ds_private.scan_v1 ALTER COLUMN projection DROP DEFAULT",
        ),
    ] {
        assert!(pg.sql(grant));
        refused("get-scan", "10", b"");
        refused("put-scan", "12", &body);
        refused("list-scans", "", b"");
        assert!(pg.sql(revoke));
        assert!(invoke("get-scan", "10", b"").status.success());
        refused("get", "12", b"");
    }
    let mut locker = pg
        .command("psql")
        .args(["-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut locker_input = locker.stdin.take().unwrap();
    locker_input.write_all(
        b"BEGIN;\nLOCK TABLE ds_private.scan_v1 IN SHARE ROW EXCLUSIVE MODE;\nSELECT 'schema-locked';\n",
    ).unwrap();
    let mut ack = String::new();
    let mut locker_output = BufReader::new(locker.stdout.take().unwrap());
    locker_output.read_line(&mut ack).unwrap();
    assert_eq!(ack, "schema-locked\n");
    refused("get-scan", "10", b"");
    locker_input.write_all(b"ROLLBACK;\n").unwrap();
    drop(locker_input);
    assert!(locker.wait().unwrap().success());
    assert!(invoke("get-scan", "10", b"").status.success());
    let existing_runs = [10, 31, 32, 33, 34, 35, 39];
    assert_eq!(list("")["runs"], serde_json::json!(existing_runs));
    assert!(pg.sql(
        "INSERT INTO ds_private.coverage_v1 SELECT n,summary FROM generate_series(100,200) n
             CROSS JOIN ds_private.coverage_v1 WHERE run_id=10;
         INSERT INTO ds_private.scan_v1 SELECT n,projection FROM generate_series(100,200) n
             CROSS JOIN ds_private.scan_v1 WHERE run_id=10;"
    ));
    let first_page = list("");
    let expected: Vec<_> = existing_runs.into_iter().chain(100..=192).collect();
    assert_eq!(first_page["runs"], serde_json::json!(expected));
    assert_eq!(first_page["next_after"], 192);
    let cursor = first_page["next_after"].as_u64().unwrap().to_string();
    let second_page = list(&cursor);
    assert_eq!(
        second_page["runs"],
        serde_json::json!([193, 194, 195, 196, 197, 198, 199, 200])
    );
    assert!(second_page["next_after"].is_null());
    assert_eq!(list("4294967295")["runs"], serde_json::json!([]));
    let first_summaries = summaries("39");
    let runs = |page: &serde_json::Value| {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["run"].as_u64().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(runs(&first_summaries), (100..=107).collect::<Vec<_>>());
    assert_eq!(first_summaries["next_after"], 107);
    let capture = Snapshot::decode(&body).unwrap().capture_run();
    assert_eq!(
        first_summaries["items"][0],
        serde_json::json!({
            "run": 100,
            "started_at": capture.started_at,
            "completed_at": capture.completed_at,
            "summary": projection["summary"]
        })
    );
    assert_eq!(runs(&summaries("107")), (108..=115).collect::<Vec<_>>());
    assert_eq!(
        summaries("199"),
        serde_json::json!({"schema_version":1,"items":[{
            "run": 200,
            "started_at": capture.started_at,
            "completed_at": capture.completed_at,
            "summary": projection["summary"]
        }],"next_after":null})
    );
    assert!(pg.sql(
        "UPDATE ds_private.coverage_v1 SET summary=(SELECT summary FROM ds_private.coverage_v1
         WHERE run_id=1) WHERE run_id=108"
    ));
    refused("list-scan-summaries", "39", b"");
    assert!(pg.sql(
        "UPDATE ds_private.coverage_v1 SET summary=(SELECT summary FROM ds_private.coverage_v1
         WHERE run_id=10) WHERE run_id=108"
    ));
    assert_eq!(summaries("39"), first_summaries);
    refused("list-scan-summaries", "01", b"");
    refused("list-scan-summaries", "4294967296", b"");
    refused("list-scans", "01", b"");
    refused("list-scans", "4294967296", b"");
    assert!(pg.sql("GRANT DELETE ON ds_private.scan_v1 TO ds_coverage"));
    refused("get-scan", "10", b"");
    assert!(pg.sql("REVOKE DELETE ON ds_private.scan_v1 FROM ds_coverage"));
    assert!(pg.sql("UPDATE ds_private.scan_v1 SET projection='bad'::bytea WHERE run_id=10"));
    refused("get-scan", "10", b"");
    refused("list-scan-summaries", "", b"");
    assert!(pg.sql("GRANT UPDATE ON ds_private.coverage_v1 TO ds_coverage"));
    refused("get", "1", b"");
    assert!(pg.sql("REVOKE UPDATE ON ds_private.coverage_v1 FROM ds_coverage"));
    assert!(invoke("get", "1", b"").status.success());
    assert!(pg.sql("ALTER ROLE ds_coverage SET session_replication_role='replica'"));
    refused("get-scan", "31", b"");
    refused("list-scans", "", b"");
    assert!(pg.sql("ALTER ROLE ds_coverage RESET session_replication_role"));
    assert!(invoke("get-scan", "31", b"").status.success());
    assert!(pg.sql("ALTER ROLE ds_coverage CREATEDB"));
    refused("put", "3", &first);
    assert!(pg.stop());
}
