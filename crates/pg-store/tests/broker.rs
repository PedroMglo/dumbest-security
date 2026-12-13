#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![forbid(unsafe_code)]
#[path = "../../storage/tests/common/mod.rs"]
mod common;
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
    assert!(pg.sql("GRANT UPDATE ON ds_private.coverage_v1 TO ds_coverage"));
    refused("get", "1", b"");
    assert!(pg.sql("REVOKE UPDATE ON ds_private.coverage_v1 FROM ds_coverage"));
    assert!(invoke("get", "1", b"").status.success());
    assert!(pg.sql("ALTER ROLE ds_coverage CREATEDB"));
    refused("put", "3", &first);
    assert!(pg.stop());
}
