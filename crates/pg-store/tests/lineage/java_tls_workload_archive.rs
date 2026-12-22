use super::{
    broker_command, invoke, java_tls_workload_contract as contract, refused, result, Cluster,
    IsolatedBroker, Value, FIXTURE,
};
use ds_domain::{
    x509::java_tls::workloads::comparison::{
        storage::{Page, Store, MAX_STORED_BYTES, PAGE_SIZE},
        Comparison, MAX_BYTES,
    },
    RunId,
};
use serde_json::json;
use std::{fs, process::Stdio};

const PUT: &str = "put-java-tls-workload-comparison";
const GET: &str = "get-java-tls-workload-comparison";
const LIST: &str = "list-java-tls-workload-comparisons";
const REPLAY: &str = "replay-java-tls-workload-comparison";

impl Store for IsolatedBroker<'_> {
    type Error = ();

    fn put_java_tls_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &Comparison,
    ) -> Result<(), ()> {
        let out = invoke(self.0, PUT, run.as_str(), &comparison.encode().ok_or(())?);
        if out.status.success() && result(out) == json!({"stored":true}) {
            Ok(())
        } else {
            Err(())
        }
    }

    fn read_java_tls_workload_comparison(&self, run: &RunId) -> Result<Option<Comparison>, ()> {
        let out = invoke(self.0, GET, run.as_str(), b"");
        if out.status.success() {
            Ok(Some(Comparison::decode(&out.stdout).ok_or(())?))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_java_tls_workload_comparisons(&self, after: Option<&RunId>) -> Result<Page, ()> {
        let out = invoke(self.0, LIST, after.map_or("", RunId::as_str), b"");
        serde_json::from_value(result(out)).map_err(|_| ())
    }
}

#[test]
fn archived_java_tls_workload_comparisons_replay_through_the_isolated_broker() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0003_coverage.sql"
    )));
    let aligned = contract::comparison(true);
    let aligned_bytes = aligned.encode().unwrap();
    let first = contract::FIRST_RUN.to_string();
    let put = |run, body: &[u8]| invoke(&pg, PUT, run, body);
    let get = |run| invoke(&pg, GET, run, b"");
    let list = |after| invoke(&pg, LIST, after, b"");
    refused(put(&first, &aligned_bytes));
    refused(list(""));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0037_java_tls_workload_comparison.sql"
    )));
    contract::exercise(&mut IsolatedBroker(&pg));
    assert_eq!(
        result(put(&first, &[aligned_bytes.as_slice(), b"\n "].concat())),
        json!({"stored":true})
    );
    let mut invalid = json!(aligned);
    invalid["earlier"]["references"]["items"][0]["path"] = json!("synthetic-canary");
    refused(put("8401", &serde_json::to_vec(&invalid).unwrap()));
    refused(put("8401", &vec![b' '; MAX_BYTES + 1]));
    refused(get("8401"));
    assert!(!pg.sql(&format!(
        "INSERT INTO ds_private.java_tls_workload_comparison_v1 VALUES (8401, decode(repeat('00', {}), 'hex'))",
        MAX_STORED_BYTES + 1,
    )));
    for bad in ["0", "08441", "4294967296", "../"] {
        refused(list(bad));
    }
    let file = pg.root.join("regular-java-tls-comparison-output");
    refused(
        broker_command(&pg, GET, &first)
            .stdin(Stdio::null())
            .stdout(fs::File::create_new(&file).unwrap())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
            .wait_with_output()
            .unwrap(),
    );
    assert_eq!(fs::metadata(file).unwrap().len(), 0);

    let other = contract::comparison(false);
    let other_bytes = other.encode().unwrap();
    let [a, b] = std::thread::scope(|scope| {
        let a = scope.spawn(|| put("8400", &aligned_bytes));
        let b = scope.spawn(|| put("8400", &other_bytes));
        [a.join().unwrap(), b.join().unwrap()]
    });
    let winner = if a.status.success() {
        refused(b);
        aligned
    } else {
        refused(a);
        assert!(b.status.success());
        other
    };
    assert_eq!(result(get("8400")), json!(winner));
    assert!(pg.sql(
        "GRANT UPDATE(snapshot) ON ds_private.java_tls_workload_comparison_v1 TO ds_coverage"
    ));
    refused(put(&first, &aligned_bytes));
    refused(get(&first));
    refused(list("8440"));
    assert!(pg.sql(
        "REVOKE UPDATE(snapshot) ON ds_private.java_tls_workload_comparison_v1 FROM ds_coverage"
    ));
    let last = (contract::FIRST_RUN + PAGE_SIZE).to_string();
    assert!(pg.sql(&format!(
        "UPDATE ds_private.java_tls_workload_comparison_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id={last}"
    )));
    refused(get(&last));
    refused(list("8440"));
    assert!(get(&first).status.success());
}

#[test]
fn verifies_java_tls_archive_against_bound_sources_and_pinned_receipts() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0010_x509.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
        include_str!("../../../../migrations/postgres/0020_x509_comparison.sql"),
        include_str!("../../../../migrations/postgres/0026_x509_source.sql"),
        include_str!("../../../../migrations/postgres/0037_java_tls_workload_comparison.sql"),
    ] {
        assert!(pg.sql(migration));
    }

    let put = |cmd: &str, run: &str, body: &Value| {
        invoke(&pg, cmd, run, &serde_json::to_vec(body).unwrap())
    };
    let stored = json!({"stored":true});
    let mut archive = json!(contract::comparison(true));
    for (side, scan_run, report, sequence) in [("earlier", 71, "77", 1), ("later", 72, "78", 2)] {
        let review = &mut archive[side];
        let (lineage, source) = super::java_tls_replay::bound_source(review, scan_run);
        assert_eq!(
            result(put(
                "put-lineage-with-receipt",
                &scan_run.to_string(),
                &json!(lineage)
            )),
            json!({"stored":true,"sequence":sequence})
        );
        assert_eq!(
            result(invoke(
                &pg,
                "put-x509-source",
                report,
                &source.encode().unwrap()
            )),
            stored
        );
        review["references_through"] = json!(sequence);
        review["references"]["summary"]["receipt"] = json!(sequence);
        review["effective_ns"] = json!(review["effective_ns"].as_i64().unwrap() + 1);
    }

    assert_eq!(result(put(PUT, "220", &archive)), stored);
    let mut sources = json!({"schema_version":1,"certificates":"201","earlier":"77","later":"78"});
    refused(put(REPLAY, "220", &sources));
    assert_eq!(
        result(put("put-x509-comparison", "201", &archive["certificates"])),
        stored
    );
    assert_eq!(result(put(REPLAY, "220", &sources)), archive);

    let mut alternative = archive["certificates"].clone();
    alternative["matching_keys"] = json!([]);
    alternative["identical_certificates"] = json!([]);
    assert_ne!(alternative, archive["certificates"]);
    assert_eq!(
        result(put("put-x509-comparison", "202", &alternative)),
        stored
    );
    sources["certificates"] = json!("202");
    refused(put(REPLAY, "220", &sources));
    sources["certificates"] = json!("201");
    assert_eq!(
        result(put("put-x509", "79", &archive["later"]["inventory"])),
        stored
    );
    sources["later"] = json!("79");
    refused(put(REPLAY, "220", &sources));
    sources["later"] = json!("78");

    assert_eq!(
        result(invoke(&pg, "put-lineage-with-receipt", "73", FIXTURE)),
        json!({"stored":true,"sequence":3})
    );
    assert_eq!(result(put(REPLAY, "220", &sources)), archive);
    assert!(pg.sql("GRANT UPDATE(snapshot) ON ds_private.x509_comparison_v1 TO ds_coverage"));
    refused(put(REPLAY, "220", &sources));
    assert_eq!(result(invoke(&pg, GET, "220", b"")), archive);
}
