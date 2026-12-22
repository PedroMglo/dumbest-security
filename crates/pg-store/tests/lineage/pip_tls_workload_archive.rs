use super::{
    broker_command, invoke, pip_tls_workload_contract as contract, refused, result, Cluster,
    IsolatedBroker,
};
use ds_domain::{
    formats::lineage::pip_tls_workloads::comparison::{
        storage::{Page, Store, MAX_STORED_BYTES, PAGE_SIZE},
        Comparison, MAX_BYTES,
    },
    RunId,
};
use serde_json::json;
use std::{fs, process::Stdio};

impl Store for IsolatedBroker<'_> {
    type Error = ();

    fn put_pip_tls_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &Comparison,
    ) -> Result<(), ()> {
        let out = invoke(
            self.0,
            "put-pip-tls-workload-comparison",
            run.as_str(),
            &comparison.encode().ok_or(())?,
        );
        if out.status.success() && result(out) == json!({"stored":true}) {
            Ok(())
        } else {
            Err(())
        }
    }

    fn read_pip_tls_workload_comparison(&self, run: &RunId) -> Result<Option<Comparison>, ()> {
        let out = invoke(self.0, "get-pip-tls-workload-comparison", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(Comparison::decode(&out.stdout).ok_or(())?))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_pip_tls_workload_comparisons(&self, after: Option<&RunId>) -> Result<Page, ()> {
        let out = invoke(
            self.0,
            "list-pip-tls-workload-comparisons",
            after.map_or("", RunId::as_str),
            b"",
        );
        serde_json::from_value(result(out)).map_err(|_| ())
    }
}

#[test]
fn archived_pip_tls_workload_comparisons_replay_through_the_isolated_broker() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0003_coverage.sql"
    )));
    let aligned = contract::comparison(true);
    let aligned_bytes = aligned.encode().unwrap();
    let first = contract::FIRST_RUN.to_string();
    let put = |run, body: &[u8]| invoke(&pg, "put-pip-tls-workload-comparison", run, body);
    let get = |run| invoke(&pg, "get-pip-tls-workload-comparison", run, b"");
    let list = |after| invoke(&pg, "list-pip-tls-workload-comparisons", after, b"");
    refused(put(&first, &aligned_bytes));
    refused(list(""));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0036_pip_tls_workload_comparison.sql"
    )));
    contract::exercise(&mut IsolatedBroker(&pg));
    assert_eq!(
        result(put(&first, &[aligned_bytes.as_slice(), b"\n "].concat())),
        json!({"stored":true})
    );
    let mut invalid = json!(aligned);
    invalid["earlier"]["references"]["items"][0]["path"] = json!("synthetic-canary");
    refused(put("8301", &serde_json::to_vec(&invalid).unwrap()));
    refused(put("8301", &vec![b' '; MAX_BYTES + 1]));
    refused(get("8301"));
    assert!(!pg.sql(&format!(
        "INSERT INTO ds_private.pip_tls_workload_comparison_v1 VALUES (8301, decode(repeat('00', {}), 'hex'))",
        MAX_STORED_BYTES + 1,
    )));
    for bad in ["0", "08341", "4294967296", "../"] {
        refused(list(bad));
    }
    let file = pg.root.join("regular-pip-tls-comparison-output");
    refused(
        broker_command(&pg, "get-pip-tls-workload-comparison", &first)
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
        let a = scope.spawn(|| put("8300", &aligned_bytes));
        let b = scope.spawn(|| put("8300", &other_bytes));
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
    assert_eq!(result(get("8300")), json!(winner));
    assert!(pg
        .sql("GRANT UPDATE(snapshot) ON ds_private.pip_tls_workload_comparison_v1 TO ds_coverage"));
    refused(put(&first, &aligned_bytes));
    refused(get(&first));
    refused(list("8340"));
    assert!(pg.sql(
        "REVOKE UPDATE(snapshot) ON ds_private.pip_tls_workload_comparison_v1 FROM ds_coverage"
    ));
    let last = (contract::FIRST_RUN + PAGE_SIZE).to_string();
    assert!(pg.sql(&format!(
        "UPDATE ds_private.pip_tls_workload_comparison_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id={last}"
    )));
    refused(get(&last));
    refused(list("8340"));
    assert!(get(&first).status.success());
}
