use super::{
    broker_command, invoke, openpgp_workload_contract as contract, refused, result, Cluster,
    IsolatedBroker,
};
use ds_domain::{
    openpgp::workloads::comparison::{
        storage::{Page, Store, PAGE_SIZE},
        Comparison, MAX_BYTES,
    },
    RunId,
};
use serde_json::json;
use std::{fs, process::Stdio};

impl Store for IsolatedBroker<'_> {
    type Error = ();

    fn put_openpgp_workload_comparison(
        &mut self,
        run: &RunId,
        report: &Comparison,
    ) -> Result<(), ()> {
        let out = invoke(
            self.0,
            "put-openpgp-workload-comparison",
            run.as_str(),
            &report.encode().ok_or(())?,
        );
        if out.status.success() && result(out) == json!({"stored":true}) {
            Ok(())
        } else {
            Err(())
        }
    }

    fn read_openpgp_workload_comparison(&self, run: &RunId) -> Result<Option<Comparison>, ()> {
        let out = invoke(self.0, "get-openpgp-workload-comparison", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(Comparison::decode(&out.stdout).ok_or(())?))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_openpgp_workload_comparisons(&self, after: Option<&RunId>) -> Result<Page, ()> {
        let out = invoke(
            self.0,
            "list-openpgp-workload-comparisons",
            after.map_or("", RunId::as_str),
            b"",
        );
        serde_json::from_value(result(out)).map_err(|_| ())
    }
}

#[test]
fn archived_openpgp_workload_comparisons_replay_through_the_isolated_broker() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0003_coverage.sql"
    )));
    let aligned = contract::comparison(true);
    let aligned_bytes = aligned.encode().unwrap();
    let put = |run, body: &[u8]| invoke(&pg, "put-openpgp-workload-comparison", run, body);
    let get = |run| invoke(&pg, "get-openpgp-workload-comparison", run, b"");
    let list = |after| invoke(&pg, "list-openpgp-workload-comparisons", after, b"");
    refused(put("8101", &aligned_bytes));
    refused(list(""));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0029_openpgp_workload_comparison.sql"
    )));
    contract::exercise(&mut IsolatedBroker(&pg));
    assert_eq!(
        result(put("8101", &[aligned_bytes.as_slice(), b"\n "].concat())),
        json!({"stored":true})
    );
    let mut invalid = json!(aligned);
    invalid["earlier"]["references"]["items"][0]["path"] = json!("synthetic-canary");
    refused(put("8001", &serde_json::to_vec(&invalid).unwrap()));
    refused(put("8001", &vec![b' '; MAX_BYTES + 1]));
    refused(get("8001"));
    for bad in ["0", "08101", "4294967296", "../"] {
        refused(list(bad));
    }
    let file = pg.root.join("regular-openpgp-comparison-output");
    refused(
        broker_command(&pg, "get-openpgp-workload-comparison", "8101")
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
        let a = scope.spawn(|| put("8000", &aligned_bytes));
        let b = scope.spawn(|| put("8000", &other_bytes));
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
    assert_eq!(result(get("8000")), json!(winner));
    assert!(pg
        .sql("GRANT UPDATE(snapshot) ON ds_private.openpgp_workload_comparison_v1 TO ds_coverage"));
    refused(get("8101"));
    refused(list("8100"));
    assert!(pg.sql(
        "REVOKE UPDATE(snapshot) ON ds_private.openpgp_workload_comparison_v1 FROM ds_coverage"
    ));
    let last = (8101 + PAGE_SIZE).to_string();
    assert!(pg.sql(&format!(
        "UPDATE ds_private.openpgp_workload_comparison_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id={last}"
    )));
    refused(get(&last));
    refused(list("8100"));
    assert!(get("8101").status.success());
}
