use super::{
    gradle_workload_contract as contract, invoke, refused, result, Cluster, IsolatedBroker,
};
use ds_domain::{
    formats::lineage::gradle_workloads::comparison::{
        storage::{Page, Store, PAGE_SIZE},
        Alignment, Comparison,
    },
    RunId,
};
use serde_json::json;

impl Store for IsolatedBroker<'_> {
    type Error = ();

    fn put_gradle_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &Comparison,
    ) -> Result<(), ()> {
        let out = invoke(
            self.0,
            "put-gradle-workload-comparison",
            run.as_str(),
            &comparison.encode().ok_or(())?,
        );
        if out.status.success() && result(out) == json!({"stored":true}) {
            Ok(())
        } else {
            Err(())
        }
    }

    fn read_gradle_workload_comparison(&self, run: &RunId) -> Result<Option<Comparison>, ()> {
        let out = invoke(self.0, "get-gradle-workload-comparison", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(Comparison::decode(&out.stdout).ok_or(())?))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_gradle_workload_comparisons(&self, after: Option<&RunId>) -> Result<Page, ()> {
        let out = invoke(
            self.0,
            "list-gradle-workload-comparisons",
            after.map_or("", RunId::as_str),
            b"",
        );
        serde_json::from_value(result(out)).map_err(|_| ())
    }
}

#[test]
fn archived_gradle_workload_comparisons_replay_through_the_isolated_broker() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0003_coverage.sql"
    )));
    let aligned = contract::aligned();
    let bytes = aligned.encode().unwrap();
    let first = contract::FIRST_RUN.to_string();
    let put = |run, body: &[u8]| invoke(&pg, "put-gradle-workload-comparison", run, body);
    let get = |run| invoke(&pg, "get-gradle-workload-comparison", run, b"");
    let list = || invoke(&pg, "list-gradle-workload-comparisons", "", b"");
    refused(put(&first, &bytes));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0045_gradle_workload_comparison.sql"
    )));
    contract::exercise(&mut IsolatedBroker(&pg));
    assert_eq!(
        result(put(&first, &[bytes.as_slice(), b"\n "].concat())),
        json!({"stored":true})
    );

    let other = contract::comparison(Alignment { workloads: vec![] });
    let other_bytes = other.encode().unwrap();
    let [a, b] = std::thread::scope(|scope| {
        let a = scope.spawn(|| put("3000", &bytes));
        let b = scope.spawn(|| put("3000", &other_bytes));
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
    assert_eq!(result(get("3000")), json!(winner));
    assert!(
        pg.sql("GRANT UPDATE(snapshot) ON ds_private.gradle_workload_comparison_v1 TO ds_coverage")
    );
    refused(get(&first));
    refused(list());
    assert!(pg.sql(
        "REVOKE UPDATE(snapshot) ON ds_private.gradle_workload_comparison_v1 FROM ds_coverage"
    ));

    let after = (contract::FIRST_RUN - 1).to_string();
    let last = (contract::FIRST_RUN + PAGE_SIZE).to_string();
    assert!(pg.sql(&format!(
        "UPDATE ds_private.gradle_workload_comparison_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id={last}"
    )));
    refused(get(&last));
    refused(invoke(&pg, "list-gradle-workload-comparisons", &after, b""));
    assert!(get(&first).status.success());
}
