use super::{
    broker_command, invoke, move_review_contract as contract, refused, result, Cluster,
    IsolatedBroker,
};
use ds_domain::{
    file_objects::move_review::{storage, Review, MAX_BYTES},
    RunId,
};
use serde_json::json;
use std::{fs, process::Stdio};

impl storage::Store for IsolatedBroker<'_> {
    type Error = ();

    fn put_move_review(&mut self, run: &RunId, report: &Review) -> Result<(), ()> {
        let out = invoke(
            self.0,
            "put-move-review",
            run.as_str(),
            &report.encode().ok_or(())?,
        );
        (out.status.success() && result(out) == json!({"stored":true}))
            .then_some(())
            .ok_or(())
    }

    fn read_move_review(&self, run: &RunId) -> Result<Option<Review>, ()> {
        let out = invoke(self.0, "get-move-review", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(Review::decode(&out.stdout).ok_or(())?))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_move_reviews(&self, after: Option<&RunId>) -> Result<storage::Page, ()> {
        let out = invoke(
            self.0,
            "list-move-reviews",
            after.map_or("", RunId::as_str),
            b"",
        );
        serde_json::from_value(result(out)).map_err(|_| ())
    }
}

#[test]
fn move_review_archive_reopens_redacted_pages_through_the_broker() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0003_coverage.sql"
    )));
    let review = contract::fixture(true);
    let bytes = review.encode().unwrap();
    let put = |id, bytes: &[u8]| invoke(&pg, "put-move-review", id, bytes);
    let get = |id| invoke(&pg, "get-move-review", id, b"");
    let list = |cursor| invoke(&pg, "list-move-reviews", cursor, b"");
    refused(put("9201", &bytes));
    refused(list(""));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0031_move_review_archive.sql"
    )));
    contract::exercise(&mut IsolatedBroker(&pg));
    assert_eq!(
        result(put("9201", &[bytes.as_slice(), b"\n "].concat())),
        json!({"stored":true})
    );
    let mut invalid = json!(review);
    invalid["history"]["items"][0]["object"]["object_tag"] = json!("synthetic-canary");
    refused(put("9301", &serde_json::to_vec(&invalid).unwrap()));
    refused(put("9301", &vec![b' '; MAX_BYTES + 1]));
    refused(get("9301"));
    refused(list("09201"));

    let path = pg.root.join("regular-move-review-output");
    refused(
        broker_command(&pg, "get-move-review", "9201")
            .stdin(Stdio::null())
            .stdout(fs::File::create_new(&path).unwrap())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
            .wait_with_output()
            .unwrap(),
    );
    assert_eq!(fs::metadata(path).unwrap().len(), 0);

    let competing_bytes = contract::fixture(false).encode().unwrap();
    let [a, b] = std::thread::scope(|scope| {
        let a = scope.spawn(|| put("9301", &bytes));
        let b = scope.spawn(|| put("9301", &competing_bytes));
        [a.join().unwrap(), b.join().unwrap()]
    });
    let winner = if a.status.success() {
        refused(b);
        bytes
    } else {
        refused(a);
        assert!(b.status.success());
        competing_bytes
    };
    assert_eq!(Review::decode(&get("9301").stdout), Review::decode(&winner));
    assert!(pg.sql("GRANT UPDATE(snapshot) ON ds_private.move_review_v1 TO ds_coverage"));
    refused(get("9201"));
    assert!(pg.sql("REVOKE UPDATE(snapshot) ON ds_private.move_review_v1 FROM ds_coverage"));
    assert!(pg.sql(
        "UPDATE ds_private.move_review_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=9217"
    ));
    refused(get("9217"));
    refused(list(""));
    assert!(get("9201").status.success());
}
