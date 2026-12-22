use super::{cli, Fixture};
use ds_domain::file_objects::move_review::{Assessment, Review, MAX_BYTES};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

#[test]
fn move_review_distinguishes_intervening_locations_and_evidence_gaps() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let backup = fixture.0.join("copy");
    let root = fixture.0.join("source-CANARY");
    for path in [&db, &backup, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let origin = root.join("a-CANARY.env");
    let middle = root.join("b-CANARY.env");
    let destination = root.join("c-CANARY.env");
    fs::write(&origin, b"SYNTHETIC-CANARY").unwrap();
    let [db, keys, scope, backup] = [&db, &keys, &root, &backup].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let pipe = |args: &[&str], bytes: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Err(error) = child.stdin.take().unwrap().write_all(bytes) {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }
        child.wait_with_output().unwrap()
    };
    let accepted = |output: Output| {
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let text = std::str::from_utf8(&output.stdout).unwrap();
        for forbidden in [
            "CANARY",
            "path_hex",
            "location_tag",
            "object_tag",
            "epoch_tag",
            "boot_id",
            "size_bytes",
        ] {
            assert!(!text.contains(forbidden));
        }
        output.stdout
    };
    let refused = |output: Output| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("CANARY"));
    };
    let scan = |run: &str, track| {
        let mut args = vec!["scan", "--summary", "--save", db, keys, domain, run];
        if track {
            args.push("--record-move-evidence");
        }
        args.extend(["--", scope]);
        accepted(cli(&args));
    };
    scan("first", true);
    scan("same-place", true);
    fs::rename(&origin, &middle).unwrap();
    scan("middle", true);
    fs::rename(&middle, &destination).unwrap();
    fs::write(&origin, b"SYNTHETIC-REPLACEMENT-CANARY").unwrap();
    scan("destination", true);
    let candidates: Value = serde_json::from_slice(&accepted(cli(&[
        "move-candidates",
        db,
        keys,
        domain,
        "first",
        "destination",
    ])))
    .unwrap();
    if candidates["page"]["first_tagged"] == 0
        && std::env::var_os("DS_MOVE_EVIDENCE_TEST").is_none()
    {
        assert_eq!(candidates["page"]["items"], json!([]));
        return;
    }
    assert_eq!(
        candidates["page"]["items"][0]["second"]["occurrence"],
        "occ.00001"
    );

    let compare = |catalog, first, second, target, flags: &[&str]| {
        let args = [
            "move-review",
            catalog,
            keys,
            domain,
            first,
            "occ.00000",
            second,
            target,
        ];
        pipe(&[args.as_slice(), flags].concat(), b"")
    };
    let supported = accepted(compare(
        db,
        "first",
        "destination",
        "occ.00001",
        &["--snapshot"],
    ));
    let direct = accepted(compare(db, "first", "destination", "occ.00001", &[]));
    assert_eq!(
        Review::decode(&supported).unwrap().report().assessment,
        Assessment::ObservedThroughout
    );
    assert_eq!(accepted(pipe(&["from-move-review"], &supported)), direct);
    let report: Value = serde_json::from_slice(&direct).unwrap();
    assert_eq!(
        report["result"]["matched_locations"],
        json!(["origin", "other", "destination"])
    );
    assert_eq!(
        report["result"]["history"]["items"][2]["location"]["object"],
        "different_tag"
    );
    let adjacent = accepted(compare(
        db,
        "middle",
        "destination",
        "occ.00001",
        &["--snapshot"],
    ));
    assert_eq!(
        Review::decode(&adjacent).unwrap().report().assessment,
        Assessment::EndpointsOnly
    );
    refused(compare(db, "first", "destination", "occ.00000", &[]));
    refused(compare(db, "destination", "first", "occ.00000", &[]));

    let hard_link = fixture.0.join("external-CANARY.env");
    fs::hard_link(&destination, &hard_link).unwrap();
    scan("multiple-links", true);
    fs::remove_file(hard_link).unwrap();
    scan("untracked", false);
    scan("again", true);
    let gap = accepted(compare(db, "first", "again", "occ.00001", &["--snapshot"]));
    assert_eq!(
        Review::decode(&gap).unwrap().report().assessment,
        Assessment::GapsInRecordedEvidence
    );
    let gap: Value = serde_json::from_slice(&gap).unwrap();
    assert_eq!(
        gap["matched_locations"],
        json!(["origin", "other", "destination", null, null, "destination"])
    );
    assert_eq!(
        gap["history"]["items"][3]["object"]["status"],
        "no_tag_match"
    );
    assert_eq!(
        gap["history"]["items"][4]["object"]["reason"],
        "target_untracked"
    );
    assert_eq!(
        accepted(compare(
            db,
            "first",
            "destination",
            "occ.00001",
            &["--snapshot"]
        )),
        supported
    );

    for index in 0..16 {
        scan(&format!("later-{index}"), true);
    }
    let export = |flags: &[&str]| accepted(compare(db, "first", "later-15", "occ.00001", flags));
    let page = Review::decode(&export(&["--snapshot"])).unwrap();
    assert_eq!(page.history.items.len(), 16);
    assert_eq!(page.report().assessment, Assessment::IncompleteWindow);
    let cursor = page.history.next_after.unwrap().to_string();
    let tail = Review::decode(&export(&["--after", &cursor, "--snapshot"])).unwrap();
    assert_eq!(tail.history.after.to_string(), cursor);
    assert!(tail.history.next_after.is_none());
    assert_eq!(
        tail.history.items.last().unwrap().capture,
        tail.destination.capture
    );
    assert_eq!(tail.report().assessment, Assessment::IncompleteWindow);
    refused(compare(
        db,
        "first",
        "later-15",
        "occ.00001",
        &["--after", &tail.destination.capture.sequence.to_string()],
    ));

    let put = |run, snapshot: &[u8]| pipe(&["put-move-review", db, keys, domain, run], snapshot);
    for (run, snapshot) in [
        ("supported", supported.clone()),
        ("long-first", page.encode().unwrap()),
        ("long-tail", tail.encode().unwrap()),
    ] {
        assert_eq!(
            serde_json::from_slice::<Value>(&accepted(put(run, &snapshot))).unwrap(),
            json!({"stored":true})
        );
    }
    accepted(put("supported", &supported));
    refused(put("supported", &adjacent));
    let list: Value =
        serde_json::from_slice(&accepted(cli(&["list-move-reviews", db, keys, domain]))).unwrap();
    assert_eq!(list["runs"][0]["assessment"], "incomplete_window");
    assert_eq!(
        list["runs"][0]["next_capture"],
        page.history.next_after.unwrap()
    );
    assert_eq!(list["runs"][1]["after_capture"], tail.history.after);
    assert_eq!(list["runs"][2]["assessment"], "observed_throughout");

    let mut invalid: Value = serde_json::from_slice(&supported).unwrap();
    invalid["matched_locations"][0] = json!("destination");
    refused(pipe(
        &["from-move-review"],
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    let mut invalid: Value = serde_json::from_slice(&supported).unwrap();
    invalid["destination"]["position"]["path"] = json!("CANARY");
    refused(put("malformed", &serde_json::to_vec(&invalid).unwrap()));
    refused(pipe(
        &["from-move-review"],
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    refused(pipe(&["from-move-review"], &[b' '; MAX_BYTES + 1]));

    accepted(cli(&["copy", db, keys, domain, backup, keys]));
    let reopened = accepted(pipe(
        &["get-move-review", backup, keys, domain, "supported"],
        b"",
    ));
    assert_eq!(accepted(pipe(&["from-move-review"], &reopened)), direct);
    assert_eq!(
        accepted(compare(
            backup,
            "first",
            "destination",
            "occ.00001",
            &["--snapshot"]
        )),
        supported
    );
}
